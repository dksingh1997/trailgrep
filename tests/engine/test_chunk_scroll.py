"""A long walk through the pages of a search in time order.

The query layer reads every candidate of a filter it has to check itself, page after
page (`search_after`), and asks for an exact total on the first page only. A page
without an exact total stops at the first chunk that cannot add to it. When its first
chunks do not fill it, the worker processes read the rest, a batch at a time
(`search._batch`), and a chunk that the asking process reads builds only the rows that
can be on the page. These tests walk whole result sets in one process, with workers
and on the in-memory engine, over chunks whose times overlap.
"""

import pytest

from trailgrep.engine import open_engine
from trailgrep.engine.chunk import search as chunk_search
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import execute, parse

INDEX = "scroll"
NAMES = ["ConsoleLogin", "AssumeRole", "GetObject", "PutObject", "DeleteTrail"]
LONG = "a long account of what went wrong " + "x" * 300
COUNT = 3000


def _events():
    out = []
    for number in range(COUNT):
        # The events do not arrive in the order of their times: every chunk covers
        # most of the quarter of an hour. One second in ten holds its events at one
        # millisecond, so pages begin and end among events with the same time.
        second = number * 1237 % 900
        millis = 0 if second % 10 == 0 else number % 1000
        event = {
            "_id": "s%05d" % number,
            "_time": "2026-12-22T10:%02d:%02d.%03dZ" % (second // 60, second % 60, millis),
            "eventName": NAMES[number % len(NAMES)],
            "user": "user%d" % (number % 17),
            "n": number,
            "detail": "denied by policy %d" % (number % 4) if number % 3 else "allowed",
        }
        if number % 41 == 0:
            event["detail"] = LONG
        out.append(event)
    return out


QUERIES = [
    {"match_phrase": {"eventName": "GetObject"}},            # a fifth of every chunk
    {"term": {"user": "user3"}},                             # a few events of every chunk
    {"match_all": {}},
    {"range": {"_time": {"gte": "2026-12-22T10:03:00Z", "lt": "2026-12-22T10:11:00Z"}}},
    {"bool": {"must": [{"match_phrase": {"detail": "denied"}}],
              "must_not": [{"term": {"user": "user5"}}]}},
    {"bool": {"should": [{"wildcard": {"detail": {"value": "*policy*",
                                                  "case_insensitive": True}}},
                         {"term": {"_long": "detail"}}], "minimum_should_match": 1}},
]


@pytest.fixture(scope="module")
def engines(tmp_path_factory):
    root = str(tmp_path_factory.mktemp("chunks"))
    alone = open_engine("chunk", root, chunk_rows=100, scan_workers=0)
    fake = FakeEngine()
    events = _events()
    for engine in (alone, fake):
        engine.create_index(INDEX)
        for start in range(0, len(events), 500):
            engine.ingest(INDEX, events[start:start + 500])
    fanned = open_engine("chunk", root, chunk_rows=100, scan_workers=2, scan_min_rows=0)
    yield alone, fanned, fake
    fanned.close()


def _walk(engine, query, size, order, counted_first=True):
    """Every page of a search in time order, as the ids and the times of its events."""
    body = {"query": query, "size": size,
            "sort": [{"_time": {"order": order}}, {"_shard_doc": {"order": order}}]}
    if counted_first:
        body["track_total_hits"] = True
    ids, times = [], []
    for _ in range(COUNT + 2):
        hits = engine.search([INDEX], body)["hits"]["hits"]
        if not hits:
            break
        ids.extend(hit["_source"]["_id"] for hit in hits)
        times.extend(hit["sort"][0] for hit in hits)
        body = dict(body, search_after=hits[-1]["sort"])
        body.pop("track_total_hits", None)
    return ids, times


@pytest.mark.parametrize("number", range(len(QUERIES)))
@pytest.mark.parametrize("size,order", [(7, "desc"), (60, "desc"), (60, "asc"), (500, "desc"),
                                        (500, "asc")])
def test_every_event_once_and_in_order(engines, number, size, order):
    alone, fanned, fake = engines
    query = QUERIES[number]
    want_ids, want_times = _walk(fake, query, size, order)
    assert len(want_ids) == len(set(want_ids)) and len(want_ids) > 100, "the walk is long"
    assert want_times == sorted(want_times, reverse=order == "desc")
    one = _walk(alone, query, size, order)
    many = _walk(fanned, query, size, order)
    assert one == many, "one process and the workers give the same pages"
    assert one[1] == want_times
    assert sorted(one[0]) == sorted(want_ids), "no event twice, none left out"


def test_pages_that_never_ask_for_the_total(engines):
    alone, fanned, fake = engines
    for query in (QUERIES[1], QUERIES[5]):
        want = _walk(fake, query, 40, "desc", counted_first=False)
        one = _walk(alone, query, 40, "desc", counted_first=False)
        assert one == _walk(fanned, query, 40, "desc", counted_first=False)
        assert one[1] == want[1] and sorted(one[0]) == sorted(want[0])


def test_the_total_of_such_a_page_is_a_lower_bound(engines):
    alone, fanned, fake = engines
    body = {"query": QUERIES[1], "size": 30,
            "sort": [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]}
    known = fake.search([INDEX], dict(body, track_total_hits=True))["hits"]["total"]["value"]
    for engine in (alone, fanned):
        first = engine.search([INDEX], body)
        total = first["hits"]["total"]
        assert 30 <= total["value"] <= known
        assert total["relation"] == "eq" if total["value"] == known else "gte"
        after = dict(body, search_after=first["hits"]["hits"][-1]["sort"])
        total = engine.search([INDEX], after)["hits"]["total"]
        assert total["value"] <= known


def test_the_workers_read_the_later_chunks_of_a_page(engines, monkeypatch):
    alone, fanned, _ = engines
    body = {"query": QUERIES[1], "size": 60,
            "sort": [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]}
    first = alone.search([INDEX], body)
    body = dict(body, search_after=first["hits"]["hits"][-1]["sort"])
    asked = []
    real = chunk_search._batch

    def batch(plan, body, found, start, *rest):
        read = real(plan, body, found, start, *rest)
        asked.append((start, None if read is None else (len(read[1]), read[2])))
        return read

    monkeypatch.setattr(chunk_search, "_batch", batch)
    jobs = fanned._fan._jobs if fanned._fan is not None else 0
    got = fanned.search([INDEX], body)
    assert asked and asked[0][0] == 1, "one chunk is read by the asking process"
    assert all(read is not None for _, read in asked[:-1]), asked
    assert asked[0][1] is not None and asked[0][1][1] > asked[0][0], "a batch of chunks"
    assert fanned._fan._jobs > jobs, "the workers were asked"
    asked[:] = []
    want = alone.search([INDEX], body)
    assert not asked, "without workers no batch is tried"
    assert got["hits"] == want["hits"]


def test_workers_that_cannot_be_used(engines, monkeypatch):
    alone, fanned, _ = engines
    body = {"query": QUERIES[0], "size": 60,
            "sort": [{"_time": {"order": "asc"}}, {"_shard_doc": {"order": "asc"}}]}
    want = alone.search([INDEX], body)
    monkeypatch.setattr(fanned._fan, "scan", lambda body, items: None)
    assert fanned.search([INDEX], body)["hits"] == want["hits"]


def _rows_built(engine, monkeypatch, body):
    built = []
    docs = chunk_search._View.docs

    def counted(self, rows):
        built.append(self.count if rows is None else len(rows))
        return docs(self, rows)

    monkeypatch.setattr(chunk_search._View, "docs", counted)
    found = engine.search([INDEX], body)
    monkeypatch.undo()
    return found, sum(built)


def test_a_chunk_read_here_builds_only_what_can_be_on_the_page(engines, monkeypatch):
    """Every chunk holds about twenty events of the name and covers the whole time
    range, so every chunk is read for every page. A chunk gives the page only the
    rows that come after the place the page starts and before its last document."""
    alone, _, fake = engines
    body = {"query": QUERIES[0], "size": 7,
            "sort": [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]}
    matches = fake.search([INDEX], dict(body, size=0, track_total_hits=True))
    assert matches["hits"]["total"]["value"] == COUNT // 5
    seen = []
    for _ in range(12):
        found, built = _rows_built(alone, monkeypatch, body)
        hits = found["hits"]["hits"]
        assert len(hits) == 7
        assert built < 120, "of %d matches, %d rows were built" % (COUNT // 5, built)
        seen.extend(hit["_source"]["_id"] for hit in hits)
        body = dict(body, search_after=hits[-1]["sort"])
    assert len(set(seen)) == 84


@pytest.mark.parametrize("text", [
    "_index=scroll detail=*policy* | stats count() as events by eventName | sort eventName",
    "_index=scroll detail=*POLICY | stats count() as events",
    "_index=scroll detail=*wrong* user=user3 | stats count() as events, dc(user) as users",
    "_index=scroll detail=*policy*",
])
def test_a_filter_the_query_layer_checks_itself(engines, text):
    """A pattern on a field with long values: every candidate is read, page by page."""
    alone, fanned, fake = engines
    want = execute(parse(text), fake, None, None, limit=5000, max_scan=10 ** 9)
    assert want.rows or want.events
    for engine in (alone, fanned):
        got = execute(parse(text), engine, None, None, limit=5000, max_scan=10 ** 9)
        assert got.rows == want.rows
        assert sorted(event["_id"] for event in got.events or []) == \
            sorted(event["_id"] for event in want.events or [])
