"""The chunk engine does not store an `_id` it can work out again.

Ingest gives the event at place `n` of an object the `_id` `event_id(object, n)`. A
row then keeps `n` and no `_id` (`rows.ID_PLACE`), which takes sixteen random
characters out of every event. These tests check that nothing a search, a deletion or
a merge answers changes: every body is also run against the in-memory engine, in both
chunk formats, in one process and with worker processes.
"""

import json

import pytest

from trailgrep.core.timeutil import event_id
from trailgrep.engine import open_engine
from trailgrep.engine.chunk import rows
from trailgrep.engine.fake import FakeEngine

INDEX = "ids"
FILES = ["AWSLogs/2026/12/20/a.json.gz", "AWSLogs/2026/12/20/b.json.gz", "plain.log"]


def _event(key, place, number, given=None):
    return {
        "eventName": ["ConsoleLogin", "GetObject", "PutObject"][number % 3],
        "n": number,
        "_time": "2026-12-20T10:%02d:%02d.%03dZ" % (number // 60 % 60, number % 60, number % 7),
        "_type": "aws:cloudtrail",
        "_id": event_id(key, place) if given is None else given,
        "_file": key,
        "_ingest_time": "2026-12-24T08:00:00Z",
    }


def _events():
    """Three objects. The first two come in order, as ingest sends them, the second in
    two parts with other events between. The third comes out of order. A few events
    carry an `_id` of their own."""
    out = []
    number = 0
    for place in range(300):
        out.append(_event(FILES[0], place, number))
        number += 1
    for place in range(120):
        out.append(_event(FILES[1], place, number))
        number += 1
    for label in ("own-1", "0123456789abcdef", "OWN-3", "\u212aelvin-id"):
        out.append(_event(FILES[2], 0, number, label))
        number += 1
    for place in range(120, 260):
        out.append(_event(FILES[1], place, number))
        number += 1
    for place in (5, 4, 3, 9, 8, 0, 1, 2):
        out.append(_event(FILES[2], place, number))
        number += 1
    return out


EVENTS = _events()
KNOWN = EVENTS[17]["_id"]          # an `_id` that is not stored
SECOND = EVENTS[400]["_id"]        # one of the second object
LOOSE = EVENTS[-3]["_id"]          # one of the object that came out of order

QUERIES = [
    {"term": {"_id": KNOWN}},
    {"term": {"_id": SECOND}},
    {"term": {"_id": LOOSE}},
    {"term": {"_id": "own-1"}},
    {"term": {"_id": "0123456789abcdef"}},
    {"term": {"_id": {"value": KNOWN.upper(), "case_insensitive": True}}},
    {"term": {"_id": {"value": "own-3", "case_insensitive": True}}},
    {"term": {"_id": KNOWN[:8]}},
    {"match_phrase": {"_id": KNOWN}},
    {"terms": {"_id": [KNOWN, SECOND, LOOSE, "own-1", "nope"]}},
    {"wildcard": {"_id": {"value": KNOWN[:3] + "*"}}},
    {"wildcard": {"_id": {"value": "*" + KNOWN[-2:]}}},
    {"wildcard": {"_id": {"value": "OWN*", "case_insensitive": True}}},
    {"wildcard": {"_id": {"value": "k*", "case_insensitive": True}}},
    {"match_phrase": {"_all": KNOWN}},
    {"exists": {"field": "n"}},
    {"bool": {"must": [{"match_phrase": {"eventName": "GetObject"}}],
              "must_not": [{"terms": {"_id": [KNOWN, SECOND]}}]}},
    {"bool": {"should": [{"term": {"_id": KNOWN}}, {"term": {"n": 3}}],
              "minimum_should_match": 1}},
    {"bool": {"filter": [{"term": {"_file": FILES[1]}}, {"range": {"n": {"gte": 410, "lt": 425}}}]}},
]

SHAPES = [
    {"size": 1000, "track_total_hits": True},
    {"size": 7, "track_total_hits": True, "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]},
    {"size": 0, "aggs": {"numbers": {"cardinality": {"field": "n"}},
                         "names": {"terms": {"field": "eventName", "size": 5}}}},
]


def _load(engine, events, step=97):
    for start in range(0, len(events), step):
        engine.ingest(INDEX, events[start:start + step])


@pytest.fixture(scope="module", params=["compact", "reference"])
def engines(request, tmp_path_factory):
    root = str(tmp_path_factory.mktemp("ids"))
    options = {"chunk_rows": 64, "scan_workers": 0}
    if request.param == "reference":
        options["reference"] = True
    chunk = open_engine("chunk", root, **options)
    chunk.create_index(INDEX)
    fake = FakeEngine()
    fake.create_index(INDEX)
    _load(chunk, EVENTS)
    _load(fake, EVENTS)
    fanned = open_engine("chunk", root, scan_workers=2, scan_min_rows=0, **dict(
        (key, value) for key, value in options.items() if key != "scan_workers"))
    yield chunk, fanned, fake
    fanned.close()


def _hits(found):
    return sorted(json.dumps(hit["_source"]) for hit in found["hits"]["hits"])


def _differences(fake, chunk, body):
    want, got = fake.search([INDEX], body), chunk.search([INDEX], body)
    out = []
    if want["hits"]["total"] != got["hits"]["total"]:
        out.append("total %r, the fake says %r" % (got["hits"]["total"], want["hits"]["total"]))
    if want.get("aggregations") != got.get("aggregations"):
        out.append("aggregations %r, the fake says %r"
                   % (got.get("aggregations"), want.get("aggregations")))
    if "sort" in body:
        if [hit["_source"] for hit in want["hits"]["hits"]] != \
                [hit["_source"] for hit in got["hits"]["hits"]]:
            out.append("another page")
    elif body.get("size", 0) >= 1000 and _hits(want) != _hits(got):
        out.append("other hits")
    return out


@pytest.mark.parametrize("number", range(len(QUERIES)))
def test_a_search_answers_as_if_every_id_were_stored(engines, number):
    chunk, fanned, fake = engines
    for shape in SHAPES:
        body = dict(shape, query=QUERIES[number])
        assert not _differences(fake, chunk, body), body
        assert not _differences(fake, fanned, body), body


def test_the_queries_find_what_they_are_meant_to(engines):
    _, _, fake = engines
    found = [fake.search([INDEX], {"query": query, "size": 0, "track_total_hits": True})
             ["hits"]["total"]["value"] for query in QUERIES]
    assert found[0] == found[1] == found[2] == found[3] == found[4] == 1
    assert found[5] == 1 and found[9] == 4 and found[14] == 0
    assert found[10] >= 1 and found[11] >= 1 and found[15] == len(EVENTS)


def test_an_event_comes_back_with_its_id_in_its_place(engines):
    chunk, _, _ = engines
    found = chunk.search([INDEX], {"query": {"term": {"_id": KNOWN}}, "size": 1})
    source = found["hits"]["hits"][0]["_source"]
    assert source == EVENTS[17]
    assert list(source) == list(EVENTS[17]), "the keys keep their order"


def _stored_rows(chunk):
    out = []
    for segment in chunk._folder(INDEX).live():
        for ordinal, info in enumerate(segment.chunks):
            if info.rows:
                out.extend(chunk.formats.decode(segment.chunk_bytes(ordinal)).rows())
    return out


def test_the_ids_that_follow_from_the_place_are_not_stored(engines):
    chunk, _, _ = engines
    stored = _stored_rows(chunk)
    assert len(stored) == len(EVENTS)
    placed = [row for row in stored if rows.ID_PLACE in row]
    kept = [row for row in stored if rows.ID_PLACE not in row]
    assert all(row["_id"] is None for row in placed)
    # Both objects that came in order, the second across other events and across
    # several `ingest` calls; and the first event of the third, which is at place 0.
    assert len(placed) >= 300 + 260
    assert set(["own-1", "0123456789abcdef", "OWN-3", "\u212aelvin-id", LOOSE]) <= \
        set(row["_id"] for row in kept if row["_file"] == FILES[2])
    assert all(rows.visible(row)["_id"] == event_id(row["_file"], row[rows.ID_PLACE])
               for row in placed)
    assert sorted(rows.visible(row)["_id"] for row in stored) == \
        sorted(event["_id"] for event in EVENTS)


def test_the_index_holds_a_key_for_an_id_that_is_not_stored(engines):
    chunk, _, _ = engines
    stored = [row for row in _stored_rows(chunk) if rows.ID_PLACE in row]
    keys = rows.index_keys(stored[0])
    assert "_id=" + event_id(stored[0]["_file"], stored[0][rows.ID_PLACE]) in keys


def test_a_writer_that_starts_in_the_middle_of_an_object_stores_the_ids(tmp_path):
    """Its place cannot be found from an `_id`, so the `_id` is kept as it came."""
    chunk = open_engine("chunk", str(tmp_path), chunk_rows=50, scan_workers=0)
    chunk.create_index(INDEX)
    fake = FakeEngine()
    fake.create_index(INDEX)
    late = [_event(FILES[0], place, place) for place in range(40, 90)]
    chunk.ingest(INDEX, late)
    fake.ingest(INDEX, late)
    assert all(rows.ID_PLACE not in row for row in _stored_rows(chunk))
    for query in ({"term": {"_id": late[7]["_id"]}}, {"match_all": {}}):
        for shape in SHAPES:
            assert not _differences(fake, chunk, dict(shape, query=query))


@pytest.mark.parametrize("flavor", ["compact", "reference"])
def test_deletions_and_merges_keep_the_ids(tmp_path, flavor):
    options = {"chunk_rows": 40, "scan_workers": 0}
    if flavor == "reference":
        options["reference"] = True
    chunk = open_engine("chunk", str(tmp_path), **options)
    chunk.create_index(INDEX)
    fake = FakeEngine()
    fake.create_index(INDEX)
    _load(chunk, EVENTS, 150)
    _load(fake, EVENTS, 150)
    gone = [EVENTS[3]["_id"], EVENTS[310]["_id"], "own-1"]
    text = " OR ".join('_id:"%s"' % value for value in gone)
    assert chunk.count_delete_query(INDEX, text) == 3
    chunk.delete_matching(INDEX, text)
    left = [event for event in EVENTS if event["_id"] not in gone]
    fake.delete_index(INDEX)
    fake.create_index(INDEX)
    _load(fake, left, 150)
    assert chunk.compact(INDEX) >= 1
    assert chunk.compact(INDEX) == 0
    for query in ({"match_all": {}}, {"terms": {"_id": gone + [KNOWN, SECOND]}},
                  {"wildcard": {"_id": {"value": KNOWN[:2] + "*"}}}):
        for shape in SHAPES:
            assert not _differences(fake, chunk, dict(shape, query=query)), (query, shape)
    assert sum(1 for row in _stored_rows(chunk) if rows.ID_PLACE in row) >= 300 + 260 - 2


def test_two_objects_written_in_turns_keep_their_places(tmp_path):
    chunk = open_engine("chunk", str(tmp_path), chunk_rows=30, scan_workers=0)
    chunk.create_index(INDEX)
    events = []
    for place in range(60):
        events.append(_event(FILES[0], place, 2 * place))
        events.append(_event(FILES[1], place, 2 * place + 1))
    chunk.ingest(INDEX, events)
    assert all(rows.ID_PLACE in row for row in _stored_rows(chunk))
    found = chunk.search([INDEX], {"query": {"match_all": {}}, "size": 200})
    assert sorted(hit["_source"]["_id"] for hit in found["hits"]["hits"]) == \
        sorted(event["_id"] for event in events)


def test_an_id_of_another_shape_is_never_taken_for_a_place():
    places = {}
    tokens, kinds = set(), {}
    for given in ("short", "0123456789abcdeg", 5, None, ["a"], event_id("x", 1)):
        event = {"_time": "2026-12-20T10:00:00Z", "_file": "x", "_id": given}
        row = rows.prepare(event, tokens, kinds, places).row
        assert rows.ID_PLACE not in row and row["_id"] == given
    hit = rows.prepare({"_time": "2026-12-20T10:00:00Z", "_file": "y", "_id": event_id("y", 0)},
                       tokens, kinds, places).row
    assert hit[rows.ID_PLACE] == 0 and hit["_id"] is None
    no_file = rows.prepare({"_time": "2026-12-20T10:00:00Z", "_id": event_id("y", 1)},
                           tokens, kinds, places).row
    assert rows.ID_PLACE not in no_file


def test_shared_position_hint_cannot_change_the_id_we_just_verified(monkeypatch):
    key = FILES[0]
    places = {key: [0, 0]}
    original = _event(key, 0, 1)

    def racing_id(name, place):
        # Another writer accepted the same file offset while the first was hashing it.
        places[name][0] += 1
        return event_id(name, place)

    monkeypatch.setattr(rows, "event_id", racing_id)
    prepared = rows.prepare(original, set(), {}, places)
    assert prepared.row[rows.ID_PLACE] == 0
    assert rows.visible(prepared.row)["_id"] == original["_id"]


def test_exact_id_lookup_keeps_derived_and_explicit_duplicates(tmp_path):
    engine = open_engine("chunk", str(tmp_path), scan_workers=0)
    try:
        engine.create_index(INDEX)
        key = FILES[0]
        uid = event_id(key, 0)
        engine.ingest(INDEX, [_event(key, 0, 1), _event(key, 1, 2, uid), _event(key, 1, 3)])
        result = engine.search([INDEX], {"query": {"term": {"_id": uid}}, "size": 10})
        assert result["hits"]["total"]["value"] == 2
        assert sorted(hit["_source"]["n"] for hit in result["hits"]["hits"]) == [1, 2]
    finally:
        engine.close()
