"""A pattern on a field, beside events that hold a long value in it.

A value of 255 bytes or more is in no column, so the query compiler adds "or the event
holds a long value in this field" (`{"term": {"_long": field}}`) to a pattern on a
field, and decides those events itself. Columns cannot answer that clause. The token
index has a key for every field with a long value in some event of a chunk, so for a
chunk without the key the clause is false. In a chunk with the key the leaves of the
field say which rows hold a long value in it. Either way the chunk engine settles the
clause before the matcher runs and asks the columns (`search._Memos`); it reads only
the rows that name their long values themselves. These tests check the answers against
the in-memory engine, and which rows are read.
"""

import json

import pytest

from trailgrep.engine import open_engine
from trailgrep.engine.chunk import search as chunk_search
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import execute, parse

INDEX = "long"
LONG = "needle in a long value " + "x" * 300
WILD = {"wildcard": {"detail": {"value": "*needle*", "case_insensitive": True}}}
ASKS = {"term": {"_long": "detail"}}
EITHER = {"bool": {"should": [WILD, ASKS], "minimum_should_match": 1}}


def _events():
    out = []
    names = ["ConsoleLogin", "GetObject", "PutObject", "RunInstances"]
    for number in range(320):
        event = {
            "eventName": names[number % 4],
            "n": number,
            "detail": "a needle here" if number % 5 == 0 else "nothing %d" % (number % 7),
            "req": {"body": "zz %d" % (number % 3), "size": number},
            "_time": "2026-12-20T10:%02d:%02d.000Z" % (number // 60 % 60, number % 60),
            "_type": "aws:cloudtrail",
            "_id": "l-%04d" % number,
            "_file": "logs/part-%d.json" % (number % 2),
            "_ingest_time": "2026-12-24T08:00:00Z",
        }
        if 100 <= number < 120:
            event["detail"] = LONG + str(number) if number % 2 else "no pin, but long " + "y" * 300
        if 200 <= number < 206:
            event["req"]["body"] = "zz and long " + "w" * 400
        if number == 290:
            event["_long"] = ["claimed"]
        out.append(event)
    return out


EVENTS = _events()
QUERIES = [
    EITHER,
    ASKS,
    WILD,
    {"terms": {"_long": ["detail"]}},
    {"terms": {"_long": ["detail", "req.body"]}},
    {"term": {"_long": "req"}},                      # the parent of a field that is long
    {"term": {"_long": "claimed"}},                  # an event that says so itself
    {"term": {"_long": "eventName"}},                # no event
    {"bool": {"must": [{"match_all": {}}], "must_not": [ASKS]}},
    {"bool": {"must": [{"match_all": {}}], "must_not": [EITHER]}},
    {"bool": {"filter": [EITHER, {"range": {"n": {"gte": 50, "lt": 250}}}]}},
    {"bool": {"filter": [EITHER, {"range": {"_time": {"gte": "2026-12-20T10:01:30Z",
                                                      "lt": "2026-12-20T10:03:10Z"}}}]}},
    {"bool": {"should": [{"wildcard": {"eventName": {"value": "*object",
                                                     "case_insensitive": True}}},
                         {"term": {"_long": "eventName"}}], "minimum_should_match": 1}},
    {"bool": {"should": [{"wildcard": {"req.body": {"value": "*2"}}},
                         {"terms": {"_long": ["req.body"]}}], "minimum_should_match": 1}},
    {"bool": {"filter": [EITHER, {"bool": {"should": [
        {"wildcard": {"req.body": {"value": "zz 1*"}}}, {"term": {"_long": "req.body"}}],
        "minimum_should_match": 1}}]}},
    {"bool": {"filter": [{"match_phrase": {"_all": "needle"}}, EITHER]}},
]
SHAPES = [
    {"size": 1000, "track_total_hits": True},
    {"size": 7, "track_total_hits": True, "sort": [{"_time": "desc"}, {"_shard_doc": "desc"}]},
    {"size": 0, "aggs": {"names": {"terms": {"field": "eventName", "size": 5}}}},
]


def _load(engine, name, events, step=64):
    engine.create_index(name)
    for start in range(0, len(events), step):
        engine.ingest(name, events[start:start + step])


@pytest.fixture(scope="module", params=["compact", "reference"])
def engines(request, tmp_path_factory):
    root = str(tmp_path_factory.mktemp("long"))
    options = {"chunk_rows": 64, "scan_workers": 0}
    if request.param == "reference":
        options["reference"] = True
    chunk = open_engine("chunk", root, **options)
    fake = FakeEngine()
    for engine in (chunk, fake):
        _load(engine, INDEX, EVENTS)
    fanned = open_engine("chunk", root, scan_workers=2, scan_min_rows=0, **dict(
        (key, value) for key, value in options.items() if key != "scan_workers"))
    yield chunk, fanned, fake, request.param
    fanned.close()


def _hits(found):
    return sorted(json.dumps(hit["_source"], sort_keys=True) for hit in found["hits"]["hits"])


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
def test_the_answers_are_the_reference_engines(engines, number):
    chunk, fanned, fake, _ = engines
    for shape in SHAPES:
        body = dict(shape, query=QUERIES[number])
        assert not _differences(fake, chunk, body), body
        assert not _differences(fake, fanned, body), body


def test_the_queries_find_what_they_are_meant_to(engines):
    _, _, fake, _ = engines
    found = [fake.search([INDEX], {"query": query, "size": 0, "track_total_hits": True})
             ["hits"]["total"]["value"] for query in QUERIES]
    assert found[1] == 20 and found[3] == 20 and found[4] == 26
    assert found[5] == 6 and found[6] == 1 and found[7] == 0
    # The pattern finds its word in ten of the long values too; the clause on `_long`
    # adds the ten long values without it.
    assert found[2] == 70 and found[0] == 80
    assert found[8] == len(EVENTS) - 20 and found[9] == len(EVENTS) - 80
    assert all(0 < count < len(EVENTS) for at, count in enumerate(found) if at != 7), found


def _rows_read(chunk, monkeypatch, body, index=INDEX):
    """How many rows a search builds to find its matches."""
    read = []
    docs = chunk_search._View.docs

    def counted(self, rows):
        read.append(self.count if rows is None else len(rows))
        return docs(self, rows)

    monkeypatch.setattr(chunk_search._View, "docs", counted)
    found = chunk.search([index], body)
    monkeypatch.undo()
    return found["hits"]["total"]["value"], sum(read)


@pytest.mark.parametrize("number,matched,read_rows", [
    (0, 80, 0),           # a pattern, or long
    (1, 20, 0),           # long alone
    (4, 26, 0),           # long in one of two fields
    (5, 6, 0),            # the parent of a field that is long in six events
    (6, 1, 1),            # the one event that lists its long values itself
    (7, 0, 0),            # a field that is long in no event
    (9, len(EVENTS) - 80, 0),
    (12, 160, 0),         # a pattern on a field that is long in no event
    (14, 2, 0),           # patterns on two fields, each long in some events
])
def test_only_a_row_that_names_its_long_values_is_read(engines, monkeypatch, number, matched,
                                                      read_rows):
    """Which rows hold a long value in a field is read from the leaves of the field.
    A row is built only when it lists its long values itself."""
    chunk, _, fake, formats = engines
    body = {"query": QUERIES[number], "size": 0, "track_total_hits": True}
    want = fake.search([INDEX], body)["hits"]["total"]["value"]
    total, read = _rows_read(chunk, monkeypatch, body)
    assert total == want == matched
    if formats == "compact":
        assert read == read_rows, read


# Events that say, or seem to say, something about their long values in other ways.
ODD = [
    {"detail": LONG},
    {"detail": LONG, "_long": []},                       # its own list wins: none
    {"detail": "short", "_long": ["detail"]},            # claims one it does not hold
    {"detail": "short", "_long": [None]},
    {"detail": "short", "_long": [{"a": 1}]},
    {"detail": "short", "_long": [["detail"]]},
    {"detail": LONG, "_long": [{}]},                     # a list of its own without a leaf
    {"detail": LONG, "_long": {}},                       # not a list: not a claim
    {"detail": "short", "_long": "detail"},              # not a list: not a claim
    {"detail": {"deep": LONG}},                          # below the field
    {"detail": ["short", LONG]},                         # one item of a list
    {"detail.x": LONG},                                  # a dotted key below the field
    {"detail": "\u65e5" * 85},                           # 255 bytes in 85 characters
    {"detail": "\u65e5" * 84},                           # 252 bytes
    {"detail": "x" * 255},
    {"detail": "x" * 254},
    {"other": LONG},
    {"detailed": LONG},                                  # a name that only starts alike
    {"detail": 7, "_long": ["other", "detail.deep"]},
    {"detail": LONG, "other": LONG},                     # two fields at once
]
ODD_NAMES = ["detail", "detail.deep", "detail.x", "other", "detailed", "None", "{'a': 1}",
             "['detail']", "{}", "", "nothing", "mine", "ours"]


def _odd_events():
    out = []
    for number in range(256):
        event = {"eventName": "Name%d" % (number % 3), "n": number,
                 "detail": "plain %d" % (number % 5),
                 "_time": "2026-12-21T09:%02d:%02d.000Z" % (number // 60, number % 60),
                 "_type": "aws:cloudtrail", "_id": "o-%04d" % number,
                 "_file": "logs/odd.json", "_ingest_time": "2026-12-24T08:00:00Z"}
        if number < 64 and number % 3 == 0 and number // 3 < len(ODD):
            event.pop("detail")
            event.update(ODD[number // 3])               # one chunk with every odd event
        elif 64 <= number < 128 and number % 8:
            event["detail"] = LONG + str(number)         # one chunk that is mostly long
        elif 128 <= number < 192 and number % 3:
            event["_long"] = [["mine"], "mine"]          # one where most lists are no column
        elif number >= 192 and number % 3:
            event["_long"] = ["ours"]                    # one where most rows list theirs
        out.append(event)
    return out


@pytest.fixture(scope="module", params=["compact", "reference"])
def odd(request, tmp_path_factory):
    root = str(tmp_path_factory.mktemp("odd"))
    options = {"chunk_rows": 64, "scan_workers": 0}
    if request.param == "reference":
        options["reference"] = True
    chunk = open_engine("chunk", root, **options)
    fake = FakeEngine()
    for engine in (chunk, fake):
        _load(engine, "odd", _odd_events())
    return chunk, fake, request.param


@pytest.mark.parametrize("name", ODD_NAMES)
def test_events_that_list_their_long_values_themselves(odd, name):
    chunk, fake, _ = odd
    wild = {"wildcard": {"detail": {"value": "*plain*"}}}
    queries = [
        {"term": {"_long": name}},
        {"terms": {"_long": [name, "detail"]}},
        {"bool": {"should": [wild, {"term": {"_long": name}}], "minimum_should_match": 1}},
        {"bool": {"must": [{"match_all": {}}], "must_not": [{"term": {"_long": name}}]}},
        {"bool": {"filter": [{"range": {"n": {"lt": 100}}},
                             {"bool": {"should": [wild, {"terms": {"_long": [name]}}],
                                       "minimum_should_match": 1}}]}},
        # Rows that hold one, the other, both and neither.
        {"bool": {"should": [{"term": {"_long": name}}, {"term": {"_long": "other"}}],
                  "minimum_should_match": 2}},
        {"bool": {"filter": [{"term": {"_long": "detail"}}],
                  "must_not": [{"term": {"_long": name}}, {"term": {"_long": "other"}}]}},
        # More names than are settled by leaf.
        {"terms": {"_long": [name, "other", "detailed", "detail.x", "detail.deep"]}},
        # Forms that are left as they are written.
        {"bool": {"should": [{"term": {"_long": {"value": name}}}, {"term": {"_long": "other"}}],
                  "minimum_should_match": 1}},
    ]
    for query in queries:
        for shape in SHAPES:
            body = dict(shape, query=query)
            want, got = fake.search(["odd"], body), chunk.search(["odd"], body)
            assert got["hits"]["total"] == want["hits"]["total"], body
            assert got.get("aggregations") == want.get("aggregations"), body
            if "sort" in body:
                assert [hit["_source"] for hit in got["hits"]["hits"]] == \
                    [hit["_source"] for hit in want["hits"]["hits"]], body
            elif body["size"]:
                assert _hits(got) == _hits(want), body


def test_what_the_odd_events_are_meant_to_show(odd):
    _, fake, _ = odd

    def count(name):
        return fake.search(["odd"], {"query": {"term": {"_long": name}}, "size": 0,
                                     "track_total_hits": True})["hits"]["total"]["value"]
    # 56 in the chunk that is mostly long; then the plain one, the claim, the three
    # below the field or in a list, the two of 255 bytes, the one whose `_long` is no
    # list and the one with two long fields; not the ones whose own list says nothing.
    assert count("detail") == 56 + 9
    assert count("detail.deep") == 2 and count("detail.x") == 1
    assert count("other") == 3 and count("detailed") == 1
    assert count("None") == 1 and count("{'a': 1}") == 1 and count("['detail']") == 1
    assert count("{}") == 1 and count("") == 0 and count("nothing") == 0
    assert count("mine") == 43 and count("ours") == 42


def test_the_rows_that_are_read_among_odd_events(odd, monkeypatch):
    chunk, fake, formats = odd
    body = {"query": {"term": {"_long": "detail"}}, "size": 0, "track_total_hits": True}
    total, read = _rows_read(chunk, monkeypatch, body, "odd")
    assert total == 65
    if formats == "compact":
        # The chunk with the odd events: the rows it keeps whole and the three whose
        # `_long` is a list with something but scalars in it, so at least those and
        # at most the odd events. The chunk that is mostly long: none. The third chunk
        # holds no long value in the field: none.
        assert 3 <= read <= len(ODD), read
    # The rows of the fourth chunk list their long values themselves, and are not
    # read either: the list is a column like any other.
    body = {"query": {"term": {"_long": "ours"}}, "size": 0, "track_total_hits": True}
    total, read = _rows_read(chunk, monkeypatch, body, "odd")
    assert total == 42
    if formats == "compact":
        assert read == 0, read
    # In the third chunk most rows have a list that is not one of scalars. Nothing is
    # gained by asking the columns first, so that chunk is read whole, as it was.
    body = {"query": {"term": {"_long": "mine"}}, "size": 0, "track_total_hits": True}
    total, read = _rows_read(chunk, monkeypatch, body, "odd")
    assert total == 43
    if formats == "compact":
        assert read == 64, read


def test_names_that_no_leaf_tells():
    odd_name = chunk_search._odd_long
    for name in ("", "None", "{'a': 1}", "[1]", "a\x00b"):
        assert odd_name(name), name
    for name in ("detail", "req.body", "none", "N", "a{b", "_long"):
        assert not odd_name(name), name


def test_the_fields_of_a_chunk():
    from trailgrep.engine.chunk import codec
    rows = [{"a": "x%d" % number, "b": {"c": number, "d": [number, number + 1]}, "e.f": True}
            for number in range(40)]
    rows.append({"g": {"h": 1}})                         # one of a kind: kept whole
    chunk = codec.decode_chunk(codec.encode_chunk(rows))
    assert chunk.loose_rows() == [40]
    fields = chunk.fields()
    assert sorted(fields) == ["a", "b.c", "b.d", "e.f"]
    for path in fields:
        assert all(chunk.leaves(path)[:40]), path
    # A field of a row that is kept whole is not listed, and is still read.
    assert chunk.leaves("g.h")[40] == [1]


def test_what_is_under_a_top_level_key():
    """Read without building the rows; an empty list has no leaf and is still a list."""
    from trailgrep.engine.chunk import codec
    rows = []
    for number in range(150):
        row = {"a": "x%d" % number}
        kind = number % 6
        if kind == 1:
            row["k"] = []
        elif kind == 2:
            row["k"] = {}
        elif kind == 3:
            row["k"] = ["v%d" % number, None, 7]
        elif kind == 4:
            row["k"] = [["n%d" % number]]
        elif kind == 5:
            row["k"] = "s%d" % number
        rows.append(row)
    rows.append({"k": [], "one": {"of": "a kind"}})      # kept whole: in none of the three
    chunk = codec.decode_chunk(codec.encode_chunk(rows))
    assert chunk.loose_rows() == [150]
    lists, nested, other = chunk.top_values("k")
    assert sorted(lists) == [number for number in range(150) if number % 6 in (1, 3)]
    assert lists[1] == [] and lists[3] == ["v3", None, 7]
    for number, items in lists.items():
        assert chunk.row(number)["k"] == items
    assert sorted(nested) == [number for number in range(150) if number % 6 == 4]
    assert sorted(other) == [number for number in range(150) if number % 6 in (2, 5)]
    assert chunk.top_values("missing") == ({}, [], [])
    assert chunk.top_values("of") == ({}, [], [])        # not a top-level key
    everyone = chunk.top_values("a")
    assert everyone[0] == {} and everyone[1] == [] and sorted(everyone[2]) == list(range(150))


def _matched(out):
    meta = out.meta if isinstance(out.meta, dict) else vars(out.meta)
    return meta.get("matched")


@pytest.mark.parametrize("text", [
    "_index=long detail=*needle*",
    "_index=long detail=*NEEDLE",
    "_index=long detail=*pin*",
    "_index=long eventName=*object | stats count() as events by eventName",
    "_index=long req.body=*long* | stats count() as events",
    "_index=long NOT detail=*needle* | stats count() as events",
])
def test_a_query_with_a_pattern_on_a_field(engines, text):
    chunk, fanned, fake, _ = engines
    want = execute(parse(text), fake, None, None, limit=1000, max_scan=10 ** 9)
    for engine in (chunk, fanned):
        got = execute(parse(text), engine, None, None, limit=1000, max_scan=10 ** 9)
        assert got.rows == want.rows
        assert sorted(event["_id"] for event in got.events or []) == \
            sorted(event["_id"] for event in want.events or [])
        assert _matched(got) == _matched(want)


def test_what_a_clause_asks_long_for():
    of = chunk_search._long_of
    assert of("term", {"_long": "detail"}) == ["detail"]
    assert of("terms", {"_long": ["a", "b.c"]}) == ["a", "b.c"]
    assert of("term", {"_long": {"value": "detail"}}) is None       # left as it is
    assert of("term", {"_long": 7}) is None
    assert of("terms", {"_long": []}) is None
    assert of("terms", {"_long": ["a", 7]}) is None
    assert of("terms", {"_long": "a"}) is None
    assert of("term", {"detail": "x"}) is None
    assert of("wildcard", {"_long": "det*"}) is None
    assert of("match_phrase", {"_long": "detail"}) is None
    found = []
    chunk_search._long_asked({"bool": {"filter": [EITHER, {"bool": {"must_not": {
        "terms": {"_long": ["req.body", "detail"]}}}}], "minimum_should_match": 1}}, found)
    assert found == ["detail", "req.body"]
    found = []
    chunk_search._long_asked({"bool": {"filter": [WILD, {"match_all": {}}]}}, found)
    assert found == []


def test_the_query_with_the_clause_settled():
    settled = chunk_search._long_settled
    nothing, anything = chunk_search._NOTHING, chunk_search._ANYTHING
    none = frozenset()
    assert settled(ASKS, none) == nothing
    assert settled(ASKS, frozenset(["other"])) == nothing
    assert settled(ASKS, frozenset(["detail", "other"])) == anything
    assert settled(WILD, frozenset(["detail"])) is WILD
    assert settled(EITHER, none) == {
        "bool": {"should": [WILD, nothing], "minimum_should_match": 1}}
    assert settled(EITHER, frozenset(["detail"])) == {
        "bool": {"should": [WILD, anything], "minimum_should_match": 1}}
    both = {"terms": {"_long": ["detail", "req.body"]}}
    assert settled(both, frozenset(["req.body"])) == anything      # one of the two is enough
    assert settled(both, frozenset(["req"])) == nothing
    nested = {"bool": {"filter": [EITHER, {"range": {"n": {"gte": 1}}}],
                       "must_not": {"term": {"_long": "req"}}}}
    assert settled(nested, frozenset(["req"])) == {
        "bool": {"filter": [{"bool": {"should": [WILD, nothing], "minimum_should_match": 1}},
                            {"range": {"n": {"gte": 1}}}],
                 "must_not": anything}}
    assert EITHER == {"bool": {"should": [WILD, ASKS], "minimum_should_match": 1}}   # untouched
    # A form that is not a plain name is left as it is written.
    other = {"term": {"_long": {"value": "detail"}}}
    assert settled(other, frozenset(["detail"])) is other
    # The clauses that stand in are false and true for every event, on both engines.
    fake = FakeEngine()
    _load(fake, INDEX, EVENTS[:10])
    for query, events in ((nothing, 0), (anything, 10)):
        assert fake.search([INDEX], {"query": query, "size": 0, "track_total_hits": True}
                           )["hits"]["total"]["value"] == events
