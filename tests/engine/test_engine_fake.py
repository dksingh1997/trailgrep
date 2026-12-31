"""FakeEngine: the in-memory stand-in for Quickwit 0.9.3 used by the query tests.

It must answer exactly the DSL the query layer emits, in the response shapes the real
engine uses, and refuse everything else with `EngineError`.
"""

import inspect

import pytest

from trailgrep.core.flatten import all_values
from trailgrep.engine import PROFILES, Engine, EngineError, QuickwitEngine
from trailgrep.engine.fake import FakeEngine

LONG = "q" * 300

EVENTS = [
    {"_id": "a1", "_time": "2026-12-20T10:00:01.000Z", "_type": "aws:cloudtrail", "_file": "f1",
     "eventName": "CreateAccessKey", "sourceIPAddress": "198.51.100.4", "status": 200,
     "latency": 1.5, "readOnly": False, "userIdentity": {"userName": "Alice"},
     "tags": ["prod east", "pci"], "bytes": 10},
    {"_id": "a2", "_time": "2026-12-20T10:00:02.500Z", "_type": "okta:system", "_file": "f1",
     "eventName": "GetObject", "sourceIPAddress": "198.51.100.77", "status": 404,
     "latency": 2.0, "readOnly": True, "userIdentity": {"userName": "bob"},
     "tags": ["east", "prod"], "bytes": 30},
    {"_id": "a3", "_time": "2026-12-20T10:00:02.500Z", "_type": "aws:cloudtrail", "_file": "f2",
     "eventName": "GetObject", "sourceIPAddress": "203.0.113.9", "status": "200",
     "userIdentity": {"userName": "alice"}, "blob": "head %s tail" % LONG, "bytes": 20},
    {"_id": "a4", "_time": "2026-12-20T11:30:00.000Z", "_type": "aws:cloudtrail", "_file": "f2",
     "eventName": "DeleteObject", "sourceIPAddress": "10.0.4.17", "status": 500,
     "userIdentity": {"userName": "carol"}, "whole": LONG},
]


@pytest.fixture()
def engine():
    fake = FakeEngine()
    fake.add("main", EVENTS)
    return fake


def ids(engine, query, start=None, end=None, indexes=("main",)):
    response = engine.search(list(indexes), {"query": query, "size": 100}, start, end)
    return sorted(hit["_source"]["_id"] for hit in response["hits"]["hits"])


def aggregate(engine, aggs, query=None):
    body = {"size": 0, "aggs": aggs}
    if query is not None:
        body["query"] = query
    return engine.search(["main"], body)["aggregations"]


# --------------------------------------------------------------------------- protocol, writing


def test_it_is_an_engine_with_the_write_side_of_quickwit_engine():
    fake = FakeEngine()
    for name in ("search", "list_indexes"):  # the Engine protocol
        assert callable(getattr(Engine, name)) and callable(getattr(fake, name))
    for name in ("ingest", "create_index", "index_exists", "delete_index", "health"):
        real = inspect.signature(getattr(QuickwitEngine, name))
        mine = inspect.signature(getattr(FakeEngine, name))
        assert list(mine.parameters) == list(real.parameters), name
        assert [p.default for p in mine.parameters.values()] \
            == [p.default for p in real.parameters.values()], name
    assert fake.health() is True
    assert fake.list_indexes() == [] and fake.index_exists("main") is False
    fake.create_index("main", commit_timeout_secs=5, retention_days=30)
    fake.create_index("main")  # exist_ok
    with pytest.raises(EngineError):
        fake.create_index("main", exist_ok=False)
    assert fake.index_exists("main") and fake.list_indexes() == ["main"]
    good = {"_time": "2026-12-20T10:00:01Z", "_id": "x1", "a": 1}
    assert fake.ingest("main", [good, {"_id": "x2"}, {"_time": "yesterday"}], commit="force") \
        == {"ingested": 1, "rejected": 2}
    assert fake.ingest("other", iter([good, good])) == {"ingested": 2, "rejected": 0}
    assert fake.list_indexes() == ["main", "other"]
    assert fake.events("main") == [good]
    with pytest.raises(EngineError):
        fake.ingest("main", [good], commit="sometimes")
    fake.delete_index("other")
    fake.delete_index("other")  # missing_ok
    with pytest.raises(EngineError) as raised:
        fake.delete_index("other", missing_ok=False)
    assert raised.value.status == 404
    assert fake.list_indexes() == ["main"]
    assert fake.add("main", [good]) == 1
    with pytest.raises(EngineError):
        fake.add("main", [{"_id": "no time"}])
    for bad in ("", "Main", "1abc", "a_b", "trailgrep main", None):
        for call in (fake.create_index, fake.index_exists, fake.delete_index):
            with pytest.raises(EngineError):
                call(bad)
        with pytest.raises(EngineError):
            fake.ingest(bad, [good])


def test_search_errors_and_recorded_calls(engine):
    with pytest.raises(EngineError) as raised:
        engine.search(["nope"], {"query": {"match_all": {}}})
    assert raised.value.status == 404
    with pytest.raises(EngineError):
        engine.search([], {"query": {"match_all": {}}})
    with pytest.raises(EngineError):
        engine.search(["Bad Name"], {"query": {"match_all": {}}})
    body = {"query": {"match_all": {}}, "size": 1}
    engine.search(["main"], body, 5, 9)
    assert engine.calls[-1] == (["main"], body, 5, 9)
    assert body == {"query": {"match_all": {}}, "size": 1}  # the caller's body is not changed


def test_response_shape_and_size(engine):
    response = engine.search(["main"], {"query": {"match_all": {}}})
    assert response["hits"]["total"] == {"value": 4, "relation": "eq"}
    assert response["timed_out"] is False and "aggregations" not in response
    hit = response["hits"]["hits"][0]
    assert hit["_index"] == "trailgrep-main" and "sort" not in hit
    assert "_all" not in hit["_source"] and hit["_source"]["_id"] in ("a1", "a2", "a3", "a4")
    assert engine.search(["main"], {"size": 0})["hits"] == {
        "total": {"value": 4, "relation": "eq"}, "max_score": None, "hits": []}
    assert len(engine.search(["main"], {"size": 3})["hits"]["hits"]) == 3
    many = FakeEngine()
    many.add("big", ({"_time": "2026-12-20T10:00:00Z", "_id": "n%d" % n} for n in range(25)))
    assert len(many.search(["big"], {})["hits"]["hits"]) == 10  # the default size
    assert len(many.search(["big"], {"size": 10000})["hits"]["hits"]) == 25
    for bad in (10001, -1, "5", True, 2.5):
        with pytest.raises(EngineError):
            many.search(["big"], {"size": bad})


def test_time_range_and_several_indexes(engine):
    engine.add("second", [{"_id": "b1", "_time": "2026-12-20T10:00:03Z", "eventName": "GetObject"}])
    everything = {"match_all": {}}
    assert ids(engine, everything, 1797760800, 1797764400) == ["a1", "a2", "a3"]  # 10:00 to 11:00
    assert ids(engine, everything, 1797760802, None) == ["a2", "a3", "a4"]
    assert ids(engine, everything, None, 1797760802) == ["a1"]                     # end is exclusive
    assert ids(engine, {"match_phrase": {"eventName": "getobject"}}, indexes=("main", "second")) \
        == ["a2", "a3", "b1"]
    hits = engine.search(["second", "main"], {"query": everything, "size": 100})["hits"]["hits"]
    assert sorted(set(hit["_index"] for hit in hits)) == ["trailgrep-main", "trailgrep-second"]


# --------------------------------------------------------------------------- queries


def test_match_phrase_uses_the_default_tokenizer(engine):
    def phrase(field, text):
        return ids(engine, {"match_phrase": {field: text}})

    assert phrase("eventName", "CREATEACCESSKEY") == ["a1"]
    assert phrase("eventName", "Create") == []                   # no camel-case splitting
    assert phrase("sourceIPAddress", "198.51.100") == ["a1", "a2"]
    assert phrase("sourceIPAddress", "51 198") == []             # order matters
    assert phrase("sourceIPAddress", "100-4") == ["a1"]          # punctuation is not indexed
    assert phrase("userIdentity.userName", "alice") == ["a1", "a3"]
    assert phrase("tags", "prod east") == ["a1"]                 # never across two array values
    assert phrase("tags", "east") == ["a1", "a2"]
    assert ids(engine, {"match_phrase": {"tags": {"query": "pci"}}}) == ["a1"]
    assert phrase("_type", "aws:cloudtrail") == ["a1", "a3", "a4"]
    assert phrase("_type", "aws") == []                          # raw: the whole value only
    assert phrase("_id", "a2") == ["a2"] and phrase("_file", "f2") == ["a3", "a4"]
    for bad in ({"_time": "2026"}, {"eventName": 5}, {"eventName": {"query": "x", "slop": 1}},
                {"eventName": "a", "status": "b"}):
        with pytest.raises(EngineError):
            ids(engine, {"match_phrase": bad})


def test_all_field_is_built_when_missing_and_used_when_given(engine):
    assert ids(engine, {"match_phrase": {"_all": "alice"}}) == ["a1", "a3"]
    assert ids(engine, {"match_phrase": {"_all": "198.51.100.77"}}) == ["a2"]
    assert ids(engine, {"match_phrase": {"_all": "404"}}) == ["a2"]      # numbers are text in _all
    assert ids(engine, {"match_phrase": {"_all": "okta:system"}}) == ["a2"]
    assert ids(engine, {"match_phrase": {"_all": "alice getobject"}}) == []  # separate entries
    given = FakeEngine()
    event = {"_id": "g1", "_time": "2026-12-20T10:00:00Z", "eventName": "GetObject",
             "_all": ["only this text"]}
    given.add("main", [event, {"_id": "g2", "_time": "2026-12-20T10:00:00Z", "_all": "one string"}])
    assert ids(given, {"match_phrase": {"_all": "this text"}}) == ["g1"]
    assert ids(given, {"match_phrase": {"_all": "getobject"}}) == []
    assert ids(given, {"match_phrase": {"_all": "one string"}}) == ["g2"]
    assert given.events("main")[0] == {"_id": "g1", "_time": "2026-12-20T10:00:00Z",
                                       "eventName": "GetObject"}
    assert all_values(EVENTS[0])  # the helper the fake uses for events without `_all`


def test_numbers_and_booleans_are_typed_values_without_tokens(engine):
    def phrase(field, text):
        return ids(engine, {"match_phrase": {field: text}})

    assert phrase("status", "200") == ["a1", "a3"]     # the number 200 and the string "200"
    assert phrase("status", "404") == ["a2"]
    assert phrase("status", "20") == []
    assert phrase("latency", "1.5") == ["a1"]
    assert phrase("latency", "2.0") == ["a2"] and phrase("latency", "2") == ["a2"]  # one number
    assert phrase("status", "200.0") == ["a1"]            # the integer 200, not the string "200"
    assert phrase("latency", "1") == [] and phrase("latency", "5") == []        # no tokens
    assert phrase("readOnly", "true") == ["a2"] and phrase("readOnly", "false") == ["a1"]
    assert phrase("readOnly", "TRUE") == []
    assert ids(engine, {"wildcard": {"status": {"value": "*"}}}) == ["a3"]      # text only
    assert ids(engine, {"wildcard": {"readOnly": {"value": "t*"}}}) == []
    assert ids(engine, {"term": {"status": 404}}) == ["a2"]


def test_long_tokens_and_long_values(engine):
    def phrase(field, text):
        return ids(engine, {"match_phrase": {field: text}})

    assert phrase("blob", "head") == ["a3"] and phrase("blob", "tail") == ["a3"]
    assert phrase("blob", LONG) == []                  # a token of 255 bytes or more is not indexed
    assert phrase("blob", "head tail") == []           # and it leaves a gap in the positions
    assert phrase("blob", "head %s tail" % LONG) == []
    assert ids(engine, {"wildcard": {"blob": {"value": "q*"}}}) == []
    assert ids(engine, {"exists": {"field": "blob"}}) == []    # over 255 bytes: no value column
    assert ids(engine, {"exists": {"field": "whole"}}) == []
    assert ids(engine, {"range": {"whole": {"gte": "q"}}}) == []
    assert aggregate(engine, {"t": {"terms": {"field": "whole"}}})["t"]["buckets"] == []
    with pytest.raises(EngineError) as raised:         # issue 7136: the real engine panics
        ids(engine, {"range": {"whole": {"gte": "q" * 255}}})
    assert raised.value.status == 500
    assert ids(engine, {"range": {"whole": {"gte": "q" * 254}}}) == []
    edge = FakeEngine()
    edge.add("main", [{"_id": "k254", "_time": "2026-12-20T10:00:00Z", "v": "k" * 254},
                      {"_id": "k255", "_time": "2026-12-20T10:00:00Z", "v": "k" * 255},
                      {"_id": "deep", "_time": "2026-12-20T10:00:00Z", "o": {"a": "w " * 200}}])
    assert ids(edge, {"match_phrase": {"v": "k" * 254}}) == ["k254"]
    assert ids(edge, {"match_phrase": {"v": "k" * 255}}) == []     # measured: 255 bytes is too long
    assert ids(edge, {"exists": {"field": "v"}}) == ["k254"]
    assert ids(edge, {"range": {"v": {"gte": "k"}}}) == ["k254"]
    assert ids(edge, {"exists": {"field": "o"}}) == [] and ids(edge, {"match_phrase": {"o.a": "w w"}}) == ["deep"]
    # `_long` names the fields (and their parents) that hold a string of 255 bytes or more.
    assert ids(edge, {"term": {"_long": "v"}}) == ["k255"]
    assert ids(edge, {"terms": {"_long": ["o", "o.a"]}}) == ["deep"]
    assert ids(edge, {"term": {"_long": "o.a"}}) == ["deep"] and ids(edge, {"term": {"_long": "x"}}) == []
    given = FakeEngine()
    given.add("main", [{"_id": "g", "_time": "2026-12-20T10:00:00Z", "v": "short", "_long": ["said.so"]}])
    assert ids(given, {"term": {"_long": "said.so"}}) == ["g"]     # as ingest wrote it
    old = FakeEngine()
    old.create_index("main")
    old.set_caps("main", old.index_caps("main")._replace(long_paths=False))
    old.add("main", [{"_id": "k255", "_time": "2026-12-20T10:00:00Z", "v": "k" * 255}])
    assert old.index_caps("main").long_paths is False
    with pytest.raises(EngineError):                               # no such field in an older index
        ids(old, {"term": {"_long": "v"}})
    with pytest.raises(EngineError):
        old.set_caps("main", PROFILES["full"])                     # only for an empty index


def test_term_terms_and_wildcard(engine):
    assert ids(engine, {"term": {"_type": "okta:system"}}) == ["a2"]
    assert ids(engine, {"term": {"_type": {"value": "OKTA:system"}}}) == []
    assert ids(engine, {"term": {"_type": {"value": "OKTA:system", "case_insensitive": True}}}) == ["a2"]
    assert ids(engine, {"term": {"_id": "a3"}}) == ["a3"]
    assert ids(engine, {"term": {"_file": {"value": "f1"}}}) == ["a1", "a2"]
    assert ids(engine, {"term": {"eventName": "getobject"}}) == ["a2", "a3"]   # an indexed token
    assert ids(engine, {"term": {"eventName": "GetObject"}}) == []             # terms are not analysed
    assert ids(engine, {"terms": {"_type": ["okta:system", "nope"]}}) == ["a2"]
    assert ids(engine, {"terms": {"userIdentity.userName": ["bob", "carol"]}}) == ["a2", "a4"]
    assert ids(engine, {"terms": {"_id": []}}) == []

    def wildcard(field, pattern, insensitive=None):
        spec = {"value": pattern}
        if insensitive is not None:
            spec["case_insensitive"] = insensitive
        return ids(engine, {"wildcard": {field: spec}})

    assert wildcard("eventName", "get*") == ["a2", "a3"]
    assert wildcard("eventName", "Get*") == []                  # tokens are lower case
    assert wildcard("eventName", "Get*", True) == ["a2", "a3"]
    assert wildcard("eventName", "*object", True) == ["a2", "a3", "a4"]
    assert wildcard("eventName", "?etobject") == ["a2", "a3"]
    assert wildcard("sourceIPAddress", "198.51*") == []         # one token at a time
    assert wildcard("sourceIPAddress", "1?8") == ["a1", "a2"]
    assert wildcard("tags", "*") == ["a1", "a2"]
    assert wildcard("_type", "aws:*") == ["a1", "a3", "a4"]     # raw: the whole value
    assert wildcard("_type", "*CLOUD*", True) == ["a1", "a3", "a4"]
    assert ids(engine, {"wildcard": {"_type": "okta*"}}) == ["a2"]
    for bad in ({"term": {"_time": "x"}}, {"term": {"_type": True}}, {"terms": {"_type": "x"}},
                {"term": {"_type": {"value": "x", "boost": 2}}}, {"wildcard": {"_time": "2026*"}},
                {"wildcard": {"eventName": {"value": 5}}}, {"term": {"_type": {"case_insensitive": True}}}):
        with pytest.raises(EngineError):
            ids(engine, bad)


def test_exists_and_range(engine):
    assert ids(engine, {"exists": {"field": "latency"}}) == ["a1", "a2"]
    assert ids(engine, {"exists": {"field": "readOnly"}}) == ["a1", "a2"]
    assert ids(engine, {"exists": {"field": "userIdentity.userName"}}) == ["a1", "a2", "a3", "a4"]
    assert ids(engine, {"exists": {"field": "userIdentity"}}) == ["a1", "a2", "a3", "a4"]  # a leaf below
    assert ids(engine, {"exists": {"field": "userIdent"}}) == []        # whole path segments only
    assert ids(engine, {"exists": {"field": "_type"}}) == ["a1", "a2", "a3", "a4"]
    assert ids(engine, {"exists": {"field": "_time"}}) == ["a1", "a2", "a3", "a4"]
    assert ids(engine, {"exists": {"field": "nope"}}) == []

    def within(field, **bounds):
        return ids(engine, {"range": {field: bounds}})

    assert within("status", gte=200, lt=500) == ["a1", "a2"]            # numbers only
    assert within("status", gt=200) == ["a2", "a4"]
    assert within("status", gte="200", lte="200") == ["a1", "a3"]       # also the number 200
    assert within("status", gte="2", lt="3") == ["a3"]                  # "200" as text; 2 <= n < 3
    assert within("latency", gte=1.5, lte=1.5) == ["a1"]
    assert within("sourceIPAddress", gte="198.51.100.", lt="198.51.100/") == ["a1", "a2"]
    assert within("userIdentity.userName", gte="b") == ["a2", "a4"]     # case-sensitive order
    assert within("userIdentity.userName", lt="b") == ["a1", "a3"]
    assert within("tags", gte="pci", lte="pci") == ["a1"]
    assert within("readOnly", gte="false") == [] and within("readOnly", gte=0) == []
    assert within("_type", gte="okta", lt="oktb") == ["a2"]
    assert within("_time", gte="2026-12-20T10:00:02Z", lt="2026-12-20T10:00:03Z") == ["a2", "a3"]
    assert within("_time", gt="2026-12-20T10:00:02.500Z") == ["a4"]
    assert within("_time", lte="2026-12-20T10:00:01Z") == ["a1"]
    for bad in ({"exists": {"field": "_all"}}, {"exists": {"field": "_id"}}, {"exists": {"field": ""}},
                {"exists": {"name": "status"}}, {"range": {"_all": {"gte": "a"}}},
                {"range": {"_file": {"gte": "a"}}}, {"range": {"status": {}}},
                {"range": {"status": {"gte": 1, "lt": "9"}}}, {"range": {"status": {"from": 1}}},
                {"range": {"status": {"gte": True}}}, {"range": {"_time": {"gte": 1797760800}}},
                {"range": {"_time": {"gte": "yesterday"}}}, {"range": {"_type": {"gte": 5}}}):
        with pytest.raises(EngineError):
            ids(engine, bad)


def test_bool_and_match_all(engine):
    get = {"match_phrase": {"eventName": "getobject"}}
    trail = {"term": {"_type": "aws:cloudtrail"}}
    alice = {"match_phrase": {"userIdentity.userName": "alice"}}
    everything = {"match_all": {}}
    assert ids(engine, everything) == ["a1", "a2", "a3", "a4"]
    assert ids(engine, {"bool": {"filter": [get, trail]}}) == ["a3"]
    assert ids(engine, {"bool": {"must": get, "filter": trail}}) == ["a3"]      # one clause, no list
    assert ids(engine, {"bool": {"should": [get, alice]}}) == ["a1", "a2", "a3"]
    assert ids(engine, {"bool": {"should": [get, alice], "minimum_should_match": 2}}) == ["a3"]
    assert ids(engine, {"bool": {"filter": [trail], "should": [get]}}) == ["a1", "a3", "a4"]
    assert ids(engine, {"bool": {"filter": [trail], "should": [get, alice],
                                 "minimum_should_match": 1}}) == ["a1", "a3"]
    assert ids(engine, {"bool": {"must": [everything], "must_not": [get]}}) == ["a1", "a4"]
    assert ids(engine, {"bool": {"filter": [trail], "must_not": [get, alice]}}) == ["a4"]
    assert ids(engine, {"bool": {"must": [everything], "must_not": [everything]}}) == []
    assert ids(engine, {"bool": {}}) == ["a1", "a2", "a3", "a4"]
    for bad in ({"bool": {"must_not": [get]}},          # a pure negative: we never send it
                {"bool": {"filter": [get], "boost": 2}}, {"bool": {"should": [get], "minimum_should_match": "1"}},
                {"bool": {"filter": "eventName:get"}}, {"match_all": {"boost": 1}}, {"bool": []}):
        with pytest.raises(EngineError):
            ids(engine, bad)


def test_everything_else_is_refused(engine):
    for query in ({"match": {"eventName": "getobject"}}, {"query_string": {"query": "getobject"}},
                  {"prefix": {"eventName": "get"}}, {"regexp": {"eventName": "get.*"}},
                  {"match_phrase_prefix": {"eventName": "get"}}, {"ids": {"values": ["a1"]}},
                  {"term": {"_id": "a1"}, "match_all": {}}, {}, "eventName:getobject"):
        with pytest.raises(EngineError) as raised:
            engine.search(["main"], {"query": query, "size": 5})
        assert raised.value.status == 400
    for body in ({"from": 5}, {"_source": ["_id"]}, {"sort": [{"bytes": "asc"}]}, {"sort": ["_time", "_id"]},
                 {"search_after": [1]}, {"sort": ["_time"], "search_after": ["x"]},
                 {"sort": ["_time"], "search_after": [1, 2]}, {"aggs": {}, "aggregations": {}},
                 {"track_total_hits": 100}, {"sort": [{"_time": {"order": "up"}}]}, ["size", 5]):
        with pytest.raises(EngineError):
            engine.search(["main"], body)


# --------------------------------------------------------------------------- sort, paging


def test_sort_on_time_and_search_after(engine):
    def page(order, size, after=None):
        body = {"query": {"match_all": {}}, "size": size, "sort": [{"_time": {"order": order}}]}
        if after is not None:
            body["search_after"] = after
        hits = engine.search(["main"], body)["hits"]["hits"]
        return [hit["_source"]["_id"] for hit in hits], [hit["sort"] for hit in hits]

    newest, sorts = page("desc", 10)
    assert newest[0] == "a4" and newest[-1] == "a1" and sorted(newest[1:3]) == ["a2", "a3"]
    assert sorts[0] == [1797766200000] and sorts[1] == sorts[2] == [1797760802500]   # milliseconds
    assert all(type(value[0]) is int for value in sorts)
    oldest, _ = page("asc", 10)
    assert oldest[0] == "a1" and oldest[-1] == "a4"
    first, sorts = page("desc", 1)
    assert first == ["a4"]
    rest, _ = page("desc", 10, sorts[0])
    assert sorted(rest) == ["a1", "a2", "a3"]
    # Hits that share the sort value of `search_after` are not returned again: a caller
    # that pages one hit at a time through a tie loses a3 or a2, so it must cut pages at
    # a change of sort value (the executor does).
    two, sorts = page("desc", 2)
    after_tie, _ = page("desc", 10, sorts[-1])
    assert after_tie == ["a1"]
    forward, _ = page("asc", 10, [1797760801000])
    assert sorted(forward) == ["a2", "a3", "a4"]
    for sort in ("_time", ["_time"], {"_time": "desc"}, [{"_time": {"order": "asc"}}], [{"_time": {}}]):
        assert len(engine.search(["main"], {"sort": sort})["hits"]["hits"]) == 4


def test_shard_doc_breaks_ties_for_search_after(engine):
    engine.add("second", [{"_id": "b1", "_time": "2026-12-20T10:00:02.500Z"},
                          {"_id": "b2", "_time": "2026-12-20T10:00:02.500Z"}])
    seen, after, pages = [], None, 0
    while True:
        body = {"query": {"match_all": {}}, "size": 2,
                "sort": [{"_time": {"order": "desc"}}, {"_shard_doc": {"order": "desc"}}]}
        if after is not None:
            body["search_after"] = after
        hits = engine.search(["main", "second"], body)["hits"]["hits"]
        if not hits:
            break
        pages += 1
        for hit in hits:
            assert len(hit["sort"]) == 2 and type(hit["sort"][0]) is int and ":" in hit["sort"][1]
        seen.extend(hit["_source"]["_id"] for hit in hits)
        after = hits[-1]["sort"]
    assert sorted(seen) == ["a1", "a2", "a3", "a4", "b1", "b2"] and len(seen) == 6 and pages == 3
    assert seen[0] == "a4" and seen[-1] == "a1"                    # four events share 10:00:02.500
    oldest = engine.search(["main"], {"size": 10, "sort": [{"_time": "asc"}, {"_doc": "asc"}]})
    assert [hit["_source"]["_id"] for hit in oldest["hits"]["hits"]] == ["a1", "a2", "a3", "a4"]
    for bad in ({"sort": [{"_time": "desc"}, {"_id": "desc"}]}, {"sort": [{"_shard_doc": "desc"}]},
                {"sort": [{"_time": "desc"}, {"_shard_doc": "desc"}], "search_after": [1]},
                {"sort": [{"_time": "desc"}, {"_shard_doc": "desc"}], "search_after": [1, "nonsense"]},
                {"sort": [{"_time": "desc"}], "search_after": [1, "main:00000001"]}):
        with pytest.raises(EngineError):
            engine.search(["main"], bad)


def test_timestamp_strings_are_dates_not_text():
    fake = FakeEngine()
    stamp = "2026-12-20T10:00:00Z"
    fake.add("main", [{"_id": "d1", "_time": stamp, "when": stamp},
                      {"_id": "d2", "_time": stamp, "when": "2026-12-20T10:00:00.5Z"},
                      {"_id": "d3", "_time": stamp, "when": "about 2026-12-20"}])
    assert ids(fake, {"match_phrase": {"when": stamp}}) == ["d1", "d2"]        # to the second
    assert ids(fake, {"match_phrase": {"when": "2026"}}) == ["d3"]             # no tokens in a date
    assert ids(fake, {"wildcard": {"when": {"value": "20*"}}}) == ["d3"]
    assert ids(fake, {"match_phrase": {"_all": "2026"}}) == ["d1", "d2", "d3"]  # `_all` is text
    assert ids(fake, {"range": {"when": {"gte": stamp, "lte": stamp}}}) == ["d1"]   # columns keep text
    assert ids(fake, {"exists": {"field": "when"}}) == ["d1", "d2", "d3"]
    buckets = fake.search(["main"], {"size": 0, "aggs": {"x": {"terms": {"field": "when"}}}})
    assert len(buckets["aggregations"]["x"]["buckets"]) == 3


def test_integer_columns_read_fractional_bounds_like_quickwit(engine):
    def within(field, **bounds):
        return ids(engine, {"range": {field: bounds}})

    assert within("bytes", gt=10.5) == ["a2", "a3"] and within("bytes", gte=10.5, lte=20.5) == ["a3"]
    engine.integer_columns = True
    try:
        assert within("bytes", gt=10.5) == ["a1", "a2", "a3"]          # keeps the row at 10
        assert within("bytes", gte=10.5, lte=20.5) == ["a1", "a3"]
        assert within("bytes", lt=20.5) == ["a1", "a3"] and within("bytes", gt="10.5") == ["a1", "a2", "a3"]
        assert within("bytes", gt=10) == ["a2", "a3"]                  # whole bounds are right
        assert within("latency", gt=1.5) == ["a2"]                     # a column that holds floats
        assert ids(engine, {"bool": {"filter": [{"range": {"bytes": {"gt": 10.5}}},
                                                {"range": {"bytes": {"gt": 10}}}]}}) == ["a2", "a3"]
    finally:
        engine.integer_columns = False


# --------------------------------------------------------------------------- aggregations


def test_terms_aggregation(engine):
    found = aggregate(engine, {"by": {"terms": {"field": "eventName", "size": 10}}})["by"]
    assert found == {"buckets": [{"key": "GetObject", "doc_count": 2},
                                 {"key": "CreateAccessKey", "doc_count": 1},
                                 {"key": "DeleteObject", "doc_count": 1}],
                     "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0}
    cut = aggregate(engine, {"by": {"terms": {"field": "eventName", "size": 1}}})["by"]
    assert [bucket["key"] for bucket in cut["buckets"]] == ["GetObject"]
    assert cut["sum_other_doc_count"] == 2
    mixed = aggregate(engine, {"by": {"terms": {"field": "status", "size": 10}}})["by"]["buckets"]
    assert [(bucket["key"], bucket["doc_count"]) for bucket in mixed] \
        == [(200, 1), (404, 1), (500, 1), ("200", 1)]            # a number and a string stay apart
    flags = aggregate(engine, {"by": {"terms": {"field": "readOnly"}}})["by"]["buckets"]
    assert sorted((bucket["key"], bucket["key_as_string"]) for bucket in flags) \
        == [(0.0, "false"), (1.0, "true")]
    tags = aggregate(engine, {"by": {"terms": {"field": "tags", "size": 10}}})["by"]["buckets"]
    assert [(bucket["key"], bucket["doc_count"]) for bucket in tags] \
        == [("east", 1), ("pci", 1), ("prod", 1), ("prod east", 1)]   # whole values, original case
    types = aggregate(engine, {"by": {"terms": {"field": "_type", "order": {"_key": "desc"}}}})["by"]
    assert [bucket["key"] for bucket in types["buckets"]] == ["okta:system", "aws:cloudtrail"]
    only = aggregate(engine, {"by": {"terms": {"field": "eventName"}}},
                     {"term": {"_type": "okta:system"}})["by"]["buckets"]
    assert only == [{"key": "GetObject", "doc_count": 1}]
    nested = aggregate(engine, {"g0": {"terms": {"field": "_type", "size": 5}, "aggs": {
        "g1": {"terms": {"field": "eventName", "size": 5}, "aggs": {"s": {"sum": {"field": "bytes"}}}},
        "top": {"max": {"field": "status"}}}}})["g0"]["buckets"]
    assert nested[0]["key"] == "aws:cloudtrail" and nested[0]["doc_count"] == 3
    assert nested[0]["top"] == {"value": 500.0}
    inner = dict((bucket["key"], bucket["s"]["value"]) for bucket in nested[0]["g1"]["buckets"])
    assert inner == {"CreateAccessKey": 10.0, "GetObject": 20.0, "DeleteObject": 0.0}
    for bad in ({"terms": {"field": "_all"}}, {"terms": {"field": "_id"}}, {"terms": {"field": "_time"}},
                {"terms": {"field": "eventName", "size": 0}}, {"terms": {"size": 5}},
                {"terms": {"field": "eventName", "order": {"s": "desc"}}},
                {"terms": {"field": "eventName", "missing": "x"}}, {"composite": {"sources": []}},
                {"sum": {"field": "bytes"}, "aggs": {"x": {"max": {"field": "bytes"}}}},
                {"terms": {"field": "eventName"}, "avg": {"field": "bytes"}}, "terms"):
        with pytest.raises(EngineError):
            aggregate(engine, {"x": bad})


def test_date_histogram(engine):
    found = aggregate(engine, {"t": {"date_histogram": {"field": "_time", "fixed_interval": "30m"},
                                     "aggs": {"n": {"sum": {"field": "bytes"}}}}})["t"]["buckets"]
    assert [(bucket["key"], bucket["key_as_string"], bucket["doc_count"], bucket["n"]["value"])
            for bucket in found] == [
        (1797760800000.0, "2026-12-20T10:00:00Z", 3, 60.0),
        (1797762600000.0, "2026-12-20T10:30:00Z", 0, 0.0),      # an empty bucket in between
        (1797764400000.0, "2026-12-20T11:00:00Z", 0, 0.0),
        (1797766200000.0, "2026-12-20T11:30:00Z", 1, 0.0)]
    fine = aggregate(engine, {"t": {"date_histogram": {"field": "_time", "fixed_interval": "500ms"}}},
                     {"range": {"_time": {"lt": "2026-12-20T10:00:03Z"}}})["t"]["buckets"]
    assert [(bucket["key"], bucket["doc_count"]) for bucket in fine] \
        == [(1797760801000.0, 1), (1797760801500.0, 0), (1797760802000.0, 0), (1797760802500.0, 2)]
    assert aggregate(engine, {"t": {"date_histogram": {"field": "_time", "fixed_interval": "1d"}}},
                     {"term": {"_id": "nope"}})["t"] == {"buckets": []}
    for bad in ({"field": "_time"}, {"field": "_time", "fixed_interval": "1M"},
                {"field": "_time", "calendar_interval": "day"}, {"field": "bytes", "fixed_interval": "1h"},
                {"field": "_time", "fixed_interval": "0s"}, {"field": "_time", "interval": "1h"}):
        with pytest.raises(EngineError):
            aggregate(engine, {"t": {"date_histogram": bad}})
    with pytest.raises(EngineError) as raised:              # more buckets than the engine allows
        aggregate(engine, {"t": {"date_histogram": {"field": "_time", "fixed_interval": "1ms"}}})
    assert raised.value.status == 400


def test_metric_aggregations(engine):
    found = aggregate(engine, {
        "s": {"sum": {"field": "bytes"}}, "a": {"avg": {"field": "bytes"}},
        "lo": {"min": {"field": "bytes"}}, "hi": {"max": {"field": "bytes"}},
        "all": {"stats": {"field": "bytes"}}, "c": {"cardinality": {"field": "eventName"}},
        "types": {"cardinality": {"field": "_type"}},
        "p": {"percentiles": {"field": "bytes", "percents": [50, 95]}},
        "text": {"stats": {"field": "status"}}, "none": {"stats": {"field": "nope"}},
        "empty": {"avg": {"field": "nope"}}, "zero": {"sum": {"field": "nope"}},
        "pn": {"percentiles": {"field": "nope", "percents": [50]}}})
    assert found["s"] == {"value": 60.0} and found["a"] == {"value": 20.0}
    assert found["lo"] == {"value": 10.0} and found["hi"] == {"value": 30.0}
    assert found["all"] == {"count": 3, "min": 10.0, "max": 30.0, "sum": 60.0, "avg": 20.0}
    assert found["c"] == {"value": 3.0} and found["types"] == {"value": 2.0}
    assert found["p"] == {"values": {"50.0": 20.0, "95.0": 29.0}}
    assert found["text"]["count"] == 3 and found["text"]["sum"] == 1104.0   # the string "200" is skipped
    assert found["none"] == {"count": 0, "min": None, "max": None, "sum": 0.0, "avg": None}
    assert found["empty"] == {"value": None} and found["zero"] == {"value": 0.0}
    assert found["pn"] == {"values": {"50.0": None}}
    assert sorted(aggregate(engine, {"p": {"percentiles": {"field": "bytes"}}})["p"]["values"]) \
        == ["1.0", "25.0", "5.0", "50.0", "75.0", "95.0", "99.0"]
    response = engine.search(["main"], {"size": 2, "aggregations": {"s": {"sum": {"field": "bytes"}}}})
    assert len(response["hits"]["hits"]) == 2 and response["aggregations"] == {"s": {"value": 60.0}}
    for bad in ({"sum": {"field": "_type"}}, {"avg": {"field": "_time"}}, {"sum": {"field": "bytes", "missing": 0}},
                {"percentiles": {"field": "bytes", "percents": [101]}}, {"percentiles": {"field": "bytes", "percents": []}},
                {"cardinality": {"field": "_all"}}, {"value_count": {"field": "bytes"}}, {"sum": {}},
                {"median_absolute_deviation": {"field": "bytes"}}, {"top_hits": {"size": 1}}):
        with pytest.raises(EngineError):
            aggregate(engine, {"x": bad})


# --------------------------------------------------------------------------- index profiles


def test_index_profiles_refuse_what_they_cannot_answer():
    fake = FakeEngine()
    fake.create_index("full")
    fake.create_index("lean", profile="lean")
    fake.create_index("compact", profile="compact")
    with pytest.raises(EngineError):
        fake.create_index("odd", profile="tiny")
    for name in ("full", "lean", "compact"):
        fake.add(name, EVENTS)
    assert fake.index_caps("full") == PROFILES["full"]
    assert fake.index_caps("lean") == PROFILES["lean"]
    assert fake.index_caps("compact") == PROFILES["compact"]
    fake.add("made-by-add", EVENTS[:1])
    assert fake.index_caps("made-by-add").profile == "full"
    with pytest.raises(EngineError) as raised:
        fake.index_caps("nope")
    assert raised.value.status == 404

    def found(index, query):
        return ids(fake, query, indexes=(index,))

    phrase = {"match_phrase": {"_all": "198.51.100.4"}}
    token = {"match_phrase": {"_all": "alice"}}
    field = {"match_phrase": {"eventName": "getobject"}}
    column = {"bool": {"filter": [{"range": {"eventName": {"gte": "GetObject", "lte": "GetObject"}}},
                                  {"exists": {"field": "status"}}, {"term": {"_type": "aws:cloudtrail"}}]}}
    for index in ("full", "lean", "compact"):
        assert found(index, token) == ["a1", "a3"]
        assert found(index, column) == ["a3"]                    # value columns and raw fields
        assert found(index, {"wildcard": {"_all": {"value": "get*"}}}) == ["a2", "a3"]
        assert fake.search([index], {"size": 0, "aggs": {"s": {"sum": {"field": "bytes"}}}})[
            "aggregations"] == {"s": {"value": 60.0}}
    assert found("full", field) == ["a2", "a3"] and found("full", phrase) == ["a1"]
    assert found("lean", phrase) == ["a1"]
    for index in ("lean", "compact"):
        for query in (field, {"term": {"eventName": "getobject"}}, {"terms": {"eventName": ["getobject"]}},
                      {"wildcard": {"eventName": {"value": "get*"}}},
                      {"bool": {"must": [{"match_all": {}}], "must_not": [{"bool": {"should": [field]}}]}}):
            with pytest.raises(EngineError) as raised:
                found(index, query)
            assert raised.value.status == 400
    with pytest.raises(EngineError):
        found("compact", phrase)
    with pytest.raises(EngineError):                             # the weakest of the indexes searched
        ids(fake, field, indexes=("full", "lean"))
    assert ids(fake, token, indexes=("full", "compact")) == ["a1", "a1", "a3", "a3"]


# --------------------------------------------------------------------------- field kinds, dates


def test_field_types_tell_the_kinds_of_values_like_the_engine():
    """The forms verified against Quickwit 0.9.3 (`QuickwitEngine.field_types`)."""
    from trailgrep.engine import FIELD_KINDS
    fake = FakeEngine()
    at = "2026-12-20T10:00:0%d.000Z"
    fake.add("main", [
        {"_id": "k1", "_time": at % 1, "_type": "t", "whole": 5, "part": 2.5, "flag": True, "word": "five",
         "empty": "", "ip": "198.51.100.4", "when": "2026-12-20T10:00:00Z", "mixed": 5,
         "list": [1, "two", 3.5], "obj": {"x": 1, "y": {"z": "deep"}}, "nothing": None, "none": []},
        {"_id": "k2", "_time": at % 2, "_type": "t", "mixed": "five", "late": 7, "huge": "h" * 300},
        {"_id": "k3", "_time": at % 3, "_type": "t", "mixed": "2026-12-20T10:00:00.5+05:30",
         "almost": "2026-12-20 10:00:00", "day": "2026-12-20"},
    ])
    kinds = fake.field_types(["main"])
    assert all(isinstance(found, frozenset) and found <= set(FIELD_KINDS) for found in kinds.values())
    expected = {"whole": {"int"}, "part": {"float"}, "flag": {"bool"}, "word": {"text"}, "empty": {"text"},
                "ip": {"text"}, "when": {"date"}, "mixed": {"date", "int", "text"},
                "list": {"float", "int", "text"}, "obj.x": {"int"}, "obj.y.z": {"text"}, "late": {"int"},
                "almost": {"text"}, "day": {"text"}}
    for field, want in expected.items():
        assert kinds[field] == want, field
    for absent in ("nothing", "none", "obj", "obj.y", "_all", "missing"):
        assert absent not in kinds
    assert "huge" not in kinds  # ASSUMED: a value in no column shows no kind
    assert kinds["_time"] == {"date"} and kinds["_type"] == {"text"} and kinds["_id"] == {"text"}
    # Named fields, wildcards, and a field without a value is absent.
    assert fake.field_types(["main"], ["whole", "missing"]) == {"whole": frozenset(["int"])}
    assert sorted(fake.field_types(["main"], ["obj.*", "w*"])) == ["obj.x", "obj.y.z", "when", "whole", "word"]
    assert fake.field_types(["main"], []) == fake.field_types(["main"], None) == kinds
    # The time range is honoured: seconds, start inclusive and end exclusive.
    base = 1797760800
    assert fake.field_types(["main"], ["mixed", "late"], base + 2, base + 3) == {
        "mixed": frozenset(["text"]), "late": frozenset(["int"])}
    assert fake.field_types(["main"], ["mixed"], base + 3, None) == {"mixed": frozenset(["date"])}
    assert fake.field_types(["main"], ["mixed"], None, base + 2) == {"mixed": frozenset(["int"])}
    assert fake.field_types(["main"], ["mixed"], base + 4, None) == {}
    # Several indexes are joined; an unknown one is refused like a search.
    fake.add("other", [{"_id": "o1", "_time": at % 1, "whole": "many"}])
    assert fake.field_types(["main", "other"], ["whole"]) == {"whole": frozenset(["int", "text"])}
    with pytest.raises(EngineError) as failure:
        fake.field_types(["nowhere"], ["whole"])
    assert failure.value.status == 404
    assert fake.kind_calls[0] == (["main"], None, None, None)
    assert fake.kind_calls[1] == (["main"], ["missing", "whole"], None, None)
    assert fake.kind_calls[5] == (["main"], ["late", "mixed"], base + 2, base + 3)
    real = inspect.signature(QuickwitEngine.field_types).parameters
    mine = inspect.signature(FakeEngine.field_types).parameters
    assert list(mine) == list(real)
    assert [p.default for p in mine.values()] == [p.default for p in real.values()]


DATED = [("d1", "2026-12-20T10:00:00Z"), ("d2", "2026-12-20T10:00:00.500Z"),
         ("d3", "2025-01-02T03:04:05+05:30"), ("s1", "2026 was a year"), ("n1", 2026),
         ("t1", "2026-12-20"), ("t2", "2026-12-20 10:00:00")]


def test_date_values_follow_the_table_measured_on_the_engine():
    """Every row of the probe table for a dynamic field holding timestamps, text and a number."""
    fake = FakeEngine()
    fake.add("main", [{"_id": name, "_time": "2026-12-21T00:00:00Z", "when": value} for name, value in DATED])

    def within(**bounds):
        return ids(fake, {"range": {"when": bounds}})

    # Bounds in timestamp form: date values as instants, text values as text.
    assert within(gte="2026-01-01T00:00:00Z", lt="2027-01-01T00:00:00Z") == ["d1", "d2", "t1", "t2"]
    assert within(gte="2026-12-20T00:00:00Z", lt="2026-12-21T00:00:00Z") == ["d1", "d2"]
    assert within(gte="2026-12-20T10:00:00Z", lte="2026-12-20T10:00:00Z") == ["d1"]
    assert within(gte="2026-12-20T10:00:00.500Z", lte="2026-12-20T10:00:00.500Z") == ["d2"]
    assert within(gte="2025-01-01T21:34:05Z", lte="2025-01-01T21:34:05Z") == ["d3"]  # another spelling
    assert within(gte="2026-12-20T15:30:00+05:30", lte="2026-12-20T15:30:00+05:30") == ["d1"]
    # Measured: bounds the engine cannot hold as nanoseconds are read as text, so no date
    # value is found; the widest bounds that work are 1677-09-22 .. 2262-04-11.
    assert within(gte="0001-01-01T00:00:00Z", lte="9999-12-31T23:59:59Z") == ["s1", "t1", "t2"]
    assert within(gte="1600-01-01T00:00:00Z", lte="2400-01-01T00:00:00Z") == ["s1", "t1", "t2"]
    assert within(gte="1677-09-22T00:00:00Z", lte="2262-04-11T00:00:00Z") == ["d1", "d2", "d3", "s1", "t1", "t2"]
    assert within(gte="1700-01-01T00:00:00Z") == ["d1", "d2", "d3", "s1", "t1", "t2"]
    assert within(gte="2026-12-20T10:00:00.2Z") == ["d2"]
    # Bounds that are not timestamps never reach a date value.
    assert within(gte="2026", lt="2027") == ["n1", "s1", "t1", "t2"]
    assert within(gte="2026-0", lt="2026-:") == ["t1", "t2"]
    assert within(gte=2026, lt=2027) == ["n1"]
    assert within(gte="") == ["s1", "t1", "t2"]
    # A phrase or a term of a whole timestamp matches the second; otherwise dates have no tokens.
    for kind in ("match_phrase", "term"):
        assert ids(fake, {kind: {"when": "2026-12-20T10:00:00Z"}}) == ["d1", "d2"]
    assert ids(fake, {"match_phrase": {"when": "2026-12-20T10:00:00.500Z"}}) == ["d1", "d2"]
    assert ids(fake, {"match_phrase": {"when": "2026"}}) == ["n1", "s1", "t1", "t2"]
    assert ids(fake, {"match_phrase": {"when": "2026-12-20"}}) == ["t1", "t2"]
    assert ids(fake, {"wildcard": {"when": {"value": "2026*"}}}) == ["s1", "t1", "t2"]
    assert ids(fake, {"exists": {"field": "when"}}) == [name for name, _ in sorted(DATED)]
    # `_all` holds the tokens of the string as written.
    assert ids(fake, {"match_phrase": {"_all": "2026"}}) == ["d1", "d2", "n1", "s1", "t1", "t2"]
    assert ids(fake, {"match_phrase": {"_all": "20t10 00 00z"}}) == ["d1"]
    assert ids(fake, {"match_phrase": {"_all": "2025 01 02t03"}}) == ["d3"]
    # Group keys: a date is its instant in UTC without trailing fraction zeros.
    buckets = fake.search(["main"], {"size": 0, "aggs": {"x": {"terms": {"field": "when", "size": 20}}}})
    keys = [bucket["key"] for bucket in buckets["aggregations"]["x"]["buckets"]]
    assert sorted(keys, key=str) == sorted([2026, "2026-12-20", "2026-12-20T10:00:00.5Z", "2026 was a year",
                                            "2025-01-01T21:34:05Z", "2026-12-20T10:00:00Z",
                                            "2026-12-20 10:00:00"], key=str)
    # Two spellings of one instant share a bucket.
    fake.add("main", [{"_id": "d4", "_time": "2026-12-21T00:00:00Z", "when": "2026-12-20T15:30:00.50+05:30"}])
    buckets = fake.search(["main"], {"size": 0, "aggs": {"x": {"terms": {"field": "when", "size": 20}}}})
    counts = dict((bucket["key"], bucket["doc_count"]) for bucket in buckets["aggregations"]["x"]["buckets"])
    assert counts["2026-12-20T10:00:00.5Z"] == 2 and len(counts) == 7


def test_lazy_totals_count_only_when_asked():
    """Quickwit without `track_total_hits: true` may report the hits it collected."""
    fake = FakeEngine()
    fake.add("main", [{"_id": "n%02d" % n, "_time": "2026-12-20T10:00:00Z", "n": n} for n in range(30)])
    body = {"query": {"match_all": {}}, "size": 10}
    assert fake.search(["main"], body)["hits"]["total"] == {"value": 30, "relation": "eq"}
    fake.lazy_totals = True
    assert fake.search(["main"], body)["hits"]["total"] == {"value": 10, "relation": "gte"}
    assert fake.search(["main"], dict(body, track_total_hits=False))["hits"]["total"]["relation"] == "gte"
    counted = fake.search(["main"], dict(body, track_total_hits=True))
    assert counted["hits"]["total"] == {"value": 30, "relation": "eq"} and len(counted["hits"]["hits"]) == 10
    assert fake.search(["main"], {"size": 0, "track_total_hits": True})["hits"]["total"]["value"] == 30


SPELLINGS = [("plain", "2026-12-20T10:00:00Z", "date"), ("low", "2026-12-20t10:00:00z", "date"),
             ("space", "2026-12-20 10:00:00Z", "date"), ("odd", "2026-12-20x10:00:00Z", "date"),
             ("under", "2026-12-20_10:00:00.25Z", "date"), ("leap", "2026-12-31T23:59:60Z", "date"),
             ("nanos", "2026-12-20T10:00:00.123456789Z", "date"), ("offset", "2026-12-20T10:00:00+05:30", "date"),
             ("nosec", "2026-12-20T10:00Z", "text"), ("nozone", "2026-12-20T10:00:00", "text"),
             ("zone", "2026-12-20T10:00:00+0530", "text"), ("day", "2026-12-20", "text"),
             ("never", "2026-02-30T10:00:00Z", "text")]


def test_the_spellings_of_a_timestamp_follow_the_engine():
    """Which strings the engine keeps as dates, as `field_types` showed on Quickwit 0.9.3
    (the last row, a day that does not exist, is ASSUMED)."""
    fake = FakeEngine()
    fake.add("main", [{"_id": name, "_time": "2026-12-21T00:00:00Z", "k_" + name: value}
                      for name, value, _ in SPELLINGS])
    kinds = fake.field_types(["main"])
    for name, _, kind in SPELLINGS:
        assert kinds["k_" + name] == frozenset([kind]), name
    # A date has no tokens; text has.
    for name, value, kind in SPELLINGS:
        found = ids(fake, {"match_phrase": {"k_" + name: "2026"}})
        assert found == ([] if kind == "date" else [name]), name


def test_source_comes_back_as_the_engine_stores_it():
    """Measured: a date value comes back in UTC with `Z` and without trailing fraction
    zeros, whatever was written, and so does `_time`. `_all` keeps what was written."""
    from trailgrep.engine.fake import stored_event
    fake = FakeEngine()
    written = {"_id": "e1", "_time": "2026-12-20T10:00:01.390Z", "_ingest_time": "2026-12-20T10:00:05.000Z",
               "_type": "t", "when": "2026-12-20t10:00:00.500+05:30", "day": "2026-12-20", "n": 5,
               "deep": {"list": ["2026-12-20 10:00:00Z", "plain", 7]}}
    fake.add("main", [written, {"_id": "e2", "_time": "2026-12-20T10:00:02+00:00", "when": "2026-12-20x10:00:00z"}])
    stored = {"_id": "e1", "_time": "2026-12-20T10:00:01.39Z", "_ingest_time": "2026-12-20T10:00:05Z",
              "_type": "t", "when": "2026-12-20T04:30:00.5Z", "day": "2026-12-20", "n": 5,
              "deep": {"list": ["2026-12-20T10:00:00Z", "plain", 7]}}
    assert stored_event(written) == stored and written["when"] == "2026-12-20t10:00:00.500+05:30"
    hits = fake.search(["main"], {"query": {"match_all": {}}, "size": 10,
                                  "sort": [{"_time": "desc"}]})["hits"]["hits"]
    assert [hit["_source"]["_time"] for hit in hits] == ["2026-12-20T10:00:02Z", "2026-12-20T10:00:01.39Z"]
    assert hits[1]["_source"] == stored and hits[0]["_source"]["when"] == "2026-12-20T10:00:00Z"
    assert fake.events("main")[0] == stored
    # `_all` is what ingest put there (`all_values`): the tokens of the string as written.
    assert ids(fake, {"match_phrase": {"_all": "20t10 00 00 500 05 30"}}) == ["e1"]
    assert ids(fake, {"range": {"when": {"gte": "2026-12-20T04:30:00Z", "lt": "2026-12-20T04:30:01Z"}}}) == ["e1"]


def test_a_date_outside_the_nanosecond_range_wraps_around():
    """Measured on Quickwit 0.9.3: these three strings came back from a `terms` aggregation
    as the three keys below. The pairing is what 64-bit wrap-around of the nanoseconds gives."""
    wrapped = [("zero", "0001-01-01T00:00:00Z", "1754-08-30T22:43:41.128654848Z"),
               ("early", "1650-01-01T00:00:00Z", "2234-07-22T23:34:33.709551616Z"),
               ("late", "2300-01-01T00:00:00Z", "1715-06-13T00:25:26.290448384Z")]
    fake = FakeEngine()
    fake.add("main", [{"_id": name, "_time": "2026-12-21T00:00:00Z", "ts": value} for name, value, _ in wrapped])
    buckets = fake.search(["main"], {"size": 0, "aggs": {"x": {"terms": {"field": "ts", "size": 20}}}})
    assert sorted(bucket["key"] for bucket in buckets["aggregations"]["x"]["buckets"]) \
        == sorted(key for _, _, key in wrapped)
    assert sorted(event["ts"] for event in fake.events("main")) == sorted(key for _, _, key in wrapped)
    assert fake.field_types(["main"], ["ts"]) == {"ts": frozenset(["date"])}
    # The value is found where it wrapped to, not where it was written.
    assert ids(fake, {"range": {"ts": {"gte": "1754-01-01T00:00:00Z", "lt": "1755-01-01T00:00:00Z"}}}) == ["zero"]
    assert ids(fake, {"range": {"ts": {"gte": "1677-09-22T00:00:00Z", "lte": "2262-04-11T00:00:00Z"}}}) \
        == ["early", "late", "zero"]
    # Measured: a bound or a phrase outside the range wraps around in the same way.
    assert ids(fake, {"range": {"ts": {"gte": "0001-01-01T00:00:00Z", "lte": "0001-01-01T00:00:00Z"}}}) == ["zero"]
    assert ids(fake, {"match_phrase": {"ts": "0001-01-01T00:00:00Z"}}) == ["zero"]
    assert ids(fake, {"range": {"ts": {"gte": "0001-01-01T00:00:00Z", "lte": "9999-12-31T23:59:59Z"}}}) == ["zero"]
    assert ids(fake, {"range": {"ts": {"gte": "1600-01-01T00:00:00Z", "lte": "2400-01-01T00:00:00Z"}}}) == []


def test_min_and_max_of_time_are_nanoseconds():
    """Measured: `min`, `max` and `stats` on `_time` answer in nanoseconds since the epoch,
    as floats, alone and under `terms`. The value column of `_time` keeps milliseconds."""
    fake = FakeEngine()
    fake.add("main", [{"_id": "a", "_time": "2026-12-20T10:00:01.390Z", "_type": "x"},
                      {"_id": "b", "_time": "2026-12-20T10:00:03.0005Z", "_type": "x"},
                      {"_id": "c", "_time": "2026-12-20T10:00:02Z", "_type": "y"}])
    base = 1797760800 * 10 ** 9
    found = fake.search(["main"], {"size": 0, "aggs": {
        "lo": {"min": {"field": "_time"}}, "hi": {"max": {"field": "_time"}}, "all": {"stats": {"field": "_time"}},
        "by": {"terms": {"field": "_type"}, "aggs": {"hi": {"max": {"field": "_time"}}}}}})["aggregations"]
    assert found["lo"] == {"value": float(base + 1390000000)}
    assert found["hi"] == {"value": float(base + 3000000000)} and isinstance(found["hi"]["value"], float)
    assert found["all"]["count"] == 3 and found["all"]["min"] == found["lo"]["value"]
    assert [(bucket["key"], bucket["hi"]["value"]) for bucket in found["by"]["buckets"]] \
        == [("x", float(base + 3000000000)), ("y", float(base + 2000000000))]
    empty = fake.search(["main"], {"query": {"term": {"_id": "nope"}}, "size": 0,
                                   "aggs": {"lo": {"min": {"field": "_time"}}}})["aggregations"]
    assert empty == {"lo": {"value": None}}
    for bad in ({"sum": {"field": "_time"}}, {"avg": {"field": "_time"}}, {"min": {"field": "_type"}},
                {"percentiles": {"field": "_time"}}):
        with pytest.raises(EngineError):
            fake.search(["main"], {"size": 0, "aggs": {"x": bad}})
    # A bucket of a date histogram is named like any instant.
    fine = fake.search(["main"], {"size": 0, "aggs": {"t": {"date_histogram": {
        "field": "_time", "fixed_interval": "500ms"}}}})["aggregations"]["t"]["buckets"]
    assert [bucket["key_as_string"] for bucket in fine][:2] == ["2026-12-20T10:00:01Z", "2026-12-20T10:00:01.5Z"]


def test_wildcards_on_all_match_one_token_anywhere_in_it():
    """Measured on Quickwit 0.9.3: a wildcard term on `_all` may start with `*` (`*accesskey*`,
    `*key`), end with it (`create*`) and hold `?` (`cre?teaccesskey`); it is tried against
    one token at a time, and the tokens are lower case."""
    fake = FakeEngine()
    fake.create_index("lean", profile="lean")
    fake.add("lean", [
        {"_id": "w1", "_time": "2026-12-20T10:00:00.000Z", "_type": "t", "eventName": "CreateAccessKey"},
        {"_id": "w2", "_time": "2026-12-20T10:00:01.000Z", "_type": "t", "eventName": "DeleteAccessKey", "n": 5},
        {"_id": "w3", "_time": "2026-12-20T10:00:02.000Z", "_type": "t", "note": "the access-key of svc-backup"},
        {"_id": "w4", "_time": "2026-12-20T10:00:03.000Z", "_type": "t", "o": {"deep": ["ListAccessKeys", "x"]}},
        {"_id": "w5", "_time": "2026-12-20T10:00:04.000Z", "_type": "t", "blob": "q" * 196 + "accesskey" + "q" * 100},
    ])

    def found(glob, insensitive=None):
        spec = {"value": glob}
        if insensitive is not None:
            spec["case_insensitive"] = insensitive
        return ids(fake, {"wildcard": {"_all": spec}}, indexes=("lean",))

    # Infix. w3 has two tokens. w5 has one token of 305 bytes, which is not indexed; `_all`
    # holds its 200-byte chunks, and the word lies across two of them.
    assert found("*accesskey*") == ["w1", "w2", "w4"]
    assert found("*sskey*") == ["w1", "w2", "w4", "w5"] and found("q*") == ["w5"]
    assert found("*accesskey") == ["w1", "w2"]                # suffix
    assert found("*key") == ["w1", "w2", "w3"]
    assert found("create*") == ["w1"]                         # prefix
    assert found("cre?teaccesskey") == ["w1"] and found("cre?accesskey") == []
    assert found("*a?cesske??") == ["w4"]
    assert found("*svc") == ["w3"] and found("backup*") == ["w3"] and found("*svc-backup*") == []
    assert found("*AccessKey*") == [] and found("*AccessKey*", True) == ["w1", "w2", "w4"]
    assert found("5") == ["w2"]                                # a number is text in `_all`
    # The field itself has no tokens on this profile, as on the real engine (a 400 there).
    with pytest.raises(EngineError):
        fake.search(["lean"], {"query": {"wildcard": {"eventName": {"value": "*accesskey*"}}}, "size": 1})
