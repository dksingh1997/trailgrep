"""The `slim` index profile in the engine package: which fields have a value column, how
each provider lays the index out, and what the in-memory engine refuses on it."""

import pytest

from trailgrep.engine import (
    PROFILES,
    SLIM_COLUMNS,
    EngineError,
    IndexCaps,
    caps_for,
    has_column,
    weakest_caps,
)
from trailgrep.engine.contract import caps_from
from trailgrep.engine.fake import FakeEngine
from trailgrep.engine.quickwit import caps_of_config, index_config

SLIM = PROFILES["slim"]


def event(key="a1", **fields):
    out = {"_id": key, "_time": "2026-12-20T10:00:00.000Z", "_type": "aws:cloudtrail"}
    out.update(fields)
    return out


# --------------------------------------------------------------------------- the contract


def test_slim_is_the_last_and_smallest_profile():
    assert list(PROFILES) == ["full", "lean", "compact", "slim"]
    assert SLIM == IndexCaps("slim", False, False, True, ("ecs",)) and SLIM_COLUMNS == ("ecs",)
    assert caps_for("slim") is SLIM
    # The three older profiles keep a column for every field.
    assert [PROFILES[name].columns for name in ("full", "lean", "compact")] == [None, None, None]
    with pytest.raises(EngineError, match="full, lean, compact, slim"):
        caps_for("tiny")


def test_has_column_is_about_the_root_of_a_field():
    for caps in (None, PROFILES["full"], PROFILES["lean"], PROFILES["compact"]):
        assert has_column(caps, "eventName") and has_column(caps, "ecs.user.name")
    assert has_column(SLIM, "ecs") and has_column(SLIM, "ecs.user.name")
    assert has_column(SLIM, "ecs.http.response.status_code")
    # A name that only starts with the letters of a root is another field.
    for name in ("eventName", "ecsx", "ecs_version", "userIdentity.ecs", "x.ecs.user"):
        assert not has_column(SLIM, name), name
    two = SLIM._replace(columns=("ecs", "labels"))
    assert has_column(two, "labels.env") and not has_column(two, "label")
    assert not has_column(SLIM._replace(columns=()), "ecs.user.name")


def test_caps_read_back_from_an_index_name_the_profile_they_match():
    assert caps_from(False, False, True, ["ecs"]) is SLIM
    assert caps_from(False, False, True, ("ecs", "ecs")) is SLIM
    assert caps_from(False, False, False, ["ecs"]) == SLIM._replace(long_paths=False)
    assert caps_from(False, False, True) is PROFILES["compact"]
    # Columns for other roots, or for none, are no profile of ours.
    other = caps_from(False, False, True, ["labels", "ecs"])
    assert other == IndexCaps("custom", False, False, True, ("ecs", "labels"))
    assert caps_from(False, True, True, []) == IndexCaps("custom", False, True, True, ())


def test_a_search_over_several_indexes_has_the_columns_they_all_have():
    assert weakest_caps([PROFILES["full"], PROFILES["lean"]]) is PROFILES["lean"]
    assert weakest_caps([PROFILES["full"], SLIM]) is SLIM
    assert weakest_caps([SLIM, PROFILES["compact"], SLIM]) is SLIM
    # `lean` keeps positions and `slim` does not; `slim` keeps few columns.
    assert weakest_caps([PROFILES["lean"], SLIM]) is SLIM
    labels = SLIM._replace(profile="custom", columns=("ecs", "labels"))
    assert weakest_caps([labels, SLIM]) is SLIM
    none = weakest_caps([labels._replace(columns=("labels",)), SLIM])
    assert none.columns == () and none.profile == "custom"
    assert weakest_caps([SLIM._replace(long_paths=False), PROFILES["full"]]).long_paths is False


# --------------------------------------------------------------------------- Quickwit


def test_the_quickwit_layout_keeps_columns_for_the_normalized_fields_alone():
    slim, compact = index_config("web", profile="slim"), index_config("web", profile="compact")
    dynamic = slim["doc_mapping"]["dynamic_mapping"]
    assert dynamic == {"indexed": False, "stored": True, "expand_dots": True, "fast": False}
    assert compact["doc_mapping"]["dynamic_mapping"]["fast"] is True
    fields = dict((field["name"], field) for field in slim["doc_mapping"]["field_mappings"])
    assert fields["ecs"] == {"name": "ecs", "type": "json", "indexed": False, "stored": True,
                             "fast": True, "expand_dots": True}
    assert "ecs" not in [f["name"] for f in compact["doc_mapping"]["field_mappings"]]
    # The reserved fields keep their column, and `_all` has no positions, as on compact.
    assert fields["_time"]["fast"] and fields["_ingest_time"]["fast"] and fields["_type"]["fast"]
    assert fields["_all"]["record"] == "basic"
    without = dict(fields)
    del without["ecs"]
    assert list(without.values()) == compact["doc_mapping"]["field_mappings"]
    # Nothing else differs: the stored copy keeps the engine's own compression.
    assert slim["indexing_settings"] == compact["indexing_settings"] == {"commit_timeout_secs": 10}


@pytest.mark.parametrize("profile", list(PROFILES))
def test_the_quickwit_layout_reads_back_as_its_profile(profile):
    assert caps_of_config(index_config("web", profile=profile)) == PROFILES[profile]


def test_a_quickwit_index_without_columns_that_is_not_ours_reads_back_as_custom():
    config = index_config("web", profile="slim")
    config["doc_mapping"]["field_mappings"] = [
        field for field in config["doc_mapping"]["field_mappings"] if field["name"] != "ecs"]
    assert caps_of_config(config) == IndexCaps("custom", False, False, True, ())
    config["doc_mapping"]["field_mappings"].append(
        {"name": "labels", "type": "json", "indexed": False, "stored": True, "fast": True})
    assert caps_of_config(config).columns == ("labels",)
    # A json field without columns adds none.
    config["doc_mapping"]["field_mappings"].append({"name": "raw", "type": "json", "fast": False})
    assert caps_of_config(config).columns == ("labels",)


# --------------------------------------------------------------------------- the fake


@pytest.fixture()
def fake():
    engine = FakeEngine()
    engine.create_index("slim", profile="slim")
    engine.create_index("compact", profile="compact")
    events = [
        event("a1", eventName="ConsoleLogin", status=200, ecs={"user": {"name": "alice"},
                                                              "http": {"status": 200}}),
        event("a2", eventName="GetObject", status=403, ecs={"user": {"name": "bob"},
                                                           "http": {"status": 403}}),
        event("a3", eventName="GetObject", ecs={"user": {"name": "alice"}}),
    ]
    engine.add("slim", events)
    engine.add("compact", events)
    return engine


def found(engine, index, query):
    body = {"query": query, "size": 100, "sort": [{"_time": {"order": "desc"}}]}
    return sorted(hit["_source"]["_id"] for hit in engine.search([index], body)["hits"]["hits"])


def test_the_fake_reads_the_profile_back(fake):
    assert fake.index_caps("slim") == SLIM and fake.index_caps("compact") == PROFILES["compact"]
    assert fake.index_caps("slim").columns == ("ecs",)


REFUSED = [
    ("range", {"range": {"status": {"gte": 300}}}),
    ("equals", {"range": {"eventName": {"gte": "GetObject", "lte": "GetObject"}}}),
    ("exists", {"exists": {"field": "eventName"}}),
    ("inside-not", {"bool": {"filter": [{"match_all": {}}],
                             "must_not": [{"range": {"status": {"gte": 300}}}]}}),
    ("inside-or", {"bool": {"minimum_should_match": 1, "should": [
        {"range": {"ecs.http.status": {"gte": 300}}}, {"exists": {"field": "status"}}]}}),
]


@pytest.mark.parametrize("query", [query for _, query in REFUSED], ids=[name for name, _ in REFUSED])
def test_the_fake_refuses_a_column_query_on_a_field_without_a_column(fake, query):
    assert found(fake, "compact", query) is not None       # the same request runs on compact
    with pytest.raises(EngineError) as raised:
        found(fake, "slim", query)
    assert raised.value.status == 400 and "value column" in str(raised.value)


def test_the_fake_answers_column_queries_on_the_normalized_and_reserved_fields(fake):
    alice = {"range": {"ecs.user.name": {"gte": "alice", "lte": "alice"}}}
    assert found(fake, "slim", alice) == found(fake, "compact", alice) == ["a1", "a3"]
    assert found(fake, "slim", {"range": {"ecs.http.status": {"gte": 300}}}) == ["a2"]
    assert found(fake, "slim", {"exists": {"field": "ecs.http.status"}}) == ["a1", "a2"]
    assert found(fake, "slim", {"term": {"_type": {"value": "aws:cloudtrail"}}}) == ["a1", "a2", "a3"]
    assert found(fake, "slim", {"range": {"_time": {"gte": "2026-12-20T00:00:00Z"}}}) \
        == ["a1", "a2", "a3"]
    # Text is found through `_all`, as on compact; tokens per field exist on neither.
    token = {"match_phrase": {"_all": {"query": "getobject"}}}
    assert found(fake, "slim", token) == found(fake, "compact", token) == ["a2", "a3"]
    for index in ("slim", "compact"):
        with pytest.raises(EngineError, match="no tokens per field"):
            found(fake, index, {"term": {"ecs.user.name": {"value": "alice"}}})


def test_the_fake_refuses_an_aggregation_by_a_field_without_a_column(fake):
    def grouped(index, field):
        body = {"query": {"match_all": {}}, "size": 0,
                "aggs": {"g": {"terms": {"field": field, "size": 10}}}}
        buckets = fake.search([index], body)["aggregations"]["g"]["buckets"]
        return sorted((bucket["key"], bucket["doc_count"]) for bucket in buckets)

    assert grouped("compact", "eventName") == [("ConsoleLogin", 1), ("GetObject", 2)]
    assert grouped("slim", "ecs.user.name") == [("alice", 2), ("bob", 1)]
    assert grouped("slim", "_type") == [("aws:cloudtrail", 3)]
    with pytest.raises(EngineError) as raised:
        grouped("slim", "eventName")
    assert raised.value.status == 400
    nested = {"query": {"match_all": {}}, "size": 0, "aggs": {"g": {
        "terms": {"field": "ecs.user.name", "size": 10},
        "aggs": {"s": {"sum": {"field": "status"}}}}}}
    with pytest.raises(EngineError):
        fake.search(["slim"], nested)
    nested["aggs"]["g"]["aggs"]["s"]["sum"]["field"] = "ecs.http.status"
    assert fake.search(["slim"], nested)["aggregations"]["g"]["buckets"]


def test_the_fake_lists_only_the_fields_that_have_a_column(fake):
    slim, compact = fake.field_types(["slim"]), fake.field_types(["compact"])
    assert "eventName" in compact and "status" in compact
    assert "eventName" not in slim and "status" not in slim
    assert set(name for name in slim if not name.startswith("_")) \
        == {"ecs.user.name", "ecs.http.status"}
    assert slim["ecs.user.name"] == compact["ecs.user.name"]
    assert set(name for name in slim if name.startswith("_")) \
        == set(name for name in compact if name.startswith("_"))
