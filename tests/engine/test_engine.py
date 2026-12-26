import json
import time

import pytest

from trailgrep.core import all_values
from trailgrep.engine import (
    PROFILES,
    EngineError,
    batches,
    caps_of_config,
    engine_index_id,
    index_config,
    open_engine,
    weakest_caps,
    with_time_range,
)


def test_index_id_validation():
    assert engine_index_id("cloudtrail") == "trailgrep-cloudtrail"
    for bad in ("", "Cloud", "1abc", "a_b", "a" * 64):
        with pytest.raises(EngineError):
            engine_index_id(bad)


def test_index_config_shape():
    config = index_config("main", commit_timeout_secs=5, retention_days=90)
    mapping = config["doc_mapping"]
    assert config["index_id"] == "trailgrep-main"
    assert mapping["mode"] == "dynamic"
    assert mapping["timestamp_field"] == "_time"
    assert mapping["dynamic_mapping"]["tokenizer"] == "default"
    names = [f["name"] for f in mapping["field_mappings"]]
    assert names == ["_time", "_ingest_time", "_type", "_id", "_file", "_all", "_long"]
    assert caps_of_config(config).long_paths is True
    older = dict(config, doc_mapping=dict(mapping, field_mappings=mapping["field_mappings"][:-1]))
    assert caps_of_config(older) == PROFILES["full"]._replace(long_paths=False)
    assert weakest_caps([PROFILES["lean"], caps_of_config(older)]).long_paths is False
    assert config["search_settings"]["default_search_fields"] == ["_all"]
    assert config["retention"] == {"period": "90 days", "schedule": "daily"}
    assert "retention" not in index_config("main")


def test_with_time_range_wraps_query():
    body = {"query": {"match_all": {}}, "size": 5}
    assert with_time_range(body, None, None) is body
    wrapped = with_time_range(body, 1797760800, 1797764400)
    assert wrapped["size"] == 5
    assert wrapped["query"] == {"bool": {"filter": [
        {"match_all": {}},
        {"range": {"_time": {"gte": "2026-12-20T10:00:00Z", "lt": "2026-12-20T11:00:00Z"}}},
    ]}}
    assert body == {"query": {"match_all": {}}, "size": 5}


def test_batches_respect_size_limit():
    events = [{"n": i, "pad": "x" * 100} for i in range(50)]
    parts = list(batches(events, max_bytes=1000))
    assert len(parts) > 1
    assert all(len(p) <= 1000 for p in parts)
    decoded = [json.loads(line) for part in parts for line in part.split(b"\n")]
    assert decoded == events


@pytest.mark.integration
def test_round_trip_against_live_quickwit():
    engine = open_engine()      # the provider TRAILGREP_ENGINE names, the built-in one when unset
    assert engine.health()
    name = "itest-engine"
    engine.delete_index(name)
    engine.create_index(name, commit_timeout_secs=5)
    events = [
        {"_time": "2026-12-20T10:00:01.000Z", "_type": "aws:cloudtrail", "_id": "a1", "_file": "f1",
         "eventName": "CreateAccessKey", "sourceIPAddress": "185.220.101.4",
         "userIdentity": {"userName": "alice"}},
        {"_time": "2026-12-20T10:30:00.000Z", "_type": "okta:system", "_id": "a2", "_file": "f1",
         "eventType": "user.session.start", "client": {"ipAddress": "185.220.101.4"}},
        {"_time": "2026-12-20T11:30:00.000Z", "_type": "aws:cloudtrail", "_id": "a3", "_file": "f2",
         "eventName": "GetObject", "sourceIPAddress": "10.0.4.17"},
    ]
    for event in events:
        event["_all"] = all_values(event)
    assert engine.ingest(name, events, commit="force") == {"ingested": 3, "rejected": 0}
    assert name in engine.list_indexes()

    def ids(body, start=None, end=None):
        response = engine.search([name], body, start, end)
        return sorted(hit["_source"]["_id"] for hit in response["hits"]["hits"])

    deadline = time.time() + 20
    while time.time() < deadline and len(ids({"query": {"match_all": {}}})) < 3:
        time.sleep(0.5)
    assert ids({"query": {"match_all": {}}}) == ["a1", "a2", "a3"]
    assert ids({"query": {"match_phrase": {"_all": "185.220.101.4"}}}) == ["a1", "a2"]
    assert ids({"query": {"term": {"_type": "okta:system"}}}) == ["a2"]
    # 10:00:00 to 11:00:00 on 2026-12-20
    assert ids({"query": {"match_all": {}}}, 1797760800, 1797764400) == ["a1", "a2"]
    assert ids({"query": {"match_phrase": {"_all": "185.220.101.4"}}}, 1797762000, None) == ["a2"]
    engine.delete_index(name)


def test_field_kinds_reads_a_field_caps_response():
    from trailgrep.engine import FIELD_KINDS, field_kinds
    caps = {"indices": ["trailgrep-main"], "fields": {
        "eventName": {"text": {"type": "text"}, "keyword": {"type": "keyword"}},
        "eventTime": {"date_nanos": {"type": "date_nanos"}},
        "mixed": {"date_nanos": {}, "keyword": {}, "long": {}, "text": {}},
        "ratio": {"double": {}}, "ok": {"boolean": {}}, "odd": {"geo_point": {}}}}
    kinds = field_kinds(caps)
    assert kinds == {"eventName": frozenset(["text"]), "eventTime": frozenset(["date"]),
                     "mixed": frozenset(["date", "text", "int"]), "ratio": frozenset(["float"]),
                     "ok": frozenset(["bool"]), "odd": frozenset(["other"])}
    assert all(kind in FIELD_KINDS for found in kinds.values() for kind in found)
    assert field_kinds({}) == {} and field_kinds(None) == {}
