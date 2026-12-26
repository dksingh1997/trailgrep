"""The shapes of audit, usage and detection events."""

import json

import pytest

from trailgrep.auth import Principal
from trailgrep.sysindex import (audit_event, detection_event, sample_events, stable_id,
                             usage_event)
from trailgrep.sysindex.events import MAX_EVENT_BYTES, encoded_size, event_time, finish

from sysindex_testlib import T0


def test_stable_id_is_16_hex_and_depends_on_kind_and_key():
    assert stable_id("audit", "aud_1") == stable_id("audit", "aud_1")
    assert stable_id("audit", "aud_1") != stable_id("usage", "aud_1")
    assert stable_id("audit", "aud_1") != stable_id("audit", "aud_2")
    assert len(stable_id("audit", "aud_1")) == 16


def test_event_time_accepts_the_usual_forms_and_falls_back_to_now():
    assert event_time("2026-12-24T10:05:00.123456Z", T0) == "2026-12-24T10:05:00.123Z"
    assert event_time(T0 - 60, T0) == "2026-12-24T10:04:00.000Z"
    assert event_time(None, T0) == "2026-12-24T10:05:00.000Z"
    assert event_time("garbage", T0) == "2026-12-24T10:05:00.000Z"


def test_audit_event_full_shape():
    event = audit_event({
        "event_id": "aud_x", "_time": "2026-12-24T10:00:00Z", "action": "rule.update",
        "actor": {"id": "key_9", "type": "api_key", "name": "ci", "ip": "203.0.113.9",
                  "session_id": "ses_2", "user_id": "usr_3", "via": "api", "user_agent": "x"},
        "resource": {"kind": "rules", "id": "aws.iam.new-key", "name": "New key", "extra": 1},
        "outcome": "success", "changed": ["severity"],
        "before": {"severity": "low"}, "after": {"severity": "high", "token": "abc"},
        "detail": {"request_id": "req_1", "reason": "tuning"}}, T0)
    assert event == {
        "_time": "2026-12-24T10:00:00.000Z", "_type": "trailgrep:audit",
        "_id": stable_id("audit", "aud_x"), "event_id": "aud_x",
        "actor": {"id": "key_9", "type": "api_key", "name": "ci", "ip": "203.0.113.9",
                  "session": "ses_2", "user_id": "usr_3"},
        "action": "rule.update", "outcome": "success",
        "target": {"kind": "rules", "id": "aws.iam.new-key", "name": "New key"},
        "request_id": "req_1", "source": "api", "changed": ["severity"],
        "before": {"severity": "low"},
        "after": {"severity": "high", "token": "********"},
        "detail": {"reason": "tuning"}}


def test_audit_event_for_a_query_carries_the_query_facts():
    event = audit_event({
        "action": "query.run", "actor": Principal("user", user_id="usr_1", username="ana",
                                                  session_id="ses_1", ip="198.51.100.7"),
        "source": "mcp", "request_id": "req_2",
        "query": {"text": "eventName=ConsoleLogin", "start": T0 - 3600, "end": T0,
                  "indexes": ["main", "okta"], "rows": 20, "bytes_scanned": 52000.0,
                  "duration_ms": 14.5}}, T0)
    assert event["query"] == {
        "text": "eventName=ConsoleLogin", "start": "2026-12-24T09:05:00.000Z",
        "end": "2026-12-24T10:05:00.000Z", "indexes": ["main", "okta"], "rows": 20,
        "bytes_scanned": 52000, "duration_ms": 14.5}
    assert event["source"] == "mcp" and event["request_id"] == "req_2"
    assert event["actor"] == {"id": "usr_1", "type": "user", "name": "ana",
                              "ip": "198.51.100.7", "session": "ses_1", "user_id": "usr_1"}
    assert event["event_id"].startswith("aud_")
    assert event["_id"] == stable_id("audit", event["event_id"])


def test_audit_event_defaults_and_refusals():
    event = audit_event({"action": "auth.login"}, T0)
    assert event["actor"] == {"id": "system", "type": "system"}
    assert event["outcome"] == "success" and event["_time"] == "2026-12-24T10:05:00.000Z"
    assert "target" not in event and "query" not in event and "detail" not in event
    denied = audit_event({"action": "rule.delete", "outcome": "denied", "target": "rule_1",
                          "actor": {"name": "no id"}}, T0)
    assert denied["outcome"] == "denied" and denied["target"] == {"id": "rule_1"}
    assert denied["actor"] == {"id": "unknown", "type": "actor"}
    with pytest.raises(ValueError):
        audit_event({"actor": "usr_1"}, T0)
    with pytest.raises(ValueError):
        audit_event("rule.update", T0)


def test_audit_detail_never_carries_secret_looking_values():
    event = audit_event({"action": "sink.test", "detail": {
        "webhook_url": "https://hooks.example.com/T0/B0/secret", "attempt": 1}}, T0)
    assert event["detail"] == {"webhook_url": "********", "attempt": 1}


def test_usage_event_shape():
    event = usage_event({
        "metric": "bytes_ingested", "amount": 52000.0, "index": "main",
        "source_type": "aws:cloudtrail", "connection": "con_1", "actor": "key_1",
        "source": "api", "when": "2026-12-24T09:00:00Z", "batch": "b-17"}, T0, "k1")
    assert event == {
        "_time": "2026-12-24T09:00:00.000Z", "_type": "trailgrep:usage",
        "_id": stable_id("usage", "k1"), "metric": "bytes_ingested", "amount": 52000,
        "index": "main", "source_type": "aws:cloudtrail", "connection_id": "con_1",
        "actor": {"id": "key_1", "type": "api_key"}, "source": "api",
        "detail": {"batch": "b-17"}}
    named = usage_event({"metric": "queries", "amount": 1, "event_id": "req_5"}, T0, "k2")
    assert named["metric"] == "queries_run" and named["_id"] == stable_id("usage", "req_5")
    assert named["event_id"] == "req_5"


@pytest.mark.parametrize("bad", [
    {"amount": 1}, {"metric": "bytes ingested", "amount": 1}, {"metric": "x", "amount": -1},
    {"metric": "x", "amount": "12"}, {"metric": "x", "amount": True},
    {"metric": "x", "amount": float("nan")}, {"metric": "x"}])
def test_usage_event_refuses_bad_input(bad):
    with pytest.raises(ValueError):
        usage_event(bad, T0, "k")


def test_detection_event_keeps_the_spec_record():
    record = {
        "_time": "2026-12-20T10:05:00.000Z", "_type": "something else",
        "detection_id": "d_01J", "rule_id": "aws.iam.access-key-created-for-another-user",
        "rule_name": "IAM access key created for another user", "severity": "high",
        "status": "active", "tags": ["attack.t1098.001"],
        "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
        "window_start": "2026-12-20T10:00:00.000Z", "window_end": "2026-12-20T10:05:00.000Z",
        "count": 1, "title": "Access key created", "suppressed": None,
        "fields": [{"label": "Source IP", "value": "203.0.113.4"}],
        "samples": [{"_time": "2026-12-20T10:01:00Z", "eventName": "CreateAccessKey",
                     "_all": ["x"]}] * 7,
        "mode": "stream", "latency_ms": 840}
    event = detection_event(record, T0)
    assert event["_type"] == "trailgrep:detection" and event["_time"] == record["_time"]
    assert event["_id"] == stable_id("detection", "d_01J")
    assert len(event["samples"]) == 5 and "_all" not in event["samples"][0]
    assert "suppressed" not in event
    for name in ("rule_id", "rule_name", "severity", "status", "tags", "group", "window_start",
                 "window_end", "count", "title", "fields", "mode", "latency_ms"):
        assert event[name] == record[name]

    class Detection(object):
        def to_dict(self):
            return {"id": "d_2", "rule_id": "r", "window_end": "2026-12-20T10:05:00Z"}

    other = detection_event(Detection(), T0)
    assert other["detection_id"] == "d_2" and other["_time"] == "2026-12-20T10:05:00.000Z"
    assert "id" not in other
    with pytest.raises(ValueError):
        detection_event({"rule_id": "r"}, T0)


def test_finish_adds_ingest_time_and_the_search_field():
    event = finish(audit_event({"action": "auth.login", "actor": {"id": "usr_1", "name": "ana"}},
                               T0 - 30), T0)
    assert event["_ingest_time"] == "2026-12-24T10:05:00.000Z"
    assert "ana" in event["_all"] and "auth.login" in event["_all"]
    assert event["_time"] not in event["_all"] and event["_id"] not in event["_all"]


def test_an_oversized_event_is_cut_down_and_marked():
    big = audit_event({"action": "rule.update", "event_id": "aud_big",
                       "before": {"query": "x" * 400}, "after": {"query": "y" * 400},
                       "detail": {"rows": ["z" * 450] * 50, "more": {"a": ["w" * 450] * 50}}}, T0)
    small = finish(dict(big), T0)
    assert "truncated" not in small
    detection = detection_event({"detection_id": "d_big", "rule_id": "r",
                                 "samples": [{"raw": "x" * 100000}] * 5}, T0)
    cut = finish(detection, T0)
    assert cut["truncated"] is True and len(cut["samples"]) == 1
    assert cut["_id"] == stable_id("detection", "d_big")
    huge = detection_event({"detection_id": "d_huge", "rule_id": "r",
                            "samples": [{"raw": "x" * 600000}]}, T0)
    cut = finish(huge, T0)
    without_all = {key: value for key, value in cut.items() if key != "_all"}
    assert encoded_size(without_all) <= MAX_EVENT_BYTES and cut["truncated"] is True


def test_sample_events_are_one_of_each_and_json():
    samples = sample_events()
    assert [event["_type"] for event in samples] == ["trailgrep:audit", "trailgrep:usage",
                                                     "trailgrep:detection"]
    assert json.loads(json.dumps(samples)) == samples
