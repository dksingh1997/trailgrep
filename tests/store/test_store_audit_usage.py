"""The audit outbox and the usage counters."""

import json
from datetime import date, datetime, timezone

import pytest
from store_testlib import NOW, slack_sink

from trailgrep.store import USAGE_METRICS, ValidationError


# --- audit -----------------------------------------------------------------------------

def test_every_mutation_writes_one_event(store):
    sink = store.create("sinks", slack_sink(), actor={"id": "usr_1", "type": "user",
                                                      "name": "alice", "ip": "198.51.100.7"})
    store.update("sinks", sink.id, dict(sink.body, name="renamed"), version=1, actor="usr_2")
    store.patch("sinks", sink.id, {"enabled": False}, actor="key_3")
    store.mutate("sinks", sink.id, lambda body: body.update({"enabled": True}))
    store.delete("sinks", sink.id, actor="usr_1", detail={"reason": "cleanup"})
    events = store.drain_audit()
    assert [event["action"] for event in events] == [
        "sink.create", "sink.update", "sink.update", "sink.update", "sink.delete"]
    create, update, patch, mutate, delete = events
    assert create["actor"] == {"id": "usr_1", "type": "user", "name": "alice",
                               "ip": "198.51.100.7"}
    assert create["resource"] == {"kind": "sinks", "id": sink.id, "name": "secops-slack"}
    assert create["_type"] == "trailgrep:audit" and create["outcome"] == "success"
    assert create["_time"] == "2026-12-20T12:00:00.000000Z"
    assert "before" not in create and create["after"]["name"] == "secops-slack"
    assert update["actor"] == {"id": "usr_2", "type": "user"}
    assert update["changed"] == ["name"]
    assert (update["before"]["name"], update["after"]["name"]) == ("secops-slack", "renamed")
    assert patch["actor"]["type"] == "api_key" and patch["changed"] == ["enabled"]
    assert mutate["actor"] == {"id": "system", "type": "system"}
    assert "after" not in delete and delete["before"]["name"] == "renamed"
    assert delete["detail"] == {"reason": "cleanup"}
    assert len({event["event_id"] for event in events}) == 5
    assert [event["id"] for event in events] == sorted(event["id"] for event in events)


def test_events_never_contain_secrets_or_private_fields(store):
    sink = store.create("sinks", slack_sink())
    store.patch("sinks", sink.id, {"config": {"webhook_url": "https://hooks.example.com/rotated"}})
    user = store.create("users", {"username": "eve", "password_hash": "pbkdf2-hash-value"},
                        internal=True)
    store.mutate("users", user.id, lambda body: body.update({"password_hash": "second-hash"}),
                 internal=True)
    events = store.drain_audit()
    text = json.dumps(events)
    for secret in ("inline-secret", "rotated", "pbkdf2-hash-value", "second-hash", "enc:v1:"):
        assert secret not in text
    rotated = events[1]
    assert rotated["changed"] == ["config.webhook_url"]  # the name, never the value
    assert rotated["before"]["config"]["webhook_url"] == "********"
    assert rotated["after"]["config"]["webhook_url"] == "********"
    assert events[3]["changed"] == ["password_hash"]
    assert "password_hash" not in events[3]["after"]


def test_drain_does_not_remove_and_ack_does(store):
    for number in range(5):
        store.create("saved_queries", {"name": "q%d" % number, "query": "*"})
    first = store.drain_audit(2)
    assert [event["resource"]["name"] for event in first] == ["q0", "q1"]
    assert store.drain_audit(2) == first  # not acknowledged yet: delivered again
    assert store.audit_backlog() == 5
    assert store.ack_audit([event["id"] for event in first]) == 2
    assert store.ack_audit([event["id"] for event in first]) == 0  # acking twice is harmless
    rest = store.drain_audit()
    assert [event["resource"]["name"] for event in rest] == ["q2", "q3", "q4"]
    assert store.ack_audit(event["id"] for event in rest) == 3
    assert store.drain_audit() == [] and store.audit_backlog() == 0


def test_drain_and_ack_validate_their_arguments(store):
    for bad in (0, -1, "5", True):
        with pytest.raises(ValidationError):
            store.drain_audit(bad)
    with pytest.raises(ValidationError):
        store.ack_audit(["1"])
    assert store.ack_audit([]) == 0
    assert store.ack_audit(range(1, 2000)) == 0


def test_failed_calls_write_no_event(store):
    sink = store.create("sinks", slack_sink())
    store.ack_audit([event["id"] for event in store.drain_audit()])
    with pytest.raises(Exception):
        store.update("sinks", sink.id, slack_sink(), version=99)
    with pytest.raises(Exception):
        store.create("sinks", slack_sink())  # duplicate name
    with pytest.raises(Exception):
        store.create("sinks", {"name": "bad", "type": "nope", "config": {}})
    assert store.drain_audit() == []


def test_machine_kinds_are_not_audited(store):
    store.create("detections", {"rule_id": "r", "count": 1})
    store.create("query_jobs", {"query": "*"})
    assert store.drain_audit() == []


def test_record_audit_for_events_that_are_not_store_changes(store):
    event_id = store.record_audit({"id": "usr_1", "type": "user"}, "query.run",
                                  {"kind": "indexes", "id": "main"}, "success",
                                  {"query": "error", "scanned": 120, "api_token": "leak-me",
                                   "nested": {"password": "leak-me-too", "ok": 1}})
    store.record_audit(None, "access.denied", outcome="denied", detail={"permission": "x:y"})
    events = store.drain_audit()
    assert events[0]["event_id"] == event_id
    assert events[0]["detail"] == {"query": "error", "scanned": 120, "api_token": "********",
                                   "nested": {"password": "********", "ok": 1}}
    assert events[1]["outcome"] == "denied" and events[1]["actor"]["id"] == "system"
    for bad in ((None, ""), (None, "x.y", None, "maybe")):
        with pytest.raises(ValidationError):
            store.record_audit(*bad)
    with pytest.raises(ValidationError):
        store.create("saved_queries", {"name": "a", "query": "*"}, actor=42)
    with pytest.raises(ValidationError):
        store.create("saved_queries", {"name": "a", "query": "*"}, actor={"type": "user"})


def test_long_values_are_summarised(store):
    store.create("saved_queries", {"name": "big", "query": "x" * 5000,
                                   "tags": ["t%d" % number for number in range(50)]})
    after = store.drain_audit()[0]["after"]
    assert len(after["query"]) < 300 and "5000 characters" in after["query"]
    assert len(after["tags"]) == 21 and after["tags"][-1] == "... 30 more"


def test_principal_objects_can_be_actors(store):
    class Someone:
        def audit_actor(self):
            return {"id": "usr_9", "type": "user", "name": "nine", "via": "sso",
                    "ignored": "x", "key_id": None}

    record = store.create("saved_queries", {"name": "a", "query": "*"}, actor=Someone())
    assert record.created_by == "usr_9"
    assert store.drain_audit()[0]["actor"] == {"id": "usr_9", "type": "user", "name": "nine",
                                               "via": "sso"}


# --- usage -----------------------------------------------------------------------------

def test_usage_per_index_per_day(store, clock):
    store.add_usage(index="main", bytes_ingested=1000, events_ingested=10)
    store.add_usage(index="main", bytes_ingested=500, events_ingested=5)
    store.add_usage(index="okta", bytes_ingested=70, events_ingested=7)
    clock.advance(86400)
    store.add_usage(index="main", bytes_ingested=1, events_ingested=1)
    rows = store.usage("2026-12-20", "2026-12-21", group_by=("day", "index"))
    assert [(row["day"], row["index"], row["bytes_ingested"], row["events_ingested"])
            for row in rows] == [("2026-12-20", "main", 1500, 15), ("2026-12-20", "okta", 70, 7),
                                 ("2026-12-21", "main", 1, 1)]
    assert set(rows[0]) == {"day", "index"} | set(USAGE_METRICS)
    assert rows[0]["queries_run"] == 0


def test_usage_for_queries_by_actor_and_source(store):
    store.add_usage(actor="usr_1", source="api", queries_run=1, bytes_scanned=4000)
    store.add_usage(actor="usr_1", source="mcp", queries_run=2, bytes_scanned=100)
    store.add_usage(actor="key_2", source="api", queries_run=1, bytes_scanned=1)
    by_actor = store.usage(group_by="actor")
    assert [(row["actor"], row["queries_run"], row["bytes_scanned"]) for row in by_actor] == [
        ("key_2", 1, 1), ("usr_1", 3, 4100)]
    by_source = store.usage(group_by=["source"])
    assert [(row["source"], row["queries_run"]) for row in by_source] == [("api", 2), ("mcp", 2)]
    total = store.usage(group_by=())
    assert total == [dict({metric: 0 for metric in USAGE_METRICS}, queries_run=4,
                          bytes_scanned=4101)]


def test_usage_range_is_inclusive_and_accepts_several_time_forms(store, clock):
    for offset in range(4):  # 20, 21, 22, 23 December
        store.add_usage(index="main", events_ingested=1, when=NOW + offset * 86400)
    def days(start, end):
        return [row["day"] for row in store.usage(start, end)]
    assert days(None, None) == ["2026-12-20", "2026-12-21", "2026-12-22", "2026-12-23"]
    assert days("2026-12-21", "2026-12-22") == ["2026-12-21", "2026-12-22"]
    assert days("2026-12-21T00:00:00Z", None) == ["2026-12-21", "2026-12-22", "2026-12-23"]
    assert days(NOW + 86400, NOW + 86400) == ["2026-12-21"]
    assert days(date(2026, 12, 23), datetime(2026, 12, 23, 9, tzinfo=timezone.utc)) == ["2026-12-23"]
    assert days("2027-01-01", None) == []
    assert store.usage("2027-01-01", None, group_by=()) == [
        {metric: 0 for metric in USAGE_METRICS}]
    by_month = store.usage(group_by="month")
    assert [(row["month"], row["events_ingested"]) for row in by_month] == [("2026-12", 4)]


def test_usage_validation(store):
    for call in (lambda: store.add_usage(index="main"),
                 lambda: store.add_usage(bytes_stolen=1),
                 lambda: store.add_usage(bytes_ingested=-1),
                 lambda: store.add_usage(bytes_ingested=1.5),
                 lambda: store.add_usage(bytes_ingested=True),
                 lambda: store.add_usage(queries_run=1, source="has space"),
                 lambda: store.add_usage(queries_run=1, index="x" * 300),
                 lambda: store.add_usage(queries_run=1, when="yesterday"),
                 lambda: store.usage(group_by="colour"),
                 lambda: store.usage(group_by=("day", "day")),
                 lambda: store.usage("2026-12-22", "2026-12-20")):
        with pytest.raises(ValidationError):
            call()
    store.add_usage(index="main", bytes_ingested=0)  # zero is allowed and stores nothing
    assert store.usage() == []
