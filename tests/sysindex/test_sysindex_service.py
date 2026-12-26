"""The sysindex service: index creation, the audit outbox, ticks and loss reports."""

import pytest

from trailgrep.api.services import load_services
from trailgrep.api.testing import FakeApp
from trailgrep.query import execute, parse
from trailgrep.store import Store
from trailgrep.sysindex import resolve_index, stable_id
from trailgrep.sysindex import service as sysindex_service
from trailgrep.sysindex.service import SysIndexService

from sysindex_testlib import T0, Clock, FlakyEngine, usage


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(clock):
    with Store(":memory:", secret_key="test-secret-key-for-sysindex-001", clock=clock) as made:
        yield made


@pytest.fixture
def engine():
    return FlakyEngine()


def _service(store, engine, clock, **options):
    logs = []
    service = SysIndexService(store, engine, now=clock, log=logs.append, **options)
    service.logs = logs
    return service


def test_module_contract_and_registry():
    assert sysindex_service.NAME == "sysindex" and sysindex_service.TICK_SECONDS == 5
    app = FakeApp()
    entries = load_services(app, modules=("trailgrep.sysindex.service",), strict=True)
    assert [entry.name for entry in entries] == ["sysindex"]
    assert entries[0].tick_seconds == 5
    assert isinstance(app.service("sysindex"), SysIndexService)


def test_start_creates_the_three_indexes_with_long_retention(store, engine, clock):
    service = _service(store, engine, clock)
    service.start()
    assert engine.list_indexes() == ["audit", "detections", "usage"]
    assert engine.created == {"audit": 2555, "usage": 1095, "detections": 1095}
    service.start()  # a second start changes nothing
    assert engine.list_indexes() == ["audit", "detections", "usage"]


def test_retention_comes_from_config_then_the_store_setting(store, engine, clock):
    service = SysIndexService(store, engine, now=clock,
                              config={"sysindex_retention_days": {"audit": 400, "usage": 500}})
    store.set_setting("sysindex", {"retention_days": {"usage": 90, "detections": 0}})
    assert service.retention_days() == {"audit": 400, "usage": 90, "detections": None}
    service.start()
    assert engine.created == {"audit": 400, "usage": 90, "detections": None}


def test_an_existing_index_is_left_alone(store, engine, clock):
    engine.create_index("audit", retention_days=30)
    engine.add("audit", [{"_time": "2026-12-01T00:00:00Z", "action": "old.event"}])
    _service(store, engine, clock).start()
    assert engine.created["audit"] == 30 and len(engine.events("audit")) == 1


def test_indexes_are_created_later_when_the_engine_was_down_at_start(store, engine, clock):
    engine.down = True
    service = _service(store, engine, clock)
    service.start()
    assert engine.list_indexes() == [] and service.stats()["missing_indexes"]
    assert len(service.logs) == 1 and "cannot create" in service.logs[0]
    service.tick(clock())
    assert len(service.logs) == 1          # the same problem is logged once
    engine.down = False
    assert service.tick(clock())["indexes_ready"] is True
    assert engine.list_indexes() == ["audit", "detections", "usage"]
    assert service.stats()["missing_indexes"] == []


def test_writes_are_buffered_and_flushed_on_tick(store, engine, clock):
    service = _service(store, engine, clock)
    service.start()
    service.write_audit({"action": "auth.login", "actor": "usr_1", "outcome": "success"})
    service.write_usage(usage(1))
    service.write_detection({"detection_id": "d_1", "rule_id": "r.one", "severity": "high"})
    assert engine.ingest_calls == 0
    done = service.tick(clock.advance(5))
    assert done["flushed"] is True
    assert [len(engine.events(name)) for name in ("audit", "usage", "detections")] == [1, 1, 1]
    for name, kind in (("audit", "trailgrep:audit"), ("usage", "trailgrep:usage"),
                       ("detections", "trailgrep:detection")):
        event = engine.events(name)[0]
        # The engine prints a time without a fraction that is zero.
        assert event["_type"] == kind and event["_time"] == "2026-12-24T10:05:00Z"
        assert len(event["_id"]) == 16 and event["_ingest_time"]


def test_a_large_buffer_is_flushed_between_ticks(store, engine, clock):
    service = _service(store, engine, clock, flush_events=3)
    for n in range(3):
        service.write_usage(usage(n))
    assert len(engine.events("usage")) == 3


def test_the_audit_outbox_is_drained_on_every_tick(store, engine, clock):
    service = _service(store, engine, clock)
    service.start()
    made = store.create("saved_queries", {"name": "Root logins", "query": "eventName=ConsoleLogin"},
                        actor={"id": "usr_ana", "type": "user", "name": "ana",
                               "ip": "198.51.100.7", "session_id": "ses_1", "user_id": "usr_ana"})
    store.record_audit("usr_ana", "query.run", outcome="success",
                       detail={"query": "eventName=ConsoleLogin | count", "rows": 1,
                               "bytes_scanned": 4200, "duration_ms": 12, "source": "app",
                               "request_id": "req_7", "indexes": ["main"]})
    assert store.audit_backlog() == 2
    done = service.tick(clock.advance(5))
    assert done["drained"] == 2 and store.audit_backlog() == 0
    created, ran = engine.events("audit")
    assert created["action"] == "saved_query.create" and created["outcome"] == "success"
    assert created["actor"] == {"id": "usr_ana", "type": "user", "name": "ana",
                                "ip": "198.51.100.7", "session": "ses_1", "user_id": "usr_ana"}
    assert created["target"] == {"kind": "saved_queries", "id": made.id, "name": "Root logins"}
    assert created["after"]["query"] == "eventName=ConsoleLogin"
    assert created["event_id"].startswith("aud_") and "id" not in created
    assert created["_id"] == stable_id("audit", created["event_id"])
    assert ran["action"] == "query.run" and ran["request_id"] == "req_7" and ran["source"] == "app"
    assert ran["query"] == {"text": "eventName=ConsoleLogin | count", "indexes": ["main"],
                            "rows": 1, "bytes_scanned": 4200, "duration_ms": 12}
    assert "detail" not in ran
    # nothing new: the next tick writes nothing
    calls = engine.ingest_calls
    assert service.tick(clock.advance(5))["drained"] == 0 and engine.ingest_calls == calls


def test_outbox_events_survive_an_engine_failure(store, engine, clock):
    service = _service(store, engine, clock)
    service.start()
    for n in range(3):
        store.record_audit("usr_1", "auth.login", detail={"n": n})
    engine.down = True
    for _ in range(3):
        assert service.tick(clock.advance(5))["drained"] == 0
    assert store.audit_backlog() == 3 and engine.events("audit") == []
    assert service.writer.buffered() == 0          # they wait in the store, not in memory
    engine.down = False
    assert service.tick(clock.advance(5))["drained"] == 3
    assert [event["detail"]["n"] for event in engine.events("audit")] == [0, 1, 2]
    assert store.audit_backlog() == 0


def test_a_repeated_drain_does_not_index_an_event_twice(store, engine, clock, monkeypatch):
    service = _service(store, engine, clock)
    service.start()
    store.record_audit("usr_1", "auth.login")
    store.record_audit("usr_1", "auth.logout")
    real_ack = store.ack_audit
    monkeypatch.setattr(store, "ack_audit", lambda ids: (_ for _ in ()).throw(
        RuntimeError("database is locked")))
    done = service.tick(clock.advance(5))
    assert done["drained"] == 0 and store.audit_backlog() == 2
    assert len(engine.events("audit")) == 2        # written, but not acknowledged
    monkeypatch.setattr(store, "ack_audit", real_ack)
    assert service.tick(clock.advance(5))["drained"] == 2
    assert [event["action"] for event in engine.events("audit")] == ["auth.login", "auth.logout"]
    assert service.stats()["indexes"]["audit"]["duplicates"] == 2


def test_a_large_outbox_is_drained_in_batches(store, engine, clock, monkeypatch):
    monkeypatch.setattr(sysindex_service, "OUTBOX_BATCH", 4)
    service = _service(store, engine, clock)
    service.start()
    for n in range(10):
        store.record_audit("usr_1", "auth.login", detail={"n": n})
    assert service.tick(clock.advance(5))["drained"] == 10
    assert engine.batches == [("audit", 4), ("audit", 4), ("audit", 2)]


def test_dropped_events_are_counted_and_reported_in_the_audit_index(store, engine, clock):
    service = _service(store, engine, clock, max_events=2, flush_events=100)
    service.start()
    engine.down = True
    for n in range(5):
        service.write_usage(usage(n))
    assert service.tick(clock.advance(5))["loss_reports"] == 0   # cannot report yet
    stats = service.stats()
    assert stats["dropped"] == 3 and stats["indexes"]["usage"]["unreported_dropped"] == 3
    assert stats["buffered"] == 2 and stats["failing"] is True

    engine.down = False
    done = service.tick(clock.advance(5))
    assert done["flushed"] is True and done["loss_reports"] == 1
    assert [event["amount"] for event in engine.events("usage")] == [1003, 1004]
    report = engine.events("audit")[-1]
    assert report["action"] == "sysindex.drop" and report["outcome"] == "failure"
    assert report["target"] == {"kind": "index", "id": "_usage", "name": "_usage"}
    assert report["detail"]["dropped"] == 3 and report["actor"]["type"] == "system"
    assert service.stats()["indexes"]["usage"]["unreported_dropped"] == 0
    assert any("dropped" in line for line in service.logs)
    # reported once
    assert service.tick(clock.advance(5))["loss_reports"] == 0
    assert len([e for e in engine.events("audit") if e["action"] == "sysindex.drop"]) == 1


def test_tick_never_raises(store, engine, clock, monkeypatch):
    service = _service(store, engine, clock)
    monkeypatch.setattr(store, "drain_audit", lambda limit: 1 / 0)
    service.write_usage(usage(1))
    done = service.tick(clock())
    assert done["drained"] == 0 and done["flushed"] is True
    assert "ZeroDivisionError" in service.stats()["last_problem"]


def test_stop_flushes(store, engine, clock):
    service = _service(store, engine, clock)
    service.start()
    service.write_usage(usage(1))
    service.stop()
    assert len(engine.events("usage")) == 1


def test_record_usage_adds_to_the_counters_and_writes_the_event(store, engine, clock):
    service = _service(store, engine, clock)
    service.start()
    service.record_usage("bytes_ingested", 52000, index="main", source_type="aws:cloudtrail",
                         connection_id="con_1")
    service.record_usage("bytes_ingested", 8000, index="main", source_type="aws:cloudtrail",
                         connection_id="con_1")
    service.record_usage("queries", 1, actor="usr_1", source="mcp")
    service.tick(clock.advance(5))
    rows = store.usage("2026-12-24", "2026-12-24", group_by=("index", "source"))
    assert {(r["index"], r["source"]): (r["bytes_ingested"], r["queries_run"]) for r in rows} == {
        ("main", "aws:cloudtrail"): (60000, 0), ("", "mcp"): (0, 1)}
    events = engine.events("usage")
    # identical-looking batches are separate events with separate ids
    assert [e["amount"] for e in events] == [52000, 8000, 1] and len({e["_id"] for e in events}) == 3
    assert events[0]["connection_id"] == "con_1" and events[0]["source_type"] == "aws:cloudtrail"
    assert events[2] == dict(events[2], metric="queries_run", source="mcp",
                             actor={"id": "usr_1", "type": "user"})


def test_the_bill_can_be_recomputed_from_the_usage_index(store, engine, clock):
    service = _service(store, engine, clock)
    service.start()
    for amount, index in ((600000000, "main"), (400000000, "main"), (250000000, "flow")):
        service.record_usage("bytes_ingested", amount, index=index, source_type="custom:json")
    service.record_usage("events_ingested", 12, index="main", source_type="custom:json")
    service.tick(clock.advance(5))
    query = parse("metric=bytes_ingested | stats sum(amount) as bytes by index "
                  "| eval gb = bytes / 1000000000 | sort index")
    result = execute(query, engine, None, None, limit=100, now=clock())
    # the scan also reads the other built-in indexes; only usage events have a metric
    assert result.columns == ["index", "bytes", "gb"]
    assert result.rows == [["flow", 250000000, 0.25], ["main", 1000000000, 1.0]]


def test_resolve_index_names_the_engine_index_and_the_permission():
    audit = resolve_index("_audit")
    assert (audit.index, audit.engine_index, audit.permission, audit.event_type) == (
        "audit", "trailgrep-audit", "audit:read", "trailgrep:audit")
    assert resolve_index("_usage").permission == "usage:read"
    assert resolve_index("_usage").engine_index == "trailgrep-usage"
    detections = resolve_index("_detections")
    assert (detections.index, detections.permission) == ("detections", "alerts:read")
    assert resolve_index("trailgrep-detections") is detections
    assert resolve_index("usage") is resolve_index("_usage")
    assert resolve_index("main") is None and resolve_index("_main") is None
    assert resolve_index(None) is None
    assert SysIndexService.resolve_index("_audit") is audit


def test_events_written_through_the_service_can_be_searched(store, engine, clock):
    service = _service(store, engine, clock)
    service.start()
    service.write_audit({"action": "rule.promote", "actor": {"id": "usr_ana", "name": "ana"},
                         "target": {"kind": "rule", "id": "aws.iam.new-key"}})
    service.tick(clock.advance(5))
    found = execute(parse("_index=audit action=rule.promote ana"), engine, None, None,
                    now=clock())
    assert [event["target"]["id"] for event in found.events] == ["aws.iam.new-key"]
    assert T0 < clock()
