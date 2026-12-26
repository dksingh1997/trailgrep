"""DetectionStore (in memory and on the metadata store), alert triage and delivery."""

import os
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (T0, Transport, arn, bulk_rule, key_event, read_event,  # noqa: E402
                             slack_sink, spec_rule)

from trailgrep.detect import DetectionStore, Deliverer, Evaluator, StoreDetectionStore, deliver  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.store import AlertError, apply_alert_changes  # noqa: E402
from trailgrep.sinks import DeliveryState  # noqa: E402

KEY_RULE = "aws.iam.access-key-created-for-another-user"
READ_RULE = "aws.s3.bulk-object-read"


def _metadata_store():
    from trailgrep.store import Store
    return Store(":memory:", secret_key="test-secret-key-for-detect-0001")


@pytest.fixture(params=["memory", "sqlite"])
def store(request):
    if request.param == "memory":
        return DetectionStore()
    return StoreDetectionStore(_metadata_store())


def _fill(store, events=None, ticks=(120, 180, 240), rules=None):
    evaluator = Evaluator(rules or [spec_rule(), bulk_rule()], store, None)
    for event in events or [key_event(60, actor="alice", _id="k1"),
                            key_event(70, actor="bob", _id="k2"),
                            read_event(80, key="a", _id="r1"), read_event(81, key="b", _id="r2"),
                            read_event(82, key="c", _id="r3")]:
        evaluator.observe(event)
    out = []
    for offset in ticks:
        out.extend(evaluator.tick(T0 + offset))
    assert not evaluator.errors, evaluator.errors
    return out


def test_detections_are_stored_once_and_listed(store):
    out = _fill(store)
    assert len(out) == 9                                   # three groups, three evaluations
    assert store.add_detection(out[0]) is False            # the same id again
    assert store.has_detection(out[0]["detection_id"])
    assert not store.has_detection("d_missing")
    assert store.get_detection("d_missing") is None
    found = store.get_detection(out[0]["detection_id"])
    assert found["title"] == out[0]["title"] and found["samples"] == out[0]["samples"]
    assert len(store.list_detections()) == 9
    assert len(store.list_detections(rule_id=READ_RULE)) == 3
    assert len(store.list_detections(rule_ids=[KEY_RULE, READ_RULE], suppressed=False)) == 3
    assert len(store.list_detections(suppressed=True)) == 6
    assert len(store.list_detections(limit=2)) == 2
    in_range = store.list_detections(start=T0 + 180, end=T0 + 240, time_field="window_end")
    assert {d["window_end"] for d in in_range} == {iso(T0 + 180)}


def test_fired_times_are_the_unsuppressed_evaluations_of_one_group(store):
    out = _fill(store)
    alice = [d for d in out if d["rule_id"] == KEY_RULE
             and d["group"]["userIdentity.arn"] == arn("alice")]
    assert store.fired_times(KEY_RULE, alice[0]["dedup_key"]) == [T0 + 120]
    assert store.fired_times(KEY_RULE, alice[0]["dedup_key"], status="staging") == []
    assert store.fired_times(KEY_RULE, "no-such-key") == []


def test_alerts_open_for_unsuppressed_detections_only(store):
    out = _fill(store)
    alerts = store.all_alerts()
    assert len(alerts) == 3
    assert {alert["status"] for alert in alerts} == {"open"}
    first = [d for d in out if not d["suppressed"]][0]
    alert = store.get_alert(first["alert_id"])
    assert alert["id"].startswith("alr_")
    assert alert["detection_id"] == first["detection_id"]
    assert alert["rule_id"] == first["rule_id"] and alert["severity"] == "high"
    assert alert["title"] == first["title"] and alert["samples"] == first["samples"]
    assert alert["assignee"] is None and alert["notes"] == [] and alert["resolution"] is None
    assert alert["case_id"] is None
    assert store.get_alert("alr_missing") is None


def test_alert_triage(store):
    out = _fill(store)
    alert_id = [d for d in out if not d["suppressed"]][0]["alert_id"]
    later = T0 + 900
    alert = store.update_alert(alert_id, {"status": "acknowledged", "assignee": "bob"},
                               actor="bob", now=later)
    assert alert["status"] == "acknowledged" and alert["assignee"] == "bob"
    assert alert["acknowledged_at"] == iso(later) and alert["acknowledged_by"] == "bob"
    alert = store.update_alert(alert_id, {"note": "Checked with the owner."}, actor="bob",
                               now=later + 60)
    alert = store.update_alert(alert_id, {"note": "Expected change."}, actor="carol",
                               now=later + 120)
    assert [(note["author"], note["text"]) for note in alert["notes"]] == [
        ("bob", "Checked with the owner."), ("carol", "Expected change.")]
    assert alert["notes"][1]["time"] == iso(later + 120)
    alert = store.update_alert(alert_id, {"status": "closed", "verdict": "false_positive",
                                          "case_id": "case_42"}, actor="carol", now=later + 180)
    assert alert["status"] == "closed" and alert["resolution"] == "false_positive"
    assert alert["closed_at"] == iso(later + 180) and alert["closed_by"] == "carol"
    assert alert["case_id"] == "case_42"
    alert = store.update_alert(alert_id, {"status": "open", "assignee": None}, now=later + 240)
    assert alert["status"] == "open" and alert["closed_at"] is None and alert["assignee"] is None
    assert store.get_alert(alert_id) == alert
    assert store.update_alert("alr_missing", {"status": "closed"}) is None


@pytest.mark.parametrize("changes, field", [
    ({"status": "resolved"}, "status"),
    ({"verdict": "meh"}, "verdict"),
    ({"assignee": 5}, "assignee"),
    ({"note": "  "}, "note"),
    ({"case_id": 7}, "case_id"),
    ({"title": "x"}, "title"),
    ({"verdict": "benign", "resolution": "duplicate"}, "verdict"),
    ({}, None),
])
def test_alert_changes_that_cannot_be_made(store, changes, field):
    out = _fill(store)
    alert_id = [d for d in out if not d["suppressed"]][0]["alert_id"]
    before = store.get_alert(alert_id)
    with pytest.raises(AlertError) as caught:
        store.update_alert(alert_id, changes, actor="bob", now=T0 + 900)
    assert caught.value.field == field
    assert store.get_alert(alert_id) == before


def test_every_verdict_is_accepted():
    for verdict in ("true_positive", "false_positive", "benign"):
        alert = apply_alert_changes({"status": "open"}, {"verdict": verdict}, "bob", T0)
        assert alert["resolution"] == verdict


def test_alert_list_filters_and_pages(store):
    events = [key_event(60 + n, actor="user%d" % n, _id="k%d" % n) for n in range(7)]
    out = _fill(store, events, ticks=(120,), rules=[spec_rule()])
    ids = [d["alert_id"] for d in out]
    store.update_alert(ids[0], {"status": "closed", "verdict": "benign"}, "bob", T0 + 300)
    store.update_alert(ids[1], {"status": "acknowledged", "assignee": "bob"}, "bob", T0 + 300)
    assert len(store.all_alerts()) == 7
    assert [a["id"] for a in store.all_alerts(status="closed")] == [ids[0]]
    assert len(store.all_alerts(status=["open", "acknowledged"])) == 6
    assert [a["id"] for a in store.all_alerts(assignee="bob")] == [ids[1]]
    assert len(store.all_alerts(assignee="none")) == 6
    assert len(store.all_alerts(severity="high")) == 7 and store.all_alerts(severity="low") == []
    assert len(store.all_alerts(rule_id=KEY_RULE)) == 7 and store.all_alerts(rule_id="x.y.z") == []
    assert len(store.all_alerts(tag="attack.persistence")) == 7
    assert store.all_alerts(tag="attack.impact") == []
    assert len(store.all_alerts(start=T0, end=T0 + 600)) == 7
    assert store.all_alerts(start=T0 + 600) == [] and store.all_alerts(end=T0) == []
    seen, cursor = [], None
    for _ in range(5):
        page, cursor = store.list_alerts(limit=3, cursor=cursor)
        seen.extend(alert["id"] for alert in page)
        if cursor is None:
            break
    assert sorted(seen) == sorted(ids) and len(seen) == 7
    page, cursor = store.list_alerts(tag="attack.persistence", limit=5)
    assert len(page) == 5 and cursor
    page, cursor = store.list_alerts(tag="attack.persistence", limit=5, cursor=cursor)
    assert len(page) == 2 and cursor is None


# --------------------------------------------------------------------------- delivery


def test_deliver_sends_to_the_sinks_the_rule_names(store):
    out = _fill(store, ticks=(120,), rules=[spec_rule()])
    detection = out[0]
    transport = Transport()
    sinks = [slack_sink("secops-slack"), slack_sink("other-slack")]
    records = deliver(detection, sinks, store, rule=spec_rule().to_dict(),
                      alert_id=detection["alert_id"], transport=transport,
                      sleep=lambda seconds: None, now=lambda: T0 + 130, state=DeliveryState())
    assert [(r["sink_name"], r["status"]) for r in records] == [("secops-slack", "delivered")]
    assert len(transport.requests) == 1
    stored = store.list_deliveries(alert_id=detection["alert_id"])
    assert len(stored) == 1
    record = stored[0]
    assert record["detection_id"] == detection["detection_id"] and record["rule_id"] == KEY_RULE
    assert record["sink_id"] == "snk_secops-slack" and record["http_status"] == 200
    assert len(record["attempts"]) == 1 and record["time"] == iso(T0 + 130)
    assert "hooks.slack.com/services" not in repr(record)         # no secret in the record
    assert store.list_deliveries(sink_id="snk_other-slack") == []
    assert store.list_deliveries(detection_id=detection["detection_id"], limit=5) == stored


def test_delivery_retries_and_records_every_attempt(store):
    out = _fill(store, ticks=(120,), rules=[spec_rule()])
    transport = Transport(500, "timeout", 200)
    slept = []
    records = deliver(out[0], [slack_sink()], store, transport=transport, sleep=slept.append,
                      now=lambda: T0 + 130, state=DeliveryState())
    assert records[0]["status"] == "delivered"
    assert [attempt["status"] for attempt in records[0]["attempts"]] == ["failed", "failed",
                                                                         "delivered"]
    assert len(slept) == 2 and len(transport.requests) == 3
    failing = Transport(500, 500, 500, 500, 500)
    records = deliver(out[1], [slack_sink()], store, transport=failing, sleep=slept.append,
                      now=lambda: T0 + 131, state=DeliveryState())
    assert records[0]["status"] == "failed" and len(records[0]["attempts"]) == 4
    assert [r["status"] for r in store.list_deliveries()] == ["delivered", "failed"]


def test_an_unknown_sink_name_is_recorded_as_a_failure(store):
    out = _fill(store, ticks=(120,), rules=[spec_rule(sinks=["nowhere"])])
    transport = Transport()
    records = deliver(out[0], [slack_sink()], store, transport=transport,
                      state=DeliveryState())
    assert [(r["status"], r["reason"], r["sink_name"]) for r in records] == [
        ("failed", "unknown_sink", "nowhere")]
    assert transport.requests == []
    assert store.list_deliveries()[0]["reason"] == "unknown_sink"


def test_a_rule_without_sinks_is_offered_to_every_sink(store):
    out = _fill(store, events=[read_event(60 + n, key="k%d" % n) for n in range(3)],
                ticks=(120,), rules=[bulk_rule()])                       # severity: medium
    transport = Transport()
    sinks = [slack_sink("all"), slack_sink("only-critical", min_severity="critical"),
             slack_sink("off", enabled=False)]
    records = deliver(out[0], sinks, store, transport=transport, sleep=lambda s: None,
                      now=lambda: T0 + 130, state=DeliveryState())
    assert {r["sink_name"]: r["status"] for r in records}["all"] == "delivered"
    assert len(transport.requests) == 1
    assert all(r["status"] != "delivered" for r in records if r["sink_name"] != "all")


def test_the_deliverer_queues_and_drains(store):
    transport = Transport()
    deliverer = Deliverer(store, lambda: [slack_sink()], transport=transport,
                          sleep=lambda s: None, now=lambda: T0 + 200)
    evaluator = Evaluator([spec_rule()], store, None, deliverer=deliverer)
    evaluator.observe(key_event(60, actor="alice"))
    evaluator.observe(key_event(61, actor="bob"))
    out = evaluator.tick(T0 + 120)
    assert len(out) == 2 and deliverer.pending == 2 and transport.requests == []
    assert len(deliverer.drain(limit=1)) == 1 and deliverer.pending == 1
    assert len(deliverer.drain()) == 1 and deliverer.pending == 0
    assert deliverer.sent == 2 and len(transport.requests) == 2
    alert_ids = sorted(record["alert_id"] for record in store.list_deliveries())
    assert alert_ids == sorted(d["alert_id"] for d in out)


def test_a_slow_sink_never_blocks_evaluation():
    store = DetectionStore()
    release = threading.Event()
    started = threading.Event()

    def stuck(request):
        from trailgrep.sinks import Response
        started.set()
        assert release.wait(10), "the test never released the transport"
        return Response(200, {}, b"ok")

    deliverer = Deliverer(store, [slack_sink()], transport=stuck, sleep=lambda s: None,
                          now=lambda: T0 + 200)
    evaluator = Evaluator([spec_rule(dedup="1m")], store, None, deliverer=deliverer)
    deliverer.start()
    try:
        assert deliverer.running
        evaluator.observe(key_event(60))
        begin = time.perf_counter()
        first = evaluator.tick(T0 + 120)
        assert started.wait(5)                    # the worker is now inside the stuck transport
        second = evaluator.tick(T0 + 180)         # evaluation goes on meanwhile
        elapsed = time.perf_counter() - begin
        assert len(first) == 1 and len(second) == 1
        assert elapsed < 5 and store.list_deliveries() == []
        assert len(store.all_alerts()) == 2
    finally:
        release.set()
        deadline = time.time() + 5
        while deliverer.pending and time.time() < deadline:
            time.sleep(0.01)
        deliverer.stop()
    assert not deliverer.running
    deliverer.drain()
    assert [r["status"] for r in store.list_deliveries()] == ["delivered", "delivered"]


def test_a_full_queue_is_recorded_not_raised():
    store = DetectionStore()
    deliverer = Deliverer(store, [slack_sink()], transport=Transport(), max_queue=1)
    detection = {"detection_id": "d_one", "rule_id": KEY_RULE, "_time": iso(T0)}
    assert deliverer.submit(detection) is True
    assert deliverer.submit(dict(detection, detection_id="d_two")) is False
    assert deliverer.dropped == 1
    assert [(r["reason"], r["detection_id"]) for r in store.list_deliveries()] == [
        ("queue_full", "d_two")]


def test_a_failing_sink_list_does_not_kill_the_worker_side():
    store = DetectionStore()
    logged = []

    def broken():
        raise RuntimeError("store is locked")

    deliverer = Deliverer(store, broken, transport=Transport(), log=logged.append)
    deliverer.submit({"detection_id": "d_one", "rule_id": KEY_RULE, "_time": iso(T0)})
    assert deliverer.drain() == []
    assert logged and "store is locked" in logged[0]
    assert deliverer.flush() == []
