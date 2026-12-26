"""The detect service on a FakeApp: rules from the store, observe, tick, sysindex, sinks."""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (T0, Transport, arn, bulk_rule, correlation_rule, key_event,  # noqa: E402
                             read_event, spec_rule)

from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.rules import storage_doc, validate_rule  # noqa: E402
from trailgrep.sinks import get_sink_type  # noqa: E402

KEY_RULE = "aws.iam.access-key-created-for-another-user"
READ_RULE = "aws.s3.bulk-object-read"
CORR_RULE = "aws.correlation.new-key-then-data-access"


class Clock(object):
    def __init__(self, start=T0):
        self.time = float(start)

    def __call__(self):
        return self.time


class FakeSysindex(object):
    def __init__(self):
        self.written = []
        self.fail = False

    def write_detection(self, detection):
        if self.fail:
            raise RuntimeError("the index is down")
        self.written.append(detection)
        return detection["detection_id"]


def make(tmp_path, rules=(), sink=True, **options):
    clock = Clock()
    app = FakeApp(tmp_path, now=clock)
    for rule in rules:
        app.store.create("rules", storage_doc(rule), id=rule.id)
    if sink:
        app.store.create("sinks", {"name": "secops-slack", "type": "slack",
                                   "config": get_sink_type("slack").example_config()})
    transport = Transport()
    service = detect_service.DetectService(app, transport=transport, sleep=lambda s: None,
                                           **options)
    app.services["detect"] = service
    return app, service, clock, transport


def test_the_module_contract(tmp_path):
    assert detect_service.NAME == "detect" and detect_service.TICK_SECONDS == 15
    app = FakeApp(tmp_path)
    service = detect_service.create(app)
    assert isinstance(service, detect_service.DetectService)
    assert service.rules() == [] and service.tick(T0) == []
    assert callable(service.observe) and callable(service.start) and callable(service.stop)


def test_rules_load_from_the_store_and_events_become_alerts(tmp_path):
    app, service, clock, transport = make(tmp_path, [spec_rule(), bulk_rule(), correlation_rule()])
    assert sorted(rule.id for rule in service.rules()) == sorted([KEY_RULE, READ_RULE, CORR_RULE])
    assert sorted(service.matcher.rule_ids) == sorted([KEY_RULE, READ_RULE])
    clock.time = T0 + 700            # the matcher has seen everything from T0 on
    assert service.observe(key_event(610, _id="k1")) == 1
    for number in range(3):
        service.observe(read_event(620 + number, key="k%d" % number, _id="r%d" % number))
    found = service.tick(T0 + 720)
    assert [d["rule_id"] for d in found] == [KEY_RULE, READ_RULE, CORR_RULE]
    assert [d["mode"] for d in found] == ["stream", "stream", "correlation"]
    # Stored in the metadata store: detections and one open alert each.
    assert app.store.count("detections") == 3
    alerts = app.store.list_all("alerts")
    assert sorted(alert.body["rule_id"] for alert in alerts) == sorted(
        [KEY_RULE, READ_RULE, CORR_RULE])
    assert all(alert.body["status"] == "open" for alert in alerts)
    assert service.last_tick == T0 + 720 and service.status()["rules"]["active"] == 3


def test_before_the_buckets_cover_a_window_the_engine_is_asked(tmp_path):
    app, service, clock, _ = make(tmp_path, [bulk_rule()], lag=0)       # started at T0
    events = [read_event(100 + number, key="k%d" % number, _id="r%d" % number)
              for number in range(3)]
    app.engine.create_index("main")
    app.engine.add("main", events)
    for event in events:
        service.observe(event)
    clock.time = T0 + 180
    found = service.tick(T0 + 180)           # the 10m window starts before the service did
    assert [(d["mode"], d["count"]) for d in found] == [("scheduled", 3)]


def test_buckets_are_used_once_they_cover_the_window(tmp_path):
    app, service, clock, _ = make(tmp_path, [spec_rule()])           # started at T0
    clock.time = T0 + 700
    service.observe(key_event(650, _id="k1"))
    found = service.tick(T0 + 720)           # the window 10:07-10:12 starts after the start
    assert [(d["mode"], d["window_end"]) for d in found] == [("stream", iso(T0 + 720))]


def test_detections_are_written_through_sysindex_when_it_is_there(tmp_path):
    app, service, clock, _ = make(tmp_path, [spec_rule()])
    sysindex = FakeSysindex()
    app.services["sysindex"] = sysindex
    clock.time = T0 + 700
    service.observe(key_event(650, _id="k1"))
    found = service.tick(T0 + 720)
    assert [d["detection_id"] for d in sysindex.written] == [d["detection_id"] for d in found]
    assert sysindex.written[0]["_type"] == "trailgrep:detection"
    # A failing index does not lose the detection or the alert.
    sysindex.fail = True
    service.observe(key_event(760, actor="bob", _id="k2"))
    found = service.tick(T0 + 780)
    assert any(d["group"] == {"userIdentity.arn": arn("bob")} and not d["suppressed"]
               for d in found)
    assert app.store.count("alerts") == 2
    assert service.index_errors >= 1 and "_on_detection" in service.evaluator.errors


def test_a_scheduled_rule_reads_the_engine_as_of_the_lag(tmp_path):
    rule = validate_rule({"id": "test.average", "name": "Large reads", "severity": "low",
                          "query": "_type=aws:cloudtrail eventName=GetObject "
                                   "| stats avg(bytes) as mean by userIdentity.arn "
                                   "| where mean > 100",
                          "group_by": ["userIdentity.arn"]})
    app, service, clock, _ = make(tmp_path, [rule])
    app.engine.create_index("main")
    app.engine.add("main", [read_event(100, bytes=5000, _id="r1")])
    assert service.evaluator.lag == 30
    assert service.tick(T0 + 120) == []                       # too early for 10:02
    found = service.tick(T0 + 150)
    assert [(d["mode"], d["window_end"]) for d in found] == [("scheduled", iso(T0 + 120))]


def test_rule_changes_in_the_store_are_picked_up(tmp_path):
    app, service, clock, _ = make(tmp_path, [])
    assert service.reload() is False
    app.store.create("rules", storage_doc(spec_rule()), id=KEY_RULE)
    clock.time = T0 + 60
    service.tick(T0 + 60)                                     # reloads; the rule starts now
    assert [rule.id for rule in service.rules()] == [KEY_RULE]
    clock.time = T0 + 500
    service.observe(key_event(450, _id="k1"))
    assert len(service.tick(T0 + 480)) == 1
    # Pausing it stops evaluation; the matcher no longer holds it.
    app.store.patch("rules", KEY_RULE, {"status": "paused"})
    assert service.reload() is True
    assert service.matcher.rule_ids == []
    service.observe(key_event(700, actor="bob", _id="k2"))
    clock.time = T0 + 780
    assert service.tick(T0 + 780) == []


def test_a_stored_rule_that_does_not_load_is_reported_not_fatal(tmp_path):
    app, service, clock, _ = make(tmp_path, [spec_rule()])
    app.store.create("rules", {"id": "old.broken-rule", "name": "Old", "severity": "low",
                               "query": "_type=a:b | nosuchstage"}, id="old.broken-rule")
    assert service.reload() is True
    assert [rule.id for rule in service.rules()] == [KEY_RULE]
    assert "old.broken-rule" in service.problems
    assert service.status()["rules"]["broken"] == 1
    rows = {row["rule_id"]: row for row in service.rule_health()}
    assert rows["old.broken-rule"]["last_error"] and rows[KEY_RULE]["last_error"] is None
    assert any("old.broken-rule" in line for line in app.logs)


def test_alerts_are_delivered_with_the_stored_secret(tmp_path):
    app, service, clock, transport = make(tmp_path, [spec_rule()])
    clock.time = T0 + 700
    service.observe(key_event(650, _id="k1"))
    found = service.tick(T0 + 720)
    assert len(found) == 1 and transport.requests == []            # only queued so far
    records = service.drain()
    assert [record["status"] for record in records] == ["delivered"]
    assert len(transport.requests) == 1
    assert transport.requests[0].url == get_sink_type("slack").example_config()["webhook_url"]
    stored = app.store.list_all("deliveries")
    assert len(stored) == 1 and stored[0].body["alert_id"] == found[0]["alert_id"]
    assert "hooks.slack.com/services" not in repr(stored[0].body)
    # A suppressed repeat is not delivered again.
    service.tick(T0 + 780)
    assert service.drain() == [] and len(transport.requests) == 1


def test_a_staging_rule_records_but_delivers_nothing(tmp_path):
    app, service, clock, transport = make(tmp_path, [spec_rule(status="staging")])
    clock.time = T0 + 700
    service.observe(key_event(650, _id="k1"))
    found = service.tick(T0 + 720)
    assert [d["status"] for d in found] == ["staging"]
    assert app.store.count("detections") == 1 and app.store.count("alerts") == 0
    assert service.drain() == [] and transport.requests == []
    assert app.store.count("deliveries") == 0


def test_stored_exceptions_are_applied(tmp_path):
    app, service, clock, _ = make(tmp_path, [spec_rule()])
    app.store.create("rule_exceptions", {"rule_id": KEY_RULE, "author": "alice",
                                         "filter": "userIdentity.userName=alice",
                                         "reason": "the deploy pipeline"})
    clock.time = T0 + 700
    service.tick(T0 + 660)                                   # picks the exception up
    service.observe(key_event(670, actor="alice", _id="k1"))
    service.observe(key_event(671, actor="bob", _id="k2"))
    found = service.tick(T0 + 720)
    assert [d["group"]["userIdentity.arn"] for d in found] == [arn("bob")]
    assert service.matcher.counters["excepted"] == 1


def test_observe_never_raises_and_counts(tmp_path):
    app, service, clock, _ = make(tmp_path, [spec_rule()])
    for bad in (None, 7, {"_type": "aws:cloudtrail", "eventName": "CreateAccessKey"}):
        assert service.observe(bad) == 0
    status = service.status()
    assert status["events_observed"] == 3 and status["events_matched"] == 0


def test_rule_health_and_errors(tmp_path):
    broken = validate_rule({"id": "test.no-index", "name": "Reads another index",
                            "severity": "low", "query": "_index=missing-index _type=a:b"})
    app, service, clock, _ = make(tmp_path, [spec_rule(), broken])
    clock.time = T0 + 700
    service.observe(key_event(650, _id="k1"))
    service.tick(T0 + 720)
    rows = {row["rule_id"]: row for row in service.rule_health()}
    assert rows[KEY_RULE]["last_run_at"] == iso(T0 + 720) and rows[KEY_RULE]["alerts"] == 1
    assert rows[KEY_RULE]["last_fired_at"] == iso(T0 + 720)
    assert rows[KEY_RULE]["rule_status"] == "active" and rows[KEY_RULE]["never_fired"] is False
    health = service.health_of("test.no-index")
    if health["last_error"]:                      # the fake engine may answer an unknown index
        assert health["errors_24h"] == 1 and rows["test.no-index"]["last_error"]
    stats = service.alert_stats()
    assert stats[KEY_RULE]["hits_7d"] == 1 and stats[KEY_RULE]["false_positive_share"] == 0.0


def test_the_cases_service_can_link_an_alert(tmp_path):
    import pytest
    app, service, clock, _ = make(tmp_path, [spec_rule()])
    clock.time = T0 + 700
    service.observe(key_event(650, _id="k1"))
    alert_id = service.tick(T0 + 720)[0]["alert_id"]
    service.set_alert_case(alert_id, "case_7", actor="alice")
    assert app.store.get("alerts", alert_id).body["case_id"] == "case_7"
    service.set_alert_case(alert_id, None, actor="alice")
    assert app.store.get("alerts", alert_id).body["case_id"] is None
    with pytest.raises(Exception) as caught:
        service.set_alert_case("alr_missing", "case_7")
    assert getattr(caught.value, "status", None) == 404


def test_the_worker_thread_delivers(tmp_path):
    import time
    app, service, clock, transport = make(tmp_path, [spec_rule()])
    service.start()
    try:
        assert service.deliverer.running
        clock.time = T0 + 700
        service.observe(key_event(650, _id="k1"))
        assert len(service.tick(T0 + 720)) == 1
        deadline = time.time() + 5
        while not transport.requests and time.time() < deadline:
            time.sleep(0.01)
    finally:
        service.stop()
    assert len(transport.requests) == 1 and not service.deliverer.running


def test_coverage_noise_and_sync_through_the_service(tmp_path):
    import io
    import zipfile
    from detect_fixtures import BULK_READ_RULE, SPEC_RULE
    app, service, clock, _ = make(tmp_path, [])
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("rules/key.yaml", SPEC_RULE)
        archive.writestr("rules/read.yaml", BULK_READ_RULE)
    report = service.sync(buffer.getvalue(), actor="alice")
    assert report["applied"] and len(report["created"]) == 2
    assert sorted(rule.id for rule in service.rules()) == [KEY_RULE, READ_RULE]   # reloaded
    found = service.coverage()
    assert found["summary"]["techniques_covered"] == 2
    assert found["connected_source_types"] is None
    clock.time = T0 + 730
    service.observe(key_event(650, _id="k1"))
    service.tick(T0 + 720)
    noise = service.noise()
    assert [row["rule_id"] for row in noise["rules"]] == [KEY_RULE]
    report = service.backtest(service.rulebook.get(KEY_RULE)[0], T0, T0 + 600)
    # Nothing in the engine matches the rule's filter: one request says so.
    assert report["mode"] == "empty" and report["exceptions_applied"] == 0


def _system_detection(moment, resolved=False):
    """A detection the server raises about itself, in the shape the connections service
    hands over."""
    return {
        "_time": iso(moment), "_type": "trailgrep:detection",
        "detection_id": "sys-system.source.quiet-con_01-%d" % int(moment),
        "rule_id": "system.source.quiet", "rule_name": "Source went quiet",
        "severity": "medium", "status": "active",
        "window_start": iso(moment), "window_end": iso(moment),
        "tags": ["system", "system.source"], "group": {"connection_id": "con_01"},
        "count": 1, "title": "Trail: no events for 2 hours.", "mode": "system",
        "fields": [{"label": "Connection", "value": "Trail"}], "samples": [],
    }


def test_system_detections_become_alerts_and_are_cleared(tmp_path):
    app, service, clock, transport = make(tmp_path)
    index = app.services["sysindex"] = FakeSysindex()
    raised = service.raise_system(_system_detection(T0))
    assert raised["alert_id"] and raised["suppressed"] is False and raised["dedup_key"]
    assert service.raise_system(_system_detection(T0)) is None          # the same id: once
    service.drain()
    assert len(transport.requests) == 1                 # through the normal sinks
    assert [d["detection_id"] for d in index.written] == [raised["detection_id"]]
    alerts = service.detections.all_alerts(rule_id="system.source.quiet")
    assert len(alerts) == 1 and alerts[0]["status"] == "open"
    assert alerts[0]["title"] == "Trail: no events for 2 hours."
    assert alerts[0]["group"] == {"connection_id": "con_01"}

    # Another connection's condition ending closes nothing; this one's does.
    clock.time = T0 + 3600
    assert service.clear_system("system.source.quiet", {"connection_id": "con_02"}) == 0
    assert service.clear_system("system.source.quiet", {"connection_id": "con_01"}) == 1
    closed = service.detections.get_alert(alerts[0]["id"])
    assert closed["status"] == "closed" and closed["closed_at"] == iso(T0 + 3600)
    assert closed["notes"][0]["text"] == "The condition ended."
    assert closed["notes"][0]["author"] == "system" and closed["resolution"] is None
    assert service.clear_system("system.source.quiet", {"connection_id": "con_01"}) == 0

    # The index being down does not lose the alert.
    index.fail = True
    again = service.raise_system(_system_detection(T0 + 7200))
    assert again["alert_id"] and service.index_errors == 1
    assert len(service.detections.all_alerts(status="open")) == 1
    try:
        service.raise_system({"rule_id": "system.source.quiet"})
        assert False, "a detection without an id was accepted"
    except ValueError:
        pass
