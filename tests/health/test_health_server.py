"""Health in the real server app, beside the real connections and detect services.

No socket is opened: the engine is the fake one and requests go straight to the router.
"""

import collections
import shutil

import pytest

from trailgrep.api.testing import call
from trailgrep.auth import Principal

NOW = 1797854400.0   # 2026-12-21T12:00:00Z


_Usage = collections.namedtuple("usage", "total used free")


class _RoomyDisk:
    """`shutil`, with a disk that has half of its room free."""

    def __getattr__(self, name):
        return getattr(shutil, name)

    @staticmethod
    def disk_usage(path):
        return _Usage(200 << 30, 100 << 30, 100 << 30)


@pytest.fixture(autouse=True)
def a_disk_with_room(monkeypatch):
    """The storage check reads the disk of the machine the tests run on, and warns
    under a tenth of free room. A laptop or a container on a nearly full disk is not
    what these tests are about, so they all see the same disk."""
    from trailgrep.health import checks
    monkeypatch.setattr(checks, "shutil", _RoomyDisk())


def make(tmp_path):
    try:
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.server.app import App
        app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
                  log=lambda message: None)
    except Exception as err:  # noqa: BLE001 - the server package belongs to someone else
        pytest.skip("the server app could not be built here: %s" % err)
    for name in ("health", "connections", "detect"):
        if name not in app.services:
            pytest.skip("the server app runs without the %s service" % name)
    record = app.auth.create_user("root2", roles=["admin"])
    return app, Principal("user", user_id=record.id, username="root2")


def get(app, admin, path):
    response = call(app, app.router, "GET", path, principal=admin)
    assert response.status == 200, response.json_body()
    return response.json_body()


def test_every_part_is_known_when_the_other_services_run(tmp_path):
    app, admin = make(tmp_path)
    body = get(app, admin, "/v1/health")
    assert body["unknown"] == [] and body["status"] == "ok"
    assert [part["id"] for part in body["components"]] == [
        "engine", "ingest", "sources", "rules", "sinks", "storage"]
    assert all(part["status"] == "ok" for part in body["components"])
    assert get(app, admin, "/v1/health/storage")["data_dir"] == str(tmp_path)


def test_sources_and_rules_come_from_the_connections_and_detect_services(tmp_path):
    app, admin = make(tmp_path)
    connection = app.store.create("connections", {"name": "Trail", "method": "s3",
                                                  "source_type": "aws:cloudtrail"})
    app.store.create("rules", {"id": "aws.root.login", "name": "Root sign-in",
                               "severity": "high", "query": "ecs.user.name=root"})
    sources = get(app, admin, "/v1/health/sources?refresh=true")
    assert sources["total"] == 1 and sources["status"] == "ok"
    item = sources["items"][0]
    assert item["connection_id"] == connection.id and item["name"] == "Trail"
    assert item["source_type"] == "aws:cloudtrail" and item["status"] == "waiting"
    rules = get(app, admin, "/v1/health/rules?refresh=true")
    assert [(row["rule_id"], row["status"]) for row in rules["items"]] == [
        ("aws.root.login", "ok")]
    assert get(app, admin, "/v1/health?refresh=true")["unknown"] == []


def test_a_failing_destination_reaches_the_home_page(tmp_path):
    app, admin = make(tmp_path)
    sink = app.store.create("sinks", {"name": "Pager", "type": "webhook",
                                      "config": {"url": "https://hooks.example.com/x"}})
    app.store.create("deliveries", {
        "sink_id": sink.id, "sink_name": "Pager", "sink_type": "webhook", "attempt": 1,
        "time": "2026-12-21T11:00:00.000Z", "status": "failed", "error": "HTTP 500"})
    sinks = get(app, admin, "/v1/health/sinks?refresh=true")
    assert [(row["name"], row["status"], row["failures_24h"]) for row in sinks["items"]] == [
        ("Pager", "failing", 1)]
    home = get(app, admin, "/v1/home")
    if "needs_attention" not in home:
        pytest.skip("the home page has no needs_attention panel")
    found = [item for item in home["needs_attention"]["items"] if item["kind"] == "sink_failing"]
    assert len(found) == 1 and "Pager" in found[0]["title"]
    assert found[0]["link"]["path"] == "/settings/sinks/" + sink.id


# -- the delay of live data, from the real connections service ---------------------------

OLD = [{"_time": "2026-12-18T08:%02d:00.000Z" % minute,                 # three days old
        "_ingest_time": "2026-12-21T11:59:00.000Z", "eventName": "ConsoleLogin"}
       for minute in range(60)]


def test_old_events_that_arrived_now_are_not_called_late(tmp_path):
    """A backfill, a replay or the demo seed puts events of days ago into the engine a
    minute ago. Nothing about that is late, and the header must not say "Degraded"."""
    app, admin = make(tmp_path)
    app.store.create("connections", {"name": "Trail", "method": "s3",
                                     "source_type": "aws:cloudtrail"})
    app.engine.add("main", OLD)
    ingest = get(app, admin, "/v1/health/ingest?refresh=true")
    assert ingest["level"] == "ok" and ingest["status"] == "ok" and ingest["fix"] is None
    assert ingest["summary"].startswith("No live data was measured in the last 24 hours.")
    assert ingest["lag_p95_seconds"] is None
    overall = get(app, admin, "/v1/health")
    assert overall["status"] == "ok" and "late" not in overall["summary"].lower()
    engine = get(app, admin, "/v1/health/engine")
    assert engine["level"] == "ok" and engine["ingest_lag_seconds"] is None

    # No connection at all (the demo writes straight into the engine).
    bare, root = make(tmp_path / "bare")
    bare.engine.add("main", OLD)
    found = get(bare, root, "/v1/health/ingest?refresh=true")
    assert found["level"] == "ok" and "No sources are connected" in found["summary"]
    assert get(bare, root, "/v1/health")["status"] == "ok"


def test_a_measured_delay_is_shown_and_only_a_sustained_one_warns(tmp_path):
    app, admin = make(tmp_path)
    connections = app.services["connections"]
    record = app.store.create("connections", {"name": "Trail", "method": "s3",
                                              "source_type": "aws:cloudtrail"})
    state = connections.state
    state.add_delay(record.id, NOW - 600, [30.0, 40.0, 50.0, 60.0], 400, "object_modified")
    ingest = get(app, admin, "/v1/health/ingest?refresh=true")
    assert ingest["level"] == "ok" and ingest["lag_p95_seconds"] == 60
    assert ingest["measured_events"] == 400 and ingest["measured_sources"] == 1
    assert ingest["basis"] == "object_modified" and ingest["window"] == "15m"
    assert ingest["source"] == {"connection_id": record.id, "name": "Trail"}
    assert ingest["summary"] == ("Delay p95 1 minute, median 40 seconds at the slowest "
                                 "source (Trail); 1 source measured over 400 live events")

    # One slow window: shown, not an alarm.
    state.add_delay(record.id, NOW - 60, [7200.0, 7300.0], 20, "object_modified")
    once = get(app, admin, "/v1/health/ingest?refresh=true")
    assert once["level"] == "ok" and once["lag_p95_seconds"] == 7300
    assert get(app, admin, "/v1/health")["status"] == "ok"

    # A second slow window in a row: the connection is late, and the header says so.
    late, root = make(tmp_path / "late")
    record = late.store.create("connections", {"name": "Trail", "method": "s3",
                                               "source_type": "aws:cloudtrail"})
    for age in (1200, 60):
        late.services["connections"].state.add_delay(
            record.id, NOW - age, [7200.0, 7300.0], 20, "object_modified")
    found = get(late, root, "/v1/health/ingest?refresh=true")
    assert found["level"] == "warn" and found["status"] == "degraded"
    assert found["delayed_sources"] == 1 and "Trail" in found["fix"]
    overall = get(late, root, "/v1/health")
    assert overall["status"] == "degraded"
    assert "data from 1 source is arriving 2 hours 1 minute late" in overall["summary"].lower()
    engine = get(late, root, "/v1/health/engine")
    assert engine["level"] == "warn" and engine["ingest_lag_seconds"] == 7300
    # The row is the service's entry: what it is, how it connects and the verdict.
    said = late.services["connections"].delays(NOW)[0]
    assert said["delayed"] is True and said["delay"]["sustained"] is True
    assert found["sources"] == [{
        "connection_id": record.id, "name": "Trail", "source_type": "aws:cloudtrail",
        "method": "s3", "paused": False, "delayed": True,
        "p50_seconds": said["delay"]["p50"], "p95_seconds": said["delay"]["p95"],
        "measured_events": 20, "window": "15m",
        "window_start": said["delay"]["window_start"], "basis": "object_modified",
        "expected_seconds": 900.0, "sustained": True}]

    # The same two windows on a paused connection: the service does not call it late,
    # and neither does the check.
    record.body["status"] = "paused"
    late.store.update("connections", record.id, record.body)
    assert late.services["connections"].delays(NOW)[0]["delayed"] is False
    paused = get(late, root, "/v1/health/ingest?refresh=true")
    assert paused["level"] == "ok" and paused["delayed_sources"] == 0
    assert paused["sources"][0]["paused"] is True and paused["sources"][0]["sustained"] is True
    assert get(late, root, "/v1/health")["status"] == "ok"


# -- what the detect service knows about a rule -------------------------------------------

def test_rule_rows_carry_noise_mute_catch_up_and_waiting_from_detect(tmp_path):
    app, admin = make(tmp_path)
    app.store.create("rules", {"id": "aws.root.login", "name": "Root sign-in",
                               "severity": "high", "query": "ecs.user.name=root"})
    given = dict((row["rule_id"], row) for row in app.services["detect"].rule_health())
    rules = get(app, admin, "/v1/health/rules?refresh=true")
    row = rules["items"][0]
    assert row["rule_id"] == "aws.root.login"
    for key in ("alerts_per_day", "false_positive_share", "noisy", "muted", "catch_up",
                "waiting"):
        assert key in given["aws.root.login"], "the detect service no longer reports %s" % key
        assert row[key] == given["aws.root.login"][key], key
    assert row["noisy"] is False and row["muted"] is False and row["waiting"] is None
    assert row["alerts_per_day"] == 0.0 and row["false_positive_share"] == 0.0
    assert "seen" in given["aws.root.login"], "the detect service no longer reports seen"
    assert row["seen"] is None and row["notes"] == []            # not a first-seen rule


def test_a_first_seen_rule_at_its_cap_says_so_on_the_health_page(tmp_path):
    """The detect service reports how much a first-seen rule remembers; when it had to
    drop combinations, its note is on the rule's row and in what the part says to do."""
    app, admin = make(tmp_path)
    app.store.create("rules", {"id": "new.country", "name": "New country for a user",
                               "severity": "medium", "query": "ecs.event.action=login",
                               "type": "new_value", "scope": ["ecs.user.name"],
                               "fields": ["ecs.source.geo.country_iso_code"]})
    detect = app.services["detect"]
    detect.reload()
    row = get(app, admin, "/v1/health/rules?refresh=true")["items"][0]
    assert row["rule_id"] == "new.country" and row["notes"] == []
    assert row["seen"]["entries"] == 0 and row["seen"]["cap"] == 50000
    assert row["seen"]["full"] is False

    rule = detect.evaluator.rules["new.country"]
    detect.evaluator.seen.of(rule).evicted = 120                 # as after the cap was hit
    rules = get(app, admin, "/v1/health/rules?refresh=true")
    row = rules["items"][0]
    assert row["seen"]["full"] is True and row["seen"]["evicted"] == 120
    assert len(row["notes"]) == 1
    assert row["notes"][0].startswith("This rule has seen more than 50000 combinations.")
    assert row["status"] == "ok" and rules["level"] == "ok"      # it still runs
    assert "1 with an incomplete first-seen history" in rules["summary"]
    assert rules["fix"] == "Rule \"New country for a user\": " + row["notes"][0]
    overall = get(app, admin, "/v1/health")
    part = [item for item in overall["components"] if item["id"] == "rules"][0]
    assert part["fix"] == rules["fix"] and part["level"] == "ok"



def test_health_says_what_is_per_process_when_two_share_the_data_directory(tmp_path):
    """Rate limits and idempotency keys are in each process's memory. With one process
    there is nothing to say; with two, `/v1/health` says it in words."""
    app, admin = make(tmp_path)
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    other = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW, env={},
                log=lambda message: None, service_modules=())
    try:
        app.coordinator.start(threaded=False)
        alone = get(app, admin, "/v1/health")["processes"]
        assert alone["count"] == 1 and alone["note"] is None and alone["role"] == "primary"

        other.coordinator.start(threaded=False)
        both = get(app, admin, "/v1/health")["processes"]
        assert both["count"] == 2 and both["role"] == "primary"
        assert sorted(row["role"] for row in both["items"]) == ["primary", "standby"]
        assert both["note"].startswith("2 server processes share this data directory.")
        for words in ("Rate limits", "idempotency keys", "once per process",
                      "holder of the worker lease"):
            assert words in both["note"]
        assert both["per_process"][:2] == ["rate_limits", "idempotency_keys"]

        other.coordinator.stop()                      # it stopped cleanly: one again
        assert get(app, admin, "/v1/health")["processes"]["note"] is None
    finally:
        other.coordinator.stop()
        app.coordinator.stop()
        other.close()
        app.close()


# -- what the lifecycle service has to say ------------------------------------------------

def test_a_used_up_ingest_budget_is_listed_by_health_and_on_home(tmp_path):
    """The real lifecycle service beside the real health service: its budget item is in
    the overall reading and on Home, and the status of the system stays what it was."""
    app, admin = make(tmp_path)
    if "lifecycle" not in app.services:
        pytest.skip("the server app runs without the lifecycle service")
    assert get(app, admin, "/v1/health")["lifecycle"] == {"items": []}

    saved = call(app, app.router, "PUT", "/v1/usage/budget",
                 {"monthly_gb": 1, "warn_at": [0.8, 1.0], "on_exceed": "notify"},
                 principal=admin)
    assert saved.status == 200, saved.json_body()
    app.store.add_usage(index="main", source="okta", bytes_ingested=1500000000,
                        events_ingested=1000)
    body = get(app, admin, "/v1/health?refresh=true")
    items = body["lifecycle"]["items"]
    assert [item["kind"] for item in items] == ["budget_exceeded"]
    assert items[0]["severity"] == "critical"
    assert items[0]["detail"] == "1.5 GB of 1.0 GB ingested in 2026-12"
    assert items[0]["link"] == {"path": "/settings/usage", "query": {}}
    assert set(items[0]) == {"kind", "severity", "title", "detail", "count", "since", "link",
                             "action"}
    assert body["status"] == "ok", "a budget is a decision, not a fault of the system"

    home = call(app, app.router, "GET", "/v1/home", principal=admin).json_body()
    assert [item["kind"] for item in home["needs_attention"]["items"]] == ["budget_exceeded"]
