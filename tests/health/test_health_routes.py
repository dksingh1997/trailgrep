"""The health service (history, Home panels) and the health routes."""

from trailgrep.api import Router
from trailgrep.api.routes import health as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.auth.scope import DataScope, Grant
from trailgrep.health import service as health_service

T0 = 1797854400.0   # 2026-12-21T12:00:00Z
BRIEF = {"id", "name", "status", "level", "summary", "detail", "fix", "since", "path"}
PARTS = ["engine", "ingest", "sources", "rules", "sinks", "storage"]


class Clock(object):
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now


class Connections(object):
    def __init__(self):
        self.rows = []
        self.delay_rows = []

    def health_all(self):
        return list(self.rows)

    def delays(self, now=None):
        return list(self.delay_rows)


def delay(ident, name, p50, p95, events=1, sustained=False):
    """One row of the connections service's `delays()`."""
    return {"connection_id": ident, "name": name, "source_type": "github:audit",
            "method": "pull", "paused": False, "delayed": sustained,
            "delay": {"p50": p50, "p95": p95, "measured_events": events, "window": "15m",
                      "window_start": "2026-12-21T11:45:00Z", "basis": "vendor_publish",
                      "expected_seconds": 900.0, "sustained": sustained}}


class Detect(object):
    def __init__(self):
        self.rows = []

    def rule_health(self):
        return list(self.rows)


def source(ident, status, name, reason="Events arriving as expected"):
    return {"connection_id": ident, "name": name, "source_type": "github:audit",
            "status": status, "reason": reason, "last_event_at": "2026-12-21T08:20:00Z",
            "lag_p50_seconds": 60, "lag_p95_seconds": 180, "events_1h": 0,
            "bad_records_24h": 0}


def make(with_service=True, **kwargs):
    clock = Clock()
    app = FakeApp(now=clock, **kwargs)
    if with_service:
        app.services["health"] = health_service.create(app)
    router = Router()
    routes.register(router)
    return app, router, clock


def user(app, name, roles):
    record = app.auth.create_user(name, roles=roles)
    return Principal("user", user_id=record.id, username=name)


def get(app, router, url, principal=None):
    response = call(app, router, "GET", url, principal=principal)
    return response.status, response.json_body()


def test_service_module_contract():
    assert health_service.NAME == "health" and health_service.TICK_SECONDS > 0
    app, _, _ = make()
    assert callable(app.services["health"].tick)


def test_health_with_nothing_running_is_unknown_parts_not_an_error():
    app, router, _ = make()
    status, body = get(app, router, "/v1/health")
    assert status == 200
    assert set(body) == {"id", "name", "status", "level", "summary", "reason", "fix",
                         "checked_at", "since", "unknown", "components", "history",
                         "platform", "processes", "lifecycle"}
    # No lifecycle service: nothing to list, and nothing fails.
    assert body["lifecycle"] == {"items": []}
    # One process: nothing to say about what each process keeps to itself.
    assert body["processes"] == {
        "count": 1, "role": None, "note": None, "items": [],
        "per_process": ["rate_limits", "idempotency_keys", "health_history", "metrics"]}
    assert [part["id"] for part in body["components"]] == PARTS
    assert all(set(part) == BRIEF for part in body["components"])
    levels = {part["id"]: part["level"] for part in body["components"]}
    # Without the connections service nothing measures the delay of incoming data.
    assert levels == {"engine": "ok", "ingest": "unknown", "sources": "unknown",
                      "rules": "unknown", "sinks": "ok", "storage": "unknown"}
    assert body["status"] == "ok" and body["level"] == "ok"
    assert body["summary"] == ("All systems normal; 4 parts could not be checked "
                               "(ingest, sources, rules, storage)")
    assert body["reason"] == body["summary"] and body["fix"] is None
    assert body["checked_at"] == "2026-12-21T12:00:00Z" and body["history"] == []
    for part in ("ingest", "sources", "rules", "storage"):
        status, found = get(app, router, "/v1/health/%s" % part)
        assert status == 200 and found["status"] == "unknown" and found["level"] == "unknown"
        assert found["summary"] and found["fix"]


def test_overall_names_what_is_wrong_and_how_to_fix_it():
    app, router, _ = make()
    connections = app.services["connections"] = Connections()
    detect = app.services["detect"] = Detect()
    connections.rows = [source("con_01", "healthy", "CloudTrail"),
                        source("con_03", "quiet", "GitHub audit log", "No events for 3 hours")]
    detect.rows = [{"rule_id": "rul_014", "name": "Impossible travel",
                    "last_error": "lookup table 'geoip_city' is missing"},
                   {"rule_id": "rul_001", "name": "Root console sign-in"}]
    app.store.create("deliveries", {"sink_id": "snk_03", "sink_name": "SOAR webhook",
                                    "sink_type": "webhook", "status": "failed",
                                    "time": "2026-12-21T11:00:00Z", "error": "HTTP 401"})
    app.store.create("deliveries", {"sink_id": "snk_01", "sink_name": "#sec-alerts",
                                    "sink_type": "slack", "status": "delivered",
                                    "time": "2026-12-21T11:10:00Z"})
    status, body = get(app, router, "/v1/health")
    assert status == 200
    assert body["status"] == "degraded" and body["level"] == "warn"
    assert body["summary"] == ("1 source is quiet, 1 rule has errors, "
                               "1 alert destination is failing")
    assert "GitHub audit log" in body["fix"]
    by_id = {part["id"]: part for part in body["components"]}
    assert by_id["sources"]["status"] == "degraded"
    assert by_id["sources"]["detail"] == "1 healthy, 1 quiet"
    assert by_id["rules"]["detail"] == "2 running, 1 with errors"
    assert by_id["sinks"]["detail"] == "1 delivering, 1 failing"

    app.engine.health = lambda: False
    status, body = get(app, router, "/v1/health?refresh=true")
    assert body["status"] == "down" and body["level"] == "fail"
    assert body["summary"].startswith("The search engine does not answer, 1 source is quiet")
    assert "engine_url" in body["fix"]


def test_part_routes_success_shapes():
    app, router, _ = make()
    connections = app.services["connections"] = Connections()
    detect = app.services["detect"] = Detect()
    connections.rows = [source("con_01", "healthy", "CloudTrail"),
                        source("con_03", "quiet", "GitHub audit log", "No events for 3 hours")]
    detect.rows = [{"rule_id": "rul_014", "name": "Impossible travel", "last_error": "boom",
                    "errors_24h": 3, "run_ms_p95": 0, "last_run_at": "2026-12-21T11:59:00Z"}]
    app.store.create("deliveries", {"sink_id": "snk_01", "sink_name": "#sec-alerts",
                                    "sink_type": "slack", "status": "delivered",
                                    "time": "2026-12-21T11:10:00Z"})
    app.engine.add("main", [{"_time": "2026-12-21T11:00:00.000Z",
                             "_ingest_time": "2026-12-21T11:00:38.000Z"}])
    connections.delay_rows = [delay("con_01", "CloudTrail", 38.0, 38.4)]
    common = {"id", "name", "status", "level", "summary", "detail", "fix", "since", "path",
              "checked_at", "history"}

    status, body = get(app, router, "/v1/health/sources")
    assert status == 200 and set(body) == common | {"items", "total", "counts", "next"}
    assert body["total"] == 2 and body["status"] == "degraded"
    assert set(body["items"][0]) >= {"connection_id", "name", "source_type", "status", "reason",
                                     "last_event_at", "lag_p50_seconds", "lag_p95_seconds",
                                     "events_1h", "bad_records_24h"}
    status, body = get(app, router, "/v1/health/sources?status=quiet")
    assert [item["connection_id"] for item in body["items"]] == ["con_03"] and body["total"] == 1

    status, body = get(app, router, "/v1/health/rules")
    assert status == 200 and set(body) == common | {"items", "total", "counts", "next"}
    assert body["items"][0] == {
        "rule_id": "rul_014", "name": "Impossible travel", "status": "error", "level": "warn",
        "last_run_at": "2026-12-21T11:59:00Z", "last_error": "boom", "last_error_at": None,
        "run_ms_p95": 0, "errors_24h": 3, "never_fired": False, "last_fired_at": None,
        "alerts": None, "alerts_per_day": None, "false_positive_share": None, "noisy": None,
        "muted": None, "catch_up": None, "waiting": None, "seen": None, "notes": []}
    assert body["level"] == "fail"   # the only rule is failing

    status, body = get(app, router, "/v1/health/sinks")
    assert status == 200 and set(body) == common | {
        "items", "total", "counts", "next", "window_seconds", "truncated", "case_events"}
    assert body["items"][0]["status"] == "healthy" and body["items"][0]["kind"] == "slack"
    assert body["items"][0]["failures_24h"] == 0 and body["level"] == "ok"

    status, body = get(app, router, "/v1/health/engine")
    assert status == 200 and set(body) == common | {
        "reachable", "url", "provider", "indexes", "system_indexes", "events", "size_bytes",
        "per_index", "indexes_listed", "partial", "indexes_counted", "ingest",
        "ingest_lag_seconds"}
    assert body["reachable"] is True and body["indexes"] == 1 and body["ingest_lag_seconds"] == 38
    assert body["summary"] == (
        "Reachable, 1 index; Delay p95 38 seconds, median 38 seconds at the slowest source "
        "(CloudTrail); 1 source measured over 1 live event")
    assert body["ingest"]["level"] == "ok" and body["ingest"]["lag_p50_seconds"] == 38

    status, body = get(app, router, "/v1/health/storage")
    assert status == 200 and set(body) == common | {
        "data_dir", "free_bytes", "total_bytes", "free_fraction", "store_bytes",
        "data_dir_bytes", "data_dir_counted"}

    status, body = get(app, router, "/v1/health/ingest")
    assert status == 200 and body["lag_p95_seconds"] == 38
    assert set(body) == common | {
        "lag_p50_seconds", "lag_p95_seconds", "measured_events", "measured_sources",
        "delayed_sources", "window", "basis", "source", "sources", "window_seconds"}
    assert body["source"] == {"connection_id": "con_01", "name": "CloudTrail"}
    assert [row["connection_id"] for row in body["sources"]] == ["con_01"]


def test_storage_route_with_a_data_directory(tmp_path):
    app, router, _ = make(data_dir=tmp_path)
    status, body = get(app, router, "/v1/health/storage")
    assert status == 200 and body["level"] in ("ok", "warn", "fail")
    assert body["data_dir"] == str(tmp_path) and body["free_bytes"] > 0
    assert body["total_bytes"] >= body["free_bytes"] and body["store_bytes"] > 0


def test_engine_route_reports_late_ingest():
    app, router, _ = make()
    connections = app.services["connections"] = Connections()
    connections.delay_rows = [delay("con_03", "GitHub audit log", 9000.0, 10800.0,
                                    events=40, sustained=True)]
    status, body = get(app, router, "/v1/health/engine")
    assert body["level"] == "warn" and body["status"] == "degraded"
    assert body["ingest_lag_seconds"] == 10800 and "3 hours" in body["fix"]
    assert "GitHub audit log" in body["fix"]
    status, body = get(app, router, "/v1/health")
    assert body["summary"] == "Data from 1 source is arriving 3 hours late"


def test_old_events_in_the_engine_do_not_make_ingest_late():
    """Events that are hours old when they are indexed (a backfill, the demo seed) are
    not a delay. Only what the connections service measured counts."""
    app, router, _ = make()
    connections = app.services["connections"] = Connections()
    connections.delay_rows = [dict(delay("con_01", "CloudTrail", 0, 0), delay=None)]
    app.engine.add("main", [{"_time": "2026-12-21T08:00:00.000Z",
                             "_ingest_time": "2026-12-21T11:00:00.000Z"}])
    status, body = get(app, router, "/v1/health/engine")
    assert body["level"] == "ok" and body["ingest_lag_seconds"] is None
    assert body["ingest"]["level"] == "ok"
    status, body = get(app, router, "/v1/health")
    assert body["status"] == "ok" and "late" not in body["summary"]


def test_tick_keeps_history_and_since():
    app, router, clock = make()
    connections = app.services["connections"] = Connections()
    health = app.services["health"]
    connections.rows = [source("con_03", "healthy", "GitHub audit log")]
    health.tick(T0)
    assert health.history() == []                       # nothing wrong yet: no news
    assert health.check("sources")["since"] == "2026-12-21T12:00:00Z"

    connections.rows = [source("con_03", "quiet", "GitHub audit log", "No events for 3 hours")]
    clock.now = T0 + 600
    health.tick(clock.now)
    clock.now = T0 + 1200
    health.tick(clock.now)                              # still quiet: no new entry
    found = health.check("sources")
    assert found["level"] == "warn" and found["since"] == "2026-12-21T12:10:00Z"
    assert found["checked_at"] == "2026-12-21T12:20:00Z"
    assert [(entry["id"], entry["level"], entry["previous"], entry["at"])
            for entry in health.history()] == [
        ("overall", "warn", "ok", "2026-12-21T12:10:00Z"),
        ("sources", "warn", "ok", "2026-12-21T12:10:00Z")]

    connections.rows = [source("con_03", "healthy", "GitHub audit log")]
    clock.now = T0 + 1800
    health.tick(clock.now)
    status, body = get(app, router, "/v1/health")
    assert body["status"] == "ok" and body["since"] == "2026-12-21T12:30:00Z"
    assert [(entry["id"], entry["level"]) for entry in body["history"]] == [
        ("overall", "ok"), ("sources", "ok"), ("overall", "warn"), ("sources", "warn")]
    by_id = {part["id"]: part for part in body["components"]}
    assert by_id["sources"]["since"] == "2026-12-21T12:30:00Z"
    assert by_id["engine"]["since"] == "2026-12-21T12:00:00Z"

    status, body = get(app, router, "/v1/health/history?part=sources")
    assert status == 200 and body["total"] == 2
    assert [entry["level"] for entry in body["items"]] == ["ok", "warn"]
    assert set(body["items"][0]) == {"id", "name", "at", "level", "status", "previous",
                                     "summary"}
    assert get(app, router, "/v1/health/history?part=nope")[0] == 400
    status, body = get(app, router, "/v1/health/sources")
    assert [entry["level"] for entry in body["history"]] == ["ok", "warn"]


def test_a_reading_is_reused_for_a_few_seconds():
    app, router, clock = make()
    connections = app.services["connections"] = Connections()
    connections.rows = [source("con_03", "healthy", "GitHub audit log")]
    assert get(app, router, "/v1/health")[1]["status"] == "ok"
    connections.rows = [source("con_03", "failing", "GitHub audit log", "Credentials rejected")]
    clock.now = T0 + 5
    assert get(app, router, "/v1/health")[1]["status"] == "ok"             # the same reading
    assert get(app, router, "/v1/health?refresh=true")[1]["status"] == "down"
    connections.rows = []
    clock.now = T0 + 5 + health_service.MAX_AGE_SECONDS
    assert get(app, router, "/v1/health")[1]["status"] == "ok"             # read again


def test_routes_answer_without_the_health_service():
    app, router, _ = make(with_service=False)
    status, body = get(app, router, "/v1/health")
    assert status == 200 and body["status"] == "ok"
    assert get(app, router, "/v1/health/sinks")[0] == 200


def test_refused_without_health_read():
    app, router, _ = make()
    agent = user(app, "helper", ["agent"])
    for url in ("/v1/health", "/v1/health/sources", "/v1/health/rules", "/v1/health/sinks",
                "/v1/health/engine", "/v1/health/storage", "/v1/health/history"):
        response = call(app, router, "GET", url, principal=agent)
        assert response.status == 403, url
        assert response.json_body()["error"]["code"] == "forbidden"
    reader = user(app, "ingester", ["ingest"])          # the ingest role has health:read
    assert call(app, router, "GET", "/v1/health", principal=reader).status == 200


def test_home_panels():
    app, router, _ = make()
    health = app.services["health"]
    admin = user(app, "ana", ["admin"])
    request = type("R", (), {"access": app.access.context(admin)})()
    assert health.home_panel("sources", request) is None     # unknown: Home uses its default
    assert health.home_panel("rules", request) is None
    assert health.home_panel("sinks", request) == {"total": 0, "healthy": 0, "failing": 0}
    assert health.home_panel("month", request) is None

    connections = app.services["connections"] = Connections()
    detect = app.services["detect"] = Detect()
    connections.rows = [source("con_01", "healthy", "CloudTrail"),
                        source("con_02", "paused", "Old trail"),
                        source("con_03", "quiet", "GitHub audit log", "No events for 3 hours")]
    detect.rows = [{"rule_id": "rul_014", "name": "Impossible travel",
                    "last_error": "lookup table 'geoip_city' is missing", "errors_24h": 12}]
    for minute in range(3):
        app.store.create("deliveries", {
            "sink_id": "snk_03", "sink_name": "SOAR webhook", "sink_type": "webhook",
            "status": "failed", "time": "2026-12-21T11:%02d:00Z" % minute, "error": "HTTP 401"})
    health.refresh()
    assert health.home_panel("sources", request) == {
        "total": 3, "active": 2, "paused": 1, "healthy": 1, "delayed": 0, "quiet": 1,
        "failing": 0}
    assert health.home_panel("rules", request) == {"errors": 1, "slow": 0, "never_fired": 0}
    assert health.home_panel("sinks", request) == {"total": 1, "healthy": 0, "failing": 1}
    items = health.home_panel("needs_attention", request)["items"]
    assert [item["kind"] for item in items] == ["source_quiet", "rule_error", "sink_failing"]
    assert all(set(item) == {"kind", "severity", "title", "detail", "count", "since", "link",
                             "action"} for item in items)
    assert items[0]["title"] == "GitHub audit log went quiet"
    assert items[0]["link"] == {"path": "/connections/con_03", "query": {}}
    assert items[1]["title"] == "Rule \"Impossible travel\" is failing" and items[1]["count"] == 12
    assert items[2]["detail"] == "3 deliveries failed in 24 hours: HTTP 401"
    assert items[2]["since"] == "2026-12-21T11:02:00Z" and items[2]["count"] == 3

    # a caller sees only the problems their role may read
    agent = user(app, "helper", ["agent"])               # rules:read, nothing else here
    limited = type("R", (), {"access": app.access.context(agent)})()
    assert [item["kind"] for item in health.home_panel("needs_attention", limited)["items"]] \
        == ["rule_error"]


def test_a_source_that_delivers_wrong_data_needs_attention():
    app, router, _ = make()
    health = app.services["health"]
    admin = user(app, "ana", ["admin"])
    request = type("R", (), {"access": app.access.context(admin)})()
    connections = app.services["connections"] = Connections()
    wrong = "38 of the 412 events read in the last hour (9.2%) have no time that could be read."
    connections.rows = [source("con_01", "healthy", "CloudTrail"),
                        source("con_02", "warning", "App logs", wrong)]
    health.refresh()
    items = health.home_panel("needs_attention", request)["items"]
    assert [(item["kind"], item["severity"]) for item in items] == [("source_warning", "warning")]
    assert items[0]["title"] == "App logs delivers data that is wrong"
    assert items[0]["detail"] == wrong
    assert items[0]["link"] == {"path": "/connections/con_02", "query": {}}
    # It is not counted as healthy; the fixed counts of the panel have no place for it.
    panel = health.home_panel("sources", request)
    assert (panel["total"], panel["healthy"], panel["failing"]) == (2, 1, 0)
    status, body = get(app, router, "/v1/health/sources")
    assert status == 200 and body["counts"] == {"healthy": 1, "warning": 1}
    assert body["level"] == "warn"


# -------------------------------------------------------------- the lifecycle items

BUDGET_ITEM = {"kind": "budget_exceeded", "severity": "critical",
               "title": "The monthly ingest budget is used up",
               "detail": "120.0 GB of 100 GB ingested in 2026-12; 2 connections are paused "
                         "until the month ends or the budget is raised",
               "count": 1, "since": "2026-12-19T04:00:00Z",
               "link": {"path": "/settings/usage", "query": {}}, "action": "Open usage"}
CAP_ITEM = {"kind": "connection_cap", "severity": "warning",
            "title": "A connection reached its daily cap",
            "detail": "con_01: 5.2 GB of 5 GB today", "count": 1, "since": None,
            "link": {"path": "/connections/con_01", "query": {}}, "action": "Open connection"}
STUCK_ITEM = {"kind": "deletion_stuck", "severity": "warning",
              "title": "A deletion in main is not finishing",
              "detail": "12 events are still in the index after 2 hours", "count": 1,
              "since": "2026-12-21T09:00:00Z",
              "link": {"path": "/settings/indexes/main", "query": {}}, "action": "Open index"}


class Lifecycle(object):
    """The part of the lifecycle service the health service reads."""

    def __init__(self, items=()):
        self.items = list(items)
        self.calls = 0
        self.error = None

    def health_items(self, now=None):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return [dict(item) for item in self.items]


def request_of(app, name, roles):
    return type("R", (), {"access": app.access.context(user(app, name, roles))})()


def test_the_lifecycle_items_are_in_the_overall_reading_and_do_not_change_the_status():
    app, router, clock = make()
    status, before = get(app, router, "/v1/health")
    lifecycle = app.services["lifecycle"] = Lifecycle([BUDGET_ITEM, CAP_ITEM])
    clock.now += 60
    status, body = get(app, router, "/v1/health")
    assert status == 200 and body["lifecycle"] == {"items": [BUDGET_ITEM, CAP_ITEM]}
    # A used-up budget is someone's decision, not a fault of the system.
    assert (body["level"], body["status"], body["summary"]) == (
        before["level"], before["status"], before["summary"])
    assert [part["id"] for part in body["components"]] == PARTS

    # Like the checks, the reading is kept for a few seconds and then taken again.
    calls = lifecycle.calls
    get(app, router, "/v1/health")
    assert lifecycle.calls == calls
    lifecycle.items = []
    clock.now += health_service.MAX_AGE_SECONDS
    assert get(app, router, "/v1/health")[1]["lifecycle"] == {"items": []}
    assert lifecycle.calls == calls + 1
    lifecycle.items = [STUCK_ITEM]
    assert get(app, router, "/v1/health?refresh=true")[1]["lifecycle"] == {
        "items": [STUCK_ITEM]}


def test_home_lists_the_lifecycle_items_the_caller_may_see():
    app, _, _ = make()
    health = app.services["health"]
    app.services["lifecycle"] = Lifecycle([BUDGET_ITEM, CAP_ITEM, STUCK_ITEM,
                                           {"kind": "something_new", "severity": "info",
                                            "title": "A kind added later"}])
    admin = request_of(app, "root", ["admin"])
    items = health.home_panel("needs_attention", admin)["items"]
    assert [item["kind"] for item in items] == [
        "budget_exceeded", "connection_cap", "deletion_stuck", "something_new"]
    assert items[0] == BUDGET_ITEM and items[2] == STUCK_ITEM
    # Every item has the keys Home reads, whatever the service left out.
    assert items[3] == {"kind": "something_new", "severity": "info",
                        "title": "A kind added later", "detail": None, "count": 1,
                        "since": None, "link": None, "action": None}

    # Without `health:read` a caller sees a kind only with the permission that reads the
    # thing it is about, and never a kind this service does not know.
    for roles in (["agent"], ["analyst"], ["reader"], ["ingest"]):
        seen = request_of(app, "x-%s" % roles[0], roles)
        allowed = seen.access.allowed
        expected = []
        if allowed("health:read"):
            expected = ["budget_exceeded", "connection_cap", "deletion_stuck", "something_new"]
        else:
            if allowed("usage:read"):
                expected.append("budget_exceeded")
            if allowed("usage:read") or allowed("connections:read"):
                expected.append("connection_cap")
            if allowed("indexes:read"):
                expected.append("deletion_stuck")
        if roles == ["ingest"] and "deletion_stuck" in expected:
            # A stuck deletion names an index and says how many of its events are left:
            # it is for a caller who reads that index whole, and `ingest` reads none.
            expected.remove("deletion_stuck")
        found = [item["kind"] for item in health.lifecycle_items(seen)]
        assert found == expected, roles
    nobody = type("R", (), {"access": None})()
    assert health.lifecycle_items(nobody) == []


def test_a_caller_with_one_permission_sees_only_that_kind():
    app, _, _ = make()
    health = app.services["health"]
    app.services["lifecycle"] = Lifecycle([BUDGET_ITEM, CAP_ITEM, STUCK_ITEM])

    def may(*granted):
        # The permissions are what is tested here; the data scope reads every index.
        access = type("A", (), {"allowed": staticmethod(lambda name: name in granted),
                                "scope": DataScope([Grant("all", ["*"])])})()
        return type("R", (), {"access": access})()

    kinds = lambda request: [item["kind"] for item in health.lifecycle_items(request)]  # noqa: E731
    assert kinds(may()) == []
    assert kinds(may("usage:read")) == ["budget_exceeded", "connection_cap"]
    assert kinds(may("connections:read")) == ["connection_cap"]
    assert kinds(may("indexes:read")) == ["deletion_stuck"]
    assert kinds(may("health:read")) == ["budget_exceeded", "connection_cap", "deletion_stuck"]
    assert kinds(may("alerts:read", "rules:read")) == []


def test_a_lifecycle_service_that_fails_or_says_nothing_usable_does_not_break_health():
    logs = []
    app, router, clock = make()
    app.log = logs.append
    lifecycle = app.services["lifecycle"] = Lifecycle([BUDGET_ITEM])
    lifecycle.error = RuntimeError("the usage table is locked")
    status, body = get(app, router, "/v1/health?refresh=true")
    assert status == 200 and body["lifecycle"] == {"items": []}
    assert logs == ["health: the lifecycle items could not be read: RuntimeError: the usage "
                    "table is locked"]
    assert app.services["health"].attention(request_of(app, "root", ["admin"])) == []

    # A service without the method, and answers that are not items.
    app.services["lifecycle"] = object()
    assert get(app, router, "/v1/health?refresh=true")[1]["lifecycle"] == {"items": []}
    lifecycle = app.services["lifecycle"] = Lifecycle()
    for answer in (None, "budget", [None, "text", {"kind": "no title"}, {"title": "no kind"}]):
        lifecycle.health_items = lambda now=None, answer=answer: answer
        assert get(app, router, "/v1/health?refresh=true")[1]["lifecycle"] == {"items": []}
