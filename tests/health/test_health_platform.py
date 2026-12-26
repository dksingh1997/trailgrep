"""The server watching itself: `system.platform.*` alerts when the engine cannot be
reached, the scheduler stalls, the disk of the data directory is nearly full or the
audit writer fails, raised through the detect service so sinks are told, and cleared on
recovery. Fakes stand in for the engine, the disk and the sinks' transport; nothing
opens a socket."""

import collections
import time

import pytest

from trailgrep.health import PlatformMonitor
from trailgrep.health.platform import (AUDIT, DISK, ENGINE, RULE_IDS, SCHEDULER, SYSTEM_RULES,
                                    detection)

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
GB = 1000 ** 3
Usage = collections.namedtuple("Usage", "total used free")


class Engine(object):
    def __init__(self):
        self.up = True
        self.checks = 0

    def health(self):
        self.checks += 1
        if not self.up:
            raise OSError("connection refused")
        return True


class Job(object):
    def __init__(self, name="detect", seconds=15.0):
        self.name, self.seconds = name, seconds
        self.running, self.last_started = False, None


class Scheduler(object):
    def __init__(self):
        self.expected = False
        self.running = False
        self.last_loop = None
        self.jobs = [Job()]


class Detect(object):
    def __init__(self):
        self.raised, self.cleared, self.fail = [], [], False

    def raise_system(self, found):
        if self.fail:
            raise RuntimeError("the store is locked")
        self.raised.append(found)
        return found

    def clear_system(self, rule_id, group):
        self.cleared.append((rule_id, dict(group)))
        return 1


class Sysindex(object):
    def __init__(self):
        self.written = []

    def write_detection(self, found):
        self.written.append(found)


class Store(object):
    def __init__(self):
        self.open_alerts = {}
        self.outbox = []

    def count(self, kind, filters=None):
        assert kind == "alerts" and filters["status"] == ["open", "acknowledged"]
        return self.open_alerts.get(filters["rule_id"], 0)

    def drain_audit(self, limit):
        return self.outbox[:limit]


class App(object):
    def __init__(self, detect=True):
        self.config = {"data_dir": "/var/lib/trailgrep", "engine_url": "http://127.0.0.1:7280"}
        self.engine = Engine()
        self.scheduler = Scheduler()
        self.store = Store()
        self.services = {"detect": Detect()} if detect else {}
        self.audit_state = {"consecutive_failures": 0, "last_error": None}
        self.clock = NOW
        self.logs = []
        self.disk = Usage(100 * GB, 50 * GB, 50 * GB)

    def now(self):
        return self.clock

    def log(self, message):
        self.logs.append(message)


def monitor_of(app, **options):
    return PlatformMonitor(app, disk_usage=lambda path: app.disk, **options)


def changes(found):
    return [(item["rule_id"], item["change"]) for item in found]


# -- nothing wrong --------------------------------------------------------------------------

def test_a_healthy_server_raises_nothing():
    app = App()
    monitor = monitor_of(app)
    assert monitor.check() == [] and monitor.episodes == {}
    status = monitor.status()
    assert status["active"] == 0 and status["checked_at"] == "2026-12-21T12:00:00Z"
    assert [item["rule_id"] for item in status["items"]] == list(RULE_IDS)
    assert all(item["active"] is False and item["since"] is None for item in status["items"])
    assert app.services["detect"].raised == [] and monitor.engine_reachable is True


def test_every_rule_is_a_platform_rule():
    assert sorted(RULE_IDS) == sorted(SYSTEM_RULES)
    for rule_id, (title, severity, component) in SYSTEM_RULES.items():
        assert rule_id.startswith("system.platform.") and title
        assert severity in ("high", "critical") and component


def test_the_detection_has_the_shape_of_a_system_detection():
    found = detection(ENGINE, "The search engine cannot be reached.", NOW,
                      {"Engine": "http://127.0.0.1:7280", "Skipped": None})
    assert found["detection_id"] == "sys-system.platform.engine-unreachable-%d" % int(NOW)
    assert found["rule_id"] == ENGINE and found["rule_name"] == "Search engine unreachable"
    assert found["severity"] == "critical" and found["status"] == "active"
    assert found["tags"] == ["system", "system.platform"] and found["mode"] == "system"
    assert found["group"] == {"component": "engine"}
    assert found["_time"] == found["window_start"] == "2026-12-21T12:00:00Z"
    assert found["fields"] == [{"label": "Component", "value": "engine"},
                               {"label": "Engine", "value": "http://127.0.0.1:7280"}]
    assert found["title"] == "The search engine cannot be reached."
    ended = detection(ENGINE, "The search engine answers.", NOW + 60, resolved=True)
    assert ended["detection_id"].endswith("-resolved") and ended["severity"] == "info"
    assert ended["status"] == "resolved" and ended["title"].startswith("Recovered: ")


# -- the engine -----------------------------------------------------------------------------

def test_the_engine_alert_is_raised_after_two_failed_checks_and_cleared_on_recovery():
    app = App()
    detect = app.services["detect"]
    monitor = monitor_of(app)
    app.engine.up = False
    assert monitor.check() == []                      # one failure may be a blip
    assert monitor.engine_reachable is False
    app.clock += 30
    raised = monitor.check()
    assert changes(raised) == [(ENGINE, "raised")] and raised[0]["delivered_to"] == "detect"
    assert len(detect.raised) == 1
    sent = detect.raised[0]
    assert sent["rule_id"] == ENGINE and sent["severity"] == "critical"
    assert "http://127.0.0.1:7280" in sent["title"] and "connection refused" in sent["title"]
    assert {"label": "Failed checks", "value": 2} in sent["fields"]

    for _ in range(5):                                # still down: said once
        app.clock += 30
        assert monitor.check() == []
    assert len(detect.raised) == 1
    status = monitor.status()
    item = status["items"][0]
    assert status["active"] == 1 and item["active"] and item["notified"]
    assert item["since"] == "2026-12-21T12:00:30Z" and item["component"] == "engine"

    app.engine.up = True
    app.clock += 30
    cleared = monitor.check()
    assert changes(cleared) == [(ENGINE, "cleared")]
    assert detect.cleared == [(ENGINE, {"component": "engine"})]
    assert monitor.episodes == {} and monitor.engine_reachable is True
    assert monitor.status()["active"] == 0

    app.engine.up = False                             # a second outage is a second alert
    app.clock += 30
    monitor.check()
    app.clock += 30
    assert changes(monitor.check()) == [(ENGINE, "raised")]
    assert len(detect.raised) == 2
    assert detect.raised[0]["detection_id"] != detect.raised[1]["detection_id"]


def test_an_engine_that_says_it_is_unhealthy_counts_as_unreachable():
    app = App()
    app.engine.health = lambda: False
    monitor = monitor_of(app)
    monitor.check()
    assert changes(monitor.check()) == [(ENGINE, "raised")]
    assert "does not answer its health check" in app.services["detect"].raised[0]["title"]


# -- the scheduler --------------------------------------------------------------------------

def test_a_scheduler_that_is_not_meant_to_run_is_not_stalled():
    app = App()
    monitor = monitor_of(app)
    assert monitor.check() == []                      # expected is False: `--no-scheduler`


def test_a_dead_scheduler_thread_is_an_alert():
    app = App()
    app.scheduler.expected, app.scheduler.running = True, False
    monitor = monitor_of(app)
    raised = monitor.check()
    assert changes(raised) == [(SCHEDULER, "raised")]
    assert "scheduler thread has stopped" in raised[0]["detection"]["title"]
    app.scheduler.running, app.scheduler.last_loop = True, app.clock
    assert changes(monitor.check()) == [(SCHEDULER, "cleared")]
    assert app.services["detect"].cleared == [(SCHEDULER, {"component": "scheduler"})]


def test_a_loop_that_stopped_looking_and_a_job_that_never_ends_are_alerts():
    app = App()
    scheduler = app.scheduler
    scheduler.expected, scheduler.running, scheduler.last_loop = True, True, app.clock
    monitor = monitor_of(app)
    app.clock += 119
    assert monitor.check() == []
    app.clock += 1                                    # two minutes without a look
    raised = monitor.check()
    assert changes(raised) == [(SCHEDULER, "raised")]
    assert "has not looked for due jobs for 2 minutes" in raised[0]["detection"]["title"]
    scheduler.last_loop = app.clock
    assert changes(monitor.check()) == [(SCHEDULER, "cleared")]

    job = scheduler.jobs[0]
    job.running, job.last_started = True, app.clock
    app.clock += 1799
    scheduler.last_loop = app.clock
    assert monitor.check() == []                      # slow is not stuck
    app.clock += 1
    scheduler.last_loop = app.clock
    raised = monitor.check()
    assert changes(raised) == [(SCHEDULER, "raised")]
    assert "The scheduled job detect has been running for 30 minutes" in \
        raised[0]["detection"]["title"]
    job.running = False
    assert changes(monitor.check()) == [(SCHEDULER, "cleared")]


# -- the disk -------------------------------------------------------------------------------

def test_a_nearly_full_disk_is_an_alert_that_does_not_flap():
    app = App()
    monitor = monitor_of(app)
    app.disk = Usage(1000 * GB, 975 * GB, 25 * GB)    # 2.5% free
    raised = monitor.check()
    assert changes(raised) == [(DISK, "raised")]
    title = raised[0]["detection"]["title"]
    assert "/var/lib/trailgrep" in title and "(2%)" in title
    assert {"label": "Free percent", "value": 2} in raised[0]["detection"]["fields"]

    app.disk = Usage(1000 * GB, 960 * GB, 40 * GB)    # 4%: above the alarm, below the clear
    assert monitor.check() == [] and DISK in monitor.episodes
    app.disk = Usage(1000 * GB, 940 * GB, 60 * GB)    # 6%
    assert changes(monitor.check()) == [(DISK, "cleared")]
    app.disk = Usage(1000 * GB, 960 * GB, 40 * GB)    # 4% again: not an alarm by itself
    assert monitor.check() == []


def test_less_than_a_gigabyte_free_is_an_alert_on_a_small_disk_too():
    app = App()
    monitor = monitor_of(app)
    app.disk = Usage(4 * GB, int(3.2 * GB), int(0.8 * GB))      # 20% free, but under 1 GB
    assert changes(monitor.check()) == [(DISK, "raised")]
    app.disk = Usage(4 * GB, int(2.5 * GB), int(1.5 * GB))      # under the 2 GB to clear
    assert monitor.check() == []
    app.disk = Usage(4 * GB, 1 * GB, 3 * GB)
    assert changes(monitor.check()) == [(DISK, "cleared")]


def test_a_disk_that_cannot_be_read_neither_raises_nor_clears():
    app = App()

    def unreadable(path):
        raise OSError(13, "Permission denied")
    monitor = PlatformMonitor(app, disk_usage=unreadable)
    assert monitor.check() == []
    assert "cannot be read" in monitor.status()["items"][2]["summary"]


# -- the audit writer -----------------------------------------------------------------------

def test_lost_audit_events_are_an_alert():
    app = App()
    monitor = monitor_of(app)
    app.audit_state.update(consecutive_failures=2, last_error="OSError: disk full")
    assert monitor.check() == []
    app.audit_state["consecutive_failures"] = 3
    raised = monitor.check()
    assert changes(raised) == [(AUDIT, "raised")]
    assert "The last 3 audit events could not be written: OSError: disk full" in \
        raised[0]["detection"]["title"]
    app.audit_state["consecutive_failures"] = 0
    assert changes(monitor.check()) == [(AUDIT, "cleared")]
    assert app.services["detect"].cleared == [(AUDIT, {"component": "audit"})]


def test_audit_events_that_are_not_indexed_for_a_quarter_hour_are_an_alert():
    app = App()
    app.services["sysindex"] = Sysindex()
    app.scheduler.expected, app.scheduler.running = True, True
    app.scheduler.last_loop = app.clock
    app.store.outbox = [{"_time": "2026-12-21T11:50:00Z", "action": "role.create"}]
    monitor = monitor_of(app)
    assert monitor.check() == []                      # ten minutes: still fine
    app.store.outbox = [{"_time": "2026-12-21T11:44:00Z", "action": "role.create"}]
    raised = monitor.check()
    assert changes(raised) == [(AUDIT, "raised")]
    assert "the oldest has waited 16 minutes" in raised[0]["detection"]["title"]
    app.store.outbox = []
    assert changes(monitor.check()) == [(AUDIT, "cleared")]


def test_a_waiting_outbox_is_normal_when_nothing_is_meant_to_drain_it():
    app = App()
    app.store.outbox = [{"_time": "2026-12-20T11:44:00Z", "action": "role.create"}]
    monitor = monitor_of(app)
    assert monitor.check() == []                      # no sysindex service, no scheduler


# -- handing the alert over -----------------------------------------------------------------

def test_without_the_detect_service_the_detection_goes_to_the_index():
    app = App(detect=False)
    index = app.services["sysindex"] = Sysindex()
    monitor = monitor_of(app)
    app.audit_state["consecutive_failures"] = 5
    raised = monitor.check()
    assert raised[0]["delivered_to"] == "sysindex"
    assert [found["rule_id"] for found in index.written] == [AUDIT]
    app.audit_state["consecutive_failures"] = 0
    cleared = monitor.check()
    assert cleared[0]["delivered_to"] == "sysindex"
    assert index.written[-1]["status"] == "resolved"
    assert index.written[-1]["detection_id"].endswith("-resolved")


def test_an_alert_nobody_could_take_is_offered_again_until_someone_does():
    app = App()
    detect = app.services["detect"]
    detect.fail = True
    monitor = monitor_of(app)
    app.audit_state["consecutive_failures"] = 5
    raised = monitor.check()
    assert raised[0]["delivered_to"] is None
    assert monitor.status()["items"][3]["active"] and not monitor.status()["items"][3]["notified"]
    assert any("could not be recorded" in line for line in app.logs)
    app.clock += 30
    assert monitor.check() == [] and detect.raised == []
    detect.fail = False
    app.clock += 30
    assert monitor.check() == []
    assert len(detect.raised) == 1 and monitor.status()["items"][3]["notified"]
    first_id = detect.raised[0]["detection_id"]
    app.clock += 30
    monitor.check()
    assert [found["detection_id"] for found in detect.raised] == [first_id]    # once


def test_an_episode_nobody_was_told_about_ends_quietly():
    app = App(detect=False)
    monitor = monitor_of(app)
    app.audit_state["consecutive_failures"] = 5
    assert monitor.check()[0]["delivered_to"] is None
    app.services["detect"] = Detect()
    app.audit_state["consecutive_failures"] = 0
    cleared = monitor.check()
    assert changes(cleared) == [(AUDIT, "cleared")] and cleared[0]["delivered_to"] is None
    assert app.services["detect"].cleared == []       # nothing was opened, nothing to close


def test_after_a_restart_an_open_alert_is_taken_over_not_raised_again():
    app = App()
    detect = app.services["detect"]
    app.store.open_alerts[DISK] = 1                   # raised before the restart
    app.disk = Usage(1000 * GB, 990 * GB, 10 * GB)
    monitor = monitor_of(app)
    assert monitor.check() == [] and detect.raised == []
    assert monitor.status()["items"][2]["active"] and monitor.status()["items"][2]["notified"]
    app.disk = Usage(1000 * GB, 500 * GB, 500 * GB)
    assert changes(monitor.check()) == [(DISK, "cleared")]
    assert detect.cleared == [(DISK, {"component": "disk"})]


def test_an_open_alert_whose_condition_ended_while_the_server_was_down_is_closed():
    app = App()
    app.store.open_alerts[ENGINE] = 1
    monitor = monitor_of(app)
    assert changes(monitor.check()) == [(ENGINE, "cleared")]
    assert app.services["detect"].cleared == [(ENGINE, {"component": "engine"})]


def test_one_check_that_breaks_does_not_stop_the_others():
    app = App()

    def broken(path):
        raise ValueError("unexpected")
    monitor = PlatformMonitor(app, disk_usage=broken)
    app.audit_state["consecutive_failures"] = 5
    assert changes(monitor.check()) == [(AUDIT, "raised")]
    assert any("system.platform.disk-nearly-full check failed" in line for line in app.logs)


def test_several_conditions_at_once_are_several_alerts():
    app = App()
    app.engine.up = False
    app.disk = Usage(100 * GB, 99 * GB, 1 * GB)
    app.audit_state["consecutive_failures"] = 9
    monitor = monitor_of(app)
    first = monitor.check()                           # the engine needs a second failure
    assert sorted(changes(first)) == sorted([(DISK, "raised"), (AUDIT, "raised")])
    assert changes(monitor.check()) == [(ENGINE, "raised")]
    assert monitor.status()["active"] == 3
    assert sorted(found["rule_id"] for found in app.services["detect"].raised) == sorted(
        [ENGINE, DISK, AUDIT])


def test_the_watchdog_checks_on_its_own_thread_and_stops():
    app = App()
    app.audit_state["consecutive_failures"] = 5
    monitor = monitor_of(app, watch_seconds=0.02)
    monitor.start()
    try:
        assert monitor.watching
        deadline = time.time() + 5
        while not app.services["detect"].raised and time.time() < deadline:
            time.sleep(0.01)
        assert [found["rule_id"] for found in app.services["detect"].raised] == [AUDIT]
    finally:
        monitor.stop()
    assert not monitor.watching


# -- in the real server ---------------------------------------------------------------------

class Transport(object):
    """What the sinks send through: records requests, opens nothing."""

    def __init__(self):
        self.requests = []

    def __call__(self, request):
        from trailgrep.sinks import Response
        self.requests.append(request)
        return Response(200, {}, b"ok")


class SwitchEngine(object):
    def __init__(self, inner):
        self.inner, self.up = inner, True

    def health(self):
        if not self.up:
            raise OSError("connection refused")
        return True

    def __getattr__(self, name):
        return getattr(self.inner, name)


@pytest.fixture
def server(tmp_path):
    from trailgrep.detect.service import DetectService
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App as ServerApp
    from trailgrep.sinks import get_sink_type

    clock = {"now": NOW}
    engine = SwitchEngine(FakeEngine())
    app = ServerApp({"data_dir": str(tmp_path / "data")}, engine=engine,
                    clock=lambda: clock["now"],
                    env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"},
                    log=lambda message: None)
    for name in ("health", "detect"):
        if name not in app.services:
            pytest.skip("the server app runs without the %s service" % name)
    transport = Transport()
    app.services["detect"] = DetectService(app, transport=transport, sleep=lambda s: None)
    app.store.create("sinks", {"name": "secops-slack", "type": "slack",
                               "config": get_sink_type("slack").example_config()})
    yield app, engine, clock, transport
    app.close()


def test_an_engine_outage_reaches_the_sinks_and_the_alert_closes_on_recovery(server):
    app, engine, clock, transport = server
    health = app.services["health"]
    monitor = health.platform
    assert isinstance(monitor, PlatformMonitor)
    assert monitor.check() == []

    engine.up = False
    monitor.check()
    clock["now"] += 30
    raised = monitor.check()
    assert changes(raised) == [(ENGINE, "raised")] and raised[0]["delivered_to"] == "detect"
    app.services["detect"].drain()
    assert len(transport.requests) == 1                # the sink was told, once
    alerts = app.store.list_all("alerts", {"rule_id": ENGINE})
    assert len(alerts) == 1 and alerts[0].body["status"] == "open"
    assert alerts[0].body["severity"] == "critical"
    assert "cannot be reached" in alerts[0].body["title"]

    clock["now"] += 30
    assert monitor.check() == []
    app.services["detect"].drain()
    assert len(transport.requests) == 1

    engine.up = True
    clock["now"] += 30
    assert changes(monitor.check()) == [(ENGINE, "cleared")]
    closed = app.store.get("alerts", alerts[0].id)
    assert closed.body["status"] == "closed"
    assert app.store.count("alerts", {"rule_id": ENGINE, "status": "open"}) == 0


def test_the_health_service_runs_the_monitor_and_reports_it(server):
    from trailgrep.api.testing import call
    from trailgrep.auth import Principal

    app, engine, clock, transport = server
    health = app.services["health"]
    record = app.auth.create_user("root2", roles=["admin"])
    admin = Principal("user", user_id=record.id, username="root2")

    engine.up = False
    health.tick(clock["now"])
    clock["now"] += 30
    health.tick(clock["now"])                          # the tick runs the platform check too
    body = call(app, app.router, "GET", "/v1/health?refresh=true", principal=admin).json_body()
    platform = body["platform"]
    assert platform["active"] == 1
    item = platform["items"][0]
    assert item["rule_id"] == ENGINE and item["active"] and item["notified"]
    assert item["name"] == "Search engine unreachable" and item["severity"] == "critical"

    restarted = PlatformMonitor(app)                   # as after a restart of the server
    assert restarted.check() == []                     # the open alert is taken over
    assert app.store.count("alerts", {"rule_id": ENGINE}) == 1


def test_the_watchdog_runs_with_the_service_and_stops_with_it(server):
    app, engine, clock, transport = server
    health = app.services["health"]
    health.start()
    try:
        assert health.platform.watching
    finally:
        health.stop()
    assert not health.platform.watching
