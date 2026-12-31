"""The scheduler: due times on a fake clock, failures kept apart, housekeeping, and the
loop thread. No test here waits on the wall clock for more than a moment."""

import threading

import pytest
from server_testlib import PASSWORD, Client, Clock, make_app

from trailgrep.api.services import ServiceEntry
from trailgrep.server.scheduler import Scheduler, drain_audit, drain_usage


class Ticker(object):
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def tick(self, now):
        self.calls.append(now)
        if self.fail:
            raise RuntimeError("tick broke 4711")


def _entry(name, service, seconds):
    return ServiceEntry(name, service, seconds, "trailgrep.%s.service" % name)


def _plain(app, entries=(), clock=None):
    return Scheduler(app, entries, clock, housekeeping=False)


def test_services_tick_when_due_on_the_given_clock(app):
    clock = Clock(1000.0)
    fast, slow = Ticker(), Ticker()
    scheduler = _plain(app, [_entry("fast", fast, 10), _entry("slow", slow, 60)], clock)

    assert scheduler.run_due() == ["fast", "slow"]   # everything is due at the start
    assert fast.calls == [1000.0] and slow.calls == [1000.0]
    clock.advance(9)
    assert scheduler.run_due() == []
    clock.advance(1)
    assert scheduler.run_due() == ["fast"]
    clock.advance(50)
    assert scheduler.run_due() == ["fast", "slow"]
    assert fast.calls == [1000.0, 1010.0, 1060.0] and slow.calls == [1000.0, 1060.0]
    assert scheduler.run_due(now=1060.0) == []
    assert scheduler.run_due(now=5000.0) == ["fast", "slow"]


def test_services_without_a_tick_or_an_interval_are_not_scheduled(app):
    scheduler = _plain(app, [_entry("quiet", object(), 10), _entry("manual", Ticker(), None),
                             _entry("zero", Ticker(), 0)])
    assert scheduler.jobs == [] and scheduler.run_due() == []


def test_a_failing_tick_does_not_stop_the_others(app, logs):
    clock = Clock(0.0)
    broken, healthy = Ticker(fail=True), Ticker()
    scheduler = _plain(app, [_entry("broken", broken, 5), _entry("healthy", healthy, 5)],
                       clock)
    assert scheduler.run_due() == ["broken", "healthy"]
    assert healthy.calls == [0.0]
    status = {job["name"]: job for job in scheduler.status()}
    assert status["broken"]["failures"] == 1 and status["broken"]["runs"] == 1
    assert status["broken"]["last_error"].startswith("RuntimeError. Traceback:")
    assert "4711" not in status["broken"]["last_error"]
    assert all("4711" not in line for line in logs)
    assert status["healthy"]["failures"] == 0 and status["healthy"]["last_error"] is None
    assert any("scheduled job broken failed" in line and "Traceback" in line for line in logs)

    broken.fail = False
    clock.advance(5)
    assert scheduler.run_due() == ["broken", "healthy"]   # it is tried again, and recovers
    assert scheduler.job("broken").last_error is None and scheduler.job("broken").runs == 2


def test_a_job_that_is_still_running_is_skipped_not_started_twice(app):
    clock = Clock(0.0)
    ticker = Ticker()
    scheduler = _plain(app, [_entry("slow", ticker, 5)], clock)
    scheduler.job("slow").running = True
    assert scheduler.run_due() == [] and ticker.calls == []
    assert scheduler.job("slow").skipped == 1
    scheduler.job("slow").running = False
    assert scheduler.run_due() == []          # it waits for its next turn
    clock.advance(5)
    assert scheduler.run_due() == ["slow"]


def test_jobs_need_a_unique_name_and_a_positive_interval(app):
    scheduler = _plain(app)
    scheduler.add("once", 5, lambda now: None)
    with pytest.raises(ValueError):
        scheduler.add("once", 5, lambda now: None)
    with pytest.raises(ValueError):
        scheduler.add("never", 0, lambda now: None)
    with pytest.raises(KeyError):
        scheduler.job("missing")


# --------------------------------------------------------------------------- housekeeping


def test_housekeeping_purges_sessions_that_have_ended(app, admin, clock):
    assert app.store.count("sessions") == 1
    assert "housekeeping.sessions" in app.scheduler.run_due()
    assert app.store.count("sessions") == 1
    clock.advance(13 * 3600)
    assert "housekeeping.sessions" in app.scheduler.run_due()
    assert app.store.count("sessions") == 0


class Writer(object):
    """A sysindex stand-in that takes one event per call and does not drain by itself."""

    def __init__(self, fail_at=None):
        self.audit, self.usage = [], []
        self.fail_at = fail_at

    def write_audit(self, event):
        if self.fail_at is not None and len(self.audit) >= self.fail_at:
            raise RuntimeError("index is down")
        self.audit.append(event)

    def write_usage(self, event):
        if self.fail_at is not None and len(self.usage) >= self.fail_at:
            raise RuntimeError("index is down")
        self.usage.append(event)


def test_without_the_sysindex_service_events_wait(app, admin):
    waiting = app.store.audit_backlog()
    assert waiting > 0
    assert drain_audit(app) == 0 and drain_usage(app) == 0
    assert app.store.audit_backlog() == waiting


def test_a_service_that_takes_one_event_per_call_gets_no_audit_event(app, admin, clock):
    """One `write_audit` per event and an acknowledgement after it is no record of
    what was sent: a process that ends between the two stores the batch again. The
    outbox is drained through `drain_outbox` only."""
    waiting = app.store.audit_backlog()
    writer = Writer()
    app.services["sysindex"] = writer
    assert "housekeeping.audit" in app.scheduler.run_due()
    assert writer.audit == [] and app.store.audit_backlog() == waiting
    assert app.scheduler.job("housekeeping.audit").failures == 0
    clock.advance(5)
    app.scheduler.run_due()
    assert writer.audit == [] and app.store.audit_backlog() == waiting
    assert drain_audit(app) == 0


def test_a_failing_drain_of_the_service_leaves_the_events_and_is_tried_again(
        app, admin, logs, clock):
    class Own(object):
        def __init__(self):
            self.fail, self.calls = True, []

        def drain_outbox(self, now=None):
            self.calls.append(now)
            if self.fail:
                raise RuntimeError("index is down")
            return 2

    waiting = app.store.audit_backlog()
    own = Own()
    app.services["sysindex"] = own
    assert "housekeeping.audit" in app.scheduler.run_due()
    assert app.store.audit_backlog() == waiting           # nothing was acknowledged
    assert app.scheduler.job("housekeeping.audit").failures == 1
    assert any("housekeeping.audit failed" in line for line in logs)
    own.fail = False
    clock.advance(5)
    app.scheduler.run_due()
    assert len(own.calls) == 2, "the next pass asks the service again"


def test_a_sysindex_service_that_drains_in_its_own_tick_is_left_alone(app, admin):
    class Real(object):
        def __init__(self):
            self.drained = []

        def tick(self, now):
            pass

        def drain_outbox(self, now=None):
            self.drained.append(now)
            return 3

        def write_audit(self, event):
            raise AssertionError("the server must not write audit events twice")

    waiting = app.store.audit_backlog()
    real = Real()
    app.services["sysindex"] = real
    assert drain_audit(app) == 0
    assert real.drained == [] and app.store.audit_backlog() == waiting

    del Real.tick                      # a service without a tick is drained by the server
    assert drain_audit(app) == 3 and real.drained == [app.now()]


def test_usage_recorded_before_the_sysindex_service_ran_is_handed_over(app):
    for number in range(3):
        app.record_usage("queries", 1, actor="usr_%d" % number, source="api")
    assert app.store.usage(group_by=())[0]["queries_run"] == 3   # counters do not wait
    writer = Writer(fail_at=1)
    app.services["sysindex"] = writer
    with pytest.raises(RuntimeError):
        drain_usage(app)
    assert [event["actor"] for event in writer.usage] == ["usr_0"]
    app.services["sysindex"] = Writer()
    assert drain_usage(app) == 2
    assert [event["actor"] for event in app.services["sysindex"].usage] == ["usr_1", "usr_2"]
    assert [event["metric"] for event in app.services["sysindex"].usage] == ["queries_run"] * 2
    assert drain_usage(app) == 0


def test_record_usage_goes_through_the_sysindex_service_when_it_runs(app):
    seen = []

    class Recorder(object):
        def record_usage(self, metric, amount, **dimensions):
            seen.append((metric, amount, dimensions))
    app.services["sysindex"] = Recorder()
    app.record_usage("queries", 2, actor="usr_1", source="mcp")
    assert seen == [("queries_run", 2, {"actor": "usr_1", "source": "mcp"})]
    assert app.drain_usage() == []


def test_record_usage_never_raises(app, logs):
    class Broken(object):
        def record_usage(self, metric, amount, **dimensions):
            raise RuntimeError("no disk")
    app.services["sysindex"] = Broken()
    app.record_usage("queries", 1)
    assert any("usage record queries_run was lost" in line for line in logs)


# --------------------------------------------------------------------------- the loop thread


def test_start_runs_jobs_in_the_background_and_stop_ends_the_loop(app):
    ran, release = threading.Event(), threading.Event()
    other = threading.Event()

    def slow(now):
        ran.set()
        release.wait(5)

    scheduler = _plain(app)
    scheduler.add("slow", 60, slow)
    scheduler.add("other", 60, lambda now: other.set())
    scheduler.start()
    try:
        assert scheduler.running
        assert ran.wait(5), "the slow job never started"
        assert other.wait(5), "a slow job blocked another one"
        assert scheduler.job("slow").running is True
        scheduler.start()  # a second start changes nothing
    finally:
        release.set()
        scheduler.stop()
    assert not scheduler.running
    assert scheduler.job("slow").runs == 1 and scheduler.job("slow").running is False


def test_app_start_and_stop_drive_services_and_the_scheduler(tmp_path):
    calls = []

    class Service(object):
        def __init__(self, name, fail=False):
            self.name, self.fail = name, fail

        def start(self):
            calls.append("start " + self.name)
            if self.fail:
                raise RuntimeError("cannot start")

        def stop(self):
            calls.append("stop " + self.name)

    logs = []
    app = make_app(tmp_path, logs)
    try:
        app.service_entries = [_entry("one", Service("one", fail=True), None),
                               _entry("two", Service("two"), None)]
        app.start()
        app.start()
        assert calls == ["start one", "start two"]
        assert app.scheduler.running
        assert any("service one failed to start" in line for line in logs)
        app.stop()
        assert calls == ["start one", "start two", "stop two", "stop one"]
        assert not app.scheduler.running
    finally:
        app.close()


def test_the_scheduler_setting_can_turn_the_loop_off(tmp_path):
    app = make_app(tmp_path, config={"scheduler": False})
    try:
        app.start()
        assert not app.scheduler.running
        Client(app).setup(password=PASSWORD)
        assert "housekeeping.sessions" in app.scheduler.run_due()  # still runnable by hand
    finally:
        app.close()


def test_service_ticks_are_scheduled_from_the_loaded_services(tmp_path):
    app = make_app(tmp_path)
    try:
        ticker = Ticker()
        scheduler = Scheduler(app, [_entry("detect", ticker, 30)])
        assert [job.name for job in scheduler.jobs] == [
            "detect", "housekeeping.sessions", "housekeeping.audit", "housekeeping.usage",
            "housekeeping.cases"]
        assert scheduler.run_due()[0] == "detect" and ticker.calls == [app.now()]
    finally:
        app.close()
