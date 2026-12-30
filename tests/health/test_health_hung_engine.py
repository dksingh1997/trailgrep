"""An engine that does not fail but hangs: its health call, or the listing of its
indexes, never comes back.

The platform watchdog exists to say "engine unreachable" and "scheduler stalled". It
asked the engine with no bound and under the lock that `status()` takes, so one call
that hung stopped the watchdog, raised no alert, and made `GET /v1/health` wait with it.
The health check, the status and the metrics page asked the same way.

Every call that can hang is now waited for no longer than a setting
(`trailgrep.health.probe`). Here the engine hangs on an event the test holds, so what
is asserted does not depend on timing: a call that the test has not released cannot
come back. Nothing opens a socket.
"""

import collections
import threading

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.health import HealthService, PlatformMonitor, checks, probe
from trailgrep.health.platform import AUDIT, DISK, ENGINE, SCHEDULER

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
GB = 1000 ** 3
Usage = collections.namedtuple("Usage", "total used free")
SHORT = 0.05        # a bound for a call that is known to hang
LONG = 30.0         # a bound that a call released by the test never reaches


class Impatient(probe.Probe):
    """A probe that waits `SHORT` whatever its caller allows. For the one check of a test
    that is known to hang: every other check keeps its whole bound, so none of them is
    cut short on a slow machine."""

    def ask(self, call, seconds):
        return probe.Probe.ask(self, call, SHORT)


class Engine(object):
    """An engine whose calls named in `hang` do not come back until `release` is set."""

    name = "chunk"

    def __init__(self, *hang):
        self.hang = set(hang)
        self.entered = threading.Event()
        self.release = threading.Event()
        self.calls = collections.Counter()

    def _call(self, name):
        self.calls[name] += 1
        if name in self.hang:
            self.entered.set()
            self.release.wait(60.0)        # the test releases it long before that

    def health(self):
        self._call("health")
        return True

    def list_indexes(self):
        self._call("list_indexes")
        return ["main"]

    def describe(self, name):
        self._call("describe")
        return {"num_published_docs": 7, "size_published_splits": 700}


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
        self.raised, self.cleared = [], []
        self.engine_raised = threading.Event()

    def raise_system(self, found):
        self.raised.append(found)
        if found["rule_id"] == ENGINE:
            self.engine_raised.set()
        return found

    def clear_system(self, rule_id, group):
        self.cleared.append((rule_id, dict(group)))
        return 1


class Store(object):
    def count(self, kind, filters=None):
        return 0

    def drain_audit(self, limit):
        return []


class App(object):
    def __init__(self, engine):
        self.config = {"data_dir": "/var/lib/trailgrep", "engine_url": "/mnt/shared/indexes"}
        self.engine = engine
        self.scheduler = Scheduler()
        self.store = Store()
        self.services = {"detect": Detect()}
        self.audit_state = {"consecutive_failures": 0, "last_error": None}
        self.logs = []

    def now(self):
        return NOW

    def log(self, message):
        self.logs.append(message)


def roomy(path):
    return Usage(100 * GB, 50 * GB, 50 * GB)


@pytest.fixture
def hung():
    engine = Engine("health")
    yield engine
    engine.release.set()


def _within(seconds, call):
    """`(True, value)` when `call()` returned within `seconds`, else `(False, None)`."""
    box = []
    thread = threading.Thread(target=lambda: box.append(call()), daemon=True)
    thread.start()
    thread.join(seconds)
    return (True, box[0]) if box else (False, None)


def raised(app):
    return sorted(found["rule_id"] for found in app.services["detect"].raised)


# ------------------------------------------------------------------- the watchdog


def test_status_answers_while_a_check_waits_for_the_engine(hung, monkeypatch):
    """`HealthService.overall()` (GET /v1/health) asks `platform.status()`. It answers
    with what is known, and says that a check is under way, while that check waits."""
    monkeypatch.setattr(probe, "ENGINE_SECONDS", LONG)
    app = App(hung)
    monitor = PlatformMonitor(app, disk_usage=roomy)
    checking = threading.Thread(target=monitor.check, args=(NOW,), daemon=True)
    checking.start()
    assert hung.entered.wait(10.0), "the check never asked the engine"
    answered, status = _within(10.0, monitor.status)
    assert answered, "status() waits for the check that waits for the engine"
    assert status["checking_since"] == "2026-12-21T12:00:00Z" and status["checked_at"] is None
    assert [item["checked"] for item in status["items"]] == [False] * 4   # nothing is known yet
    hung.release.set()
    checking.join(10.0)
    assert not checking.is_alive()
    status = monitor.status()
    assert status["checking_since"] is None and status["checked_at"] == "2026-12-21T12:00:00Z"
    assert [item["checked"] for item in status["items"]] == [True] * 4 and status["active"] == 0
    assert monitor.engine_reachable is True


def test_a_hung_engine_is_unreachable_after_two_checks_and_the_rest_is_still_watched(
        hung, monkeypatch):
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    app = App(hung)
    app.scheduler.expected = True       # the loop is meant to run ...
    app.scheduler.running = False       # ... and its thread is dead
    monitor = PlatformMonitor(app, disk_usage=roomy)

    first = monitor.check(NOW)          # it comes back: the engine did not stop it
    assert [change["rule_id"] for change in first] == [SCHEDULER]
    assert monitor.engine_reachable is False and raised(app) == [SCHEDULER]

    second = monitor.check(NOW + 30)    # the second failed check in a row
    assert [(change["rule_id"], change["change"]) for change in second] == [(ENGINE, "raised")]
    assert raised(app) == [ENGINE, SCHEDULER]
    engine_item = monitor.status()["items"][0]
    assert engine_item["active"] and engine_item["checked"] and engine_item["notified"]
    assert "its health check has not answered for" in engine_item["summary"]
    for moment in range(3):
        assert monitor.check(NOW + 60 + 30 * moment) == []
    # One call hangs, however often the watchdog asks: no thread for each check.
    assert hung.calls["health"] == 1
    assert len([t for t in threading.enumerate() if t.name == "trailgrep-health-engine"]) == 1

    hung.release.set()                  # the engine answers again
    assert probe.probe(app, "engine").settle(10.0)
    monkeypatch.setattr(probe, "ENGINE_SECONDS", LONG)
    cleared = monitor.check(NOW + 300)
    assert [(change["rule_id"], change["change"]) for change in cleared] == [(ENGINE, "cleared")]
    assert monitor.engine_reachable is True and hung.calls["health"] == 2


def test_the_watchdog_thread_itself_reports_a_hung_engine(hung, monkeypatch):
    """The thread, not a call from the test: it is not stuck in its first check."""
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    app = App(hung)
    monitor = PlatformMonitor(app, disk_usage=roomy, watch_seconds=0.01)
    monitor.start()
    try:
        assert app.services["detect"].engine_raised.wait(20.0), (
            "no engine alert: engine_reachable=%r, health calls=%d, watching=%r, log=%r"
            % (monitor.engine_reachable, hung.calls["health"], monitor.watching, app.logs))
        assert monitor.watching and monitor.engine_reachable is False
        assert hung.calls["health"] == 1
    finally:
        hung.release.set()
        monitor.stop()


def test_a_disk_that_hangs_does_not_stop_the_other_conditions():
    """One step on from the engine: the disk of the data directory does not answer."""
    release, asked = threading.Event(), []

    def disk(path):
        asked.append(path)
        release.wait(60.0)
        return roomy(path)
    app = App(Engine())
    app.scheduler.expected = True
    monitor = PlatformMonitor(app, disk_usage=disk)
    monitor._probes[DISK] = Impatient("platform-disk")
    try:
        assert [change["rule_id"] for change in monitor.check(NOW)] == [SCHEDULER]
        assert monitor.check(NOW + 30) == []
        items = {item["rule_id"]: item for item in monitor.status()["items"]}
        assert items[DISK]["checked"] is False and items[DISK]["active"] is False
        assert "the check has not answered for" in items[DISK]["summary"]
        assert all(items[rule]["checked"] for rule in (ENGINE, SCHEDULER, AUDIT))
        assert len(asked) == 1 and any(DISK in line for line in app.logs)
    finally:
        release.set()


# ------------------------------------------------------------- the health service


def test_health_answers_and_the_scheduled_tick_ends_while_the_engine_hangs(hung, monkeypatch):
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    app = FakeApp(engine=hung, now=lambda: NOW)
    service = HealthService(app)
    answered, overall = _within(30.0, service.overall)
    assert answered, "GET /v1/health waits for the engine"
    assert overall["level"] == "fail" and overall["status"] == "down"
    engine = service.check("engine")
    assert engine["level"] == "fail" and engine["reachable"] is False
    assert "it has not answered for" in engine["summary"]
    for moment in range(4):             # the scheduler's job: it ends every time
        answered, _ = _within(30.0, lambda: service.tick(NOW + 60 * moment))
        assert answered, "the scheduled health tick does not end"
    platform = service.overall()["platform"]
    assert platform["items"][0]["active"] and platform["checking_since"] is None
    assert service.platform.engine_reachable is False
    # The check and the watchdog each hold one call, however often they ask.
    assert hung.calls["health"] == 2


def test_a_listing_that_hangs_after_the_health_call_is_a_failing_engine(monkeypatch):
    """One step later: the engine says it is there, and then does not list its indexes."""
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = Engine("list_indexes")
    try:
        found = checks.check_engine(FakeApp(engine=engine, now=lambda: NOW), NOW)
        assert found["level"] == "fail" and found["reachable"] is False
        assert "it has not answered for" in found["summary"]
    finally:
        engine.release.set()


def test_a_check_that_does_not_finish_is_unknown_and_the_whole_is_not_ok():
    """Two steps later: the engine answers and lists, and describing an index hangs."""
    engine = Engine("describe")
    app = FakeApp(engine=engine, now=lambda: NOW)
    probe.probe(app, "check-sources")           # the app now keeps its probes
    app._health_probes["check-engine"] = Impatient("check-engine")
    service = HealthService(app)
    try:
        overall = service.refresh(NOW)
        part = service.check("engine")
        assert part["level"] == "unknown" and part["unfinished"] is True
        assert "has not finished" in part["summary"]
        assert overall["level"] == "warn" and overall["status"] == "degraded"
        assert overall["summary"] == "The search engine check does not finish"
        assert "engine" in overall["unknown"]
        again = service.refresh(NOW + 60)      # it is not started a second time
        assert again["level"] == "warn" and engine.calls["describe"] == 1
        assert any("engine check has not finished" in line for line in app.logs)
    finally:
        engine.release.set()
    assert probe.probe(app, "check-engine").settle(10.0)
    del app._health_probes["check-engine"]      # a probe with the whole bound again
    assert service.refresh(NOW + 120)["level"] == "ok"
    assert service.check("engine")["events"] == 7


def test_a_check_that_cannot_get_a_thread_is_not_checked(monkeypatch):
    """No thread for the call: it was not made, which says nothing about the engine. It
    is neither up nor unreachable, and no alert is raised for it."""
    from trailgrep.server.selfmetrics import _engine_up

    def no_thread(self):
        raise RuntimeError("can't start new thread")
    engine = Engine()
    app = App(engine)
    monitor = PlatformMonitor(app, disk_usage=roomy)
    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "start", no_thread)
        found = checks.run_check("engine", checks.check_engine, app, NOW)
        assert found["level"] == "unknown" and "can't start new thread" in found["summary"]
        direct = checks.check_engine(app, NOW)
        assert direct["level"] == "unknown" and direct["reachable"] is None
        assert "can't start new thread" in direct["summary"]
        with pytest.raises(probe.NotAsked):
            probe.engine_answers(app)
        assert _engine_up(app) is None
        for moment in range(3):
            assert monitor.check(NOW + 30 * moment) == []
        items = monitor.status()["items"]
        assert [item["checked"] for item in items] == [False, True, False, False]
        assert not any(item["active"] for item in items) and monitor.engine_reachable is None
        assert "no thread could be started" in items[0]["summary"]
    assert engine.calls["health"] == 0 and raised(app) == []
    assert monitor.check(NOW + 120) == [] and monitor.engine_reachable is True
    assert all(item["checked"] for item in monitor.status()["items"])


# ------------------------------------------------------- the status and the metrics


def test_the_status_and_the_metrics_say_down_for_an_engine_that_hangs(hung, monkeypatch):
    from trailgrep.server.home import engine_state
    from trailgrep.server.selfmetrics import _engine_up
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    app = FakeApp(engine=hung, now=lambda: NOW, config={"engine_url": "/mnt/shared/indexes"})
    for _ in range(3):
        answered, state = _within(30.0, lambda: engine_state(app))
        assert answered, "GET /v1/status waits for the engine"
        assert state["status"] == "down" and state["indexes"] is None
        assert "it has not answered for" in state["error"]
        answered, up = _within(30.0, lambda: _engine_up(app))
        assert answered and up == 0, "the metrics page waits for the engine, or says up"
    assert hung.calls["health"] == 2    # one for the status, one for the metrics
    hung.release.set()
    assert probe.probe(app, "status-engine").settle(10.0)
    assert probe.probe(app, "engine").settle(10.0)
    monkeypatch.setattr(probe, "ENGINE_SECONDS", LONG)
    assert engine_state(app)["status"] == "ok" and _engine_up(app) == 1


# ------------------------------------------------------------------------ the probe


def test_a_probe_starts_one_call_and_everyone_waits_for_it():
    release, calls = threading.Event(), []

    def slow():
        calls.append(1)
        release.wait(60.0)
        return "answer"
    one = probe.Probe("test")
    assert one.out_for is None
    first = one.ask(slow, SHORT)
    assert not first.done and first.seconds >= SHORT
    again = one.ask(slow, SHORT)        # out for longer than the bound: told at once
    assert not again.done and len(calls) == 1 and one.out_for >= SHORT
    waiting = threading.Thread(target=lambda: calls.append(one.ask(slow, LONG)), daemon=True)
    waiting.start()
    release.set()
    waiting.join(10.0)
    assert calls[-1].done and calls[-1].value == "answer" and len(calls) == 2
    assert one.settle(10.0) and one.out_for is None
    assert one.ask(lambda: 7, LONG).value == 7       # a new call once the old one is back


def test_a_call_that_raises_is_done_and_bounded_raises_what_it_raised():
    def broken():
        raise OSError("connection refused")
    app = FakeApp(now=lambda: NOW)
    outcome = probe.probe(app, "broken").ask(broken, LONG)
    assert outcome.done and isinstance(outcome.error, OSError)
    with pytest.raises(OSError):
        probe.bounded(app, "broken", broken, LONG)
    assert probe.probe(app, "broken") is probe.probe(app, "broken")


def test_the_bounds_have_names_defaults_and_a_range(monkeypatch):
    assert probe.ENGINE_SECONDS_VARIABLE == "TRAILGREP_HEALTH_ENGINE_SECONDS"
    assert probe.CHECK_SECONDS_VARIABLE == "TRAILGREP_HEALTH_CHECK_SECONDS"
    assert (probe.DEFAULT_ENGINE_SECONDS, probe.DEFAULT_CHECK_SECONDS) == (5.0, 30.0)
    assert (probe.ENGINE_SECONDS_LEAST, probe.ENGINE_SECONDS_MOST) == (0.05, 120.0)
    assert (probe.CHECK_SECONDS_LEAST, probe.CHECK_SECONDS_MOST) == (0.05, 600.0)
    name = "TRAILGREP_HEALTH_TEST_SECONDS"
    monkeypatch.delenv(name, raising=False)
    assert probe._seconds(name, 5.0, 0.05, 120.0) == 5.0
    for text, expected in (("0.5", 0.5), ("7", 7.0), (" 3.5 ", 3.5), ("0", 0.05), ("-1", 0.05),
                           ("600", 120.0), ("inf", 120.0), ("nan", 5.0), ("soon", 5.0),
                           ("", 5.0)):
        monkeypatch.setenv(name, text)
        assert probe._seconds(name, 5.0, 0.05, 120.0) == expected, text


def test_how_long_a_call_has_been_out_in_words():
    assert [probe.words(seconds) for seconds in (0.05, 1, 5.9, 119, 120, 3700)] == [
        "0.1 seconds", "1 second", "5 seconds", "119 seconds", "2 minutes", "61 minutes"]
