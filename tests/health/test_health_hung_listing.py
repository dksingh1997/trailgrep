"""An engine that hangs in the listing of its indexes, not in its health call.

The watchdog asked an engine that has a health call for that call alone. An engine that
said "healthy" and then never listed its indexes was reachable to the watchdog and to
the metric `trailgrep_engine_up`, and no alert was raised, while the health check of
the same server said that the engine could not be used. The watchdog now asks for the
health call and for the listing, both inside one bound, as the health check does.

An engine without a health call was asked for the listing before, inside the bound;
that is pinned here too. And the watchdog is asked 120 times in a row with a call that
hangs: one thread is held, whatever is asked and however often.

The engine hangs on an event the test holds, so a call that the test has not released
cannot come back. Nothing sleeps, and nothing opens a socket.
"""

import threading

import pytest
from test_health_hung_engine import (LONG, NOW, SHORT, App, Engine, _within, raised,
                                     roomy)

from trailgrep.health import PlatformMonitor, probe
from trailgrep.health.platform import ENGINE, SCHEDULER

THREAD = "trailgrep-health-engine"
LISTING = "the listing of its indexes has not answered for"


class Listing(Engine):
    """An engine without a health call: the listing of its indexes is all it is asked."""

    health = None


class Broken(Engine):
    """An engine that says it is healthy and whose listing fails while `broken` is set."""

    broken = True

    def list_indexes(self):
        self._call("list_indexes")
        if self.broken:
            raise RuntimeError("the metastore\ndoes not answer")
        return ["main"]


KINDS = [pytest.param(Engine, 1, id="with a health call"),
         pytest.param(Listing, 0, id="without a health call")]


@pytest.fixture
def started(monkeypatch):
    """The threads that the test's own thread starts, in the order it starts them. What
    another test left running cannot add to it."""
    mine, real, me = [], threading.Thread.start, threading.current_thread()

    def start(self):
        if threading.current_thread() is me:
            mine.append(self)
        return real(self)
    monkeypatch.setattr(threading.Thread, "start", start)
    return mine


def down(engine):
    """An app with `engine` whose scheduler is meant to run and whose thread is dead."""
    app = App(engine)
    app.scheduler.expected = True
    app.scheduler.running = False
    return app


# ---------------------------------------------------------------------- the watchdog


@pytest.mark.parametrize("kind, health_calls", KINDS)
def test_an_engine_that_hangs_in_its_listing_is_unreachable_after_two_checks(
        kind, health_calls, monkeypatch):
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = kind("list_indexes")
    app = down(engine)
    monitor = PlatformMonitor(app, disk_usage=roomy)
    try:
        came_back, first = _within(30.0, lambda: monitor.check(NOW))
        assert came_back, "the check waits for the listing of the indexes"
        assert [change["rule_id"] for change in first] == [SCHEDULER]
        assert monitor.engine_reachable is False and raised(app) == [SCHEDULER]

        came_back, second = _within(30.0, lambda: monitor.check(NOW + 30))
        assert came_back, "the second check waits for the listing of the indexes"
        assert [(change["rule_id"], change["change"]) for change in second] == [
            (ENGINE, "raised")]
        assert raised(app) == [ENGINE, SCHEDULER]
        item = monitor.status()["items"][0]
        assert item["active"] and item["checked"] and item["notified"]
        for moment in range(3):
            assert monitor.check(NOW + 60 + 30 * moment) == []
        # One listing is out, however often the watchdog asks.
        assert engine.calls["list_indexes"] == 1 and engine.calls["health"] == health_calls
    finally:
        engine.release.set()
    assert probe.probe(app, "engine").settle(10.0)
    monkeypatch.setattr(probe, "ENGINE_SECONDS", LONG)
    cleared = monitor.check(NOW + 300)
    assert [(change["rule_id"], change["change"]) for change in cleared] == [(ENGINE, "cleared")]
    assert monitor.engine_reachable is True and engine.calls["list_indexes"] == 2


@pytest.mark.parametrize("kind, health_calls", KINDS)
def test_the_alert_names_the_listing_as_what_has_not_answered(kind, health_calls, monkeypatch):
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = kind("list_indexes")
    app = down(engine)
    monitor = PlatformMonitor(app, disk_usage=roomy)
    try:
        monitor.check(NOW)
        monitor.check(NOW + 30)
        summary = monitor.status()["items"][0]["summary"]
        assert summary.startswith("The search engine at /mnt/shared/indexes cannot be "
                                  "reached: " + LISTING), summary
        text = [found["title"] for found in app.services["detect"].raised
                if found["rule_id"] == ENGINE]
        assert len(text) == 1 and LISTING in text[0]
    finally:
        engine.release.set()


def test_a_hung_health_call_is_still_named_as_the_health_check(monkeypatch):
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = Engine("health")
    app = down(engine)
    try:
        assert probe.engine_answers(app).startswith("its health check has not answered for ")
        assert engine.calls["list_indexes"] == 0     # it never got as far as the listing
    finally:
        engine.release.set()


@pytest.mark.parametrize("kind, health_calls", KINDS)
def test_the_watchdog_thread_itself_reports_an_engine_that_hangs_in_its_listing(
        kind, health_calls, monkeypatch):
    """The thread, not a call from the test: it is not stuck in its first check."""
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = kind("list_indexes")
    app = down(engine)
    monitor = PlatformMonitor(app, disk_usage=roomy, watch_seconds=0.01)
    monitor.start()
    try:
        assert app.services["detect"].engine_raised.wait(20.0), (
            "no engine alert: engine_reachable=%r, listings=%d, watching=%r, log=%r"
            % (monitor.engine_reachable, engine.calls["list_indexes"], monitor.watching,
               app.logs))
        assert monitor.watching and monitor.engine_reachable is False
        assert engine.calls["list_indexes"] == 1 and raised(app) == [ENGINE, SCHEDULER]
    finally:
        engine.release.set()
        monitor.stop()


def test_an_engine_whose_listing_fails_is_unreachable_until_it_lists_again():
    engine = Broken()
    app = down(engine)
    monitor = PlatformMonitor(app, disk_usage=roomy)
    assert [change["rule_id"] for change in monitor.check(NOW)] == [SCHEDULER]
    assert monitor.engine_reachable is False
    second = monitor.check(NOW + 30)
    assert [(change["rule_id"], change["change"]) for change in second] == [(ENGINE, "raised")]
    assert monitor.status()["items"][0]["summary"] == (
        "The search engine at /mnt/shared/indexes cannot be reached: the metastore does "
        "not answer. Searches, rule evaluation and ingest are failing until it answers "
        "again.")
    engine.broken = False
    cleared = monitor.check(NOW + 60)
    assert [(change["rule_id"], change["change"]) for change in cleared] == [(ENGINE, "cleared")]
    assert monitor.engine_reachable is True


# ------------------------------------------------------------------------ the metric


@pytest.mark.parametrize("kind, health_calls", KINDS)
def test_the_metric_says_down_for_an_engine_that_hangs_in_its_listing(
        kind, health_calls, monkeypatch):
    from trailgrep.server.selfmetrics import _engine_up
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = kind("list_indexes")
    app = down(engine)
    try:
        for _ in range(3):
            came_back, up = _within(30.0, lambda: _engine_up(app))
            assert came_back and up == 0, "the metrics page waits for the listing, or says up"
        assert engine.calls["list_indexes"] == 1
    finally:
        engine.release.set()
    assert probe.probe(app, "engine").settle(10.0)
    monkeypatch.setattr(probe, "ENGINE_SECONDS", LONG)
    assert _engine_up(app) == 1


def test_everyone_who_waits_for_the_same_call_is_told_what_it_is_asking(monkeypatch):
    """The watchdog started the call; the metrics page waits for the same one, and says
    the listing too, though its own question never ran."""
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = Engine("list_indexes")
    app = down(engine)
    try:
        assert probe.engine_answers(app).startswith(LISTING)
        assert probe.engine_answers(app).startswith(LISTING)
        assert engine.calls["list_indexes"] == 1 and engine.calls["health"] == 1
    finally:
        engine.release.set()


# ----------------------------------------------------- engines that answer, as before


def test_an_engine_that_answers_and_lists_is_asked_for_both_and_is_reachable():
    engine = Engine()
    app = down(engine)
    assert probe.engine_answers(app) is None
    assert engine.calls["health"] == 1 and engine.calls["list_indexes"] == 1


def test_an_engine_with_a_health_call_and_no_listing_is_asked_for_its_health_alone():
    class Bare(object):
        def health(self):
            return True
    assert probe.engine_answers(App(Bare())) is None


def test_an_engine_that_says_it_is_not_healthy_is_not_asked_for_its_listing():
    class Unwell(Engine):
        def health(self):
            self._call("health")
            return False
    engine = Unwell()
    assert probe.engine_answers(App(engine)) == "it does not answer its health check"
    assert engine.calls["list_indexes"] == 0


# ------------------------------------------------------------------ 120 checks in a row


@pytest.mark.parametrize("kind, hang", [
    pytest.param(Engine, "health", id="hangs in its health call"),
    pytest.param(Engine, "list_indexes", id="hangs in its listing"),
    pytest.param(Listing, "list_indexes", id="has no health call and hangs in its listing"),
])
def test_120_checks_of_a_hung_engine_hold_one_thread_and_raise_each_alert_once(
        kind, hang, started, monkeypatch):
    """The scheduler is dead and the engine hangs, for an hour of watch intervals: every
    check comes back, the status answers after each, both alerts are raised once, the
    engine is asked once, and of the threads the checks started one is left."""
    monkeypatch.setattr(probe, "ENGINE_SECONDS", SHORT)
    engine = kind(hang)
    app = down(engine)
    monitor = PlatformMonitor(app, disk_usage=roomy)
    try:
        after_two = None
        for number in range(120):
            monitor.check(NOW + 30 * number)
            status = monitor.status()
            assert status["checking_since"] is None
            assert status["checked_at"] is not None and status["items"][1]["active"]
            if number == 1:
                after_two = [thread for thread in started if thread.is_alive()]
        left = [thread for thread in started if thread.is_alive()]
        assert [thread.name for thread in left] == [THREAD]
        assert left == after_two, "the checks after the second left more threads behind"
        assert engine.calls[hang] == 1
        assert raised(app) == [ENGINE, SCHEDULER]
        assert monitor.engine_reachable is False and monitor.status()["active"] == 2
    finally:
        engine.release.set()
    assert left[0] in started and probe.probe(app, "engine").settle(10.0)
    assert not [thread for thread in started if thread.is_alive()]


# ------------------------------------------------------ an alert that is handed over


def test_status_answers_and_says_since_when_while_an_alert_is_being_handed_over():
    """Handing an alert over waits for the detect service, which writes to the store.
    `status()` does not wait with it: it answers from the last check that ended, and
    `checking_since` is the stale mark."""
    app = down(Engine())
    detect = app.services["detect"]
    entered, release, real = threading.Event(), threading.Event(), detect.raise_system

    def slow(found):
        entered.set()
        release.wait(60.0)                  # the test releases it long before that
        return real(found)
    detect.raise_system = slow
    monitor = PlatformMonitor(app, disk_usage=roomy)
    checking = threading.Thread(target=monitor.check, args=(NOW,), daemon=True)
    checking.start()
    try:
        assert entered.wait(10.0), "the check never handed the alert over"
        came_back, status = _within(10.0, monitor.status)
        assert came_back, "status() waits for the alert that is being handed over"
        assert status["checking_since"] == "2026-12-21T12:00:00Z"
        assert status["checked_at"] is None and status["active"] == 0
    finally:
        release.set()
    checking.join(10.0)
    assert not checking.is_alive()
    status = monitor.status()
    assert status["checking_since"] is None and status["checked_at"] == "2026-12-21T12:00:00Z"
    assert status["active"] == 1 and status["items"][1]["notified"]
