"""A scheduler whose thread the system refused when the process took the worker lease.

`App.start_background` started the scheduler once. When the system gave no thread for
it ("can't start new thread"), the error was logged and nothing asked again: the server
answered requests for as long as it lived and ran no rule, no report, no retention and
no digest.

What holds now: the process that holds the lease asks again at every renewal of it, no
sooner than `TRAILGREP_SCHEDULER_START_RETRY_SECONDS` after the refused start, until the
scheduler runs; `stop_background`, a lost lease and a scheduler that is turned off end
the asking; and while it lasts the metrics, `GET /v1/status` and the platform watchdog
say that the scheduler is meant to run and does not.
"""

import threading

import pytest
from server_testlib import Clock, make_app
from test_server_platform_metrics import lines_of, page_of
from test_server_scheduler_start_failure import plain

from trailgrep.health.platform import SCHEDULER, PlatformMonitor
from trailgrep.server import scheduler as scheduler_module

RETRY = scheduler_module.START_RETRY_SECONDS
WAIT = 10.0                     # for a thread that does run; never reached when it passes


class Refusing(object):
    """Stands where `threading.Thread.start` is. The first `count` starts are refused
    the way a system out of threads refuses them; `only` names the threads this
    applies to (None: every thread)."""

    def __init__(self, monkeypatch, count, only="trailgrep-scheduler"):
        self.left = count
        self.refused = []
        self.started = []
        outer = self
        real = threading.Thread.start

        def start(thread):
            if (only is None or thread.name == only) and outer.left > 0:
                outer.left -= 1
                outer.refused.append(thread.name)
                raise RuntimeError("can't start new thread")
            outer.started.append(thread.name)
            return real(thread)
        monkeypatch.setattr(threading.Thread, "start", start)

    def asked(self, name="trailgrep-scheduler"):
        """How often a thread of this name was asked for, refused or not."""
        return self.refused.count(name) + self.started.count(name)


class Time(object):
    """The scheduler's `monotonic`, moved by hand."""

    def __init__(self):
        self.now = 500.0

    def __call__(self):
        return self.now


@pytest.fixture
def passed(monkeypatch):
    found = Time()
    monkeypatch.setattr(scheduler_module, "monotonic", found)
    return found


@pytest.fixture
def holder(app):
    """The app's coordinator, stepped by hand: `holder.start(threaded=False)` takes the
    lease and starts the background work, `holder.step()` is one renewal."""
    yield app.coordinator
    app.coordinator.stop()


def probe(app):
    """A job that says when the scheduler ran it."""
    ran = threading.Event()
    app.scheduler.add("probe", 60, lambda now: ran.set())
    return ran


# ----------------------------------------------------------------- the reported shape


def test_a_scheduler_refused_at_the_start_runs_once_the_system_gives_a_thread(
        app, holder, logs, monkeypatch, passed):
    ran = probe(app)
    threads = Refusing(monkeypatch, 1)

    assert holder.start(threaded=False) is True          # the lease is taken all the same
    assert threads.refused == ["trailgrep-scheduler"]
    assert app.scheduler.expected and not app.scheduler.running

    passed.now += RETRY
    assert holder.step() is True                         # the next renewal of the lease
    assert app.scheduler.running, "nothing started the scheduler again"
    assert ran.wait(WAIT), "the scheduler runs no job"
    assert app.scheduler.start_failures == 1 and app.scheduler.start_refused == 0
    told = [line for line in logs if line.startswith("scheduler:")]
    assert len(told) == 2 and "could not be started (1 in a row)" in told[0]
    assert told[1] == "scheduler: running, after 1 refused starts"
    assert "can't start new thread" not in "".join(told), "no text of the error"


@pytest.mark.parametrize("refusals", [1, 2, 3, 7])
def test_it_is_asked_for_again_until_it_runs(app, holder, monkeypatch, passed, refusals):
    ran = probe(app)
    threads = Refusing(monkeypatch, refusals)
    holder.start(threaded=False)
    for made in range(1, refusals):
        passed.now += RETRY
        holder.step()
        assert threads.asked() == made + 1 and not app.scheduler.running
    passed.now += RETRY
    holder.step()
    assert app.scheduler.running and ran.wait(WAIT)
    assert threads.asked() == refusals + 1
    assert app.scheduler.start_failures == refusals

    holder.step()                                        # and then it is left alone
    passed.now += 10 * RETRY
    holder.step()
    assert threads.asked() == refusals + 1


@pytest.mark.parametrize("refusals", [1, 4])
def test_a_shortage_of_every_thread_ends_the_same_way(app, holder, monkeypatch, passed,
                                                      refusals):
    """Not only the scheduler's own thread: the first starts of any thread fail."""
    ran = probe(app)
    threads = Refusing(monkeypatch, refusals, only=None)
    holder.start(threaded=False)
    for _ in range(refusals):
        assert not app.scheduler.running
        passed.now += RETRY
        holder.step()
    assert app.scheduler.running and ran.wait(WAIT)
    assert threads.refused == ["trailgrep-scheduler"] * refusals


# -------------------------------------------------------------------- the interval


def test_it_is_not_asked_for_again_before_the_retry_interval(app, holder, monkeypatch,
                                                             passed):
    threads = Refusing(monkeypatch, 2)
    holder.start(threaded=False)
    for _ in range(5):                                   # renewals that come sooner
        holder.step()
    passed.now += RETRY - 0.01
    holder.step()
    assert threads.asked() == 1, "a system out of threads was asked at every renewal"

    passed.now += 0.01
    holder.step()                                        # refused a second time
    assert threads.asked() == 2 and not app.scheduler.running
    passed.now += RETRY - 0.01
    holder.step()
    assert threads.asked() == 2, "the interval counts from the last refused start"
    passed.now += 0.01
    holder.step()
    assert threads.asked() == 3 and app.scheduler.running


def test_the_app_can_be_asked_directly(app, holder, monkeypatch, passed):
    """`keep_background` is what the coordinator calls; it never raises and does nothing
    in a process that does not run the background work."""
    threads = Refusing(monkeypatch, 1)
    app.keep_background()
    assert threads.asked() == 0 and not app.scheduler.expected

    holder.start(threaded=False)
    app.keep_background()
    assert threads.asked() == 1
    passed.now += RETRY
    app.keep_background()
    assert app.scheduler.running
    app.keep_background()
    assert threads.asked() == 2


# --------------------------------------------------------------- what ends the asking


def test_stopping_the_background_work_ends_the_asking(app, holder, monkeypatch, passed):
    threads = Refusing(monkeypatch, 1)
    holder.start(threaded=False)
    app.stop_background()
    assert not app.scheduler.expected

    passed.now += 10 * RETRY
    app.keep_background()
    holder.step()
    assert threads.asked() == 1 and not app.scheduler.running


def test_a_lost_lease_ends_the_asking_and_a_new_one_starts_the_scheduler(
        app, holder, monkeypatch, passed):
    ran = probe(app)
    threads = Refusing(monkeypatch, 1)
    holder.start(threaded=False)
    lease = holder.lease
    renew, acquire = lease.renew, lease.acquire
    monkeypatch.setattr(lease, "renew", lambda *args, **kwargs: False)
    monkeypatch.setattr(lease, "acquire", lambda *args, **kwargs: False)

    passed.now += RETRY
    assert holder.step() is False                        # another process has the lease
    passed.now += RETRY
    holder.step()
    assert threads.asked() == 1 and not app.scheduler.expected

    monkeypatch.setattr(lease, "renew", renew)
    monkeypatch.setattr(lease, "acquire", acquire)
    assert holder.step() is True                         # and gives it back
    assert app.scheduler.running and ran.wait(WAIT)
    assert threads.asked() == 2


def test_a_scheduler_that_is_turned_off_is_never_asked_for(tmp_path, logs, clock,
                                                           monkeypatch, passed):
    app = make_app(tmp_path, logs, clock, config={"scheduler": False})
    threads = Refusing(monkeypatch, 0)
    try:
        assert app.coordinator.start(threaded=False) is True
        passed.now += 10 * RETRY
        app.coordinator.step()
        app.keep_background()
        assert threads.asked() == 0 and not app.scheduler.expected
    finally:
        app.coordinator.stop()
        app.close()


def test_retry_starts_nothing_before_start_and_nothing_after_stop(app, monkeypatch,
                                                                  passed):
    threads = Refusing(monkeypatch, 1)
    scheduler = plain(app, Clock(1000.0))
    assert scheduler.retry() is False                    # never started: not meant to run
    with pytest.raises(RuntimeError):
        scheduler.start()
    assert scheduler.retry() is False                    # too soon
    scheduler.stop(0.5)
    passed.now += 10 * RETRY
    assert scheduler.retry() is False
    assert threads.asked() == 1 and not scheduler.running and not scheduler.expected
    assert scheduler.start_failures == 1 and scheduler.start_refused == 0


def test_a_start_by_hand_does_not_wait_for_the_interval(app, monkeypatch, passed):
    calls = []
    done = threading.Event()
    threads = Refusing(monkeypatch, 1)
    scheduler = plain(app, Clock(1000.0))
    scheduler.add("job", 60, lambda now: (calls.append(now), done.set()))
    with pytest.raises(RuntimeError):
        scheduler.start()
    try:
        scheduler.start()                                # the caller asks, now
        assert scheduler.running and done.wait(WAIT)
        assert scheduler.retry() is True and threads.asked() == 2
    finally:
        scheduler.stop(2.0)
    assert calls == [1000.0]


# ------------------------------------------------------- a thread that ended by itself


def test_a_scheduler_thread_that_ended_is_started_again_at_the_next_renewal(
        app, holder, logs, monkeypatch):
    threads = Refusing(monkeypatch, 0)
    holder.start(threaded=False)
    first = app.scheduler._thread
    app.scheduler._stop.set()                            # the loop ends, nobody stopped it
    first.join(WAIT)
    assert app.scheduler.expected and not app.scheduler.running
    errors = app.scheduler.loop_errors

    ran = probe(app)
    holder.step()
    assert app.scheduler.running and app.scheduler._thread is not first
    assert ran.wait(WAIT)
    assert threads.asked() == 2
    assert app.scheduler.loop_errors == errors + 1
    assert "scheduler: its thread had ended and was started again" in logs


# ------------------------------------------------------------- it says so while it lasts


def test_the_metrics_say_that_the_scheduler_is_meant_to_run_and_does_not(
        app, admin, holder, monkeypatch, passed):
    def read():
        text = page_of(admin)
        return [lines_of(text, name).get("") for name in (
            "trailgrep_scheduler_running", "trailgrep_scheduler_expected",
            "trailgrep_scheduler_start_failures_total")]

    assert read() == [0.0, 0.0, 0.0]                     # not the holder: not meant to run
    Refusing(monkeypatch, 2)
    holder.start(threaded=False)
    assert read() == [0.0, 1.0, 1.0]
    passed.now += RETRY
    holder.step()
    assert read() == [0.0, 1.0, 2.0]
    passed.now += RETRY
    holder.step()
    assert read() == [1.0, 1.0, 2.0]
    holder.stop()
    assert read() == [0.0, 0.0, 2.0]


def test_the_status_is_degraded_and_says_why_while_the_scheduler_does_not_run(
        app, admin, holder, monkeypatch, passed):
    before = admin.get("/v1/status").json_body()
    assert before["status"] == "ok" and "scheduler" not in before["reasons"]

    Refusing(monkeypatch, 1)
    holder.start(threaded=False)
    during = admin.get("/v1/status").json_body()
    assert during["scheduler"]["running"] is False
    assert during["process"]["runs_background_work"] is True
    assert during["status"] == "degraded"
    assert "does not" in during["reasons"]["scheduler"]

    passed.now += RETRY
    holder.step()
    after = admin.get("/v1/status").json_body()
    assert after["scheduler"]["running"] is True
    assert after["status"] == "ok" and "scheduler" not in after["reasons"]


def test_the_watchdog_says_that_the_start_was_refused_and_that_it_is_asked_for_again(
        app, holder, monkeypatch, passed):
    def scheduler_item(monitor):
        monitor.check(app.now())
        return [item for item in monitor.status()["items"]
                if item["rule_id"] == SCHEDULER][0]

    monitor = PlatformMonitor(app)
    assert scheduler_item(monitor)["active"] is False

    Refusing(monkeypatch, 2)
    holder.start(threaded=False)
    passed.now += RETRY
    holder.step()
    found = scheduler_item(monitor)
    assert found["active"] is True
    assert "could not be started" in found["summary"]
    assert "2 times in a row" in found["summary"] and "restart" not in found["summary"]

    passed.now += RETRY
    holder.step()
    assert scheduler_item(monitor)["active"] is False


# ------------------------------------------------------------ with the threads for real


def test_the_coordinators_own_thread_starts_the_scheduler(app, logs, monkeypatch):
    """Nothing stepped by hand: `App.start`, the coordinator renewing on its thread,
    the real clock, and a system that refuses the scheduler's thread three times."""
    monkeypatch.setattr(scheduler_module, "START_RETRY_SECONDS", 0.01)
    app.coordinator.renew_seconds = 0.01
    ran = probe(app)
    threads = Refusing(monkeypatch, 3)
    app.start()
    try:
        assert ran.wait(WAIT), "the scheduler never ran: %r" % (logs,)
        assert app.scheduler.running
        assert threads.refused == ["trailgrep-scheduler"] * 3
        assert app.scheduler.start_failures == 3
    finally:
        app.stop()
    assert not app.scheduler.running and not app.scheduler.expected


# ------------------------------------------- the other threads of the start, refused


def test_a_coordinator_whose_own_thread_was_refused_still_stops_everything(
        app, monkeypatch):
    """`App.start` raises, which is the loud end it should have. The stop that follows
    waited for a thread that had never run, which raises too: the background work went
    on and the lease was kept until it ran out."""
    Refusing(monkeypatch, 1, only="trailgrep-role")
    with pytest.raises(RuntimeError):
        app.start()
    assert app.coordinator.holding and app.scheduler.running

    app.stop()                                           # does not raise
    assert not app.coordinator.holding and not app.scheduler.running
    assert app.coordinator.lease.read() is None, "the lease was not given up"


def test_a_watchdog_whose_thread_was_refused_stops_and_starts_again(app, monkeypatch):
    Refusing(monkeypatch, 1, only="trailgrep-platform-watch")
    monitor = PlatformMonitor(app)
    with pytest.raises(RuntimeError):
        monitor.start()
    assert not monitor.watching
    monitor.stop()                                       # does not raise
    monitor.start()
    try:
        assert monitor.watching
    finally:
        monitor.stop()
    assert not monitor.watching
