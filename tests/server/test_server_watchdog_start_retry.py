"""A platform watchdog whose thread the system refused when the process took the worker
lease.

`App.start_background` starts the health service, which starts the watchdog once. When
the system gave no thread for it ("can't start new thread"), the server logged "service
health failed to start" and nothing asked again: for as long as the process lived the
only thing that checked the server was a scheduler job, and that job cannot report a
scheduler that stopped.

What holds now, in the same way as for the scheduler: the process that holds the lease
asks again at every renewal of it, no sooner than
`TRAILGREP_HEALTH_WATCHDOG_RETRY_SECONDS` after the refused start, until the watchdog
runs; `stop_background` and a lost lease end the asking; and while it lasts the
metrics and `GET /v1/status` say that the watchdog is meant to run and does not.

`threading.Thread.start` is made to raise for the first starts; the clocks are moved
by hand. Nothing sleeps, and nothing opens a socket.
"""

import threading

import pytest
from server_testlib import Client, make_app
from test_server_platform_metrics import lines_of, page_of
from test_server_scheduler_start_retry import Refusing, Time

from trailgrep.health import platform as platform_module
from trailgrep.health.platform import PlatformMonitor
from trailgrep.server import scheduler as scheduler_module

WATCH = "trailgrep-platform-watch"
RETRY = max(platform_module.START_RETRY_SECONDS, scheduler_module.START_RETRY_SECONDS)
WAIT = 10.0                     # for a thread that does run; never reached when it passes


@pytest.fixture
def passed(monkeypatch):
    """The `monotonic` of the watchdog and of the scheduler, moved by hand."""
    found = Time()
    monkeypatch.setattr(platform_module, "monotonic", found)
    monkeypatch.setattr(scheduler_module, "monotonic", found)
    return found


@pytest.fixture
def served(tmp_path, logs, clock):
    """An app with the health service: its watchdog starts with the background work."""
    made = make_app(tmp_path, logs, clock, service_modules=("trailgrep.health.service",))
    yield made
    made.coordinator.stop()
    made.close()


@pytest.fixture
def holder(served):
    """The app's coordinator, stepped by hand: `holder.start(threaded=False)` takes the
    lease and starts the background work, `holder.step()` is one renewal."""
    return served.coordinator


@pytest.fixture
def monitor(served):
    return served.services["health"].platform


def watchdog_lines(logs):
    return [line for line in logs if line.startswith("platform health: the watchdog")]


# ----------------------------------------------------------------- the reported shape


def test_a_watchdog_refused_at_the_start_runs_once_the_system_gives_a_thread(
        holder, monitor, logs, monkeypatch, passed):
    threads = Refusing(monkeypatch, 1, only=WATCH)

    assert holder.start(threaded=False) is True          # the lease is taken all the same
    assert threads.refused == [WATCH]
    assert monitor.wanted and not monitor.watching
    assert [line for line in logs if line.startswith("service health failed to start")]

    passed.now += RETRY
    assert holder.step() is True                         # the next renewal of the lease
    assert monitor.watching, "nothing started the watchdog again"
    assert monitor.start_failures == 1 and monitor.start_refused == 0
    told = watchdog_lines(logs)
    assert len(told) == 2 and "could not be started (1 in a row)" in told[0]
    assert told[1] == "platform health: the watchdog runs, after 1 refused starts"
    assert "can't start new thread" not in "".join(told), "no text of the error"


@pytest.mark.parametrize("refusals", [1, 2, 3, 7])
def test_it_is_asked_for_again_until_it_runs(holder, monitor, monkeypatch, passed, refusals):
    threads = Refusing(monkeypatch, refusals, only=WATCH)
    holder.start(threaded=False)
    for made in range(1, refusals):
        passed.now += RETRY
        holder.step()
        assert threads.asked(WATCH) == made + 1 and not monitor.watching
        assert monitor.start_refused == made + 1
    passed.now += RETRY
    holder.step()
    assert monitor.watching and threads.asked(WATCH) == refusals + 1
    assert monitor.start_failures == refusals and threads.started.count(WATCH) == 1

    holder.step()                                        # and then it is left alone
    passed.now += 10 * RETRY
    holder.step()
    assert threads.asked(WATCH) == refusals + 1 and monitor.watching


@pytest.mark.parametrize("refusals", [1, 2, 5])
def test_a_shortage_of_every_thread_ends_the_same_way(served, holder, monitor, monkeypatch,
                                                      passed, refusals):
    """Not only the watchdog's own thread: the first starts of any thread fail, the
    scheduler's among them. Both run in the end."""
    threads = Refusing(monkeypatch, refusals, only=None)
    holder.start(threaded=False)
    for _ in range(refusals):
        passed.now += RETRY
        holder.step()
    assert monitor.watching and served.scheduler.running
    assert len(threads.refused) == refusals and WATCH in threads.refused
    assert threads.started.count(WATCH) == 1


# -------------------------------------------------------------------- the interval


def test_it_is_not_asked_for_again_before_the_retry_interval(holder, monitor, monkeypatch,
                                                             passed):
    threads = Refusing(monkeypatch, 2, only=WATCH)
    holder.start(threaded=False)
    for _ in range(5):                                   # renewals that come sooner
        holder.step()
    passed.now += platform_module.START_RETRY_SECONDS - 0.01
    holder.step()
    assert threads.asked(WATCH) == 1, "a system out of threads was asked at every renewal"

    passed.now += 0.01
    holder.step()                                        # refused a second time
    assert threads.asked(WATCH) == 2 and not monitor.watching
    passed.now += platform_module.START_RETRY_SECONDS - 0.01
    holder.step()
    assert threads.asked(WATCH) == 2, "the interval counts from the last refused start"
    passed.now += 0.01
    holder.step()
    assert threads.asked(WATCH) == 3 and monitor.watching


def test_the_interval_is_a_setting_with_a_default_and_a_range(monkeypatch):
    assert platform_module.START_RETRY_VARIABLE == "TRAILGREP_HEALTH_WATCHDOG_RETRY_SECONDS"
    assert platform_module.DEFAULT_START_RETRY_SECONDS == 5.0
    assert (platform_module.START_RETRY_LEAST, platform_module.START_RETRY_MOST) == (0.1, 3600.0)
    monkeypatch.delenv(platform_module.START_RETRY_VARIABLE, raising=False)
    assert platform_module._start_retry_seconds() == 5.0
    for text, expected in (("0.5", 0.5), (" 12 ", 12.0), ("0", 0.1), ("-3", 0.1),
                           ("86400", 3600.0), ("inf", 3600.0), ("nan", 5.0), ("soon", 5.0),
                           ("", 5.0)):
        monkeypatch.setenv(platform_module.START_RETRY_VARIABLE, text)
        assert platform_module._start_retry_seconds() == expected, text


def test_the_app_can_be_asked_directly(served, holder, monitor, monkeypatch, passed):
    """`keep_background` is what the coordinator calls; it never raises and does nothing
    in a process that does not run the background work."""
    threads = Refusing(monkeypatch, 1, only=WATCH)
    served.keep_background()
    assert threads.asked(WATCH) == 0 and not monitor.wanted

    holder.start(threaded=False)
    served.keep_background()
    assert threads.asked(WATCH) == 1
    passed.now += RETRY
    served.keep_background()
    assert monitor.watching
    served.keep_background()
    assert threads.asked(WATCH) == 2


# --------------------------------------------------------------- what ends the asking


def test_stopping_the_background_work_ends_the_asking(served, holder, monitor, monkeypatch,
                                                      passed):
    threads = Refusing(monkeypatch, 1, only=WATCH)
    holder.start(threaded=False)
    served.stop_background()
    assert not monitor.wanted and monitor.start_refused == 0

    passed.now += 10 * RETRY
    served.keep_background()
    holder.step()
    assert threads.asked(WATCH) == 1 and not monitor.watching


def test_a_lost_lease_ends_the_asking_and_a_new_one_starts_the_watchdog(
        holder, monitor, monkeypatch, passed):
    threads = Refusing(monkeypatch, 1, only=WATCH)
    holder.start(threaded=False)
    lease = holder.lease
    renew, acquire = lease.renew, lease.acquire
    monkeypatch.setattr(lease, "renew", lambda *args, **kwargs: False)
    monkeypatch.setattr(lease, "acquire", lambda *args, **kwargs: False)

    passed.now += RETRY
    assert holder.step() is False                        # another process has the lease
    passed.now += RETRY
    holder.step()
    assert threads.asked(WATCH) == 1 and not monitor.wanted

    monkeypatch.setattr(lease, "renew", renew)
    monkeypatch.setattr(lease, "acquire", acquire)
    assert holder.step() is True                         # and gives it back
    assert monitor.watching and threads.asked(WATCH) == 2


def test_a_server_whose_scheduler_is_turned_off_gets_its_watchdog_back_too(
        tmp_path, logs, clock, monkeypatch, passed):
    """The asking does not hang on the scheduler: the health service starts with the
    background work whether or not the scheduler does."""
    made = make_app(tmp_path, logs, clock, config={"scheduler": False},
                    service_modules=("trailgrep.health.service",))
    monitor = made.services["health"].platform
    threads = Refusing(monkeypatch, 1, only=WATCH)
    try:
        assert made.coordinator.start(threaded=False) is True
        assert monitor.wanted and not monitor.watching
        passed.now += RETRY
        made.coordinator.step()
        assert monitor.watching and threads.asked(WATCH) == 2
        assert not made.scheduler.expected and not made.scheduler.running
    finally:
        made.coordinator.stop()
        made.close()
    assert not monitor.watching and not monitor.wanted


def test_retry_starts_nothing_before_start_and_nothing_after_stop(app, monkeypatch, passed):
    threads = Refusing(monkeypatch, 1, only=WATCH)
    monitor = PlatformMonitor(app)
    assert monitor.retry() is False                      # never started: not meant to run
    with pytest.raises(RuntimeError):
        monitor.start()
    assert monitor.retry() is False                      # too soon
    monitor.stop()
    passed.now += 10 * RETRY
    assert monitor.retry() is False
    assert threads.asked(WATCH) == 1 and not monitor.watching and not monitor.wanted
    assert monitor.start_failures == 1 and monitor.start_refused == 0


def test_a_start_by_hand_does_not_wait_for_the_interval(app, monkeypatch, passed):
    threads = Refusing(monkeypatch, 1, only=WATCH)
    monitor = PlatformMonitor(app)
    with pytest.raises(RuntimeError):
        monitor.start()
    try:
        monitor.start()                                  # the caller asks, now
        assert monitor.watching
        assert monitor.retry() is True and threads.asked(WATCH) == 2
    finally:
        monitor.stop()
    assert not monitor.watching


# ------------------------------------------------------- a thread that ended by itself


def test_a_watchdog_thread_that_ended_is_started_again_at_the_next_renewal(
        holder, monitor, logs, monkeypatch):
    threads = Refusing(monkeypatch, 0, only=WATCH)
    holder.start(threaded=False)
    first = monitor._thread
    monitor._stop.set()                                  # the loop ends, nobody stopped it
    first.join(WAIT)
    assert monitor.wanted and not monitor.watching

    holder.step()
    assert monitor.watching and monitor._thread is not first
    assert threads.asked(WATCH) == 2
    assert "platform health: the watchdog's thread had ended and was started again" in logs


def test_a_watchdog_that_was_stopped_in_a_check_ends_when_the_check_does(app, monkeypatch):
    """Stopped while a check is under way and started again before that check ends: the
    thread that was told to stop ends after its check, and one watchdog runs, not two."""
    entered, release = threading.Event(), threading.Event()

    def check(now=None):
        entered.set()
        release.wait(60.0)                               # the test releases it long before
        return []
    monitor = PlatformMonitor(app, watch_seconds=0.001)
    monkeypatch.setattr(monitor, "check", check)
    monitor.start()
    first = monitor._thread
    try:
        assert entered.wait(WAIT), "the watchdog never checked"
        monitor.stop(timeout=0.0)                        # it is still in its check
        assert first.is_alive() and not monitor.watching
        monitor.start()
        assert monitor.watching and monitor._thread is not first
        release.set()
        first.join(WAIT)
        assert not first.is_alive(), "the stopped watchdog went on watching"
        assert monitor.watching
    finally:
        release.set()
        monitor.stop()
    assert not monitor.watching


# ------------------------------------------------------------- it says so while it lasts


def test_the_metrics_say_that_the_watchdog_is_meant_to_run_and_does_not(
        served, holder, monkeypatch, passed):
    admin = Client(served)
    assert admin.setup().status == 201

    def read():
        text = page_of(admin)
        return [lines_of(text, name).get("") for name in (
            "trailgrep_platform_watchdog_running", "trailgrep_platform_watchdog_expected",
            "trailgrep_platform_watchdog_start_failures_total")]

    assert read() == [0.0, 0.0, 0.0]                     # not the holder: not meant to run
    Refusing(monkeypatch, 2, only=WATCH)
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


def test_a_server_without_the_health_service_has_no_watchdog_metrics(app, admin):
    assert "trailgrep_platform_watchdog" not in page_of(admin)
    assert admin.get("/v1/status").json_body()["watchdog"] is None


def test_the_status_is_degraded_and_says_why_while_the_watchdog_does_not_run(
        served, holder, monkeypatch, passed):
    admin = Client(served)
    assert admin.setup().status == 201
    before = admin.get("/v1/status").json_body()
    assert before["status"] == "ok" and "watchdog" not in before["reasons"]
    assert before["watchdog"] == {"expected": False, "running": False, "start_failures": 0}

    Refusing(monkeypatch, 1, only=WATCH)
    holder.start(threaded=False)
    during = admin.get("/v1/status").json_body()
    assert during["watchdog"] == {"expected": True, "running": False, "start_failures": 1}
    assert during["scheduler"]["running"] is True
    assert during["status"] == "degraded"
    assert "does not" in during["reasons"]["watchdog"]

    passed.now += RETRY
    holder.step()
    after = admin.get("/v1/status").json_body()
    assert after["watchdog"] == {"expected": True, "running": True, "start_failures": 1}
    assert after["status"] == "ok" and "watchdog" not in after["reasons"]


# ------------------------------------------------------------ with the threads for real


def test_the_coordinators_own_thread_starts_the_watchdog(served, monitor, logs, monkeypatch):
    """Nothing stepped by hand: `App.start`, the coordinator renewing on its thread,
    the real clock, and a system that refuses the watchdog's thread three times."""
    monkeypatch.setattr(platform_module, "START_RETRY_SECONDS", 0.01)
    served.coordinator.renew_seconds = 0.01
    began = threading.Event()
    watch = monitor._watch

    def watching(stop):
        began.set()
        watch(stop)
    monkeypatch.setattr(monitor, "_watch", watching)
    threads = Refusing(monkeypatch, 3, only=WATCH)
    served.start()
    try:
        assert began.wait(WAIT), "the watchdog never ran: %r" % (logs,)
        # The thread can run before the start that made it has recorded it; that start
        # holds this lock from before the thread until after the record.
        with monitor._starting:
            assert monitor.watching
            assert threads.refused == [WATCH] * 3 and monitor.start_failures == 3
    finally:
        served.stop()
    assert not monitor.watching and not monitor.wanted
