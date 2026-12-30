"""`Scheduler.stop(timeout)` with jobs that are still running.

Its text: "Stop starting jobs and wait briefly for the ones that are running." The wait
was `timeout` for the loop and then `timeout` again for every running job, one after
another: six jobs in the middle of something made `stop(0.5)` take three seconds, and
the fourteen jobs of a server made the default of five seconds more than a minute,
which is longer than a server is given to stop, before one service had been stopped.

What holds: `timeout` is one time for the loop and all the jobs together.

Most tests here have no thread and no clock of the machine: the threads are stand-ins
that say how long a wait for them takes, and the time is a number the test reads.
"""

import threading
import time

import pytest
from server_testlib import Clock
from test_server_scheduler_start_failure import plain

from trailgrep.server import scheduler as scheduler_module


class Time(object):
    """The time `stop` reads, in place of the machine's."""

    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class Waited(object):
    """Stands in for a thread. A wait for it takes `takes` seconds (None: it does not
    end, so the wait takes all the time it is given). `asked` is what it was given."""

    def __init__(self, clock, takes=None):
        self.clock, self.takes = clock, takes
        self.asked = []

    def join(self, timeout=None):
        assert timeout is not None, "a wait with no end"
        self.asked.append(timeout)
        spent = timeout if self.takes is None else min(timeout, self.takes)
        self.clock.now += spent

    def is_alive(self):
        return self.takes is None


@pytest.fixture
def waited(monkeypatch):
    """The time `stop` reads is this, and a wait for a stand-in moves it on."""
    made = Time()
    monkeypatch.setattr(scheduler_module, "monotonic", made, raising=False)
    return made


def stopped(app, waited, workers, loop=None, *timeout):
    """Stop a scheduler that has these threads. Returns the seconds it waited."""
    scheduler = plain(app, Clock(1000.0))
    scheduler._thread = loop
    scheduler._workers = list(workers)
    began = waited.now
    scheduler.stop(*timeout)
    assert scheduler._workers == [] and scheduler._thread is None
    assert scheduler.expected is False
    return waited.now - began


def test_stop_waits_one_timeout_and_not_one_for_each_running_job(app, waited):
    """The reported shape: six jobs that do not end, `stop(0.5)`."""
    jobs = [Waited(waited) for _ in range(6)]
    assert stopped(app, waited, jobs, None, 0.5) == 0.5, "it was 6 x 0.5 = 3.0 seconds"
    assert [job.asked for job in jobs] == [[0.5]] + [[0.0]] * 5


def test_the_loop_and_the_jobs_share_the_one_timeout(app, waited):
    loop, jobs = Waited(waited), [Waited(waited) for _ in range(3)]
    assert stopped(app, waited, jobs, loop, 0.5) == 0.5
    assert loop.asked == [0.5] and all(job.asked == [0.0] for job in jobs)


def test_a_job_that_ends_in_time_leaves_the_rest_of_the_time_to_the_others(app, waited):
    loop = Waited(waited, takes=0.1)
    jobs = [Waited(waited, takes=0.2), Waited(waited), Waited(waited, takes=0.0)]
    assert stopped(app, waited, jobs, loop, 1.0) == 1.0
    assert loop.asked == [1.0]
    assert [round(job.asked[0], 6) for job in jobs] == [0.9, 0.7, 0.0]


def test_jobs_that_have_ended_are_not_waited_for(app, waited):
    jobs = [Waited(waited, takes=0.0) for _ in range(14)]
    assert stopped(app, waited, jobs, Waited(waited, takes=0.0), 5.0) == 0.0
    assert all(job.asked == [5.0] for job in jobs)


@pytest.mark.parametrize("timeout", [0, 0.0, -1, -0.5])
def test_no_time_is_no_waiting(app, waited, timeout):
    jobs = [Waited(waited) for _ in range(4)]
    loop = Waited(waited)
    assert stopped(app, waited, jobs, loop, timeout) == 0.0
    assert loop.asked == [0.0] and all(job.asked == [0.0] for job in jobs)


def test_without_a_timeout_the_wait_is_the_setting(app, waited, monkeypatch):
    monkeypatch.setattr(scheduler_module, "STOP_SECONDS", 7.0, raising=False)
    jobs = [Waited(waited) for _ in range(14)]
    assert stopped(app, waited, jobs, Waited(waited, takes=0.0)) == 7.0, "not 14 x 7 seconds"


def test_the_server_stops_its_background_work_with_the_one_wait(app, waited, monkeypatch):
    """The other way in: `App.stop_background`, which gives no timeout."""
    monkeypatch.setattr(scheduler_module, "STOP_SECONDS", 5.0, raising=False)
    jobs = [Waited(waited) for _ in range(14)]
    app.scheduler._workers = list(jobs)
    app._background = True
    app.stop_background()
    assert waited.now - 100.0 == 5.0, "the fourteen jobs of a server: it was 70 seconds"
    assert app.scheduler._workers == []


def test_a_scheduler_with_nothing_running_stops_at_once_and_twice(app, waited):
    scheduler = plain(app, Clock(1000.0))
    scheduler.stop()
    scheduler.stop(3.0)
    assert waited.now == 100.0 and not scheduler.running


def test_the_time_to_wait_is_a_setting(monkeypatch):
    name = scheduler_module.STOP_VARIABLE
    assert name == "TRAILGREP_SCHEDULER_STOP_SECONDS"
    read = scheduler_module._stop_seconds
    monkeypatch.delenv(name, raising=False)
    assert read() == 5.0 == scheduler_module.DEFAULT_STOP_SECONDS
    for text, expected in [("30", 30.0), ("0.5", 0.5), ("0", 0.0), ("-4", 0.0),
                           ("1e9", 600.0), ("inf", 600.0), ("soon", 5.0), ("nan", 5.0),
                           ("", 5.0)]:
        monkeypatch.setenv(name, text)
        assert read() == expected, text


# ---------------------------------------------------------------------------- real threads


def test_six_real_jobs_in_the_middle_of_something_are_given_one_timeout(app, monkeypatch):
    """With threads and the machine's clock. What is checked is not how long the stop
    took, which the load of the machine changes, but how long it was ready to wait:
    none of these jobs ends, so every wait takes all the time it is given, and the
    waits for the six together may not be more than the one timeout."""
    jobs, timeout = 6, 0.2
    scheduler = plain(app, Clock(1000.0))
    release = threading.Event()
    running = []

    def slow(now):
        running.append(now)
        release.wait(30.0)
    for number in range(jobs):
        scheduler.add("slow-%d" % number, 3600.0, slow)
    asked = []
    real = threading.Thread.join

    def join(thread, timeout=None):
        if thread.name.startswith("trailgrep-job-"):
            asked.append(timeout)
        return real(thread, timeout)
    scheduler.start()
    try:
        deadline = time.monotonic() + 10.0
        while len(running) < jobs and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(running) == jobs
        monkeypatch.setattr(threading.Thread, "join", join)
        scheduler.stop(timeout)
        monkeypatch.setattr(threading.Thread, "join", real)
        assert len(asked) == jobs
        assert sum(asked) <= timeout, "%r: one timeout for each job" % (asked,)
        assert not scheduler.running
    finally:
        release.set()


# ------------------------------------------------------- a thread that could not be started


def test_a_scheduler_whose_thread_could_not_be_started_stops_and_starts_again(app, monkeypatch):
    """`start` kept the thread before it started it. The system gave none ("can't
    start new thread"), and `stop` then waited for a thread that had never run, which
    raises: the services after it were not stopped."""
    refuse = [True]
    real = threading.Thread.start

    def start(thread):
        if refuse[0] and thread.name == "trailgrep-scheduler":
            raise RuntimeError("can't start new thread")
        return real(thread)
    monkeypatch.setattr(threading.Thread, "start", start)
    calls = []
    scheduler = plain(app, Clock(1000.0))
    scheduler.add("job", 60, calls.append)
    with pytest.raises(RuntimeError):
        scheduler.start()
    assert not scheduler.running and scheduler.expected, "it is behind, and says so"
    scheduler.stop(0.5)                                  # does not raise

    refuse[0] = False
    scheduler.start()
    try:
        deadline = time.monotonic() + 10.0
        while not calls and time.monotonic() < deadline:
            time.sleep(0.01)
        assert calls == [1000.0] and scheduler.running
    finally:
        scheduler.stop(2.0)
    assert not scheduler.running
