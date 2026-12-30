"""A job whose thread cannot be started.

The loop marks a due job as running and then starts a thread for it. When the system
refuses the thread ("can't start new thread"), nothing ever runs that would take the
mark off again. The job must not stay marked: every later time it comes due it would be
skipped as "still running", for as long as the process lives.
"""

import threading

from server_testlib import Clock

from trailgrep.server import scheduler as scheduler_module
from trailgrep.server.scheduler import Scheduler


class Once(object):
    """A stop flag that lets the loop make exactly one pass, in the calling thread."""

    def __init__(self):
        self.flag = False

    def is_set(self):
        return self.flag

    def wait(self, seconds):
        self.flag = True

    def set(self):
        self.flag = True

    def clear(self):
        self.flag = False


class Threads(object):
    """Stands where `threading.Thread` is for the scheduler: `refuse` names the jobs
    whose thread the system will not start (None: every job)."""

    def __init__(self, monkeypatch):
        self.refuse = ()
        self.refused = []
        outer = self

        class Thread(threading.Thread):
            def start(self):
                job = self.name.replace("trailgrep-job-", "")
                if self.name.startswith("trailgrep-job-") and (
                        outer.refuse is None or job in outer.refuse):
                    outer.refused.append(job)
                    raise RuntimeError("can't start new thread 4711")
                return super().start()

        monkeypatch.setattr(scheduler_module.threading, "Thread", Thread)


def one_pass(scheduler):
    """One pass of the loop thread with the loop's own handling of errors, then wait
    for the jobs it started."""
    scheduler._stop = Once()
    scheduler._loop()
    for worker in list(scheduler._workers):
        if worker.ident is not None:        # one that was started
            worker.join(5)


def plain(app, clock):
    return Scheduler(app, (), clock, housekeeping=False)


def test_a_job_whose_thread_cannot_start_is_not_left_running(app, logs, monkeypatch):
    clock = Clock(1000.0)
    calls = []
    scheduler = plain(app, clock)
    job = scheduler.add("job", 60, calls.append)
    threads = Threads(monkeypatch)

    threads.refuse = None
    one_pass(scheduler)
    assert threads.refused == ["job"] and calls == []
    assert job.running is False, "nothing runs, so nothing would ever take the mark off"
    assert job.runs == 0 and job.failures == 1
    assert job.last_started is None, "no run was started"
    assert job.last_error.startswith("RuntimeError") and "4711" not in job.last_error
    assert any("scheduled job job could not be started" in line for line in logs)
    assert all("4711" not in line for line in logs)

    # The system has threads again: the job runs the next time it is due.
    threads.refuse = ()
    clock.advance(60)
    one_pass(scheduler)
    assert calls == [1060.0]
    assert job.running is False and job.runs == 1 and job.skipped == 0
    assert job.last_error is None


def test_it_is_tried_again_soon_and_not_a_whole_interval_later(app, monkeypatch):
    clock = Clock(7200.0)
    calls = []
    scheduler = plain(app, clock)
    job = scheduler.add("hourly", 3600, calls.append)
    threads = Threads(monkeypatch)

    threads.refuse = None
    one_pass(scheduler)
    assert calls == [] and job.running is False
    assert job.next_due == 7200.0 + scheduler_module.START_RETRY_SECONDS

    clock.advance(scheduler_module.START_RETRY_SECONDS - 1)
    one_pass(scheduler)
    assert len(threads.refused) == 1, "not asked again before the wait is over"
    clock.advance(1)
    one_pass(scheduler)
    assert len(threads.refused) == 2 and job.failures == 2

    threads.refuse = ()
    clock.advance(scheduler_module.START_RETRY_SECONDS)
    one_pass(scheduler)
    assert calls == [7200.0 + 2 * scheduler_module.START_RETRY_SECONDS]
    assert job.next_due == calls[0] + 3600


def test_a_short_interval_is_not_made_longer_by_the_wait(app, monkeypatch):
    clock = Clock(100.0)
    scheduler = plain(app, clock)
    job = scheduler.add("quick", 2, lambda now: None)
    Threads(monkeypatch).refuse = None
    one_pass(scheduler)
    assert job.next_due == 102.0


def test_the_other_jobs_of_the_pass_still_start(app, monkeypatch):
    clock = Clock(500.0)
    ran = []
    scheduler = plain(app, clock)
    scheduler.add("first", 30, lambda now: ran.append("first"))
    scheduler.add("second", 30, lambda now: ran.append("second"))
    scheduler.add("third", 30, lambda now: ran.append("third"))
    threads = Threads(monkeypatch)
    threads.refuse = ("second",)
    one_pass(scheduler)
    assert sorted(ran) == ["first", "third"]
    assert [job.running for job in scheduler.jobs] == [False, False, False]


def test_the_retry_keeps_the_run_key_of_its_interval(app, monkeypatch):
    """With run keys, the key of the interval was taken for the run that never started.
    Nothing ran for it, so the retry in the same interval runs without asking again:
    asked again, the key would say the interval is covered."""
    clock = Clock(6000.0)
    calls, asked = [], []
    taken = set()

    def claim(name, slot, now):
        asked.append((name, slot))
        if (name, slot) in taken:
            return False
        taken.add((name, slot))
        return True

    scheduler = plain(app, clock)
    scheduler.claim_slot = claim
    job = scheduler.add("keyed", 600, calls.append)
    threads = Threads(monkeypatch)

    threads.refuse = None
    one_pass(scheduler)
    assert asked == [("keyed", 10)] and calls == []

    threads.refuse = ()
    clock.advance(scheduler_module.START_RETRY_SECONDS)
    one_pass(scheduler)
    assert calls == [6000.0 + scheduler_module.START_RETRY_SECONDS]
    assert asked == [("keyed", 10)] and job.already_run == 0

    # The next interval has a key of its own, asked for as ever.
    clock.advance(600)
    one_pass(scheduler)
    assert asked == [("keyed", 10), ("keyed", 11)] and len(calls) == 2


def test_a_retry_that_falls_into_the_next_interval_asks_for_its_key(app, monkeypatch):
    clock = Clock(6598.0)        # two seconds before the interval ends
    calls, asked = [], []

    def claim(name, slot, now):
        asked.append(slot)
        return True

    scheduler = plain(app, clock)
    scheduler.claim_slot = claim
    scheduler.add("keyed", 600, calls.append)
    threads = Threads(monkeypatch)
    threads.refuse = None
    one_pass(scheduler)
    threads.refuse = ()
    clock.advance(scheduler_module.START_RETRY_SECONDS)
    one_pass(scheduler)
    assert asked == [10, 11] and len(calls) == 1


def test_stop_does_not_trip_over_a_thread_that_never_started(app, monkeypatch):
    clock = Clock(0.0)
    scheduler = plain(app, clock)
    scheduler.add("job", 60, lambda now: None)
    Threads(monkeypatch).refuse = None
    scheduler._stop = Once()
    scheduler._loop()
    scheduler.stop()             # joins the threads it knows of
    assert scheduler._workers == []


def test_lag_counts_a_job_that_could_not_start_as_behind_and_not_as_running(app, monkeypatch):
    clock = Clock(1000.0)
    scheduler = plain(app, clock)
    scheduler.add("job", 60, lambda now: None)
    scheduler.expected = True
    Threads(monkeypatch).refuse = None
    one_pass(scheduler)
    clock.advance(scheduler_module.START_RETRY_SECONDS + 40)
    worst, found = scheduler.lag()
    assert found == [("job", 40.0)] and worst == 40.0
