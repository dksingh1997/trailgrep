"""The scheduler's loop, and a job, when something raises that nobody foresaw.

The loop is one thread for as long as the server lives: every rule, every report and
every sweep is started by it. An error that ended that thread would stop them all, with
nothing to say so but the lag on the metrics page. And a job that raised something that
is not an `Exception` (a `SystemExit` from a library) ended its own thread uncounted
and unlogged.

What holds: nothing a job raises goes uncounted, nothing a pass of the loop raises ends
the loop, one job that cannot be looked at does not keep the jobs after it from
starting, and a loop that ended all the same is started again by its thread.
"""

import threading
import time

import pytest
from server_testlib import Clock
from test_server_platform_metrics import lines_of, page_of
from test_server_scheduler_start_failure import one_pass, plain

from trailgrep.queryapi.service import QueryApi
from trailgrep.server import scheduler as scheduler_module


class Unforeseen(BaseException):
    """Not an `Exception`: what `except Exception` does not catch."""


def until(check, seconds=5.0):
    """Wait, with a deadline, for `check()` to be true. Returns what it last said."""
    deadline = time.monotonic() + seconds
    while True:
        found = check()
        if found or time.monotonic() >= deadline:
            return found
        time.sleep(0.01)


@pytest.mark.parametrize("raised", [SystemExit, Unforeseen, GeneratorExit])
def test_what_a_job_raises_is_counted_and_logged_whatever_it_is(app, logs, raised):
    clock = Clock(1000.0)
    calls = []

    def run(now):
        calls.append(now)
        if len(calls) == 1:
            raise raised("text-of-the-error-4711")
    scheduler = plain(app, clock)
    job = scheduler.add("job", 60, run)
    one_pass(scheduler)
    assert calls == [1000.0]
    assert job.failures == 1 and job.runs == 1 and job.running is False
    assert job.last_error.startswith(raised.__name__)
    assert any("scheduled job job failed" in line for line in logs)
    assert all("4711" not in line for line in logs), "no text of an error in the log"

    clock.advance(60)
    one_pass(scheduler)
    assert calls == [1000.0, 1060.0] and job.runs == 2 and job.last_error is None


def test_a_system_exit_in_a_job_run_in_the_calling_thread_is_counted_too(app, logs):
    clock = Clock(1000.0)

    def run(now):
        raise SystemExit(3)
    scheduler = plain(app, clock)
    job = scheduler.add("job", 60, run)
    after = []
    scheduler.add("after", 60, after.append)
    assert scheduler.run_due() == ["job", "after"]
    assert job.failures == 1 and job.running is False and after == [1000.0]


def test_a_keyboard_interrupt_still_stops_a_program_that_runs_jobs_by_hand(app):
    """`run_due` in the main thread: somebody pressed Ctrl-C. The job is not left
    marked as running."""
    clock = Clock(1000.0)

    def run(now):
        raise KeyboardInterrupt()
    scheduler = plain(app, clock)
    job = scheduler.add("job", 60, run)
    assert threading.current_thread() is threading.main_thread()
    with pytest.raises(KeyboardInterrupt):
        scheduler.run_due()
    assert job.running is False and job.runs == 1


@pytest.mark.parametrize("raised", [RuntimeError, Unforeseen, SystemExit])
def test_a_pass_that_raises_does_not_end_the_loop(app, logs, raised):
    """Here the check for whether this process may run jobs raises, once."""
    clock = Clock(1000.0)
    calls, asked = [], []

    def allowed():
        asked.append(1)
        if len(asked) == 1:
            raise raised("the lease")
        return True
    scheduler = plain(app, clock)
    scheduler.allowed = allowed
    job = scheduler.add("job", 60, calls.append)
    scheduler.start()
    try:
        assert until(lambda: calls), "the loop made no second pass"
        assert scheduler.running and scheduler.loop_errors == 1
        assert any("scheduler loop error: %s" % raised.__name__ in line for line in logs)
    finally:
        scheduler.stop()
    assert job.runs == 1


def test_a_log_that_fails_does_not_end_the_loop(app):
    """The loop logs the error of a pass. A log that raises there used to be the one
    error that left the loop."""
    clock = Clock(1000.0)
    calls, asked = [], []

    def allowed():
        asked.append(1)
        if len(asked) == 1:
            raise RuntimeError("the lease")
        return True

    def log(message):
        raise OSError("the log is full")
    app.log = log
    scheduler = plain(app, clock)
    scheduler.allowed = allowed
    scheduler.add("job", 60, calls.append)
    scheduler.start()
    try:
        assert until(lambda: calls), "the loop ended with its log"
        assert scheduler.running and scheduler.loop_errors == 1
    finally:
        scheduler.stop()


@pytest.mark.parametrize("raised", [RuntimeError, Unforeseen])
def test_a_job_that_cannot_be_looked_at_does_not_keep_the_next_from_starting(app, logs, raised):
    """Whether a job is due is asked job by job. One whose asking raises used to end the
    pass there, on every pass: the jobs after it never started."""
    clock = Clock(1000.0)
    calls = []
    scheduler = plain(app, clock)
    first = scheduler.add("first", 60, calls.append)
    scheduler.add("second", 60, calls.append)

    class Lock(object):
        def __enter__(self):
            raise raised("the lock of a job")

        def __exit__(self, *raised):
            return False
    first.lock = Lock()
    one_pass(scheduler)
    assert calls == [1000.0], "the second job ran"
    assert scheduler.loop_errors == 1
    assert any("the job first could not be looked at" in line for line in logs)


def test_a_loop_that_ended_is_started_again_by_its_thread(app, logs, monkeypatch):
    """Nothing in the loop lets an error out. Should one get out all the same, the
    thread starts the loop again and says so."""
    clock = Clock(1000.0)
    calls, loops = [], []
    scheduler = plain(app, clock)
    scheduler.add("job", 60, calls.append)
    real = scheduler._loop

    def loop():
        loops.append(1)
        if len(loops) == 1:
            raise Unforeseen("out of the loop")
        return real()
    monkeypatch.setattr(scheduler, "_loop", loop)
    monkeypatch.setattr(scheduler_module, "POLL_SECONDS", 0.01)
    scheduler.start()
    try:
        assert until(lambda: calls), "no job ran after the loop had ended"
        assert scheduler.running and len(loops) == 2 and scheduler.loop_errors == 1
        assert any("the loop ended and is started again" in line for line in logs)
    finally:
        scheduler.stop()
    assert not scheduler.running


def test_the_time_before_a_job_is_tried_again_is_a_setting(monkeypatch):
    name = scheduler_module.START_RETRY_VARIABLE
    assert name == "TRAILGREP_SCHEDULER_START_RETRY_SECONDS"
    read = scheduler_module._start_retry_seconds
    monkeypatch.delenv(name, raising=False)
    assert read() == 5.0 == scheduler_module.DEFAULT_START_RETRY_SECONDS
    for text, expected in [("30", 30.0), ("0.5", 0.5), ("0", 0.1), ("-4", 0.1),
                           ("1e9", 3600.0), ("soon", 5.0), ("nan", 5.0), ("", 5.0),
                           ("inf", 3600.0)]:
        monkeypatch.setenv(name, text)
        assert read() == expected, text


def test_the_setting_is_what_a_job_whose_thread_did_not_start_waits(app, monkeypatch):
    from test_server_scheduler_start_failure import Threads
    monkeypatch.setattr(scheduler_module, "START_RETRY_SECONDS", 12.0)
    clock = Clock(7200.0)
    scheduler = plain(app, clock)
    job = scheduler.add("hourly", 3600, lambda now: None)
    Threads(monkeypatch).refuse = None
    one_pass(scheduler)
    assert job.next_due == 7200.0 + 12.0


# ----------------------------------------------------------------------- the metrics page


def test_errors_of_the_loop_are_on_the_metrics_page(app, admin):
    assert lines_of(page_of(admin), "trailgrep_scheduler_loop_errors_total") == {"": 0}
    app.scheduler._loop_error("scheduler loop error", RuntimeError("no"))
    assert lines_of(page_of(admin), "trailgrep_scheduler_loop_errors_total") == {"": 1}


def test_the_workers_of_query_jobs_are_on_the_metrics_page(app, admin):
    names = ["trailgrep_query_job_workers", "trailgrep_query_job_workers_missing",
             "trailgrep_query_job_worker_restarts_total",
             "trailgrep_query_job_worker_errors_total",
             "trailgrep_query_job_store_errors_total", "trailgrep_query_jobs_unsettled"]
    text = page_of(admin)
    assert all(lines_of(text, name) == {} for name in names), "the service is not loaded"

    service = QueryApi(app, workers=2)
    app.services["queryapi"] = service
    try:
        text = page_of(admin)
        assert [lines_of(text, name) for name in names] == [{"": 0}] * 6

        class Health(object):
            def health(self):
                return {"workers": 1, "workers_missing": 1, "workers_replaced": 3,
                        "worker_errors": 4, "store_errors": 5, "unsettled": 2}
        service.jobs = Health()
        text = page_of(admin)
        assert [lines_of(text, name)[""] for name in names] == [1, 1, 3, 4, 5, 2]
    finally:
        app.services.pop("queryapi", None)
