"""The scheduler: service ticks and housekeeping.

    scheduler = Scheduler(app, app.service_entries)
    scheduler.start()            # a background thread; each due job runs on its own thread
    scheduler.stop()

    scheduler.run_due(now)       # tests: run what is due at `now`, in this thread

Every service that defines `tick(now)` and a `TICK_SECONDS` gets a job. A job that raises
is logged and counted; the others still run. A job that is still running when it comes
due again is skipped, so one slow tick never blocks another and never piles up. A job
whose thread cannot be started is not running: it is counted as failed and tried again
after `START_RETRY_SECONDS`.

Nothing a job raises ends a thread that has more to do. Whatever a job raises, an error
that is not an `Exception` too (`SystemExit`), is that job's failure: logged, counted,
and the job is due again at its next interval. A pass of the loop that raises is
counted (`Scheduler.loop_errors`) and the loop makes its next pass; one job the loop
cannot look at does not keep the jobs after it from starting. Should the loop itself
ever end without `stop`, its thread starts it again.

The loop's own thread can be refused as well ("can't start new thread"). `start` then
raises and the scheduler is `expected` and not `running`: no job runs. `retry` asks
for the thread again, no sooner than `START_RETRY_SECONDS` after the refused start;
the app calls it at every renewal of the worker lease, so the scheduler runs as soon
as the system gives a thread, without a restart. Each refused start is counted
(`start_failures`) and logged.

Housekeeping jobs: ended sessions are purged, the store's audit outbox and the app's
usage events are handed to the `sysindex` service when it is running, and case events
are handed to the delivery queue.

Each run of a job has its own request scope (`trailgrep.server.context`) with the source
`system`, so the audit events of one run share an id. `lag(now)` says how far behind the
scheduler is; the platform monitor raises an alert when it stalls.
"""

import os
import threading
from time import monotonic
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from trailgrep.core.diagnostics import failure_trace

from . import context

__all__ = ["Scheduler", "Job", "drain_audit", "drain_usage", "drain_cases",
           "SESSION_PURGE_SECONDS", "DRAIN_SECONDS", "START_RETRY_SECONDS",
           "START_RETRY_VARIABLE", "STOP_SECONDS", "STOP_VARIABLE"]

SESSION_PURGE_SECONDS = 300.0
DRAIN_SECONDS = 5.0
DRAIN_BATCH = 500
DRAIN_ROUNDS = 20
POLL_SECONDS = 0.5
#: How long a job waits to be tried again when the thread of its run could not be
#: started, or its own interval when that is shorter. Long enough that a system out of
#: threads is not asked for one by every job twice a second. The loop's own thread is
#: asked for again no sooner than this after a refused start.
#: `TRAILGREP_SCHEDULER_START_RETRY_SECONDS`, from a tenth of a second to an hour.
START_RETRY_VARIABLE = "TRAILGREP_SCHEDULER_START_RETRY_SECONDS"
DEFAULT_START_RETRY_SECONDS = 5.0
START_RETRY_LEAST, START_RETRY_MOST = 0.1, 3600.0


def _start_retry_seconds() -> float:
    """`TRAILGREP_SCHEDULER_START_RETRY_SECONDS`, read once when the program starts:
    the default when it is not set or is no number, and never outside its range."""
    text = os.environ.get(START_RETRY_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_START_RETRY_SECONDS
    except ValueError:
        found = DEFAULT_START_RETRY_SECONDS
    if found != found:  # "nan"
        found = DEFAULT_START_RETRY_SECONDS
    return max(START_RETRY_LEAST, min(found, START_RETRY_MOST))


START_RETRY_SECONDS = _start_retry_seconds()  # type: float

#: How long `Scheduler.stop` waits for the loop and the jobs that are running, all of
#: them together. `TRAILGREP_SCHEDULER_STOP_SECONDS`, up to ten minutes. `0`: no waiting.
STOP_VARIABLE = "TRAILGREP_SCHEDULER_STOP_SECONDS"
DEFAULT_STOP_SECONDS = 5.0
STOP_SECONDS_MOST = 600.0


def _stop_seconds() -> float:
    """`TRAILGREP_SCHEDULER_STOP_SECONDS`, read once when the program starts: the
    default when it is not set or is no number, and never outside its range."""
    text = os.environ.get(STOP_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_STOP_SECONDS
    except ValueError:
        found = DEFAULT_STOP_SECONDS
    if found != found:  # "nan"
        found = DEFAULT_STOP_SECONDS
    return max(0.0, min(found, STOP_SECONDS_MOST))


STOP_SECONDS = _stop_seconds()  # type: float


class Job(object):
    """One repeating piece of work."""

    def __init__(self, name: str, seconds: float, run: Callable[[float], Any]):
        if not seconds or seconds <= 0:
            raise ValueError("job %s needs a positive interval" % name)
        self.name = name
        self.seconds = float(seconds)
        self.run = run
        self.next_due = 0.0  # due at the first check
        self.running = False
        self.runs = 0
        self.failures = 0
        self.skipped = 0
        #: Times the job was due for an interval another run had already covered.
        self.already_run = 0
        self.last_started = None  # type: Optional[float]
        self.last_error = None  # type: Optional[str]
        #: The interval whose run key this process took for a run that never started
        #: (`Scheduler._not_started`); None when there is none.
        self.unstarted = None  # type: Optional[int]
        self.lock = threading.Lock()

    def status(self) -> Dict[str, Any]:
        return {"name": self.name, "every_seconds": self.seconds, "runs": self.runs,
                "failures": self.failures, "skipped": self.skipped,
                "already_run": self.already_run, "running": self.running,
                "last_started": self.last_started, "last_error": self.last_error}


class Scheduler(object):
    """Runs jobs when they are due. `clock` defaults to the app's clock."""

    def __init__(self, app: Any, entries: Sequence[Any] = (),
                 clock: Optional[Callable[[], float]] = None, housekeeping: bool = True):
        self.app = app
        self.clock = clock or app.now
        self.jobs = []  # type: List[Job]
        self._thread = None  # type: Optional[threading.Thread]
        self._stop = threading.Event()
        self._workers = []  # type: List[threading.Thread]
        #: True between `start` and `stop`: the loop is meant to be running.
        self.expected = False
        #: When the loop last looked for due jobs (the app's clock); None before it ran.
        self.last_loop = None  # type: Optional[float]
        #: Passes of the loop that raised, jobs a pass could not look at, and times the
        #: loop ended without `stop` and was started again.
        self.loop_errors = 0
        #: Starts of the loop's thread that the system refused, since the process began.
        self.start_failures = 0
        #: The same, in a row: 0 once the loop runs, and after `stop`.
        self.start_refused = 0
        #: Held while the loop is started or told to stop, so that a `retry` on one
        #: thread and a `stop` on another never leave a loop running after the stop.
        self._starting = threading.Lock()
        #: `monotonic()` before which `retry` does not ask for the thread again.
        self._retry_at = None  # type: Optional[float]
        #: `allowed()` False means this process may not run jobs now (another process
        #: holds the worker lease). None: no such rule.
        self.allowed = None  # type: Optional[Callable[[], bool]]
        #: `claim_slot(job, slot, now)` records the run key of a job; False means the job
        #: already ran for that interval, here or in another process. None: no run keys.
        self.claim_slot = None  # type: Optional[Callable[[str, int, float], bool]]
        for entry in entries:
            tick = getattr(entry.service, "tick", None)
            if entry.tick_seconds and callable(tick):
                self.add(entry.name, entry.tick_seconds, tick)
        if housekeeping:
            self.add("housekeeping.sessions", SESSION_PURGE_SECONDS,
                     lambda now: app.auth.sessions.purge())
            self.add("housekeeping.audit", DRAIN_SECONDS, lambda now: drain_audit(app))
            self.add("housekeeping.usage", DRAIN_SECONDS, lambda now: drain_usage(app))
            self.add("housekeeping.cases", DRAIN_SECONDS, lambda now: drain_cases(app))

    def add(self, name: str, seconds: float, run: Callable[[float], Any]) -> Job:
        if any(job.name == name for job in self.jobs):
            raise ValueError("job %s is scheduled twice" % name)
        job = Job(name, seconds, run)
        self.jobs.append(job)
        return job

    def job(self, name: str) -> Job:
        for job in self.jobs:
            if job.name == name:
                return job
        raise KeyError(name)

    def status(self) -> List[Dict[str, Any]]:
        return [job.status() for job in self.jobs]

    # -- running ---------------------------------------------------------------------

    def lag(self, now: Optional[float] = None) -> Tuple[float, List[Tuple[str, float]]]:
        """`(the worst lag, [(job, lag)])` in seconds. A job lags when it has been due
        without starting, or when its run has gone on past its interval. Jobs are only
        behind while the loop is meant to run (`expected`)."""
        moment = self.clock() if now is None else float(now)
        worst = 0.0
        found = []  # type: List[Tuple[str, float]]
        for job in list(self.jobs):
            lag = 0.0
            if job.running and job.last_started is not None:
                lag = max(0.0, moment - job.last_started - job.seconds)
            elif self.expected and job.next_due > 0:
                lag = max(0.0, moment - job.next_due)
            found.append((job.name, lag))
            worst = max(worst, lag)
        return worst, found

    def _run(self, job: Job, now: float) -> bool:
        """Run one job. Returns False when it failed. Never raises."""
        def failed(err: BaseException) -> bool:
            if isinstance(err, KeyboardInterrupt) \
                    and threading.current_thread() is threading.main_thread():
                raise err  # `run_due` in a program somebody is stopping by hand
            job.failures += 1
            try:
                job.last_error = failure_trace(err)
                self.app.log("scheduled job %s failed: %s" % (job.name, job.last_error))
            except Exception:  # noqa: BLE001 - a log that fails is not a second failure
                pass
            return False

        try:
            with context.scope(context.new_request_id("job"), context.SYSTEM):
                try:
                    job.run(now)
                except BaseException as err:  # noqa: BLE001 - one job must not stop the others
                    # Also what is not an `Exception` (`SystemExit`): left to end the
                    # thread, the run would be neither counted nor logged.
                    # Logged inside the scope: the line carries the id of this run.
                    return failed(err)
            job.last_error = None
            return True
        except Exception as err:  # noqa: BLE001 - the scope itself; never raise
            return failed(err)
        finally:
            job.runs += 1
            with job.lock:
                job.running = False

    def _claim(self, job: Job, now: float) -> bool:
        """Mark a due job as running. False when it is not due or still running."""
        with job.lock:
            if now < job.next_due:
                return False
            if job.running:
                job.skipped += 1
                job.next_due = now + job.seconds
                return False
            if not self._first_for_its_interval(job, now):
                return False
            job.running = True
            job.next_due = now + job.seconds
            job.last_started = now
            return True

    def _first_for_its_interval(self, job: Job, now: float) -> bool:
        """The run key: a job runs once for each of its intervals, whichever process is
        the worker. After a hand-over the new worker comes to an interval the old one
        already ran; it finds the key taken and waits for the next interval. A store
        that cannot record the key does not stop the job: the lease already keeps a
        second process from running it."""
        claim = self.claim_slot
        if claim is None:
            return True
        slot = int(now // job.seconds)
        unstarted, job.unstarted = job.unstarted, None
        if unstarted == slot:
            # The key of this interval is this process's own, taken for a run whose
            # thread could not be started. Nothing ran for it: asked again, the key
            # would say the interval is covered.
            return True
        try:
            first = bool(claim(job.name, slot, now))
        except Exception as err:  # noqa: BLE001
            self.app.log("scheduler: the run key of %s could not be recorded: %s"
                         % (job.name, failure_trace(err)))
            return True
        if not first:
            job.already_run += 1
            job.next_due = (slot + 1) * job.seconds
        return first

    def _may_run(self) -> bool:
        allowed = self.allowed
        return allowed is None or bool(allowed())

    def run_due(self, now: Optional[float] = None) -> List[str]:
        """Run every job that is due, one after another, in this thread. Returns the
        names of the jobs that ran (failed ones included). Nothing runs in a process
        that may not run jobs (`allowed`)."""
        moment = self.clock() if now is None else float(now)
        ran = []
        if not self._may_run():
            return ran
        for job in list(self.jobs):
            if self._claim(job, moment):
                self._run(job, moment)
                ran.append(job.name)
        return ran

    def _dispatch_due(self) -> None:
        moment = self.clock()
        self.last_loop = moment
        if not self._may_run():
            return
        self._workers = [worker for worker in self._workers if worker.is_alive()]
        for job in list(self.jobs):
            try:
                self._start_if_due(job, moment)
            except BaseException as err:  # noqa: BLE001 - the jobs after it still start
                self._loop_error("scheduler: the job %s could not be looked at"
                                 % job.name, err)

    def _start_if_due(self, job: Job, moment: float) -> None:
        before = job.last_started
        if self._claim(job, moment):
            try:
                worker = threading.Thread(target=self._run, args=(job, moment),
                                          name="trailgrep-job-%s" % job.name,
                                          daemon=True)
                worker.start()
            except Exception as err:  # noqa: BLE001 - "can't start new thread"
                self._not_started(job, moment, before, err)
            else:
                self._workers.append(worker)

    def _loop_error(self, what: str, err: BaseException) -> None:
        """Count and log an error of the loop itself. Never raises."""
        self.loop_errors += 1
        try:
            self.app.log("%s: %s" % (what, failure_trace(err)))
        except Exception:  # noqa: BLE001 - a log that fails must not end the loop
            pass

    def _not_started(self, job: Job, now: float, before: Optional[float],
                     err: Exception) -> None:
        """The thread of a run could not be started. `_run` takes the running mark off,
        and it will never run: left on, the mark would have every later run of the job
        skipped as "still running" for as long as the process lives. The job is not
        running, it is counted as failed, and it is due again soon. Never raises."""
        with job.lock:
            job.running = False
            job.last_started = before
            job.next_due = now + min(job.seconds, START_RETRY_SECONDS)
            # The run key of the interval is taken and nothing ran for it.
            job.unstarted = int(now // job.seconds) if self.claim_slot is not None else None
        job.failures += 1
        try:
            job.last_error = failure_trace(err)
            self.app.log("scheduled job %s could not be started: %s"
                         % (job.name, job.last_error))
        except Exception:  # noqa: BLE001 - the other jobs of the pass still start
            pass

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._dispatch_due()
            except BaseException as err:  # noqa: BLE001 - the loop outlives any pass
                self._loop_error("scheduler loop error", err)
            self._stop.wait(POLL_SECONDS)

    def _main(self) -> None:
        """What the scheduler's thread runs: the loop, and the loop again should it
        ever end without `stop` having been called. Nothing in `_loop` lets an error
        out; this is for the one nobody foresaw, so that no rule goes unevaluated
        until somebody restarts the server."""
        stop = self._stop
        while not stop.is_set():
            try:
                self._loop()
            except BaseException as err:  # noqa: BLE001
                self._loop_error("scheduler: the loop ended and is started again", err)
                stop.wait(POLL_SECONDS)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Run the loop on a thread of its own, from now until `stop`. Asking again
        while it runs changes nothing. When the system gives no thread, what it raised
        is raised here; the scheduler is then `expected` and not `running`, and `retry`
        asks again."""
        with self._starting:
            self.expected = True
            if not self.running:
                self._begin()

    def retry(self) -> bool:
        """Start the loop when it is meant to run and does not: after a start the
        system refused, once `START_RETRY_SECONDS` have passed since, and at once for
        a thread that ended. True when the loop runs. Never raises, and never starts
        anything before `start` or after `stop`."""
        with self._starting:
            if not self.expected:
                return False
            if self.running:
                return True
            if self._retry_at is not None and monotonic() < self._retry_at:
                return False
            try:
                self._begin()
            except Exception:  # noqa: BLE001 - counted and logged where it was raised
                return False
            return True

    def _begin(self) -> None:
        """Start the loop's thread; the caller holds `_starting`. A refused start is
        counted, logged and raised."""
        ended, self._thread = self._thread is not None, None
        self._stop.clear()
        thread = threading.Thread(target=self._main, name="trailgrep-scheduler", daemon=True)
        try:
            thread.start()
        except Exception as err:  # noqa: BLE001 - "can't start new thread"
            self.start_failures += 1
            self.start_refused += 1
            self._retry_at = monotonic() + START_RETRY_SECONDS
            self._say("scheduler: its thread could not be started (%d in a row); no "
                      "scheduled job runs until it is; asked for again in %g seconds: %s"
                      % (self.start_refused, START_RETRY_SECONDS, failure_trace(err)))
            raise
        # Kept once it runs. A thread the system would not start is not one to wait
        # for in `stop`.
        self._thread = thread
        self._retry_at = None
        if self.start_refused:
            self._say("scheduler: running, after %d refused starts" % self.start_refused)
            self.start_refused = 0
        elif ended:
            self.loop_errors += 1
            self._say("scheduler: its thread had ended and was started again")

    def _say(self, line: str) -> None:
        try:
            self.app.log(line)
        except Exception:  # noqa: BLE001 - a log that fails changes nothing here
            pass

    def stop(self, timeout: Optional[float] = None) -> None:
        """Stop starting jobs and wait briefly for the ones that are running:
        `timeout` seconds for the loop and all the jobs together (`STOP_SECONDS` when
        none is given), not that long for each of them. A job that is still running
        then is left to end by itself; its thread ends with the process."""
        seconds = STOP_SECONDS if timeout is None else max(0.0, float(timeout))
        until = monotonic() + seconds
        with self._starting:
            self.expected = False
            self._stop.set()
            thread, self._thread = self._thread, None
            self._retry_at, self.start_refused = None, 0
        if thread is not None:
            thread.join(max(0.0, until - monotonic()))
        # Read after the loop was waited for: a pass it was in may have started one more.
        workers, self._workers = self._workers, []
        for worker in workers:
            worker.join(max(0.0, until - monotonic()))


# --------------------------------------------------------------------------- housekeeping


def _each(service: Any, kind: str) -> Optional[Callable[[Dict[str, Any]], Any]]:
    """The sysindex method that takes one event of a kind: `write_audit(event)` or
    `write_usage(event)`."""
    method = getattr(service, "write_" + kind, None) if service is not None else None
    return method if callable(method) else None


def drain_audit(app: Any, batch: int = DRAIN_BATCH, rounds: int = DRAIN_ROUNDS) -> int:
    """Move audit events from the store's outbox to the `_audit` index.

    The `sysindex` service drains the outbox in its own tick (`drain_outbox`), so when it
    ticks this does nothing: two drains at once would index every event twice. A service
    without a tick is drained here, through `drain_outbox(now)` or one `write_audit(event)`
    per event. Events are acknowledged only after the service took them, so a failure
    leaves them in the outbox. Returns how many were moved; 0 without the service.
    """
    service = app.services.get("sysindex")
    if service is None:
        return 0
    own = getattr(service, "drain_outbox", None)
    if callable(own):
        if callable(getattr(service, "tick", None)):
            return 0
        return int(own(app.now()) or 0)
    write = _each(service, "audit")
    if write is None:
        return 0
    moved = 0
    for _ in range(rounds):
        events = app.store.drain_audit(batch)
        if not events:
            break
        for event in events:
            write({key: value for key, value in event.items() if key != "id"})
        app.store.ack_audit([event["id"] for event in events])
        moved += len(events)
        if len(events) < batch:
            break
    return moved


def drain_cases(app: Any) -> int:
    """Hand the case events that wait in the store's outbox to the delivery queue
    (`trailgrep.server.casenotify`). Returns how many were handed over."""
    from .casenotify import drain
    return drain(app)


def drain_usage(app: Any, batch: int = DRAIN_BATCH, rounds: int = DRAIN_ROUNDS) -> int:
    """Hand usage events that were recorded while the `sysindex` service was not running
    to its `write_usage(event)`. They stay queued (up to a cap) until it runs."""
    write = _each(app.services.get("sysindex"), "usage")
    if write is None:
        return 0
    moved = 0
    for _ in range(rounds):
        events = app.drain_usage(batch)
        if not events:
            break
        for position, event in enumerate(events):
            try:
                write(event)
            except Exception:
                app.requeue_usage(events[position:])
                raise
            moved += 1
        if len(events) < batch:
            break
    return moved
