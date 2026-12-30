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

Housekeeping jobs: ended sessions are purged, the store's audit outbox and the app's
usage events are handed to the `sysindex` service when it is running, and case events
are handed to the delivery queue.

Each run of a job has its own request scope (`trailgrep.server.context`) with the source
`system`, so the audit events of one run share an id. `lag(now)` says how far behind the
scheduler is; the platform monitor raises an alert when it stalls.
"""

import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from trailgrep.core.diagnostics import failure_trace

from . import context

__all__ = ["Scheduler", "Job", "drain_audit", "drain_usage", "drain_cases",
           "SESSION_PURGE_SECONDS", "DRAIN_SECONDS", "START_RETRY_SECONDS"]

SESSION_PURGE_SECONDS = 300.0
DRAIN_SECONDS = 5.0
DRAIN_BATCH = 500
DRAIN_ROUNDS = 20
POLL_SECONDS = 0.5
#: How long a job waits to be tried again when the thread of its run could not be
#: started, or its own interval when that is shorter. Long enough that a system out of
#: threads is not asked for one by every job twice a second.
START_RETRY_SECONDS = 5.0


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
        def failed(err: Exception) -> bool:
            job.failures += 1
            job.last_error = failure_trace(err)
            self.app.log("scheduled job %s failed: %s" % (job.name, job.last_error))
            return False

        try:
            with context.scope(context.new_request_id("job"), context.SYSTEM):
                try:
                    job.run(now)
                except Exception as err:  # noqa: BLE001 - one job must not stop the others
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
            except Exception as err:  # noqa: BLE001
                self.app.log("scheduler loop error: %s" % failure_trace(err))
            self._stop.wait(POLL_SECONDS)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        self.expected = True
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="trailgrep-scheduler",
                                        daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Stop starting jobs and wait briefly for the ones that are running."""
        self.expected = False
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout)
        for worker in self._workers:
            worker.join(timeout)
        self._workers = []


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
