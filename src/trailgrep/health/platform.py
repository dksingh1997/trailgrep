"""The server watching itself: alerts for its own faults, through the normal sinks.

    monitor = PlatformMonitor(app)
    monitor.check(now)      # raise what became true, clear what stopped being true
    monitor.status()        # each condition: active or not, since when, in words
    monitor.start()         # a watchdog thread that calls check() every 30 seconds

Four conditions, each a system rule (`system.platform.*`), raised and cleared the way
`trailgrep.connections.monitor` does it for `system.source.*`:

- `system.platform.engine-unreachable`: the search engine failed two checks in a row;
- `system.platform.scheduler-stalled`: the scheduler thread died, stopped looking for
  due jobs, or one job has been running far past its interval;
- `system.platform.disk-nearly-full`: the disk that holds the data directory has less
  than 3% or 1 GB free (cleared at 5% and 2 GB, so it does not flap at the edge);
- `system.platform.audit-writer-failing`: audit events cannot be written to the store,
  or the oldest event has waited more than 15 minutes to be indexed.

Where a detection goes: `detect.raise_system(detection)` opens an alert and offers it to
every sink; `detect.clear_system(rule_id, group)` closes it when the condition ends.
Without the detect service the detection is written to `_detections` through `sysindex`.
One detection per episode. An episode that could not be handed over is retried on every
check. After a restart an alert that is still open for a condition is taken over, not
raised a second time.

The watchdog is a thread of its own, not a scheduler job: a job cannot report that the
scheduler has stopped.

Nothing the watchdog asks about the four conditions can stop it. The engine is asked through
`trailgrep.health.probe` and waited for no longer than `TRAILGREP_HEALTH_ENGINE_SECONDS`:
an engine whose health call, or whose listing of its indexes, does not come back is
unreachable, like one that refuses.
The disk and the audit outbox are waited for no longer than
`TRAILGREP_HEALTH_CHECK_SECONDS`; a condition whose check did not finish stays as it
was, says so (`checked` is false) and does not hold up the others. `status()` never
waits for a check: it answers from what the last one found, and `checking_since` says
when a check that is still under way began.

Handing an alert over is not such a question. The detect service writes it to the
store, queues its delivery and gives the detection to the writer of the system indexes;
none of the three waits for the engine. The watchdog waits for the store there, as
every request of the server does, and `checking_since` shows since when.

The watchdog's own thread can be refused ("can't start new thread"). `start` then
raises, and the watchdog is `wanted` and not `watching`: nothing but the scheduler's
health job checks the four conditions, and that job cannot report a scheduler that
stopped. `retry` asks for the thread again, no sooner than
`TRAILGREP_HEALTH_WATCHDOG_RETRY_SECONDS` after the refused start; the app calls it at
every renewal of the worker lease, so the watchdog runs as soon as the system gives a
thread, without a restart. A thread that ended is started again the same way. Each
refused start is counted (`start_failures`) and logged.
"""

import os
import shutil
import threading
from time import monotonic
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from trailgrep.core.diagnostics import failure_trace
from trailgrep.store import timestamp

from . import probe
from .checks import (FREE_FAIL_BYTES, FREE_FAIL_FRACTION, human_bytes, human_duration)

__all__ = ["PlatformMonitor", "SYSTEM_RULES", "ENGINE", "SCHEDULER", "DISK", "AUDIT",
           "detection", "WATCH_SECONDS", "START_RETRY_SECONDS", "START_RETRY_VARIABLE"]

ENGINE = "system.platform.engine-unreachable"
SCHEDULER = "system.platform.scheduler-stalled"
DISK = "system.platform.disk-nearly-full"
AUDIT = "system.platform.audit-writer-failing"
#: rule id -> (title, severity, component)
SYSTEM_RULES = {
    ENGINE: ("Search engine unreachable", "critical", "engine"),
    SCHEDULER: ("Scheduler stalled", "high", "scheduler"),
    DISK: ("Data directory disk nearly full", "high", "disk"),
    AUDIT: ("Audit writer failing", "high", "audit"),
}
RULE_IDS = (ENGINE, SCHEDULER, DISK, AUDIT)

WATCH_SECONDS = 30.0
ENGINE_FAILURES = 2                 # failed checks in a row before the alert
LOOP_STALL_SECONDS = 120.0          # the loop polls twice a second
JOB_STALL_FACTOR = 20               # a run this many intervals long is stuck ...
JOB_STALL_MIN_SECONDS = 1800.0      # ... but never before half an hour
FREE_CLEAR_FRACTION = 0.05
FREE_CLEAR_BYTES = 2 * 1000 ** 3
AUDIT_FAILURES = 3                  # lost audit events in a row before the alert
AUDIT_WAIT_SECONDS = 900.0          # the oldest event waiting to be indexed

#: How soon the watchdog's thread is asked for again after a start that the system
#: refused. Long enough that a system out of threads is not asked for one at every
#: renewal of the lease. `TRAILGREP_HEALTH_WATCHDOG_RETRY_SECONDS`, from a tenth of a
#: second to an hour.
START_RETRY_VARIABLE = "TRAILGREP_HEALTH_WATCHDOG_RETRY_SECONDS"
DEFAULT_START_RETRY_SECONDS = 5.0
START_RETRY_LEAST, START_RETRY_MOST = 0.1, 3600.0


def _start_retry_seconds() -> float:
    """`TRAILGREP_HEALTH_WATCHDOG_RETRY_SECONDS`, read once when the program starts: the
    default when it is not set or is no number, and never outside its range."""
    text = os.environ.get(START_RETRY_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_START_RETRY_SECONDS
    except ValueError:
        found = DEFAULT_START_RETRY_SECONDS
    if found != found:  # "nan"
        found = DEFAULT_START_RETRY_SECONDS
    return max(START_RETRY_LEAST, min(found, START_RETRY_MOST))


START_RETRY_SECONDS = _start_retry_seconds()  # type: float


def _stamp(now: float) -> str:
    return timestamp(now)[:19] + "Z"


def detection(rule_id: str, text: str, now: float, facts: Optional[Mapping[str, Any]] = None,
              resolved: bool = False) -> Dict[str, Any]:
    """The system detection for a condition that began (or, with `resolved`, ended), in
    the shape of docs/spec/detections.md section 3. Its id is fixed by the rule and the
    second it was raised, so writing it twice records it once."""
    title, severity, component = SYSTEM_RULES[rule_id]
    fields = [{"label": "Component", "value": component}]
    for label, value in (facts or {}).items():
        if value is not None:
            fields.append({"label": str(label), "value": value})
    return {
        "_time": _stamp(now), "_type": "trailgrep:detection",
        "detection_id": "sys-%s-%d%s" % (rule_id, int(now), "-resolved" if resolved else ""),
        "rule_id": rule_id, "rule_name": title, "severity": "info" if resolved else severity,
        "status": "resolved" if resolved else "active",
        "window_start": _stamp(now), "window_end": _stamp(now),
        "tags": ["system", "system.platform"],
        "group": {"component": component},
        "count": 1, "title": ("Recovered: %s" % text) if resolved else text,
        "mode": "system", "fields": fields, "samples": [],
    }


class PlatformMonitor(object):
    """Checks the four conditions and keeps one episode for each that is true.

    disk_usage: a stand-in for `shutil.disk_usage`, for tests.
    """

    def __init__(self, app: Any, disk_usage: Optional[Callable[[str], Any]] = None,
                 watch_seconds: float = WATCH_SECONDS):
        self.app = app
        self.disk_usage = disk_usage or shutil.disk_usage
        self.watch_seconds = float(watch_seconds)
        self.episodes = {}  # type: Dict[str, Dict[str, Any]]
        self.last = {}  # type: Dict[str, Dict[str, Any]]
        self.checked_at = None  # type: Optional[float]
        #: None until the engine was checked once; then whether it answered.
        self.engine_reachable = None  # type: Optional[bool]
        self._engine_failures = 0
        self._adopted = False
        #: When the check that is under way began; None between checks.
        self.checking_since = None  # type: Optional[float]
        #: Held for the whole of a check, so that two never run at once. `status` does
        #: not take it: it takes `_lock`, which is never held across a call that waits.
        self._checking = threading.Lock()
        self._lock = threading.Lock()
        self._probes = {DISK: probe.Probe("platform-disk"), AUDIT: probe.Probe("platform-audit")}
        #: True between `start` and `stop`: the watchdog is meant to run in this process.
        self.wanted = False
        #: Starts of the watchdog's thread that the system refused, since the process
        #: began; and the same in a row: 0 once it runs, and after `stop`.
        self.start_failures = 0
        self.start_refused = 0
        #: Held while the thread is started or told to stop, so that a `retry` on one
        #: thread and a `stop` on another never leave a watchdog running after the stop.
        self._starting = threading.Lock()
        #: `monotonic()` before which `retry` does not ask for the thread again.
        self._retry_at = None  # type: Optional[float]
        #: Set to end the thread that runs now. Each thread has its own, so one that is
        #: still in a check when it is told to stop ends after it, whatever starts next.
        self._stop = threading.Event()
        self._thread = None  # type: Optional[threading.Thread]

    # -- the conditions ------------------------------------------------------------------

    def _engine(self, now: float) -> Tuple[bool, str, Dict[str, Any]]:
        engine = getattr(self.app, "engine", None)
        url = None
        try:
            url = self.app.config.get("engine_url")
        except Exception:  # noqa: BLE001
            pass
        if engine is None:
            return False, "No search engine is configured.", {}
        # Waited for no longer than the bound: an engine that hangs is unreachable.
        error = probe.engine_answers(self.app)
        if error is None:
            self._engine_failures = 0
            self.engine_reachable = True
            return False, "The search engine answers.", {"Engine": url}
        self._engine_failures += 1
        self.engine_reachable = False
        active = self._engine_failures >= ENGINE_FAILURES or ENGINE in self.episodes
        return active, ("The search engine%s cannot be reached: %s. Searches, rule "
                        "evaluation and ingest are failing until it answers again."
                        % (" at %s" % url if url else "", error)), {
            "Engine": url, "Error": error, "Failed checks": self._engine_failures}

    def _scheduler(self, now: float) -> Tuple[bool, str, Dict[str, Any]]:
        scheduler = getattr(self.app, "scheduler", None)
        if scheduler is None or not getattr(scheduler, "expected", False):
            return False, "The scheduler is not meant to run in this process.", {}
        if not scheduler.running:
            refused = getattr(scheduler, "start_refused", 0)
            if refused:
                return True, ("The scheduler thread could not be started: the system "
                              "gave no thread, %d times in a row. Rules are not evaluated "
                              "and sources are not collected until it gives one; the "
                              "server keeps asking." % refused), {"Refused starts": refused}
            return True, ("The scheduler thread has stopped. Rules are not evaluated and "
                          "sources are not collected until it runs again: the server "
                          "starts it again within seconds, and a restart does so too."), {}
        looked = getattr(scheduler, "last_loop", None)
        if looked is not None and now - looked >= LOOP_STALL_SECONDS:
            return True, ("The scheduler has not looked for due jobs for %s. Rules are not "
                          "evaluated and sources are not collected. Restart the server."
                          % human_duration(now - looked)), {"Last looked": _stamp(looked)}
        for job in list(scheduler.jobs):
            if not job.running or job.last_started is None:
                continue
            if now - job.last_started < max(JOB_STALL_FACTOR * job.seconds,
                                            JOB_STALL_MIN_SECONDS):
                continue
            return True, ("The scheduled job %s has been running for %s; it normally runs "
                          "every %s. It is skipped until that run ends."
                          % (job.name, human_duration(now - job.last_started),
                             human_duration(job.seconds))), {
                "Job": job.name, "Started": _stamp(job.last_started)}
        return False, "The scheduler is running its jobs.", {}

    def _disk(self, now: float) -> Tuple[bool, str, Dict[str, Any]]:
        data_dir = None
        try:
            data_dir = self.app.config.get("data_dir")
        except Exception:  # noqa: BLE001
            pass
        if not data_dir:
            return False, "No data directory is configured.", {}
        try:
            usage = self.disk_usage(data_dir)
        except OSError as err:
            # Not readable is the storage check's news; here it neither raises nor clears.
            return DISK in self.episodes, "The data directory %s cannot be read: %s" % (
                data_dir, err.strerror or err), {"Data directory": data_dir}
        fraction = float(usage.free) / usage.total if usage.total else 0.0
        facts = {"Data directory": data_dir, "Free": human_bytes(usage.free),
                 "Free percent": int(fraction * 100)}
        low = usage.free < FREE_FAIL_BYTES or fraction < FREE_FAIL_FRACTION
        roomy = usage.free >= FREE_CLEAR_BYTES and fraction >= FREE_CLEAR_FRACTION
        active = low or (DISK in self.episodes and not roomy)
        if active:
            return True, ("The disk that holds %s has %s free (%d%%). When it is full the "
                          "server can no longer save changes or audit events. Free space, "
                          "shorten retention or move the data directory."
                          % (data_dir, human_bytes(usage.free), int(fraction * 100))), facts
        return False, "%s free (%d%%) for %s." % (human_bytes(usage.free),
                                                  int(fraction * 100), data_dir), facts

    def _audit(self, now: float) -> Tuple[bool, str, Dict[str, Any]]:
        state = getattr(self.app, "audit_state", None) or {}
        failures = int(state.get("consecutive_failures") or 0)
        if failures >= AUDIT_FAILURES:
            return True, ("The last %d audit events could not be written: %s. Actions are "
                          "going unrecorded. Check the disk and the database in the data "
                          "directory." % (failures, state.get("last_error") or "unknown error")), {
                "Lost in a row": failures, "Error": state.get("last_error")}
        if self.app.services.get("sysindex") is not None \
                and getattr(getattr(self.app, "scheduler", None), "expected", False):
            try:
                oldest = self.app.store.drain_audit(1)
            except Exception as err:  # noqa: BLE001
                return True, ("The audit outbox cannot be read: %s. Check the database in "
                              "the data directory." % (" ".join(str(err).split())[:300],)), {}
            if oldest:
                from trailgrep.store import parse_timestamp
                try:
                    waited = now - parse_timestamp(str(oldest[0].get("_time")))
                except Exception:  # noqa: BLE001
                    waited = 0.0
                if waited >= AUDIT_WAIT_SECONDS:
                    return True, ("Audit events are not reaching the _audit index: the "
                                  "oldest has waited %s. They are safe in the data "
                                  "directory; the server log says why indexing fails."
                                  % human_duration(waited)), {
                        "Oldest waiting": oldest[0].get("_time")}
        return False, "Audit events are being written.", {}

    def evaluate(self, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
        """Each condition right now: `{rule_id: {"active", "summary", "facts",
        "checked"}}`. A condition whose check itself fails, or does not finish within
        `TRAILGREP_HEALTH_CHECK_SECONDS`, is reported as it was before, with `checked`
        false and the reason as its summary."""
        moment = float(self.app.now() if now is None else now)
        found = {}  # type: Dict[str, Dict[str, Any]]
        for rule_id, check in ((ENGINE, self._engine), (SCHEDULER, self._scheduler),
                               (DISK, self._disk), (AUDIT, self._audit)):
            checked = True
            try:
                if rule_id in self._probes:     # it asks the disk or the database
                    outcome = self._probes[rule_id].ask(
                        lambda check=check: check(moment), probe.CHECK_SECONDS)
                    if not outcome.done:
                        raise probe.Unfinished(outcome.seconds, "the check")
                    if outcome.error is not None:
                        raise outcome.error
                    active, summary, facts = outcome.value
                else:
                    active, summary, facts = check(moment)
            except Exception as err:  # noqa: BLE001 - one check must not stop the others
                self._log("the %s check failed: %s: %s" % (rule_id, type(err).__name__, err))
                active, checked = rule_id in self.episodes, False
                summary, facts = "This check could not run: %s" % err, {}
            found[rule_id] = {"active": bool(active), "summary": summary, "facts": facts,
                              "checked": checked}
        return found

    # -- raising and clearing ------------------------------------------------------------

    def _log(self, message: str) -> None:
        log = getattr(self.app, "log", None)
        if callable(log):
            log("platform health: " + message)

    def _deliver(self, found: Dict[str, Any], clear: bool) -> Optional[str]:
        """Hand a detection to the detect service, or else to sysindex. Returns who took
        it, or None when nobody could (it is tried again on the next check)."""
        services = self.app.services
        detect = services.get("detect")
        try:
            if clear and callable(getattr(detect, "clear_system", None)):
                detect.clear_system(found["rule_id"], found["group"])
                return "detect"
            if not clear and callable(getattr(detect, "raise_system", None)):
                detect.raise_system(found)
                return "detect"
            sysindex = services.get("sysindex")
            if callable(getattr(sysindex, "write_detection", None)):
                sysindex.write_detection(found)
                return "sysindex"
        except Exception as err:  # noqa: BLE001 - retried on the next check
            self._log("the detection %s could not be recorded: %s: %s"
                      % (found["rule_id"], type(err).__name__, err))
        return None

    def _adopt(self, now: float) -> None:
        """After a restart: an alert that is still open for one of our rules is the
        episode of that rule, so the condition is not announced a second time."""
        self._adopted = True
        for rule_id in RULE_IDS:
            try:
                open_alerts = self.app.store.count(
                    "alerts", {"rule_id": rule_id, "status": ["open", "acknowledged"]})
            except Exception:  # noqa: BLE001 - a store without alerts has none to adopt
                open_alerts = 0
            if open_alerts:
                self.episodes[rule_id] = {"since": now, "detection_id": None,
                                          "delivered_to": "detect", "detection": None,
                                          "adopted": True}

    def check(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        """Raise and clear. Returns what changed:
        `[{"rule_id", "change": "raised"|"cleared", "delivered_to", "detection"}]`."""
        moment = float(self.app.now() if now is None else now)
        # `_lock` is taken only to change what `status` reads, never across a call to
        # the engine, the disk, the store or the detect service: none of them can make
        # `GET /v1/health` wait.
        with self._checking:
            self.checking_since = moment
            try:
                if not self._adopted:
                    self._adopt(moment)
                found = self.evaluate(moment)
                changes = []  # type: List[Dict[str, Any]]
                for rule_id in RULE_IDS:
                    state = found[rule_id]
                    episode = self.episodes.get(rule_id)
                    if state["active"] and episode is None:
                        made = detection(rule_id, state["summary"], moment, state["facts"])
                        taken = self._deliver(made, clear=False)
                        with self._lock:
                            self.episodes[rule_id] = {
                                "since": moment, "detection_id": made["detection_id"],
                                "delivered_to": taken, "detection": None if taken else made}
                        changes.append({"rule_id": rule_id, "change": "raised",
                                        "delivered_to": taken, "detection": made})
                        self._log("%s: %s" % (rule_id, state["summary"]))
                    elif state["active"] and not episode.get("delivered_to") \
                            and episode.get("detection"):
                        taken = self._deliver(episode["detection"], clear=False)
                        if taken:
                            with self._lock:
                                episode.update(delivered_to=taken, detection=None)
                    elif not state["active"] and episode is not None:
                        made = detection(rule_id, state["summary"], moment, state["facts"],
                                         resolved=True)
                        taken = self._deliver(made, clear=True) \
                            if episode.get("delivered_to") else None
                        with self._lock:
                            del self.episodes[rule_id]
                        changes.append({"rule_id": rule_id, "change": "cleared",
                                        "delivered_to": taken, "detection": made})
                        self._log("%s cleared: %s" % (rule_id, state["summary"]))
                with self._lock:
                    self.last = found
                    self.checked_at = moment
                return changes
            finally:
                self.checking_since = None

    def status(self) -> Dict[str, Any]:
        """What the last check found, for `GET /v1/health`. It never waits for a check:
        `checking_since` is when the one under way began (None between checks), and a
        condition whose own check did not finish has `checked` false. `watchdog` says
        whether the thread that makes the checks is meant to run here and runs."""
        with self._lock:
            items = []
            for rule_id in RULE_IDS:
                title, severity, component = SYSTEM_RULES[rule_id]
                state = self.last.get(rule_id) or {}
                episode = self.episodes.get(rule_id)
                items.append({
                    "rule_id": rule_id, "component": component, "name": title,
                    "severity": severity, "active": bool(episode),
                    "since": _stamp(episode["since"]) if episode else None,
                    "summary": state.get("summary"),
                    "checked": bool(state.get("checked", bool(state))),
                    "notified": bool(episode and episode.get("delivered_to"))})
            under_way = self.checking_since
            return {"checked_at": _stamp(self.checked_at) if self.checked_at else None,
                    "checking_since": _stamp(under_way) if under_way is not None else None,
                    "active": sum(1 for item in items if item["active"]), "items": items,
                    "watchdog": self.watchdog()}

    # -- the watchdog --------------------------------------------------------------------

    def watchdog(self) -> Dict[str, Any]:
        """Whether the watchdog is meant to run in this process (`expected`), whether
        its thread is alive (`running`), and how many starts of it the system has
        refused since the process began. Nothing is asked and nothing is waited for.
        Meant to run and not running means that the four conditions are checked by the
        scheduler's job alone, which cannot report a scheduler that stopped."""
        return {"expected": bool(self.wanted), "running": self.watching,
                "start_failures": int(self.start_failures)}

    def _watch(self, stop: threading.Event) -> None:
        while not stop.wait(self.watch_seconds):
            try:
                self.check()
            except Exception as err:  # noqa: BLE001 - the watchdog itself must not die
                self._log("the check failed: %s: %s" % (type(err).__name__, err))

    @property
    def watching(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Run the watchdog on a thread of its own, from now until `stop`. Asking again
        while it runs changes nothing. When the system gives no thread, what it raised
        is raised here; the watchdog is then `wanted` and not `watching`, and `retry`
        asks again.

        It is `wanted` only once the start is over, whichever way it went. A reader
        that looks while the thread is being started must not find a watchdog that is
        meant to run and does not: the status of a server that starts would read
        `degraded` for that moment, with nothing wrong."""
        with self._starting:
            try:
                if not self.watching:
                    self._begin()
            finally:
                self.wanted = True

    def retry(self) -> bool:
        """Start the watchdog when it is meant to run and does not: after a start the
        system refused, once `START_RETRY_SECONDS` have passed since, and at once for a
        thread that ended. True when the watchdog runs. Never raises, and never starts
        anything before `start` or after `stop`."""
        with self._starting:
            if not self.wanted:
                return False
            if self.watching:
                return True
            if self._retry_at is not None and monotonic() < self._retry_at:
                return False
            try:
                self._begin()
            except Exception:  # noqa: BLE001 - counted and logged where it was raised
                return False
            return True

    def _begin(self) -> None:
        """Start the watchdog's thread; the caller holds `_starting`. A refused start
        is counted, logged and raised."""
        ended, self._thread = self._thread is not None, None
        stop = threading.Event()
        thread = threading.Thread(target=self._watch, args=(stop,),
                                  name="trailgrep-platform-watch", daemon=True)
        try:
            thread.start()
        except Exception as err:  # noqa: BLE001 - "can't start new thread"
            self.start_failures += 1
            self.start_refused += 1
            self._retry_at = monotonic() + START_RETRY_SECONDS
            self._log("the watchdog's thread could not be started (%d in a row); until it "
                      "runs, a scheduler that stops is not reported; asked for again in "
                      "%g seconds: %s"
                      % (self.start_refused, START_RETRY_SECONDS, failure_trace(err)))
            raise
        # Kept once it runs: `stop` waits for the one it finds.
        self._stop, self._thread = stop, thread
        self._retry_at = None
        if self.start_refused:
            self._log("the watchdog runs, after %d refused starts" % self.start_refused)
            self.start_refused = 0
        elif ended:
            self._log("the watchdog's thread had ended and was started again")

    def stop(self, timeout: float = 2.0) -> None:
        """End the watchdog and wait up to `timeout` seconds for its thread. Nothing
        asks for it again until the next `start`."""
        with self._starting:
            self.wanted = False
            self._stop.set()
            thread, self._thread = self._thread, None
            self._retry_at, self.start_refused = None, 0
        if thread is not None:
            thread.join(timeout)
