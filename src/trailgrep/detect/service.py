"""The detect service: rules from the store, the stream matcher, the evaluator, alerts.

    service = create(app)            # app.services["detect"]
    service.observe(event)           # ingest calls this for every event, before indexing
    service.tick(now)                # the scheduler calls this every TICK_SECONDS

`observe` never raises and never waits on anything but a short lock. `tick` reloads the
rules when they changed in the store, evaluates what is due and returns the detections
it recorded. Detections go to the metadata store and, through the `sysindex` service when
it is running, to the detections index. Alerts are delivered to sinks by a worker thread
(`start()`); without it, call `drain()`.

Parts, all reachable as attributes: `rulebook` (rules and exceptions in the store),
`detections` (detections, alerts, deliveries), `sinks` (alert destinations), `matcher`,
`evaluator`, `deliverer`, `state` (run state, rule versions, overrides, maintenance
windows and the buckets of the stream rules, in `<data_dir>/detect.db`) and `tuning` (the
overrides and windows as the routes change them).

**After downtime.** The last evaluation time of every rule is kept in `state`. On the
first tick after a start, scheduled and correlation rules evaluate the windows they
missed, oldest first, as far back as the setting `detect_catch_up_seconds` (a day by
default, 0 turns it off), in at most `detect_catch_up_max_windows` evaluations per rule
and `detect_catch_up_budget_seconds` of work per tick, so a start is never held up: what
does not fit goes on at the next tick. The same happens when a paused rule is resumed.
Stream rules cannot catch up. `health_of(rule_id)["catch_up"]` says what was done.

**Stream buckets.** The buckets of the stream rules are written to `state` at the end of
every tick and once more by `stop()`, and read back by `start()` (or before the first
event or tick of a service that was never started), so a restart does not empty them: a
stream rule goes on from its buckets and is not evaluated by a query against the index
while they fill again. An event that is counted after `stop()` (the server stops its
collectors after this service) makes the buckets be written again `LATE_FLUSH_SECONDS`
later, on a thread that a process waits for when it exits. A crash loses the matches
counted after the last tick; a stop longer than half the late-event allowance (30
minutes) discards the stored buckets, because too many events of the gap would be
refused as late.
`trailgrep.detect.stream` has the details and `stream_state()` says what was restored
and how much is held.

**Indexes that something else writes to.** The stream matcher sees the events this
process ingests. Once a minute the evaluator compares what it was fed with what each
index holds (`Evaluator._compare_fed`). An index that holds more (a standalone ingest
node or another server writes to it) is logged once, is in `stream_state()["gaps"]` and
counted in `status()["stream_gaps"]`, and the windows of the stream rules that hold such
events are evaluated by search.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .alerting import Detection, dedup_key, epoch, iso
from .backtesting import MAX_SCAN as BACKTEST_MAX_SCAN
from .backtesting import backtest
from .delivery import Deliverer, raise_alert
from .evaluator import DEFAULT_CATCH_UP_WINDOWS, STREAM_NOTE, Evaluator
from .exceptions import ExceptionSet
from .hunt import DEFAULT_WORKERS, MAX_WORKERS, HuntJobs
from .plan import plan_rule
from .reports import (MIN_JUDGED, NOISY_ALERTS_PER_DAY, NOISY_FALSE_POSITIVE_RATE, coverage,
                      noise_report)
from .rulebook import RuleBook
from .rules import Rule
from .sinkadmin import SinkAdmin
from .state import open_state
from .store import StoreDetectionStore
from .stream import StreamMatcher
from .sync import sync_rules
from .systemquery import system_runner
from .tuning import (MuteSet, Tuning, effective_rule, mutes, override_view, pack_of,
                     window_view)

__all__ = ["NAME", "TICK_SECONDS", "create", "DetectService", "DEFAULT_LAG_SECONDS",
           "DEFAULT_CATCH_UP_SECONDS", "DEFAULT_CATCH_UP_BUDGET_SECONDS"]

NAME = "detect"
TICK_SECONDS = 15
#: How long after an event that was counted when the service had stopped its stream
#: buckets are written once more.
LATE_FLUSH_SECONDS = 0.2
#: How long a scheduled evaluation waits so the engine has indexed the end of its window.
DEFAULT_LAG_SECONDS = 30
#: How far back missed windows are evaluated after downtime or a pause.
DEFAULT_CATCH_UP_SECONDS = 86400
#: Seconds of catch-up work in one tick; the rest goes on at the next tick.
DEFAULT_CATCH_UP_BUDGET_SECONDS = 20.0
#: Days of history checked against a threat-intelligence feed that has new indicators.
DEFAULT_THREAT_HUNT_DAYS = 30
#: Alerts one such check opens at most, when the setting lets it open any.
THREAT_HUNT_MAX_OPENED = 200
NEVER_FIRED_DAYS = 30
#: What a caller reads in place of the text of a rule's failure when they do not read
#: whole every index the rule names: the text can repeat values of the events read.
ERROR_WITHHELD = ("The rule failed at its last evaluation. A role that reads every index "
                  "the rule names sees why.")
#: The figures of a catch-up report that count what the rule found in events.
CATCH_UP_COUNTS = ("detections", "alerts")
#: Maintenance windows that ended longer ago than this no longer matter to an evaluation.
MUTE_MEMORY_SECONDS = 40 * 86400


def _number(config: Any, name: str, default: float) -> float:
    """A numeric setting; anything that is not a number above or at zero is the default."""
    value = config.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        return float(default)
    return float(value)


def create(app: Any) -> "DetectService":
    return DetectService(app)


def record_runs(app: Any, runs: Dict[str, Dict[str, Any]]) -> int:
    """`DetectService.record_runs` for code outside this package: tell the detection
    service of `app` which rules something else evaluated. Without a running service
    (a command that seeds a data folder) the runs are written to the state file, where
    the service finds them when it starts. Returns how many rules were recorded."""
    service = (getattr(app, "services", None) or {}).get("detect")
    if service is not None and callable(getattr(service, "record_runs", None)):
        return service.record_runs(runs)
    kept = {}
    for rule_id, run in (runs or {}).items():
        moment = epoch((run or {}).get("time"))
        if moment is None:
            continue
        slot = epoch(run.get("slot"))
        kept[rule_id] = (moment, {
            "time": iso(moment), "slot": iso(moment if slot is None else slot),
            "slot_at": moment if slot is None else slot, "mode": run.get("mode"),
            "detections": run.get("detections")})
    state = open_state(app)
    try:
        return state.save_runs(kept) if kept else 0
    finally:
        state.close()


def _made_as(rules: Sequence[Any]) -> str:
    """The name of the data scope a check of past data ran under when the system
    started it (`Visibility.fingerprint`): not limited, and of the built-in indexes
    (`_audit`, `_usage`, `_detections`) the ones its rules name. No pattern reaches a
    built-in index, `*` neither, so a rule reads one only by naming it, and what the
    check found holds nothing of an index no rule named. A correlation rule reads what
    its members read, which are not all among `rules`: it stands for all three."""
    from trailgrep.auth.permissions import SYSTEM_INDEX_PERMISSIONS
    from trailgrep.server.visibility import OPEN

    from .alerting import named_indexes
    read = set()
    for rule in rules:
        if getattr(rule, "is_correlation", False):
            read.update(SYSTEM_INDEX_PERMISSIONS)
            continue
        read.update(name for name in named_indexes(rule) if name in SYSTEM_INDEX_PERMISSIONS)
    return "%s+%s" % (OPEN, ",".join(sorted(read)))


class DetectService(object):
    """app: the server app (`store`, `engine`, `services`, `now`, `log`, `config`).
    transport, sleep: passed to `trailgrep.sinks` (tests inject fakes).
    lag: seconds scheduled rules wait; default from config `detect_lag_seconds`, else 30.
    state: a `DetectState`; default `<data_dir>/detect.db`, in memory without a data dir.
    catch_up_seconds, catch_up_windows, catch_up_budget: see the module text; defaults
        from config `detect_catch_up_seconds`, `detect_catch_up_max_windows` and
        `detect_catch_up_budget_seconds`.
    """

    def __init__(self, app: Any, transport: Any = None,
                 sleep: Optional[Callable[[float], Any]] = None,
                 lag: Optional[float] = None, state: Any = None,
                 catch_up_seconds: Optional[float] = None,
                 catch_up_windows: Optional[int] = None,
                 catch_up_budget: Optional[float] = None) -> None:
        config = getattr(app, "config", None) or {}
        kept = state                    # `state` below is the delivery state of the sinks
        self.app = app
        self.store = app.store
        self.now: Callable[[], float] = getattr(app, "now", None) or time.time
        self.log: Optional[Callable[[str], None]] = getattr(app, "log", None)
        self.detections = StoreDetectionStore(app.store)
        base_url = config.get("base_url") or config.get("public_url") or None
        state = None
        try:
            from trailgrep.sinks import DeliveryState
            state = DeliveryState()
        except Exception as err:  # noqa: BLE001 - alerts are still recorded without sinks
            self._say("the sinks package did not load, alerts will not be delivered: %s" % err)
        self.sinks = SinkAdmin(app.store, self.detections, transport, sleep, self.now, state,
                               base_url)
        self.deliverer = Deliverer(self.detections, self.sinks.revealed, transport, sleep,
                                   self.now, state, base_url, log=self.log)
        #: Why the service runs without something it needs, in a sentence, or None.
        #: `GET /v1/status` is not `ok` while it is set (`trailgrep.api.services`).
        self.impaired: Optional[str] = None
        if kept is None:
            try:
                kept = open_state(app)
            except Exception as err:  # noqa: BLE001 - run without: nothing survives a restart
                from .state import FILE_NAME, DetectState
                self._say("the detect state file could not be opened, so run state, rule "
                          "versions and tuning are kept in memory only: %s" % err)
                kept = DetectState()
                self.impaired = (
                    "its state file %s in the data directory could not be opened (%s). "
                    "Rules are evaluated, but when each rule last ran, rule versions and "
                    "the counts of streaming rules are kept in memory only and are lost "
                    "at the next restart, and the overrides and maintenance windows saved "
                    "in the file are not in force. Restore the file from a backup, or "
                    "move it out of the data directory to start with an empty one, and "
                    "restart the server." % (FILE_NAME, " ".join(str(err).split())[:300]))
                # What a person changes and expects to be kept is refused, not taken
                # into memory and lost at the next restart.
                for name in ("set_override", "add_window", "end_window", "delete_window"):
                    setattr(kept, name, self._not_kept)
        self.state = kept
        self.rulebook = RuleBook(app.store, self.now, on_change=self._rules_changed,
                                 lookups=self._lookups(), state=kept)
        self.tuning = Tuning(kept, app.store, self.now, on_change=self._rules_changed)
        self.matcher = StreamMatcher((), since=self.now())
        if lag is None:
            lag = config.get("detect_lag_seconds", DEFAULT_LAG_SECONDS)
        if catch_up_seconds is None:
            catch_up_seconds = _number(config, "detect_catch_up_seconds",
                                       DEFAULT_CATCH_UP_SECONDS)
        if catch_up_windows is None:
            catch_up_windows = int(_number(config, "detect_catch_up_max_windows",
                                           DEFAULT_CATCH_UP_WINDOWS)) or 1
        if catch_up_budget is None:
            catch_up_budget = _number(config, "detect_catch_up_budget_seconds",
                                      DEFAULT_CATCH_UP_BUDGET_SECONDS)
        # The service's own searches leave out the events of pending deletions.
        self._system_run = system_runner(app)
        builtin: Sequence[str] = ()
        if self._system_run is not None:
            # A rule reads a built-in index only when it names it, and the server writes
            # those itself: they are not held against what the stream matcher was fed.
            try:
                from trailgrep.server.scoped import SYSTEM_INDEXES
                builtin = tuple(SYSTEM_INDEXES.values())
            except Exception:  # noqa: BLE001 - then they are compared like any index
                builtin = ()
        self.evaluator = Evaluator((), self.detections, getattr(app, "engine", None),
                                   matcher=self.matcher, deliverer=self.deliverer,
                                   lookups=self._lookups(), lag=float(lag),
                                   on_detection=self._index, state=kept,
                                   catch_up_seconds=float(catch_up_seconds),
                                   catch_up_windows=int(catch_up_windows),
                                   catch_up_budget=float(catch_up_budget),
                                   run_query=self._system_run, builtin_indexes=builtin,
                                   system_admission=getattr(app, "system_search_admission", None))
        self._restore_runs()
        self.overrides: Dict[str, Dict[str, Any]] = {}
        self.mutes = MuteSet()
        self.hunts = HuntJobs(self.now, state=kept)
        self.hunt_workers = max(1, min(MAX_WORKERS, int(_number(
            config, "detect_backtest_workers", DEFAULT_WORKERS))))
        # After a threat-intelligence feed brought new indicators: check the past days
        # against the rules that read its table (`feed_refreshed`).
        self.threat_hunt = config.get("detect_threat_intel_hunt", True) is not False
        self.threat_hunt_days = _number(config, "detect_threat_intel_hunt_days",
                                        DEFAULT_THREAT_HUNT_DAYS) or DEFAULT_THREAT_HUNT_DAYS
        self.threat_hunt_opens = config.get("detect_threat_intel_open_alerts", False) is True
        self._feed_tables: set = set()
        self.problems: Dict[str, str] = {}          # stored rules that do not load
        self.last_tick: Optional[float] = None
        self.last_tick_ms: Optional[int] = None
        self.index_errors = 0
        self._fingerprint: Any = None
        self._restore_said: Any = None
        self._flush_said: Optional[str] = None      # the flush failure that was logged
        self._gaps_said: set = set()                # indexes whose unfed events were logged
        self._stopped = False                       # `stop` was called, `start` not since
        self._late_timer: Optional[threading.Timer] = None
        self._late_lock = threading.Lock()
        self._lock = threading.RLock()
        self._error_times: Dict[str, List[float]] = {}
        self._run_ms: Dict[str, List[float]] = {}
        try:
            self.reload()
        except Exception as err:  # noqa: BLE001 - start anyway; the next tick tries again
            self._say("rules could not be loaded: %s: %s" % (type(err).__name__, err))

    # -- plumbing ----------------------------------------------------------------

    def _say(self, message: str) -> None:
        if self.log is not None:
            try:
                self.log("detect: " + message)
            except Exception:  # noqa: BLE001
                pass

    def _not_kept(self, *args: Any, **kwargs: Any) -> Any:
        """In place of a change to the overrides or the maintenance windows while the
        state file cannot be opened: the change would be gone at the next restart."""
        from trailgrep.api import ApiError
        raise ApiError.unavailable(
            "This change was not made: the detect service cannot keep it, because %s"
            % self.impaired, "detect_state_unavailable")

    def _lookups(self) -> Any:
        services = getattr(self.app, "services", None) or {}
        return services.get("lookups")

    def _index(self, detection: Detection) -> None:
        """Write a recorded detection to the detections index, when sysindex is there."""
        services = getattr(self.app, "services", None) or {}
        writer = getattr(services.get("sysindex"), "write_detection", None)
        if callable(writer):
            try:
                writer(dict(detection))
            except Exception:
                self.index_errors += 1
                raise

    def _rules_changed(self) -> None:
        """Pick up a change made through the rulebook. When a tick is running the change
        is picked up by the next one, so a request never waits for an evaluation."""
        if not self._lock.acquire(False):
            self._fingerprint = None
            return
        try:
            self.reload()
        except Exception as err:  # noqa: BLE001 - the write succeeded; the tick reloads
            self._say("reload after a rule change failed: %s: %s" % (type(err).__name__, err))
        finally:
            self._lock.release()

    # -- lifecycle ---------------------------------------------------------------

    def start(self) -> None:
        """Start delivering, and take up the buckets of the stream rules that were
        stored before the restart, before events arrive."""
        self._stopped = False
        with self._lock:
            self.evaluator.restore_stream(self.now())
            self._say_restore()
        try:
            self.deliverer.start()
        except Exception:  # noqa: BLE001 - "can't start new thread": the deliverer said so
            pass                        # `keep_running` and the next alert ask again

    def keep_running(self) -> None:
        """Ask again for what `start` could not get: a delivery worker whose thread the
        system refused is started once it gives one. The server calls this at every
        renewal of its worker lease. Never raises."""
        self.deliverer.retry()

    def stop(self) -> None:
        """Stop delivering, and write the buckets of the stream rules once more, so that
        a stop loses none of the matches counted since the last tick. What is counted
        after this (the server stops its collectors after this service) is written a
        moment later (`_write_late`). The buckets are written whatever the stop of the
        deliverer does."""
        try:
            self.deliverer.stop()
        finally:
            with self._lock:
                self.evaluator.release_stream(self.now())
            self._stopped = True

    def _take_up(self) -> None:
        """Read the stored stream buckets back before the first event is counted, when
        `start` has not done it yet. Only in a process that may do the background work:
        a standby evaluates nothing, so it has no use for them."""
        may_run = getattr(getattr(self.app, "coordinator", None), "may_run", None)
        if callable(may_run):
            try:
                if not may_run():
                    return
            except Exception:  # noqa: BLE001 - ingest must go on
                return
        self.evaluator.take_up_stream(self.now())

    def _late(self) -> None:
        """An event was counted after `stop`: write the buckets once more, shortly.
        The timer is not a daemon thread, so a process that is exiting waits for it."""
        with self._late_lock:
            if self._late_timer is not None:
                return
            self._late_timer = timer = threading.Timer(LATE_FLUSH_SECONDS, self._write_late)
            timer.daemon = False
            timer.name = "trailgrep-detect-late-flush"
        timer.start()

    def _write_late(self) -> None:
        with self._late_lock:
            self._late_timer = None
        if not self._stopped:
            return                      # started again: the next tick writes them
        try:
            with self._lock:
                # Not when another process has taken the work over and written since.
                self.evaluator.flush_stream(self.now(), mine=True)
        except Exception:  # noqa: BLE001 - nothing can be done about it here
            pass

    def _say_restore(self) -> None:
        """Log once what a restore of the stream buckets did, when there was something
        to restore."""
        report = self.evaluator.stream_restore
        if report is None or report is self._restore_said:
            return
        self._restore_said = report
        if report.get("restored"):
            self._say("the buckets of %d stream rules were read back (%d minutes, written "
                      "at %s)" % (report["restored"], report["minutes"],
                                  iso(report["saved_at"])))
        elif report.get("discarded") or report.get("failed"):
            self._say("the stored buckets of %d stream rules were not used: %s"
                      % (report.get("discarded") or report.get("failed"),
                         report.get("reason")))

    def _say_flush(self) -> None:
        """Log when the stream buckets could not be written, once per kind of failure,
        and when they are written again."""
        problem = (self.evaluator.errors.get("_stream") or {}).get("error")
        if problem == self._flush_said:
            return
        self._flush_said = problem
        if problem:
            self._say("the buckets of the stream rules could not be written; they stay in "
                      "memory and the next tick tries again: %s" % problem)
        else:
            self._say("the buckets of the stream rules are written again")

    def _say_gaps(self) -> None:
        """Log, once for each index, that it holds events the stream matcher was never
        fed, and what is done about it."""
        for name, gap in list(self.evaluator.stream_gaps.items()):
            if name in self._gaps_said:
                continue
            self._gaps_said.add(name)
            self._say("the index %s holds events that the stream rules of this server were "
                      "not fed (%d in %d minute(s) at %s): another process writes to it, or "
                      "they were indexed just before a crash. Stream rules are evaluated by "
                      "search for the windows that hold such events."
                      % (name, gap.get("events") or 0, gap.get("minutes") or 0,
                         gap.get("last")))

    def stream_state(self) -> Dict[str, Any]:
        """What the stream matcher holds and what it got back at the last start:
        `{"rules", "buckets", "nodes", "windows", "nodes_read", "restore", "stored",
        "gaps", "unfed_minutes"}`.
        `buckets` are minute buckets, `nodes` the larger nodes of the roll-up trees that
        are merged right now, `restore` the report of the last restore (None before
        one) and `stored` what the state file holds (rows and bytes). `gaps` names the
        indexes that held events the matcher was never fed (`Evaluator.stream_gaps`)
        and `unfed_minutes` is how many minutes are evaluated by search for that
        reason right now."""
        found = self.matcher.stats()
        try:
            stored = self.state.rollup_size()
        except Exception:  # noqa: BLE001 - a state that cannot be read holds nothing
            stored = None
        return {"rules": found["rules"], "buckets": found["buckets"],
                "nodes": found["nodes"], "windows": found["windows"],
                "nodes_read": found["nodes_read"],
                "restore": self.evaluator.stream_restore, "stored": stored,
                "gaps": {name: dict(gap) for name, gap in self.evaluator.stream_gaps.items()},
                "unfed_minutes": found.get("unfed_minutes", 0)}

    def reload(self, force: bool = False) -> bool:
        """Read rules and exceptions from the store. Returns True when something changed.
        A rule whose query and grouping are unchanged keeps its buckets."""
        with self._lock:
            loaded, problems = self.rulebook.load()
            exceptions = self.rulebook.exceptions()
            fingerprint = (tuple((record.id, record.version) for _, record in loaded),
                           tuple(sorted(problems.items())),
                           tuple((record.id, record.version) for record in exceptions),
                           self.state.revision)
            if not force and fingerprint == self._fingerprint:
                return False
            self._housekeep(loaded, problems)
            self.overrides = self.state.overrides()
            self.mutes = MuteSet(self.state.windows(after=self.now() - MUTE_MEMORY_SECONDS))
            self.evaluator.set_mutes(self.mutes)
            rules = [effective_rule(rule, self.overrides.get(rule.id)) for rule, _ in loaded]
            excepted = ExceptionSet([dict(record.body, id=record.id) for record in exceptions])
            self.matcher.set_exceptions(excepted)
            self.matcher.set_rules(rules, since=self.now())
            self.evaluator.set_exceptions(excepted)
            self.evaluator.set_rules(rules)
            self.problems = problems
            self._fingerprint = fingerprint
            for name, text in problems.items():
                self._say("the stored rule %s does not load: %s" % (name, text))
            return True

    def _housekeep(self, loaded: List[Any], problems: Dict[str, str]) -> None:
        """Keep the state in step with the stored rules: a version for every rule that
        someone changed without the rulebook (a sync, a pack), nothing for rules that
        are gone."""
        try:
            if self.rulebook.history is not None:
                self.rulebook.history.snapshot(record for _, record in loaded)
            stored = set(record.id for _, record in loaded) | set(problems)
            for rule_id in self.state.rule_ids():
                if rule_id not in stored:
                    self.state.forget(rule_id)
                    self.evaluator.forget(rule_id)
                    if self.rulebook.history is not None:
                        self.rulebook.history.forget(rule_id)
        except Exception as err:  # noqa: BLE001 - housekeeping never stops a reload
            self._say("rule versions and state were not brought up to date: %s: %s"
                      % (type(err).__name__, err))

    def rules_changed(self, actor: Any = None, change: Optional[str] = None) -> None:
        """The stored rules were changed by something other than the rulebook (a pack
        install, a sync): keep the new bodies as versions made by `actor`, then reload."""
        try:
            if self.rulebook.history is not None:
                self.rulebook.history.snapshot(self.store.list_all("rules"), actor, change)
        except Exception as err:  # noqa: BLE001
            self._say("rule versions were not recorded: %s: %s" % (type(err).__name__, err))
        with self._lock:
            self.reload(force=True)

    # -- the two entry points ----------------------------------------------------

    def observe(self, event: Dict[str, Any], index: Optional[str] = None) -> int:
        """Test one event against the stream rules. Called by ingest for every event
        before it is indexed. Never raises. `index` is the index it is written to.

        The first event waits until the buckets stored before a restart are read back
        (`start` does that, but an event can arrive before this service is started),
        so that an event that was counted before the restart is recognised."""
        if not self.evaluator.stream_ready:
            self._take_up()
        matched = self.matcher.observe(event, index)
        if matched and self._stopped:
            self._late()
        return matched

    def observer(self, index: Optional[str]) -> Any:
        """`observe` for the events of one index, as the one-argument hook ingest calls.
        Alerts made from these events then know which index they came from, which a
        reader's data scope needs."""
        observe = self.matcher.observe
        evaluator = self.evaluator

        def hook(event: Dict[str, Any]) -> int:
            if not evaluator.stream_ready:
                self._take_up()
            matched = observe(event, index)
            if matched and self._stopped:
                self._late()
            return matched
        return hook

    def tick(self, now: Optional[float] = None) -> List[Detection]:
        """Evaluate what is due. Returns the detections recorded by this call."""
        now = self.now() if now is None else float(now)
        begin = time.perf_counter()
        with self._lock:
            try:
                self.reload()
            except Exception as err:  # noqa: BLE001 - evaluate with the rules we have
                self._say("rules could not be reloaded: %s: %s" % (type(err).__name__, err))
            self.evaluator.lookups = self._lookups()
            self.rulebook.lookups = self.evaluator.lookups
            found = self.evaluator.tick(now)
            self._say_restore()
            self._say_flush()
            self._say_gaps()
            for rule_id, info in self.evaluator.errors.items():
                if info.get("time") == iso(now):
                    times = self._error_times.setdefault(rule_id, [])
                    times.append(now)
                    del times[:-500]
            self.last_tick = now
            self.last_tick_ms = int((time.perf_counter() - begin) * 1000)
        return found

    def drain(self) -> List[Dict[str, Any]]:
        """Deliver what is queued, on this thread (tests, and a server without the worker)."""
        return self.deliverer.drain() + self.deliverer.flush()

    # -- rules: what the routes and other services read ---------------------------

    def rules(self) -> List[Rule]:
        """The rules as they are evaluated: overrides applied."""
        return list(self.evaluator.rules.values())

    def tuning_of(self, rule: Rule, now: Optional[float] = None) -> Dict[str, Any]:
        """What tunes a rule besides its own document, for the rule page: its overrides,
        the maintenance windows that cover it (its own and its pack's) and whether it is
        muted now."""
        now = self.now() if now is None else now
        windows = self.tuning.windows_of_rule(rule.id, pack_of(rule))
        active = [window for window in windows if window["start"] <= now < window["end"]
                  and mutes(window, rule)]
        effective = effective_rule(rule, self.state.override(rule.id))
        return {
            "overrides": override_view(rule, self.state.override(rule.id)),
            "effective_severity": effective.severity,
            "maintenance_windows": [window_view(window, now) for window in windows],
            "muted": bool(active),
            "muted_until": iso(max(window["end"] for window in active)) if active else None,
        }

    def tuning_summary(self, rule: Rule, now: Optional[float] = None) -> Dict[str, Any]:
        """The short form of `tuning_of` for the rule list, from what the last reload
        read: whether the rule is muted now and the severity it alerts with."""
        now = self.now() if now is None else now
        muted = self.mutes.active(rule, now)
        return {"effective_severity": effective_rule(rule, self.overrides.get(rule.id)).severity,
                "muted": muted is not None,
                "muted_until": iso(muted["end"]) if muted is not None else None}

    def catch_up_of(self, rule: Rule) -> Dict[str, Any]:
        """What the last catch-up of a rule did. A rule with nothing to report says
        whether it could catch up at all."""
        found = self.evaluator.caught_up.get(rule.id)
        if found is not None:
            return dict(found)
        stream = plan_rule(rule).is_stream
        return {"supported": not stream, "pending": False, "windows_missed": 0,
                "note": STREAM_NOTE if stream else None}

    def alert_stats(self, now: Optional[float] = None, days: int = 7,
                    visible: Any = None) -> Dict[str, Dict[str, Any]]:
        """Per rule: alerts in the last `days`, when it last fired, false-positive share.
        The store counts them over every alert of those days (`alert_counts`), so a
        rule's figures do not depend on how many alerts other rules opened since.
        `visible` is `Visibility.alert` of a caller whose data scope is limited: then
        every alert and detection of those days is read, and only the ones it gives are
        counted (None: every one, counted by the store)."""
        now = self.now() if now is None else now
        out: Dict[str, Dict[str, Any]] = {}
        since = now - days * 86400
        # A staging rule raises no alerts; what it would have raised is what counts.
        staging = [rule.id for rule in self.rules() if rule.status == "staging"]
        if visible is not None:
            counted, staged = self._counts_seen(visible, since, staging)
        else:
            counted = self.detections.alert_counts(start=since)
            staged = self.detections.detection_counts(staging, start=since, status="staging") \
                if staging else {}
        for rule_id, found in counted.items():
            row = out[rule_id] = {
                "hits_7d": found["alerts"], "last_fired_at": found["last_fired_at"],
                "judged": found["judged"], "false_positive": found["false_positive"]}
            if found["closed"]:
                row["closed"] = found["closed"]
                row["closed_false_positive"] = found["closed_false_positive"]
        for rule_id, found in staged.items():
            row = out.setdefault(rule_id, {
                "hits_7d": 0, "last_fired_at": None, "judged": 0, "false_positive": 0})
            row["hits_7d"] += found["detections"]
            fired = found["last_fired_at"]
            if fired and (row["last_fired_at"] is None or fired > row["last_fired_at"]):
                row["last_fired_at"] = fired
        for row in out.values():
            row["alerts_per_day"] = round(row["hits_7d"] / float(days), 2)
            row["false_positive_share"] = round(row["false_positive"] / float(row["judged"]), 2) \
                if row["judged"] else 0.0
            row["closed"] = row.get("closed", 0)
            row["closed_false_positive_share"] = round(
                row.get("closed_false_positive", 0) / float(row["closed"]), 2) \
                if row["closed"] else None
            row["noisy"] = bool(
                row["alerts_per_day"] > NOISY_ALERTS_PER_DAY
                or (row["judged"] >= MIN_JUDGED
                    and row["false_positive"] / float(row["judged"]) >= NOISY_FALSE_POSITIVE_RATE))
        return out

    def _counts_seen(self, visible: Any, since: float, staging: Sequence[str]
                     ) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
        """What `alert_counts` and `detection_counts` of the store give, for a caller
        whose data scope is limited: every alert and every staging detection since
        `since` is read, and only the ones `visible` gives are counted."""
        alerts: Dict[str, Dict[str, Any]] = {}
        for alert in self.detections.all_alerts(start=since):
            if visible(alert) is None:
                continue            # outside the caller's data scope: not counted
            row = alerts.setdefault(str(alert.get("rule_id")), {
                "alerts": 0, "last_fired_at": None, "judged": 0, "false_positive": 0,
                "closed": 0, "closed_false_positive": 0})
            row["alerts"] += 1
            fired = alert.get("time") or alert.get("created_at")
            if fired and (row["last_fired_at"] is None or fired > row["last_fired_at"]):
                row["last_fired_at"] = fired
            wrong = alert.get("resolution") == "false_positive"
            if alert.get("resolution"):
                row["judged"] += 1
                row["false_positive"] += wrong
            if alert.get("status") == "closed":
                row["closed"] += 1
                row["closed_false_positive"] += wrong
        detections: Dict[str, Dict[str, Any]] = {}
        if staging:
            for found in self.detections.list_detections(
                    rule_ids=staging, start=since, time_field="_time", suppressed=False):
                if found.get("status") != "staging" or visible(found) is None:
                    continue
                row = detections.setdefault(str(found.get("rule_id")),
                                            {"detections": 0, "last_fired_at": None})
                row["detections"] += 1
                fired = found.get("_time")
                if fired and (row["last_fired_at"] is None or fired > row["last_fired_at"]):
                    row["last_fired_at"] = fired
        return alerts, detections

    def _restore_runs(self) -> None:
        """After a restart a rule that ran before still has a last run: the one the
        state file holds. The next evaluation replaces it."""
        try:
            known = self.state.last_runs()
        except Exception:  # noqa: BLE001 - then the rules say "not run yet" until they run
            return
        for rule_id, ran in known.items():
            self.evaluator.last_run.setdefault(rule_id, {
                "time": iso(ran["at"]), "slot": iso(ran["slot"]), "mode": ran.get("mode"),
                "detections": ran.get("detections")})

    def record_runs(self, runs: Dict[str, Dict[str, Any]]) -> int:
        """Say that rules were evaluated by something other than this service's tick: the
        demo's replay of a seeded period, an import of old alerts. Each rule then has a
        last run, so its health is not "not run yet", and the run is written to the state
        file, so it is still known after a restart.

        runs: rule id -> `{"time", "mode", "detections"}`: when the rule was evaluated
        last (epoch seconds or RFC 3339), how (`stream`, `scheduled` or `correlation`)
        and how many detections that made. A run older than the one a rule already has
        is ignored. Returns how many rules were recorded."""
        kept: Dict[str, Any] = {}
        for rule_id, run in (runs or {}).items():
            moment = epoch((run or {}).get("time"))
            if moment is None:
                continue
            have = epoch((self.evaluator.last_run.get(rule_id) or {}).get("time"))
            if have is not None and have > moment:
                continue
            slot = epoch(run.get("slot"))
            body = {"time": iso(moment), "slot": iso(moment if slot is None else slot),
                    "mode": run.get("mode"), "detections": run.get("detections")}
            self.evaluator.last_run[rule_id] = body
            kept[rule_id] = (moment, dict(body, slot_at=moment if slot is None else slot))
        if kept:
            try:
                self.state.save_runs(kept)
            except Exception as err:  # noqa: BLE001 - known until the restart, then
                self._say("the runs of %d rules were not written to the state file: %s: %s"
                          % (len(kept), type(err).__name__, err))
        return len(kept)

    def health_of(self, rule_id: str, now: Optional[float] = None,
                  view: Any = None) -> Dict[str, Any]:
        """The run state of one rule. `view` is the `Visibility` of the caller it is
        made for (None: the server itself, which is told everything).

        A rule is evaluated as the system, and three things it leaves behind are made
        from the events it read: the text of its last failure (it can repeat their
        values), what a first-seen rule remembers (`seen`) and what a catch-up found
        (`catch_up.detections`, `catch_up.alerts`). They are for a caller who reads
        whole every index the rule names (`Visibility.reads_whole`). Anyone else is
        told that the rule failed, when and how often, and not why; `seen` is None and
        the two counts are None."""
        now = self.now() if now is None else now
        error = self.evaluator.errors.get(rule_id) or {}
        ran = self.evaluator.last_run.get(rule_id) or {}
        recent = [moment for moment in self._error_times.get(rule_id, ())
                  if moment >= now - 86400]
        out = {"last_error": error.get("error") or self.problems.get(rule_id),
               "last_error_at": error.get("time"), "errors_24h": len(recent),
               "last_run_at": ran.get("time"), "mode": ran.get("mode")}
        rule = self.evaluator.rules.get(rule_id)
        if rule is not None:
            out["catch_up"] = self.catch_up_of(rule)
        # The lookup tables the rule waits for, when it is not evaluated because of one.
        out["waiting"] = self.evaluator.waiting.get(rule_id)
        # A first-seen rule: how many combinations it knows, and whether that is all.
        out["seen"] = None
        if rule is not None and rule.is_new_value:
            try:
                out["seen"] = self.evaluator.seen.status(rule)
            except Exception as err:  # noqa: BLE001 - health is shown without it
                out["seen"] = {"notes": ["What this rule has seen could not be read: %s: %s"
                                         % (type(err).__name__, err)]}
        if view is not None and not self._told(view, rule):
            if error.get("error"):
                out["last_error"] = ERROR_WITHHELD
            out["seen"] = None
            report = out.get("catch_up")
            if isinstance(report, dict):
                for name in CATCH_UP_COUNTS:
                    if name in report:
                        report[name] = None
                if report.get("error"):
                    report["error"] = ERROR_WITHHELD
        return out

    def _told(self, view: Any, rule: Optional[Rule]) -> bool:
        """True when the caller with this `view` may be told what the evaluation of
        `rule` made from events: they read whole every index it names. A rule that is
        not loaded names nothing that can be asked, so only a caller who sees
        everything as stored is told. A view that cannot be asked tells nobody."""
        try:
            if getattr(view, "as_stored", False) is True:
                return True
            if rule is None:
                return False
            from .alerting import named_indexes
            return view.reads_whole(named_indexes(rule, self.evaluator.rules)) is True
        except Exception:  # noqa: BLE001 - what cannot be judged is not told
            return False

    def rule_health(self, visible: Any = None, view: Any = None) -> List[Dict[str, Any]]:
        """One row per rule that is evaluated, for the health page. Besides run state, a
        row says how noisy the rule is (`alerts_per_day` and `false_positive_share` over
        the last 7 days, `closed_false_positive_share` of the alerts that were closed, and
        `noisy`, by the thresholds of the noise report), whether it is muted and what
        its last catch-up did. `visible`: as for `alert_stats`. `view`: as for
        `health_of`."""
        now = self.now()
        stats = self.alert_stats(now, days=NEVER_FIRED_DAYS, visible=visible)
        week = self.alert_stats(now, days=7, visible=visible)
        rows = []
        loaded, problems = self.rulebook.load()
        for rule, record in loaded:
            if not rule.enabled:
                continue
            health = self.health_of(rule.id, now, view)
            fired = stats.get(rule.id) or {}
            noise = week.get(rule.id) or {}
            age = now - (epoch(record.created_at) or now)
            muted = self.mutes.active(rule, now)
            rows.append({
                "alerts_7d": noise.get("hits_7d", 0),
                "alerts_per_day": noise.get("alerts_per_day", 0.0),
                "false_positive_share": noise.get("false_positive_share", 0.0),
                "closed_7d": noise.get("closed", 0),
                "closed_false_positive_share": noise.get("closed_false_positive_share"),
                "noisy": bool(noise.get("noisy")),
                "muted": muted is not None,
                "muted_until": iso(muted["end"]) if muted is not None else None,
                "catch_up": health.get("catch_up"),
                "waiting": health.get("waiting"),
                "seen": health.get("seen"),
                "rule_id": rule.id, "name": rule.name, "rule_status": rule.status,
                "mode": health["mode"], "last_run_at": health["last_run_at"],
                "last_error": health["last_error"], "last_error_at": health["last_error_at"],
                "errors_24h": health["errors_24h"], "run_ms_p95": None,
                "alerts": fired.get("hits_7d", 0), "last_fired_at": fired.get("last_fired_at"),
                "never_fired": not fired and rule.status == "active"
                and age >= NEVER_FIRED_DAYS * 86400,
            })
        for rule_id, text in problems.items():
            rows.append({"rule_id": rule_id, "name": rule_id, "rule_status": None,
                         "last_run_at": None, "last_error": text, "last_error_at": None,
                         "errors_24h": None, "run_ms_p95": None, "alerts": 0,
                         "last_fired_at": None, "never_fired": False})
        return rows

    def status(self) -> Dict[str, Any]:
        """A summary for `GET /v1/status`."""
        rules = self.rules()
        counts = {"active": 0, "staging": 0, "paused": 0}
        for rule in rules:
            counts[rule.status] = counts.get(rule.status, 0) + 1
        matcher = self.matcher.stats()
        # The case events are not on the deliverer's queue: they wait in the store,
        # and the server says how they stand (`trailgrep.server.casenotify.figures`).
        case_events = getattr(self.app, "case_events", None)
        return {
            "rules": dict(counts, total=len(rules), broken=len(self.problems),
                          stream=len(self.matcher.rule_ids)),
            "errors": len(self.evaluator.errors),
            "last_tick_at": iso(self.last_tick) if self.last_tick is not None else None,
            "last_tick_ms": self.last_tick_ms,
            "events_observed": matcher["observed"], "events_matched": matcher["matched"],
            "events_dropped_late": matcher["dropped_late"],
            "matcher_errors": matcher["errors"],
            "delivery": {"pending": self.deliverer.pending, "sent": self.deliverer.sent,
                         "dropped": self.deliverer.dropped,
                         "worker": self.deliverer.running,
                         # Meant to run and not running: its thread was refused.
                         "worker_expected": self.deliverer.expected,
                         "worker_start_failures": self.deliverer.start_failures,
                         "case_events": case_events() if callable(case_events) else None},
            "index_errors": self.index_errors,
            "stream_gaps": len(self.evaluator.stream_gaps),
            "catch_up": {
                "seconds": self.evaluator.catch_up_seconds,
                "max_windows": self.evaluator.catch_up_windows,
                "pending": sum(1 for found in self.evaluator.caught_up.values()
                               if found.get("pending")),
                "rules_caught_up": sum(1 for found in self.evaluator.caught_up.values()
                                       if found.get("supported") and found.get("windows_evaluated")),
            },
            "state_persistent": bool(getattr(self.state, "persistent", False)),
        }

    # -- reports -----------------------------------------------------------------

    def connected_source_types(self) -> Optional[List[str]]:
        """Source types of the stored connections, or None when there are none to read."""
        try:
            records = self.store.list_all("connections")
        except Exception:  # noqa: BLE001
            return None
        found = []
        for record in records:
            for key in ("source_type", "sourcetype", "type"):
                value = record.body.get(key)
                if isinstance(value, str) and ":" in value and value not in found:
                    found.append(value)
                    break
        return found or None

    def coverage(self) -> Dict[str, Any]:
        return coverage(self.rulebook.rules(), self.connected_source_types())

    def noise(self, start: Optional[float] = None, end: Optional[float] = None,
              limit: int = 100, visible: Any = None) -> Dict[str, Any]:
        end = self.now() if end is None else end
        start = end - 7 * 86400 if start is None else start
        return noise_report(self.detections, self.rulebook.rules(), start, end, limit,
                            visible)

    def backtest(self, rule: Rule, start: float, end: float,
                 run: Optional[Callable[..., Any]] = None, detections: Any = None,
                 **options: Any) -> Dict[str, Any]:
        """Backtest a stored or an unsaved rule with the stored exceptions of its id.
        `run(query, start, end, limit, after=None)` searches as the caller; without one
        the search is the service's own, as the system (`systemquery`). A search that
        takes `after`, the cursor of an earlier result, reads a window on that holds
        more matching events than one read returns. `detections` stands in for
        the detections store a correlation rule reads (the route passes the ones the
        caller may see). Other options go to `backtest`: `step`, `max_events`, ..."""
        exceptions = [dict(record.body, id=record.id)
                      for record in self.rulebook.exceptions(rule.id)]
        engine = getattr(self.app, "engine", None)
        lookups = self._lookups()
        if run is None and self._system_run is not None and engine is not None:
            system_run = self._system_run
            max_scan = options.get("max_scan", BACKTEST_MAX_SCAN)

            def run(query: Any, low: float, high: float, limit: int,
                    after: Any = None) -> Any:
                on = {} if after is None else {"after": after}
                return system_run(query, engine, low, high, limit, max_scan=max_scan,
                                  lookups=lookups, now=high, **on)
        report = backtest(rule, engine, start, end,
                          store=detections if detections is not None else self.detections,
                          exceptions=exceptions, lookups=lookups,
                          run=run, **options)
        report["exceptions_applied"] = len(exceptions)
        return report

    # -- threat intelligence -----------------------------------------------------

    def threat_tables(self) -> List[str]:
        """The lookup tables that hold threat-intelligence indicators: those of the
        built-in feeds, those a pack declares as provided by a feed, and those a feed
        was refreshed into since the server started."""
        from . import hunt
        folder = getattr(self.app, "config", {}).get("rules_dir")
        if not folder:
            try:
                from trailgrep.rulepacks.packs import rules_root
                folder = rules_root()
            except Exception:  # noqa: BLE001 - then the feeds alone say it
                folder = None
        return sorted(set(hunt.threat_tables(folder)) | self._feed_tables)

    def feed_refreshed(self, table: str, added: int = 0, actor: Any = "system"
                       ) -> Optional[str]:
        """For whoever refreshes threat-intelligence feeds: call this after a refresh,
        with the lookup table the feed fills and how many indicators the refresh added.

        When it added any, the past `detect_threat_intel_hunt_days` days (30) are
        checked, in the background, against the rules that read that table: an
        indicator published today says something about last week's events. Returns the
        id of that check (`GET /v1/rules/backtest/{id}`), or None when none was
        started: nothing was added, no rule reads the table, the setting
        `detect_threat_intel_hunt` is off, or too many checks are running. It opens
        alerts only with `detect_threat_intel_open_alerts`; else it only reports.
        Never raises."""
        try:
            if isinstance(table, str) and table:
                self._feed_tables.add(table)
            if not self.threat_hunt or not isinstance(added, int) or isinstance(added, bool) \
                    or added <= 0:
                return None
            job = self.check_threat_intel([table], actor=actor,
                                          trigger={"feed_table": table, "added": int(added)})
            return job.id if job is not None else None
        except Exception as err:  # noqa: BLE001 - a feed refresh must not fail on this
            self._say("the check of past data after a feed refresh was not started: %s: %s"
                      % (type(err).__name__, err))
            return None

    def check_threat_intel(self, tables: Optional[Sequence[str]] = None,
                           days: Optional[float] = None, open_alerts: Optional[bool] = None,
                           actor: Any = "system", trigger: Optional[Dict[str, Any]] = None
                           ) -> Any:
        """Start a check of the past `days` against the active and staging rules that
        read threat-intelligence tables (`tables`, default all of them). It runs as the
        system, over all of the data, so its result is shown to callers whose data scope
        is not limited and who read every built-in index its rules name (`_made_as`).
        Returns the job, or None when no rule reads those tables.
        Raises `hunt.HuntError` when too many checks are running."""

        from . import hunt
        from .store import _actor_name
        from .tuning import effective_rule
        names = sorted(set(tables)) if tables else self.threat_tables()
        loaded, _ = self.rulebook.load()
        rules, left_out = hunt.select(loaded, {
            "selection": "threat_intel", "threat_tables": names,
            "status": ["active", "staging"]})
        if not rules:
            return None
        rules = [effective_rule(rule, self.overrides.get(rule.id)) for rule in rules]
        opening = self.threat_hunt_opens if open_alerts is None else bool(open_alerts)
        end = self.now()
        start = end - float(days or self.threat_hunt_days) * 86400
        left = [THREAT_HUNT_MAX_OPENED]
        lock = threading.Lock()

        def work(job: Any) -> Dict[str, Any]:
            def one(rule: Rule) -> Dict[str, Any]:
                found = self.backtest(rule, start, end)
                if opening:
                    with lock:
                        counts = self.open_backtest_alerts(rule, found, False, actor, job.id,
                                                           left[0])
                        left[0] -= counts["opened"]
                    found.update(alerts_opened=counts["opened"],
                                 alerts_existing=counts["existing"],
                                 alerts_muted=counts["muted"],
                                 alerts_not_opened=counts["not_opened"])
                return found

            begin = time.perf_counter()
            rows = hunt.run(rules, one, self.hunt_workers, job.note, job.stopped)
            return hunt.report(rows, int((time.perf_counter() - begin) * 1000), len(rules),
                               left_out, start=iso(start), end=iso(end), index=None,
                               open_alerts=opening, notify=False, cancelled=job.stopped(),
                               selection="threat_intel", threat_tables=names)

        asked = {"start": iso(start), "end": iso(end), "index": None, "open_alerts": opening,
                 "notify": False, "rules": len(rules), "selection": "threat_intel",
                 "threat_tables": names, "trigger": dict(trigger or {"manual": True})}
        job = self.hunts.start(work, len(rules), _actor_name(actor), _made_as(rules), asked)
        try:
            self.app.audit(None, "rule.backtest_all", {"kind": "backtests", "id": job.id},
                           dict(asked, job_id=job.id, by=_actor_name(actor),
                                rule_ids=[rule.id for rule in rules][:200]))
        except Exception:  # noqa: BLE001 - the check runs; its record is in the job list
            pass
        return job

    def _alerting(self, rule_id: str) -> Optional[Rule]:
        """The stored rule when it is active at this moment, else None. A check of past
        data runs for a long time on the rules it loaded when it began; one of them may
        have been paused, sent back to staging, deleted, replaced by something that does
        not load, or pointed at other sinks since."""
        from trailgrep.api import ApiError
        try:
            stored = self.rulebook.get(rule_id)[0]
        except ApiError:                # there is none, or it does not load
            return None
        return stored if stored.status == "active" else None

    def open_backtest_alerts(self, rule: Rule, found: Dict[str, Any], notify: bool = False,
                             actor: Any = None, backtest_id: Optional[str] = None,
                             budget: Optional[int] = None) -> Dict[str, int]:
        """Open real alerts for what a backtest of an active rule would have raised.

        found: the report of `backtest` (its `detections`). Each alert is marked
        `origin: "backtest"` (on the alert and in its provenance), keeps the times of
        the data (`time` is the end of the window it was found in; `opened_at` is now)
        and is delivered to the rule's sinks only with `notify`. Nothing is opened
        twice: a detection of the same rule, group and window that is already stored,
        or one within the rule's dedup period of an alert it already raised, counts as
        `existing`. A match from inside a maintenance window of the rule or its pack is
        recorded as `muted`, as it would have been then. `budget` caps how many are
        opened; the rest are `not_opened`.

        `rule` is the copy the backtest ran on. Whether the rule is active is asked of
        the store again here, and once more in the transaction that writes each alert
        and each detection that is recorded without one: a rule that was paused or
        deleted while the backtest ran opens and records nothing, and what is left when
        it is paused halfway is `not_opened`. The sinks are the ones the stored rule
        names in that transaction, not the ones the copy named: an alert is not sent
        to a sink that was taken off the rule while the backtest ran.
        Returns `{"opened", "existing", "muted", "not_opened"}`."""
        from .store import _actor_name
        counts = {"opened": 0, "existing": 0, "muted": 0, "not_opened": 0}
        if rule.status != "active" or self._alerting(rule.id) is None:
            return counts               # only an active rule raises alerts
        now = self.now()
        with self._lock:
            for detection in found.get("detections") or []:
                if detection.get("suppressed"):
                    continue
                if budget is not None and counts["opened"] >= budget:
                    counts["not_opened"] += 1
                    continue
                record = Detection(dict(detection))
                record.pop("alert_id", None)
                record["status"] = "active"
                record["origin"] = "backtest"
                record["opened_at"] = iso(now)
                record["opened_by"] = _actor_name(actor)
                if backtest_id:
                    record["backtest_id"] = backtest_id
                record["provenance"] = dict(record.get("provenance") or {}, origin="backtest")
                slot = epoch(record.get("window_end"))
                fired = self.detections.fired_times(rule.id, record.get("dedup_key"), "active")
                if slot is not None and any(moment != slot and abs(slot - moment) < rule.dedup
                                            for moment in fired):
                    record["suppressed"] = True      # an alert of this group covers it
                happened = epoch(record.get("event_time"))
                muted = self.mutes.active(rule, slot if happened is None else happened) \
                    if (happened is not None or slot is not None) else None
                if muted is not None:
                    record.update(suppressed=True, muted=True,
                                  maintenance_window=muted.get("id"))
                # The rule is read in the transaction that writes: a pause that was
                # answered is seen here, and nothing is recorded for the rule after it.
                live: List[Optional[Rule]] = [None]
                if record["suppressed"]:
                    with self.store.transaction():
                        live[0] = self._alerting(rule.id)
                        added = live[0] is not None and self.detections.add_detection(record)
                    if live[0] is None:
                        counts["not_opened"] += 1
                    elif not added:
                        counts["existing"] += 1
                    else:
                        counts["muted" if muted is not None else "existing"] += 1
                    continue
                # The detection and its alert together, so that neither is left alone.
                # With `notify` the delivery is written in that transaction too, for
                # the sinks the stored rule names there.

                def open_alert(one: Dict[str, Any]) -> Optional[Dict[str, Any]]:
                    with self.store.transaction():
                        live[0] = self._alerting(rule.id)
                        if live[0] is None:
                            return None
                        one.pop("sinks", None)
                        if live[0].sinks:
                            one["sinks"] = list(live[0].sinks)
                        return self.detections.add_alerted(one)

                def told() -> Dict[str, Any]:
                    return dict(rule.to_dict(), sinks=list(live[0].sinks))

                if raise_alert(self.deliverer if notify else None, open_alert, record,
                               told) is None:
                    counts["existing" if live[0] is not None else "not_opened"] += 1
                    continue
                counts["opened"] += 1
                try:
                    self._index(record)
                except Exception:  # noqa: BLE001 - the alert is open; the index is extra
                    pass
            if found.get("truncated"):
                counts["not_opened"] += max(0, int(found.get("alerts") or 0)
                                            - len(found.get("detections") or []))
            if counts["opened"]:
                self.evaluator.fired_elsewhere(rule.id)
        return counts

    def sync(self, data: Any, actor: Any = None, **options: Any) -> Dict[str, Any]:
        options.setdefault("now", self.now())
        report = sync_rules(self.store, data, actor, lookups=self._lookups(), **options)
        if report.get("applied"):
            try:
                if self.rulebook.history is not None:
                    self.rulebook.history.snapshot(self.store.list_all("rules"), actor, "sync")
            except Exception as err:  # noqa: BLE001 - the sync itself succeeded
                self._say("rule versions were not recorded after the sync: %s" % err)
            self._rules_changed()
        return report

    # -- alerts ------------------------------------------------------------------

    def update_alert(self, alert_id: str, changes: Dict[str, Any], actor: Any = None,
                     notify: bool = True, now: Optional[float] = None
                     ) -> Optional[Dict[str, Any]]:
        """Apply a triage change to an alert. None when there is no such alert.

        `case_id` is not a field of the alert alone: the alert's case and the case's
        list of alerts are one fact. A change of it goes through the cases service
        (`CaseManager.move_alert`), in one store transaction with the rest of the
        change: the alert names a case that exists, that case lists the alert, and a
        case it leaves no longer lists it. What the cases refuse comes back as an
        `AlertError` on `case_id`: 400 for a case that does not exist, 409 for an alert
        that is in another case. Nothing of the change is kept then.

        This is the one place where an alert is closed (the routes for one alert and
        for several, a playbook step, the server itself in `clear_system` and the demo
        data all come here), so it is where the sinks are told: a change that closes an
        alert that was not closed hands it to the delivery queue as a resolve. Closing
        a closed alert changes no status and tells nobody.

        The close and the row of its resolve in the delivery journal are one write
        transaction of the store, the way an alert is opened (`delivery.raise_alert`):
        a process that is killed at any moment leaves the alert closed with its resolve
        waiting, or the alert as it was and nothing waiting. It cannot leave an alert
        that is closed and that no sink will be told about. The status the alert had
        is read inside that transaction, so of two closes at the same moment (two
        requests, two processes) one finds the alert open and queues the resolve; the
        other waits for it, finds the alert closed and queues nothing.

        `notify=False` and `now` are for the demo data alone (`trailgrep.demo.activity`).
        Its alerts are two weeks of history that no sink was ever sent, worked as of
        the time somebody would have worked them: `now` is that moment, in epoch
        seconds, instead of this service's clock, and with `notify=False` a close
        writes no resolve and tells no sink, as the demo promises of everything it
        loads. A request cannot ask for either: the routes and the playbook step pass
        the changes and the actor, nothing else."""
        if not notify or not isinstance(changes, dict) or changes.get("status") != "closed":
            return self._change_alert(alert_id, changes, actor, now)
        handed = None
        with self.deliverer.transaction():
            before = self.detections.get_alert(alert_id)
            alert = self._change_alert(alert_id, changes, actor, now)
            if alert is not None and before is not None \
                    and before.get("status") != "closed" and alert.get("status") == "closed":
                handed = self._closed(alert)
        if handed is not None:
            detection, rule, ticket = handed
            try:
                self.deliverer.submit(detection, rule, alert.get("id"), ticket=ticket,
                                      action="resolve")
            except Exception as err:  # noqa: BLE001 - the close stands; say what was not told
                self._say("the delivery worker was not told that alert %s was closed: "
                          "%s: %s" % (alert.get("id"), type(err).__name__, err))
        return alert

    def _change_alert(self, alert_id: str, changes: Dict[str, Any], actor: Any = None,
                      now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """The change of `update_alert` itself: the alert alone, or the alert and its
        case in one store transaction. It is stamped with `now`, or with this service's
        clock when that is None."""
        moment = self.now() if now is None else float(now)
        cases = getattr(self.app, "services", None) or {}
        move = getattr(cases.get("cases"), "move_alert", None)
        if not isinstance(changes, dict) or "case_id" not in changes or not callable(move):
            return self.detections.update_alert(alert_id, changes, actor, moment)
        from trailgrep.store.errors import StoreError
        from .store import AlertError
        case_id = changes["case_id"]
        if case_id is not None and (not isinstance(case_id, str) or not case_id.strip()):
            raise AlertError("`case_id` must be a case id, or null to unlink.", "case_id")
        rest = {key: value for key, value in changes.items() if key != "case_id"}
        with self.store.transaction():
            if self.detections.get_alert(alert_id) is None:
                return None
            try:
                move(alert_id, case_id, actor=actor)
            except StoreError as err:
                if err.status not in (400, 409):
                    raise
                raise AlertError(err.message, "case_id", err.status)
            if rest:
                return self.detections.update_alert(alert_id, rest, actor, moment)
            return self.detections.get_alert(alert_id)

    def _closed(self, alert: Dict[str, Any]
                ) -> Optional[Tuple[Dict[str, Any], Optional[Dict[str, Any]], Optional[int]]]:
        """An alert is being closed, inside the transaction of `update_alert`: write its
        detection down for delivery once more, with the action `resolve`, the way it
        was written down when the alert was opened. Returns the detection, its rule
        and the number of the row (`Deliverer.accept`), for `submit` to hand to the
        worker once the transaction is committed. The worker sends it to the sinks that
        have such a notion, with their retries, and writes a delivery record for each
        sink; nothing is sent on the caller's thread.

        None when there is nothing to tell (the alert has no detection: nothing was
        sent for it when it was opened either), and when the detection or its rule
        cannot be read: that is logged, and the close stands."""
        try:
            detection = self.detections.get_detection(str(alert.get("detection_id") or ""))
            if not detection:
                return None
            found = self.evaluator.rules.get(str(detection.get("rule_id") or ""))
            rule = found.to_dict() if found is not None else None
            detection = dict(detection, alert_id=alert.get("id"))
        except Exception as err:  # noqa: BLE001 - the alert is closed; say what was not told
            self._say("the sinks were not told that alert %s was closed: %s: %s"
                      % (alert.get("id"), type(err).__name__, err))
            return None
        return detection, rule, self.deliverer.accept(detection, rule, alert.get("id"),
                                                      "resolve")

    def set_alert_case(self, alert_id: str, case_id: Optional[str], actor: Any = None) -> None:
        """Write the case of an alert on the alert, or none with None. The cases service
        calls this inside the transaction in which it changes the case; nothing else
        should, because it changes the alert alone (`update_alert` changes both)."""
        if self.detections.update_alert(alert_id, {"case_id": case_id}, actor,
                                        self.now()) is None:
            from trailgrep.store import NotFoundError
            raise NotFoundError("no alert with id %r" % alert_id)

    # -- detections the server raises about itself --------------------------------

    def raise_system(self, detection: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Record a detection that no rule made (a quiet source, rejected credentials):
        an alert is opened and it is offered to every sink, each applying its own
        routing. Returns the recorded detection, or None when this id was recorded
        before. Used by the connections service."""
        found = Detection(dict(detection))
        if not found.get("detection_id") or not found.get("rule_id"):
            raise ValueError("a system detection needs detection_id and rule_id")
        group = found.get("group") if isinstance(found.get("group"), dict) else {}
        found.setdefault("_time", iso(self.now()))
        found.setdefault("event_time", found["_time"])
        found.setdefault("suppressed", False)
        found.setdefault("dedup_key", dedup_key(
            str(found["rule_id"]), [str(group[name]) for name in sorted(group)]))
        # The alert and its delivery: both, or neither and it raises.
        if raise_alert(self.deliverer, self.detections.add_alerted, found) is None:
            return None
        try:
            self._index(found)
        except Exception as err:  # noqa: BLE001 - recorded and alerted; the index is extra
            self._say("the system detection %s was not indexed: %s: %s"
                      % (found["detection_id"], type(err).__name__, err))
        return dict(found)

    def clear_system(self, rule_id: str, group: Dict[str, Any]) -> int:
        """The condition behind a system detection ended: its alerts that are still open
        are closed with a note. Returns how many were closed."""
        closed = 0
        for alert in self.detections.all_alerts(status=["open", "acknowledged"],
                                                rule_id=rule_id):
            if (alert.get("group") or {}) != dict(group or {}):
                continue
            if self.update_alert(
                    alert["id"], {"status": "closed", "note": "The condition ended."},
                    None) is not None:
                closed += 1
        return closed
