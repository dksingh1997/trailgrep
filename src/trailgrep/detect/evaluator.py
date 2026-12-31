"""The evaluator: turn buckets, query results and stored detections into detections.

    evaluator = Evaluator(rules, store, engine)
    evaluator.observe(event)              # the stream matcher, for stream rules
    detections = evaluator.tick(now)      # evaluate whatever is due at `now`

See docs/spec/detections.md, sections 2 and 3.

**When.** A rule is evaluated at the times that are multiples of its `every` (epoch
aligned). `tick(now)` evaluates each rule for the latest such time at or before `now`
that it has not done yet (and up to `catch_up` earlier ones it missed). Ticking twice
with the same `now` does nothing the second time.

**Catch-up.** With `catch_up_seconds` above zero, a scheduled or correlation rule that
missed more evaluation times than that (the server was down, the rule was paused, the
ticks stopped) evaluates the windows it missed, oldest first, as far back as
`catch_up_seconds` and in at most `catch_up_windows` evaluations per rule. When that is
fewer than the times missed, the evaluations are spread so that their windows still
cover the whole gap (`catch_up_slots`), and what could not be covered is said in
`caught_up[rule id]`. A window that did run is never recorded twice: detection ids come
from the rule, the group and the evaluation time. With `state` (a
`trailgrep.detect.state.DetectState`) the last evaluation time of every rule survives a
restart, which is what makes a catch-up after downtime possible. A stream rule counts
events as they arrive, so it cannot catch up: its buckets hold what was counted, not
what arrived while nothing was counting. It goes on from now and `caught_up` says how
many windows it missed.

**Stream buckets across a restart.** With `state`, the buckets of the stream matcher are
written to it at the end of every tick (`flush_stream`) and read back before the first
evaluation (`restore_stream`), so a stream rule goes on after a restart with the buckets
it had, and is evaluated from them, not from the index. What a stop, a crash or a long
stop costs is said in `trailgrep.detect.stream`. A flush that fails is in
`errors["_stream"]` and is made up for by the next one.

**Failures.** A window is done when its evaluation ran to the end. When the search
raised, when its result was cut short (`meta["partial"]`: the scan limit, a page the
engine cut) or when a detection could not be recorded, `errors[rule id]` says why, what
was found is still raised, and the window is not done: the rule's position, here and in
`state`, stays before it. It is evaluated again at the rule's next evaluation time,
before the newer windows, and once per evaluation time, not on every tick. A rule that
stays behind by more than `catch_up` times is treated as any rule that fell behind:
with `catch_up_seconds` its windows are caught up, and one that fails
`MAX_CATCH_UP_FAILURES` times in a row is given up (`caught_up[rule id]` has `gave_up`,
`gave_up_at` and `error`); without it the newest times are evaluated and
`caught_up[rule id]` names the windows that were left out, with the error. A failed
window is never dropped without one of the two.

**Events the stream matcher was not fed.** The matcher sees what the ingest of this
process passes to it. Once for every minute of `now` the evaluator compares, per index
and minute of `_time`, what the matcher was fed with what the engine holds
(`_compare_fed`: the names of the indexes and one search without hits per index, over
the newest `FED_RECENT_MINUTES` minutes, and every `FED_WHOLE_EVERY` minutes over all the
minutes that can still take an event). A window that holds a minute for which the engine
has more events is evaluated by search, not from the buckets; a window that was read
from the buckets before such events could be seen is evaluated again. `stream_gaps`
names the indexes. When the engine cannot be asked the stream rules go on from their
buckets and `errors["_stream_check"]` says that they are unchecked. An evaluator without
an engine has nothing to compare with.

**Maintenance windows.** A detection whose evaluation time lies in a maintenance window
of its rule or its rule's pack (`mutes`, a `trailgrep.detect.tuning.MuteSet`) is recorded
with `muted: true` and `suppressed: true`. It opens no alert, is not delivered and does
not count for dedup.

**What.** For the evaluation time `t` the window is `[t - window, t)`:

- a stream rule merges its buckets over the window (read from the few nodes of its
  roll-up tree that cover it), then runs the stages after `stats`;
- a scheduled rule runs its query through `trailgrep.query.execute`;
- a correlation rule matches the stored detections of its member rules.

Result rows are grouped by `group_by`, rule exceptions take rows away, and each group
becomes one detection. Its id is a hash of the rule, the group and `t`, so the same
window is never recorded twice.

**Late events.** When a bucket of a stream rule changes after windows that include it
were evaluated, those windows are evaluated again on the next tick. A group that already
fired for that window is skipped (same id); a new one is recorded.

**Dedup.** A detection within `dedup` of an unsuppressed detection of the same rule and
group is recorded with `suppressed: true`. It opens no alert and is not delivered.

**Staging.** A staging rule's detections are recorded with `status: staging`. They open
no alert and are never delivered.

Everything is a function of the events, the rules and the `now` values given to `tick`:
the same inputs give the same detections, with the same ids.
"""

from __future__ import annotations

import bisect
import contextlib
import dataclasses
import fnmatch
import os
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from trailgrep.engine.contract import EngineError, exact_total
from trailgrep.query import ast, run_stages

from .aggregate import GroupBy, StatsPlan
from .alerting import (INDEXES_READ, INDEXES_RULE, MAX_SAMPLES, Detection, build_detection,
                       epoch, group_key, group_records, inner_indexes, iso, named_indexes,
                       sample_order)
from .correlation import correlate
from .delivery import raise_alert
from .exceptions import ExceptionSet
from .newvalue import SeenSet, history, narrowed
from .packtables import table_refs, waiting_for
from .plan import RulePlan, plan_rule
from .rollup import join_indexes
from .rules import Rule, format_span
from .stream import StreamMatcher

__all__ = ["Evaluator", "Outcome", "query_outcomes", "catch_up_slots", "MAX_RULE_EVENTS",
           "MAX_RULE_SCAN", "WHOLE_KEEP", "SAMPLE_FETCH", "DEFAULT_CATCH_UP_WINDOWS",
           "STREAM_NOTE", "RULE_EVENTS_VARIABLE", "RULE_SCAN_VARIABLE", "WHOLE_KEEP_VARIABLE"]


def _whole_number(variable: str, default: int, least: int, most: int) -> int:
    """A whole number from the environment, read once when the program starts: the
    default when the variable is not set or is no whole number, and never outside
    `least` to `most`."""
    text = os.environ.get(variable, "").strip()
    try:
        found = int(text) if text else default
    except ValueError:
        found = default
    return max(least, min(found, most))


#: Events one read of a scheduled rule's window returns, for a rule without a
#: transforming stage: `TRAILGREP_DETECT_RULE_EVENTS`, from 1 to 100,000. A window that
#: holds more is read on, this many at a time (`Evaluator._whole`).
RULE_EVENTS_VARIABLE = "TRAILGREP_DETECT_RULE_EVENTS"
DEFAULT_RULE_EVENTS = 10000
MOST_RULE_EVENTS = 100000
MAX_RULE_EVENTS = _whole_number(RULE_EVENTS_VARIABLE, DEFAULT_RULE_EVENTS, 1, MOST_RULE_EVENTS)
#: The most hits one search of the evaluator reads, and the most matching events of one
#: window that a rule reads: `TRAILGREP_DETECT_RULE_SCAN`, from 1 to 100,000,000. A
#: window that holds exactly this many is read whole; one that holds more is cut short,
#: and the rule says so.
RULE_SCAN_VARIABLE = "TRAILGREP_DETECT_RULE_SCAN"
DEFAULT_RULE_SCAN = 200000
MOST_RULE_SCAN = 100000000
MAX_RULE_SCAN = _whole_number(RULE_SCAN_VARIABLE, DEFAULT_RULE_SCAN, 1, MOST_RULE_SCAN)
SAMPLE_FETCH = 1000         # events read to find samples for a rule that returns a table
#: While a window is read past its first read, a group's newest events are sorted out of
#: what was kept of it whenever that many are held: `TRAILGREP_DETECT_WHOLE_KEEP`, from
#: one more than an alert's sample events to 65,536. A larger number sorts less often
#: and holds more events of every group in memory meanwhile.
WHOLE_KEEP_VARIABLE = "TRAILGREP_DETECT_WHOLE_KEEP"
DEFAULT_WHOLE_KEEP = 64
MOST_WHOLE_KEEP = 65536
WHOLE_KEEP = _whole_number(WHOLE_KEEP_VARIABLE, DEFAULT_WHOLE_KEEP, MAX_SAMPLES + 1,
                           MOST_WHOLE_KEEP)
#: Events asked for past the scan limit, to tell a window that ends at the limit from
#: one that goes on (`Evaluator._beyond`). The event is looked at, never evaluated.
LOOK_AHEAD = 1
NEW_VALUE_SAMPLED = 20      # alerts of one evaluation of a first-seen rule that get samples
MAX_FIRED_CACHE = 100000
#: Most evaluations one rule runs to catch up: a day of five-minute windows.
DEFAULT_CATCH_UP_WINDOWS = 288
#: A catch-up that fails this many times in a row is given up, so that a rule whose query
#: cannot run does not hold on to an old window for ever.
MAX_CATCH_UP_FAILURES = 5
#: What the stream matcher was fed is compared with the engine once a minute over the
#: newest minutes, where nearly every event arrives, and every `FED_WHOLE_EVERY` minutes
#: over all the minutes that can still take an event: counting an hour of a busy index
#: by the minute costs far more than counting five.
FED_RECENT_MINUTES = 5
FED_WHOLE_EVERY = 10
STREAM_NOTE = ("A stream rule counts events as they arrive, so the windows it missed are not "
               "evaluated again: its buckets hold what was counted, not what arrived while "
               "the server was down. Run a backtest over the gap to see what it would have "
               "raised.")


def catch_up_slots(previous: int, due: int, every: int, window: int,
                   earliest: Optional[float] = None,
                   cap: int = DEFAULT_CATCH_UP_WINDOWS) -> Tuple[List[int], int]:
    """The evaluation times to run for a rule that last ran at `previous` and is due at
    `due`: `(times oldest first, the step between them)`.

    Every time missed is returned when there are at most `cap`. Otherwise the step is
    widened, never beyond the rule's window, so that the windows of the evaluations
    still cover the gap without a hole; if even that needs more than `cap` evaluations
    the newest `cap` are kept. `earliest` (epoch seconds) cuts off what lies further
    back. The last time is always `due`.
    """
    every = max(1, int(every))
    first = int(previous) + every
    if earliest is not None and earliest > first:
        first = int(-(-float(earliest) // every)) * every
    if first >= due:
        return [int(due)], every
    count = (int(due) - first) // every + 1
    cap = max(1, int(cap))
    if count <= cap:
        return list(range(first, int(due) + 1, every)), every
    widest = max(every, (int(window) // every) * every)
    step = min(widest, -(-count // cap) * every)
    slots = list(range(int(due), first - 1, -step))[:cap]
    slots.reverse()
    return slots, step


class Outcome(object):
    """One group of result records that is about to become a detection."""

    __slots__ = ("key", "records", "samples", "is_table", "count", "indexes")

    def __init__(self, key: Tuple[str, ...], records: List[Dict[str, Any]],
                 samples: List[Dict[str, Any]], is_table: bool, count: Optional[int] = None,
                 indexes: Optional[Sequence[str]] = None):
        self.key = key
        self.records = records
        self.samples = samples
        self.is_table = is_table
        self.count = count
        #: Every index the events of this group came from, as what was read says it: the
        #: indexes a search went over, the index of every event that was counted. None
        #: (or empty) when what was read does not say it. It is never made from the
        #: samples: they are five events of the group at most. Whatever makes an
        #: outcome and leaves this out gets a detection that names every index of its
        #: rule (`Evaluator._emit`).
        self.indexes: Optional[Tuple[str, ...]] = None if indexes is None else tuple(indexes)


def _origins(detections: Sequence[Dict[str, Any]]) -> Optional[Tuple[str, ...]]:
    """The indexes a correlation alert comes from: those of every detection it is made
    of. None when one of them does not say where its events came from, or was recorded
    before detections said how their indexes were found (`indexes_from`): what such a
    one names may be the indexes of its samples alone. The alert then names every index
    its member rules name (`Evaluator._named`). A part of unknown origin must never be
    passed off as coming from the indexes of the other parts."""
    seen: set = set()
    for detection in detections:
        origin = detection.get("provenance")
        found = origin.get("indexes") if isinstance(origin, dict) else None
        if not isinstance(found, (list, tuple)) or not found \
                or origin.get("indexes_from") not in (INDEXES_READ, INDEXES_RULE):
            return None
        seen.update(str(name) for name in found)
    return tuple(sorted(seen))


def _leading_wheres(stages: Sequence[Any]) -> Tuple[Any, ...]:
    out = []
    for stage in stages:
        if not isinstance(stage, ast.Where):
            break
        out.append(stage)
    return tuple(out)


def _counted(meta: Dict[str, Any], read: int) -> Optional[int]:
    """How many events match the query of a first read, when the engine counted them:
    `meta["matched"]` of a result that is exact and was not cut short. None when it did
    not: a count that is no larger than what the read returned, in a result that says
    "more", is the number of events returned and not a count of the matches."""
    matched = meta.get("matched")
    if not meta.get("exact") or meta.get("partial") or isinstance(matched, bool) \
            or not isinstance(matched, int) or matched <= read:
        return None
    return matched


def _first_stats(stages: Sequence[Any]) -> Optional[Any]:
    for stage in stages:
        if isinstance(stage, ast.Where):
            continue
        return stage if isinstance(stage, ast.Stats) else None
    return None


def groups_alone(stages: Sequence[Any]) -> bool:
    """True where a group of a query's result is made from its own events and from
    nothing else: filters, at most one `stats`, filters. Any other stage may change a
    field the groups are told apart by, or make a row from the rows of other groups."""
    counted = 0
    for stage in stages:
        if isinstance(stage, ast.Stats):
            counted += 1
        elif not isinstance(stage, ast.Where):
            return False
    return counted <= 1


def query_outcomes(rule: Rule, records: List[Dict[str, Any]], is_table: bool,
                   exceptions: ExceptionSet, moment: float,
                   sample_events: Callable[[], List[Dict[str, Any]]],
                   origin: Optional[Callable[[List[Dict[str, Any]]], Any]] = None
                   ) -> List[Outcome]:
    """Group the result of a rule's query into outcomes, one per alert.

    records: the rows, or the events (any order; they are put newest first).
    sample_events: called at most once, only for a table result that fired, to get the
        events the samples are picked from (newest matching events of the window).
    origin: for a caller whose `sample_events` are every event of the window: given
        every event a group was made from, the indexes they came from. It is asked
        only where those events are known exactly (`groups_alone`); any other outcome
        is left without indexes, for the caller to name every index of the window.
    """
    exact = origin is not None and rule.parsed is not None \
        and groups_alone(rule.parsed.stages)
    if is_table:
        records = [row for row in records
                   if exceptions.row_excluded(rule.id, row, moment) is None]
    else:
        records = sorted(records, key=sample_order)
    groups = group_records(records, rule.group_by)
    if not groups:
        return []
    if not is_table:
        return [Outcome(key, found, found[:MAX_SAMPLES], False,
                        indexes=origin(found) if exact else None)   # type: ignore[misc]
                for key, found in sorted(groups, key=lambda item: item[0])]
    events = sorted(sample_events() or [], key=sample_order)
    stats = _first_stats(rule.parsed.stages) if rule.parsed is not None else None
    by = GroupBy(stats.by) if stats is not None else None
    out = []
    for key, rows in sorted(groups, key=lambda item: item[0]):
        indexes = None
        if by is not None and all(by.in_row(row) for row in rows):
            wanted = set(by.row_key(row) for row in rows)
            samples = [event for event in events
                       if any(found in wanted for found, _ in by.keys(event))]
            if exact:
                indexes = origin(samples)                           # type: ignore[misc]
        elif rule.group_by:
            samples = [event for event in events if group_key(event, rule.group_by) == key]
        else:
            samples = events
        out.append(Outcome(key, rows, samples[:MAX_SAMPLES], True, indexes=indexes))
    return out


class _RuleState(object):
    __slots__ = ("last", "paused", "failed", "redo")

    def __init__(self) -> None:
        self.last: Optional[int] = None    # the latest evaluation time done
        self.paused = False                # the rule was paused since it last ran
        #: The evaluation time at which a window of the rule last failed (or came back
        #: incomplete), None when its last evaluation was whole. A window that failed
        #: is not done: `last` stays before it and it is tried again, once per
        #: evaluation time.
        self.failed: Optional[int] = None
        #: Evaluation times that were done and have to run again (a late event, events
        #: the stream matcher never saw) and failed when they were run again.
        self.redo: Set[int] = set()


class Evaluator(object):
    """Evaluates rules on a schedule and records what they raise.

    rules: every rule; paused ones are skipped.
    store: a `DetectionStore`.
    engine: a `trailgrep.engine.Engine` for scheduled rules (may be None when every rule is
        a stream or correlation rule).
    matcher: the `StreamMatcher` that ingest feeds. Without one the evaluator makes its
        own; feed it with `evaluator.observe(event)`.
    exceptions: an `ExceptionSet` or exception records.
    deliverer: a `Deliverer`; without one nothing is delivered.
    lookups: lookup tables by name, for scheduled rules.
    mode: None lets `plan_rule` decide; "scheduled" runs every query rule through the
        engine (used to check the stream path against it, and by the rule test runner).
    lag: seconds to wait before a scheduled evaluation, so that the engine has indexed
        the end of the window. Stream and correlation rules do not wait.
    on_detection: called with every recorded detection (the service writes it to the
        detections index here). Its errors are kept in `errors`, never raised.
    catch_up: how many evaluation times a rule may be behind and still run every one of
        them, with no questions asked (late ticks).
    catch_up_seconds, catch_up_windows: how far back, and in how many evaluations per
        rule, a larger gap is caught up. Zero seconds (the default) turns catch-up off:
        a rule that fell behind then runs its newest `catch_up + 1` times only.
    catch_up_budget: seconds of catch-up work per tick; what does not fit goes on at the
        next tick. None for no limit.
    state: a `DetectState`. The last evaluation time of every rule is read from it once
        and written to it after every tick.
    mutes: a `MuteSet` of maintenance windows.
    run_query: how the evaluator searches: `run_query(query, engine, start, end, limit,
        max_scan=..., lookups=..., now=...)` returning a `Result`. The service passes
        `systemquery.system_runner(app)`, which leaves out the events of pending
        deletions. Without one the engine is asked directly.
    system_admission: shared scheduler limits for the raw stream completeness checks.
    builtin_indexes: names of indexes that a rule reads only when it names them and
        that are not written through the stream matcher (the server's own indexes).
        They are left out when what the matcher was fed is compared with the engine.
    """

    def __init__(self, rules: Iterable[Rule], store: Any, engine: Any = None,
                 matcher: Optional[StreamMatcher] = None, exceptions: Any = None,
                 deliverer: Any = None, lookups: Any = None, mode: Optional[str] = None,
                 lag: float = 0.0, on_detection: Optional[Callable[[Detection], Any]] = None,
                 catch_up: int = 5, max_events: int = MAX_RULE_EVENTS,
                 max_scan: int = MAX_RULE_SCAN, catch_up_seconds: float = 0.0,
                 catch_up_windows: int = DEFAULT_CATCH_UP_WINDOWS,
                 catch_up_budget: Optional[float] = None, state: Any = None,
                 mutes: Any = None, clock: Optional[Callable[[], float]] = None,
                 run_query: Optional[Callable[..., Any]] = None,
                 builtin_indexes: Iterable[str] = (), system_admission: Any = None) -> None:
        if mode not in (None, "scheduled"):
            raise ValueError("mode must be None or 'scheduled'")
        self.store = store
        self.engine = engine
        self.run_query = run_query
        self.system_admission = system_admission
        self.deliverer = deliverer
        self.lookups = lookups
        self.mode = mode
        self.lag = float(lag)
        self.on_detection = on_detection
        self.catch_up = max(0, int(catch_up))
        self.catch_up_seconds = max(0.0, float(catch_up_seconds))
        self.catch_up_windows = max(1, int(catch_up_windows))
        self.catch_up_budget = None if catch_up_budget is None else float(catch_up_budget)
        self.state = state
        self.mutes = mutes
        self._clock = clock or time.perf_counter
        self._deadline: Optional[float] = None
        self.max_events = int(max_events)
        self.max_scan = int(max_scan)
        self.exceptions = ExceptionSet()
        self.matcher = matcher
        self._own_matcher = matcher is None and mode != "scheduled"
        if self._own_matcher:
            self.matcher = StreamMatcher(())
        self.rules: Dict[str, Rule] = {}
        self.plans: Dict[str, RulePlan] = {}
        self._stats: Dict[str, StatsPlan] = {}
        self._state: Dict[str, _RuleState] = {}
        self._fired: Dict[Tuple[str, str, str], List[float]] = {}
        #: Ids of detections whose record is known to count its whole window: they are
        #: not looked at again when their window is evaluated again (`_recount`).
        self._counted: set = set()
        #: rule id -> {"error", "time"} for rules whose last evaluation failed.
        self.errors: Dict[str, Dict[str, Any]] = {}
        #: rule id -> {"time", "slot", "mode", "detections"} of the last evaluation.
        self.last_run: Dict[str, Dict[str, Any]] = {}
        #: rule id -> what the last catch-up of the rule did, or why there was none.
        self.caught_up: Dict[str, Dict[str, Any]] = {}
        #: rule id -> the lookup tables a rule waits for (`packtables.waiting_for`).
        self.waiting: Dict[str, Dict[str, Any]] = {}
        self._tables: Dict[str, List[Tuple[str, str]]] = {}
        self._restored: Dict[str, int] = {}     # last evaluation times from before a restart
        self._progress: Dict[str, Dict[str, Any]] = {}   # catch-ups that are not finished
        self._saved: Dict[str, int] = {}
        #: What the last `restore_stream` read back for the stream matcher, or None.
        self.stream_restore: Optional[Dict[str, Any]] = None
        #: Whether the stored stream buckets were looked at since `release_stream`.
        self.stream_ready = False
        self._stream_lock = threading.Lock()
        #: What every `type: new_value` rule has seen (`trailgrep.detect.newvalue`).
        self.seen = SeenSet(state)
        self._unread: Optional[str] = None      # why the query of this window was cut short
        self.builtin_indexes = frozenset(builtin_indexes)
        #: index -> {"since", "last", "minutes", "events"}: indexes that held events the
        #: stream matcher was never fed (something else writes to them), when that was
        #: first and last found, and in how many minutes and events at the last comparison
        #: that found any (one over the newest minutes counts those minutes only). The
        #: stream rules that read such minutes are evaluated by search.
        self.stream_gaps: Dict[str, Dict[str, Any]] = {}
        #: How many requests the comparison behind `stream_gaps` made to the engine.
        self.fed_checks = 0
        self._fed_minute: Optional[int] = None  # the minute of the last comparison
        self._fed_whole: Optional[int] = None   # ... of the last one over the whole span
        self._names: Optional[List[str]] = None     # the indexes the engine had then
        self._grown: Dict[str, List[int]] = {}  # minutes found by this tick's comparison
        #: `(the names of the engine's indexes,)` as this tick was told them, for a
        #: detection that names every index of its rule (`_named`); None: not asked yet.
        self._listed: Optional[Tuple[Optional[List[str]]]] = None
        if state is not None:
            try:
                self._restored = dict(state.last_slots())
                self.caught_up = dict(state.catch_ups())
            except Exception as err:  # noqa: BLE001 - then every rule starts from now
                self.errors["_state"] = {"error": "%s: %s" % (type(err).__name__, err),
                                         "time": None}
            self._saved = dict(self._restored)
        self.set_rules(rules)
        if exceptions is not None:
            self.set_exceptions(exceptions)

    # -- configuration -----------------------------------------------------------

    def set_rules(self, rules: Iterable[Rule]) -> None:
        rules = list(rules)
        self.rules = {rule.id: rule for rule in rules}
        self.plans = {rule.id: plan_rule(rule) for rule in rules}
        self._stats = {}
        self._tables = {}
        for rule in rules:
            try:
                refs = table_refs(rule.parsed)
            except Exception:  # noqa: BLE001 - then the rule is evaluated as before
                refs = []
            if refs:
                self._tables[rule.id] = refs
        for rule_id in list(self.waiting):
            if rule_id not in self._tables:
                del self.waiting[rule_id]
        for rule_id in list(self._state):
            if rule_id not in self.rules:
                del self._state[rule_id]
        for rule_id in list(self.errors):
            if rule_id not in self.rules and not rule_id.startswith("_"):
                del self.errors[rule_id]
        for rule_id in list(self._progress):
            if rule_id not in self.rules:
                del self._progress[rule_id]
        if self._own_matcher and self.matcher is not None:
            self.matcher.set_rules(rules)

    def set_exceptions(self, exceptions: Any) -> None:
        self.exceptions = exceptions if isinstance(exceptions, ExceptionSet) \
            else ExceptionSet(exceptions or ())
        if self._own_matcher and self.matcher is not None:
            self.matcher.set_exceptions(self.exceptions)

    def set_mutes(self, mutes: Any) -> None:
        self.mutes = mutes

    def fired_elsewhere(self, rule_id: str) -> None:
        """Something other than this evaluator recorded detections of a rule (alerts
        opened from a check of past data): read its fired times from the store again,
        so that dedup takes them into account."""
        for key in [key for key in self._fired if key[0] == rule_id]:
            self._fired.pop(key, None)

    def forget(self, rule_id: str) -> None:
        """Drop the run state of a rule, here and in `state`: it is then treated as a
        rule that never ran, with nothing to catch up."""
        self._state.pop(rule_id, None)
        self._restored.pop(rule_id, None)
        self._saved.pop(rule_id, None)
        self._progress.pop(rule_id, None)
        self.caught_up.pop(rule_id, None)
        self.last_run.pop(rule_id, None)
        try:
            self.seen.forget(rule_id)
        except Exception:  # noqa: BLE001
            pass
        if self.state is not None:
            try:
                self.state.reset_runs(rule_id)
            except Exception:  # noqa: BLE001
                pass

    def observe(self, event: Dict[str, Any], index: Optional[str] = None) -> int:
        """Feed one event to the stream matcher. `index` is where it is being written."""
        return self.matcher.observe(event, index) if self.matcher is not None else 0

    # -- the tick ----------------------------------------------------------------

    def tick(self, now: float) -> List[Detection]:
        """Evaluate every rule that is due at `now` (epoch seconds). Returns the
        detections recorded by this call, suppressed ones included."""
        now = float(now)
        self._grown = {}
        self._listed = None
        if self.matcher is not None:
            if not self.stream_ready:
                self.take_up_stream(now)        # before anything is evaluated
            self.matcher.advance(now)
            self._compare_fed(now)
        out: List[Detection] = []
        self._deadline = None if self.catch_up_budget is None \
            else self._clock() + self.catch_up_budget
        ordered = sorted(self.rules.values(), key=lambda rule: (rule.is_correlation, rule.id))
        for rule in ordered:      # query rules first: correlation rules read what they raise
            if rule.enabled:
                out.extend(self._run(rule, now))
            else:
                self._state.setdefault(rule.id, _RuleState()).paused = True
        self._save(now)
        return out

    # -- stream buckets across a restart -------------------------------------------

    def restore_stream(self, now: float) -> Optional[Dict[str, Any]]:
        """Give the stream matcher the buckets that were written to `state` before a
        restart. `tick` does this before its first evaluation; a service that starts
        calls it earlier, and before it counts its first event (`take_up_stream`).
        Calling it again reads the state again only when someone else has written it
        since. Never raises: when the state cannot be read the rules go on with the
        buckets they have, and the report says why in `reason`. Returns what
        `StreamMatcher.restore` reported (the last report that read something is kept
        in `stream_restore`), or None without a state."""
        with self._stream_lock:
            return self._restore_stream(now)

    def take_up_stream(self, now: float) -> None:
        """`restore_stream`, unless the stored buckets were looked at already. Safe to
        call from several threads: the state is read once."""
        if self.stream_ready:
            return
        with self._stream_lock:
            if not self.stream_ready:
                self._restore_stream(now)

    def _restore_stream(self, now: float) -> Optional[Dict[str, Any]]:
        restore = getattr(self.matcher, "restore", None)
        if self.state is None or not callable(restore):
            self.stream_ready = True
            return None
        try:
            report = restore(self.state, now)
        except Exception as err:  # noqa: BLE001 - go on with the buckets there are
            report = {
                "restored": 0, "minutes": 0, "ids": 0, "discarded": 0, "failed": 0,
                "saved_at": None, "reason": "the stored buckets could not be read: %s: %s"
                % (type(err).__name__, err)}
        if self.stream_restore is None or report.get("reason") != "already up to date":
            self.stream_restore = report
        self.stream_ready = True        # last: an event counted before this waits for it
        return report

    def flush_stream(self, now: float, mine: bool = False) -> Optional[Dict[str, Any]]:
        """Write the stream buckets that changed to `state`. `tick` does this at its
        end; a service that stops calls it once more, so that a stop loses nothing.
        Never raises: a failure is in `errors["_stream"]`, and what was not written is
        written by the next flush. With `mine`, only when nobody else has written the
        state since this evaluator did (`StreamMatcher.flush`). Returns what
        `StreamMatcher.flush` reported."""
        flush = getattr(self.matcher, "flush", None)
        if self.state is None or not callable(flush):
            return None
        try:
            report = flush(self.state, now, mine=True) if mine else flush(self.state, now)
        except Exception as err:  # noqa: BLE001 - evaluation goes on; a crash loses more
            self.errors["_stream"] = {"error": "%s: %s" % (type(err).__name__, err),
                                      "time": iso(now)}
            return None
        self.errors.pop("_stream", None)
        return report

    def release_stream(self, now: float) -> Optional[Dict[str, Any]]:
        """The caller stops ticking (the service stops, or hands its work to another
        process): flush once more, and look at the state again before the next first
        evaluation. Does nothing when this evaluator never took the stored buckets up,
        so that a process that only stood by does not write over the one that worked."""
        if not self.stream_ready:
            return None
        report = self.flush_stream(now)
        self.stream_ready = False
        return report

    def _save(self, now: float) -> None:
        """Write the evaluation times that moved to `state`, in one go, and the stream
        buckets that changed."""
        if self.state is None:
            return
        self.flush_stream(now)
        try:
            self.seen.flush()
        except Exception as err:  # noqa: BLE001 - kept in memory; written at the next tick
            self.errors["_seen"] = {"error": "%s: %s" % (type(err).__name__, err),
                                    "time": iso(now)}
        else:
            self.errors.pop("_seen", None)
        moved = {}
        for rule_id, found in self._state.items():
            if found.last is not None and self._saved.get(rule_id) != found.last:
                moved[rule_id] = found.last
        if not moved:
            return
        try:
            self.state.save_slots(moved, now)
        except Exception as err:  # noqa: BLE001 - evaluation goes on; a restart catches up less
            self.errors["_state"] = {"error": "%s: %s" % (type(err).__name__, err),
                                     "time": iso(now)}
            return
        self.errors.pop("_state", None)
        self._saved.update(moved)

    def _uses_stream(self, rule: Rule) -> bool:
        return (self.mode != "scheduled" and self.matcher is not None
                and self.plans[rule.id].is_stream and self.matcher.has_rule(rule.id))

    # -- what the stream matcher was never fed -------------------------------------

    def _compare_fed(self, now: float) -> None:
        """Find the minutes for which the engine holds more events than the stream
        matcher was fed, and tell the matcher (`StreamMatcher.mark_unfed`).

        The matcher is fed by the ingest of this process. An index that something else
        writes to as well (a standalone ingest node, another server) holds events the
        matcher never saw, and a window read from its buckets would report "nothing"
        for them. So, once for every minute of `now`: one request for the names of the
        indexes and, for each index a stream rule reads, one search without hits that
        counts its events per minute of `_time`: over the newest `FED_RECENT_MINUTES`
        minutes, and every `FED_WHOLE_EVERY` minutes (and the first time) over all the
        minutes that can still take an event (the matcher's late-event allowance). A
        minute with more events in the engine than were fed is not covered by the
        buckets: `_fed_all` then has the windows that hold it evaluated by search, a
        window that was read before is run again (`_unseen_slots`), and `stream_gaps`
        says so. An event that another writer adds more than `FED_RECENT_MINUTES`
        after its time is therefore found up to `FED_WHOLE_EVERY` minutes later.

        The comparison is one-sided. Fewer events in the engine than were fed (events
        not searchable yet, deleted, refused by the engine, fed twice) is no finding.
        More events in the engine for a reason that is no gap (worker processes of a
        backfill index first and pass the events on afterwards) costs searches until
        the next comparison finds the numbers level again; it never costs a detection.

        Never raises. When the engine cannot be asked, `errors["_stream_check"]` says
        that the stream rules go on unchecked, until a comparison works again."""
        span_of = getattr(self.matcher, "fed_span", None)
        if self.engine is None or self.mode == "scheduled" or not callable(span_of):
            return
        minute = int(now // 60)
        if minute == self._fed_minute:
            return
        rules = [rule for rule in self.rules.values() if rule.enabled and self._uses_stream(rule)]
        if not rules:
            return
        self._fed_minute = minute
        span = span_of(now)
        if span is None:
            return
        first, last = span
        if self._fed_whole is None or minute - self._fed_whole >= FED_WHOLE_EVERY \
                or minute < self._fed_whole:
            self._fed_whole = minute
        else:
            first = max(first, last - FED_RECENT_MINUTES)
        body = {"size": 0, "track_total_hits": True, "query": {"match_all": {}},
                "aggs": {"minutes": {"date_histogram": {"field": "_time",
                                                        "fixed_interval": "1m"}}}}
        slot = self.system_admission.slot if self.system_admission else contextlib.nullcontext
        try:
            self.fed_checks += 1
            with slot():
                self._names = [name for name in sorted(self.engine.list_indexes())
                               if name not in self.builtin_indexes]
            wanted: Set[str] = set()
            for rule in rules:
                wanted.update(self._rule_indexes(rule))
            for name in sorted(wanted):
                self.fed_checks += 1
                with slot():
                    found = self.engine.search([name], body, first * 60, last * 60)
                    total = exact_total(found)
                buckets = ((found.get("aggregations") or {}).get("minutes") or {}) \
                    .get("buckets")
                if not isinstance(buckets, list):
                    raise EngineError("the engine did not return the stream histogram")
                fed = self.matcher.fed(name, first, last)
                more: Dict[int, int] = {}
                measured = 0
                for bucket in buckets:
                    held = bucket.get("doc_count")
                    if isinstance(held, bool) or not isinstance(held, int) or held < 0:
                        raise EngineError("the engine returned an invalid stream bucket count")
                    at = int(bucket["key"]) // 60000
                    if first <= at < last:
                        measured += held
                        if held > fed.get(at, 0):
                            more[at] = held - fed.get(at, 0)
                if measured != total:
                    raise EngineError("the stream histogram does not cover every matching event")
                grown = self.matcher.mark_unfed(name, first, last, more)
                if grown:
                    self._grown[name] = grown
                if more:
                    gap = self.stream_gaps.setdefault(name, {"since": iso(now)})
                    gap.update(last=iso(now), minutes=len(more), events=sum(more.values()))
        except Exception as err:  # noqa: BLE001 - the rules are evaluated either way
            self._fed_minute = self._fed_whole = None       # again at the next tick
            self.errors["_stream_check"] = {
                "error": "the events the stream rules were fed could not be compared with "
                         "the index, so stream rules go on unchecked: %s: %s"
                         % (type(err).__name__, err), "time": iso(now)}
            return
        self.errors.pop("_stream_check", None)

    def _rule_indexes(self, rule: Rule) -> List[str]:
        """The indexes the query of a rule reads, of those the engine had at the last
        comparison: the ones its `_index` patterns name, every ordinary index when it
        names none. An index it names that does not exist holds no event."""
        names = self._names or []
        patterns = [pattern for pattern in getattr(rule.parsed, "indexes", None) or ()
                    if isinstance(pattern, str)]
        if not patterns:
            return list(names)
        return [name for name in names
                if any(name == pattern or ("*" in pattern and fnmatch.fnmatchcase(name, pattern))
                       for pattern in patterns)]

    def _fed_all(self, rule: Rule, slot: int) -> bool:
        """Whether the stream matcher was fed every event the engine is known to hold
        for the window of `rule` that ends at `slot`. When it was not, its buckets do
        not stand for that window, and the window is evaluated by search."""
        unfed = getattr(self.matcher, "unfed", None)
        if self._names is None or not callable(unfed):
            return True
        first, last = int((slot - rule.window) // 60), int(-(-slot // 60))
        return not unfed(self._rule_indexes(rule), first, last)

    def _unseen_slots(self, rule: Rule, last: Optional[int]) -> Set[int]:
        """Evaluation times of a stream rule that are done and have to run again: this
        tick's comparison found events in one of their windows that the matcher was
        never fed (they became searchable, or were written, after the window was read
        from the buckets). Only the newest such time for each minute, and none when
        the rule's next window still holds the minute: that one is read by search."""
        out: Set[int] = set()
        if last is None or not self._grown:
            return out
        every, window = rule.every, rule.window
        for name in self._rule_indexes(rule):
            for minute in self._grown.get(name, ()):
                start = minute * 60
                if start >= last or start >= last + every - window:
                    continue
                slot = min(last, ((start + window) // every) * every)
                if slot > start:
                    out.add(slot)
        return out

    def _run(self, rule: Rule, now: float) -> List[Detection]:
        state = self._state.setdefault(rule.id, _RuleState())
        stream = self._uses_stream(rule)
        every = rule.every
        lag = 0.0 if (stream or rule.is_correlation) else self.lag
        due = int((now - lag) // every) * every
        refs = self._tables.get(rule.id)
        if refs:
            # A rule waits for the lookup tables it reads; it does not fail, and what
            # it waited through is not caught up (the table was not there then).
            blocked = waiting_for(rule, self.lookups, refs)
            if blocked is not None:
                self.waiting[rule.id] = dict(blocked, since=(self.waiting.get(rule.id) or {})
                                             .get("since") or iso(now))
                self.errors.pop(rule.id, None)
                if stream:
                    self.matcher.take_changed(rule.id)
                state.last = due
                state.failed = None
                state.redo = set()
                state.paused = False
                self._restored.pop(rule.id, None)
                return []
            self.waiting.pop(rule.id, None)
        late: Set[int] = set()
        if stream:
            changed = self.matcher.take_changed(rule.id)
            if state.last is not None:
                for minute in changed:
                    start = minute * 60
                    if start >= state.last:
                        continue
                    slot = (start // every + 1) * every
                    stop = min(state.last, start + rule.window)
                    while slot <= stop:
                        late.add(slot)
                        slot += every
                late.update(self._unseen_slots(rule, state.last))
        previous, reason = state.last, "resume" if state.paused else "gap"
        if previous is None and rule.id in self._restored:
            previous = self._restored[rule.id]
            reason = "resume" if state.paused else "restart"
        behind = 0 if previous is None else max(0, (due - previous) // every)
        out: List[Detection] = []
        # A window that failed is tried again once per evaluation time, not on every
        # tick: a rule that cannot run costs what it cost before.
        again = state.failed != due
        if again and state.redo:
            late.update(state.redo)
            state.redo = set()
        for slot in sorted(late):
            out.extend(self._evaluate(rule, slot, now, stream))
            if rule.id in self.errors:
                state.redo.add(slot)                    # again at the next evaluation time
        if len(state.redo) > self.catch_up + 1:
            state.redo = set(sorted(state.redo)[-(self.catch_up + 1):])
        if state.redo and state.failed is None:
            state.failed = due
        if previous is None:
            fresh = [due]
        elif behind == 0:
            fresh = []
        elif behind <= self.catch_up + 1 and (state.last is not None or not stream):
            fresh = list(range(previous + every, due + 1, every))
        elif self.catch_up_seconds <= 0 or stream or self.mode == "scheduled":
            # No catch-up: the newest times only. A stream rule's buckets hold what was
            # counted, not what the windows it missed would have seen as they ended, and
            # one engine query per rule is all a start may cost.
            keep = 1 if state.last is None else self.catch_up + 1
            fresh = list(range(previous + every, due + 1, every))[-keep:]
            unfinished = state.failed is not None and rule.id in self.errors
            if again and (self.catch_up_seconds > 0 or self.state is not None or unfinished):
                # Also when the rule fell this far behind because its windows failed:
                # the ones that are left out now are said, never dropped in silence.
                self._note_missed(rule, previous, due, behind - len(fresh), now, reason, stream,
                                  self.errors[rule.id].get("error") if unfinished else None)
        else:
            out.extend(self._catch_up(rule, state, previous, due, now, reason))
            return out
        if not fresh:
            return out
        if not again:
            return out                  # this evaluation time was tried, and it failed
        done: Optional[int] = None
        for slot in fresh:
            out.extend(self._evaluate(rule, slot, now, stream))
            if rule.id in self.errors:
                break                   # not done: this window first, at the next time
            done = slot
        else:
            state.last = due
            state.failed = due if state.redo else None
            state.paused = False
            self._restored.pop(rule.id, None)
            self._finish_catch_up(rule.id, now)
            return out
        # A window failed, or its result was incomplete. The position of the rule stays
        # before it, so that the next evaluation time (and a restart) begins there.
        state.failed = due
        if done is not None:
            state.last = done
            self._restored.pop(rule.id, None)
        elif state.last is None:
            state.last = fresh[0] - every
            self._restored.pop(rule.id, None)
        return out

    # -- catching up -------------------------------------------------------------

    def _report(self, rule_id: str, report: Dict[str, Any]) -> None:
        self.caught_up[rule_id] = report
        if self.state is not None:
            try:
                self.state.save_catch_up(rule_id, report)
            except Exception:  # noqa: BLE001 - the report is extra
                pass

    def _note_missed(self, rule: Rule, previous: int, due: int, missed: int, now: float,
                     reason: str, stream: bool, error: Optional[str] = None) -> None:
        """Say in `caught_up` that windows were missed and not evaluated. `error` is
        why, when they were left out because the rule's evaluations kept failing."""
        if missed <= 0:
            return
        report = {
            "supported": not stream, "reason": reason, "pending": False, "at": iso(now),
            "missed_from": iso(previous), "missed_to": iso(due), "windows_missed": missed,
            "windows_evaluated": 0, "detections": 0, "alerts": 0,
            "note": STREAM_NOTE if stream else "Catch-up is turned off."}
        if error:
            report["error"] = error
        self._report(rule.id, report)

    def _finish_catch_up(self, rule_id: str, now: float) -> None:
        report = self._progress.pop(rule_id, None)
        if report is not None:
            report["pending"] = False
            report["finished_at"] = iso(now)
            self._report(rule_id, report)

    def _catch_up(self, rule: Rule, state: _RuleState, previous: int, due: int, now: float,
                  reason: str) -> List[Detection]:
        """Evaluate the windows a rule missed, oldest first, within the tick's budget."""
        window = (rule.within or rule.window) if rule.is_correlation else rule.window
        slots, step = catch_up_slots(previous, due, rule.every, window,
                                     now - self.catch_up_seconds, self.catch_up_windows)
        report = self._progress.get(rule.id)
        if report is None:
            covered = max(previous, slots[0] - window)
            report = self._progress[rule.id] = {
                "supported": True, "reason": reason, "pending": True, "at": iso(now),
                "missed_from": iso(previous), "missed_to": iso(due),
                "windows_missed": (due - previous) // rule.every, "windows_evaluated": 0,
                "step": format_span(step), "covered_from": iso(covered),
                "not_covered": None if covered <= previous
                else {"from": iso(previous), "to": iso(covered)},
                "detections": 0, "alerts": 0, "failures": 0,
            }
        report["missed_to"] = iso(due)
        out: List[Detection] = []
        for slot in slots:
            if self._deadline is not None and self._clock() > self._deadline:
                break                                   # the rest at the next tick
            found = self._evaluate(rule, slot, now, False, caught=slot != due)
            # What a window raised is kept, also when it failed half way or its result
            # was incomplete: the detection ids keep the next try from recording it twice.
            report["detections"] += len(found)
            report["alerts"] += sum(1 for detection in found if detection.get("alert_id"))
            out.extend(found)
            if rule.id in self.errors:
                report["failures"] += 1
                report["error"] = self.errors[rule.id].get("error")
                if report["failures"] < MAX_CATCH_UP_FAILURES:
                    break                               # the same window again next tick
                report["gave_up"] = True                # go on from now; the gap stays
                report["gave_up_at"] = iso(slot)
                state.last = due
                break
            report.pop("error", None)
            report["failures"] = 0
            report["windows_evaluated"] += 1
            state.last = slot
        if state.last == due:
            state.failed = None
            state.paused = False
            self._restored.pop(rule.id, None)
            self._finish_catch_up(rule.id, now)
        else:
            if state.last is not None:
                self._restored.pop(rule.id, None)
            self._report(rule.id, report)
        return out

    def _evaluate(self, rule: Rule, slot: int, now: float, stream: bool,
                  caught: bool = False) -> List[Detection]:
        """Evaluate one window of a rule and record what it raises. When the window
        could not be evaluated, or not all of it (the query failed, its result was cut
        short, a detection could not be recorded), `errors[rule.id]` says why and the
        caller does not count the window as done; otherwise the rule has no entry
        there. What was found is recorded either way."""
        plan = self.plans[rule.id]
        self._unread = None
        if rule.is_new_value:
            self.seen.settle(rule)      # what the window before this one found new stays
        try:
            if rule.is_correlation:
                mode, outcomes = "correlation", self._correlation(rule, slot)
            elif stream and self.matcher.covers(rule.id, slot - rule.window) \
                    and self._fed_all(rule, slot):
                mode, outcomes = "stream", self._stream(rule, plan, slot)
            else:
                mode, outcomes = "scheduled", self._scheduled(rule, slot)
            if rule.is_new_value and mode == "stream":
                outcomes = self._new_outcomes(rule, outcomes, slot)
        except Exception as err:  # noqa: BLE001 - one failing rule must not stop the others
            self.errors[rule.id] = {"error": "%s: %s" % (type(err).__name__, err),
                                    "time": iso(now)}
            if rule.is_new_value:
                # Nothing of this window was recorded: what it found new is new again
                # when the window is evaluated again.
                self.seen.take_back(rule)
            return []
        unread = self._unread
        part = self._in_part()
        self.errors.pop(rule.id, None)
        out = []
        for outcome in outcomes:
            try:
                detection = self._emit(rule, outcome, slot, now, mode, caught, part)
            except Exception as err:  # noqa: BLE001 - a store that refuses one record
                self.errors[rule.id] = {"error": "%s: %s" % (type(err).__name__, err),
                                        "time": iso(now)}
                if rule.is_new_value:
                    # A value counts as seen once its detection is recorded, not before.
                    self.seen.take_back(rule, outcome.key)
                continue
            if detection is not None:
                out.append(detection)
        if unread is not None and rule.id not in self.errors:
            # Not an empty window and not a whole one: said, and tried again.
            self.errors[rule.id] = {"error": unread, "time": iso(now)}
        self.last_run[rule.id] = {"time": iso(now), "slot": iso(slot), "mode": mode,
                                  "detections": len(out)}
        return out

    def _in_part(self) -> bool:
        """Whether the window that was just read was not read whole (`_unread`). What it
        raises says so: the count of such a detection is the count of a part."""
        return self._unread is not None

    # -- first-seen rules ----------------------------------------------------------

    def _new_rows(self, rule: Rule, rows: List[Dict[str, Any]], slot: int
                  ) -> List[Dict[str, Any]]:
        """The rows of a `new_value` rule whose combination is new. Every one is
        remembered. Before the first evaluation, and after a stretch the rule did not
        evaluate, what happened in between is read with one aggregation."""
        gap = self.seen.gap(rule, slot)
        if gap is not None and self._searches():
            rows_before, complete, _ = history(self._execute, rule, gap[0], gap[1],
                                               self._excepted(rule, gap[0]))
            self.seen.seed(rule, rows_before, complete, slot)
        new = self.seen.judge(rule, rows, slot)
        self.seen.covered(rule, slot)
        return new

    def _new_outcomes(self, rule: Rule, outcomes: List[Outcome], slot: int) -> List[Outcome]:
        rows = [outcome.records[0] for outcome in outcomes if outcome.records]
        new = dict((tuple(group_key(row, rule.group_by)), row)
                   for row in self._new_rows(rule, rows, slot))
        kept = []
        for outcome in outcomes:
            row = new.get(tuple(outcome.key))
            if row is not None:
                outcome.records = [row]
                kept.append(outcome)
        return kept

    def _searches(self) -> bool:
        return self.engine is not None

    def _excepted(self, rule: Rule, start: float) -> Any:
        """The rule's query with its exceptions taken out of the filter."""
        query = rule.parsed
        node = self.exceptions.filter_for(rule.id, query.filter, start)
        return query if node is query.filter else dataclasses.replace(query, filter=node)

    # -- the three ways to get outcomes ------------------------------------------

    def _stream(self, rule: Rule, plan: RulePlan, slot: int) -> List[Outcome]:
        merged = self.matcher.window(rule.id, slot - rule.window, slot) or {}
        if plan.stats is None:
            out = []
            for key in sorted(merged):
                group = merged[key]
                if rule.group_by and self.exceptions.row_excluded(
                        rule.id, dict(zip(rule.group_by, key)), slot) is not None:
                    continue
                out.append(Outcome(key, group.samples[:1], group.samples, False, group.n,
                                   indexes=group.indexes))
            return out
        stats = self._stats.get(rule.id)
        if stats is None:
            stats = self._stats[rule.id] = StatsPlan(plan.stats)
        if stats.by:
            shown = dict((key, group.shown) for key, group in merged.items())
            rows = [stats.row(shown[key], merged[key].partials) for key in stats.ordered(shown)]
        else:
            # Without `by` there is exactly one row, also when nothing matched.
            rows = [stats.row((), merged[()].partials if () in merged else stats.new())]
        # Only `where` stages follow `stats` in a stream rule; they keep rows as they are.
        rows = run_stages(rows, plan.post, None, slot).records()
        rows = [row for row in rows if self.exceptions.row_excluded(rule.id, row, slot) is None]
        out = []
        for key, found in sorted(group_records(rows, rule.group_by), key=lambda item: item[0]):
            samples: List[Dict[str, Any]] = []
            # The index of every event the rows were counted from, as the buckets kept
            # it. Not known for a row that no bucket stands for (a count of nothing)
            # and for a bucket that does not say it.
            read: Optional[Tuple[str, ...]] = ()
            for row in found:
                group = merged.get(stats.row_key(row))
                if group is not None:
                    samples.extend(group.samples)
                read = join_indexes(read, group.indexes or None if group is not None else None)
            samples.sort(key=sample_order)
            out.append(Outcome(key, found, samples[:MAX_SAMPLES], True, indexes=read))
        return out

    def _execute(self, query: Any, start: int, end: int, limit: int,
                 after: Any = None) -> Any:
        """Every search the evaluator makes: a scheduled run, the history of a
        first-seen rule, the sample events of a detection. `after` is the `cursor` of
        an earlier result of the same search: the events that follow it are read."""
        if self.engine is None:
            raise RuntimeError("a scheduled rule needs a search engine")
        on = {} if after is None else {"after": after}
        if self.run_query is not None:
            return self.run_query(query, self.engine, start, end, limit,
                                  max_scan=self.max_scan, lookups=self.lookups, now=end, **on)
        from trailgrep.query import execute
        return execute(query, self.engine, start, end, limit=limit, max_scan=self.max_scan,
                       lookups=self.lookups, now=end, **on)

    def _cut_short(self, rule: Rule, result: Any) -> Optional[str]:
        """Why the result of a rule's own query does not stand for its whole window, or
        None when it does. A search that stopped before it had read every matching
        event (`meta["partial"]`: the scan limit, a page the engine cut short) found
        "nothing" only among the events it read. Such a window is not evaluated: what
        it did find is raised, the rule gets an error and the window is tried again."""
        meta = getattr(result, "meta", None)
        if not isinstance(meta, dict) or not (meta.get("partial") or meta.get("unacknowledged")):
            return None
        notes = " ".join(str(note) for note in meta.get("notes") or () if note)
        return ("the search for this window stopped before it had read every matching "
                "event, so the window is not evaluated and is tried again%s"
                % (": " + notes if notes else "."))

    def _whole(self, rule: Rule, query: Any, start: int, slot: int,
               result: Any) -> Optional[List[Outcome]]:
        """The outcomes of a rule whose query returns events, when its window holds more
        matching events than one read returns (`meta["more"]`). None when the first
        read is the whole window, or a table, or was cut short and said so already.

        The events past the first read are as much the window as the ones in it. A
        group whose events all lie there would never be raised, and the window would
        still count as evaluated. So the read goes on from where it stopped
        (`Result.cursor`) until no hit is left. Of every group only the count and the
        newest events are kept: the memory is that of the groups, not of the window.

        Where the read cannot go on, `_unread` says why: the search gives no place to
        read on from (a query with stages, an engine without a tie-breaker, a search put
        together from several), a later read fails or is cut short, or more than
        `max_scan` events match. What was found is raised, the rule gets an error and
        the window is tried again, as for a search that the scan limit stopped.

        `max_scan` is the most events of one window that are read and evaluated, to the
        event: the last read asks for what is left of it, whatever the size of a read.
        A window that holds exactly that many is whole. Whether one goes on past the
        limit is not taken from "the last read was full" (`_beyond`).
        """
        meta = getattr(result, "meta", None)
        if result.is_table or self._unread is not None \
                or not isinstance(meta, dict) or not meta.get("more"):
            return None
        groups: Dict[Tuple[str, ...], List[Any]] = {}

        def fold(events: List[Dict[str, Any]]) -> None:
            for event in events:
                key = group_key(event, rule.group_by) if rule.group_by else ()
                entry = groups.get(key)
                if entry is None:
                    entry = groups[key] = [0, []]
                entry[0] += 1
                entry[1].append(event)
                if len(entry[1]) >= WHOLE_KEEP:
                    entry[1].sort(key=sample_order)
                    del entry[1][MAX_SAMPLES:]

        events = result.records()
        fold(events)
        read, why = len(events), None
        counted = _counted(meta, read)      # only a first read has the engine's count
        while meta.get("more"):
            cursor = getattr(result, "cursor", None)
            if cursor is None:
                why = "the search gives no place to read on from"
            elif read >= self.max_scan:
                # The limit is read. A read that returned all it was asked for says
                # "more" when it cannot tell, so its word does not decide this.
                why = self._beyond(rule, query, start, slot, cursor, counted)
                if why is None:
                    break                   # the window ends at the limit: it is whole
            else:
                # What is left of the limit, when that is less than one read: a limit
                # that the size of a read does not divide is not passed either.
                ask = max(1, min(self.max_events, self.max_scan - read))
                try:
                    result = self._execute(query, start, slot, ask, after=cursor)
                except Exception as err:  # noqa: BLE001 - said on the rule, tried again
                    why = "reading on failed with %s: %s" % (type(err).__name__, err)
                else:
                    meta = result.meta if isinstance(getattr(result, "meta", None), dict) else {}
                    events = [] if result.is_table else result.records()
                    if self._cut_short(rule, result) is not None:
                        why = "a later read stopped before it had read every matching event"
                    elif not events and meta.get("more"):
                        why = "a later read returned nothing and said that more match"
                    fold(events)
                    read += len(events)
            if why is not None:
                self._unread = (
                    "the window holds more matching events than one read returns (%d) and "
                    "the rest could not be read: %s. The window is not evaluated as a whole "
                    "and is tried again." % (self.max_events, why))
                break
        out = []
        for key in sorted(groups):
            count, kept = groups[key]
            kept.sort(key=sample_order)
            out.append(Outcome(key, kept[:MAX_SAMPLES], kept[:MAX_SAMPLES], False, count))
        return out

    def _beyond(self, rule: Rule, query: Any, start: int, slot: int, cursor: Any,
                counted: Optional[int]) -> Optional[str]:
        """Whether a window goes on past the `max_scan` events that were read of it: why
        it is not whole, or None when it ends there.

        A read that returned all it was asked for says "more" whenever it cannot tell,
        and a later read never can: only the first one has the engine's count. Taking
        its word left a window of exactly `max_scan` events open, with an error, at
        every evaluation time, and the windows after it waiting behind it. So: when the
        first read counted more matching events than the limit (`counted`), that is the
        answer and nothing more is read. Else `LOOK_AHEAD` event is asked for from where
        the read stopped. One that comes back shows that the window goes on; it is not
        evaluated."""
        over = "more than %d events match" % (self.max_scan,)
        if counted is not None and counted > self.max_scan:
            return over
        try:
            ahead = self._execute(query, start, slot, LOOK_AHEAD, after=cursor)
        except Exception as err:  # noqa: BLE001 - said on the rule, tried again
            return "reading on failed with %s: %s" % (type(err).__name__, err)
        meta = ahead.meta if isinstance(getattr(ahead, "meta", None), dict) else {}
        if self._cut_short(rule, ahead) is not None:
            return "a later read stopped before it had read every matching event"
        if ahead.is_table or ahead.records():
            return over
        if meta.get("more"):
            return "a later read returned nothing and said that more match"
        return None

    def _scheduled(self, rule: Rule, slot: int) -> List[Outcome]:
        start = slot - rule.window
        query = rule.parsed
        node = self.exceptions.filter_for(rule.id, query.filter, start)
        if node is not query.filter:
            query = dataclasses.replace(query, filter=node)
        result = self._execute(query, start, slot, self.max_events)
        self._unread = self._cut_short(rule, result)
        read = self._went_over(rule, result)
        if rule.is_new_value:
            # Judged first: the events are read only for a combination that is new.
            rows = [row for row in result.records()
                    if self.exceptions.row_excluded(rule.id, row, slot) is None]
            out = []
            for row in self._new_rows(rule, rows, slot):
                samples: List[Dict[str, Any]] = []
                if len(out) < NEW_VALUE_SAMPLED:
                    samples = self._execute(narrowed(query, rule, row), start, slot,
                                            MAX_SAMPLES).records()
                out.append(Outcome(tuple(group_key(row, rule.group_by)), [row],
                                   sorted(samples, key=sample_order)[:MAX_SAMPLES], True,
                                   indexes=read))
            return sorted(out, key=lambda outcome: outcome.key)

        def sample_events() -> List[Dict[str, Any]]:
            events_query = dataclasses.replace(query, stages=_leading_wheres(query.stages))
            return self._execute(events_query, start, slot, SAMPLE_FETCH).records()

        outcomes = self._whole(rule, query, start, slot, result)
        if outcomes is None:
            outcomes = query_outcomes(rule, result.records(), result.is_table,
                                      self.exceptions, slot, sample_events)
        for outcome in outcomes:
            outcome.indexes = read
        return outcomes

    def _went_over(self, rule: Rule, result: Any) -> Optional[Tuple[str, ...]]:
        """Every index the search of a rule read: the ones its result names
        (`meta["indexes"]`, those of the query itself) and the ones the queries inside
        the rule's query name (a subquery, a `let`), which no result lists. None when
        the result does not say which indexes it went over."""
        meta = getattr(result, "meta", None)
        read = meta.get("indexes") if isinstance(meta, dict) else None
        if not isinstance(read, (list, tuple)) or not read:
            return None
        names = [str(name) for name in read]
        inner = inner_indexes(rule)
        if inner:
            names.extend(name for name in self._resolved(inner) if name not in names)
        return tuple(names)

    # -- the indexes a rule names --------------------------------------------------

    def _index_names(self) -> Optional[List[str]]:
        """The names of the engine's indexes, asked once for a tick. None when there is
        no engine or it cannot be asked."""
        if self._listed is None:
            names: Optional[List[str]] = None
            if self.engine is not None:
                slot = self.system_admission.slot if self.system_admission \
                    else contextlib.nullcontext
                try:
                    with slot():
                        names = sorted(str(name) for name in self.engine.list_indexes())
                except Exception:  # noqa: BLE001 - then the patterns stand as written
                    names = None
            self._listed = (names,)
        return self._listed[0]

    def _resolved(self, patterns: Sequence[str]) -> List[str]:
        """The indexes that `patterns` stand for at this moment: a name as it is, the
        engine's ordinary indexes that a pattern with `*` matches (a built-in index is
        read only by a rule that names it, never through a pattern: `a*` does not read
        `_audit`, and an alert that named it would be kept from readers who do not hold
        `audit:read`). A pattern that matches no index, and every pattern when the
        engine cannot be asked, stays as it is written: a reader is then held to all
        that the pattern covers."""
        names = self._index_names()
        out: List[str] = []
        for pattern in patterns:
            found = [pattern]
            if names is not None and "*" in pattern:
                matched = [name for name in names if name not in self.builtin_indexes
                           and fnmatch.fnmatchcase(name, pattern)]
                found = matched or found
            for name in found:
                if name not in out:
                    out.append(name)
        return out

    def _named(self, rule: Rule) -> List[str]:
        """Every index `rule` names, for a detection whose read did not say where its
        events came from (`alerting.named_indexes`, resolved): a correlation rule names
        what its member rules name. Never fewer than the rule can read."""
        return self._resolved(named_indexes(rule, self.rules))

    def _correlation(self, rule: Rule, slot: int) -> List[Outcome]:
        within = rule.within or rule.window
        members = self.store.list_detections(rule_ids=list(dict.fromkeys(rule.members)),
                                             start=slot - within, end=slot,
                                             time_field="event_time")
        out = []
        for match in correlate(rule, members, slot):
            row = {rule.entity: match.entity}
            if self.exceptions.row_excluded(rule.id, row, slot) is not None:
                continue
            samples = [{"_time": member.get("event_time") or member.get("_time"),
                        "_type": "trailgrep:detection",
                        "detection_id": member.get("detection_id"),
                        "rule_id": member.get("rule_id"), "rule_name": member.get("rule_name"),
                        "severity": member.get("severity"), "title": member.get("title"),
                        "group": member.get("group")} for member in match.detections]
            samples.sort(key=sample_order)
            # The indexes of every member detection it is made of, as each of them says
            # it; when one does not, what the member rules name (`_emit`).
            out.append(Outcome((match.entity,), [row], samples, True, len(match.detections),
                               indexes=_origins(match.detections)))
        return out

    # -- recording ---------------------------------------------------------------

    def _fired_times(self, rule: Rule, key: str) -> List[float]:
        cache_key = (rule.id, rule.status, key)
        found = self._fired.get(cache_key)
        if found is None:
            if len(self._fired) >= MAX_FIRED_CACHE:
                self._fired.clear()
            found = self._fired[cache_key] = list(
                self.store.fired_times(rule.id, key, status=rule.status))
        return found

    def _recount(self, detection: Detection) -> None:
        """`detection` is recorded already: its window was evaluated before and this
        group fired then. When that evaluation read a part of the window only, the
        record holds the count of the part and says so (`partial`), and so does its
        alert. This evaluation writes what it counted: the whole window, and the mark
        goes; or a larger part, and it stays. A record that was made from a whole window
        stands as it is, and is not read a second time."""
        identity = detection["detection_id"]
        if identity in self._counted:
            return
        recount = getattr(self.store, "recount_detection", None)
        if callable(recount):
            recount(detection)
        if not detection.get("partial"):
            self._whole_now(identity)

    def _whole_now(self, identity: str) -> None:
        if len(self._counted) >= MAX_FIRED_CACHE:
            self._counted.clear()
        self._counted.add(identity)

    def _emit(self, rule: Rule, outcome: Outcome, slot: int, now: float,
              mode: str, caught: bool = False, part: bool = False) -> Optional[Detection]:
        window = (rule.within or rule.window) if rule.is_correlation else rule.window
        # Where the events came from is written here, once, for every way an outcome is
        # made: what the read said (`outcome.indexes`), and every index the rule names
        # when it said nothing. A detection never names the indexes of its samples alone.
        named = None if outcome.indexes else self._named(rule)
        detection = build_detection(rule, outcome.key, outcome.records, outcome.samples, slot,
                                    now, mode, outcome.is_table, outcome.count, window,
                                    indexes=outcome.indexes, named=named)
        if caught:
            detection["catch_up"] = True      # raised late, for a window that was missed
        if part:
            # Made from the part of its window that could be read. The record, the alert
            # and what the destinations get say so; the evaluation that reads the window
            # whole writes its count (`_recount`).
            detection["partial"] = True
        fired = self._fired_times(rule, detection["dedup_key"])
        detection["suppressed"] = any(moment != slot and abs(slot - moment) < rule.dedup
                                      for moment in fired)
        muted = None
        if self.mutes is not None:
            # By the newest event the detection was made from, so that a match from the
            # last minutes of a window is not raised by the first evaluation after it
            # and one from just before a window is not lost. `event_time` is the
            # evaluation time when the detection has no sample events.
            moment = epoch(detection.get("event_time"))
            muted = self.mutes.active(rule, slot if moment is None else moment)
        if muted is not None:
            detection["suppressed"] = True
            detection["muted"] = True
            detection["maintenance_window"] = muted.get("id")
        alert = None
        alerting = not detection["suppressed"] and rule.status == "active"
        # Looked up on the class: a store that wraps another one and hands on what it
        # does not define itself (the demo's recorder) must get its own two writes.
        together = getattr(type(self.store), "add_alerted", None) if alerting else None
        if callable(together):
            # The detection and its alert are recorded together or not at all. A
            # detection that was stored without its alert would pass for "this group
            # fired then" when the window is evaluated again, and the alert would
            # never be opened. The delivery is queued with them (`raise_alert`): a
            # process that is killed here leaves no alert that is never sent.
            if raise_alert(self.deliverer, self.store.add_alerted, detection,
                           rule.to_dict) is None:
                self._recount(detection)
                return None
        else:
            if not self.store.add_detection(detection):
                # This window was evaluated before and this group fired then.
                self._recount(detection)
                return None
            if alerting:
                alert = self.store.open_alert(detection)
        if not part:
            self._whole_now(detection["detection_id"])
        if not detection["suppressed"]:
            bisect.insort(fired, float(slot))
        if alert is not None:
            detection["alert_id"] = alert.get("id")
            if self.deliverer is not None:
                self.deliverer.submit(detection, rule.to_dict(), alert.get("id"))
        if self.on_detection is not None:
            try:
                self.on_detection(detection)
            except Exception as err:  # noqa: BLE001
                self.errors["_on_detection"] = {"error": "%s: %s" % (type(err).__name__, err),
                                                "time": iso(now)}
        return detection
