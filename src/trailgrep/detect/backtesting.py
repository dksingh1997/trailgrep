"""Backtest: what would this rule have raised over a past range?

    report = backtest(rule, engine, start, end)          # epoch seconds
    report["days"]         # [{"day": "2026-12-19", "alerts": 3, "suppressed": 12}, ...]
    report["detections"]   # the first ones it would have raised, with title and samples

The rule is evaluated at every time it would have been evaluated in the range, with the
same grouping, exceptions and dedup as the live evaluator (it is the live evaluator, on a
private in-memory store). Nothing is written: no detection, no alert, no delivery.

How the events are read depends on the rule. A first small read of the events that
match the rule's filter (`PEEK_ROWS`) settles most rules: it holds all of them, or it
says how many there are.

- **empty**. No event in the range matches the rule's filter: the rule is done after
  that one request.
- **replay** (most rules). The events matching the rule's filter are read once from the
  engine for the whole range, and every window is computed from them in memory. Only
  windows that hold an event are computed, unless the rule can fire on silence.
- **screened** (a rule of the shape `filter | stats ... by ... | where ...` whose
  filter matches more than `screen_above` events). The events are not read. A few
  `timechart` aggregations over the whole range, answered by the engine without
  reading events, say at which evaluation times and for which groups the rule can fire
  (`trailgrep.detect.screen`): a sliding window lies in two adjacent buckets as long as
  the window, so their sum bounds what it can count. The rule's own query is then run
  only there, narrowed to those groups. Where buckets that tile the window settle the
  condition and the group is inside the dedup period of an alert it already raised,
  the repeat is counted without a query. `values` and other columns that are not left
  to the engine are made from a capped read of the events of each group that becomes
  an alert, so whether the rule fires never depends on reading rows. Nothing that
  could fire is left out; `report["screen"]` says what the screen found.
- **query** (rules with a subquery, or a `let` that is not a lookup table). The rule's
  query is run through the engine once per evaluation. A long range would mean very
  many queries, so above `max_evaluations` the evaluations are spread more thinly and
  the report says so (`approximate`). A rule that only matches a field against lookup
  tables (`ip in lookuptable("bad_ips")`) is not one of these: a table is the same at
  every evaluation time, so its events are read once (or screened) like any other
  rule's, by searches that resolve the table. That is what makes a check of a month
  against today's indicators one read instead of 43,200 queries.
- **aggregate** (a rule that computes a table and cannot be screened, when its filter
  matches more events than one read returns). A count must not depend on how many rows
  a search hands back, so the events are not read at all: one histogram query finds the
  times that hold matching events, and the rule's own query is run through the engine
  for each window over them, where `stats` is answered by the engine's aggregation.
- **correlation**. The stored detections of the member rules are matched; pass `store`.

A rule whose query the engine cannot compute (it starts with `eval` or `where`, or its
filter is not answered exactly) is computed from events whatever the mode. When its
events fit one read it is replayed. When they do not, it is screened if that leaves
fewer events to read than one read holds; else the newest `max_events` events are read
and the rule is evaluated, exactly, on the windows that were read in full. The report is
then `partial` and `complete_from` says where those windows begin.

`step` evaluates every that many seconds (or a duration such as `15m`) instead of every
`every` of the rule. Each evaluation still looks back one whole `window`, so a step up
to the window sees every event, with fewer evaluations and, for a rule that counts,
possibly other counts than the live rule would see; the report is then marked
`approximate`. A step longer than the window leaves events between two evaluations
unseen, and the report says so.

**What it cost.** `queries` is the number of searches the backtest made,
`engine_queries` the requests those made to the search engine, `evaluations` how many
times the rule was evaluated (for a screened rule: how many times its own query ran).

**Partial results.** A search returns at most so many events (the server's
`query_max_limit`, by default 10,000, whatever `max_events` asks for), newest first, and
says in `meta["more"]` when matching events remain. A rule that computes a table is
then screened or switches to **aggregate** and is exact all the same. A rule that is
only a filter is evaluated over the events that were read, each of which is a match
whatever was left unread, and the report is `partial`: `events_read` is how many were
read, `events_matched` how many match when the engine could count them, and
`complete_from` the time of the oldest event read. `alerts` is then a lower bound
(`lower_bound`): the rule would have raised at least that many. The days not covered in
full are marked `partial`. A screened or aggregate backtest is partial only when it
needs more evaluations than `max_evaluations`; then the newest are run. A screened
backtest with many evaluations left does not look again at a group inside the dedup
period of its alert: every alert is counted, `suppressed` is a lower bound, and
`screen["suppressed_is_lower_bound"]` says so.

A rule in **query** mode is evaluated as the live rule is: a window that holds more
matching events than one read returns is read on to its end (`Evaluator._whole`) when
`run` takes the place to read on from (`after`). When it does not, or a later read
fails, is cut short or reaches the live rule's limit of events for one window, the
evaluation is made on what was read and counted: the report is `partial` and a warning
says how many evaluations could not read every matching event. It is no error of the
backtest. A search that reports nothing about further events (no `meta["more"]`) and
returns as many as `max_events` is asked once for one event more: that many is also
what a range with exactly `max_events` matching events returns, and such a range is
not partial. In **query** mode a search that reports nothing is read on for as long as
a read stops at what it was asked for and gives a place to read on from (`cursor`);
where it gives none, a read that came back full is asked once for one event more.

**Failed evaluations.** One evaluation can fail by itself: its search fails or times
out, the stored detections of a correlation rule cannot be read. The live evaluator
keeps such an error only until a later window is evaluated, and tries the window again
at the next evaluation time. A backtest evaluates every window once, so it keeps each
failure with its window (`_Replay.failed`) and goes on with the next one. The report is
then `partial` and `alerts` a lower bound: `evaluations_failed` says how many
evaluations failed, `failed_windows` lists them with their error (the first
`max_returned`), a warning names the first ones and the day of each is marked
`partial`. Where in the range an evaluation fails makes no difference. Only when not
one evaluation could be made is there no result: the backtest fails (`BacktestError`).
"""

from __future__ import annotations

import bisect
import dataclasses
import inspect
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from trailgrep.query import run_stages
from trailgrep.query.expr import compile_expr, truthy

from . import evaluator as live
from . import newvalue, screen, screenplan
from .alerting import dedup_key, epoch, group_key, inner_indexes, iso, sample_order
from .evaluator import (LOOK_AHEAD, SAMPLE_FETCH, Evaluator, Outcome, _leading_wheres,
                        query_outcomes)
from .packtables import waiting_for
from .rules import Rule, format_span, parse_span
from .store import DetectionStore
from .testing import needs_engine

__all__ = ["backtest", "BacktestError", "MAX_RANGE_SECONDS"]

MAX_RANGE_SECONDS = 366 * 86400      # a year: one read of the matching events, see `max_events`
MAX_EVENTS = 50000
MAX_EVALUATIONS = 1500
MAX_RETURNED = 100
#: The most events one search of a backtest reads.
MAX_SCAN = 2000000
#: Above this many matching events a rule that computes a table is not replayed from
#: the events (one search returns at most about this many): it is screened.
SCREEN_ABOVE = 10000
#: Events asked for by the first read of a backtest. Most rules match fewer in a range,
#: and that read is then all there is to do.
PEEK_ROWS = 1000
#: A screened rule that is left with more evaluations than this does not run the ones
#: that can only add a suppressed repeat (see `_Screened`).
EXACT_EVALUATIONS = 60
#: Events read, per group that becomes an alert, for the columns of the rule's `stats`
#: that are not left to the engine (`values`). They are also the alert's sample events.
VALUES_ROWS = 1000
#: Evaluations that failed and are named in the report's warning. `failed_windows` of
#: the report lists them all, up to `max_returned`.
NAMED_FAILURES = 3


def _takes_after(run: Callable[..., Any]) -> bool:
    """Whether `run` can read on from the cursor of an earlier result: it takes `after`
    (or any keyword). A `run` of the older shape, `run(query, start, end, limit)`, cannot,
    and one whose signature cannot be read is taken not to."""
    try:
        parameters = inspect.signature(run).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(parameter.name == "after" or parameter.kind is parameter.VAR_KEYWORD
               for parameter in parameters)


class _Counted(object):
    """`run`, counting the searches and the requests they made to the engine."""

    def __init__(self, run: Callable[..., Any]) -> None:
        self._run = run
        self.calls = 0
        self.engine_queries = 0
        #: Whether a window that holds more than one read returns can be read on.
        self.reads_on = _takes_after(run)

    def __call__(self, query: Any, low: float, high: float, limit: int,
                 after: Any = None) -> Any:
        self.calls += 1
        result = self._run(query, low, high, limit) if after is None \
            else self._run(query, low, high, limit, after=after)
        made = _meta(result).get("engine_queries")
        self.engine_queries += made if isinstance(made, int) and not isinstance(made, bool) \
            else 1
        return result


class BacktestError(ValueError):
    """A backtest that cannot be run as asked. `field` names what to change."""

    def __init__(self, message: str, field: Optional[str] = None):
        ValueError.__init__(self, message)
        self.message = message
        self.field = field


class _ReadThrough(DetectionStore):
    """Reads member detections from the real store; keeps what is raised in memory."""

    def __init__(self, real: Any, own_rule: str) -> None:
        DetectionStore.__init__(self)
        self._real = real
        self._own_rule = own_rule

    def list_detections(self, rule_id: Optional[str] = None,
                        rule_ids: Optional[Sequence[str]] = None, **options: Any) -> Any:
        wanted = [rule_id] if rule_id is not None else list(rule_ids or [])
        if self._real is None or self._own_rule in wanted:
            return DetectionStore.list_detections(self, rule_id=rule_id, rule_ids=rule_ids,
                                                  **options)
        return self._real.list_detections(rule_id=rule_id, rule_ids=rule_ids, **options)


class _Replay(Evaluator):
    """The evaluator, reading through `run` and, for replay, from events held in memory."""

    def __init__(self, rule: Rule, store: Any, run: Callable[..., Any], **options: Any) -> None:
        self._run_query = run
        self._events: Optional[List[Dict[str, Any]]] = None
        #: The indexes the read of the held events went over, when its result said so.
        self._read_from: Optional[Tuple[str, ...]] = None
        self._negated: List[float] = []
        self._tests: List[Any] = []
        self._asked = 0
        self._reading_on = False     # inside `_whole`: the reads past the first one
        self.queries = 0
        self.incomplete = 0          # evaluations whose own query was cut short
        self._incomplete_before = 0  # `incomplete` when the evaluation under way began
        #: (end of the window, error) of every evaluation that failed, in their order
        self.failed: List[Tuple[int, str]] = []
        # A window is read as the live rule reads it: so many events at a time, and at
        # most so many of one window (`MAX_RULE_EVENTS`, `MAX_RULE_SCAN`).
        options.setdefault("max_events", live.MAX_RULE_EVENTS)
        options.setdefault("max_scan", live.MAX_RULE_SCAN)
        Evaluator.__init__(self, [rule], store, None, mode="scheduled", catch_up=0, **options)

    def _evaluate(self, rule: Rule, slot: int, now: float, stream: bool,
                  caught: bool = False) -> List[Dict[str, Any]]:
        """One window, evaluated as the live rule evaluates it. The live evaluator
        keeps the error of a window that failed (`errors`) only until a later window is
        evaluated, and tries the window again at the next evaluation time. A backtest
        evaluates every window once: the error is kept here with its window, for the
        report, and the backtest goes on with the next evaluation time. What the window
        raised before it failed is kept as well."""
        self._incomplete_before = self.incomplete
        found = Evaluator._evaluate(self, rule, slot, now, stream, caught)
        failure = self.errors.pop(rule.id, None)
        if failure is not None:
            self.failed.append((int(slot), str(failure.get("error"))))
        return found

    def _in_part(self) -> bool:
        # An evaluation that could not read every matching event is counted
        # (`incomplete`) instead of being stopped: what it raises says that it was made
        # from a part of its window, as the live rule's detection does.
        return self.incomplete > self._incomplete_before

    def hold(self, rule: Rule, events: List[Dict[str, Any]], read_from: Any = None) -> None:
        """Switch to replay: `events` are every event matching the rule's filter.
        `read_from`: the indexes the read of them went over (`meta["indexes"]`), for a
        window whose events do not all say which index they are in."""
        events = sorted(events, key=sample_order)                    # newest first
        if isinstance(read_from, (list, tuple)) and read_from:
            self._read_from = tuple(str(name) for name in read_from)
        self._events = events
        self._negated = [-(epoch(event.get("_time")) or 0.0) for event in events]
        self._tests = [compile_expr(stage.expr) for stage in _leading_wheres(rule.parsed.stages)]

    def _execute(self, query: Any, start: int, end: int, limit: int,
                 after: Any = None) -> Any:
        self.queries += 1
        self._asked += 1
        result = self._run_query(query, start, end, limit) if after is None \
            else self._run_query(query, start, end, limit, after=after)
        if not isinstance(getattr(result, "meta", None), dict):
            result = _Read(result)   # the evaluator reads `meta` of every result
        if self._reading_on and "more" not in result.meta \
                and not getattr(result, "is_table", False):
            # A read that goes on and does not say whether events remain. They may
            # where it stopped at what it was asked for: it then gives a place to
            # read on from, or it came back full.
            result = _Read(result, getattr(result, "cursor", None) is not None
                           or len(result.records()) >= limit)
        if self._asked == 1 and _cut_short(result):
            self.incomplete += 1     # the rule's query; the read of samples comes after
        return result

    def _whole(self, rule: Rule, query: Any, start: int, slot: int,
               result: Any) -> Optional[List[Outcome]]:
        """A window that holds more matching events than one read returns is read on to
        its end, as the live rule reads it (`Evaluator._whole`), when `run` can read on.
        A backtest does not stop for a window it could not read to its end, and does
        not run it again: the evaluation is counted (`incomplete`: when its first read
        came back and said that more match, else here) and the report says so. The
        live rule's error for such a window is no failure of the backtest."""
        meta = _meta(result)
        if getattr(result, "is_table", False) or meta.get("partial"):
            return None              # a table; or cut short, and counted
        reads_on = getattr(self._run_query, "reads_on", False)
        counted = bool(meta.get("more"))            # by `_execute`, at its first read
        if "more" not in meta:
            # The search does not say whether events remain (see `_more_than`). Where it
            # stopped at what it was asked for and gives a place to read on from, it is
            # read on, to the end of the window. Where it cannot be, as many events as
            # were asked for are no answer: one more is asked for.
            read = len(result.records())
            if read and reads_on and getattr(result, "cursor", None) is not None:
                result = _Read(result, True)
            else:
                if read >= self.max_events and _more_than(self._run_query, query, start, slot,
                                                          read, self.max_events):
                    self.incomplete += 1
                return None
        elif not counted or not reads_on:
            return None              # whole; or evaluated on what was read, and counted
        self._reading_on = True
        try:
            outcomes = Evaluator._whole(self, rule, query, start, slot, result)
        finally:
            self._reading_on = False
        whole = outcomes is not None and self._unread is None
        self._unread = None
        if whole and counted:
            self.incomplete -= 1     # read to its end after all: it is whole
        elif not whole and not counted:
            self.incomplete += 1
        return outcomes

    def _cut_short(self, rule: Rule, result: Any) -> Optional[str]:
        # A backtest counts the evaluations that were cut short (`incomplete`) and says
        # so in its report; it does not stop for them or run them again. A read past
        # the first one is judged as the live rule judges it: one that was cut short
        # ends the reading on, and the evaluation stays counted.
        return Evaluator._cut_short(self, rule, result) if self._reading_on else None

    def _window(self, start: float, end: float) -> List[Dict[str, Any]]:
        low = bisect.bisect_right(self._negated, -float(end))
        high = bisect.bisect_right(self._negated, -float(start))
        return self._events[low:high]                                # type: ignore[index]

    def _scheduled(self, rule: Rule, slot: int) -> List[Outcome]:
        if self._events is None:
            self._asked = 0
            return Evaluator._scheduled(self, rule, slot)
        kept = self._window(slot - rule.window, slot)
        if self.exceptions.for_rule(rule.id):
            kept = [event for event in kept if self.exceptions.event_excluded(
                rule.id, event, epoch(event.get("_time"))) is None]
        result = run_stages(kept, rule.parsed.stages, self.lookups, slot)

        def sample_events() -> List[Dict[str, Any]]:
            return [event for event in kept
                    if all(truthy(test(event, None)) for test in self._tests)]

        # Every index a group was computed from, not the indexes of its samples: an
        # alert that is opened from this detection is shown only to a reader of them
        # all. Where the events of a group are known exactly (filters, one `stats`,
        # filters) they are that group's own; else every event of the window counts.
        outcomes = query_outcomes(rule, result.records(), result.is_table, self.exceptions,
                                  slot, sample_events, origin=self._came_from)
        whole = self._came_from(kept)
        inner = self._resolved(inner_indexes(rule))    # a subquery, a `let`
        for outcome in outcomes:
            found = whole if outcome.indexes is None else outcome.indexes
            if found is not None and inner:
                found = tuple(sorted(set(found).union(inner)))
            outcome.indexes = found
        return outcomes

    def _came_from(self, events: Sequence[Dict[str, Any]]) -> Optional[Tuple[str, ...]]:
        """Every index the held events of a window came from: the index of each of
        them. Where one does not say its index, or the window holds none (a rule that
        fires on silence), the indexes the read of the range went over; None when that
        is not known either, and the detection then names every index of its rule."""
        found = set()
        for event in events:
            name = event.get("_index")
            if not isinstance(name, str) or not name:
                return self._read_from
            found.add(name)
        return tuple(sorted(found)) if found else self._read_from


def _meta(result: Any) -> Dict[str, Any]:
    found = getattr(result, "meta", None)
    return found if isinstance(found, dict) else {}


class _Read(object):
    """A search result as the evaluator reads it, for one that has no `meta` or does
    not say in it whether events remain. `more`, when given, says it."""

    def __init__(self, result: Any, more: Optional[bool] = None) -> None:
        self._result = result
        self.is_table = bool(getattr(result, "is_table", False))
        self.cursor = getattr(result, "cursor", None)
        self.meta = dict(_meta(result))
        if more is not None:
            self.meta["more"] = bool(more)

    def records(self) -> List[Dict[str, Any]]:
        return self._result.records()


def _cut_short(result: Any) -> bool:
    """Whether a search left matching events unread: the scan limit stopped it, or it is
    a list of events and more match than were returned."""
    meta = _meta(result)
    return bool(meta.get("partial")) or (not getattr(result, "is_table", False)
                                         and bool(meta.get("more")))


def _busy_buckets(run: Callable[..., Any], rule: Rule, start: float, end: float,
                  span: int) -> Optional[List[float]]:
    """The start of every `span` seconds that hold at least one event matching the
    rule's filter, from one histogram query. None when that cannot be told."""
    try:
        from trailgrep.query import parse
        stage = parse("* | timechart span=%ds count()" % span).stages[0]
        result = run(dataclasses.replace(rule.parsed, stages=(stage,)),
                     int(start - rule.window), int(end), 1)
        if _meta(result).get("partial") or not getattr(result, "is_table", False):
            return None
        found = [epoch(row.get("_time")) for row in result.records() if row.get("count")]
        return [moment for moment in found if moment is not None]
    except Exception:  # noqa: BLE001 - evaluating every time is always right
        return None


def _busy(slots: List[int], buckets: Optional[List[float]], span: int, step: int,
          window: float) -> List[int]:
    """The evaluation times among `slots` (multiples of `step`) whose window holds one
    of the `buckets` (each `span` seconds long). Without buckets: all of them."""
    if buckets is None:
        return slots
    wanted: set = set()
    for moment in buckets:
        slot = (int(moment) // step + 1) * step
        while slot - window < moment + span:
            wanted.add(slot)
            slot += step
    return [slot for slot in slots if slot in wanted]


def _slots(start: float, end: float, step: int) -> List[int]:
    """Evaluation times `d` with `start < d <= end`, multiples of `step`."""
    first = (int(start) // step + 1) * step
    return list(range(first, int(end) + 1, step))


def _day(seconds: float) -> str:
    return datetime.fromtimestamp(float(seconds), timezone.utc).strftime("%Y-%m-%d")


def _fires_on_silence(rule: Rule, lookups: Any, moment: float) -> bool:
    try:
        return bool(run_stages([], rule.parsed.stages, lookups, moment).records())
    except Exception:  # noqa: BLE001 - then every window is computed, which is always right
        return True


def _step_seconds(step: Any) -> int:
    """`step` as whole seconds: a number, or a duration such as `15m`."""
    seconds: Optional[float] = None
    if isinstance(step, str):
        seconds = parse_span(step)
    elif isinstance(step, (int, float)) and not isinstance(step, bool):
        seconds = float(step)
    if seconds is None or seconds < 1 or seconds != int(seconds):
        raise BacktestError("`step` must be a duration such as 5m or 1h, or a whole number "
                            "of seconds above zero.", "step")
    return int(seconds)


class _Screened(_Replay):
    """The evaluator for a rule whose plan (`trailgrep.detect.screenplan`) says where it
    can fire. At an evaluation time it

    - counts the groups the buckets settled, when they fall inside the dedup period of
      an earlier alert of the group: such a detection is suppressed and never shown, so
      nothing more is asked about it;
    - runs the rule's own query for the others, narrowed to those groups. When the
      rule's `stats` has columns that are not left to the engine (`values`), the engine
      computes the ones the condition reads, and the others are made from a capped read
      of the events of each group that becomes an alert.

    A group that the buckets did not settle, at a time inside the dedup period of an
    alert of that group, can only add a suppressed repeat: whether the rule fires then
    changes no alert. With few evaluations to run (`EXACT_EVALUATIONS`) they are run all
    the same, so that the count of repeats is exact. With more they are skipped and
    counted in `skipped`: the alerts are the same, the count of suppressed repeats is a
    lower bound.
    """

    def plan(self, plan: Any, shape: Any) -> None:
        self._plan = plan
        self._shape = shape
        # The other columns are read for one group at a time, so only where a group
        # can be named in the filter.
        self._split = screenplan.split_of(shape) \
            if plan.restrict or shape.group is None else None
        self.evaluated = 0           # times the rule's own query was run
        self.counted = 0             # detections taken from the buckets alone
        self.capped = 0              # alerts whose other columns are from a capped read
        self.skipped = 0             # (time, group) pairs not run: a repeat at most
        # Whether a group's alerts can be told before its row is computed: the row's
        # group is the value the screen grouped by.
        self._keyed = shape.exact_group and shape.intact
        self._all_repeats = len(plan.unknown) <= EXACT_EVALUATIONS or not self._keyed

    def _inside_dedup(self, rule: Rule, group: Optional[str], slot: int) -> bool:
        """Whether `group` raised an alert less than the dedup period before `slot`."""
        name = self._shape.group
        if name is None:
            row: Dict[str, Any] = {}
        elif group in self._plan.raw:
            row = {name: self._plan.raw[group]}
        else:
            return False
        fired = self._fired_times(rule, dedup_key(rule.id, group_key(row, rule.group_by)))
        return any(moment != slot and abs(slot - moment) < rule.dedup for moment in fired)

    def _narrowed(self, rule: Rule, start: int, wanted: Optional[Sequence[str]]) -> Any:
        query = rule.parsed
        node = self.exceptions.filter_for(rule.id, query.filter, start)
        if wanted is not None and self._shape.group is not None and self._plan.restrict \
                and len(wanted) <= screenplan.MAX_GROUPS:
            node = screen.group_filter(node, self._shape.group, wanted)
        return query if node is query.filter else dataclasses.replace(query, filter=node)

    def _kept(self, rows: List[Dict[str, Any]], wanted: Optional[Sequence[str]]
              ) -> List[Dict[str, Any]]:
        """The rows of the groups that were asked for. A narrowed query can return a row
        for another group (an event that holds several values in the group field), made
        from a part of its events only."""
        name = self._shape.group
        if wanted is None or name is None or not self._shape.intact:
            return rows
        keep = set(wanted)
        return [row for row in rows
                if row.get(name) is not None and screen.leaf_to_str(row[name]) in keep]

    def _split_rows(self, rule: Rule, query: Any, start: int, slot: int,
                    events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        engine_stats, row_stats = self._split
        shape = self._shape
        stages = (engine_stats,) + tuple(shape.wheres)
        self._asked = 0
        result = self._execute(dataclasses.replace(query, stages=stages), start, slot,
                               self.max_events)
        out = []
        by = tuple(shape.stats.by or ())
        for row in result.records():
            fired = self._fired_times(rule, dedup_key(rule.id, group_key(row, rule.group_by)))
            if any(moment != slot and abs(slot - moment) < rule.dedup for moment in fired):
                out.append(dict(row))   # suppressed and never shown: its other columns
                continue                # are not worth a read
            node = query.filter
            if shape.group is not None and row.get(shape.group) is not None:
                node = screen.group_filter(node, shape.group,
                                           [screen.leaf_to_str(row[shape.group])])
            read = self._execute(dataclasses.replace(query, filter=node, stages=()),
                                 start, slot, VALUES_ROWS)
            found = read.records()
            if _cut_short(read):
                self.capped += 1
            events.extend(found)
            others = run_stages(found, (row_stats,), self.lookups, slot).records()
            key = group_key(row, by)
            other = next((item for item in others if group_key(item, by) == key), {})
            merged = dict((name, row.get(name)) for name in by)
            for agg in shape.stats.aggs:
                merged[agg.alias] = row[agg.alias] if agg.alias in row else other.get(agg.alias)
            out.append(merged)
        return out

    def _scheduled(self, rule: Rule, slot: int) -> List[Outcome]:
        plan, shape = self._plan, self._shape
        rows: List[Dict[str, Any]] = []
        wanted = set(plan.unknown.get(slot) or ())
        if not self._all_repeats:
            for group in sorted(wanted, key=str):
                if (group is not None or shape.group is None) \
                        and self._inside_dedup(rule, group, slot):
                    wanted.discard(group)
                    self.skipped += 1
        for group, row in (plan.sure.get(slot) or {}).items():
            fired = self._fired_times(rule, dedup_key(rule.id, group_key(row, rule.group_by)))
            if any(moment != slot and abs(slot - moment) < rule.dedup for moment in fired):
                rows.append(row)        # raised again inside the dedup period: counted
                self.counted += 1
            else:
                wanted.add(group)       # this one becomes an alert: evaluate it in full
        events: List[Dict[str, Any]] = []
        asked: Optional[List[str]] = None
        query = None
        start = slot - rule.window
        if wanted:
            asked = None if None in wanted else sorted(wanted)
            query = self._narrowed(rule, start, asked)
            self.evaluated += 1
            if self._split is not None:
                found = self._split_rows(rule, query, start, slot, events)
            else:
                self._asked = 0
                found = self._execute(query, start, slot, self.max_events).records()
            rows.extend(self._kept(found, asked))

        def sample_events() -> List[Dict[str, Any]]:
            if query is None or events:
                return events
            wheres = dataclasses.replace(query, stages=_leading_wheres(query.stages))
            return self._execute(wheres, start, slot, SAMPLE_FETCH).records()

        outcomes = query_outcomes(rule, rows, True, self.exceptions, slot, sample_events)
        for outcome in outcomes:
            outcome.indexes = tuple(plan.indexes)
        return outcomes


def _tables_only(parsed: Any) -> bool:
    """Whether all that the executor has to resolve in this query is lookup tables in
    its filter (`let bad = lookuptable("bad_ips"); ... ip in $bad`). A table is the same
    at every evaluation time, so the filter is too: the matching events can be read
    once, by a search that resolves the tables, and the stages computed from them, as
    for any other rule. (A subquery is evaluated over each window: it cannot.)"""
    from trailgrep.query import ast

    from .testing import _ENGINE_NODES, walk
    if any(not isinstance(let.value, ast.LookupTable) for let in parsed.lets or ()):
        return False
    if any(isinstance(node, _ENGINE_NODES) for stage in parsed.stages for node in walk(stage)):
        return False
    return not any(isinstance(node, (ast.Subquery, ast.ToScalar, ast.Var))
                   for node in walk(parsed.filter))


def _reads_events(rule: Rule) -> bool:
    """Whether the rule's query is computed from the events of its window, not by the
    engine: its first stage is not an aggregation the engine has a plan for."""
    stages = rule.parsed.stages
    if not stages:
        return False
    try:
        from trailgrep.query import plan_pushdown
        found = plan_pushdown(stages[0])
    except Exception:  # noqa: BLE001
        found = None
    return found is None


def _peek(run: Callable[..., Any], rule: Rule, start: float, end: float, most: int
          ) -> Tuple[Any, Optional[int]]:
    """A first, small read of the events that match the rule's filter:
    `(result, matching)`.

    `result` is the search result when no larger read is needed: it holds every
    matching event (most rules match few), or it already asked for `most`, the most a
    backtest reads. Else None. `matching` is how many events match in all, or None when
    the search cannot say (the engine does not answer the filter exactly, or `run`
    reports no count)."""
    rows = min(PEEK_ROWS, int(most))
    try:
        result = run(dataclasses.replace(rule.parsed, stages=()), int(start - rule.window),
                     int(end), rows)
    except Exception:  # noqa: BLE001 - then the events are read as before, and that says why
        return None, None
    meta = _meta(result)
    if "more" not in meta:
        return (result if rows >= int(most) else None), None    # a `run` that does not report
    if not meta["more"] and not meta.get("partial"):
        return result, len(result.records())
    if rows >= int(most):
        matched = meta.get("matched")
        exact = meta.get("exact") and not meta.get("partial") and isinstance(matched, int) \
            and not isinstance(matched, bool)
        return result, matched if exact else None
    matched = meta.get("matched")
    if meta.get("exact") and not meta.get("partial") and isinstance(matched, int) \
            and not isinstance(matched, bool):
        return None, matched
    return None, None


def _more_than(run: Callable[..., Any], query: Any, start: float, end: float, read: int,
               most: int) -> bool:
    """For a `run` that does not say whether events remain: whether more than `most`
    match, given that a read of `most` returned `read`. Fewer than were asked for is
    all there is. As many as were asked for is no answer: that is what a range with
    exactly `most` matching events returns too, and it was reported as partial, with a
    lower bound for a count that was exact. So one more event is asked for."""
    if read < most:
        return False
    try:
        return len(run(query, int(start), int(end), int(most) + LOOK_AHEAD).records()) > most
    except Exception:  # noqa: BLE001 - then it cannot be told: say the careful thing
        return True


def backtest(rule: Rule, engine: Any, start: float, end: float, *, store: Any = None,
             exceptions: Any = None, lookups: Any = None,
             run: Optional[Callable[..., Any]] = None, max_events: int = MAX_EVENTS,
             max_evaluations: int = MAX_EVALUATIONS, max_returned: int = MAX_RETURNED,
             max_scan: int = MAX_SCAN, step: Any = None,
             on_raised: Optional[Callable[[List[Dict[str, Any]]], None]] = None,
             screen_above: Optional[int] = SCREEN_ABOVE) -> Dict[str, Any]:
    """Evaluate `rule` over `[start, end]` (epoch seconds) and report what it would have
    raised. See the module text.

    engine: the search engine. Not needed when `run` is given or for a correlation rule.
    store: a `DetectionStore`, read only, for correlation rules.
    run: `run(query, start, end, limit) -> Result`, to search as a particular caller.
        One that also takes `after=None`, the `cursor` of an earlier result of the
        same search, lets a rule that is run through the engine read a window on
        that holds more matching events than one read returns; without it such an
        evaluation is counted in the report and not read on.
    step: evaluate this often instead of every `every` of the rule (seconds or a
        duration). None keeps the rule's own schedule.
    on_raised: called once with every detection the rule raised, suppressed ones too
        and without the cap of `max_returned`. A check of many rules keeps them, in
        memory, for the correlation rules it also runs.
    screen_above: a rule that computes a table and whose filter matches more events
        than this is screened instead of replayed (see **screened** in the module
        text). None never screens.
    """
    start, end = float(start), float(end)
    if not end > start:
        raise BacktestError("`end` must be after `start`.", "end")
    if end - start > MAX_RANGE_SECONDS:
        raise BacktestError("A backtest covers at most %d days." % (MAX_RANGE_SECONDS // 86400),
                            "start")
    if rule.status == "paused":
        rule = dataclasses.replace(rule, status="staging")
    if run is None:
        def run(query: Any, low: float, high: float, limit: int, after: Any = None) -> Any:
            from trailgrep.query import execute
            if engine is None:
                raise BacktestError("A backtest needs a search engine.")
            on = {} if after is None else {"after": after}
            return execute(query, engine, low, high, limit=limit, max_scan=max_scan,
                           lookups=lookups, now=high, **on)

    run = _Counted(run)
    warnings: List[str] = []
    waiting = None if rule.is_correlation else waiting_for(rule, lookups)
    if waiting is not None:
        # The live rule is not evaluated while a table it reads is missing or empty;
        # neither is this one. It says so, instead of failing or matching everything.
        return {
            "rule_id": rule.id, "mode": "waiting", "start": iso(start), "end": iso(end),
            "window": format_span(rule.window), "every": format_span(rule.every),
            "step": format_span(rule.every), "dedup": format_span(rule.dedup),
            "evaluations": 0, "evaluations_failed": 0, "failed_windows": [],
            "queries": 0, "engine_queries": 0, "screen": None,
            "new_value": None,
            "events_read": None, "events_matched": None,
            "partial": False, "lower_bound": False, "complete_from": None, "alerts": 0,
            "suppressed": 0, "first_at": None, "last_at": None, "days": [], "groups": [],
            "group_count": 0, "detections": [], "truncated": False, "approximate": False,
            "warnings": [waiting["note"]], "waiting": waiting,
        }
    events_read: Optional[int] = None
    events_matched: Optional[int] = None
    complete_from: Optional[float] = None
    covered_from: Optional[float] = None
    partial = False
    own_every = rule.every
    approximate = False
    if step is not None and _step_seconds(step) != rule.every:
        step = _step_seconds(step)
        approximate = True
        warnings.append("Evaluated every %s, as asked, instead of every %s; counts can differ "
                        "from what the rule would raise."
                        % (format_span(step), format_span(own_every)))
        span = (rule.within or rule.window) if rule.is_correlation else rule.window
        if step > span:
            warnings.append("The step is longer than the rule's window of %s, so events "
                            "between two evaluations were not seen." % format_span(span))
        rule = dataclasses.replace(rule, every=step)
    step = rule.every
    slots = _slots(start, end, step)
    if rule.is_correlation:
        if store is None:
            raise BacktestError("A correlation rule is backtested over stored detections; "
                                "there is no detection store here.")
        mode = "correlation"
        evaluator = _Replay(rule, _ReadThrough(store, rule.id), run, exceptions=exceptions,
                            lookups=lookups)
    elif rule.is_new_value:
        # What was first seen in the range, from one aggregation over the baseline and
        # the range; no window is evaluated and no event read (see `newvalue.backtest`).
        mode = "new_value"
        evaluator = _Replay(rule, DetectionStore(), run, exceptions=exceptions, lookups=lookups)
        try:
            first_seen, facts = newvalue.backtest(rule, run, start, end, step,
                                                  exceptions=evaluator.exceptions,
                                                  max_samples=max_returned)
        except BacktestError:
            raise
        except Exception as err:  # noqa: BLE001 - said as any rule that cannot be evaluated
            raise BacktestError("The rule could not be evaluated: %s: %s"
                                % (type(err).__name__, err))
        slots = []
        if facts["partial"]:
            partial = True
            warnings.append(
                "The baseline and the range hold more combinations of %s than the engine "
                "lists in %d aggregations, so some are missing: a combination can be "
                "missing from the alerts, or be counted as new when it was seen before. "
                "Shorten the range, or narrow the rule's filter."
                % (", ".join(rule.group_by), newvalue.HISTORY_QUERIES))
        warnings.append(
            "%d combination(s) of %s were seen between %s and the end of the range, %d of "
            "them for the first time inside the range; %d of those had less than %s of "
            "history before them and raised nothing. A value that came back after more "
            "than %s of silence inside the range is not counted again."
            % (facts["combinations"], ", ".join(rule.group_by), facts["history_from"],
               facts["candidates"], facts["still_learning"], format_span(rule.learning),
               format_span(rule.baseline)))
    elif needs_engine(rule.parsed) and not _tables_only(rule.parsed):
        mode = "query"
        if len(slots) > max_evaluations:
            wider = -(-len(slots) // max_evaluations) * step
            if wider > rule.window:
                raise BacktestError(
                    "This rule is run through the engine once per evaluation, and this range "
                    "needs %d of them (the limit is %d). Shorten the range to about %s."
                    % (len(slots), max_evaluations,
                       format_span(max(step, max_evaluations * rule.window))), "start")
            step, approximate = wider, True
            slots = _slots(start, end, step)
            warnings.append("Evaluated every %s instead of every %s to keep the number of "
                            "queries down; counts are approximate."
                            % (format_span(step), format_span(rule.every)))
            rule = dataclasses.replace(rule, every=step)
        evaluator = _Replay(rule, DetectionStore(), run, exceptions=exceptions, lookups=lookups)
    else:
        mode = "replay"
        evaluator = _Replay(rule, DetectionStore(), run, exceptions=exceptions, lookups=lookups)
        silent = _fires_on_silence(rule, lookups, end)
        # A first small read. Often it holds every matching event. When it does not,
        # it says how many there are: none and the rule is done; many, for a rule that
        # computes a table, and the events are not read at all.
        peeked, matching = (None, None) if silent \
            else _peek(run, rule, start, end, max_events)
        shape = screen.shape_of(rule) if matching and screen_above is not None \
            and matching > screen_above else None
        # A rule whose own query the engine cannot compute reads the events of every
        # window it is evaluated on. Reading them all once is then the cheaper way, as
        # long as one read holds them.
        reads = shape is not None and screenplan.reads_events(shape)
        if reads and matching <= max_events:
            shape = None
        bounded = False
        if matching == 0:
            mode, slots, events_read, events_matched = "empty", [], 0, 0
            warnings.append("No event in this range matches the rule's filter, so there "
                            "was nothing to evaluate.")
        elif shape is not None:
            try:
                plan = screenplan.build(
                    run, rule, shape, int(start - rule.window), int(end), slots, step,
                    fine=not evaluator.exceptions.for_rule(rule.id),
                    max_evaluations=max_evaluations)
            except Exception:  # noqa: BLE001 - reading the events is always right
                plan = None
            if plan is not None and reads and plan.rows > max_events:
                # Evaluating where it can fire would read more events than one read of
                # the newest: read those, and say how far back they reach.
                plan, bounded = None, True
            if plan is not None:
                mode, events_read, events_matched = "screened", 0, matching
                evaluator = _Screened(rule, DetectionStore(), run, exceptions=exceptions,
                                      lookups=lookups)
                evaluator.plan(plan, shape)
                slots = plan.slots
                if plan.cut_from is not None:
                    partial = True
                    complete_from = covered_from = float(plan.cut_from - rule.window)
                    warnings.append(
                        "The rule can fire at more evaluation times than the limit of %d "
                        "that are run through the engine, so only the newest were run, "
                        "back to %s. The number of alerts is a lower bound. Shorten the "
                        "range to cover the rest." % (max_evaluations, iso(complete_from)))
        if mode == "replay":
            query = dataclasses.replace(rule.parsed, stages=())
            result = peeked if peeked is not None \
                else run(query, int(start - rule.window), int(end), int(max_events))
            found = result.records()
            events_read = len(found)
            meta = _meta(result)
            # The search says whether events remain. It may return fewer than `max_events`
            # and still have more (the server caps what one query returns), so the number
            # read says nothing; it is only the fallback for a `run` that does not say.
            partial = bool(meta["more"]) or bool(meta.get("partial")) if "more" in meta \
                else _more_than(run, query, start - rule.window, end, events_read, max_events)
            if partial:
                if meta.get("exact") and isinstance(meta.get("matched"), int) \
                        and not isinstance(meta.get("matched"), bool) \
                        and meta["matched"] > events_read and not meta.get("partial"):
                    events_matched = meta["matched"]
                times = [moment for moment in (epoch(event.get("_time")) for event in found)
                         if moment is not None]
                complete_from = min(times) if times else end
            stages = rule.parsed.stages
            each_alone = all(isinstance(stage, screen._ROWWISE) for stage in stages)
            if partial and not each_alone and (bounded or matching is None
                                               or _reads_events(rule)):
                # A rule that computes a table, from events: the engine cannot compute
                # its windows. What it counts must not be capped by how many rows a
                # search returns, so it is evaluated only where every event was read:
                # the windows that begin after the oldest event read.
                covered_from = complete_from
                slots = [slot for slot in slots if slot - rule.window > complete_from]
                warnings.append(
                    "The rule's filter matches more events in this range than were read: "
                    "the newest %d%s, back to %s. The engine cannot compute this rule's "
                    "query, so it was evaluated only on the windows whose events were all "
                    "read; earlier ones were not evaluated. The number of alerts is a "
                    "lower bound. Shorten the range to cover the rest, or narrow the "
                    "rule's filter."
                    % (events_read, " of %d" % events_matched if events_matched else "",
                       iso(complete_from)))
            elif partial and not each_alone:
                # A rule that computes a table. What it counts must not be capped by how
                # many rows a search returns, so nothing is computed from the rows read:
                # the engine computes each window (see **aggregate** in the module text).
                mode, partial, complete_from, found = "aggregate", False, None, []
                span = step
                buckets = None if _fires_on_silence(rule, lookups, end) \
                    else _busy_buckets(run, rule, start, end, span)
                slots = _busy(slots, buckets, span, step, rule.window)
                if len(slots) > max_evaluations:
                    # Up to one evaluation per window still sees every event: the smallest
                    # step, in multiples of the rule's own, that fits the limit.
                    for wider in range(2 * span, int(rule.window) + 1, span):
                        step = wider
                        slots = _busy(_slots(start, end, step), buckets, span, step, rule.window)
                        if len(slots) <= max_evaluations:
                            break
                    if step != span:
                        approximate = True
                        warnings.append("Evaluated every %s instead of every %s to keep the "
                                        "number of queries down; counts are approximate."
                                        % (format_span(step), format_span(span)))
                        rule = dataclasses.replace(rule, every=step)
                if len(slots) > max_evaluations:
                    slots = slots[-max_evaluations:]
                    partial = True
                    complete_from = covered_from = float(slots[0] - rule.window)
                    warnings.append(
                        "This range needs more evaluations than the limit of %d, so only the "
                        "newest were run, back to %s. The number of alerts is a lower bound. "
                        "Shorten the range to cover the rest."
                        % (max_evaluations, iso(complete_from)))
                warnings.append(
                    "The rule's filter matches %s events in this range, more than one read "
                    "returns, so each window was computed by the engine instead of from the "
                    "events." % (events_matched if events_matched else "more than %d" % events_read))
                evaluator = _Replay(rule, DetectionStore(), run, exceptions=exceptions,
                                    lookups=lookups)
            elif partial:
                covered_from = complete_from
                warnings.append(
                    "The rule's filter matches more events in this range than were read: the "
                    "newest %d%s, back to %s. Earlier events were not read, so the number of "
                    "alerts is a lower bound: the rule would have raised at least that many. "
                    "Shorten the range to cover the rest."
                    % (events_read, " of %d" % events_matched if events_matched else "",
                       iso(complete_from)))
            if mode == "replay":
                evaluator.hold(rule, found, meta.get("indexes"))
            if mode == "replay" and not _fires_on_silence(rule, lookups, end):
                wanted = set()
                for event in found:
                    moment = epoch(event.get("_time"))
                    if moment is None:
                        continue
                    first = (int(moment) // step + 1) * step
                    last = int((moment + rule.window) // step) * step
                    wanted.update(range(first, last + 1, step))
                slots = [slot for slot in slots if slot in wanted]

    raised: List[Dict[str, Any]] = list(first_seen) if mode == "new_value" else []
    for slot in slots:
        raised.extend(evaluator.tick(float(slot)))
    failed = evaluator.failed
    if failed and len(failed) >= len(slots):
        # Not one evaluation could be made: there is no result to mark.
        raise BacktestError("The rule could not be evaluated: %s" % failed[-1][1])
    if on_raised is not None:
        on_raised(raised)
    if mode == "screened":
        found_at = evaluator._plan.view()
        warnings.append(
            "The rule's filter matches %d events in this range. They were not read: "
            "aggregations over the whole range showed that the rule can fire at %d "
            "evaluation time(s); %d repeat(s) inside a dedup period were counted from "
            "them, and the rule's own query was run %d time(s)."
            % (events_matched, found_at["candidate_times"], evaluator.counted,
               evaluator.evaluated))
        if evaluator.skipped:
            warnings.append(
                "%d time(s) a group that had raised an alert less than %s before (the "
                "rule's dedup) was not looked at again: it could only have added a "
                "suppressed repeat. Every alert is counted; the number of suppressed "
                "repeats is a lower bound." % (evaluator.skipped, format_span(rule.dedup)))
        if evaluator.capped:
            warnings.append(
                "For %d alert(s) the columns that are not left to the engine (such as "
                "`values`) were made from the newest %d events of the group; the group "
                "has more in that window." % (evaluator.capped, VALUES_ROWS))
    if evaluator.incomplete:
        partial = True
        warnings.append("%d of %d evaluations could not read every matching event (a limit "
                        "of the search was reached), so alerts may be missing. Shorten the "
                        "rule's window or narrow its filter."
                        % (evaluator.incomplete, len(slots)))
    evaluations = evaluator.evaluated if mode == "screened" \
        else (facts["candidates"] if mode == "new_value" else len(slots))
    if failed:
        # An evaluation that failed is a hole in the range: what its window would have
        # raised is not in the result. It is said, never left out in silence.
        partial = True
        several = len(failed) > 1
        more = len(failed) - NAMED_FAILURES
        warnings.append(
            "%d of %d evaluations failed, so alerts may be missing: the window%s ending at "
            "%s%s (%s%s). The number of alerts is a lower bound. Run the backtest again to "
            "cover %s."
            % (len(failed), max(evaluations, len(failed)), "s" if several else "",
               ", ".join(iso(slot) for slot, _ in failed[:NAMED_FAILURES]),
               " and %d more" % more if more > 0 else "",
               "the first: " if several else "", failed[0][1],
               "them" if several else "it"))

    days: Dict[str, Dict[str, Any]] = {}
    moment = start
    while moment < end:
        days.setdefault(_day(moment), {"day": _day(moment), "alerts": 0, "suppressed": 0})
        moment += 86400
    days.setdefault(_day(end), {"day": _day(end), "alerts": 0, "suppressed": 0})
    if covered_from is not None:
        # The days that are not covered in full: up to the day of the oldest event
        # read or, for a table rule, of the first window computed from all its events.
        last_partial = _day(min(end, covered_from))
        for name, entry in days.items():
            if name <= last_partial:
                entry["partial"] = True
    for slot, _ in failed:
        # What a window raises is counted on the day it ends.
        days.setdefault(_day(slot), {"day": _day(slot), "alerts": 0,
                                     "suppressed": 0})["partial"] = True
    span = (rule.within or rule.window) if rule.is_correlation else rule.window
    groups: Dict[Tuple[Tuple[str, str], ...], Dict[str, Any]] = {}
    alerts = suppressed = 0
    for detection in raised:
        day = days.setdefault(_day(epoch(detection["window_end"]) or end),
                              {"day": _day(epoch(detection["window_end"]) or end),
                               "alerts": 0, "suppressed": 0})
        key = tuple(sorted((detection.get("group") or {}).items()))
        entry = groups.setdefault(key, {"group": dict(detection.get("group") or {}),
                                        "alerts": 0, "suppressed": 0})
        if detection.get("suppressed"):
            suppressed += 1
            day["suppressed"] += 1
            entry["suppressed"] += 1
        else:
            alerts += 1
            day["alerts"] += 1
            entry["alerts"] += 1
    shown = [dict(detection) for detection in raised if not detection.get("suppressed")]
    for detection in shown:
        detection.pop("alert_id", None)          # no alert was opened
    happened = [moment for moment in (epoch(detection.get("event_time")) for detection in shown)
                if moment is not None]
    return {
        "rule_id": rule.id,
        "mode": mode,
        "start": iso(start),
        "end": iso(end),
        "window": format_span(rule.window),
        "every": format_span(own_every),
        "step": format_span(rule.every),
        "dedup": format_span(rule.dedup),
        "evaluations": evaluations,
        "evaluations_failed": len(failed),
        "failed_windows": [{"window_start": iso(slot - span), "window_end": iso(slot),
                            "error": error} for slot, error in failed[:max_returned]],
        "new_value": dict(facts, baseline=format_span(rule.baseline),
                          learning=format_span(rule.learning)) if mode == "new_value" else None,
        "queries": run.calls,
        "engine_queries": run.engine_queries,
        "screen": dict(evaluator._plan.view(), counted_from_buckets=evaluator.counted,
                       repeats_not_run=evaluator.skipped,
                       suppressed_is_lower_bound=bool(evaluator.skipped))
        if mode == "screened" else None,
        "events_read": events_read,
        "events_matched": events_matched,
        "partial": partial,
        "lower_bound": partial,
        "complete_from": iso(complete_from) if complete_from is not None else None,
        "alerts": alerts,
        "suppressed": suppressed,
        "first_at": iso(min(happened)) if happened else None,
        "last_at": iso(max(happened)) if happened else None,
        "days": [days[name] for name in sorted(days)],
        "groups": sorted(groups.values(),
                         key=lambda item: (-item["alerts"], -item["suppressed"],
                                           sorted(item["group"].items())))[:50],
        "group_count": len(groups),
        "detections": shown[:max_returned],
        "truncated": len(shown) > max_returned,
        "approximate": approximate,
        "warnings": warnings,
    }
