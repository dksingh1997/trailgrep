"""Run the screen of `trailgrep.detect.screen` through a search and make a plan from it.

    plan = build(run, rule, shape, low, high, slots, step)

`run(query, start, end, limit)` searches as the caller does (see `backtesting`). The
plan says, for every evaluation time that can fire, which groups fire for sure (the
buckets settle the condition) and which have to be looked at with the rule's own query.
`build` returns None when the screen cannot be relied on (a query was not answered by
the engine's aggregation, a list of groups was cut): the caller then evaluates the old
way, which is always right.

Requests are sized before they are sent. A request never asks for more than
`MAX_BUCKETS` buckets, nor, as far as the distinct count of groups per bucket can tell,
for more than `MAX_CELLS` (bucket, group) cells: the engine refuses very large bucket
lists, and a refused aggregation would be answered by reading events instead.

A range that holds more is asked for in pieces, and every piece ends where a bucket
ends (`_pieces`, `_sized`). The first and the last second a backtest reads lie anywhere;
a cut that fell inside a bucket would bring that bucket back from both pieces, each
time with the events of its part. No bucket of a group comes back twice, then; should
one all the same, its rows are added, never one put in the place of the other
(`Buckets.add`), and what was added is a bound from above: enough for the coarse
passes, and left to the rule's own query by the fine pass. So a group is never counted
with a part of its events, which is how one that fires would be left out.
"""

from __future__ import annotations

import dataclasses
import os
from functools import reduce
from math import gcd
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from trailgrep.query import ast, plan_pushdown

from . import screen
from .screen import COUNT, GROUPS, Buckets, Shape

__all__ = ["Plan", "build", "split_of", "reads_events", "MAX_BUCKETS", "MAX_CELLS", "MAX_REQUESTS",
           "MAX_GROUPS", "SCREEN_BUCKETS_VARIABLE", "DEFAULT_SCREEN_BUCKETS",
           "MOST_SCREEN_BUCKETS"]

#: Buckets asked for in one request of the screen: `TRAILGREP_DETECT_SCREEN_BUCKETS`,
#: from 1 to 60,000 (the engine refuses a request for more than 65,000 buckets). A
#: range that holds more is asked for in pieces of that many, cut where a bucket ends.
#: A smaller number makes more and smaller requests and changes no result.
SCREEN_BUCKETS_VARIABLE = "TRAILGREP_DETECT_SCREEN_BUCKETS"
DEFAULT_SCREEN_BUCKETS = 20000
MOST_SCREEN_BUCKETS = 60000


def _screen_buckets() -> int:
    """`TRAILGREP_DETECT_SCREEN_BUCKETS`, read once when the program starts: the default
    when it is not set or is no whole number, and never outside 1 to 60,000."""
    text = os.environ.get(SCREEN_BUCKETS_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_SCREEN_BUCKETS
    except ValueError:
        found = DEFAULT_SCREEN_BUCKETS
    return max(1, min(found, MOST_SCREEN_BUCKETS))


MAX_BUCKETS = _screen_buckets()
MAX_CELLS = 30000           # (bucket, group) cells expected in one request
MAX_REQUESTS = 16           # requests one pass may make
MAX_GROUPS = 2000           # groups one request is narrowed to
GROUP_LIST_LIMIT = 9000     # groups in one bucket above which the engine may cut the list


class Plan(object):
    """Where a rule can fire, and what is already known there."""

    def __init__(self) -> None:
        #: evaluation time -> group -> a row that passes the condition for sure
        self.sure: Dict[int, Dict[Optional[str], Dict[str, Any]]] = {}
        #: evaluation time -> the groups to evaluate; None among them means every group
        self.unknown: Dict[int, Set[Optional[str]]] = {}
        self.restrict = True            # queries may be narrowed to the groups
        self.raw: Dict[str, Any] = {}   # group as text -> the value the engine gave
        self.indexes: Tuple[str, ...] = ()
        self.candidate_slots = 0
        self.candidate_groups: Optional[int] = None
        self.fine = False               # the fine pass ran
        self.cut_from: Optional[int] = None
        #: Events in the windows left to the rule's own query, counted once per window
        #: (an upper bound): what those queries read when the engine cannot compute them.
        self.rows = 0

    @property
    def slots(self) -> List[int]:
        return sorted(set(self.sure) | set(self.unknown))

    def view(self) -> Dict[str, Any]:
        return {"candidate_times": self.candidate_slots,
                "candidate_groups": self.candidate_groups,
                "settled_by_buckets": sum(len(found) for found in self.sure.values()),
                "to_evaluate": len(self.unknown), "fine_pass": self.fine}


def _indexes(result: Any, into: Set[str]) -> None:
    meta = getattr(result, "meta", None)
    read = meta.get("indexes") if isinstance(meta, dict) else None
    if isinstance(read, (list, tuple)):
        into.update(str(name) for name in read)


def _chart(run: Callable[..., Any], parsed: Any, span: int, aggs: Sequence[Any],
           by: Optional[str], ranges: Sequence[Tuple[int, int]], indexes: Set[str]
           ) -> Optional[Buckets]:
    """One `timechart` over each of `ranges`, as one set of buckets. None when a
    result cannot be relied on.

    The ranges do not overlap and are cut where a bucket ends, so every bucket of a
    group comes back in one row. Whatever comes back in two is added
    (`Buckets.add`)."""
    out = Buckets(span, aggs)
    stage = ast.Timechart(int(span), tuple(aggs), by)
    query = dataclasses.replace(parsed, stages=(stage,))
    for low, high in ranges:
        if high <= low:
            continue
        result = run(query, int(low), int(high), 1)
        if screen.read_buckets(result, span, by, out) is None:
            return None
        _indexes(result, indexes)
    return out


def _pieces(low: int, high: int, span: int, most: int) -> List[Tuple[int, int]]:
    """`[low, high)` in pieces of at most `most` buckets, cut on multiples of `span`."""
    out = []
    size = max(1, int(most)) * span
    start = low
    while start < high:
        stop = min(high, (start // size + 1) * size)
        out.append((start, stop))
        start = stop
    return out


def _sized(ranges: Sequence[Tuple[int, int]], span: int, cells_of: Callable[[int], float],
           most_cells: int, most_buckets: int) -> List[Tuple[int, int]]:
    """`ranges` cut so that no piece holds more than `most_buckets` buckets nor is
    expected to return more than `most_cells` cells. `cells_of(start)` estimates the
    cells of the bucket that starts there.

    A piece ends where a bucket ends: on a multiple of `span`. A range may begin and end
    inside a bucket (the first and the last second a backtest reads lie anywhere); a cut
    never lies inside one."""
    out: List[Tuple[int, int]] = []
    for low, high in ranges:
        start, cells, buckets = low, 0.0, 0
        moment = (low // span) * span           # where the bucket begins that holds `low`
        while moment < high:
            here = cells_of(moment)
            if moment > start and (cells + here > most_cells or buckets >= most_buckets):
                out.append((start, moment))
                start, cells, buckets = moment, 0.0, 0
            cells += here
            buckets += 1
            moment += span
        out.append((start, high))
    return out


def _clamp(ranges: Sequence[Tuple[int, int]], low: int, high: int) -> List[Tuple[int, int]]:
    return [(max(a, low), min(b, high)) for a, b in ranges if min(b, high) > max(a, low)]


def _row(shape: Shape, group: Any, count: float,
         values: Dict[str, Tuple[float, float]]) -> Dict[str, Any]:
    """A row for a group that fires for sure. It is only ever counted (it stands for a
    detection inside the dedup period of an earlier one), so a distinct count in it is
    the lower bound and columns the engine did not compute here are absent."""
    row: Dict[str, Any] = {}
    if shape.group is not None:
        row[shape.group] = group
    for agg in shape.stats.aggs:
        if agg.alias in values:
            number = values[agg.alias][0]
            kind = shape.known[agg.alias][0]
            if kind in ("count", "dc") or float(number).is_integer():
                number = int(round(number))
            row[agg.alias] = number
    return row


def build(run: Callable[..., Any], rule: Any, shape: Shape, low: int, high: int,
          slots: Sequence[int], step: int, fine: bool = True,
          max_evaluations: Optional[int] = None) -> Optional[Plan]:
    """The plan for evaluating `rule` at `slots` (multiples of `step`) from the events in
    `[low, high)`, or None when the screen cannot be relied on.

    fine: make the fine pass. The caller passes False when the rule has exceptions:
    the screen does not apply them (it may only ever see more events than the rule),
    so it must not say that something fires for sure.
    max_evaluations: the most evaluation times left to the rule's own query. Above it
    the newest are kept and `cut_from` is the first time that was kept.
    """
    window = int(rule.window)
    parsed = rule.parsed
    read: Set[str] = set()
    plan = Plan()
    if not slots:
        return plan
    # 1. Every bucket as a whole: where nothing in a bucket pair can satisfy the
    # condition, no group in it can.
    aggs = list(shape.aggs)
    if shape.group is not None:
        aggs.append(ast.Agg("dc", shape.group, None, GROUPS))
    whole = _chart(run, parsed, window, aggs, None, _pieces(low, high, window, MAX_BUCKETS),
                   read)
    if whole is None:
        return None
    found = screen.coarse_candidates(shape, whole, slots, step)
    if not found:
        plan.indexes = tuple(sorted(read))
        return plan
    # 2. The same per group, over the times that are left.
    grouped: Optional[Buckets] = None
    if shape.group is not None:
        def groups_in(start: int) -> float:
            cell = whole.groups(start).get(None) or {}
            number = cell.get(GROUPS)
            return float(number) if isinstance(number, (int, float)) else 0.0

        ranges = _clamp(screen.spans(found, window, window), low, high)
        crowded = any(groups_in(start) >= GROUP_LIST_LIMIT for start in whole.starts())
        pieces = _sized(ranges, window, groups_in, MAX_CELLS, MAX_BUCKETS)
        if not crowded and len(pieces) <= MAX_REQUESTS:
            grouped = _chart(run, parsed, window, shape.aggs, shape.group, pieces, read)
        if grouped is not None:
            found = screen.coarse_candidates(shape, grouped, slots, step)
    plan.candidate_slots = len(found)
    groups = screen.cell_keys(found)
    plan.candidate_groups = None if None in groups and shape.group is not None else len(groups)
    plan.indexes = tuple(sorted(read))
    # 3. Buckets that tile the windows, for the groups and times that are left.
    exact: Optional[Buckets] = None
    unit = reduce(gcd, (window, int(step)))
    known = grouped if shape.group is not None else whole
    if fine and shape.decidable and found and known is not None \
            and len(groups) <= MAX_GROUPS and unit >= 1:
        ranges = _clamp(screen.spans(found, window, window), low, high)
        cells = max(1, len(groups))
        pieces = _sized(ranges, unit, lambda start: cells, MAX_CELLS, MAX_BUCKETS)
        if len(pieces) <= MAX_REQUESTS:
            narrowed = parsed
            if shape.group is not None:
                narrowed = dataclasses.replace(parsed, filter=screen.group_filter(
                    parsed.filter, shape.group, [name for name in groups if name is not None]))
            exact = _chart(run, narrowed, unit, shape.aggs, shape.group, pieces, read)
            if exact is not None and not _agree(exact, known, ranges, window, groups):
                # Narrowing to the groups lost or gained events: do not narrow at all.
                exact, plan.restrict = None, False
    if exact is None:
        plan.unknown = dict((slot, set(wanted)) for slot, wanted in found.items())
        if plan.restrict and shape.group is not None:
            plan.restrict = _narrows(run, parsed, shape, grouped, found, groups, window,
                                     low, high, read)
    else:
        plan.fine = True
        # A group whose buckets are a bound and not a count (`Buckets.loose`) is not
        # settled here, either way: the rule's own query says whether it fires.
        loose = exact.loose | known.loose
        for slot, wanted in found.items():
            for group in wanted:
                count, values = screen.fine_values(shape, exact, slot, window, group)
                if count <= 0:
                    continue                    # no event of the group in this window
                answer = None if group in loose else shape.condition(values)
                if answer is True:
                    plan.sure.setdefault(slot, {})[group] = _row(
                        shape, exact.raw.get(group, group), count, values)
                elif answer is None:
                    plan.unknown.setdefault(slot, set()).add(group)
    plan.indexes = tuple(sorted(read))
    for buckets in (grouped, exact):
        if buckets is not None:
            plan.raw.update(buckets.raw)
    plan.rows = _rows(plan.unknown, grouped if grouped is not None else whole,
                      grouped is not None, window)
    if max_evaluations is not None and len(plan.unknown) > max_evaluations:
        kept = sorted(plan.unknown)[-int(max_evaluations):]
        plan.cut_from = kept[0]
        plan.unknown = dict((slot, plan.unknown[slot]) for slot in kept)
        plan.sure = dict((slot, rows) for slot, rows in plan.sure.items() if slot >= kept[0])
    return plan


def _rows(unknown: Dict[int, Set[Optional[str]]], buckets: Buckets, by_group: bool,
          window: int) -> int:
    """The events in the windows of `unknown`, for the groups named there, from buckets
    as long as the window: at most the two buckets a window lies in."""
    total = 0.0
    for slot, wanted in unknown.items():
        first = ((slot - window) // window) * window
        for start in (first,) if slot % window == 0 else (first, first + window):
            cells = buckets.groups(start)
            names = wanted if by_group and None not in wanted else list(cells)
            total += sum(float((cells.get(name) or {}).get(COUNT) or 0) for name in names)
    return int(total)


def _narrows(run: Callable[..., Any], parsed: Any, shape: Shape, grouped: Optional[Buckets],
             found: Dict[int, Set[Optional[str]]], groups: Any, window: int, low: int,
             high: int, read: Set[str]) -> bool:
    """Whether the rule's query may be narrowed to some of `groups`: asked with one
    request, the events found by naming the groups in the filter are the events the
    engine put in those groups. (A field that is cut into words, or compared without
    case, is grouped by one thing and found by another.)"""
    if grouped is None or None in groups or not groups or len(groups) > MAX_GROUPS:
        return False
    ranges = _clamp(screen.spans(found, window, window), low, high)
    pieces = _sized(ranges, window, lambda start: len(groups), MAX_CELLS, MAX_BUCKETS)
    if len(pieces) > MAX_REQUESTS:
        return False
    narrowed = dataclasses.replace(parsed, filter=screen.group_filter(
        parsed.filter, shape.group, list(groups)))
    check = _chart(run, narrowed, window, (ast.Agg("count", None, None, COUNT),), shape.group,
                   pieces, read)
    return check is not None and _agree(check, grouped, ranges, window, groups)


def _agree(exact: Buckets, known: Buckets, ranges: Sequence[Tuple[int, int]], window: int,
           groups: Any) -> bool:
    """Whether the narrowed fine buckets hold, per group and coarse bucket, as many
    events as the coarse pass counted there."""
    for low, high in ranges:
        start = (low // window) * window
        while start < high:
            for group in groups:
                cell = known.groups(start).get(group) or {}
                wanted = cell.get(COUNT) or 0
                have = sum((exact.groups(moment).get(group) or {}).get(COUNT) or 0
                           for moment in range(start, start + window, exact.span))
                if int(wanted) != int(have):
                    return False
            start += window
    return True


def reads_events(shape: Shape) -> bool:
    """Whether the rule's own query is computed from the events of its window instead of
    by the engine: it starts with `eval` or `where`, or its `stats` has something the
    engine does not aggregate and that cannot be split off (see `split_of`)."""
    if shape.leading:
        return True
    if split_of(shape) is not None:
        return False
    try:
        found = plan_pushdown(shape.stats)
    except Exception:  # noqa: BLE001
        found = None
    return found is None or bool(getattr(found, "counted_fields", None)) \
        or bool(getattr(found, "values_fields", None))


def split_of(shape: Shape) -> Optional[Tuple[Any, Any]]:
    """`(engine part, rows part)` of the rule's `stats` when it has aggregates the
    engine does not compute (`values`, a count of an expression): two `stats` stages
    with the same `by`, the first with the aggregates the engine computes and the second
    with the others. None when the `stats` needs no splitting or cannot be split: the
    condition must be decided by the engine part alone, and nothing but `where` may
    follow.
    """
    if shape.leading or shape.rest:
        return None
    by = tuple(shape.stats.by or ())
    engine, rows = [], []
    for agg in shape.stats.aggs:
        try:
            found = plan_pushdown(ast.Stats((agg,), by))
        except Exception:  # noqa: BLE001 - then the events are read for it
            found = None
        # The engine computes `values` and `count(f)` only when the field holds what it
        # can list or count; when it does not, the whole `stats` is computed from the
        # events of the window. Those two are therefore never left to it here.
        if found is not None and agg.func != "values" \
                and not getattr(found, "counted_fields", None) \
                and not getattr(found, "values_fields", None):
            engine.append(agg)
        else:
            rows.append(agg)
    if not rows or not engine:
        return None
    read: Set[str] = set()
    for stage in shape.wheres:
        screen._columns(stage.expr, read)
    if not read <= set(by) | set(agg.alias for agg in engine):
        return None
    return ast.Stats(tuple(engine), by), ast.Stats(tuple(rows), by)

