"""Where can a threshold rule fire? One aggregation over the whole range answers it.

A rule of the shape

    <filter> | stats <aggregates> by <group> | where <condition>

is evaluated on a sliding window: every `every` seconds over the last `window`. Over a
long range that is thousands of evaluations, nearly all of which find nothing. This
module works out, from aggregations the engine computes over the whole range at once,
which (evaluation time, group) pairs **can** fire, so that only those are evaluated.

Two passes, both made of `timechart` queries that the engine answers without reading
events:

- **Coarse.** Buckets as long as the window. A sliding window lies inside two adjacent
  buckets, so the sum of their counts (sums, distinct counts) and the larger of their
  maxima bound what the window can hold from above. A (time, group) whose bounds cannot
  satisfy the condition is left out. Nothing that could fire is left out: see `decide`.
- **Fine.** Buckets as long as the greatest common divisor of window and step, for the
  groups and times the coarse pass kept. A window is then exactly a run of buckets, so
  `count`, `sum`, `min` and `max` are known exactly and a distinct count lies between
  the largest bucket and the sum of the buckets. Where that settles the condition the
  rule's own query is not needed to know whether it fires.

`decide` evaluates a condition on intervals and answers True, False or None (cannot
tell). Whatever it cannot read (a function, a ratio, an aggregate the engine does not
compute here) is None, and None is always treated as "may fire".

The engine's distinct count is an estimate. `DC_SLACK` widens every bound made from one,
so that an estimate that is a little off moves a case to "cannot tell", never to a wrong
answer.

This module holds no engine and runs no query: `trailgrep.detect.backtesting` does.
"""

from __future__ import annotations

import dataclasses
import math
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from trailgrep.core.flatten import leaf_to_str
from trailgrep.query import ast

from .alerting import epoch

__all__ = ["Shape", "shape_of", "decide", "Buckets", "read_buckets", "coarse_candidates",
           "fine_values", "group_filter", "spans", "cell_keys", "DC_SLACK", "COUNT", "GROUPS"]

DC_SLACK = 0.05                 # how far off an engine distinct count is taken to be
COUNT = "trailgrep_n"              # the screen's own column: events in the bucket
GROUPS = "trailgrep_groups"        # the screen's own column: distinct group values in it
_PREFIX = "trailgrep_a"
_INF = float("inf")
_NOT_GROUPABLE = frozenset(("_all", "_id", "_file", "_time", "_ingest_time", "_index"))
_COMPARE = ("==", "!=", "<", "<=", ">", ">=")
#: Stages that make each row of their result from one row of their input.
_ROWWISE = (ast.Where, ast.Eval, ast.Sort, ast.Fields, ast.Rename, ast.Lookup, ast.Rex)
_FLIP = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}

Interval = Tuple[float, float]


def _plain(name: Any, assigned: Iterable[str] = ()) -> bool:
    return (isinstance(name, str) and name != "" and "*" not in name
            and name not in _NOT_GROUPABLE and name not in assigned)


def _columns(expr: Any, out: Set[str]) -> None:
    """The names of the columns an expression reads."""
    if isinstance(expr, ast.Col):
        out.add(expr.name)
    elif dataclasses.is_dataclass(expr) and not isinstance(expr, type):
        for spec in dataclasses.fields(expr):
            value = getattr(expr, spec.name)
            for item in (value if isinstance(value, tuple) else (value,)):
                _columns(item, out)


@dataclasses.dataclass
class Shape(object):
    """A rule of the shape this module understands, taken apart."""

    leading: Tuple[Any, ...]            # `eval` and `where` stages before the `stats`
    stats: Any                          # the `stats` stage
    wheres: Tuple[Any, ...]             # the `where` stages right after it
    rest: Tuple[Any, ...]               # whatever follows those
    group: Optional[str]                # the event field the screen groups by, if any
    exact_group: bool                   # that field alone is the rule's group
    #: alias of the rule -> (kind, column of the screen, column of its minimum or None)
    known: Dict[str, Tuple[str, str, Optional[str]]]
    aggs: Tuple[Any, ...]               # what the screen asks the engine for

    @property
    def intact(self) -> bool:
        """Whether a row of the rule's result still holds the `by` columns as the
        `stats` made them: nothing after it renames, drops or rewrites one."""
        by = set(self.stats.by or ())
        return all(isinstance(stage, (ast.Where, ast.Sort))
                   or (isinstance(stage, ast.Eval) and stage.name not in by)
                   for stage in self.rest)

    @property
    def decidable(self) -> bool:
        """Whether the fine pass can say that a group fires: the screen then sees the
        very events the rule's `stats` sees, grouped as the rule groups them, and
        nothing after the condition can drop the row or change its group."""
        by = set(self.stats.by or ())
        return not self.leading and self.exact_group and all(
            isinstance(stage, ast.Sort) or (isinstance(stage, ast.Eval) and stage.name not in by)
            for stage in self.rest)

    def condition(self, values: Dict[str, Interval]) -> Optional[bool]:
        """The `where` stages after the `stats`, on intervals."""
        answer: Optional[bool] = True
        for stage in self.wheres:
            found = decide(stage.expr, values)
            if found is False:
                return False
            if found is None:
                answer = None
        return answer


def shape_of(rule: Any) -> Optional[Shape]:
    """The rule taken apart, or None when it is not `[eval|where]* stats ...`."""
    parsed = getattr(rule, "parsed", None)
    if parsed is None or getattr(rule, "is_correlation", False):
        return None
    stages = tuple(parsed.stages)
    at = next((number for number, stage in enumerate(stages)
               if isinstance(stage, ast.Stats)), None)
    if at is None or not all(isinstance(stage, (ast.Eval, ast.Where)) for stage in stages[:at]):
        return None
    stats = stages[at]
    assigned = set(stage.name for stage in stages[:at] if isinstance(stage, ast.Eval))
    end = at + 1
    while end < len(stages) and isinstance(stages[end], ast.Where):
        end += 1
    wheres = stages[at + 1:end]
    read: Set[str] = set()
    for stage in wheres:
        _columns(stage.expr, read)
    by = tuple(stats.by or ())
    usable = [name for name in by if _plain(name, assigned)]
    group = usable[0] if usable else None
    if not all(isinstance(stage, _ROWWISE) for stage in stages[end:]):
        # A later stage reads several rows at once (a second `stats`, `head`, `dedup`):
        # what it gives for some groups is not what it gives for all of them, so the
        # screen only says at which times the rule can fire, never for which groups.
        group = None
    rule_group = tuple(getattr(rule, "group_by", ()) or ())
    exact_group = (by == rule_group) and (by == ((group,) if group else ()))
    known: Dict[str, Tuple[str, str, Optional[str]]] = {}
    aggs: List[Any] = [ast.Agg("count", None, None, COUNT)]
    for agg in stats.aggs:
        if agg.alias not in read or agg.alias in by:
            continue
        if agg.expr is not None or agg.extra_fields:
            continue
        if agg.func == "count" and agg.field is None:
            known[agg.alias] = ("count", COUNT, None)
            continue
        if agg.func not in ("dc", "sum", "max", "min") or not _plain(agg.field, assigned) \
                or str(agg.field).startswith("_"):
            continue
        column = "%s%d" % (_PREFIX, len(aggs))
        aggs.append(ast.Agg(agg.func, agg.field, None, column))
        low = None
        if agg.func == "sum":
            # A sum only grows with more events when nothing in it is negative.
            low = "%s%d" % (_PREFIX, len(aggs))
            aggs.append(ast.Agg("min", agg.field, None, low))
        known[agg.alias] = (agg.func, column, low)
    return Shape(stages[:at], stats, wheres, stages[end:], group, exact_group, known,
                 tuple(aggs))


# --------------------------------------------------------------------------- a condition on intervals


def _number(expr: Any) -> Optional[float]:
    if isinstance(expr, ast.Lit) and isinstance(expr.value, (int, float)) \
            and not isinstance(expr.value, bool):
        return float(expr.value)
    if isinstance(expr, ast.Unary) and expr.op == "-":
        inner = _number(expr.operand)
        return None if inner is None else -inner
    return None


def _compare(op: str, low: float, high: float, bound: float) -> Optional[bool]:
    if op == ">=":
        return True if low >= bound else (False if high < bound else None)
    if op == ">":
        return True if low > bound else (False if high <= bound else None)
    if op == "<=":
        return True if high <= bound else (False if low > bound else None)
    if op == "<":
        return True if high < bound else (False if low >= bound else None)
    if op == "==":
        return True if low == high == bound else (False if bound < low or bound > high
                                                  else None)
    return True if bound < low or bound > high else (False if low == high == bound else None)


def decide(expr: Any, values: Dict[str, Interval]) -> Optional[bool]:
    """Whether a condition holds when each named column lies in its interval: True
    (for every value in the intervals), False (for none) or None (cannot tell).

    Understood: `and`, `or`, `not`, and a comparison of a column in `values` with a
    number. Anything else is None."""
    if isinstance(expr, ast.Binary):
        if expr.op in ("and", "or"):
            left, right = decide(expr.left, values), decide(expr.right, values)
            if expr.op == "and":
                if left is False or right is False:
                    return False
                return True if left is True and right is True else None
            if left is True or right is True:
                return True
            return False if left is False and right is False else None
        if expr.op in _COMPARE:
            op, column, bound = expr.op, expr.left, _number(expr.right)
            if bound is None:
                op, column, bound = _FLIP[expr.op], expr.right, _number(expr.left)
            if bound is None or not isinstance(column, ast.Col) or column.name not in values:
                return None
            low, high = values[column.name]
            if math.isnan(low) or math.isnan(high) or math.isnan(bound):
                return None
            return _compare(op, low, high, bound)
        return None
    if isinstance(expr, ast.Unary) and expr.op == "not":
        inner = decide(expr.operand, values)
        return None if inner is None else not inner
    return None


# --------------------------------------------------------------------------- reading the buckets


class Buckets(object):
    """The rows of a screen query: per bucket start and group value, the columns.

    aggs: the aggregates the query asked for. Their `func` says how a second row of one
    bucket and group is taken together with the first (`add`)."""

    def __init__(self, span: int, aggs: Sequence[Any] = ()) -> None:
        self.span = int(span)
        self.cells: Dict[int, Dict[Optional[str], Dict[str, Any]]] = {}
        self.raw: Dict[str, Any] = {}       # group as text -> the value the engine gave
        self.kinds: Dict[str, str] = dict((agg.alias, agg.func) for agg in aggs)
        #: The groups whose cells are a bound from above and not what the bucket holds
        #: exactly: a bucket of the group came back in more than one row, or the text
        #: of the group stands for more than one value of the engine (the number 1 and
        #: the text "1"), each of which is a row of its own in the rule's result. The
        #: coarse pass needs no more than a bound. The fine pass leaves such a group
        #: to the rule's own query.
        self.loose: Set[Optional[str]] = set()

    def groups(self, start: int) -> Dict[Optional[str], Dict[str, Any]]:
        return self.cells.get(int(start)) or {}

    def starts(self) -> List[int]:
        return sorted(self.cells)

    def add(self, start: int, group: Optional[str], row: Dict[str, Any]) -> None:
        """Take the row of one bucket and group. A second row for the same bucket and
        group is added to the first, never put in its place: a part of the events of
        the bucket counted for all of them is how a group that fires gets left out."""
        cells = self.cells.setdefault(int(start), {})
        held = cells.get(group)
        if held is None:
            cells[group] = row
            return
        both = dict(held)
        for column, kind in self.kinds.items():
            both[column] = _together(kind, held.get(column), row.get(column))
        cells[group] = both
        self.loose.add(group)

    def stands_for(self, group: str, value: Any) -> None:
        """Keep the value the engine gave for a group. Two values with one text (the
        number 1 and the text "1") are one group here and two rows of the rule."""
        held = self.raw.setdefault(group, value)
        if type(held) is not type(value) or held != value:
            self.loose.add(group)


def _as_number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return None if math.isnan(number) or math.isinf(number) else number


def _together(kind: str, first: Any, second: Any) -> Any:
    """What a column holds for two rows of one bucket and group taken together, as a
    bound: counts and sums are added, distinct counts too (the two rows hold at most
    that many values between them), of a minimum the smaller and of a maximum the
    larger is kept. A row without a number there says nothing about the other. Of an
    aggregate this module does not ask for, nothing is known."""
    if _as_number(first) is None:
        return second
    if _as_number(second) is None:
        return first
    if kind in ("count", "sum", "dc"):
        return first + second
    if kind == "min":
        return min(first, second)
    if kind == "max":
        return max(first, second)
    return None


def read_buckets(result: Any, span: int, group: Optional[str],
                 into: Optional[Buckets] = None) -> Optional[Buckets]:
    """The buckets of a `timechart` result, or None when it cannot be relied on: it was
    not computed by the engine's aggregation, a list of groups was cut, a bucket does
    not start on a multiple of `span`, or a row does not say how many events it holds.

    into: the buckets to add the rows to (`Buckets.add`); those of the same query over
    another range. Without it they are read by themselves, and a (bucket, group) that
    comes back in two rows cannot be relied on: nothing says how to add them."""
    meta = getattr(result, "meta", None)
    meta = meta if isinstance(meta, dict) else {}
    if not getattr(result, "is_table", False) or not meta.get("pushdown") \
            or meta.get("partial") or meta.get("more"):
        return None
    out = Buckets(span) if into is None else into
    for row in result.records():
        moment = epoch(row.get("_time"))
        if moment is None or int(moment) != moment or int(moment) % int(span):
            return None
        if COUNT in out.kinds and _as_number(row.get(COUNT)) is None:
            return None
        value = None
        if group is not None:
            if row.get(group) is None:
                return None
            value = leaf_to_str(row[group])
            out.stands_for(value, row[group])
        if not out.kinds and value in out.groups(int(moment)):
            return None
        out.add(int(moment), value, row)
    return out


def _bounds(shape: Shape, cells: Sequence[Optional[Dict[str, Any]]], exact: bool
            ) -> Tuple[float, Dict[str, Interval]]:
    """The interval of every known alias over the union of some buckets, and the number
    of events in it (an upper bound, or exact when the buckets tile the window).

    exact False: the window lies somewhere inside the buckets. True: it is the buckets."""
    cells = [cell for cell in cells if cell]
    count = sum(_as_number(cell.get(COUNT)) or 0.0 for cell in cells)
    values: Dict[str, Interval] = {}
    for alias, (kind, column, low_column) in shape.known.items():
        numbers = [number for number in (_as_number(cell.get(column)) for cell in cells)
                   if number is not None]
        if kind == "count":
            values[alias] = (count, count) if exact else (0.0, count)
        elif kind == "dc":
            # Not capped by the number of events: one event can hold several values.
            total = sum(numbers)
            high = total + max(1.0, DC_SLACK * total)
            largest = max(numbers) if numbers else 0.0
            low = max(0.0, largest - max(1.0, DC_SLACK * largest)) if exact else 0.0
            values[alias] = (min(low, high), high)
        elif not numbers:
            continue            # no number in the field: what the rule computes is not one
        elif kind == "sum":
            total = sum(numbers)
            slack = 1e-9 * abs(total) + 1e-9
            if exact:
                values[alias] = (total - slack, total + slack)
                continue
            # From above only, and only when nothing in it is negative: then a window
            # inside the buckets cannot sum to more than the buckets do.
            lows = [_as_number(cell.get(low_column)) for cell in cells]
            if all(low is None or low >= 0 for low in lows):
                values[alias] = (0.0, total + slack)
        elif kind == "max":
            values[alias] = (max(numbers), max(numbers)) if exact else (-_INF, max(numbers))
        elif kind == "min":
            values[alias] = (min(numbers), min(numbers)) if exact else (min(numbers), _INF)
    return count, values


def _slots_between(low: int, high: int, step: int, first: int, last: int) -> range:
    """Evaluation times `s` (multiples of `step`) with `low < s <= high`, inside
    `[first, last]`."""
    begin = max(first, (low // step + 1) * step)
    return range(begin, min(high, last) + 1, step)


def coarse_candidates(shape: Shape, buckets: Buckets, slots: Sequence[int], step: int
                      ) -> Dict[int, Set[Optional[str]]]:
    """Evaluation time -> the groups that may fire then, from buckets as long as the
    rule's window. A time that is not in the answer cannot fire for any group. With a
    screen that has no group the one "group" is None: every group may fire then."""
    out: Dict[int, Set[Optional[str]]] = {}
    if not slots:
        return out
    span, first, last = buckets.span, slots[0], slots[-1]
    starts = set(buckets.starts())
    for start in sorted(starts | set(moment + span for moment in starts)):
        here, before = buckets.groups(start), buckets.groups(start - span)
        # The windows that end inside this bucket reach back into the one before it.
        inside = _slots_between(start, start + span - 1, step, first, last)
        if inside:
            for group in set(here) | set(before):
                count, values = _bounds(shape, [before.get(group), here.get(group)], False)
                if count > 0 and shape.condition(values) is not False:
                    for slot in inside:
                        out.setdefault(slot, set()).add(group)
        # The window that ends where this bucket ends is this bucket.
        edge = start + span
        if here and first <= edge <= last and edge % step == 0:
            for group in here:
                count, values = _bounds(shape, [here.get(group)], False)
                if count > 0 and shape.condition(values) is not False:
                    out.setdefault(edge, set()).add(group)
    return out


def fine_values(shape: Shape, buckets: Buckets, slot: int, window: int, group: Optional[str]
                ) -> Tuple[float, Dict[str, Interval]]:
    """For one evaluation time and group, from buckets that tile the window: how many
    events the window holds, exactly, and the interval of every known alias."""
    cells = [buckets.groups(start).get(group)
             for start in range(int(slot - window), int(slot), buckets.span)]
    return _bounds(shape, cells, True)


def group_filter(node: Any, field: str, values: Iterable[str]) -> Any:
    """`node` and `field` is one of `values`, compared as whole strings."""
    terms = tuple(ast.Term(field, "=", ast.Value(str(value), True)) for value in sorted(values))
    if not terms:
        return node
    wanted = terms[0] if len(terms) == 1 else ast.Or(terms)
    return wanted if isinstance(node, ast.MatchAll) else ast.And((node, wanted))


def spans(slots: Iterable[int], window: int, unit: int) -> List[Tuple[int, int]]:
    """The time covered by the windows of some evaluation times, as `[start, end)`
    ranges on multiples of `unit`, merged and in order."""
    edges: List[Tuple[int, int]] = []
    for slot in sorted(slots):
        low = ((slot - window) // unit) * unit
        high = -(-slot // unit) * unit
        if edges and low <= edges[-1][1]:
            edges[-1] = (edges[-1][0], max(edges[-1][1], high))
        else:
            edges.append((low, high))
    return edges


def cell_keys(candidates: Dict[int, Set[Optional[str]]]) -> FrozenSet[Optional[str]]:
    return frozenset(group for groups in candidates.values() for group in groups)
