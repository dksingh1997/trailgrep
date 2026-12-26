"""Mergeable partial aggregates for stream rules.

`trailgrep.query.stages.run_stages` is the reference for what `stats` means. The classes
here hold the same state as its accumulators for `count`, `sum`, `min`, `max`, `dc` and
`values`, and add `merge`, so that a result computed per minute and merged over a window
is the result the reference gives for all the events at once. (One difference cannot be
avoided: a sum of floats depends on the order of addition, so it may differ in its last
digits.)

    plan = StatsPlan(stats_stage)
    partials = plan.new()
    for key, shown in plan.keys(event): plan.feed(partials_of[key], plan.inputs(event))
    plan.merge(into, partials)
    row = plan.row(shown, partials)

Every partial also has `dump()`, its state as values JSON can hold (a copy, safe to keep
while the partial goes on changing), and `load(state)`, which puts such a state into a
new partial of the same kind. `trailgrep.detect.rollup` writes buckets to the state file
with them. Integers and floats come back as what they were.
"""

from __future__ import annotations

import itertools
import math
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from trailgrep.core.flatten import leaf_to_str
from trailgrep.query import QueryError, ast
from trailgrep.query.predicate import field_leaves, instant_key, parse_number
from trailgrep.query.stages import group_key, sort_key

__all__ = ["StatsPlan", "GroupBy", "MAX_VALUES"]

MAX_VALUES = 100  # values(f) shows this many distinct values, as in run_stages


def _number(leaf: Any) -> Any:
    kind = leaf.__class__
    if kind is int:
        return leaf
    if kind is float:
        return leaf if leaf == leaf and leaf not in (math.inf, -math.inf) else None
    if kind is str:
        return parse_number(leaf)
    return None


def _order(value: Any) -> Tuple[int, Any]:
    return sort_key(value) or (2, "")


class Count(object):
    __slots__ = ("n",)

    def __init__(self) -> None:
        self.n = 0

    def add(self, leaves: Any) -> None:
        self.n += 1

    def merge(self, other: "Count") -> None:
        self.n += other.n

    def result(self) -> Any:
        return self.n

    def dump(self) -> Any:
        return self.n

    def load(self, state: Any) -> None:
        self.n = int(state)


class CountIf(Count):
    """count(f): events where f has a leaf."""
    __slots__ = ()

    def add(self, leaves: Any) -> None:
        if leaves:
            self.n += 1


class Distinct(object):
    __slots__ = ("seen",)

    def __init__(self) -> None:
        self.seen = set()

    def add(self, leaves: Any) -> None:
        for leaf in leaves:
            self.seen.add(leaf if leaf.__class__ is str else group_key(leaf))

    def merge(self, other: "Distinct") -> None:
        self.seen |= other.seen

    def result(self) -> Any:
        return len(self.seen)

    def dump(self) -> Any:
        return list(self.seen)

    def load(self, state: Any) -> None:
        self.seen = set(state)


class Sum(object):
    __slots__ = ("total", "n")

    def __init__(self) -> None:
        self.total = 0
        self.n = 0

    def add(self, leaves: Any) -> None:
        for leaf in leaves:
            number = leaf if leaf.__class__ is int else _number(leaf)
            if number is not None:
                self.total += number
                self.n += 1

    def merge(self, other: "Sum") -> None:
        self.total += other.total
        self.n += other.n

    def result(self) -> Any:
        return self.total if self.n else None

    def dump(self) -> Any:
        return [self.total, self.n]

    def load(self, state: Any) -> None:
        total, count = state
        if isinstance(total, bool) or not isinstance(total, (int, float)):
            raise ValueError("a stored sum must be a number")
        self.total, self.n = total, int(count)


class Extreme(object):
    """min / max: numeric when every value is a number, by instant when every value is a
    timestamp (`max(_time)`; the answer is spelled as the engine spells a date), else by
    string form. The rules of the query engine's own min and max, so that a rule gives
    the same row whether it runs on a stream or as a query."""
    __slots__ = ("pick", "number", "moment", "text", "n", "numeric", "timed")

    def __init__(self, pick: Callable[[Any, Any], Any]) -> None:
        self.pick = pick
        self.number = None
        self.moment = None
        self.text = None
        self.n = 0
        self.numeric = True
        self.timed = True

    def add(self, leaves: Any) -> None:
        for leaf in leaves:
            self.n += 1
            text = leaf if leaf.__class__ is str else leaf_to_str(leaf)
            self.text = text if self.text is None else self.pick(self.text, text)
            if self.numeric:
                number = _number(leaf)
                if number is None:
                    self.numeric = False
                else:
                    self.number = number if self.number is None else self.pick(self.number, number)
            if self.timed:
                moment = instant_key(leaf)
                if moment is None:
                    self.timed = False
                else:
                    self.moment = moment if self.moment is None else self.pick(self.moment, moment)

    def merge(self, other: "Extreme") -> None:
        if not other.n:
            return
        self.n += other.n
        self.text = other.text if self.text is None else self.pick(self.text, other.text)
        self.numeric = self.numeric and other.numeric
        if self.numeric and other.number is not None:
            self.number = other.number if self.number is None \
                else self.pick(self.number, other.number)
        self.timed = self.timed and other.timed
        if self.timed and other.moment is not None:
            self.moment = other.moment if self.moment is None \
                else self.pick(self.moment, other.moment)

    def result(self) -> Any:
        if not self.n:
            return None
        if self.numeric:
            return self.number
        return self.moment + "Z" if self.timed else self.text

    def dump(self) -> Any:
        return [self.number, self.moment, self.text, self.n, self.numeric, self.timed]

    def load(self, state: Any) -> None:
        number, moment, text, count, numeric, timed = state
        self.number, self.moment, self.text = number, moment, text
        self.n, self.numeric, self.timed = int(count), bool(numeric), bool(timed)


class Values(object):
    """Sorted distinct values, at most MAX_VALUES of them (the smallest)."""
    __slots__ = ("shown",)

    def __init__(self) -> None:
        self.shown: Dict[Any, Any] = {}

    def add(self, leaves: Any) -> None:
        for leaf in leaves:
            self.shown.setdefault(group_key(leaf), leaf)

    def merge(self, other: "Values") -> None:
        for key, leaf in other.shown.items():
            self.shown.setdefault(key, leaf)

    def result(self) -> Any:
        if not self.shown:
            return None
        return sorted(self.shown.values(), key=_order)[:MAX_VALUES]

    def dump(self) -> Any:
        return [[key, leaf] for key, leaf in self.shown.items()]     # in the order seen

    def load(self, state: Any) -> None:
        self.shown = dict((key, leaf) for key, leaf in state)


def _no_input(event: Dict[str, Any]) -> Any:
    return None


class GroupBy(object):
    """The `by` fields of a stats stage: which groups an event counts in, and which
    group a result row stands for. The rules are those of run_stages."""

    def __init__(self, by: Sequence[str]) -> None:
        self.by: List[str] = list(by or ())
        self._by_leaves = [field_leaves(name) for name in self.by]

    def keys(self, event: Dict[str, Any]) -> List[Tuple[Tuple[Any, ...], Tuple[Any, ...]]]:
        """`(group key, display values)` for every group the event counts in: once in
        each distinct combination of its `by` leaves, nowhere when a `by` field has none."""
        if not self.by:
            return [((), ())]
        lists = [leaves(event) for leaves in self._by_leaves]
        if all(len(leaves) == 1 for leaves in lists):
            shown = tuple(leaves[0] for leaves in lists)
            return [(tuple(group_key(leaf) for leaf in shown), shown)]
        if not all(lists):
            return []
        distinct = []
        for leaves in lists:
            seen: Dict[Any, Any] = {}
            for leaf in leaves:
                seen.setdefault(group_key(leaf), leaf)
            distinct.append(list(seen.items()))
        return [(tuple(item[0] for item in combination), tuple(item[1] for item in combination))
                for combination in itertools.product(*distinct)]

    def row_key(self, row: Dict[str, Any]) -> Tuple[Any, ...]:
        """The group key of a result row, from its `by` columns."""
        return tuple(group_key(row.get(name)) for name in self.by)

    def in_row(self, row: Dict[str, Any]) -> bool:
        return all(name in row for name in self.by)


class StatsPlan(GroupBy):
    """How one `stats` stage of a stream rule is fed, merged and read."""

    def __init__(self, stage: Any) -> None:
        if not isinstance(stage, ast.Stats):
            raise QueryError("not a stats stage: %r" % (stage,))
        GroupBy.__init__(self, stage.by or ())
        self.aliases: List[str] = []
        self._factories: List[Callable[[], Any]] = []
        self._readers: List[Callable[[Dict[str, Any]], Any]] = []
        self._slots: List[int] = []
        reader_index: Dict[Optional[str], int] = {}
        for agg in stage.aggs:
            name = str(agg.func).lower()
            name = {"countdistinct": "dc", "distinct_count": "dc"}.get(name, name)
            if agg.expr is not None or agg.extra_fields:
                raise QueryError("%s() over an expression or several fields is not mergeable"
                                 % name)
            counting_all = name == "count" and agg.field is None
            if not counting_all and agg.field is None:
                raise QueryError("%s() needs a field" % name)
            key = None if counting_all else agg.field
            if key not in reader_index:
                reader_index[key] = len(self._readers)
                self._readers.append(_no_input if key is None else field_leaves(key))
            if name == "count":
                factory: Callable[[], Any] = Count if counting_all else CountIf
            elif name == "dc":
                factory = Distinct
            elif name == "sum":
                factory = Sum
            elif name == "min":
                factory = lambda: Extreme(min)  # noqa: E731
            elif name == "max":
                factory = lambda: Extreme(max)  # noqa: E731
            elif name == "values":
                factory = Values
            else:
                raise QueryError("the aggregate %s() cannot be merged" % name)
            self.aliases.append(agg.alias)
            self._factories.append(factory)
            self._slots.append(reader_index[key])
        self.names: List[str] = self.by + self.aliases

    def new(self) -> List[Any]:
        return [factory() for factory in self._factories]

    def inputs(self, event: Dict[str, Any]) -> List[Any]:
        return [reader(event) for reader in self._readers]

    def feed(self, partials: List[Any], inputs: List[Any]) -> None:
        for partial, slot in zip(partials, self._slots):
            partial.add(inputs[slot])

    @staticmethod
    def merge(into: List[Any], partials: Sequence[Any]) -> None:
        for mine, theirs in zip(into, partials):
            mine.merge(theirs)

    def row(self, shown: Sequence[Any], partials: Sequence[Any]) -> Dict[str, Any]:
        return dict(zip(self.names, list(shown) + [partial.result() for partial in partials]))

    @staticmethod
    def ordered(shown_by_key: Dict[Any, Tuple[Any, ...]]) -> List[Any]:
        """Group keys in the order run_stages lists the rows: by display value."""
        return sorted(shown_by_key,
                      key=lambda key: tuple(_order(value) for value in shown_by_key[key]))
