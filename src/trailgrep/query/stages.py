"""Pipeline stages in memory. See docs/spec/query-language.md, sections 3, 7.3, 7.4, 7.5.

`run_stages(events, stages, lookups=None, now=None)` is the reference for what each stage
means: the scan path of the executor and the detection engine both call it.

Limits. Inside a search (`trailgrep.searchguard.budget`, `trailgrep.searchlimits.budget`)
every stage looks at the deadline of the search and at whether its caller has gone, before
it starts and every `LOOK_EVERY` records, and what an aggregate keeps is charged to the
memory budget before it is kept. Nothing is built whose size is a product of the leaves of
one record (`dc(a, b)`, a group by two fields that hold lists): such combinations are
walked one at a time. A text or a list that `eval` or `rex` makes and adds to a record
is charged as well when it is larger than an ordinary field (`expr.KEPT_FREE_CHARS`), and
so is a text of that size that `min`, `max`, `first` or `last` of an expression keeps
for a group: the
events a search reads are bounded by how many it may read, and what a query makes of
each of them is not. Outside a search the looks and the charges do nothing.

Records start as events (newest first). `where`, `head`, `tail`, `sort`, `dedup` keep them
as events; `eval`, `rex`, `lookup`, `join`, `rename` and `fields - x` give modified shallow
copies, still events. `fields` / `table` and the transforming stages (`stats`, `timechart`,
`top`) produce a table, and from then on every stage works on rows.
"""

import itertools
import math
import sys
from fractions import Fraction
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .. import searchguard, searchlimits
from ..core.flatten import leaf_to_str
from . import ast
from .errors import QueryError
from .lexer import _LARGEST
from .expr import (
    KEPT_FREE_CHARS, _compile_col, all_leaves, compile_expr, compile_regex, format_micros,
    round_half_up, time_micros, to_text, truthy,
)
from .predicate import (
    NetworkSet, field_leaves, instant_key, parse_network, parse_number, path_leaves,
)
from .result import Result

__all__ = ["run_stages", "newest_first_key", "oldest_first_key", "TIME_KEY_WIDTH"]

Record = Dict[str, Any]
MAX_VALUES = 100  # values(f) keeps this many distinct values
#: How many records, or combinations of the leaves of one record, a stage reads between
#: two looks at the deadline of the search and at whether its caller has gone.
LOOK_EVERY = 1024


def _runs(records: List[Record]) -> Iterable[List[Record]]:
    """`records` in runs of `LOOK_EVERY`, with a look at the search's deadline before
    each run: a stage that reads every record stops when the search has run out of time
    or its caller has gone, and not when it has read them all."""
    if len(records) <= LOOK_EVERY:
        searchguard.check()
        yield records
        return
    for start in range(0, len(records), LOOK_EVERY):
        searchguard.check()
        yield records[start:start + LOOK_EVERY]

# --------------------------------------------------------------------------- ordering


#: The characters of the millisecond an event happened at, as the two keys below spell
#: it: `2026-12-24T09:55:00` and three digits. The keys are compared as text, so every
#: one of them is this wide.
TIME_KEY_WIDTH = 22


def _millisecond(event: Any) -> Optional[str]:
    """The millisecond an event happened at, in `TIME_KEY_WIDTH` characters that compare
    the way instants do; None when its `_time` is missing or names no instant.

    What an engine hands back (`...:SSZ`, `...:SS.fffZ`) and every other string an
    engine keeps as a date is read by `instant_key`, without parsing a date for the
    spellings of an engine. Anything else is read as the stages read the time of a
    record (`_record_micros`): a time without a zone, which is UTC, an offset written
    without a colon, and seconds since the epoch, or milliseconds and finer by the
    size of the number, as a number or as text."""
    value = event.get("_time") if event.__class__ is dict else None
    moment = instant_key(value)
    if moment is None:
        micros = time_micros(value)
        if micros is None:
            return None
        try:
            # The engine's spelling of that instant, without its `Z`, as `instant_key`
            # gives it: nineteen characters to the second, "." and the fraction.
            moment = format_micros(micros - micros % 1000)[:-1]
        except (OverflowError, ValueError):
            return None
    # Three digits of the fraction, filled up, are the millisecond.
    return moment[:19] + (moment[20:23] + "000")[:3]


def newest_first_key(event: Any) -> Tuple[int, str]:
    """Where an event belongs when events are put in order newest first
    (`events.sort(key=newest_first_key, reverse=True)`): by the millisecond it happened
    at, which is what an engine orders its own hits by. The sort is stable, so the
    events of one millisecond stay in the order they came in, and the events of a
    single read are left exactly as the engine ordered them.

    The text of `_time` does not say when an event happened: `...:05Z` is the oldest
    instant of its second and reads later than `...:05.9Z`, `.5` reads later than
    `.51`, and a time written with an offset is not one written with `Z`. An event
    whose `_time` is missing or names no instant (`_millisecond`) comes after every
    event that has one."""
    moment = _millisecond(event)
    return (0, "") if moment is None else (1, moment)


def oldest_first_key(event: Any) -> Tuple[int, str]:
    """`newest_first_key` for the other direction (`events.sort(key=oldest_first_key)`):
    oldest first by the millisecond, the events of one millisecond in the order they
    came in, and an event without a time after every event that has one, here too."""
    moment = _millisecond(event)
    return (1, "") if moment is None else (0, moment)


def sort_key(value: Any) -> Optional[Tuple[int, Any]]:
    """Total order used by `sort`, by group ordering and by `values`: numbers (and numeric
    strings) first, by value; then strings, by code point. A timestamp sorts as its
    instant, so `...05Z` comes before `...05.51Z`. None for a missing value."""
    kind = value.__class__
    if kind is str:
        number = parse_number(value)
        if number is not None:
            return (0, number)
        if len(value) >= 20:
            moment = instant_key(value)
            if moment is not None:
                return (1, moment)
        return (1, value)
    if kind is int:
        return (0, value)
    if kind is float:
        return None if value != value else (0, value)
    if value is None:
        return None
    if kind is bool:
        return (1, "true" if value else "false")
    if kind in (list, tuple):
        for item in all_leaves(value):
            return sort_key(item)
        return None
    if kind is dict:
        return None
    return (1, str(value))


def _order(value: Any) -> Tuple[int, Any]:
    return sort_key(value) or (2, "")


def group_key(leaf: Any) -> Any:
    """What makes two leaves the same group: equal numbers are one group (200 and 200.0),
    a boolean groups with its string form, everything else by value."""
    kind = leaf.__class__
    if kind is str:
        return leaf
    if kind is bool:
        return "true" if leaf else "false"
    if kind is float and leaf != leaf:
        return "nan"
    return leaf


def _number(leaf: Any) -> Any:
    """A leaf as a number for sum/avg/min/max/percentile, or None. Numeric strings count."""
    kind = leaf.__class__
    if kind is int:
        return leaf
    if kind is float:
        return leaf if leaf == leaf and leaf not in (math.inf, -math.inf) else None
    if kind is str:
        return parse_number(leaf)
    return None


#: The largest and the smallest number an aggregate gives: what a float holds, which is
#: the limit the lexer gives a number that a query writes. A whole number in an event can
#: be larger (text that is read as a number cannot: `parse_number`), and whole numbers
#: add up exactly, so a sum can be.
_HIGH = int(_LARGEST)
_LOW = -_HIGH


def _in_range(number: Any) -> Any:
    """What an aggregate worked out, or None when it is beyond the range of a number: a
    sum of floats that came to infinity, a sum of whole numbers larger than any float."""
    if number.__class__ is int:
        return number if _LOW <= number <= _HIGH else None
    return number if number == number and number not in (math.inf, -math.inf) else None


# --------------------------------------------------------------------------- accumulators
# One object per aggregate per group. add(leaves, micros) sees the aggregate's input leaves
# for one record and that record's `_time` in microseconds (None when it is not needed).


class _Count:
    __slots__ = ("n",)

    def __init__(self) -> None:
        self.n = 0

    def add(self, leaves: Any, micros: Any) -> None:
        self.n += 1

    def result(self) -> Any:
        return self.n


class _CountIf(_Count):
    """count(f): records where f has a leaf. count(expr): records where it is true."""
    __slots__ = ()

    def add(self, leaves: Any, micros: Any) -> None:
        if leaves:
            self.n += 1


class _Distinct:
    __slots__ = ("seen",)

    def __init__(self) -> None:
        self.seen = set()

    def add(self, leaves: Any, micros: Any) -> None:
        for leaf in leaves:
            key = leaf if leaf.__class__ is str else group_key(leaf)
            if key not in self.seen:
                searchlimits.charge(96 + 4 * len(str(key)))
                self.seen.add(key)

    def result(self) -> Any:
        return len(self.seen)


class _DistinctCombinations:
    """dc(a, b, ...): distinct combinations of the leaves of several fields. `add` is given
    the distinct leaves of each field in one record (see `_combinations`) and walks their
    product one combination at a time. The size of that product is not bounded by the size
    of the record (three fields of 400 values are 64 million combinations), so it is never
    built: a combination is charged before it is kept, and the deadline of the search is
    looked at on the way."""
    __slots__ = ("seen",)

    def __init__(self) -> None:
        self.seen = set()

    def add(self, lists: Any, micros: Any) -> None:
        if not lists:
            return
        seen = self.seen
        look = LOOK_EVERY
        for key in itertools.product(*lists):
            if key not in seen:
                searchlimits.charge(96 + 4 * len(str(key)))
                seen.add(key)
            look -= 1
            if not look:
                searchguard.check()
                look = LOOK_EVERY

    def result(self) -> Any:
        return len(self.seen)


class _Sum:
    __slots__ = ("total", "n")

    def __init__(self) -> None:
        self.total = 0
        self.n = 0

    def add(self, leaves: Any, micros: Any) -> None:
        try:
            for leaf in leaves:
                number = leaf if leaf.__class__ is int else _number(leaf)
                if number is not None:
                    self.total += number
                    self.n += 1
        except OverflowError:
            # A whole number beyond what a float holds (one value, or the exact sum of
            # several) and a float cannot be added. The sum has left the range of a
            # number and stays out of it: `result` gives null.
            self.total = math.nan
            self.n += 1

    def result(self) -> Any:
        return _in_range(self.total) if self.n else None


class _Avg(_Sum):
    __slots__ = ()

    def result(self) -> Any:
        if not self.n:
            return None
        try:
            return _in_range(self.total / float(self.n))
        except OverflowError:
            # The sum of whole numbers is beyond what a float holds. Their average need
            # not be: divided as whole numbers it is rounded once, at the end.
            try:
                return _in_range(self.total / self.n)
            except OverflowError:
                return None


def _hold(text: str, charged: int) -> int:
    """Charge the memory budget for a long text that an aggregate keeps for its group in
    the place of the one it kept before: by what it weighs more than the heaviest it has
    kept. Gives what is charged for the group now. `max(concat(a, b))` keeps one text
    for every group, and a search may have fifty thousand groups."""
    weight = sys.getsizeof(text)
    if weight > charged:
        searchlimits.charge(weight - charged)
        return weight
    return charged


class _Extreme:
    """min / max: numeric when every value is a number, by instant when every value is a
    timestamp (`min(_time)`: the answer is spelled as the engine spells a date, see
    `instant_key`), else by string form."""
    __slots__ = ("pick", "number", "moment", "text", "n", "numeric", "timed", "made", "charged")

    def __init__(self, pick: Callable[[Any, Any], Any], made: bool = False) -> None:
        self.pick = pick
        self.made = made        # the values are those of an expression, not of a field
        self.number = None
        self.moment = None
        self.text = None
        self.n = 0
        self.numeric = True
        self.timed = True
        self.charged = 0

    def add(self, leaves: Any, micros: Any) -> None:
        for leaf in leaves:
            self.n += 1
            text = leaf if leaf.__class__ is str else leaf_to_str(leaf)
            kept = self.text
            if kept is None or self.pick(kept, text) is text:
                self.text = text
                if self.made and len(text) > KEPT_FREE_CHARS:
                    self.charged = _hold(text, self.charged)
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

    def result(self) -> Any:
        if not self.n:
            return None
        if self.numeric:
            return self.number
        return self.moment + "Z" if self.timed else self.text


class _Numbers:
    """Base for aggregates that need every numeric value."""
    __slots__ = ("values",)

    def __init__(self) -> None:
        self.values: List[Any] = []

    def add(self, leaves: Any, micros: Any) -> None:
        for leaf in leaves:
            number = _number(leaf)
            if number is not None:
                searchlimits.charge(48)
                self.values.append(number)


class _Percentile(_Numbers):
    """Linear interpolation between the closest ranks: rank = p/100 * (n - 1)."""
    __slots__ = ("p",)

    def __init__(self, p: Any) -> None:
        _Numbers.__init__(self)
        self.p = min(max(Fraction(str(p)), Fraction(0)), Fraction(100))

    def result(self) -> Any:
        values = sorted(self.values)
        if not values:
            return None
        rank = self.p / 100 * (len(values) - 1)
        low = rank.numerator // rank.denominator
        part = rank - low
        if part == 0:
            return values[low]
        below, above = values[low], values[low + 1]
        try:
            if below.__class__ is int and above.__class__ is int:
                exact = below + (above - below) * part
                return _in_range(int(exact) if exact.denominator == 1 else float(exact))
            weight = float(part)
            value = below + (above - below) * weight
            if value != value or value in (math.inf, -math.inf):
                # The two are further apart than a float holds: weigh each instead.
                value = below * (1 - weight) + above * weight
        except OverflowError:
            return None     # one of the two is a whole number no float holds
        return _in_range(value)


class _Variance(_Numbers):
    """Sample variance; with root=True the sample standard deviation. Null under two values."""
    __slots__ = ("root",)

    def __init__(self, root: bool) -> None:
        _Numbers.__init__(self)
        self.root = root

    def result(self) -> Any:
        count = len(self.values)
        if count < 2:
            return None
        try:
            mean = math.fsum(self.values) / count
            variance = math.fsum((value - mean) ** 2 for value in self.values) / (count - 1)
        except (OverflowError, ValueError):
            # The sum of the values, or the square of a distance from their mean, is
            # beyond what a float holds.
            return None
        return _in_range(math.sqrt(variance) if self.root else variance)


class _Mode:
    """Most frequent value; ties go to the smallest value in sort order."""
    __slots__ = ("counts", "shown")

    def __init__(self) -> None:
        self.counts: Dict[Any, int] = {}
        self.shown: Dict[Any, Any] = {}

    def add(self, leaves: Any, micros: Any) -> None:
        for leaf in leaves:
            key = group_key(leaf)
            if key in self.counts:
                self.counts[key] += 1
            else:
                searchlimits.charge(160 + 4 * len(str(key)))
                self.counts[key] = 1
                self.shown[key] = leaf

    def result(self) -> Any:
        if not self.counts:
            return None
        best = min(self.counts, key=lambda key: (-self.counts[key], _order(self.shown[key])))
        return self.shown[best]


class _Values:
    """Sorted distinct values, at most MAX_VALUES of them (the smallest)."""
    __slots__ = ("shown",)

    def __init__(self) -> None:
        self.shown: Dict[Any, Any] = {}

    def add(self, leaves: Any, micros: Any) -> None:
        for leaf in leaves:
            key = group_key(leaf)
            if key not in self.shown:
                searchlimits.charge(96 + 4 * len(str(key)))
                self.shown[key] = leaf

    def result(self) -> Any:
        if not self.shown:
            return None
        return sorted(self.shown.values(), key=_order)[:MAX_VALUES]


class _Edge:
    """first(f) / last(f): the value of f in the record with the smallest / largest `_time`.
    Records without a usable `_time` (table rows) fall back to input order. Input is newest
    first, so among equal times `first` takes the later record and `last` the earlier one."""
    __slots__ = ("latest", "micros", "value", "plain", "has_plain", "made", "charged")

    def __init__(self, latest: bool, made: bool = False) -> None:
        self.latest = latest
        self.made = made        # the values are those of an expression, not of a field
        self.micros = None
        self.value = None
        self.plain = None
        self.has_plain = False
        self.charged = 0

    def add(self, leaves: Any, micros: Any) -> None:
        if not leaves:
            return
        value = leaves[0]
        if micros is None:
            if not (self.latest or not self.has_plain):
                return
            self.plain = value
            self.has_plain = True
        elif self.micros is None or (micros > self.micros if self.latest else micros <= self.micros):
            self.micros = micros
            self.value = value
        else:
            return
        if self.made and value.__class__ is str and len(value) > KEPT_FREE_CHARS:
            self.charged = _hold(value, self.charged)

    def result(self) -> Any:
        return self.value if self.micros is not None else self.plain


class _TimeEdge:
    """earliest() / latest(): the smallest / largest `_time` by instant, printed as
    `format_micros` prints a time."""
    __slots__ = ("latest", "micros")

    def __init__(self, latest: bool) -> None:
        self.latest = latest
        self.micros = None

    def add(self, leaves: Any, micros: Any) -> None:
        if micros is None:
            return
        if self.micros is None or (micros > self.micros if self.latest else micros < self.micros):
            self.micros = micros

    def result(self) -> Any:
        return None if self.micros is None else format_micros(self.micros)


_PERCENTILE_NAMES = {"median": 50.0, "p50": 50.0, "p90": 90.0, "p95": 95.0, "p99": 99.0}
_FUNC_ALIASES = {"countdistinct": "dc", "distinct_count": "dc", "mean": "avg", "stddev": "stdev",
                 "variance": "var"}


def _record_micros(record: Record) -> Optional[int]:
    return time_micros(record.get("_time"))


def _no_input(record: Record) -> Any:
    return None


class _Plan:
    """How to feed one record to the aggregates of a stats / timechart stage. Each distinct
    input (a field, an expression, a field combination) is read once per record."""

    def __init__(self, aggs: Iterable[ast.Agg], now: Any = None) -> None:
        self.now = now
        self.aliases: List[str] = []
        self.factories: List[Callable[[], Any]] = []
        self.slots: List[int] = []
        self.readers: List[Callable[[Record], Any]] = []
        self.needs_time = False
        self._reader_index: Dict[Any, int] = {}
        for agg in aggs:
            if not isinstance(agg, ast.Agg):
                raise QueryError("not an aggregate: %r" % (agg,))
            self._add(agg)
        self.pairs = list(zip(range(len(self.slots)), self.slots))

    def _reader(self, key: Any, make: Callable[[], Callable[[Record], Any]]) -> int:
        index = self._reader_index.get(key)
        if index is None:
            index = self._reader_index[key] = len(self.readers)
            self.readers.append(make())
        return index

    def _add(self, agg: ast.Agg) -> None:
        func = str(agg.func).lower()
        func = _FUNC_ALIASES.get(func, func)
        arg = agg.arg
        if func in _PERCENTILE_NAMES:
            func, arg = "percentile", _PERCENTILE_NAMES[func]
        expr, field, extra = agg.expr, agg.field, tuple(agg.extra_fields or ())
        counting_all = func == "count" and field is None and expr is None
        timed_only = func in ("earliest", "latest") and field is None and expr is None
        combined = False
        if counting_all or timed_only:
            slot = self._reader(("none",), lambda: _no_input)
        elif expr is not None:
            compiled = compile_expr(expr)
            if func == "count":
                slot = self._reader(("true", id(expr)), lambda: (
                    lambda record: truthy(compiled(record, self.now))))
            else:
                slot = self._reader(("expr", id(expr)), lambda: (
                    lambda record: all_leaves(compiled(record, self.now))))
        elif field is None:
            raise QueryError("%s() needs a field or an expression" % func)
        elif extra:
            if func != "dc":
                raise QueryError("%s() takes one field; only dc() counts combinations" % func)
            slot = self._reader(("combo", field) + extra, lambda: _combinations((field,) + extra))
            combined = True
        else:
            slot = self._reader(("field", field), lambda: field_leaves(field))
        if func == "count":
            factory: Callable[[], Any] = _Count if counting_all else _CountIf
        elif func == "dc":
            factory = _DistinctCombinations if combined else _Distinct
        elif func == "sum":
            factory = _Sum
        elif func == "avg":
            factory = _Avg
        elif func in ("min", "max"):
            pick = min if func == "min" else max
            factory = lambda: _Extreme(pick, expr is not None)
        elif func == "percentile":
            try:
                Fraction(str(arg))
            except (ValueError, ZeroDivisionError):
                raise QueryError("percentile() needs a percentile between 0 and 100, not %r" % (arg,))
            factory = lambda: _Percentile(arg)
        elif func in ("stdev", "var"):
            factory = lambda: _Variance(func == "stdev")
        elif func == "mode":
            factory = _Mode
        elif func == "values":
            factory = _Values
        elif func in ("first", "last", "earliest", "latest"):
            self.needs_time = True
            newest = func in ("last", "latest")
            factory = (lambda: _TimeEdge(newest)) if timed_only else (
                lambda: _Edge(newest, expr is not None))
        else:
            raise QueryError("unknown aggregate %s()" % agg.func)
        self.aliases.append(agg.alias)
        self.factories.append(factory)
        self.slots.append(slot)

    def new(self) -> List[Any]:
        return [factory() for factory in self.factories]

    def inputs(self, record: Record) -> Tuple[List[Any], Any]:
        values = [reader(record) for reader in self.readers]
        return values, (_record_micros(record) if self.needs_time else None)

    def feed(self, accumulators: List[Any], values: List[Any], micros: Any) -> None:
        for position, slot in self.pairs:
            accumulators[position].add(values[slot], micros)


def _combinations(fields: Tuple[str, ...]) -> Callable[[Record], List[Any]]:
    """What dc(a, b) reads from one record: for each field its distinct leaves, as group
    keys. Their combinations are not made here: `_DistinctCombinations` walks them. A
    record that lacks one of the fields contributes nothing (an empty list)."""
    getters = [field_leaves(field) for field in fields]

    def read(record: Record) -> List[Any]:
        lists = []
        for getter in getters:
            leaves = getter(record)
            if not leaves:
                return []
            if len(leaves) == 1:
                lists.append((group_key(leaves[0]),))
            else:
                lists.append(tuple(dict.fromkeys(group_key(leaf) for leaf in leaves)))
        return lists

    return read


# --------------------------------------------------------------------------- grouping


def _aggregate(records: List[Record], producers: List[Callable[[Record], List[Any]]],
               plan: _Plan) -> Tuple[Dict[Any, List[Any]], Dict[Any, Tuple[Any, ...]]]:
    """One pass: group records and feed the aggregates. Each producer gives the leaves of
    one grouping column. A record counts once in every distinct combination of them and is
    left out when a column has no leaf. Returns accumulators and display values by key."""
    groups: Dict[Any, List[Any]] = {}
    shown: Dict[Any, Tuple[Any, ...]] = {}
    new, inputs, feed = plan.new, plan.inputs, plan.feed
    for run in _runs(records):
        for record in run:
            lists = [produce(record) for produce in producers]
            key = []
            for leaves in lists:
                if len(leaves) != 1:
                    break
                leaf = leaves[0]
                key.append(leaf if leaf.__class__ is str else group_key(leaf))
            else:
                # The usual case: one leaf per grouping column.
                key = tuple(key)
                accumulators = groups.get(key)
                if accumulators is None:
                    searchlimits.group(key)
                    accumulators = groups[key] = new()
                    shown[key] = tuple(leaves[0] for leaves in lists)
                values, micros = inputs(record)
                feed(accumulators, values, micros)
                continue
            if not all(lists):
                continue
            distinct = []
            for leaves in lists:
                seen: Dict[Any, Any] = {}
                for leaf in leaves:
                    seen.setdefault(group_key(leaf), leaf)
                distinct.append(list(seen.items()))
            values, micros = inputs(record)
            # A record is fed to every combination of its leaves. Groups that are new are
            # counted against the limit; groups that are not cost only time, and a record
            # can hold many thousands of them: the deadline is looked at on the way.
            look = LOOK_EVERY
            for combination in itertools.product(*distinct):
                key = tuple(item[0] for item in combination)
                accumulators = groups.get(key)
                if accumulators is None:
                    searchlimits.group(key)
                    accumulators = groups[key] = new()
                    shown[key] = tuple(item[1] for item in combination)
                feed(accumulators, values, micros)
                look -= 1
                if not look:
                    searchguard.check()
                    look = LOOK_EVERY
    return groups, shown


def _ordered(shown: Dict[Any, Tuple[Any, ...]]) -> List[Any]:
    return sorted(shown, key=lambda key: tuple(_order(value) for value in shown[key]))


class _Context:
    def __init__(self, lookups: Optional[Dict[str, Any]], now: Any) -> None:
        self.lookups = lookups or {}
        self.now = now


def _columns_apart(groups: List[str], made: List[str]) -> None:
    """A stage must not make a column named like a field it groups by: a row holds one
    value for a name, and the group's value would be written over. The parser refuses
    such a query with the way to write it (`parser._Parser._columns_apart`); this is the same
    rule for a stage that was made in code."""
    for name in made:
        if name in groups:
            raise QueryError(
                "the column name `%s` is used twice: a stage makes a column of that name "
                "and groups by a field of that name" % (name,))


def _stats(stage: ast.Stats, records: List[Record], columns: Optional[List[str]],
           context: _Context) -> Tuple[List[Record], List[str]]:
    plan = _Plan(stage.aggs, context.now)
    by = list(stage.by or ())
    names = by + plan.aliases
    _columns_apart(by, plan.aliases)
    if not by:
        # Exactly one row, even for no input: count 0, everything else null.
        accumulators = plan.new()
        for run in _runs(records):
            for record in run:
                values, micros = plan.inputs(record)
                plan.feed(accumulators, values, micros)
        return [dict(zip(names, [acc.result() for acc in accumulators]))], names
    groups, shown = _aggregate(records, [field_leaves(field) for field in by], plan)
    rows = []
    for key in _ordered(shown):
        rows.append(dict(zip(names, list(shown[key]) + [acc.result() for acc in groups[key]])))
    return rows, names


def _timechart(stage: ast.Timechart, records: List[Record], columns: Optional[List[str]],
               context: _Context) -> Tuple[List[Record], List[str]]:
    span = stage.span_seconds
    if isinstance(span, bool) or not isinstance(span, (int, float)) or span <= 0:
        raise QueryError("timechart needs a span longer than zero, not %r" % (span,))
    width = int(round(span * 1000000))
    plan = _Plan(stage.aggs, context.now)

    def bucket(record: Record) -> List[Any]:
        micros = _record_micros(record)
        return [] if micros is None else [micros - micros % width]

    producers = [bucket]
    names = ["_time"]
    if stage.by is not None:
        producers.append(field_leaves(stage.by))
        names.append(stage.by)
    _columns_apart(names, plan.aliases)
    names = names + plan.aliases
    groups, shown = _aggregate(records, producers, plan)
    rows = []
    for key in _ordered(shown):
        display = list(shown[key])
        display[0] = format_micros(display[0])
        rows.append(dict(zip(names, display + [acc.result() for acc in groups[key]])))
    return rows, names


def _top(stage: ast.Top, records: List[Record], columns: Optional[List[str]],
         context: _Context) -> Tuple[List[Record], List[str]]:
    fields = list(stage.fields or ())
    if not fields:
        raise QueryError("%s needs at least one field" % ("rare" if stage.rare else "top"))
    plan = _Plan((ast.Agg("count", None, None, "count"),))
    groups, shown = _aggregate(records, [field_leaves(field) for field in fields], plan)
    counts = {key: accumulators[0].result() for key, accumulators in groups.items()}
    total = sum(counts.values())
    sign = 1 if stage.rare else -1
    keys = sorted(shown, key=lambda key: (sign * counts[key], tuple(_order(v) for v in shown[key])))
    names = fields + ["count", "percent"]
    rows = []
    for key in keys[:max(int(stage.n), 0)]:
        percent = round_half_up(100.0 * counts[key] / total, 2)
        rows.append(dict(zip(names, list(shown[key]) + [counts[key], percent])))
    return rows, names


# --------------------------------------------------------------------------- record edits


def _set_path(record: Record, name: str, value: Any) -> None:
    """Set a column on a shallow copy of an event. A dotted name sets a nested path; the
    objects on the way are copied, never changed in place. When something that is not an
    object is in the way, the rest of the name becomes one dotted key (which reads back as
    the same path)."""
    if "." not in name or name in record:
        record[name] = value
        return
    segments = name.split(".")
    node = record
    for position, segment in enumerate(segments[:-1]):
        child = node.get(segment)
        if child is None:
            child = {}
        elif isinstance(child, dict):
            child = dict(child)
        else:
            node[".".join(segments[position:])] = value
            return
        node[segment] = child
        node = child
    node[segments[-1]] = value


def _pop_path(record: Record, name: str) -> Tuple[bool, Any]:
    """Remove a column from a shallow copy of an event: the key as written, else the nested
    path through objects (copied on the way). Returns (found, value)."""
    if name in record:
        return True, record.pop(name)
    segments = name.split(".")
    node: Any = record
    for segment in segments[:-1]:
        node = node.get(segment)
        if not isinstance(node, dict):
            return False, None
    if segments[-1] not in node:
        return False, None
    node = record
    for segment in segments[:-1]:
        child = dict(node[segment])
        node[segment] = child
        node = child
    return True, node.pop(segments[-1])


def _cell(leaves: List[Any]) -> Any:
    """Leaves as one table cell: null, the leaf, or the list of leaves."""
    if not leaves:
        return None
    return leaves[0] if len(leaves) == 1 else leaves


def _first_leaf(name: str) -> Callable[[Record], Any]:
    column = _compile_col(name)
    return lambda record: column(record, None)


# --------------------------------------------------------------------------- row stages


def _where(stage: ast.Where, records: List[Record], columns: Optional[List[str]],
           context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    test, now = compile_expr(stage.expr), context.now
    return [record for run in _runs(records) for record in run
            if truthy(test(record, now))], columns


def _eval(stage: ast.Eval, records: List[Record], columns: Optional[List[str]],
          context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    # What the expression makes stays on the record: `kept` has it charged.
    compute, name, now = compile_expr(stage.expr, kept=True), stage.name, context.now
    if columns is None:
        out = []
        for run in _runs(records):
            for record in run:
                copy = dict(record)
                _set_path(copy, name, compute(record, now))
                out.append(copy)
        return out, None
    for run in _runs(records):
        for record in run:
            record[name] = compute(record, now)
    return records, (columns if name in columns else columns + [name])


def _head(stage: ast.Head, records: List[Record], columns: Optional[List[str]],
          context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    return records[:max(int(stage.n), 0)], columns


def _tail(stage: ast.Tail, records: List[Record], columns: Optional[List[str]],
          context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    count = max(int(stage.n), 0)
    return (records[-count:] if count else []), columns


def _sort(stage: ast.Sort, records: List[Record], columns: Optional[List[str]],
          context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    """Stable. Ascending puts numbers before strings; descending is the exact reverse.
    A missing value is last either way."""
    out = list(records)
    for key in reversed(tuple(stage.keys)):
        searchguard.check()
        value_of = _first_leaf(key.column)
        if key.descending:
            def decorated(record: Record) -> Tuple[Any, ...]:
                found = sort_key(value_of(record))
                return (0,) if found is None else (1,) + found

            out.sort(key=decorated, reverse=True)
        else:
            def decorated(record: Record) -> Tuple[Any, ...]:
                found = sort_key(value_of(record))
                return (1,) if found is None else (0,) + found

            out.sort(key=decorated)
    return out, columns


def _dedup(stage: ast.Dedup, records: List[Record], columns: Optional[List[str]],
           context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    """First record for each distinct key. A missing value is a key value like any other."""
    getters = [_first_leaf(field) for field in stage.fields]
    seen = set()
    out = []
    for run in _runs(records):
        for record in run:
            key = tuple(group_key(getter(record)) for getter in getters)
            if key not in seen:
                seen.add(key)
                out.append(record)
    return out, columns


def _unique(names: Iterable[str]) -> List[str]:
    return list(dict.fromkeys(names))


def _fields(stage: ast.Fields, records: List[Record], columns: Optional[List[str]],
            context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    names = _unique(stage.names)
    if stage.drop:
        if columns is None:
            # Dropping from events keeps them events: there is no fixed column list to keep.
            out = []
            for run in _runs(records):
                for record in run:
                    copy = dict(record)
                    found = [_pop_path(copy, name)[0] for name in names]
                    out.append(copy if any(found) else record)
            return out, None
        for run in _runs(records):
            for record in run:
                for name in names:
                    record.pop(name, None)
        return records, [column for column in columns if column not in names]
    if columns is None:
        getters = [(name, field_leaves(name)) for name in names]
        return [{name: _cell(getter(record)) for name, getter in getters}
                for run in _runs(records) for record in run], names
    return [{name: record.get(name) for name in names}
            for run in _runs(records) for record in run], names


def _rename(stage: ast.Rename, records: List[Record], columns: Optional[List[str]],
            context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    pairs = [(old, new) for old, new in stage.pairs if old != new]
    if columns is None:
        readers = {old: path_leaves(old) for old, _ in pairs}
        out = []
        for run in _runs(records):
            for record in run:
                copy = dict(record)
                changed = False
                for old, new in pairs:
                    found, value = _pop_path(copy, old)
                    if not found:
                        # A path through an array cannot be cut out; copy its leaves instead.
                        leaves = readers[old](copy)
                        if not leaves:
                            continue
                        value = _cell(leaves)
                    _set_path(copy, new, value)
                    changed = True
                out.append(copy if changed else record)
        return out, None
    names = list(columns)
    for old, new in pairs:
        if old not in names:
            continue
        if new in names:
            names.remove(new)
        names[names.index(old)] = new
        for run in _runs(records):
            for record in run:
                record[new] = record.pop(old, None)
    return records, names


def _rex(stage: ast.Rex, records: List[Record], columns: Optional[List[str]],
         context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    regex = compile_regex(stage.pattern)
    names = sorted(regex.groupindex, key=regex.groupindex.get)
    if not names:
        raise QueryError("rex needs a named capture group such as (?P<name>...) in %r" % stage.pattern)
    leaves_of = field_leaves(stage.field)
    out = []
    for run in _runs(records):
        for record in run:
            found = None
            for leaf in leaves_of(record):
                found = regex.search(leaf if type(leaf) is str else leaf_to_str(leaf))
                if found is not None:
                    break
            if found is None:
                out.append(record)
                continue
            captured = []
            for name in names:
                value = found.group(name)
                if value is not None:
                    if len(value) > KEPT_FREE_CHARS:
                        # A part of the text, kept beside the text.
                        searchlimits.charge(sys.getsizeof(value))
                    captured.append((name, value))
            if columns is None:
                record = dict(record)
                for name, value in captured:
                    _set_path(record, name, value)
            else:
                for name, value in captured:
                    record[name] = value
            out.append(record)
    if columns is not None:
        columns = columns + [name for name in names if name not in columns]
    return out, columns


# --------------------------------------------------------------------------- lookup and join

_KEY_ATTRIBUTES = ("key", "key_column", "key_field")


def _table(context: _Context, name: str) -> Any:
    if name not in context.lookups:
        raise QueryError("unknown lookup table %r" % (name,))
    return context.lookups[name]


def _finder(table: Any, key: str, name: str) -> Tuple[Callable[[str], Any], Optional[List[str]]]:
    """How to find the table row for a key value, and the table's columns when they are
    known up front.

    A table is a list of row dicts, or an object with `lookup(key) -> Optional[dict]` and
    `rows() -> Iterable[dict]` (for tables too big to hold as a list). The object's own
    `lookup` is used when the join is on its key column: the column it names in a `key`,
    `key_column` or `key_field` attribute, or any column when it names none. Otherwise an
    index is built here, once: exact keys in a dict, keys in CIDR form in a longest-prefix
    table.
    """
    lookup = getattr(table, "lookup", None)
    if callable(lookup):
        declared = [getattr(table, attribute, None) for attribute in _KEY_ATTRIBUTES]
        declared = [value for value in declared if isinstance(value, str)]
        if not declared or key in declared:
            return lookup, None
    rows_method = getattr(table, "rows", None)
    rows = rows_method() if callable(rows_method) else table
    if rows is None or isinstance(rows, (str, bytes, dict)):
        raise QueryError("lookup table %r is not a list of rows" % (name,))
    exact: Dict[str, Record] = {}
    networks = NetworkSet()
    names: Dict[str, None] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise QueryError("lookup table %r has a row that is not an object" % (name,))
        for column in row:
            if column not in names:
                names[column] = None
        text = to_text(row.get(key))
        if text is None:
            continue
        exact.setdefault(text, row)
        network = parse_network(text)
        if network is not None:
            networks.add(network, row)
    if not networks:
        return exact.get, list(names)

    def find(text: str) -> Any:
        row = exact.get(text)
        return networks.find(text) if row is None else row

    return find, list(names)


def _joined(records: List[Record], columns: Optional[List[str]], find: Callable[[str], Any],
            table_columns: Optional[List[str]], left: str, right: str, kind: str,
            prefix: Optional[str], output: Tuple[str, ...]) -> Tuple[List[Record], Optional[List[str]]]:
    value_of = _first_leaf(left)
    lead = prefix + "." if prefix else ""
    added: Dict[str, None] = {}
    if output:
        added.update((lead + column, None) for column in output)
    elif table_columns is not None:
        added.update((lead + column, None) for column in table_columns if column != right)
    out = []
    for run in _runs(records):
        for record in run:
            value = value_of(record)
            match = None
            if value is not None:
                match = find(value if type(value) is str else leaf_to_str(value))
            if kind == "anti":
                if match is None:
                    out.append(record)
                continue
            if match is None:
                if kind == "left":
                    out.append(record)
                continue
            if output:
                pairs = [(lead + column, match.get(column)) for column in output]
            else:
                pairs = [(lead + column, value) for column, value in match.items()
                         if column != right]
            if columns is None:
                record = dict(record)
                for name, value in pairs:
                    _set_path(record, name, value)
            else:
                for name, value in pairs:
                    record[name] = value
                    if name not in added:
                        added[name] = None
            out.append(record)
    if columns is not None and kind != "anti":
        columns = columns + [name for name in added if name not in columns]
    return out, columns


def _lookup(stage: ast.Lookup, records: List[Record], columns: Optional[List[str]],
            context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    find, table_columns = _finder(_table(context, stage.table), stage.key, stage.table)
    return _joined(records, columns, find, table_columns, stage.column or stage.key, stage.key,
                   "left", None, tuple(stage.output or ()))


def _join(stage: ast.Join, records: List[Record], columns: Optional[List[str]],
          context: _Context) -> Tuple[List[Record], Optional[List[str]]]:
    if stage.kind not in ("left", "inner", "anti"):
        raise QueryError("unknown join type %r (use left, inner or anti)" % (stage.kind,))
    reference = stage.table
    if isinstance(reference, ast.TableVar):
        name = "$" + reference.name
    elif isinstance(reference, ast.LookupTable):
        name = reference.name
    elif isinstance(reference, ast.Subquery):
        raise QueryError("a subquery in join was not resolved to a table before the stages ran")
    else:
        raise QueryError("join needs a table, not %r" % (reference,))
    right = stage.right or stage.left
    find, table_columns = _finder(_table(context, name), right, name)
    return _joined(records, columns, find, table_columns, stage.left, right, stage.kind,
                   stage.prefix or None, ())


# --------------------------------------------------------------------------- entry point

_HANDLERS = {
    ast.Stats: _stats, ast.Timechart: _timechart, ast.Top: _top, ast.Sort: _sort,
    ast.Head: _head, ast.Tail: _tail, ast.Fields: _fields, ast.Rename: _rename,
    ast.Where: _where, ast.Eval: _eval, ast.Dedup: _dedup, ast.Lookup: _lookup,
    ast.Join: _join, ast.Rex: _rex,
}


def run_stages(events: Iterable[Record], stages: Iterable[Any],
               lookups: Optional[Dict[str, Any]] = None, now: Any = None) -> Result:
    """Apply pipeline stages to events (newest first) in memory.

    Returns a Result with `events` when every stage kept events as events, or `columns` and
    `rows` once a stage produced a table. `lookups` maps a table name to its rows (or to a
    table object, see `_finder`); `$name` entries are `let` tables. `now` is epoch seconds
    for `now()`. `meta["matched"]` is the number of input events.
    """
    records = events if isinstance(events, list) else list(events)
    matched = len(records)
    source = records
    columns: Optional[List[str]] = None
    context = _Context(lookups, now)
    for stage in stages or ():
        handler = _HANDLERS.get(type(stage))
        if handler is None:
            raise QueryError("unknown pipeline stage %r" % (stage,))
        searchguard.check()
        records, columns = handler(stage, records, columns, context)
    result = Result()
    if columns is None:
        result.events = list(records) if records is source else records
    else:
        result.columns = list(columns)
        result.rows = [[record.get(column) for column in columns] for record in records]
    result.meta["matched"] = matched
    return result
