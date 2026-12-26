"""Aggregation pushdown: turn a first `stats`, `timechart`, `top` or `rare` stage into
engine aggregations. See docs/spec/query-language.md, section 5 step 4.

`plan_pushdown(stage)` returns a `Pushdown` or None. A plan exists only when:

- every aggregate is `count()`, `count`, `sum`, `avg`, `min`, `max`, `dc`, `values` or a
  percentile of one plain field, or one of the time aggregates below, with no expression
  and no extra fields;
- there are at most two `by` fields (one for `timechart`, one or two fields for `top`);
- grouping fields are dynamic fields or `_type`, aggregate inputs are dynamic fields.

Time aggregates: `earliest()` and `latest()`, and `min`, `max`, `earliest`, `latest`,
`first` and `last` of `_time`, are the engine's `min` and `max` of `_time`, alone or under
a group-by. Measured on Quickwit 0.9.3: the answer is nanoseconds since the epoch as a
float, at the millisecond precision of the `_time` value column. `earliest()` and
`latest()` are printed as `run_stages` prints them (three fraction digits); the forms that
name `_time` are printed as the engine hands an event's `_time` back (no trailing zeros).
ASSUMED: `_time` has no digits beyond milliseconds, which is how ingest writes it; an
event with more would be shown cut to milliseconds here and in full by a row scan.
`run_stages` compares `_time` as text for `min` and `max`, which is not time order when
one of two events in the same second has a fraction and the other has none; the engine
compares instants.

`Pushdown.aggs` is the Elasticsearch-style `aggs` body, sent with `size: 0` and
`track_total_hits: true`. `Pushdown.read(response)` returns `(columns, rows, approximate)`
with the columns, row order and value types `run_stages` gives for the same events.

What the engine cannot reproduce, and how the plan deals with it:

- The engine aggregates numbers only; `run_stages` also counts numeric text such as "42"
  and compares text in `min`/`max`. `Pushdown.guards` lists engine queries that find such
  events. The executor runs them inside the filter and scans instead when one matches.
- `count(f)` is the number of events that hold a value in `f`; the engine counts the
  values. The two are the same when every event that holds anything in `f` holds one
  number there. `Pushdown.counted_fields` names those fields: the executor asks the engine
  whether that is so (see `trailgrep.query.execute`) and scans when it is not. A caller
  that reads a plan without those checks must not use one with `counted_fields`. There
  is no plan for `count(f)` on an index without `_long`, where a string of 255 bytes or
  more cannot be found.
- `values(f)` is a `terms` aggregation of `MAX_VALUES + 1` buckets: the distinct values,
  sorted here as `run_stages` sorts them. `Pushdown.values_fields` names the fields: the
  executor pushes down only when they hold text and nothing else (a number, a boolean or
  a timestamp is not a bucket key that reads back as the value). A string of 255 bytes
  or more is in no value column and so in no list: the executor counts the events that
  hold one and says so in a note. A group with more than `MAX_VALUES` distinct values sets `values_cut`
  on reading: the engine hands out the most frequent values, `run_stages` keeps the
  smallest, so the list shown is then not the one a row scan gives. There is no plan on
  an index without `_long`.
- Distinct counts and percentiles are estimates: `approximate` is true.
- A `terms` bucket list that reached its size limit is incomplete: `approximate` is true.
  For `rare` an incomplete list is useless, so `must_be_complete` tells the executor to
  scan instead. For `stats` and `timechart` groups are then missing from the table:
  `group_limit` is the size the list was cut at, for the executor's note.
- A percentile is an estimate (about one percent off): it is rounded to
  `PERCENTILE_DIGITS` significant digits, so that it does not flicker between runs.
- Engine metrics are floats. A whole number is returned as an integer for `sum`, `min`,
  `max` and percentiles; `avg` stays a float.
"""

import datetime
import math
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..core.flatten import LONG_FIELD
from ..engine.contract import has_column
from . import ast
from .expr import format_micros, round_half_up
from .stages import MAX_VALUES, sort_key

__all__ = ["Pushdown", "plan_pushdown", "GROUP_SIZE", "NESTED_GROUP_SIZE", "PERCENTILE_DIGITS"]

#: Bucket limits. The engine refuses more than 65,000 buckets in one request.
GROUP_SIZE = 10000
NESTED_GROUP_SIZE = 1000
MAX_GROUP_SIZE = 60000

_ALIASES = {"countdistinct": "dc", "distinct_count": "dc", "mean": "avg"}
_PERCENTILES = {"median": 50.0, "p50": 50.0, "p90": 90.0, "p95": 95.0, "p99": 99.0}
_STATS_FUNCS = ("sum", "avg", "min", "max")
_NOT_GROUPABLE = frozenset(("_all", "_id", "_file", "_time", "_ingest_time", "_index"))
_NOT_NUMERIC = _NOT_GROUPABLE | frozenset(("_type",))
#: Significant digits kept of an engine percentile, which is an estimate.
PERCENTILE_DIGITS = 4
TIME_FIELD = "_time"
#: Aggregates of `_time` that are its smallest or its largest instant.
_TIME_LOW = ("min", "earliest", "first")
_TIME_HIGH = ("max", "latest", "last")
_EPOCH = datetime.datetime(1970, 1, 1)

Row = List[Any]


def _plain(name: Any, banned: frozenset) -> bool:
    return isinstance(name, str) and name != "" and "*" not in name and name not in banned


def _whole(value: Any) -> Any:
    """An engine float as the number `run_stages` would show: 512.0 -> 512."""
    if isinstance(value, float) and value.is_integer() and abs(value) < 2 ** 53:
        return int(value)
    return value


def _order(value: Any) -> Tuple[int, Any]:
    return sort_key(value) or (2, "")


def _estimate(value: Any) -> Any:
    """An engine percentile, rounded to `PERCENTILE_DIGITS` significant digits."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return value
    number = float(value)
    if number == 0 or not math.isfinite(number):
        return _whole(number)
    digits = PERCENTILE_DIGITS - 1 - int(math.floor(math.log10(abs(number))))
    return _whole(float(round(number, digits)))


def _millis(container: Dict[str, Any], slot: str) -> Optional[int]:
    """The engine's `min` or `max` of `_time` (nanoseconds, as a float) in milliseconds.
    A float holds nanoseconds of this century to about 256 of them; milliseconds are safe."""
    value = (container.get(slot) or {}).get("value")
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(round(float(value) / 1000000.0))


def _event_time(millis: int) -> str:
    """An instant as the engine hands back the `_time` of an event: UTC, `Z`, no trailing
    zeros in the fraction and no fraction for a whole second."""
    moment = _EPOCH + datetime.timedelta(milliseconds=millis)
    text = "%04d-%02d-%02dT%02d:%02d:%02d" % (moment.year, moment.month, moment.day,
                                               moment.hour, moment.minute, moment.second)
    rest = millis % 1000
    if rest:
        text += "." + ("%03d" % rest).rstrip("0")
    return text + "Z"


def _key_value(bucket: Dict[str, Any]) -> Any:
    """The grouping value of a terms bucket."""
    key = bucket.get("key")
    text = bucket.get("key_as_string")
    if text in ("true", "false") and key in (0, 1):
        return text == "true"
    if isinstance(key, bool):
        return key
    return _whole(key)


class _Metrics(object):
    """The metric aggregations for a list of aggregates, and how to read them back."""

    def __init__(self) -> None:
        self.aggs: Dict[str, Any] = {}
        self.readers: List[Callable[[Dict[str, Any], int], Any]] = []
        self.aliases: List[str] = []
        self.approximate = False
        self.numeric_fields: List[str] = []
        self.counted_fields: List[str] = []
        self.values_fields: List[str] = []
        #: Set while reading: a list of values had more than `MAX_VALUES` entries.
        self.values_cut = False
        self._names: Dict[Tuple[str, str], str] = {}
        self._percents: Dict[str, List[float]] = {}

    def _name(self, kind: str, name: str, body: Dict[str, Any]) -> str:
        key = (kind, name)
        if key not in self._names:
            self._names[key] = "%s%d" % (kind[0], len(self._names))
            self.aggs[self._names[key]] = body
        return self._names[key]

    def add(self, agg: Any) -> bool:
        """Plan one aggregate. False when it cannot be pushed down."""
        if not isinstance(agg, ast.Agg) or agg.expr is not None or agg.extra_fields:
            return False
        func = str(agg.func).lower()
        func = _ALIASES.get(func, func)
        arg = agg.arg
        if func in _PERCENTILES:
            func, arg = "percentile", _PERCENTILES[func]
        name = agg.field
        timed = (name is None and func in ("earliest", "latest")) or \
            (name == TIME_FIELD and func in _TIME_LOW + _TIME_HIGH)
        if timed:
            kind = "min" if func in _TIME_LOW else "max"
            slot = self._name(kind, TIME_FIELD, {kind: {"field": TIME_FIELD}})
            # `earliest()` and `latest()` print the instant; the others an event's `_time`.
            show = (lambda millis: format_micros(millis * 1000)) if name is None else _event_time

            def read_time(container: Dict[str, Any], count: int, slot: str = slot,
                          show: Callable[[int], str] = show) -> Any:
                millis = _millis(container, slot)
                return None if millis is None else show(millis)

            self.readers.append(read_time)
        elif func == "count" and name is None:
            self.readers.append(lambda container, count: count)
        elif func == "count":
            # The number of values, which is the number of events when each holds one
            # number: the executor checks that for `counted_fields`.
            if not _plain(name, _NOT_NUMERIC):
                return False
            slot = self._name("stats", name, {"stats": {"field": name}})
            self._numeric(name)
            if name not in self.counted_fields:
                self.counted_fields.append(name)
            self.readers.append(lambda container, count, slot=slot: int(
                (container.get(slot) or {}).get("count") or 0))
        elif func == "values":
            if not _plain(name, _NOT_GROUPABLE):
                return False
            slot = self._name("values", name, {"terms": {"field": name, "size": MAX_VALUES + 1}})
            if name not in self.values_fields:
                self.values_fields.append(name)

            def read_values(container: Dict[str, Any], count: int, slot: str = slot) -> Any:
                terms = container.get(slot) or {}
                buckets = terms.get("buckets") or []
                if len(buckets) > MAX_VALUES or terms.get("sum_other_doc_count"):
                    self.values_cut = True
                shown = sorted((_key_value(bucket) for bucket in buckets), key=_order)
                return shown[:MAX_VALUES] or None

            self.readers.append(read_values)
        elif func == "dc":
            if not _plain(name, _NOT_GROUPABLE):
                return False
            slot = self._name("cardinality", name, {"cardinality": {"field": name}})
            self.approximate = True
            self.readers.append(lambda container, count, slot=slot: int(round(
                (container.get(slot) or {}).get("value") or 0)))
        elif func in _STATS_FUNCS:
            if not _plain(name, _NOT_NUMERIC):
                return False
            slot = self._name("stats", name, {"stats": {"field": name}})
            self._numeric(name)

            def read_stats(container: Dict[str, Any], count: int, slot: str = slot,
                           func: str = func) -> Any:
                stats = container.get(slot) or {}
                if not stats.get("count"):
                    return None
                value = stats.get(func)
                if value is None:
                    return None
                return float(value) if func == "avg" else _whole(value)

            self.readers.append(read_stats)
        elif func == "percentile":
            if not _plain(name, _NOT_NUMERIC) or isinstance(arg, bool) \
                    or not isinstance(arg, (int, float)) or not 0 <= arg <= 100:
                return False
            percents = self._percents.setdefault(name, [])
            slot = self._name("percentiles", name,
                              {"percentiles": {"field": name, "percents": percents}})
            if float(arg) not in percents:
                percents.append(float(arg))
            self._numeric(name)
            self.approximate = True

            def read_percentile(container: Dict[str, Any], count: int, slot: str = slot,
                                wanted: float = float(arg)) -> Any:
                values = (container.get(slot) or {}).get("values") or {}
                for key, value in values.items():
                    try:
                        if float(key) == wanted:
                            return _estimate(value)
                    except (TypeError, ValueError):
                        continue
                return None

            self.readers.append(read_percentile)
        else:
            return False
        self.aliases.append(agg.alias)
        return True

    def _numeric(self, name: str) -> None:
        if name not in self.numeric_fields:
            self.numeric_fields.append(name)

    def values(self, container: Dict[str, Any], count: int) -> Row:
        return [reader(container, count) for reader in self.readers]

    def guards(self, field_tokens: bool = True) -> List[Dict[str, Any]]:
        """Queries that find events where an aggregated field holds text. With a token
        index per field that is any token; without one (the `lean` and `compact` profiles)
        any string in the value column."""
        if field_tokens:
            return [{"wildcard": {name: {"value": "*"}}} for name in self.numeric_fields]
        return [{"range": {name: {"gte": ""}}} for name in self.numeric_fields]


class Pushdown(object):
    """A first stage compiled to engine aggregations.

    aggs: the `aggs` body (may be empty for a plain `count()`).
    columns: the columns `read` returns.
    guards: engine queries; when any of them matches an event inside the filter, the
        engine result would differ from `run_stages` and the executor must scan instead.
    must_be_complete: the result is unusable, not just approximate, when a bucket list
        was cut off (`rare`).
    """

    def __init__(self, aggs: Dict[str, Any], columns: List[str],
                 reader: Callable[[Dict[str, Any]], Tuple[List[Row], bool, bool]],
                 guards: Optional[List[Dict[str, Any]]] = None,
                 must_be_complete: bool = False) -> None:
        self.aggs = aggs
        self.columns = columns
        self.guards = guards or []
        self.must_be_complete = must_be_complete
        #: Group-by fields. An event that holds a string of 255 bytes or more in one of them
        #: is in no bucket; the executor counts those events through `_long`.
        self.long_fields: List[str] = []
        #: Dynamic fields the plan groups by, and those it reads as numbers. A string in
        #: timestamp form is a date in the engine: a group key shows it in UTC, and it is
        #: not text for the guards. The executor does not push down when one may be there.
        self.group_fields: List[str] = []
        self.numeric_fields: List[str] = []
        #: The guards that find a string of 255 bytes or more in an aggregated field.
        self.long_guards: List[Dict[str, Any]] = []
        #: Fields of a `count(f)`: the rows hold the number of values, which is the number
        #: of events only when every event that holds the field holds one number there.
        self.counted_fields: List[str] = []
        #: Fields of a `values(f)`: right when they hold text only. `values_cut` is set by
        #: reading a response in which a list had more than `MAX_VALUES` distinct values.
        self.values_fields: List[str] = []
        self.values_cut = False
        self._metrics: Any = None
        #: For `stats ... by`: after reading a response, `docs` holds the number of events
        #: of each row's group, `other` the events of the groups a cut list left out, and
        #: `groups_cut` says whether a list of groups was cut.
        self.groups_seen: Optional[Dict[str, Any]] = None
        self.groups_cut = False
        #: For `stats` and `timechart` with a group-by: the size a list of groups is cut
        #: at. When one was cut (`read_detail`), groups are missing from the table.
        self.group_limit: Optional[int] = None
        self._reader = reader

    def numbers_only(self) -> None:
        """The caller knows that the aggregated fields hold numbers and nothing else: the
        guards that look for text are dropped. A string of 255 bytes or more shows in no
        list of kinds, so those guards stay."""
        self.guards = list(self.long_guards)

    def read(self, response: Dict[str, Any]) -> Tuple[List[str], List[Row], bool]:
        """`(columns, rows, approximate)` from the engine's response."""
        columns, rows, approximate, cut_off = self.read_detail(response)
        return columns, rows, approximate

    def read_detail(self, response: Dict[str, Any]) -> Tuple[List[str], List[Row], bool, bool]:
        """Like `read`, with a fourth value: was a bucket list cut off at its size limit
        (so that groups are missing, not just estimated)?"""
        if self._metrics is not None:
            self._metrics.values_cut = False
        rows, approximate, cut_off = self._reader(response)
        self.groups_cut = bool(cut_off)
        self.values_cut = bool(self._metrics is not None and self._metrics.values_cut)
        return list(self.columns), rows, approximate or cut_off or self.values_cut, cut_off

    def _follow(self, metrics: "_Metrics") -> "Pushdown":
        self._metrics = metrics
        self.counted_fields = list(metrics.counted_fields)
        self.values_fields = list(metrics.values_fields)
        return self


def _total(response: Dict[str, Any]) -> int:
    total = (response.get("hits") or {}).get("total")
    if isinstance(total, dict):
        total = total.get("value")
    return int(total or 0)


def _terms(name: str, size: int, inner: Dict[str, Any]) -> Dict[str, Any]:
    body: Dict[str, Any] = {"terms": {"field": name, "size": size}}
    if inner:
        body["aggs"] = inner
    return body


def _cut_off(terms: Dict[str, Any], size: int) -> bool:
    return bool(terms.get("sum_other_doc_count")) or len(terms.get("buckets") or []) >= size


def _group_sizes(count: int) -> List[int]:
    return [GROUP_SIZE] if count == 1 else [NESTED_GROUP_SIZE] * count


def _nest(fields: List[str], sizes: List[int], inner: Dict[str, Any]) -> Dict[str, Any]:
    """Nested terms aggregations g0 > g1 > ... around the metric aggregations."""
    for level in range(len(fields) - 1, -1, -1):
        inner = {"g%d" % level: _terms(fields[level], sizes[level], inner)}
    return inner


def _walk(container: Dict[str, Any], sizes: List[int], level: int, prefix: Row,
          out: List[Tuple[Row, Dict[str, Any]]], state: Dict[str, Any]) -> None:
    """Collect `(group values, innermost bucket)` and note cut-off lists and what they hid."""
    terms = container.get("g%d" % level) or {}
    if _cut_off(terms, sizes[level]):
        state["cut"] = True
    if level == len(sizes) - 1:
        state["other"] += int(terms.get("sum_other_doc_count") or 0)
    for bucket in terms.get("buckets") or []:
        values = prefix + [_key_value(bucket)]
        if level == len(sizes) - 1:
            out.append((values, bucket))
        else:
            _walk(bucket, sizes, level + 1, values, out, state)


def _plan_stats(stage: ast.Stats, field_tokens: bool = True) -> Optional[Pushdown]:
    by = list(stage.by or ())
    metrics = _Metrics()
    if len(by) > 2 or not stage.aggs or not all(metrics.add(agg) for agg in stage.aggs):
        return None
    if not all(_plain(name, _NOT_GROUPABLE) for name in by):
        return None
    columns = by + metrics.aliases
    if len(set(columns)) != len(columns) or any("*" in name or not name for name in columns):
        return None
    if not by:
        def read_one(response: Dict[str, Any]) -> Tuple[List[Row], bool, bool]:
            container = response.get("aggregations") or {}
            return [metrics.values(container, _total(response))], metrics.approximate, False

        return Pushdown(dict(metrics.aggs), columns, read_one, metrics.guards(field_tokens))._follow(metrics)
    sizes = _group_sizes(len(by))

    seen: Dict[str, Any] = {"docs": [], "other": 0}

    def read_groups(response: Dict[str, Any]) -> Tuple[List[Row], bool, bool]:
        found: List[Tuple[Row, Dict[str, Any]]] = []
        state = {"cut": False, "other": 0}
        _walk(response.get("aggregations") or {}, sizes, 0, [], found, state)
        found.sort(key=lambda item: tuple(_order(value) for value in item[0]))
        rows = [values + metrics.values(bucket, int(bucket.get("doc_count") or 0))
                for values, bucket in found]
        seen["docs"] = [int(bucket.get("doc_count") or 0) for _, bucket in found]
        seen["other"] = state["other"]
        return rows, metrics.approximate, state["cut"]

    plan = Pushdown(_nest(by, sizes, dict(metrics.aggs)), columns, read_groups,
                    metrics.guards(field_tokens))
    plan.group_limit = sizes[0]
    plan.groups_seen = seen
    return plan._follow(metrics)


def _plan_timechart(stage: ast.Timechart, field_tokens: bool = True) -> Optional[Pushdown]:
    span = stage.span_seconds
    if isinstance(span, bool) or not isinstance(span, (int, float)) or span <= 0:
        return None
    millis = span * 1000
    if millis != int(millis) or millis < 1:
        return None
    interval = "%ds" % int(span) if span == int(span) else "%dms" % int(millis)
    metrics = _Metrics()
    if not stage.aggs or not all(metrics.add(agg) for agg in stage.aggs):
        return None
    by = [stage.by] if stage.by is not None else []
    if not all(_plain(name, _NOT_GROUPABLE) for name in by):
        return None
    columns = ["_time"] + by + metrics.aliases
    if len(set(columns)) != len(columns) or any("*" in name or not name for name in columns):
        return None
    sizes = _group_sizes(1) if by else []
    inner = _nest(by, sizes, dict(metrics.aggs)) if by else dict(metrics.aggs)
    histogram: Dict[str, Any] = {"date_histogram": {"field": "_time", "fixed_interval": interval}}
    if inner:
        histogram["aggs"] = inner

    def read(response: Dict[str, Any]) -> Tuple[List[Row], bool, bool]:
        buckets = ((response.get("aggregations") or {}).get("t") or {}).get("buckets") or []
        rows: List[Tuple[Tuple[Any, ...], Row]] = []
        cut = False
        for bucket in buckets:
            if not bucket.get("doc_count"):
                continue  # the engine fills the gaps between buckets; run_stages does not
            start = int(bucket["key"]) * 1000
            stamp = format_micros(start)
            if not by:
                rows.append(((start,), [stamp] + metrics.values(bucket, int(bucket["doc_count"]))))
                continue
            found: List[Tuple[Row, Dict[str, Any]]] = []
            state = {"cut": False, "other": 0}
            _walk(bucket, sizes, 0, [], found, state)
            cut = cut or state["cut"]
            for values, inner_bucket in found:
                rows.append(((start, _order(values[0])), [stamp] + values + metrics.values(
                    inner_bucket, int(inner_bucket.get("doc_count") or 0))))
        rows.sort(key=lambda item: item[0])
        return [row for _, row in rows], metrics.approximate, cut

    plan = Pushdown({"t": histogram}, columns, read, metrics.guards(field_tokens))
    plan.group_limit = sizes[0] if by else None
    return plan._follow(metrics)


def _plan_top(stage: ast.Top) -> Optional[Pushdown]:
    fields = list(stage.fields or ())
    if not 1 <= len(fields) <= 2 or not all(_plain(name, _NOT_GROUPABLE) for name in fields):
        return None
    if isinstance(stage.n, bool) or not isinstance(stage.n, int):
        return None
    columns = fields + ["count", "percent"]
    if len(set(columns)) != len(columns):
        return None
    wanted = max(stage.n, 0)
    if len(fields) == 1:
        sizes = [min(max(wanted, GROUP_SIZE if stage.rare else NESTED_GROUP_SIZE), MAX_GROUP_SIZE)]
    else:
        sizes = _group_sizes(2)
    sign = 1 if stage.rare else -1

    def read(response: Dict[str, Any]) -> Tuple[List[Row], bool, bool]:
        found: List[Tuple[Row, Dict[str, Any]]] = []
        state = {"cut": False, "other": 0}
        _walk(response.get("aggregations") or {}, sizes, 0, [], found, state)
        counted = [(values, int(bucket.get("doc_count") or 0)) for values, bucket in found]
        total = sum(count for _, count in counted) + state["other"]
        counted.sort(key=lambda item: (sign * item[1], tuple(_order(value) for value in item[0])))
        rows = [values + [count, round_half_up(100.0 * count / total, 2)]
                for values, count in counted[:wanted]]
        return rows, False, state["cut"]

    return Pushdown(_nest(fields, sizes, {}), columns, read, [], must_be_complete=bool(stage.rare))


def _stage_fields(stage: Any) -> List[str]:
    """The fields of events that a `stats`, `timechart` or `top` stage groups by or
    aggregates. Reserved fields are left out: their columns are on every profile."""
    names: List[Any] = []
    if isinstance(stage, ast.Stats):
        names.extend(stage.by or ())
    elif isinstance(stage, ast.Timechart):
        names.append(stage.by)
    elif isinstance(stage, ast.Top):
        names.extend(stage.fields or ())
    for agg in getattr(stage, "aggs", None) or ():
        names.append(getattr(agg, "field", None))
        names.extend(getattr(agg, "extra_fields", None) or ())
    return [name for name in names if isinstance(name, str) and name and not name.startswith("_")]


def plan_pushdown(stage: Any, caps: Any = None) -> Optional[Pushdown]:
    """A plan for a first stage that the engine can aggregate, else None.

    `caps` is the `trailgrep.engine.IndexCaps` of the indexes to search; None means `full`.
    Aggregations read value columns. Where the profile keeps one for every field, only
    the guards differ. Where it keeps them for some roots only (`caps.columns`, the
    `slim` profile), there is no plan for a stage that groups by or aggregates a field
    outside them: the executor reads the events instead.
    No value column holds a string of 255 bytes or more: with `long_paths` a guard finds
    such strings in aggregated fields, and `long_fields` names the group-by fields."""
    field_tokens = True if caps is None else bool(caps.field_tokens)
    long_paths = True if caps is None else bool(getattr(caps, "long_paths", True))
    if not all(has_column(caps, name) for name in _stage_fields(stage)):
        return None  # the engine keeps no value column to group or aggregate by
    plan = None  # type: Optional[Pushdown]
    groups = []  # type: List[Any]
    if isinstance(stage, ast.Stats):
        plan, groups = _plan_stats(stage, field_tokens), list(stage.by or ())
    elif isinstance(stage, ast.Timechart):
        plan, groups = _plan_timechart(stage, field_tokens), [stage.by] if stage.by else []
    elif isinstance(stage, ast.Top):
        plan, groups = _plan_top(stage), list(stage.fields)
    if plan is not None and (plan.counted_fields or plan.values_fields) and not long_paths:
        return None
    if plan is not None:
        plan.group_fields = [name for name in groups if not name.startswith("_")]
        plan.numeric_fields = [next(iter(next(iter(guard.values())))) for guard in plan.guards]
    if plan is not None and long_paths:
        plan.long_guards = [{"term": {LONG_FIELD: name}} for name in plan.numeric_fields]
        plan.guards = plan.guards + plan.long_guards
        plan.long_fields = list(plan.group_fields)
    return plan
