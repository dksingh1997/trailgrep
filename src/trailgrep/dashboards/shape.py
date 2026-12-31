"""Turn a query result into what one chart draws, so the web app does no data shaping.

    shape("line", result, parsed, options, start, end) -> {"kind": "line", "x": [...],
                                                           "series": [{"name", "values"}]}

One shape per chart type:

| kind | data |
|---|---|
| `stat` | `value`, `label`, `unit`, `sparkline` (`[{"t", "v"}]` or None) |
| `table` | `columns` (`[{"name", "type"}]`), `rows`, `total_rows`, `truncated` |
| `bar` | `categories`, `series` (`[{"name", "values"}]`), `stacked`; over time: `x`, `time: true` |
| `line`, `area` | `x` (bucket starts), `series`, `span_seconds`, `stacked` |
| `pie` | `slices` (`[{"name", "value"}]`), `total` |
| `heatmap` | `x`, `y`, `cells` (`[[x index, y index, value]]`), `fill`, `min`, `max` |
| `map-table` | `rows` (`[{"code", "value", "share"}]`), `total`, `max` |

`series[i].values` lines up with `x` or `categories`. A time chart gets every bucket of
the range, with 0 for counts and sums and null for other aggregates where there were no
events. A result that does not fit the chart (no numeric column for a bar chart) comes
back as a `table` with a `note` saying why. Country names are not included: the web app
has them (`Intl.DisplayNames`); `code` is the ISO code the events carry. The events
that carry none are a row of the map table too, with `code: null` and `name: "Unknown"`:
they count in the total and in every share.

A shape never gives a part of the result as the whole of it. A number is made from
every row the query returned, and a shape that leaves rows out says so:

- `truncated`: rows, groups, columns or series of the result are not in the shape.
- `total_rows` (a table): how many rows there are in all. For events that is the number
  of matching events when the engine counted them; `at_least: true` says that it is a
  lower bound, because more events match than were read and nothing counted them.
- `at_least: true` on a `stat`: the number counts the events that were read, and more
  match. The runner asks the query for its count then; see `events_counted`.
- `sparkline_cut` on a `stat` (`{"kept", "of"}`): the trend line holds the last `kept`
  of `of` points. The number is still made from all of them.
- `total_rows` on a `stat`: the result has that many rows, more than one, and the
  number is the first row's.
- `untimed_rows` (a chart over time): that many rows have no time that can be read, so
  they have no place on the axis. `truncated` is true with it.
- `shown_series` on a `stat` (`{"name", "of"}`): the result has `of` series over time,
  their values cannot be made into one, and the number is the series `name`.
- `note`: the same in a sentence for the reader, and why a result that does not fit
  its chart is shown as a table. Whoever draws the shape prints it beside the drawing.

A row is never drawn over another. Every field the query groups by is a part of what a
row is, so a chart that has an axis and a series joins the fields that are left into
the name of the series (`a / b`). Rows that still fall on one mark (two values that
read the same, or a grouping field that a later stage took away) are put together as
the aggregate allows: counts and sums are added, and of maxima and minima the largest
and the smallest is kept. Any other aggregate has no value for several rows together:
the result is then shown as a table, with a `note`.

Values are added to each other only when they add up to something. That is so for a
count and for a sum, also when a later stage renames it, multiplies it by a number
(`eval gb = round(bytes / 1073741824, 1)`) or adds two of them (`eval all = in + out`),
and for nothing else: the average of two groups is not the sum of their averages.

- `additive` on a chart with series (`bar`, `line`, `area`) says which it is. Whoever
  draws the chart stacks the series, adds some of them into one, or prints their total
  only when it is true. `stacked` is never true without it; a panel that asked for a
  stack of several series and does not get one is told so in a `note`.
- A pie and a map table show the parts of a whole. A value that is not a count or a sum
  has no whole, and neither has a result with a value below zero: both are shown as a
  table, with a `note`. Their `total` and every `share` are made from every row of the
  result, also from the rows beyond `TRAILGREP_DASHBOARD_CHART_ROWS`.
- `fill` on a heat map is what a cell that is not in `cells` holds: 0 where no event
  means a count of none, and null where it means that there is no value.
"""

import collections
import os
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.core.flatten import flatten
from trailgrep.core.timeutil import TimeError, parse_time
from trailgrep.query import ast
from trailgrep.store import timestamp

__all__ = ["shape", "events_counted", "whole_number", "MAX_ROWS", "MAX_ROWS_VARIABLE",
           "DEFAULT_TABLE_ROWS"]


def whole_number(variable: str, default: int, least: int, most: int) -> int:
    """A whole number from the environment, read once when the program starts: the
    default when the variable is not set or is no whole number, and never outside
    `least` to `most`."""
    text = os.environ.get(variable, "").strip()
    try:
        found = int(text) if text else default
    except ValueError:
        found = default
    return max(least, min(found, most))


#: The most rows of a result that a chart draws, the most rows a table returns
#: (`options.rows`) and the most points of a trend line:
#: `TRAILGREP_DASHBOARD_CHART_ROWS`, from 100 to 100,000. A result with more rows says
#: `truncated`; a number and `total_rows` are made from every row all the same.
MAX_ROWS_VARIABLE = "TRAILGREP_DASHBOARD_CHART_ROWS"
DEFAULT_MAX_ROWS = 5000
MAX_ROWS_RANGE = (100, 100000)
MAX_ROWS: int = whole_number(MAX_ROWS_VARIABLE, DEFAULT_MAX_ROWS, *MAX_ROWS_RANGE)
DEFAULT_TABLE_ROWS = 100
MAX_BUCKETS = 2000
DEFAULT_SERIES = 10
DEFAULT_CATEGORIES = 20
DEFAULT_SLICES = 10
NONE_LABEL = "(none)"
OTHER_LABEL = "Other"
#: The row of a map table for the events that carry no country code.
UNKNOWN_LABEL = "Unknown"
#: Aggregates that are 0, not unknown, where no event fell in a bucket.
_ZERO_FILL = ("count", "sum", "dc")
#: Aggregates whose values may be added up (into "Other", or a total).
_ADDITIVE = ("count", "sum")
#: How the values of several series in one bucket become the value of the bucket. An
#: aggregate that is not here (an average, a distinct count, a percentile) has no value
#: across series that could be made from the values of each.
_ACROSS = {"count": sum, "sum": sum, "max": max, "min": min}  # type: Dict[str, Callable]
_EVENT_COLUMNS = ("_time", "_type", "ecs.event.action", "ecs.event.outcome", "ecs.user.name",
                  "ecs.source.ip")
#: An instant as a query writes it. A `_time` that a later stage made into something
#: else (words, a number) is not one, and a table gives it as the text it is.
_INSTANT = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d")


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _label(value: Any) -> str:
    if value is None or value == "":
        return NONE_LABEL
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ", ".join(_label(item) for item in value)
    return str(value)


def _epoch(value: Any) -> Optional[float]:
    if _number(value):
        return float(value)
    if not isinstance(value, str):
        return None
    try:
        return parse_time(value).timestamp()
    except (TimeError, ValueError, OverflowError, TypeError):
        return None


def _bucket(epoch: float) -> str:
    return timestamp(epoch)[:19] + "Z"


def _name(row: Sequence[Any], places: Sequence[int]) -> str:
    """What a row is called over several columns: their values, joined."""
    return " / ".join(_label(row[place]) for place in places)


def _say(out: Dict[str, Any], sentence: str) -> Dict[str, Any]:
    """Add a sentence for the reader to a shape (`note`)."""
    out["note"] = "%s %s" % (out["note"], sentence) if out.get("note") else sentence
    return out


def _rows_word(count: int, one: str, many: str) -> str:
    return "1 row of the result %s" % one if count == 1 else \
        "%d rows of the result %s" % (count, many)


def _constant(expr: Any) -> bool:
    """A number that is the same for every row: one the query writes (`1024`, `-1`), or
    one it names with `let` (`$unit`, `toscalar(...)`)."""
    if isinstance(expr, ast.Unary) and expr.op == "-":
        return _constant(expr.operand)
    if isinstance(expr, (ast.Var, ast.ToScalar)):
        return True
    return isinstance(expr, ast.Lit) and _number(expr.value)


def _zero(expr: Any) -> bool:
    return isinstance(expr, ast.Lit) and _number(expr.value) and expr.value == 0


#: Functions that give a count or a sum in whole steps: what they give still adds up.
_ROUNDING = ("round", "floor", "ceil")


class _Table(object):
    """A result as columns and rows, with what the query says about them."""

    def __init__(self, result: Any, parsed: Optional[ast.Query], options: Mapping[str, Any]):
        self.options = options
        self.events = None  # type: Optional[List[Dict[str, Any]]]
        #: Events only. `more`: matching events remain beyond the ones that were read.
        #: `matched`: how many events the query returns in all, None when nothing says.
        self.more = False
        self.matched = None  # type: Optional[int]
        if getattr(result, "columns", None) is None:
            self.events = list(getattr(result, "events", None) or [])
            self.columns, self.rows = self._from_events(self.events, options)
            self.more, self.matched = _event_count(result, parsed, len(self.events))
        else:
            self.columns = list(result.columns)
            self.rows = [list(row) for row in (result.rows or [])]
        #: Every row of the result. A chart draws the first `MAX_ROWS` of them (`rows`);
        #: a number or a total is made from all of them.
        self.every = self.rows
        self.total = len(self.every)
        self.truncated = self.total > MAX_ROWS
        if self.truncated:
            self.rows = self.every[:MAX_ROWS]
        #: Column -> the aggregate whose values it holds. A column that a later stage
        #: computes is here only when it is made of counts and sums so that it adds up
        #: as they do (`_adds_up`; it is a `sum` then): of anything else nobody knows
        #: what its values are, and they are not added, stacked or made into shares.
        self.funcs = {}  # type: Dict[str, str]
        #: The columns the query makes as numbers: trusted when the result has no rows.
        self.numbers = set()  # type: set
        self.by = []  # type: List[str]
        self.span = None  # type: Optional[int]
        for stage in (parsed.stages if parsed is not None else ()):
            if isinstance(stage, ast.Timechart):
                self.span = int(stage.span_seconds)
                self.by = [stage.by] if stage.by else []
                self.funcs = {agg.alias: agg.func for agg in stage.aggs}
                self.numbers = set(self.funcs)
            elif isinstance(stage, ast.Stats):
                self.span = None
                self.by = list(stage.by)
                self.funcs = {agg.alias: agg.func for agg in stage.aggs}
                self.numbers = set(self.funcs)
            elif isinstance(stage, ast.Top):
                self.span = None
                self.by = list(stage.fields)
                self.funcs = {"count": "count"}
                self.numbers = set(self.funcs)
            elif isinstance(stage, ast.Rename):
                for old, new in stage.pairs:
                    self._renamed(old, new)
            elif isinstance(stage, ast.Eval):
                self._computed(stage.name, stage.expr)
            elif isinstance(stage, ast.Lookup):
                # The columns a lookup is told to bring hold what the table holds, also
                # where an aggregate had that name. A lookup that names none, and a
                # join, bring every column of a table that the query does not show:
                # which ones is not known here, and an aggregate keeps its name.
                for name in (stage.output or ()):
                    self.funcs.pop(name, None)

    def _renamed(self, old: str, new: str) -> None:
        """A later stage calls the column `old` `new`: it is the same grouping field or
        the same aggregate under another name."""
        self.by = [new if name == old else name for name in self.by]
        func = self.funcs.pop(old, None)
        self.funcs.pop(new, None)       # what was called `new` before is gone
        if func is not None:
            self.funcs[new] = func
        if old in self.numbers:
            self.numbers.discard(old)
            self.numbers.add(new)

    def _adds_up(self, expr: Any) -> bool:
        """True when what `expr` computes adds up as a count or a sum does: one of them
        or its negative, one times a number or divided by one that is the same for
        every row, two of them added or subtracted, and any of these rounded or with a
        0 where there is no value (`coalesce(bytes, 0)`). Nothing else that a query
        computes is known to: not a count with a number added to it, not two columns
        multiplied, not an average of anything."""
        if isinstance(expr, ast.Col):
            return self.additive(expr.name)
        if isinstance(expr, ast.Unary) and expr.op == "-":
            return self._adds_up(expr.operand)
        if isinstance(expr, ast.Call) and expr.name in _ROUNDING and expr.args:
            return self._adds_up(expr.args[0])
        if isinstance(expr, ast.Call) and expr.name == "coalesce":
            parts = [arg for arg in expr.args if not _zero(arg)]
            return bool(parts) and all(self._adds_up(arg) for arg in parts)
        if isinstance(expr, ast.Binary):
            if expr.op in ("+", "-"):
                return self._adds_up(expr.left) and self._adds_up(expr.right)
            if expr.op == "*":
                return (_constant(expr.right) and self._adds_up(expr.left)) or \
                    (_constant(expr.left) and self._adds_up(expr.right))
            if expr.op == "/":
                return _constant(expr.right) and self._adds_up(expr.left)
        return False

    def _computed(self, name: str, expr: Any) -> None:
        """A later stage computes the column `name`. It adds up only when it is made of
        counts and sums in a way that does (`_adds_up`); any other expression makes
        values that nobody knows how to put together, also when it writes over an
        aggregate of the same name."""
        if self._adds_up(expr):
            self.funcs[name] = "sum"
            self.numbers.add(name)
        else:
            self.funcs.pop(name, None)

    @staticmethod
    def _from_events(events: Sequence[Dict[str, Any]],
                     options: Mapping[str, Any]) -> Tuple[List[str], List[List[Any]]]:
        flat = [flatten(event) for event in events]
        wanted = options.get("columns")
        if isinstance(wanted, list) and all(isinstance(item, str) for item in wanted) \
                and wanted:
            columns = list(wanted)
        else:
            present = set()
            for item in flat:
                present.update(item)
            columns = [name for name in _EVENT_COLUMNS if name in present]
            if len(columns) < 3 and flat:
                for name in flat[0]:
                    if name not in columns and len(columns) < 6:
                        columns.append(name)
        rows = []
        for item in flat:
            row = []
            for name in columns:
                leaves = item.get(name) or []
                row.append(leaves[0] if len(leaves) == 1 else list(leaves) if leaves else None)
            rows.append(row)
        return columns, rows

    def index(self, name: Any) -> Optional[int]:
        return self.columns.index(name) if name in self.columns else None

    def column(self, name: str) -> List[Any]:
        place = self.columns.index(name)
        return [row[place] for row in self.rows]

    def numeric(self) -> List[str]:
        """Columns whose values are all numbers (or null), with at least one number."""
        found = []
        for place, name in enumerate(self.columns):
            if name == "_time":
                continue
            values = [row[place] for row in self.rows if row[place] is not None]
            if values and all(_number(value) for value in values):
                found.append(name)
        if not self.rows:   # no rows: trust the query for which columns are numbers
            found = [name for name in self.columns if name in self.numbers]
        return found

    def values_columns(self) -> List[str]:
        """The columns to draw: `options.y`, else the numeric columns."""
        wanted = self.options.get("y")
        if isinstance(wanted, str):
            wanted = [wanted]
        numeric = self.numeric()
        if isinstance(wanted, list):
            picked = [name for name in wanted if name in numeric]
            if picked:
                return picked
        grouped = [name for name in numeric if name not in self.by]
        return [name for name in grouped if name != "percent"] or grouped

    def _named(self, option: str) -> Optional[str]:
        name = self.options.get(option)
        return name if isinstance(name, str) and name in self.columns and name != "_time" \
            else None

    def category_columns(self) -> List[str]:
        """The columns that name things, the one for the axis first.

        `options.x` names the axis and `options.series` what splits it. Every other
        field the query groups by follows: a row is one combination of all of them, so a
        chart that left one out would draw several rows as one. Without a `by` in the
        query: the columns the options name, else every column that is not a number."""
        axis, split = self._named("x"), self._named("series")
        by = [name for name in self.by if name in self.columns and name != "_time"]
        if not by and axis is None and split is None:
            numeric = set(self.values_columns())
            by = [name for name in self.columns if name != "_time" and name not in numeric]
        names = []  # type: List[str]
        if axis is not None:
            names.append(axis)
        elif split is not None:
            # only the split is named: the axis is the first field it leaves
            names.extend([name for name in by if name != split][:1])
        if split is not None and split not in names:
            names.append(split)
        return names + [name for name in by if name not in names]

    def split_columns(self) -> List[str]:
        """For a chart whose axis is time: the columns that name the series, the one
        `options.series` names first."""
        names = self.category_columns()
        split = self._named("series")
        if split in names:
            names.remove(split)
            names.insert(0, split)
        return names

    def fill(self, name: str) -> Any:
        return 0 if self.funcs.get(name) in _ZERO_FILL else None

    def additive(self, name: str) -> bool:
        return self.funcs.get(name) in _ADDITIVE


class _Marks(object):
    """Which marks of a chart (a bar of a series, a point of a line, a cell) hold the
    value of a row already, so that no row is drawn over another.

    A second row for a mark is put together with the first as the aggregate allows
    (`_ACROSS`): two counts or two sums are added, because together the two rows are
    that many, and of two maxima the larger is the maximum of both. Any other aggregate
    has no value for the two together, so the chart cannot be drawn: `clash` names the
    column then, and the result is shown as a table that says why (`table`). A row
    without a number has nothing to draw and takes no mark."""

    def __init__(self, table: _Table, mark: str):
        self.source, self.mark = table, mark
        self.taken = set()  # type: set
        self.clash = None  # type: Optional[str]

    def put(self, slot: Any, name: str, held: Any, value: Any) -> Any:
        """What the mark `slot` holds once a row's `value` of the column `name` is put
        there; `held` is what it holds now."""
        if not _number(value):
            return held if slot in self.taken else value
        if slot not in self.taken:
            self.taken.add(slot)
            return value
        across = _ACROSS.get(self.source.funcs.get(name, ""))
        if across is None:
            self.clash = self.clash or name
            return held
        return across((held, value))

    def table(self) -> Dict[str, Any]:
        return _as_table(
            self.source,
            "Several rows of this result fall on the same %s, and their values of `%s` "
            "cannot be made into one. The result is shown as a table."
            % (self.mark, self.clash))


def _event_count(result: Any, parsed: Optional[ast.Query],
                 read: int) -> Tuple[bool, Optional[int]]:
    """(more events match than were read, how many events the query returns in all).

    The count is known in two cases. The engine counted the matches of a filter on its
    own: a query without stages, `exact` and not stopped early; then `meta.matched` is
    that count. Or nothing was cut: every event the query returns is among the ones
    read. In every other case it is None. `meta.matched` is not the count then: it is
    the events read so far when the filter was checked row by row, and the events the
    filter matched, before `where`, `dedup` or `head` took some away, when the query has
    stages. Without the parsed query nobody can tell which, so it is not trusted."""
    meta = getattr(result, "meta", None) or {}
    stopped = bool(meta.get("partial")) or bool(meta.get("unacknowledged"))
    more = stopped or bool(meta.get("more")) or bool(meta.get("truncated"))
    matched = meta.get("matched")
    plain = parsed is not None and not parsed.stages
    if plain and meta.get("exact") is True and not stopped and _number(matched) \
            and int(matched) >= read:
        return more, int(matched)
    return more, None if more else read


def events_counted(data: Mapping[str, Any]) -> bool:
    """False for a `stat` over events whose number is only the events that were read
    (`at_least`): whoever holds the query can ask it for the count (`... | count`)."""
    return not (data.get("kind") == "stat" and data.get("at_least") is True)


def _limit(options: Mapping[str, Any], default: int, top: int = 200) -> int:
    value = options.get("limit")
    if _number(value) and int(value) >= 1:
        return min(int(value), top)
    return default


def _as_table(table: _Table, note: Optional[str] = None) -> Dict[str, Any]:
    wanted = table.options.get("rows")
    limit = min(int(wanted), MAX_ROWS) if _number(wanted) and int(wanted) >= 1 \
        else DEFAULT_TABLE_ROWS
    numeric = set(table.numeric())
    # `time` promises an instant in every row: whoever draws the table prints it as one.
    timed = "_time" in table.columns and all(
        value is None or (isinstance(value, str) and _INSTANT.match(value))
        for value in table.column("_time"))
    columns = [{"name": name, "type": "time" if name == "_time" and timed else
                "number" if name in numeric else "text"} for name in table.columns]
    # How many rows there are, not how many of them a chart may draw.
    out = {"kind": "table", "columns": columns, "rows": table.rows[:limit],
           "total_rows": table.total,
           "truncated": table.truncated or table.total > limit}  # type: Dict[str, Any]
    if table.events is not None and table.more:
        # The query was cut before this table was: more events match than it read.
        out["truncated"] = True
        if table.matched is not None:
            out["total_rows"] = max(table.total, table.matched)
        else:
            out["at_least"] = True
    if note:
        out["note"] = note
    return out


def _stat(table: _Table) -> Dict[str, Any]:
    unit = table.options.get("unit") if isinstance(table.options.get("unit"), str) else None
    if table.events is not None:
        out = {"kind": "stat", "label": "events", "unit": unit, "sparkline": None,
               "value": len(table.events) if table.matched is None
               else table.matched}  # type: Dict[str, Any]
        if table.matched is None:
            out["at_least"] = True      # the events read; more match (`_event_count`)
        return out
    wanted = table.options.get("value")
    names = table.values_columns()
    name = wanted if isinstance(wanted, str) and wanted in table.columns else \
        names[0] if names else None
    if name is None:
        return _as_table(table, "This query's result has no number to show; it is shown "
                                "as a table.")
    if "_time" in table.columns:
        return _stat_over_time(table, name, unit)
    values = table.column(name)
    value = values[0] if values else table.fill(name)
    out = {"kind": "stat", "value": value, "label": name, "unit": unit, "sparkline": None}
    if table.total > 1:
        out["total_rows"] = table.total     # the number is the first row's, of this many
    return out


def _moment(value: Any) -> Any:
    """What tells one bucket from another: the instant, or the value as it is written
    when it is no time that can be read."""
    epoch = _epoch(value)
    return epoch if epoch is not None else "?" + _label(value)


def _trend(rows: Sequence[Sequence[Any]], time_at: int, place: int, additive: bool,
           name: str, unit: Optional[str]) -> Dict[str, Any]:
    """The number and the trend line of rows that are one bucket each. The number is
    made from every row, also from those the line has no room for: a sum of the first
    buckets is not the sum."""
    known = [row[place] for row in rows if _number(row[place])]
    if additive:
        value = sum(known) if known else 0
    else:
        value = known[-1] if known else None
    drawn = rows[-MAX_ROWS:]            # the newest: the line ends where the range does
    out = {"kind": "stat", "value": value, "label": name, "unit": unit,
           "sparkline": [{"t": row[time_at], "v": row[place]} for row in drawn]}
    if len(drawn) < len(rows):
        out["sparkline_cut"] = {"kept": len(drawn), "of": len(rows)}
    return out


def _stat_over_time(table: _Table, name: str, unit: Optional[str]) -> Dict[str, Any]:
    """A number over a time chart, with the buckets as its trend line.

    With a `by` field the result has a row for each series in each bucket. The rows of
    one bucket are put together as the aggregate allows (`_ACROSS`): the line then has
    one point for a bucket, and the number is the value over all the series. An
    aggregate that cannot be put together shows one series, the one of the last row,
    and says which; without a column that tells the series apart, the result is shown
    as a table."""
    place, time_at = table.columns.index(name), table.columns.index("_time")
    rows = table.every
    moments = [_moment(row[time_at]) for row in rows]
    if len(set(moments)) == len(rows):
        return _trend(rows, time_at, place, table.additive(name), name, unit)
    across = _ACROSS.get(table.funcs.get(name, ""))
    if across is not None:
        buckets = collections.OrderedDict()  # type: Any   # moment -> [time, value]
        for moment, row in zip(moments, rows):
            value = row[place] if _number(row[place]) else None
            held = buckets.setdefault(moment, [row[time_at], None])
            if value is not None:
                held[1] = value if held[1] is None else across((held[1], value))
        return _trend(list(buckets.values()), 0, 1, table.additive(name), name, unit)
    split = [table.columns.index(item) for item in table.split_columns()]
    if not split:
        return _as_table(table, "Several rows of this result have the same time, and `%s` "
                                "cannot be made into one value for them; the result is "
                                "shown as a table." % name)
    names = [_name(row, split) for row in rows]
    series = list(collections.OrderedDict.fromkeys(names))
    shown = names[-1]
    out = _trend([row for row, label in zip(rows, names) if label == shown], time_at, place,
                 False, "%s: %s" % (shown, name), unit)
    out["shown_series"] = {"name": shown, "of": len(series)}
    return _say(out, "This number is the series %s, one of %d in the result: `%s` cannot "
                     "be made into one value across series. Filter the query to choose a "
                     "series, or leave `by` out." % (shown, len(series), name))


def _axis(table: _Table, start: Optional[int],
          end: Optional[int]) -> Tuple[List[str], Dict[float, int]]:
    """The time axis: every bucket of the range when the span is known, else the
    buckets the result has. Returns the labels and epoch -> place. Every time of the
    result that can be read has a place: a result whose times do not lie on the buckets
    of the span (a later stage changed them) gets the axis of its own times."""
    times = [_epoch(value) for value in table.column("_time")]
    known = sorted(set(value for value in times if value is not None))
    span = table.span
    if span and (known or (start is not None and end is not None)):
        first = start if start is not None else known[0]
        last = end if end is not None else known[-1]
        if known:
            first, last = min(first, known[0]), max(last, known[-1])
        first = int(first) - int(first) % span
        last = int(last) - int(last) % span
        if end is not None and int(end) % span == 0 and last > first and \
                (not known or known[-1] < last):
            last -= span      # a range that ends on a boundary has no bucket starting there
        if (last - first) // span + 1 <= MAX_BUCKETS:
            epochs = [float(value) for value in range(first, last + 1, span)]
            places = {value: place for place, value in enumerate(epochs)}
            if all(value in places for value in known):
                return [_bucket(value) for value in epochs], places
    return [_bucket(value) for value in known], \
        {value: place for place, value in enumerate(known)}


#: What a chart over time says of a result in which no row has a place on its axis.
NO_TIMES = ("No row of this result has a time that can be read, so it cannot be drawn "
            "over time. The result is shown as a table.")


def _untimed(out: Dict[str, Any], count: int) -> Dict[str, Any]:
    """Say on a chart over time that `count` rows have no place on its axis."""
    if count:
        out["untimed_rows"] = count
        out["truncated"] = True
        _say(out, "%s." % _rows_word(count, "has no time that can be read and is not drawn",
                                     "have no time that can be read and are not drawn"))
    return out


def _pick_series(names: List[str], totals: Mapping[str, float], limit: int) -> List[str]:
    """The `limit` series to keep, largest first (ties by name)."""
    return sorted(names, key=lambda name: (-totals.get(name, 0.0), name))[:limit]


def _stacking(out: Dict[str, Any], table: _Table, values: Sequence[str],
              default: bool) -> Dict[str, Any]:
    """Say on a chart with series whether their values may be added to each other
    (`additive`) and whether they are drawn stacked (`stacked`).

    A stack is a sum: its height is the values of the series added up. Only counts and
    sums add up to something, so only they are stacked, whatever the panel asks for. A
    panel that asked and is not stacked is told why, when it has series to stack: one
    series alone is drawn the same either way."""
    odd = [name for name in values if not table.additive(name)]
    asked = table.options.get("stacked")
    out["additive"] = not odd
    out["stacked"] = bool(default if asked is None else asked) and not odd
    if asked and odd and len(out["series"]) > 1:
        _say(out, "The series are not stacked: `%s` is not a count or a sum, so its "
                  "values cannot be added up." % odd[0])
    return out


def _over_time(kind: str, table: _Table, start: Optional[int],
               end: Optional[int]) -> Dict[str, Any]:
    labels, places = _axis(table, start, end)
    time_at = table.index("_time")
    values = table.values_columns()
    # Every field that splits the buckets names the series: a field left out would put
    # the rows of several series on one point.
    split = [table.columns.index(name) for name in table.split_columns()]
    if not values:
        return _as_table(table, "This query's result has no numeric column to draw; it "
                                "is shown as a table.")
    series = {}  # type: Dict[str, List[Any]]
    totals = {}  # type: Dict[str, float]
    order = []  # type: List[str]
    owner = {}  # type: Dict[str, str]
    marks = _Marks(table, "point" if kind in ("line", "area") else "bar")
    untimed = 0
    for row in table.rows:
        moment = _epoch(row[time_at])
        if moment is None:
            untimed += 1                # no place on the axis: counted and said
            continue
        at = places[moment]             # every time that can be read is on the axis
        for name in values:
            if not split:
                key = name
            else:
                key = _name(row, split)
                if len(values) > 1:
                    key = "%s: %s" % (key, name)
            if key not in series:
                series[key] = [table.fill(name)] * len(labels)
                order.append(key)
                owner[key] = name
            value = row[table.columns.index(name)]
            series[key][at] = marks.put((key, at), name, series[key][at], value)
            if _number(value):
                totals[key] = totals.get(key, 0.0) + value
    if marks.clash:
        return marks.table()
    if untimed and untimed == len(table.rows):
        return _as_table(table, NO_TIMES)
    if not split:
        order = [name for name in values if name in series] or list(values)
        for name in order:
            series.setdefault(name, [table.fill(name)] * len(labels))
        kept, rest = order, []  # type: Tuple[List[str], List[str]]
    else:
        limit = _limit(table.options, DEFAULT_SERIES, 50)
        kept = _pick_series(order, totals, limit)
        rest = [name for name in order if name not in kept]
    out_series = [{"name": name, "values": series[name]} for name in kept]
    truncated = table.truncated
    if rest:
        if all(table.additive(owner[name]) for name in rest):
            other = [0] * len(labels)
            for name in rest:
                for place, value in enumerate(series[name]):
                    if _number(value):
                        other[place] += value
            out_series.append({"name": OTHER_LABEL, "values": other})
        else:
            truncated = True
    out = {"kind": kind, "x": labels, "series": out_series, "span_seconds": table.span,
           "truncated": truncated}  # type: Dict[str, Any]
    if kind == "bar":
        out["time"] = True
    return _untimed(_stacking(out, table, values, kind == "area"), untimed)


def _categories(kind: str, table: _Table) -> Dict[str, Any]:
    """Bars (or a line) over named things: the first naming column gives the bars, and
    the others, joined, split each bar into series."""
    values = table.values_columns()
    names = table.category_columns()
    if not values or not names:
        return _as_table(table, "This query's result needs a column of names and a column "
                                "of numbers to draw; it is shown as a table.")
    limit = _limit(table.options, DEFAULT_CATEGORIES)
    first_at = table.columns.index(names[0])
    place = {}  # type: Dict[str, int]
    for row in table.rows:
        place.setdefault(_label(row[first_at]), len(place))
    truncated = table.truncated or len(place) > limit
    categories = list(place)[:limit]
    series = {}  # type: Dict[str, List[Any]]
    order = []  # type: List[str]
    rest = [table.columns.index(name) for name in names[1:]]
    marks = _Marks(table, "bar" if kind == "bar" else "point")
    for row in table.rows:
        at = place[_label(row[first_at])]
        if at >= limit:
            continue                    # a bar beyond `limit`: `truncated` says so
        for name in values:
            if not rest:
                key = name
            else:
                key = _name(row, rest)
                if len(values) > 1:
                    key = "%s: %s" % (key, name)
            if key not in series:
                series[key] = [table.fill(name)] * len(categories)
                order.append(key)
            series[key][at] = marks.put((key, at), name, series[key][at],
                                        row[table.columns.index(name)])
    if marks.clash:
        return marks.table()
    if rest:
        keep = _limit({"limit": table.options.get("series_limit")}, DEFAULT_SERIES, 50)
        if len(order) > keep:
            order, truncated = order[:keep], True
    out = {"kind": kind, "categories": categories, "x_label": names[0],
           "series": [{"name": name, "values": series[name]} for name in order],
           "truncated": truncated}  # type: Dict[str, Any]
    if kind in ("line", "area"):
        out["x"] = categories
        out["span_seconds"] = None
    return _stacking(out, table, values, bool(rest))


def _parts(table: _Table, chart: str, name: str) -> Optional[Dict[str, Any]]:
    """None when the column `name` holds the parts of a whole, which is what a pie and
    a map table show. Else the result as a table that says why it is not drawn as one.

    Parts add up to their whole. A count and a sum do; an average, a maximum or a
    distinct count of each group adds up to nothing, so a share of their "total" would
    be a number about nothing. A value below zero is no part of anything either."""
    if not table.additive(name):
        return _as_table(
            table, "%s shows the parts of a whole, and `%s` is not a count or a sum: its "
                   "values do not add up to a whole. The result is shown as a table. A "
                   "bar chart compares values like these." % (chart, name))
    place = table.columns.index(name)
    if any(_number(row[place]) and row[place] < 0 for row in table.every):
        return _as_table(
            table, "%s shows the parts of a whole, and `%s` has a value below zero, which "
                   "is no part of one. The result is shown as a table." % (chart, name))
    return None


def _unnumbered(out: Dict[str, Any], count: int, name: str) -> Dict[str, Any]:
    """Say on a pie or a map table that `count` rows have no number to show."""
    if count:
        out["truncated"] = True
        _say(out, "%s." % _rows_word(
            count, "has no number in `%s` and is not shown" % name,
            "have no number in `%s` and are not shown" % name))
    return out


def _pie(table: _Table) -> Dict[str, Any]:
    values = table.values_columns()
    names = table.category_columns()
    if not values or not names:
        return _as_table(table, "A pie chart needs a column of names and a column of "
                                "numbers; this result is shown as a table.")
    refused = _parts(table, "A pie chart", values[0])
    if refused is not None:
        return refused
    value_at = table.columns.index(values[0])
    places = [table.columns.index(name) for name in names]
    # Every row of the result, also beyond the rows a chart draws: the total is a
    # number, and the slices that have no room of their own are added into one. A part
    # of zero is a part: it is a slice, so that no row goes missing without a word.
    slices = []
    blank = 0
    for row in table.every:
        if _number(row[value_at]):
            slices.append({"name": _name(row, places), "value": row[value_at]})
        else:
            blank += 1
    slices.sort(key=lambda item: (-item["value"], item["name"]))
    limit = _limit(table.options, DEFAULT_SLICES, 50)
    if len(slices) > limit:
        rest = slices[limit - 1:]
        slices = slices[:limit - 1]
        slices.append({"name": OTHER_LABEL, "value": sum(item["value"] for item in rest)})
    return _unnumbered({"kind": "pie", "slices": slices, "label": values[0],
                        "total": sum(item["value"] for item in slices),
                        "truncated": False}, blank, values[0])


def _heatmap(table: _Table, start: Optional[int], end: Optional[int]) -> Dict[str, Any]:
    values = table.values_columns()
    names = table.category_columns()
    has_time = "_time" in table.columns
    if not values or len(names) + (1 if has_time else 0) < 2:
        return _as_table(table, "A heatmap needs two grouping columns (or time and one "
                                "grouping column) and a number; this result is shown as "
                                "a table.")
    value_at = table.columns.index(values[0])
    x_cut = False    # columns beyond `limit` are left out of the grid
    time_at = table.index("_time")
    # The fields that are left when the columns of the grid are named give its rows,
    # joined: with a third `by` field every combination is a row of its own.
    if has_time:
        x_labels, x_places = _axis(table, start, end)
        y_at = [table.columns.index(name) for name in table.split_columns()]

        def x_of(row: List[Any]) -> Optional[int]:
            return x_places.get(_epoch(row[time_at]))  # type: ignore[arg-type]
    else:
        x_at = table.columns.index(names[0])
        y_at = [table.columns.index(name) for name in names[1:]]
        lookup = {}  # type: Dict[str, int]
        for row in table.rows:
            lookup.setdefault(_label(row[x_at]), len(lookup))
        columns = _limit(table.options, 50, 200)
        x_cut = len(lookup) > columns
        x_labels = list(lookup)[:columns]

        def x_of(row: List[Any]) -> Optional[int]:
            found = lookup[_label(row[x_at])]
            return found if found < columns else None
    totals = {}  # type: Dict[str, float]
    for row in table.rows:
        if _number(row[value_at]):
            label = _name(row, y_at)
            totals[label] = totals.get(label, 0.0) + row[value_at]
    y_limit = _limit({"limit": table.options.get("series_limit")}, 25, 100)
    y_labels = _pick_series(list(totals), totals, y_limit)
    y_places = {label: number for number, label in enumerate(y_labels)}
    held = {}  # type: Dict[Tuple[int, int], Any]
    marks = _Marks(table, "cell")
    untimed = 0
    for row in table.rows:
        if has_time and _epoch(row[time_at]) is None:
            untimed += 1                # no place on the axis: counted and said
            continue
        column, line, value = x_of(row), y_places.get(_name(row, y_at)), row[value_at]
        if column is None or line is None or not _number(value):
            continue
        slot = (column, line)
        held[slot] = marks.put(slot, values[0], held.get(slot), value)
    if marks.clash:
        return marks.table()
    if untimed and untimed == len(table.rows):
        return _as_table(table, NO_TIMES)
    cells = sorted([column, line, value] for (column, line), value in held.items())
    numbers = [cell[2] for cell in cells]
    # `fill`: what a cell without a row holds. No events is a count of 0; of an average
    # or a maximum it is no value at all, and a 0 drawn there would be an invented one.
    return _untimed({
        "kind": "heatmap", "x": x_labels, "y": y_labels, "cells": cells,
        "fill": table.fill(values[0]),
        "label": values[0], "min": min(numbers) if numbers else None,
        "max": max(numbers) if numbers else None, "time": has_time,
        "span_seconds": table.span if has_time else None,
        "truncated": table.truncated or x_cut or len(totals) > len(y_labels)}, untimed)


def _map_table(table: _Table) -> Dict[str, Any]:
    values = table.values_columns()
    names = table.category_columns()
    wanted = table.options.get("country")
    if isinstance(wanted, str) and wanted in table.columns:
        code = wanted
    else:
        likely = [name for name in names if "country" in name.lower()]
        code = likely[0] if likely else names[0] if names else None
    if not values or code is None:
        return _as_table(table, "A map table needs a column of country codes and a column "
                                "of numbers; this result is shown as a table.")
    refused = _parts(table, "A map table", values[0])
    if refused is not None:
        return refused
    code_at, value_at = table.columns.index(code), table.columns.index(values[0])
    # A row without a country code counts like any other: it is the events whose
    # country is not known, and the total and every share are made with it. Its key is
    # the empty text, which no code is. Rows of one country (`de` and `DE`, or a second
    # `by` field) are one row of the table: counts and sums, they are added. Every row
    # of the result is read, also beyond the rows a chart draws: the total and the
    # shares are numbers, and a number is made from all of it.
    sums = {}  # type: Dict[str, Any]
    blank = 0
    for row in table.every:
        if not _number(row[value_at]):
            blank += 1
            continue
        key = "" if row[code_at] is None else str(row[code_at]).strip().upper()
        sums[key] = sums.get(key, 0) + row[value_at]
    total = sum(sums.values())
    rows = []
    for key, value in sorted(sums.items(), key=lambda pair: (-pair[1], pair[0])):
        row = {"code": key or None, "value": value,
               "share": round(float(value) / total, 4) if total else 0.0}
        if not key:
            row["name"] = UNKNOWN_LABEL
        rows.append(row)
    limit = _limit(table.options, 50, 300)
    return _unnumbered({"kind": "map-table", "rows": rows[:limit], "label": values[0],
                        "code_column": code, "total": total,
                        "max": rows[0]["value"] if rows else None,
                        "truncated": len(rows) > limit}, blank, values[0])


def shape(chart: str, result: Any, parsed: Optional[ast.Query] = None,
          options: Optional[Mapping[str, Any]] = None, start: Optional[int] = None,
          end: Optional[int] = None) -> Dict[str, Any]:
    """The data one chart draws. `chart` is a canonical chart type (see `render_as`);
    `parsed` is the query that produced `result`; `start` and `end` are its range in
    epoch seconds."""
    table = _Table(result, parsed, options or {})
    if chart == "stat":
        return _stat(table)
    if chart == "table" or table.events is not None:
        note = None if chart == "table" else \
            "This query returns events, not a table; add a stage such as `| stats " \
            "count() by field` to draw a chart."
        return _as_table(table, note)
    has_time = "_time" in table.columns
    if chart in ("line", "area"):
        return _over_time(chart, table, start, end) if has_time else _categories(chart, table)
    if chart == "bar":
        return _over_time(chart, table, start, end) if has_time else _categories(chart, table)
    if chart == "pie":
        return _pie(table)
    if chart == "heatmap":
        return _heatmap(table, start, end)
    if chart == "map-table":
        return _map_table(table)
    return _as_table(table, "Unknown chart type %s; the result is shown as a table." % chart)
