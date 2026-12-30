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
| `heatmap` | `x`, `y`, `cells` (`[[x index, y index, value]]`), `min`, `max` |
| `map-table` | `rows` (`[{"code", "value", "share"}]`), `total`, `max` |

`series[i].values` lines up with `x` or `categories`. A time chart gets every bucket of
the range, with 0 for counts and sums and null for other aggregates where there were no
events. A result that does not fit the chart (no numeric column for a bar chart) comes
back as a `table` with a `note` saying why. Country names are not included: the web app
has them (`Intl.DisplayNames`); `code` is the ISO code the events carry.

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
"""

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from trailgrep.core.flatten import flatten
from trailgrep.core.timeutil import TimeError, parse_time
from trailgrep.query import ast
from trailgrep.store import timestamp

__all__ = ["shape", "events_counted", "MAX_ROWS", "DEFAULT_TABLE_ROWS"]

MAX_ROWS = 5000
DEFAULT_TABLE_ROWS = 100
MAX_BUCKETS = 2000
DEFAULT_SERIES = 10
DEFAULT_CATEGORIES = 20
DEFAULT_SLICES = 10
NONE_LABEL = "(none)"
OTHER_LABEL = "Other"
#: Aggregates that are 0, not unknown, where no event fell in a bucket.
_ZERO_FILL = ("count", "sum", "dc")
#: Aggregates whose values may be added up (into "Other", or a total).
_ADDITIVE = ("count", "sum")
_EVENT_COLUMNS = ("_time", "_type", "ecs.event.action", "ecs.event.outcome", "ecs.user.name",
                  "ecs.source.ip")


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
        self.funcs = {}  # type: Dict[str, str]
        self.by = []  # type: List[str]
        self.span = None  # type: Optional[int]
        for stage in (parsed.stages if parsed is not None else ()):
            if isinstance(stage, ast.Timechart):
                self.span = int(stage.span_seconds)
                self.by = [stage.by] if stage.by else []
                self.funcs = {agg.alias: agg.func for agg in stage.aggs}
            elif isinstance(stage, ast.Stats):
                self.span = None
                self.by = list(stage.by)
                self.funcs = {agg.alias: agg.func for agg in stage.aggs}
            elif isinstance(stage, ast.Top):
                self.span = None
                self.by = list(stage.fields)
                self.funcs = {"count": "count"}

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
            found = [name for name in self.columns if name in self.funcs]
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

    def category_columns(self) -> List[str]:
        """The columns that name things: `options.x` and `options.series`, else the
        query's `by` fields, else every column that is not a number."""
        picked = [name for name in (self.options.get("x"), self.options.get("series"))
                  if isinstance(name, str) and name in self.columns]
        if picked:
            return picked
        by = [name for name in self.by if name in self.columns]
        if by:
            return by
        numeric = set(self.values_columns())
        return [name for name in self.columns if name != "_time" and name not in numeric]

    def fill(self, name: str) -> Any:
        return 0 if self.funcs.get(name) in _ZERO_FILL else None

    def additive(self, name: str) -> bool:
        return self.funcs.get(name) in _ADDITIVE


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
    columns = [{"name": name, "type": "time" if name == "_time" else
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
    place = table.columns.index(name)
    if "_time" in table.columns:
        # The number is made from every bucket the query returned, also from those the
        # trend line has no room for: a sum of the first buckets is not the sum.
        time_at = table.columns.index("_time")
        known = [row[place] for row in table.every if _number(row[place])]
        if table.additive(name):
            value = sum(known) if known else 0
        else:
            value = known[-1] if known else None
        drawn = table.every[-MAX_ROWS:]     # the newest: the line ends where the range does
        out = {"kind": "stat", "value": value, "label": name, "unit": unit,
               "sparkline": [{"t": row[time_at], "v": row[place]} for row in drawn]}
        if len(drawn) < table.total:
            out["sparkline_cut"] = {"kept": len(drawn), "of": table.total}
        return out
    values = table.column(name)
    value = values[0] if values else table.fill(name)
    out = {"kind": "stat", "value": value, "label": name, "unit": unit, "sparkline": None}
    if table.total > 1:
        out["total_rows"] = table.total     # the number is the first row's, of this many
    return out


def _axis(table: _Table, start: Optional[int],
          end: Optional[int]) -> Tuple[List[str], Dict[float, int]]:
    """The time axis: every bucket of the range when the span is known, else the
    buckets the result has. Returns the labels and epoch -> place."""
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
            return [_bucket(value) for value in epochs], \
                {value: place for place, value in enumerate(epochs)}
    return [_bucket(value) for value in known], \
        {value: place for place, value in enumerate(known)}


def _pick_series(names: List[str], totals: Mapping[str, float], limit: int) -> List[str]:
    """The `limit` series to keep, largest first (ties by name)."""
    return sorted(names, key=lambda name: (-totals.get(name, 0.0), name))[:limit]


def _over_time(kind: str, table: _Table, start: Optional[int],
               end: Optional[int]) -> Dict[str, Any]:
    labels, places = _axis(table, start, end)
    time_at = table.index("_time")
    values = table.values_columns()
    split = [name for name in table.category_columns() if name != "_time"]
    split_at = table.index(split[0]) if split else None
    if not values:
        return _as_table(table, "This query's result has no numeric column to draw; it "
                                "is shown as a table.")
    series = {}  # type: Dict[str, List[Any]]
    totals = {}  # type: Dict[str, float]
    order = []  # type: List[str]
    owner = {}  # type: Dict[str, str]
    for row in table.rows:
        moment = _epoch(row[time_at])
        if moment is None or moment not in places:
            continue
        for name in values:
            if split_at is None:
                key = name
            else:
                key = _label(row[split_at])
                if len(values) > 1:
                    key = "%s: %s" % (key, name)
            if key not in series:
                series[key] = [table.fill(name)] * len(labels)
                order.append(key)
                owner[key] = name
            value = row[table.columns.index(name)]
            series[key][places[moment]] = value
            if _number(value):
                totals[key] = totals.get(key, 0.0) + value
    if split_at is None:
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
           "stacked": bool(table.options.get("stacked", kind == "area")),
           "truncated": truncated}  # type: Dict[str, Any]
    if kind == "bar":
        out["time"] = True
    return out


def _categories(kind: str, table: _Table) -> Dict[str, Any]:
    """Bars (or a line) over named things: one category column, or two pivoted."""
    values = table.values_columns()
    names = table.category_columns()
    if not values or not names:
        return _as_table(table, "This query's result needs a column of names and a column "
                                "of numbers to draw; it is shown as a table.")
    limit = _limit(table.options, DEFAULT_CATEGORIES)
    first_at = table.columns.index(names[0])
    categories = []  # type: List[str]
    for row in table.rows:
        label = _label(row[first_at])
        if label not in categories:
            categories.append(label)
    truncated = table.truncated or len(categories) > limit
    categories = categories[:limit]
    place = {label: number for number, label in enumerate(categories)}
    series = {}  # type: Dict[str, List[Any]]
    order = []  # type: List[str]
    second_at = table.columns.index(names[1]) if len(names) > 1 else None
    for row in table.rows:
        label = _label(row[first_at])
        if label not in place:
            continue
        for name in values:
            if second_at is None:
                key = name
            else:
                key = _label(row[second_at])
                if len(values) > 1:
                    key = "%s: %s" % (key, name)
            if key not in series:
                series[key] = [table.fill(name)] * len(categories)
                order.append(key)
            series[key][place[label]] = row[table.columns.index(name)]
    if second_at is not None:
        keep = _limit({"limit": table.options.get("series_limit")}, DEFAULT_SERIES, 50)
        if len(order) > keep:
            order, truncated = order[:keep], True
    out = {"kind": kind, "categories": categories, "x_label": names[0],
           "series": [{"name": name, "values": series[name]} for name in order],
           "stacked": bool(table.options.get("stacked", second_at is not None)),
           "truncated": truncated}  # type: Dict[str, Any]
    if kind in ("line", "area"):
        out["x"] = categories
        out["span_seconds"] = None
    return out


def _pie(table: _Table) -> Dict[str, Any]:
    values = table.values_columns()
    names = table.category_columns()
    if not values or not names:
        return _as_table(table, "A pie chart needs a column of names and a column of "
                                "numbers; this result is shown as a table.")
    value_at = table.columns.index(values[0])
    places = [table.columns.index(name) for name in names]
    slices = []
    for row in table.rows:
        value = row[value_at]
        if not _number(value) or value <= 0:
            continue
        slices.append({"name": " / ".join(_label(row[place]) for place in places),
                       "value": value})
    slices.sort(key=lambda item: (-item["value"], item["name"]))
    limit = _limit(table.options, DEFAULT_SLICES, 50)
    truncated = table.truncated
    if len(slices) > limit:
        rest = slices[limit - 1:]
        slices = slices[:limit - 1]
        if table.additive(values[0]):
            slices.append({"name": OTHER_LABEL, "value": sum(item["value"] for item in rest)})
        else:
            truncated = True
    return {"kind": "pie", "slices": slices, "label": values[0],
            "total": sum(item["value"] for item in slices), "truncated": truncated}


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
    if has_time:
        x_labels, x_places = _axis(table, start, end)
        time_at = table.columns.index("_time")
        y_at = table.columns.index(names[0])

        def x_of(row: List[Any]) -> Optional[int]:
            return x_places.get(_epoch(row[time_at]))  # type: ignore[arg-type]
    else:
        x_at = table.columns.index(names[0])
        y_at = table.columns.index(names[1])
        x_labels = []
        for row in table.rows:
            label = _label(row[x_at])
            if label not in x_labels:
                x_labels.append(label)
        columns = _limit(table.options, 50, 200)
        x_cut = len(x_labels) > columns
        x_labels = x_labels[:columns]
        lookup = {label: number for number, label in enumerate(x_labels)}

        def x_of(row: List[Any]) -> Optional[int]:
            return lookup.get(_label(row[x_at]))
    totals = {}  # type: Dict[str, float]
    for row in table.rows:
        if _number(row[value_at]):
            label = _label(row[y_at])
            totals[label] = totals.get(label, 0.0) + row[value_at]
    y_limit = _limit({"limit": table.options.get("series_limit")}, 25, 100)
    y_labels = _pick_series(list(totals), totals, y_limit)
    y_places = {label: number for number, label in enumerate(y_labels)}
    cells = []
    for row in table.rows:
        column, line, value = x_of(row), y_places.get(_label(row[y_at])), row[value_at]
        if column is None or line is None or not _number(value):
            continue
        cells.append([column, line, value])
    cells.sort()
    numbers = [cell[2] for cell in cells]
    return {"kind": "heatmap", "x": x_labels, "y": y_labels, "cells": cells,
            "label": values[0], "min": min(numbers) if numbers else None,
            "max": max(numbers) if numbers else None, "time": has_time,
            "span_seconds": table.span if has_time else None,
            "truncated": table.truncated or x_cut or len(totals) > len(y_labels)}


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
    code_at, value_at = table.columns.index(code), table.columns.index(values[0])
    sums = {}  # type: Dict[str, float]
    for row in table.rows:
        if row[code_at] in (None, "") or not _number(row[value_at]):
            continue
        key = str(row[code_at]).upper()
        sums[key] = sums.get(key, 0) + row[value_at]
    total = sum(sums.values())
    rows = [{"code": key, "value": value,
             "share": round(float(value) / total, 4) if total else 0.0}
            for key, value in sorted(sums.items(), key=lambda pair: (-pair[1], pair[0]))]
    limit = _limit(table.options, 50, 300)
    return {"kind": "map-table", "rows": rows[:limit], "label": values[0],
            "code_column": code, "total": total,
            "max": rows[0]["value"] if rows else None,
            "truncated": table.truncated or len(rows) > limit}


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
