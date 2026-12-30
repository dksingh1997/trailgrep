"""What commands print: aligned plain-text tables, `key  value` records, JSON and CSV."""

import csv
import io
import json
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

__all__ = ["Column", "one_line", "cell", "table", "record", "to_json", "to_csv",
           "human_bytes", "short_time", "event_columns", "percent"]

#: A column is `(heading, key)`: the key is a field name, a dotted path, or a function
#: of the row.
Column = Tuple[str, Union[str, Callable[[Dict[str, Any]], Any]]]

MAX_CELL = 60
EMPTY = "-"


def one_line(text: Any) -> str:
    """Any text as a single line: runs of white space, line breaks included, become one
    space."""
    return " ".join(str(text).split())


def human_bytes(value: Any) -> str:
    """`1536` -> `1.5 KB`. None and non-numbers come back as `-`."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return EMPTY
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1000 or unit == "TB":
            if unit == "B":
                return "%d B" % size
            return "%.1f %s" % (size, unit)
        size /= 1000.0
    return "%.1f TB" % size


def short_time(value: Any) -> str:
    """An RFC 3339 time to the second: `2026-12-24T10:00:00.123456Z` -> `2026-12-24T10:00:00Z`."""
    if not isinstance(value, str) or not value:
        return EMPTY
    head, dot, tail = value.partition(".")
    if not dot:
        return value
    zone = "".join(ch for ch in tail if not ch.isdigit())
    return head + (zone or "Z")


def percent(value: Any) -> str:
    """A share from 0 to 1 as a percentage: `0.5` -> `50%`."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return EMPTY
    return "%d%%" % round(float(value) * 100)


def cell(value: Any, limit: Optional[int] = MAX_CELL) -> str:
    """One value as table text: None is `-`, a list is joined with commas, a mapping is
    compact JSON, and long text is cut with `...`."""
    if value is None or value == "" or value == [] or value == {}:
        text = EMPTY
    elif value is True:
        text = "yes"
    elif value is False:
        text = "no"
    elif isinstance(value, (list, tuple)):
        if all(not isinstance(item, (dict, list, tuple)) for item in value):
            text = ", ".join(str(item) for item in value)
        else:
            text = json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    elif isinstance(value, dict):
        text = json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    elif isinstance(value, float):
        text = ("%.3f" % value).rstrip("0").rstrip(".") if value != int(value) else str(int(value))
    else:
        text = str(value)
    text = one_line(text) or EMPTY
    if limit is not None and len(text) > limit:
        text = text[:max(1, limit - 3)] + "..."
    return text


def _value(row: Any, key: Any) -> Any:
    if callable(key):
        return key(row)
    if isinstance(row, dict) and key in row:
        return row[key]
    current = row
    for part in str(key).split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def table(rows: Iterable[Any], columns: Sequence[Column], limit: Optional[int] = MAX_CELL,
          empty: str = "Nothing to show.") -> str:
    """An aligned table with a heading row. Columns are separated by two spaces and the
    last column is not padded."""
    lines = [[heading.upper() for heading, _ in columns]]
    for row in rows:
        lines.append([cell(_value(row, key), limit) for _, key in columns])
    if len(lines) == 1:
        return empty
    widths = [max(len(line[index]) for line in lines) for index in range(len(columns))]
    out = []
    for line in lines:
        padded = [text.ljust(widths[index]) for index, text in enumerate(line[:-1])]
        out.append("  ".join(padded + [line[-1]]).rstrip())
    return "\n".join(out)


def record(pairs: Sequence[Tuple[str, Any]]) -> str:
    """`name  value` lines with the values aligned. Values are not cut."""
    shown = [(name, cell(value, None)) for name, value in pairs]
    if not shown:
        return ""
    width = max(len(name) for name, _ in shown)
    return "\n".join("%s  %s" % (name.ljust(width), value) for name, value in shown)


def to_json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


def _csv_cell(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    if isinstance(value, str):
        return _no_formula(value)
    return value


#: What a spreadsheet takes for the start of a formula (the same as the server's export).
_FORMULA_START = "=+-@\t\r"


def _no_formula(text: str) -> str:
    """Text that a spreadsheet would run as a formula gets a `'` in front; a number
    (`-5`, `+1e3`) is left as it is. Field names and values come from whoever sent the
    events, so the heading row is guarded as every other row is."""
    if len(text) > 1 and text[0] in _FORMULA_START:
        try:
            float(text)
        except ValueError:
            return "'" + text
    return text


def to_csv(rows: Iterable[Any], columns: Sequence[Column]) -> str:
    """CSV text with a heading row and `\\n` line ends. Headings and cells that a
    spreadsheet would run as a formula get a leading `'` (`_no_formula`)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([_no_formula(str(heading)) for heading, _ in columns])
    for row in rows:
        writer.writerow([_csv_cell(_value(row, key)) for _, key in columns])
    return buffer.getvalue()


def _flat(event: Dict[str, Any], prefix: str = "") -> List[Tuple[str, Any]]:
    """An event's fields as dotted names, in the order they appear."""
    found = []  # type: List[Tuple[str, Any]]
    for key, value in event.items():
        name = prefix + str(key)
        if isinstance(value, dict) and value:
            found.extend(_flat(value, name + "."))
        else:
            found.append((name, value))
    return found


def flatten(event: Dict[str, Any]) -> Dict[str, Any]:
    return dict(_flat(event))


def event_columns(events: Sequence[Dict[str, Any]]) -> List[str]:
    """The columns for a list of events: `_time` first, then every other field as a
    dotted name in order of first appearance. `_all` (the search text) is left out."""
    names = []  # type: List[str]
    seen = set()
    for event in events:
        for name, _ in _flat(event):
            if name not in seen and name != "_all" and not name.startswith("_all."):
                seen.add(name)
                names.append(name)
    if "_time" in seen:
        names.remove("_time")
        names.insert(0, "_time")
    return names
