"""Pieces the tools share: schema fragments, safe query text, the field catalogue.

A value from an agent goes into query text only through `quote` (a double-quoted
literal) or after `index_name` / `field_ref` checked it, never by plain formatting.
"""

import re
from typing import Any, Dict, Iterable, List

from trailgrep.core.flatten import iter_leaves

from .registry import ToolError
from .render import clip

__all__ = ["START", "END", "INDEX", "quote", "index_name", "index_term", "field_ref",
           "catalogue", "records", "looks_wrong", "bounded", "LIMITS_NOTE"]

START = {"type": "string",
         "description": "Start of the time range, inclusive. RFC 3339 "
                        "(2026-12-24T10:00:00Z) or relative to now (-15m, -24h, -7d)."}
END = {"type": "string",
       "description": "End of the time range, exclusive. RFC 3339 or relative; `now` is "
                      "the default."}
INDEX = {"type": "string", "pattern": "^[a-z0-9_][a-z0-9_-]{0,254}$",
         "description": "Index name as list_indexes returns it, for example cloudtrail."}

LIMITS_NOTE = ("Results are cut to a byte limit. When a result has `truncated`, follow "
               "`truncated.more` to get the rest.")

_INDEX = re.compile(r"^[a-z0-9_][a-z0-9_-]{0,254}$")
_FIELD = re.compile(r"^[A-Za-z_@%][A-Za-z0-9_\-]*(\.[A-Za-z_@%0-9][A-Za-z0-9_\-]*)*$")
_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
#: Fields every event has with a different value each time: no use in a field list.
_BOOKKEEPING = frozenset(("_id", "_time", "_file", "_ingest_time", "_all"))


def quote(value: Any) -> str:
    """`value` as a double-quoted literal of the query language. The parser reads the
    result back as exactly these characters, so no value can change the query's shape."""
    out = []
    for char in str(value):
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char in _ESCAPES:
            out.append(_ESCAPES[char])
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append("\\u%04x" % ord(char))
        else:
            out.append(char)
    return '"%s"' % "".join(out)


def index_name(value: Any) -> str:
    if not isinstance(value, str) or not _INDEX.match(value):
        raise ToolError("`index` is not an index name: %r." % (value,), code="invalid_index",
                        hint="Use a name from list_indexes, for example cloudtrail.")
    return value


def index_term(value: Any) -> str:
    """`_index=<name> ` for a query, or the empty string when no index was given."""
    if value is None or value == "":
        return ""
    return "_index=%s " % index_name(value)


def field_ref(value: Any, name: str = "field") -> str:
    """A field path as it is written in a query. Odd names are quoted with backticks."""
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ToolError("`%s` is not a field name." % name, code="invalid_field",
                        hint="Use a dotted path such as userIdentity.arn or "
                             "ecs.source.ip. top_fields lists the fields of an index.")
    value = value.strip()
    if _FIELD.match(value):
        return value
    if "`" in value or "\n" in value or "|" in value:
        raise ToolError("`%s` is not a field name: %r." % (name, value), code="invalid_field",
                        hint="Use a dotted path such as userIdentity.arn.")
    return "`%s`" % value


def bounded(value: Any, default: int, low: int, high: int) -> int:
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return max(low, min(high, int(value)))


def records(result: Any) -> List[Dict[str, Any]]:
    """The rows of a `Result` as dictionaries: table rows by column, or the events."""
    if result is None:
        return []
    if getattr(result, "is_table", False):
        return list(result.records())
    return list(getattr(result, "events", None) or [])


def _leaf_kind(leaf: Any) -> str:
    if isinstance(leaf, bool):
        return "boolean"
    if isinstance(leaf, (int, float)):
        return "number"
    return "string"


def catalogue(events: Iterable[Dict[str, Any]], top: int = 3,
              max_fields: int = 80) -> List[Dict[str, Any]]:
    """The fields seen in a sample of events: how many events hold each, the kind of
    value, how many distinct values, the most common values. Most common fields first."""
    stats = {}  # type: Dict[str, Dict[str, Any]]
    total = 0
    for event in events:
        if not isinstance(event, dict):
            continue
        total += 1
        seen = set()
        for path, leaf in iter_leaves(event):
            if path in _BOOKKEEPING:
                continue
            entry = stats.get(path)
            if entry is None:
                entry = stats[path] = {"events": 0, "values": {}, "kinds": set(), "more": False}
            if path not in seen:
                entry["events"] += 1
                seen.add(path)
            entry["kinds"].add(_leaf_kind(leaf))
            key = clip(leaf if isinstance(leaf, str) else str(leaf), 64)
            values = entry["values"]
            if key in values or len(values) < 500:
                values[key] = values.get(key, 0) + 1
            else:
                entry["more"] = True
    ordered = sorted(stats.items(), key=lambda pair: (-pair[1]["events"], pair[0]))
    out = []
    for name, entry in ordered[:max_fields]:
        values = sorted(entry["values"].items(), key=lambda pair: (-pair[1], pair[0]))
        kinds = sorted(entry["kinds"])
        out.append({
            "field": name,
            "type": kinds[0] if len(kinds) == 1 else "mixed",
            "coverage": round(float(entry["events"]) / total, 2) if total else 0.0,
            "distinct": ("%d+" % len(values)) if entry["more"] else len(values),
            "top": [[value, count] for value, count in values[:top]],
        })
    return out


_SQL = re.compile(r"^\s*(select|with)\b.*\bfrom\b", re.IGNORECASE | re.DOTALL)
_TIME_WORD = re.compile(r"(?<![\w.{])(earliest|latest|start|end|since|timerange)\s*=", re.I)
_SPLUNK_INDEX = re.compile(r"(?<![\w.@_])(index|sourcetype|source)\s*=", re.I)


def looks_wrong(text: str) -> List[str]:
    """Warnings for a query that parses but is probably not what was meant. Shown with
    the result so the agent can correct itself instead of trusting an empty answer."""
    notes = []  # type: List[str]
    head = text.split("|", 1)[0]
    if _SQL.search(text):
        notes.append("This looks like SQL. It was read as plain search words. Write a "
                     "filter and stages, or call translate_query.")
    outside = re.sub(r"\{\{.*?\}\}", "", head, flags=re.DOTALL)
    if _TIME_WORD.search(outside):
        notes.append("A time word (earliest=, latest=, start=, end=) is in the filter. It "
                     "was read as a field. Pass the time range as the start and end "
                     "arguments.")
    if _SPLUNK_INDEX.search(outside):
        notes.append("index=, sourcetype= and source= are not fields here. Use "
                     "_index=<name> and _type=<source type>.")
    if re.search(r"\|\s*search\b", text, re.I):
        notes.append("There is no search stage. Put filter terms before the first | or "
                     "use where.")
    return notes
