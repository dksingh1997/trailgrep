"""How a tool result is written for an agent's context window.

    event_line(event)                 # "2026-12-24T10:00:00.000Z aws:cloudtrail ConsoleLogin ..."
    fit(payload, 16000, ["rows"], "Call fetch_results(...)")   # the hard byte limit

Three rules hold for every tool result:

1. It is compact JSON on one line.
2. It is never larger than the tool's byte limit. `fit` drops rows from the end of the
   named lists, then clips long strings, and as a last resort returns a short object.
3. When anything was dropped, the result says so in `truncated`, with what was shown,
   what exists and the exact call that returns more.
"""

from typing import Any, Dict, Iterable, List, Optional, Sequence

from trailgrep.core.flatten import iter_leaves

from .jsonrpc import dumps

__all__ = ["event_line", "event_lines", "fit", "size", "clip", "summarize_columns",
           "DEFAULT_LIMIT", "HARD_LIMIT", "MIN_LIMIT", "LINE_CHARS", "VALUE_CHARS"]

#: Bytes of one tool result unless the tool sets its own.
DEFAULT_LIMIT = 16000
#: No argument raises a result above this.
HARD_LIMIT = 48000
MIN_LIMIT = 1000
#: Characters of one rendered event and of one value inside it.
LINE_CHARS = 360
VALUE_CHARS = 96
ELLIPSIS = "..."

#: Fields shown first in a rendered event, with the short label used for each.
_LEAD = (
    ("ecs.event.action", "action"), ("ecs.event.outcome", "outcome"),
    ("ecs.user.name", "user"), ("ecs.source.ip", "src"), ("ecs.destination.ip", "dst"),
    ("ecs.host.name", "host"), ("ecs.user.access_key.id", "key"),
    ("ecs.resource.name", "resource"), ("ecs.cloud.region", "region"),
    ("ecs.error.code", "error"),
)
_SKIP = frozenset(("_time", "_type", "_id", "_file", "_ingest_time", "_all", "_index"))


def size(value: Any) -> int:
    """Bytes of the compact JSON of `value`."""
    return len(dumps(value).encode("utf-8"))


def clip(text: Any, limit: int = VALUE_CHARS) -> str:
    """`text` on one line, cut to `limit` characters with a mark that it was cut."""
    value = text if isinstance(text, str) else dumps(text)
    value = " ".join(value.split())
    if len(value) <= limit:
        return value
    return value[:max(limit - len(ELLIPSIS), 1)] + ELLIPSIS


def _leaves(event: Dict[str, Any]) -> Dict[str, List[Any]]:
    out = {}  # type: Dict[str, List[Any]]
    for path, leaf in iter_leaves(event):
        out.setdefault(path, []).append(leaf)
    return out


def _value(leaves: Sequence[Any], limit: int) -> str:
    shown = [clip(leaf if isinstance(leaf, str) else dumps(leaf), limit) for leaf in leaves[:3]]
    text = ",".join(shown)
    if len(leaves) > 3:
        text += ",+%d" % (len(leaves) - 3)
    if not text or any(char in text for char in ' "=') or text != text.strip():
        return dumps(text)
    return text


def event_line(event: Dict[str, Any], fields: Optional[Sequence[str]] = None,
               max_chars: int = LINE_CHARS) -> str:
    """One event on one line: time, source type, id, then `name=value` pairs.

    With `fields`, exactly those fields are shown, in that order. Without, the normalised
    fields come first under short labels and the source's own fields follow until the
    line is full; `+N fields` says how many were left out. `get_event` returns all of them.
    """
    if not isinstance(event, dict):
        return clip(event, max_chars)
    head = [str(event.get("_time") or "-")]
    if event.get("_index"):
        head.append("[%s]" % event["_index"])
    if event.get("_type"):
        head.append(str(event["_type"]))
    if event.get("_id"):
        head.append("id=%s" % event["_id"])
    line = " ".join(head)
    leaves = _leaves(event)
    if fields:
        for name in fields:
            if name in _SKIP:
                continue
            found = leaves.get(name)
            part = " %s=%s" % (name, _value(found, VALUE_CHARS) if found else "-")
            if len(line) + len(part) > max_chars:
                line += " " + ELLIPSIS
                break
            line += part
        return line
    used = set()
    shown = set()  # values already on the line; a source field that repeats one is skipped
    for name, label in _LEAD:
        found = leaves.get(name)
        if not found:
            continue
        used.add(name)
        value = _value(found, VALUE_CHARS)
        part = " %s=%s" % (label, value)
        if len(line) + len(part) <= max_chars:
            line += part
            shown.add(value)
    rest = [name for name in leaves if name not in used and name not in _SKIP
            and not name.startswith("ecs.")]
    left = len(rest)
    for name in rest:
        value = _value(leaves[name], 64)
        if value in shown:
            left -= 1
            continue
        part = " %s=%s" % (name, value)
        if len(line) + len(part) > max_chars - 12:
            break
        line += part
        left -= 1
    if left > 0:
        line += " +%d fields" % left
    return line


def event_lines(events: Iterable[Dict[str, Any]], fields: Optional[Sequence[str]] = None,
                max_chars: int = LINE_CHARS) -> List[str]:
    return [event_line(event, fields, max_chars) for event in events]


def summarize_columns(records: Sequence[Dict[str, Any]], columns: Sequence[str],
                      top: int = 5, max_columns: int = 12) -> List[Dict[str, Any]]:
    """For each column: how many rows hold it, how many distinct values, the most common
    values with their counts. Read from the rows given, which may be a sample."""
    out = []  # type: List[Dict[str, Any]]
    for name in list(columns)[:max_columns]:
        counts = {}  # type: Dict[str, int]
        present = 0
        for record in records:
            value = record.get(name) if isinstance(record, dict) else None
            if value is None or value == "" or value == []:
                continue
            present += 1
            items = value if isinstance(value, list) else [value]
            for item in items[:8]:
                key = clip(item if isinstance(item, str) else dumps(item), 64)
                counts[key] = counts.get(key, 0) + 1
        ordered = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
        out.append({"column": name, "rows": present, "distinct": len(counts),
                    "top": [[value, count] for value, count in ordered[:top]]})
    return out


def _clip_strings(value: Any, limit: int) -> Any:
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + ELLIPSIS
    if isinstance(value, list):
        return [_clip_strings(item, limit) for item in value]
    if isinstance(value, dict):
        return {key: _clip_strings(item, limit) for key, item in value.items()}
    return value


def fit(payload: Dict[str, Any], limit: int = DEFAULT_LIMIT,
        lists: Sequence[str] = (), more: str = "") -> Dict[str, Any]:
    """`payload` made to fit `limit` bytes of compact JSON.

    `lists` names the keys whose lists may lose items from the end, in the order they are
    cut. `more` is the instruction for getting what was cut; it is copied into
    `truncated.more`. The returned object always fits, and has `truncated` exactly when
    something was removed.
    """
    limit = max(int(limit), 256)
    if size(payload) <= limit:
        return payload
    out = dict(payload)
    dropped = {}  # type: Dict[str, Dict[str, int]]
    note = {"reason": "the result was larger than %d bytes" % limit,
            "more": more or "Ask for fewer rows or fewer fields."}  # type: Dict[str, Any]
    out["truncated"] = note
    for key in lists:
        items = out.get(key)
        if not isinstance(items, list) or not items:
            continue
        total = len(items)
        low, high = 0, total
        while low < high:  # the most items that still fit
            middle = (low + high + 1) // 2
            out[key] = items[:middle]
            dropped[key] = {"shown": middle, "of": total}
            note["cut"] = dropped
            if size(out) <= limit:
                low = middle
            else:
                high = middle - 1
        out[key] = items[:low]
        if low < total:
            dropped[key] = {"shown": low, "of": total}
        else:
            dropped.pop(key, None)
        note["cut"] = dropped
        if size(out) <= limit:
            return out
    for width in (400, 160, 64):
        clipped = _clip_strings(out, width)
        clipped["truncated"] = dict(note, strings="values longer than %d characters were cut"
                                    % width)
        if size(clipped) <= limit:
            return clipped
    small = {"truncated": {"reason": note["reason"], "more": clip(note["more"], 200)}}
    for key in ("result_id", "rows_total", "error"):
        if key in payload and size(dict(small, **{key: payload[key]})) <= limit:
            small[key] = payload[key]
    # That the answer was made from part of the data outlives every cut made to fit.
    for key, mark in (("complete", False), ("partial", True)):
        said = payload.get(key) is False if key == "complete" else bool(payload.get(key))
        if said and size(dict(small, **{key: mark})) <= limit:
            small[key] = mark
    return small
