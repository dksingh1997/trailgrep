"""Wrong data must not read as healthy.

A connection can index events without an error and still deliver data nobody can use.
The live reader counts four such things for every object it settles
(`trailgrep.ingest.pipeline.ObjectStats`, `trailgrep.ingest.runner.ObjectResult`), the
run adds them to the hourly history of the connection, and `problems` turns them into
the sentences its health shows. Any of them makes a connection `warning`, and so does
what a stream connection writes down about records it never read:

    stream_gap       records of a stream were never read, or never indexed: the stream
                     dropped them before they were read, they could not be decoded, or
                     a buffer file was lost and the stream did not give its events
                     again. Said for 24 hours after the last time it happened.
    failed_objects   an object was given up on after the last attempt to read it.
                     One in the last 24 hours is enough.
    wrapped_json     events of a JSON source type still carry their JSON document as
                     text inside one field, the way a log forwarder wraps a line
                     (`{"log": "{...}"}`).
    empty_ecs        the normalisation of the source type found none of its fields in
                     an event: `ecs` is missing, or holds only what is true of every
                     event of that source type.
    time_fallbacks   events had no time that could be read and got the time of the
                     event before them, or of their file.

The last three are a share: more than `SHARE` (5%) of the events the reader looked at
in the last hour, and only when it looked at `MIN_EVENTS` (20) or more. "The last hour"
is the running clock hour and the one before it, the same hours `events_1h` counts.
Events loaded by a backfill are not looked at: a backfill reports on itself.

What a sentence shows as the newest example is a file name or a short list of field
names (`trailgrep.ingest.pipeline.safe_fields`), never a value and never an event.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from trailgrep.ingest import FAILED
from trailgrep.ingest.runner import MAX_ATTEMPTS

from .metering import rfc3339
from .state import HOUR, hour_of

SHARE = 0.05                        # above this share of the events read: a warning
MIN_EVENTS = 20                     # events read in the window before a share counts
WINDOW_SECONDS = HOUR               # the window of the three shares
FAILED_WINDOW_SECONDS = 24 * HOUR   # how long an object that was given up on counts
SHARED = ("wrapped_json", "empty_ecs", "time_fallbacks")   # the most telling first
COUNTERS = ("checked", "time_fallbacks", "empty_ecs", "wrapped_json", "failed_objects")
STATE_KEY = "quality_examples"
#: Where the state of a stream connection keeps what its stream left unread, written by
#: `trailgrep.streams.connection`: `{"at", "records", "unknown", "text"}`.
STREAM_LOSS_KEY = "stream_loss"
FILE_CHARS = 200
FIELD_CHARS = 24
FIELDS_SHOWN = 6


def new() -> Dict[str, Any]:
    """What one run has counted so far."""
    found: Dict[str, Any] = {name: 0 for name in COUNTERS}
    found["examples"] = {}
    return found


def note(found: Dict[str, Any], result: Any, max_attempts: int = MAX_ATTEMPTS) -> None:
    """Add what one settled object says about its events."""
    found["checked"] += int(getattr(result, "checked", 0) or 0)
    examples = getattr(result, "examples", None) or {}
    for kind in SHARED:
        count = int(getattr(result, kind, 0) or 0)
        if count:
            found[kind] += count
            found["examples"][kind] = {"file": result.key,
                                       "fields": list(examples.get(kind) or [])}
    if result.status == FAILED and int(getattr(result, "attempts", 0) or 0) >= max_attempts:
        found["failed_objects"] += 1
        found["examples"]["failed_objects"] = {"file": result.key}


def save(svc: Any, connection_id: str, found: Optional[Mapping[str, Any]], now: float) -> None:
    """Write what a run counted to the hourly history, and keep the newest example of
    each kind in the connection's state."""
    if not found:
        return
    counters = {name: int(found[name]) for name in COUNTERS if found.get(name)}
    if not counters:
        return
    svc.state.add_hour(connection_id, now, **counters)
    examples = found.get("examples") or {}
    if not examples:
        return

    def change(state: Dict[str, Any]) -> None:
        kept = dict(state.get(STATE_KEY) or {})
        for kind, example in examples.items():
            kept[kind] = dict(example, at=rfc3339(now))
        state[STATE_KEY] = kept
    svc.state.mutate(connection_id, change)


def _sum(rows: List[Mapping[str, Any]], name: str, since: float) -> int:
    return sum(int(row.get(name) or 0) for row in rows if int(row["hour"]) >= hour_of(since))


def _plain(text: Any, limit: int) -> str:
    """Text for a sentence: one line, printable, cut at `limit` characters."""
    shown = "".join(char if char.isprintable() else " " for char in str(text or ""))
    shown = " ".join(shown.split())
    return shown if len(shown) <= limit else shown[:limit - 3] + "..."


def _example(method: str, kept: Any) -> Dict[str, Any]:
    """The newest example as it may be shown: `{"at", "file", "fields"}`. The file is
    left out for a connection whose files are Trailgrep's own buffers."""
    kept = kept if isinstance(kept, dict) else {}
    fields = [_plain(name, FIELD_CHARS) for name in (kept.get("fields") or [])
              if isinstance(name, str)][:FIELDS_SHOWN]
    file_name = _plain(kept.get("file"), FILE_CHARS) if kept.get("file") else None
    return {"at": kept.get("at"), "file": file_name if method == "s3" else None,
            "fields": fields}


def _percent(count: int, total: int) -> str:
    share = 100.0 * count / total
    return "%d%%" % round(share) if share == int(share) or share >= 10 else "%.1f%%" % share


def _where(example: Mapping[str, Any]) -> str:
    """` The newest one is in the file X and has the fields a, b.` or what is known."""
    fields = ", ".join(example.get("fields") or [])
    if example.get("file") and fields:
        return " The newest one is in the file %s and has the fields %s." % (
            example["file"], fields)
    if example.get("file"):
        return " The newest one is in the file %s." % (example["file"],)
    if fields:
        return " The newest one has the fields %s." % (fields,)
    return ""


def _sentence(kind: str, count: int, checked: int, example: Mapping[str, Any],
              source_type: str) -> str:
    share = "%d of the %d events read in the last hour (%s)" % (
        count, checked, _percent(count, checked))
    if kind == "wrapped_json":
        field = (example.get("fields") or ["one field"])[0]
        where = " The newest one is in the file %s." % (example["file"],) \
            if example.get("file") else ""
        return ("%s carry their JSON document as text inside the field %s, the way a log "
                "forwarder wraps a line, so the fields of %s cannot be searched or "
                "normalized.%s Send the document itself, or add a parse_json_fields step "
                "for that field." % (share, field, source_type or "the source", where))
    if kind == "empty_ecs":
        return ("%s could not be normalized: none of the fields that %s events have was "
                "found in them.%s Check that the connection has the right source type and "
                "that the sender does not reshape the records."
                % (share, source_type or "this source type's", _where(example)))
    return ("%s have no time that could be read, and got the time of the event before "
            "them or of their file.%s Add an extract_timestamp step that names the "
            "field with the time, or correct the source type." % (share, _where(example)))


def problems(body: Mapping[str, Any], state: Mapping[str, Any],
             rows: List[Mapping[str, Any]], now: float) -> List[Dict[str, Any]]:
    """What is wrong with the data of a connection right now, the most important first:

        {"kind": "time_fallbacks", "count": 38, "of": 412, "share": 0.0922,
         "window": "1h", "text": "38 of the 412 events read in the last hour ...",
         "example": {"at": "2026-12-20T11:58:00Z", "file": None, "fields": ["msg"]}}

    body: the stored connection. state: its runtime state. rows: its hourly history.
    Empty for a connection whose data is as it should be.
    """
    method = str(body.get("method") or "")
    source_type = str(body.get("source_type") or "")
    kept = state.get(STATE_KEY) or {}
    found: List[Dict[str, Any]] = []
    failed = _sum(rows, "failed_objects", now - FAILED_WINDOW_SECONDS)
    if failed:
        example = _example("s3", kept.get("failed_objects"))
        text = ("%d file%s could not be read and %s given up on after %d attempts in the "
                "last 24 hours.%s The rejected records of this connection say why. A file "
                "that was given up on is not read again by itself."
                % (failed, "" if failed == 1 else "s", "was" if failed == 1 else "were",
                   MAX_ATTEMPTS, " The newest is %s." % (example["file"],)
                   if example.get("file") else ""))
        found.append({"kind": "failed_objects", "count": failed, "of": None, "share": None,
                      "window": "24h", "text": text, "example": example})
    unread = state.get(STREAM_LOSS_KEY)
    if isinstance(unread, dict) and unread.get("text") \
            and now - float(unread.get("at") or 0) < FAILED_WINDOW_SECONDS:
        # Records of a stream that were never read, or never indexed (written down by
        # `trailgrep.streams.connection`). Nothing brings them back, so it is said first.
        found.insert(0, {"kind": "stream_gap", "count": int(unread.get("records") or 0),
                         "of": None, "share": None, "window": "24h",
                         "text": str(unread["text"]),
                         "example": {"at": rfc3339(float(unread.get("at") or 0)),
                                     "file": None, "fields": []}})
    checked = _sum(rows, "checked", now - WINDOW_SECONDS)
    if checked < MIN_EVENTS:
        return found
    for kind in SHARED:
        count = _sum(rows, kind, now - WINDOW_SECONDS)
        if count <= SHARE * checked:
            continue
        example = _example(method, kept.get(kind))
        found.append({"kind": kind, "count": count, "of": checked,
                      "share": round(count / float(checked), 4), "window": "1h",
                      "text": _sentence(kind, count, checked, example, source_type),
                      "example": example})
    return found


def figures(rows: List[Mapping[str, Any]], now: float) -> Dict[str, int]:
    """The counts behind `problems`, for the health payload."""
    out = {"checked_1h": _sum(rows, "checked", now - WINDOW_SECONDS)}
    for kind in SHARED:
        out[kind + "_1h"] = _sum(rows, kind, now - WINDOW_SECONDS)
    out["failed_objects_24h"] = _sum(rows, "failed_objects", now - FAILED_WINDOW_SECONDS)
    return out


__all__ = ["COUNTERS", "FAILED_WINDOW_SECONDS", "MIN_EVENTS", "SHARE", "WINDOW_SECONDS",
           "figures", "new", "note", "problems", "save"]
