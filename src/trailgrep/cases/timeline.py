"""The timeline of a case: one list, oldest first, of everything that happened.

    build_timeline(case_body, {alert_id: alert_record})

It merges four things in time order:

- when each linked alert fired (the alert's own time, not when it was linked),
- notes, at the time they were written,
- pins: a pinned event at the event's own time, a pinned query when it was pinned,
- tasks added, and the case's `activity` list: status, severity and owner changes,
  tasks ticked, alerts linked and unlinked, merges.

Entries that share a time keep a fixed order (the order below), so the same case always
gives the same timeline.

Each entry is `{"at", "kind", "change", "actor", "text", "ref", "detail"}`. `kind` is the
broad sort the page picks an icon by (`alert`, `status`, `note`, `task`, `pin`); `change`
says exactly what happened (`task_done`, `alert_linked`, `case_opened`, ...); `ref` is
the id of the alert, note, task or pin the entry is about, or None.
"""

from typing import Any, Dict, List, Optional, Tuple

from trailgrep.core.timeutil import TimeError, parse_rfc3339, to_rfc3339
from trailgrep.entities.alerts import alert_summary, alert_time

__all__ = ["build_timeline", "moment", "KINDS"]

KINDS = ("alert", "status", "note", "task", "pin")
_KIND_OF = {
    "alert": "alert", "alert_linked": "alert", "alert_unlinked": "alert",
    "note": "note", "note_edited": "note", "note_removed": "note",
    "task_added": "task", "task_done": "task", "task_reopened": "task",
    "task_assigned": "task", "task_removed": "task",
    "event": "pin", "pin": "pin", "pin_removed": "pin",
}
_REF_KEYS = ("alert_id", "note_id", "task_id", "pin_id")

_WORDS = {
    "created": "Case opened",
    "alert_linked": "Alert linked",
    "alert_unlinked": "Alert unlinked",
    "note_edited": "Note edited",
    "note_removed": "Note removed",
    "pin_removed": "Pin removed",
    "merged_into": "Merged into another case",
}


def moment(text: Any) -> Optional[Tuple[float, str]]:
    """`(epoch seconds, RFC 3339 with milliseconds)` for a stored time, or None."""
    if not isinstance(text, str) or not text:
        return None
    try:
        parsed = parse_rfc3339(text)
    except (TimeError, ValueError):
        return None
    return parsed.timestamp(), to_rfc3339(parsed)


def _first_line(text: Any, limit: int = 140) -> str:
    for line in str(text or "").splitlines():
        line = line.strip()
        if line:
            return line if len(line) <= limit else line[:limit - 1] + "\u2026"
    return ""


def _activity_summary(kind: str, detail: Dict[str, Any]) -> str:
    if kind == "status_changed":
        text = "Status changed from %s to %s" % (detail.get("from"), detail.get("to"))
        if detail.get("resolution"):
            text += ": " + _first_line(detail["resolution"])
        return text
    if kind == "resolution_changed":
        return "Resolution changed: " + _first_line(detail.get("to"))
    if kind in ("severity_changed", "owner_changed", "title_changed"):
        name = kind.split("_", 1)[0].capitalize()
        return "%s changed from %s to %s" % (name, detail.get("from") or "none",
                                             detail.get("to") or "none")
    if kind in ("task_done", "task_reopened", "task_removed"):
        word = {"task_done": "done", "task_reopened": "reopened",
                "task_removed": "removed"}[kind]
        return "Task %s: %s" % (word, detail.get("title") or detail.get("task_id"))
    if kind == "task_assigned":
        return "Task assigned to %s: %s" % (detail.get("to") or "nobody", detail.get("title"))
    if kind == "merged":
        return "Merged in case %s (%s)" % (detail.get("from_case"), detail.get("title"))
    return _WORDS.get(kind, kind.replace("_", " ").capitalize())


def build_timeline(body: Dict[str, Any], alerts: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every entry, oldest first (see the module text for the shape of one)."""
    entries = []  # type: List[Tuple[float, int, int, Dict[str, Any]]]

    def add(when: Any, rank: int, change: str, actor: Any, summary: str,
            detail: Dict[str, Any], fallback: Any = None) -> None:
        at = moment(when) or moment(fallback)
        if at is None:
            return
        ref = None
        for key in _REF_KEYS:
            if detail.get(key):
                ref = detail[key]
                break
        entries.append((at[0], rank, len(entries), {
            "at": at[1], "kind": _KIND_OF.get(change, "status"), "change": change,
            "actor": actor, "text": summary, "ref": ref, "detail": detail}))

    linked_at = {}  # type: Dict[str, Any]
    for entry in body.get("activity") or []:
        kind = entry.get("kind") or "change"
        detail = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
        if kind == "alert_linked":
            linked_at[detail.get("alert_id")] = entry.get("time")
        ref = dict(detail)
        if entry.get("from_case"):
            ref["from_case"] = entry["from_case"]
        shown = "case_opened" if kind == "created" else kind
        summary = _activity_summary(kind, detail)
        if kind == "created" and entry.get("from_case"):
            summary = "Case %s opened (%s)" % (entry["from_case"], detail.get("title"))
        add(entry.get("time"), 0 if kind == "created" else 5, shown, entry.get("actor"),
            summary, ref)
    for alert_id in body.get("alerts") or []:
        record = alerts.get(alert_id)
        if record is None:
            add(linked_at.get(alert_id), 1, "alert", None,
                "Alert %s (the alert no longer exists)" % alert_id, {"alert_id": alert_id},
                body.get("opened_at"))
            continue
        short = alert_summary(record)
        summary = "Alert fired: %s" % short["title"]
        if short.get("severity"):
            summary += " (%s)" % short["severity"]
        add(alert_time(record), 1, "alert", None, summary,
            {"alert_id": alert_id, "rule_id": short.get("rule_id"),
             "severity": short.get("severity")}, linked_at.get(alert_id))
    for pin in body.get("pins") or []:
        ref = {"pin_id": pin.get("id")}
        if pin.get("from_case"):
            ref["from_case"] = pin["from_case"]
        if pin.get("kind") == "event":
            event = pin.get("event") if isinstance(pin.get("event"), dict) else {}
            ecs = event.get("ecs") if isinstance(event.get("ecs"), dict) else {}
            action = (ecs.get("event") or {}).get("action") \
                if isinstance(ecs.get("event"), dict) else None
            parts = [str(part) for part in (event.get("_type"), action) if part]
            summary = "Pinned event" + (": " + " ".join(parts) if parts else "")
            if pin.get("note"):
                summary += " (%s)" % _first_line(pin["note"])
            ref["pinned_at"] = pin.get("pinned_at")
            add(event.get("_time"), 2, "event", pin.get("pinned_by"), summary, ref,
                pin.get("pinned_at"))
        elif pin.get("hidden"):      # withheld from this reader, see `pins.py`
            add(pin.get("pinned_at"), 3, "pin", pin.get("pinned_by"),
                "Pinned saved query (hidden by your role)", dict(ref, hidden=True))
        else:
            label = pin.get("title") or _first_line(pin.get("query"), 80)
            add(pin.get("pinned_at"), 3, "pin", pin.get("pinned_by"),
                "Pinned query: %s" % label, ref)
    for note in body.get("notes") or []:
        ref = {"note_id": note.get("id")}
        if note.get("from_case"):
            ref["from_case"] = note["from_case"]
        add(note.get("created_at"), 4, "note", note.get("author"),
            "Note: %s" % _first_line(note.get("text")), ref)
    for task in body.get("tasks") or []:
        ref = {"task_id": task.get("id")}
        if task.get("from_case"):
            ref["from_case"] = task["from_case"]
        add(task.get("created_at"), 4, "task_added", task.get("created_by"),
            "Task added: %s" % task.get("title"), ref)
    entries.sort(key=lambda item: item[:3])
    return [entry for _, _, _, entry in entries]
