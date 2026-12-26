"""Case messages: what a destination is told when a case is opened, changes status or
gets an owner.

    for event, entry in events_of(before, after):        # bodies of the case record
        message = case_message(event, case_id, after, entry, base_url)
        deliver(message, sink, rule=case_rule(message))  # or the detect deliverer

A case message is shaped like a detection, as a report summary and a playbook message
are (`trailgrep.sinks.kinds`), so every sink type lays it out with what it already has: a
chat card, a page, a ticket, a JSON body. The three events:

    case.created          a case was opened
    case.status_changed   open, in_progress or resolved; a resolution travels with it
    case.assigned         the case got an owner (clearing the owner sends nothing)

Routing is the alert routing of each sink. The message carries the severity of the
case, the tags of the case plus `trailgrep.case` and the event name, and the rule id
`trailgrep.case`. So a sink takes case messages by default when it takes alerts of that
severity, `exclude_rule_ids: ["trailgrep.case"]` keeps them out of a sink, and
`exclude_tags: ["case.assigned"]` keeps one event out.

Every message of one case has the same `dedup_key`, so a paging destination keeps them
in one incident. Each has its own `detection_id`, so one event is sent once.

Nothing here reads the store or the network. What is told is what the case record
holds: its title, description, severity, status, owner, tags and the number of linked
alerts. Notes, tasks and pinned events are never part of a message.
"""

from typing import Any, Dict, List, Mapping, Optional, Tuple

from .kinds import CASE, CASE_ASSIGNED, CASE_CREATED, CASE_EVENTS, CASE_STATUS_CHANGED
from .model import SEVERITIES

__all__ = ["RULE_ID", "TEXT_KEY", "TOPIC", "events_of", "case_message", "case_rule",
           "case_url", "outbox_body"]

RULE_ID = "trailgrep.case"
TEXT_KEY = "case_message"
#: The outbox topic case events wait under (`trailgrep.store.outbox`).
TOPIC = "case_event"
MAX_TEXT = 4000
#: The activity kinds of a case (`trailgrep.cases.manager`) that are events here.
_ACTIVITY = {"created": CASE_CREATED, "status_changed": CASE_STATUS_CHANGED,
             "owner_changed": CASE_ASSIGNED}
_STATUS_WORDS = {"open": "reopened", "in_progress": "in progress", "resolved": "resolved"}


def _clip(value: Any, limit: int = MAX_TEXT) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def _status(value: Any) -> str:
    return str(value or "open").replace("_", " ")


def events_of(before: Optional[Mapping[str, Any]],
              after: Optional[Mapping[str, Any]]) -> List[Tuple[str, Dict[str, Any]]]:
    """The events in one change of a case record: `[(event, activity entry)]`, in the
    order they happened. `before` is None for a new case. A deleted case (`after` None)
    and a change that touched only notes, tasks, pins or links give none."""
    if not isinstance(after, Mapping):
        return []
    seen = set()
    if isinstance(before, Mapping):
        seen = {entry.get("id") for entry in before.get("activity") or []
                if isinstance(entry, Mapping)}
    found = []  # type: List[Tuple[str, Dict[str, Any]]]
    for entry in after.get("activity") or []:
        if not isinstance(entry, Mapping) or entry.get("id") in seen:
            continue
        event = _ACTIVITY.get(str(entry.get("kind")))
        if event is None:
            continue
        detail = entry.get("detail") if isinstance(entry.get("detail"), Mapping) else {}
        if event == CASE_ASSIGNED and not detail.get("to"):
            continue                       # the owner was cleared: nobody to tell
        found.append((event, dict(entry)))
    return found


def case_url(case_id: str, base_url: Optional[str]) -> Optional[str]:
    """The page of a case in the app, or None when the public URL is not known."""
    if not base_url or not case_id:
        return None
    return "%s/alerts/cases/%s" % (str(base_url).rstrip("/"), case_id)


def _words(event: str, case: Mapping[str, Any], entry: Mapping[str, Any]
           ) -> Tuple[str, str]:
    """`(title, text)` of a message."""
    name = _clip(case.get("title") or "Untitled case", 300)
    actor = str(entry.get("actor") or "system")
    detail = entry.get("detail") if isinstance(entry.get("detail"), Mapping) else {}
    if event == CASE_CREATED:
        text = "Opened by %s." % actor
        if case.get("owner"):
            text += " Assigned to %s." % case["owner"]
        if case.get("description"):
            text += "\n\n" + _clip(case["description"])
        return "Case opened: %s" % name, text
    if event == CASE_ASSIGNED:
        owner = str(detail.get("to") or case.get("owner") or "")
        text = "Assigned to %s by %s." % (owner, actor)
        if detail.get("from"):
            text += " It was assigned to %s." % detail["from"]
        return "Case assigned to %s: %s" % (_clip(owner, 120), name), text
    status = str(detail.get("to") or case.get("status") or "open")
    text = "Status changed from %s to %s by %s." % (
        _status(detail.get("from")), _status(status), actor)
    resolution = detail.get("resolution") or (case.get("resolution")
                                              if status == "resolved" else None)
    if resolution:
        text += "\n\nResolution: " + _clip(resolution)
    return "Case %s: %s" % (_STATUS_WORDS.get(status, _status(status)), name), text


def case_message(event: str, case_id: str, case: Mapping[str, Any],
                 entry: Optional[Mapping[str, Any]] = None,
                 base_url: Optional[str] = None) -> Dict[str, Any]:
    """The message of one case event, shaped like a detection.

    case: the body of the case record after the change. entry: the activity entry of
    the event (`events_of`). Raises ValueError for an event that is not one of the
    three.
    """
    if event not in CASE_EVENTS:
        raise ValueError("a case event is one of: %s" % ", ".join(CASE_EVENTS))
    entry = dict(entry or {})
    detail = entry.get("detail") if isinstance(entry.get("detail"), Mapping) else {}
    severity = case.get("severity") if case.get("severity") in SEVERITIES else "medium"
    moment = entry.get("time") or case.get("opened_at")
    title, text = _words(event, case, entry)
    tags = [RULE_ID, event]
    for tag in case.get("tags") or []:
        if isinstance(tag, str) and tag and tag not in tags:
            tags.append(tag)
    alerts = case.get("alert_count")
    if isinstance(alerts, bool) or not isinstance(alerts, int):
        alerts = len(case.get("alerts") or [])
    summary = {
        "id": case_id, "title": case.get("title"), "severity": severity,
        "status": case.get("status") or "open", "owner": case.get("owner"),
        "tags": [tag for tag in case.get("tags") or [] if isinstance(tag, str)],
        "alerts": alerts, "opened_at": case.get("opened_at"),
        "opened_by": case.get("opened_by"), "changed_by": entry.get("actor"),
    }  # type: Dict[str, Any]
    if event != CASE_CREATED:
        summary["previous"] = detail.get("from")
    if case.get("status") == "resolved" and case.get("resolution"):
        summary["resolution"] = _clip(case["resolution"])
    # Severity, status and owner are on every card already (`kinds.facts`); the fields
    # add what is particular to this event.
    fields = []  # type: List[Dict[str, str]]
    if event == CASE_STATUS_CHANGED and detail.get("from"):
        fields.append({"label": "Previous status", "value": _status(detail["from"])})
    if event == CASE_ASSIGNED and detail.get("from"):
        fields.append({"label": "Previous owner", "value": str(detail["from"])})
    if alerts:
        fields.append({"label": "Alerts", "value": str(alerts)})
    fields.append({"label": "Opened by" if event == CASE_CREATED else "Changed by",
                   "value": str(entry.get("actor") or "system")})
    message = {
        "_time": moment, "message_kind": CASE, "case_event": event,
        "detection_id": "case_%s_%s" % (case_id, entry.get("id") or event),
        "rule_id": RULE_ID, "rule_name": _clip(case.get("title") or "Untitled case", 300),
        "severity": severity, "tags": tags, "group": {"case_id": case_id},
        "dedup_key": "case:%s" % case_id, "count": 1,
        "window_start": moment, "window_end": moment,
        "title": title, "fields": fields, "samples": [],
        # The text is carried as data, so a sink escapes it for its own markup.
        TEXT_KEY: text, "case": summary,
    }  # type: Dict[str, Any]
    link = case_url(case_id, base_url)
    if link:
        message["url"] = link
    return message


def case_rule(message: Mapping[str, Any]) -> Dict[str, Any]:
    """The stand-in rule a case message is delivered with: its body is the carried
    text. It names no sinks, so the message is offered to every sink and each sink's
    routing decides."""
    return {"id": RULE_ID, "name": message.get("rule_name") or "Case",
            "alert": {"body": "{{ detection.%s }}" % TEXT_KEY}}


def outbox_body(event: str, case_id: str, case: Mapping[str, Any],
                entry: Mapping[str, Any]) -> Dict[str, Any]:
    """What waits in the outbox between the change and the delivery: the event, and the
    few fields of the case a message is made of. Notes, tasks, pins and the activity
    log stay in the case."""
    kept = {key: case.get(key) for key in (
        "title", "description", "severity", "status", "owner", "tags", "resolution",
        "opened_at", "opened_by") if case.get(key) is not None}
    if kept.get("description"):
        kept["description"] = _clip(kept["description"])
    if kept.get("resolution"):
        kept["resolution"] = _clip(kept["resolution"])
    kept["alert_count"] = len(case.get("alerts") or [])       # the count is what is told
    return {"event": event, "case_id": case_id, "case": kept,
            "entry": {key: entry.get(key) for key in ("id", "time", "kind", "actor", "detail")}}
