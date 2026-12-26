"""Reading the audit log for `GET /v1/audit` and Home's recent activity.

An audit event is written to the store's outbox in the same transaction as the change
it describes; the `sysindex` service moves it to the `_audit` index a few seconds later.
A read therefore merges two places: events still waiting in the outbox, and the index,
which is queried **as the caller** through `app.query`. Without the index the outbox
alone is read, and the response says so.
"""

import base64
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.api import ApiError
from trailgrep.store import parse_timestamp

__all__ = ["read_audit", "audit_item", "QUIET_ACTIONS"]

OUTBOX_WINDOW = 5000
#: Actions left out of Home's recent activity: they are frequent and say little there.
QUIET_ACTIONS = ("query.run", "auth.session", "session.create", "session.delete",
                 "auth.api_key")
_GLOB = re.compile(r"^[A-Za-z0-9_.:\-*]{1,200}$")
_LINKS = {
    "rules": "/detections/%s", "rule": "/detections/%s",
    "alerts": "/alerts/%s", "alert": "/alerts/%s",
    "cases": "/alerts/cases/%s", "case": "/alerts/cases/%s",
    "connections": "/connections/%s", "connection": "/connections/%s",
    "sinks": "/settings/sinks/%s", "sink": "/settings/sinks/%s",
    "dashboards": "/dashboards/%s", "dashboard": "/dashboards/%s",
}
_PAGES = {"users": "/settings/users", "roles": "/settings/roles",
          "api_keys": "/settings/api-keys", "sessions": "/settings/users",
          "settings": "/settings", "sso_connections": "/settings/sso"}


def _quoted(value: str) -> str:
    return '"%s"' % value.replace("\\", "\\\\").replace('"', '\\"')


def _matches(pattern: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if "*" not in pattern:
        return value == pattern
    regex = "".join(".*" if char == "*" else re.escape(char) for char in pattern)
    return re.match(regex + r"\Z", value) is not None


def audit_item(event: Mapping[str, Any]) -> Dict[str, Any]:
    """One audit event (from the outbox or the index) in the shape the web app lists."""
    actor = event.get("actor") if isinstance(event.get("actor"), Mapping) else {}
    target = event.get("target") if isinstance(event.get("target"), Mapping) \
        else event.get("resource") if isinstance(event.get("resource"), Mapping) else {}
    detail = event.get("detail") if isinstance(event.get("detail"), Mapping) else {}
    who = actor.get("name") or actor.get("id") or "unknown"
    what = target.get("name") or target.get("id")
    kind = target.get("kind")
    outcome = event.get("outcome") or "success"
    action = str(event.get("action") or "")
    if outcome == "denied" and detail.get("method") and detail.get("path"):
        words = [str(who), "was refused", str(detail["method"]), str(detail["path"])]
    else:
        words = [str(who), "was refused" if outcome == "denied" else
                 "failed" if outcome == "failure" else "did", action]
        if what:
            words.extend(["on", str(what)])
    link = None
    if kind in _LINKS and target.get("id"):
        link = {"path": _LINKS[kind] % target["id"], "query": {}}
    elif kind in _PAGES:
        link = {"path": _PAGES[kind], "query": {}}
    reason = detail.get("reason")
    return {
        "id": event.get("event_id") or event.get("_id"),
        "at": event.get("_time"),
        "actor": who, "actor_id": actor.get("id"), "actor_kind": actor.get("type"),
        "action": action or None,
        "target_kind": kind, "target": what, "target_id": target.get("id"),
        "outcome": outcome, "ip": actor.get("ip"),
        "summary": " ".join(word for word in words if word),
        "link": link,
        "detail": str(reason) if reason else None,
        "data": dict(detail) or None,
        "changed": event.get("changed"),
        "request_id": event.get("request_id") or detail.get("request_id"),
        "source": event.get("source") or detail.get("source"),
    }


def _when(event: Mapping[str, Any]) -> float:
    try:
        return parse_timestamp(str(event.get("_time")))
    except Exception:  # noqa: BLE001 - an event with a bad time sorts last
        return 0.0


def _newest_first(event: Mapping[str, Any]) -> Tuple[float, int, str]:
    """Sort key: time, then the order of writing for events that share a time. Events
    still in the outbox carry its `id` and are newer than indexed ones of the same time."""
    written = event.get("id")
    return (_when(event), written if isinstance(written, int) else 0,
            str(event.get("event_id") or ""))


def _event_key(event: Mapping[str, Any]) -> str:
    return str(event.get("event_id") or event.get("_id") or event.get("id"))


def _read_cursor(cursor: Optional[str]) -> Tuple[Optional[float], Tuple[str, ...]]:
    """`(time, keys already shown at that time)` of a cursor made by `_cursor`."""
    if not cursor:
        return None, ()
    try:
        moment, _, keys = base64.urlsafe_b64decode(cursor.encode("ascii")).decode(
            "utf-8").partition("~")
        return float(moment), tuple(key for key in keys.split(",") if key)
    except (ValueError, UnicodeError):
        raise ApiError.bad_request("`cursor` is not a cursor this endpoint gave out. Start "
                                   "again without it.", field="cursor")


def _cursor(shown: List[Mapping[str, Any]], before: Tuple[str, ...], limit_time: Optional[float]
            ) -> str:
    """Where the next page starts: the time of the last event shown, and every event
    shown that has exactly that time, so events that share a time are neither skipped
    nor shown twice."""
    last = _when(shown[-1])
    keys = [_event_key(event) for event in shown if _when(event) == last]
    if limit_time is not None and limit_time == last:
        keys.extend(before)
    text = "%r~%s" % (last, ",".join(keys))
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii")


def read_audit(app: Any, request: Any, start: Any = None, end: Any = None,
               actor: Optional[str] = None, action: Optional[str] = None,
               outcome: Optional[str] = None, limit: int = 50,
               skip: Tuple[str, ...] = (), record: bool = False,
               cursor: Optional[str] = None) -> Dict[str, Any]:
    """Audit events, newest first, as `{"items", "total", "next", "truncated", "sources",
    "note"}`. `truncated` says older matches exist; `next` is then the `cursor` that
    continues after the last event shown, with the same filters.

    actor: an actor id or name. action: an action, or a glob such as `rule.*`.
    skip: actions to leave out. The index is read with the caller's own rights, so a
    caller without `audit:read` is refused by `app.query`. The read is not itself
    recorded as a query (`record`): each look at the log would add a line to it.
    """
    if action is not None and not _GLOB.match(action):
        raise ApiError.bad_request(
            "`action` is an action name such as rule.update, or a pattern such as rule.*.",
            field="action")
    if outcome is not None and outcome not in ("success", "failure", "denied"):
        raise ApiError.bad_request("`outcome` must be success, failure or denied.",
                                   field="outcome")
    first = app._epoch(start, "start")
    last = app._epoch(end, "end", upper=True)
    after, shown_before = _read_cursor(cursor)
    if after is not None:
        # Whole seconds for the engine; `wanted` then keeps to the exact time.
        last = min(last, int(after) + 1) if last is not None else int(after) + 1

    def wanted(event: Mapping[str, Any]) -> bool:
        if after is not None and (_when(event) > after or _event_key(event) in shown_before):
            return False
        if event.get("action") in skip:
            return False
        if action is not None and not _matches(action, event.get("action")):
            return False
        if outcome is not None and event.get("outcome") != outcome:
            return False
        if actor is not None:
            who = event.get("actor") if isinstance(event.get("actor"), Mapping) else {}
            if actor not in (who.get("id"), who.get("name"), who.get("user_id")):
                return False
        moment = _when(event)
        if first is not None and moment < first:
            return False
        return last is None or moment < last

    found = {}  # type: Dict[str, Mapping[str, Any]]
    sources = []  # type: List[str]
    note = None
    indexed = 0
    pending = app.store.drain_audit(OUTBOX_WINDOW)
    if pending:
        sources.append("outbox")
    for event in pending:
        if wanted(event):
            found[str(event.get("event_id") or event.get("id"))] = event
    backlog = app.store.audit_backlog() if len(pending) >= OUTBOX_WINDOW else len(pending)
    if backlog > len(pending):
        note = ("%d audit events wait to be indexed and only the oldest %d of them can be "
                "read here. They are indexed once the sysindex service runs."
                % (backlog, len(pending)))

    if "audit" in app.engine.list_indexes():
        terms = ["_index=_audit"]
        if action is not None:
            terms.append("action=%s" % (action if "*" in action else _quoted(action)))
        if outcome is not None:
            terms.append("outcome=%s" % outcome)
        if actor is not None:
            terms.append("(actor.id=%s or actor.name=%s or actor.user_id=%s)"
                         % ((_quoted(actor),) * 3))
        for name in skip:
            terms.append("not action=%s" % _quoted(name))
        result = app.query(request, " ".join(terms), first, last,
                           limit=limit + len(shown_before), record=record)
        sources.append("index")
        indexed = len(result.events or [])
        for event in result.events or []:
            if after is None or wanted(event):
                found.setdefault(str(event.get("event_id") or event.get("_id")), event)
    elif note is None and not pending:
        note = "The audit index has no events yet."

    ordered = sorted(found.values(), key=_newest_first, reverse=True)
    items = [audit_item(event) for event in ordered[:limit]]
    truncated = len(ordered) > limit or indexed >= limit + len(shown_before)
    following = _cursor(ordered[:limit], shown_before, after) if truncated and items else None
    return {"items": items, "total": len(items), "next": following,
            "truncated": truncated, "sources": sources, "note": note}
