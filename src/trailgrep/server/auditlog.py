"""Reading the audit log for `GET /v1/audit` and Home's recent activity.

An audit event is written to the store's outbox in the same transaction as the change
it describes; the `sysindex` service moves it to the `_audit` index a few seconds later.
A read therefore merges two places: events still waiting in the outbox, and the index,
which is queried **as the caller** through `app.query`. Without the index the outbox
alone is read, and the response says so.

Paging. A page ends at an event. The cursor of the page after it holds the millisecond
of that event and the id of every event already shown that is in that millisecond. The
next page is then made of the events of that millisecond and before, without the ones
the cursor names:

- The index is asked for exactly those (`_time<` the millisecond after, in the query).
  Its time range has whole seconds only, and a second that holds more events than a
  page would fill every page after the first with the newest events of that second,
  which were shown already.
- A millisecond, because that is how finely an engine orders events: inside one it
  returns them as they arrived. A cursor that named a finer time would lose the events
  of the millisecond that arrived earlier and are later. For the same reason two pages
  that share a millisecond may each hold events of it that are later than some of the
  other page's; no event is lost or shown twice.
- Times are read as whole numbers of nanoseconds. An engine gives a time back without
  the zeros at its end (`.5Z` for the `.500000Z` that was written), so the same event
  has two texts for one time, and an event must not move in the order when it goes
  from the outbox to the index.
- An event is told from another by its id, so it is shown once whether it was read from
  the outbox on one page and from the index on the next.
- Where the index holds more than a search returned, no event older than the last one
  it returned is shown yet: events that were not read may be newer than it.

`truncated` says that older events match, or may. `next` is then the cursor, except
when the page could show no event to go on from (a search that stopped at its scan
limit before it found one, or more events in one millisecond than one search returns):
then `next` is null and `note` says so, which a client must not take for the end of the
log.
"""

import base64
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.api import ApiError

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


_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?"
                   r"\s*([Zz]|[+-]\d{2}:?\d{2})?\Z")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SECOND = 10 ** 9
_MILLI = 10 ** 6
#: The first millisecond a cursor may not name: the year 10000.
_LATEST = 253402300800 * 1000
#: The mark of a cursor of this form. One of another form is refused: it is a cursor
#: this endpoint gave out before, and the client starts again.
_CURSOR = 2


def _nanos(text: Any) -> Optional[int]:
    """Epoch nanoseconds of an RFC 3339 time with up to nine digits after the second,
    or None for anything else. Exact, whatever the number of digits: an engine returns
    `.5Z` and `.25Z` for what was written as `.500000Z` and `.250000Z`, and
    `datetime.fromisoformat` of Python 3.9 reads neither."""
    match = _TIME.match(text.strip()) if isinstance(text, str) else None
    if match is None:
        return None
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    try:
        whole = datetime(int(year), int(month), int(day), int(hour), int(minute),
                         min(int(second), 59), tzinfo=timezone.utc) - _EPOCH
    except ValueError:
        return None
    seconds = whole.days * 86400 + whole.seconds
    if zone not in (None, "Z", "z"):
        digits = zone[1:].replace(":", "")
        offset = int(digits[:2]) * 3600 + int(digits[2:]) * 60
        seconds -= offset if zone[0] == "+" else -offset
    return seconds * _SECOND + int((fraction or "0").ljust(9, "0"))


def _stamp(nanos: int) -> str:
    """The RFC 3339 text of an instant for a query: every digit it has, and no more."""
    seconds, fraction = divmod(nanos, _SECOND)
    text = (_EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")
    if fraction:
        text += "." + ("%09d" % fraction).rstrip("0")
    return text + "Z"


def _when(event: Mapping[str, Any]) -> int:
    """The time of an event in epoch nanoseconds; 0 for an event with a time that
    cannot be read, which sorts last."""
    found = _nanos(event.get("_time"))
    return found if found is not None and found > 0 else 0


def _millis(event: Mapping[str, Any]) -> int:
    """The millisecond an event is in, since 1970: what a cursor names."""
    return _when(event) // _MILLI


def _newest_first(event: Mapping[str, Any]) -> Tuple[int, int, str]:
    """Sort key: time, then the order of writing for events that share a time. Events
    still in the outbox carry its `id` and are newer than indexed ones of the same time."""
    written = event.get("id")
    return (_when(event), written if isinstance(written, int) else 0,
            str(event.get("event_id") or ""))


def _event_key(event: Mapping[str, Any]) -> str:
    return str(event.get("event_id") or event.get("_id") or event.get("id"))


def _read_cursor(cursor: Optional[str]) -> Tuple[Optional[int], Tuple[str, ...]]:
    """`(millisecond, ids already shown in that millisecond)` of a cursor made by
    `_cursor`. Nothing of a cursor is trusted: it comes back from the client."""
    if not cursor:
        return None, ()
    try:
        mark, moment, keys = json.loads(
            base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8"))
        good = (mark == _CURSOR and type(moment) is int and 0 <= moment < _LATEST
                and isinstance(keys, list) and all(isinstance(key, str) for key in keys))
    except (ValueError, UnicodeError, TypeError):
        good = False
    if not good:
        raise ApiError.bad_request("`cursor` is not a cursor this endpoint gave out. Start "
                                   "again without it.", field="cursor")
    return moment, tuple(keys)


def _cursor(shown: List[Mapping[str, Any]], before: Tuple[str, ...], limit_time: Optional[int]
            ) -> str:
    """Where the next page starts: the millisecond of the last event shown, and every
    event shown that is in that millisecond, so events that share it are neither
    skipped nor shown twice."""
    last = _millis(shown[-1])
    keys = [_event_key(event) for event in shown if _millis(event) == last]
    if limit_time is not None and limit_time == last:
        keys.extend(before)
    text = json.dumps([_CURSOR, last, keys], separators=(",", ":"))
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
        # Whole seconds for the range of the search; the query keeps to the millisecond.
        upper = after // 1000 + 1
        last = min(last, upper) if last is not None else upper

    def shown(event: Mapping[str, Any]) -> bool:
        """Whether an earlier page showed the event: it is newer than the last event of
        that page, or one of those the cursor names at that event's own time."""
        return after is not None and (_millis(event) > after
                                      or _event_key(event) in shown_before)

    def wanted(event: Mapping[str, Any]) -> bool:
        if shown(event):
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
        if first is not None and moment < first * _SECOND:
            return False
        return last is None or moment < last * _SECOND

    found = {}  # type: Dict[str, Mapping[str, Any]]
    sources = []  # type: List[str]
    note = None
    beyond = False      # the index holds, or may hold, matches this read did not return
    stopped = None      # what the search said when it stopped before it had read them
    horizon = None      # the millisecond of the last event the index returned, if so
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
        if after is not None:
            # The millisecond of the last event shown, and before. The time range above
            # ends with a whole second, and the newest events of that second were shown:
            # without this they would be the ones returned, and a second with more of
            # them than a page holds would never be left.
            terms.append('_time<"%s"' % _stamp((after + 1) * _MILLI))
        # The events the cursor names come back once more, and one event past the page
        # says whether a page follows.
        result = app.query(request, " ".join(terms), first, last,
                           limit=limit + len(shown_before) + 1, record=record)
        sources.append("index")
        meta = result.meta or {}
        beyond = bool(meta.get("more"))
        if meta.get("partial"):
            notes = meta.get("notes") or []
            stopped = str(notes[-1]) if notes else "the search stopped early"
        returned = result.events or []
        if beyond:
            horizon = min([_millis(event) for event in returned] or [_LATEST])
        for event in returned:
            if not shown(event):
                found.setdefault(str(event.get("event_id") or event.get("_id")), event)
    elif note is None and not pending:
        note = "The audit index has no events yet."

    ordered = sorted(found.values(), key=_newest_first, reverse=True)
    # The index returns its newest matches. Where it holds more, what it did not return
    # is in the millisecond of the last event it did return or older, so an event older
    # than that millisecond has no place yet: it comes with a later page.
    placed = ordered if horizon is None else \
        [event for event in ordered if _millis(event) >= horizon]
    page = placed[:limit]
    items = [audit_item(event) for event in page]
    truncated = beyond or len(ordered) > len(page)
    following = _cursor(page, shown_before, after) if truncated and page else None
    if stopped is not None and note is None:
        note = ("The search of the audit index stopped before it had read every event "
                "that matches: %s" % (stopped,))
    if truncated and following is None:
        # Older events match, or may, and no event on this page says where to go on.
        ending = ("Older audit events are not on this page, and it holds none to continue "
                  "from. Narrow the time range (`start`, `end`) or the filters.")
        note = ending if note is None else "%s %s" % (note, ending)
    return {"items": items, "total": len(items), "next": following,
            "truncated": truncated, "sources": sources, "note": note}
