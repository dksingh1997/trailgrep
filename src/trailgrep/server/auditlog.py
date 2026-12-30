"""Reading the audit log for `GET /v1/audit` and Home's recent activity.

An audit event is written to the store's outbox in the same transaction as the change
it describes; the `sysindex` service moves it to the `_audit` index a few seconds later.
A read therefore merges two places: events still waiting in the outbox, and the index,
which is queried **as the caller** through `app.query`. Without the index the outbox
alone is read, and the response says so.

The outbox. It is read from its newest event down, as the log is shown, and only as far
as the page needs: the newest events that wait are the ones a reader came for, and
there may be very many when the `sysindex` service does not run. One read looks at
`OUTBOX_SCAN` waiting events at most. When that is not enough to fill the page or to
reach the end of the outbox, the answer says `truncated` and `next` goes on from the
millisecond the look stopped before, also when the page holds no event: an event that
waits is never left out without a word. A look stops between two milliseconds and never
inside one, so the read after it gets further than this one did.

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
  it returned is shown yet: events that were not read may be newer than it. The same
  holds for the outbox: no event older than where the look at it stopped is shown yet.

`truncated` says that older events match, or may. `next` is then the cursor, except
when the page could show no event to go on from and the index is why (a search that
stopped at its scan limit before it found one, or more events in one millisecond than
one search returns): then `next` is null and `note` says so, which a client must not
take for the end of the log. A client reads the whole log by following `next` until
`truncated` is false; a page may hold no event and still have a `next`.
"""

import base64
import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.api import ApiError

__all__ = ["read_audit", "audit_item", "QUIET_ACTIONS", "OUTBOX_SCAN",
           "OUTBOX_SCAN_VARIABLE", "DEFAULT_OUTBOX_SCAN"]

#: How many of the events that wait in the outbox one read looks at before it answers
#: with what it has and a cursor to go on with (`_waiting`). A read that fills its page
#: sooner stops sooner, so this only bounds a read whose filters match few of very many
#: waiting events. The look goes on to the end of the millisecond it is in.
OUTBOX_SCAN_VARIABLE = "TRAILGREP_AUDIT_OUTBOX_SCAN"
DEFAULT_OUTBOX_SCAN = 20000
OUTBOX_SCAN_LEAST, OUTBOX_SCAN_MOST = 100, 1000000
#: How many waiting events are taken out of the outbox at a time, at least and at most:
#: the first lot is the size of the page, each one after it twice the one before.
READ_LEAST, READ_MOST = 64, 2000


def _outbox_scan() -> int:
    """`TRAILGREP_AUDIT_OUTBOX_SCAN`, read once when the program starts: from 100 to a
    million; the default when it is not set or is no whole number."""
    text = os.environ.get(OUTBOX_SCAN_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_OUTBOX_SCAN
    except ValueError:
        found = DEFAULT_OUTBOX_SCAN
    return max(OUTBOX_SCAN_LEAST, min(found, OUTBOX_SCAN_MOST))


OUTBOX_SCAN: int = _outbox_scan()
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
#: Microseconds, the unit of the bounds the outbox is read between.
_MICROS_A_SECOND = 10 ** 6
_MICROS_A_MILLI = 1000
#: How much of a time in the outbox names its millisecond: `2026-12-24T10:00:00.123`.
_MILLI_TEXT = 23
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


def _waiting(store: Any, wanted: Any, before: Optional[int], since: Optional[int],
             need: int) -> Tuple[List[Dict[str, Any]], Optional[int], bool]:
    """The events that wait in the outbox and are wanted, newest first: `(events, cut,
    any)`.

    The look starts at the newest event and ends when it has `need` events, when the
    outbox ends, or when it has looked at `OUTBOX_SCAN` events. In the last case `cut`
    is the millisecond of the newest event it did not look at: every event that waits in
    a later millisecond was looked at, none in that one or an earlier one. Otherwise
    `cut` is None. A look ends between two milliseconds: a cursor names a millisecond,
    and the read that follows starts with the events this one did not look at, so each
    read gets further. One millisecond that holds more events than a look takes is
    looked at whole for the same reason.

    `before` and `since` are the microseconds the read is between; `wanted` decides.
    any: whether an event waits between them at all.
    """
    places = store.newest_audit(before, since, OUTBOX_SCAN + 1)
    cut = None  # type: Optional[int]
    if len(places) > OUTBOX_SCAN:
        edge = places[-1][0]
        whole = [place for place in places if place[0][:_MILLI_TEXT] != edge[:_MILLI_TEXT]]
        cut = (_nanos(edge) or 0) // _MILLI
        if whole:
            places = whole
        else:
            # More events in one millisecond than a look takes: all of it is read, and
            # the next look starts with the newest event before it, where there is one.
            start = cut * _MICROS_A_MILLI
            end = start + _MICROS_A_MILLI
            places = store.newest_audit(end if before is None else min(before, end),
                                        start if since is None else max(since, start), None)
            older = store.newest_audit(start, since, 1)
            cut = (_nanos(older[0][0]) or 0) // _MILLI if older else None
    found = []  # type: List[Dict[str, Any]]
    step, at = max(need, READ_LEAST), 0
    while at < len(places) and len(found) < need:
        lot = places[at:at + step]
        at += len(lot)
        events = store.audit_events([outbox_id for _, outbox_id in lot])
        for _, outbox_id in lot:
            event = events.get(outbox_id)       # None: indexed since, the index has it
            if event is not None and wanted(event):
                found.append(event)
                if len(found) >= need:
                    break
        step = min(step * 2, READ_MOST)
    if len(found) >= need:
        cut = None      # the page is full: it ends before the place the look would end
    return found, cut, bool(places)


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
    return _cursor_text(last, keys)


def _cursor_text(moment: int, keys: List[str]) -> str:
    text = json.dumps([_CURSOR, moment, keys], separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii")


def read_audit(app: Any, request: Any, start: Any = None, end: Any = None,
               actor: Optional[str] = None, action: Optional[str] = None,
               outcome: Optional[str] = None, limit: int = 50,
               skip: Tuple[str, ...] = (), record: bool = False,
               cursor: Optional[str] = None) -> Dict[str, Any]:
    """Audit events, newest first, as `{"items", "total", "next", "truncated", "sources",
    "note"}`. `truncated` says older matches exist, or may; `next` is then the `cursor`
    that continues after the last event shown, or after the last event looked at when
    the page shows none of them, with the same filters.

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
    named = frozenset(shown_before)
    if after is not None:
        # Whole seconds for the range of the search; the query keeps to the millisecond.
        upper = after // 1000 + 1
        last = min(last, upper) if last is not None else upper

    def shown(event: Mapping[str, Any]) -> bool:
        """Whether an earlier page showed the event: it is newer than the last event of
        that page, or one of those the cursor names at that event's own time."""
        return after is not None and (_millis(event) > after
                                      or _event_key(event) in named)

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
    # The outbox, between the same bounds as `wanted` has: the millisecond of the cursor
    # and the seconds of the range.
    before = None if last is None else last * _MICROS_A_SECOND
    if after is not None:
        before = min(value for value in (before, (after + 1) * _MICROS_A_MILLI)
                     if value is not None)
    since = None if first is None else first * _MICROS_A_SECOND
    # One event past the page says whether a page follows.
    waiting, cut, held = _waiting(app.store, wanted, before, since, limit + 1)
    if held or app.store.drain_audit(1):
        sources.append("outbox")
    for event in waiting:
        found[str(event.get("event_id") or event.get("id"))] = event
    if cut is not None:
        note = ("%d audit events wait to be indexed, more than one read looks at (%d). "
                "They are indexed once the sysindex service runs."
                % (app.store.audit_backlog(), OUTBOX_SCAN))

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
    elif note is None and "outbox" not in sources:
        note = "The audit index has no events yet."

    ordered = sorted(found.values(), key=_newest_first, reverse=True)
    # The index returns its newest matches. Where it holds more, what it did not return
    # is in the millisecond of the last event it did return or older, so an event older
    # than that millisecond has no place yet: it comes with a later page. Nor has an
    # event older than where the look at the outbox stopped: what waits there unread
    # may be newer than it.
    floor = None if cut is None else cut + 1
    placed = [event for event in ordered
              if (horizon is None or _millis(event) >= horizon)
              and (floor is None or _millis(event) >= floor)]
    page = placed[:limit]
    items = [audit_item(event) for event in page]
    truncated = beyond or cut is not None or len(ordered) > len(page)
    if not truncated:
        following = None
    elif cut is not None and len(placed) == len(page) and (horizon is None or horizon < floor):
        # Every event from where the look at the outbox stopped on is shown, and the
        # index returned all it holds from there on: the next page starts at the first
        # event that was not looked at, whether or not this page holds an event.
        following = _cursor_text(cut, list(shown_before) if cut == after else [])
    else:
        following = _cursor(page, shown_before, after) if page else None
    if cut is not None and following is not None:
        note = "%s `next` goes on where this read stopped." % (note,)
    if stopped is not None:
        halted = ("The search of the audit index stopped before it had read every event "
                  "that matches: %s" % (stopped,))
        note = halted if note is None else "%s %s" % (note, halted)
    if truncated and following is None:
        # Older events match, or may, and no event on this page says where to go on.
        ending = ("Older audit events are not on this page, and it holds none to continue "
                  "from. Narrow the time range (`start`, `end`) or the filters.")
        note = ending if note is None else "%s %s" % (note, ending)
    return {"items": items, "total": len(items), "next": following,
            "truncated": truncated, "sources": sources, "note": note}
