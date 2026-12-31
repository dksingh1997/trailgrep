"""Reading the audit log for `GET /v1/audit` and Home's recent activity.

An audit event is written to the store's outbox in the same transaction as the change
it describes; the `sysindex` service moves it to the `_audit` index a few seconds later.
A read therefore merges two places: events still waiting in the outbox, and the index,
which is queried **as the caller** through `app.query`. Without the index the outbox
alone is read, and the response says so.

The order. The log is read newest first: by the millisecond of an event's time and,
inside a millisecond, by its id, the greater first. Both are the same for an event in
the outbox and for that event in the index, which keeps the time to the millisecond and
nothing finer: an event keeps its place when it moves, so a reader that is between two
pages sees it once. The ids the store gives carry the rest of the order
(`trailgrep.store.audit.audit_id`): inside a millisecond they sort as the times do, and
at one time as the events were written.

Paging. A cursor is a place in that order: the millisecond and the id of the last event
shown, or the millisecond a read stopped before. It has one size whatever the log holds.
The page after it is made of the events after that place:

- The outbox is read in this order from the place on, and only as far as the page
  needs: the newest events that wait are the ones a reader came for, and there may be
  very many when the `sysindex` service does not run. One read looks at `OUTBOX_SCAN`
  waiting events at most. When that is not enough to fill the page or to reach the end
  of the outbox, the answer says `truncated` and `next` is the place of the last event
  the read looked at, also when the page holds no event: an event that waits is never
  left out without a word.
- The index is asked for the events of the cursor's millisecond and before (`_time<`
  the millisecond after, in the query: its time range has whole seconds only, and a
  second that holds more events than a page would fill every page after the first with
  the newest events of that second, which were shown already).
- A millisecond is how finely an engine orders events: inside one it returns them as
  they arrived. So where a search holds more than it returned, the oldest millisecond
  it returned may be there in part only, and what is missing of it may come before what
  is there. No event of that millisecond is shown then, and none that is older, from
  either place: it comes with a later page. Where that leaves the page short, the
  search is made again for more events, up to the most one search returns. Where even
  that does not reach the end of the millisecond, the search goes on from its last
  event (`after`), `SEARCH_READS` times at most: a millisecond holds more than a search
  returns when its events are in the index more than once, which a sending that was
  made twice leaves behind.
- The same holds for the outbox: no event after the place where the look at it stopped
  is shown yet.
- Times are read as whole numbers of nanoseconds. An engine gives a time back without
  the zeros at its end (`.5Z` for the `.500000Z` that was written), so the same event
  has two texts for one time.
- An event is told from another by its id, so it is shown once whether it was read from
  the outbox, from the index or from both.

`truncated` says that older events match, or may. `next` is then the cursor: the place
of the last event shown or, when the page holds every event that could be placed, the
place the read stopped at, so a page may hold no event and still have a `next`. `next`
is null with `truncated` only when the index is why the read cannot go on (a search
that stopped at its scan limit before it reached an event that was not shown, or more
events in one millisecond than the searches of one read return together): `note` says
so then, which a client must not take for the end of the log. A client reads the whole
log by following `next` until `truncated` is false.
"""

import base64
import hashlib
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
#: waiting events.
OUTBOX_SCAN_VARIABLE = "TRAILGREP_AUDIT_OUTBOX_SCAN"
DEFAULT_OUTBOX_SCAN = 20000
OUTBOX_SCAN_LEAST, OUTBOX_SCAN_MOST = 100, 1000000
#: How many waiting events are taken out of the outbox at a time, at least and at most:
#: the first lot is the size of the page, each one after it twice the one before.
READ_LEAST, READ_MOST = 64, 2000
#: How far the events that wait are counted for the note of a read that stopped at
#: `OUTBOX_SCAN`: this many times that number, 100,000 as a rule. Where more wait, the
#: note says "more than". Counting an event takes a hundredth of looking at it.
BACKLOG_COUNT_TIMES = 5
#: A search of the index that could not fill the page is made again for this many times
#: the events (see the top of this file), up to the most the server lets one search
#: return; that many where its setting cannot be read.
SEARCH_GROWTH = 4
SEARCH_MOST = 10000
#: How many times a search that returned the most it may and still ended inside a
#: millisecond is gone on with, from its last event. With them one read gets through a
#: millisecond that holds nine times what one search returns: 90,000 events as a rule,
#: copies of an event counted each. More than that in one millisecond is where a read
#: stops and says so.
SEARCH_READS = 8
#: The longest id a cursor names. A longer one stands in a cursor, and in the order,
#: as its start and a digest of the whole: a cursor has one size whatever an event is
#: called.
KEY_MOST = 160
_KEY_DIGEST = 32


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
_MILLIS_A_SECOND = 1000
#: The first millisecond no event is in: the year 10000.
_LATEST = 253402300800 * 1000
#: The mark of a cursor of this form. One of another form is refused: it is a cursor
#: this endpoint gave out before, and the client starts again.
_CURSOR = 3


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


def _event_key(event: Mapping[str, Any]) -> str:
    """The id an event is told by, and placed by inside its millisecond. The ids the
    store gives have 30 characters; only an event that came into the index another way
    can have one that is too long for a cursor."""
    key = str(event.get("event_id") or event.get("_id") or event.get("id"))
    if len(key) > KEY_MOST:
        digest = hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()
        key = "%s~%s" % (key[:KEY_MOST - _KEY_DIGEST - 1], digest[:_KEY_DIGEST])
    return key


def _place(event: Mapping[str, Any]) -> Tuple[int, str]:
    """Where an event stands in the log: `(millisecond, id)`, the greater the earlier in
    it. The same in the outbox and in the index."""
    return _millis(event), _event_key(event)


def _waiting(store: Any, wanted: Any, top: Optional[Tuple[int, str]], since: Optional[int],
             need: int) -> Tuple[List[Dict[str, Any]], Optional[Tuple[int, str]], bool]:
    """The events that wait in the outbox and are wanted, in the order of the log:
    `(events, cut, any)`.

    The look starts after the place `top` (None: at the newest event) and ends when it
    has `need` events, when the outbox ends, or when it has looked at `OUTBOX_SCAN`
    events and more wait. In the last case `cut` is the place of the last event it
    looked at: every event that waits before that place in the log was looked at, none
    after it. Otherwise `cut` is None.

    `since` is the millisecond the read starts at; `wanted` decides. any: whether an
    event waits between the two bounds at all.
    """
    found = []  # type: List[Dict[str, Any]]
    place, looked, step, held = top, 0, max(need, READ_LEAST), False
    while True:
        room = OUTBOX_SCAN - looked
        if room <= 0:
            return found, (place if store.waiting_audit(place, since, 1) else None), held
        asked = min(step, room)
        lot = store.waiting_audit(place, since, asked)
        held = held or bool(lot)
        for event in lot:
            place = _place(event)
            if wanted(event):
                found.append(event)
                if len(found) >= need:
                    # The page is full: it ends before the place the look would end at.
                    return found, None, held
        looked += len(lot)
        if len(lot) < asked:
            return found, None, held
        step = min(step * 2, READ_MOST)


def _read_cursor(cursor: Optional[str]) -> Optional[Tuple[int, str]]:
    """The place `(millisecond, id)` of a cursor made by `_cursor`. Nothing of a cursor
    is trusted: it comes back from the client."""
    if not cursor:
        return None
    try:
        mark, moment, key = json.loads(
            base64.urlsafe_b64decode(cursor.encode("ascii")).decode("utf-8"))
        good = (type(mark) is int and mark == _CURSOR and type(moment) is int
                and 0 <= moment <= _LATEST and isinstance(key, str) and len(key) <= KEY_MOST)
    except (ValueError, UnicodeError, TypeError):
        good = False
    if not good:
        raise ApiError.bad_request("`cursor` is not a cursor this endpoint gave out. Start "
                                   "again without it.", field="cursor")
    return moment, key


def _cursor(place: Tuple[int, str]) -> str:
    """Where the next page starts: after this place. `(millisecond, id)` of the last
    event shown, or `(millisecond, "")` for every event before a millisecond."""
    text = json.dumps([_CURSOR, place[0], place[1]], separators=(",", ":"))
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii")


def _search_most(app: Any) -> int:
    """The most events one search of the index returns to a caller."""
    try:
        return int(app.config["query_max_limit"])
    except (AttributeError, KeyError, TypeError, ValueError):
        return SEARCH_MOST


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
    top = _read_cursor(cursor)
    bound = None        # the first millisecond the index is not asked for
    if top is not None:
        # The millisecond of the cursor holds events after its place, unless the cursor
        # stands before the whole of it.
        bound = top[0] + 1 if top[1] else top[0]
        # Whole seconds for the range of the search; the query keeps to the millisecond.
        upper = max(1, -(-bound // _MILLIS_A_SECOND))
        last = min(last, upper) if last is not None else upper

    def shown(event: Mapping[str, Any]) -> bool:
        """Whether an earlier page showed the event: it does not stand after the place
        of the cursor."""
        return top is not None and _place(event) >= top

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
    front = None        # the place before which the index returned all it holds, if so
    stuck = False       # the index returned nothing that leads further than the cursor
    # The outbox, from the place of the cursor or the end of the range, whichever comes
    # first in the log, down to the start of the range.
    edge = top
    if last is not None:
        end_of_range = (last * _MILLIS_A_SECOND, "")
        edge = end_of_range if edge is None else min(edge, end_of_range)
    since = None if first is None else first * _MILLIS_A_SECOND
    # One event past the page says whether a page follows.
    waiting, cut, held = _waiting(app.store, wanted, edge, since, limit + 1)
    if held or app.store.drain_audit(1):
        sources.append("outbox")
    for event in waiting:
        found[_event_key(event)] = event
    if cut is not None:
        # Counted up to a number: a count of every one would take longer the more wait,
        # which nothing else of a read does.
        most = OUTBOX_SCAN * BACKLOG_COUNT_TIMES
        waits = app.store.audit_backlog(most + 1)
        note = ("%s audit events wait to be indexed, more than one read looks at (%d). "
                "They are indexed once the sysindex service runs."
                % (waits if waits <= most else "More than %d" % most, OUTBOX_SCAN))

    def placed(events: List[Mapping[str, Any]]) -> List[Mapping[str, Any]]:
        """The events that have their place in the log for certain: nothing that was
        not read, in the index or in the outbox, comes before them."""
        return [event for event in events
                if (front is None or _place(event) >= front)
                and (cut is None or _place(event) >= cut)]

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
        if bound is not None:
            # The millisecond of the cursor, and before. The time range above ends with a
            # whole second, and the newest events of that second were shown: without
            # this they would be the ones returned, and a second with more of them than
            # a page holds would never be left.
            terms.append('_time<"%s"' % _stamp(bound * _MILLI))
        # One event past the page says whether a page follows, and the event the cursor
        # names comes back once more.
        ask = limit + 1 + (1 if top is not None and top[1] else 0)
        most = max(ask, _search_most(app))
        query = " ".join(terms)
        while True:
            result = app.query(request, query, first, last, limit=ask, record=record)
            meta = result.meta or {}
            returned = result.events or []
            beyond = bool(meta.get("more"))
            # The milliseconds the search returned events of, from the newest to the
            # oldest.
            newest = max([_millis(event) for event in returned] or [-1])
            oldest = min([_millis(event) for event in returned] or [_LATEST])
            # The index returns its newest matches. What it did not return is in the
            # oldest millisecond it returned or older, so only the events of the
            # milliseconds after that one have their place for certain.
            front = (oldest + 1, "") if beyond else None
            merged = dict(found)
            for event in returned:
                if not shown(event):
                    merged.setdefault(_event_key(event), event)
            enough = len(placed(list(merged.values()))) >= limit
            if (not beyond or enough or meta.get("partial") or len(returned) < ask
                    or ask >= most or (cut is not None and cut > front)):
                break
            # The page is short because the search was cut inside a millisecond: more
            # of the same search reaches the end of it.
            ask = min(most, ask * SEARCH_GROWTH)
        reads = 0
        while (beyond and not enough and returned and not meta.get("partial")
               and result.cursor is not None and reads < SEARCH_READS
               and not (cut is not None and cut > front)):
            # The most one search returns did not reach the end of that millisecond: it
            # holds more, as it does when its events are in the index more than once.
            # The search goes on from its last event, which loses and repeats none.
            result = app.query(request, query, first, last, limit=most, record=record,
                               after=result.cursor)
            reads += 1
            meta = result.meta or {}
            returned = result.events or []
            beyond = bool(meta.get("more"))
            oldest = min([_millis(event) for event in returned] + [oldest])
            front = (oldest + 1, "") if beyond else None
            for event in returned:
                if not shown(event):
                    merged.setdefault(_event_key(event), event)
            # A page holds the first events of the log after its cursor, so the first
            # of what was read is all that is kept, and one more that says a page
            # follows: what a read holds does not grow with the millisecond.
            kept = sorted(merged.values(), key=_place, reverse=True)[:limit + 1]
            merged = {_event_key(event): event for event in kept}
            enough = len(placed(kept)) >= limit
        found = merged
        sources.append("index")
        if meta.get("partial"):
            notes = meta.get("notes") or []
            stopped = str(notes[-1]) if notes else "the search stopped early"
        if beyond:
            # Whether a read from `front` on would get further than this one did: not
            # when every event the searches returned is in one millisecond.
            start_of_read = top if top is not None else (newest + 1, "")
            stuck = newest < 0 or not front < start_of_read
    elif note is None and "outbox" not in sources:
        note = "The audit index has no events yet."

    ordered = sorted(found.values(), key=_place, reverse=True)
    here = placed(ordered)
    page = here[:limit]
    items = [audit_item(event) for event in page]
    truncated = beyond or cut is not None or len(ordered) > len(page)
    following = None
    if truncated and len(here) > len(page):
        following = _cursor(_place(page[-1]))
    elif truncated and cut is not None and (front is None or cut > front):
        # Every event before the place where the look at the outbox stopped is shown,
        # and the index returned all it holds before it: the next page starts there,
        # whether or not this page holds an event.
        following = _cursor(cut)
    elif truncated and front is not None and not stuck:
        # The same where the search of the index is what stopped first.
        following = _cursor(front)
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
