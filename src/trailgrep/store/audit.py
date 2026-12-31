"""The audit outbox.

Every mutating store call writes one audit event in the same transaction as the change,
so an event exists if and only if the change happened. Another component drains the
outbox into the `_audit` index:

    events = store.drain_audit(500)       # oldest first; nothing is removed yet
    index_them(events)                    # may fail or crash: events stay in the outbox
    store.ack_audit([e["id"] for e in events])

Delivery is at least once. Each event has a stable `event_id`, so the indexer can drop a
repeat. Events never contain secret values: bodies are the redacted form, and private
fields (password and key hashes) are left out.

Whoever shows the log reads the events that still wait as well, newest first and without
taking any out. The order is the one the log has everywhere: by the millisecond of the
time and, inside a millisecond, by the event id, the greater first. A read goes on after
the place, `(millisecond, event id)`, of the last event of the read before it:

    events = store.waiting_audit(limit=500)                         # the newest 500
    last = events[-1]
    more = store.waiting_audit(below=(1798106400123, last["event_id"]), limit=500)

The table has an index on that order (`audit_outbox_place`), so a read costs what it
returns: the newest 50 of a million waiting events are read as fast as the newest 50 of
a hundred.

Why the millisecond and the id. The index keeps the time of an audit event to the
millisecond and its id, and nothing else that says where it stood among its neighbours.
An event must keep its place when it moves from the outbox to the index, or a reader that
is between two pages would see it twice or not at all. So the ids are made to carry the
rest of the order (`audit_id`): inside a millisecond they sort as the times do, and at
one time as the events were written.
"""

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .errors import ValidationError
from .kinds import KindSpec, is_secret_key
from .records import actor_dict, changed_paths, id_text, summarize
from .secrets import REDACTED

AUDIT_TYPE = "trailgrep:audit"
MAX_DRAIN = 5000
#: How many outbox ids one statement of `audit_events` asks for.
ID_BATCH = 500
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
#: The millisecond of an outbox row, as SQL: the first 23 characters of its time,
#: `2026-12-24T10:00:00.123`. Their order as text is the order in time.
MILLI_SQL = "substr(time, 1, 23)"
_MILLI_TEXT = 23
_MICROS_A_MILLI = 1000
#: The last millisecond a time of the outbox can name: the end of the year 9999.
_LAST_MILLI = 253402300800 * 1000 - 1
#: An audit id is a number of 128 bits: 48 of the millisecond, 10 of the microsecond
#: inside it, 70 that are random for the first event of a microsecond and count up for
#: the ones after it.
_MILLI_BITS, _MICRO_BITS, _CHANCE_BITS = 48, 10, 70
_CHANCE_BYTES = 9
#: The statements of `waiting_audit`. Each one follows the index `audit_outbox_place`
#: (migration 6 of `schema.py`), which is on `MILLI_SQL` and the event id: a read starts
#: at its place in the index and takes what it returns, however many events the outbox
#: holds and however many share a millisecond. A statement that names the order in
#: other words would be answered by reading and sorting the whole table.
_WAITING = "SELECT id, event FROM audit_outbox"
_NEWEST_FIRST = " ORDER BY %s DESC, event_id DESC LIMIT ?" % MILLI_SQL
_REST_OF_MILLI = ("%s WHERE %s = ? AND event_id < ? ORDER BY event_id DESC LIMIT ?"
                  % (_WAITING, MILLI_SQL))


def outbox_time(micros: int) -> str:
    """The text the outbox holds for a time (`timestamp`), from whole microseconds since
    1970. Whole numbers all the way: a float of today's seconds cannot hold a microsecond
    exactly, and a bound that is off by one would leave an event out of a read."""
    return (_EPOCH + timedelta(microseconds=micros)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def outbox_micros(epoch: float) -> int:
    """Whole microseconds since 1970 of a time of the store's clock, rounded as
    `timestamp` rounds it: `outbox_time` of the result is that function's text."""
    spent = datetime.fromtimestamp(epoch, timezone.utc) - _EPOCH
    return (spent.days * 86400 + spent.seconds) * 10 ** 6 + spent.microseconds


def audit_id(micros: int, before: Optional[Tuple[int, int]] = None) -> Tuple[str, int]:
    """The id of an audit event written at `micros`, and the number it is made of.

    `aud_` and 26 characters, as every id (`new_id`). The number starts with the
    millisecond and the microsecond inside it, so the ids of the events of one
    millisecond sort as their times do. `before` is `(micros, number)` of the event this
    store wrote last: an event of the same microsecond gets the number after it, so that
    events of one time sort as they were written. Otherwise the rest is random: an id
    cannot be guessed, and two stores that write at one microsecond do not meet.
    """
    if before is not None and before[0] == micros:
        number = before[1] + 1
    else:
        chance = int.from_bytes(os.urandom(_CHANCE_BYTES), "big") >> (
            _CHANCE_BYTES * 8 - _CHANCE_BITS)
        milli = (micros // _MICROS_A_MILLI) & ((1 << _MILLI_BITS) - 1)
        number = ((milli << _MICRO_BITS | micros % _MICROS_A_MILLI) << _CHANCE_BITS) | chance
    return id_text("aud", number), number


def _milli_text(milli: int) -> str:
    return outbox_time(milli * _MICROS_A_MILLI)[:_MILLI_TEXT]


def scrub(value: Any, depth: int = 0) -> Any:
    """Redact anything in free-form event detail whose key name looks like a secret."""
    if isinstance(value, dict):
        if depth >= 6:
            return "{...}"
        return {str(key): (REDACTED if is_secret_key(str(key)) and item is not None
                           else scrub(item, depth + 1))
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(item, depth + 1) for item in list(value)[:50]]
    if isinstance(value, str) and len(value) > 500:
        return value[:500] + "... (%d characters)" % len(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


class AuditMixin:
    """Audit methods of `Store`."""

    def _audit_event(self, conn: sqlite3.Connection, who: Dict[str, Any], action: str,
                     resource: Optional[Dict[str, Any]], outcome: str,
                     detail: Optional[Dict[str, Any]] = None,
                     before: Any = None, after: Any = None,
                     changed: Optional[List[str]] = None) -> str:
        micros = outbox_micros(self.now())  # type: ignore[attr-defined]
        # One writer works at a time (`transaction`), so the event before this one is
        # the one this store wrote last.
        event_id, number = audit_id(micros, getattr(self, "_audit_before", None))
        self._audit_before = (micros, number)
        event = {"event_id": event_id, "_time": outbox_time(micros),
                 "_type": AUDIT_TYPE, "actor": who, "action": action, "outcome": outcome}
        if resource:
            event["resource"] = resource
        if before is not None:
            event["before"] = before
        if after is not None:
            event["after"] = after
        if changed is not None:
            event["changed"] = changed
        if detail:
            event["detail"] = scrub(detail)
        conn.execute("INSERT INTO audit_outbox (event_id, time, event) VALUES (?, ?, ?)",
                     (event["event_id"], event["_time"],
                      json.dumps(event, separators=(",", ":"), default=str)))
        return event["event_id"]

    def _audit_change(self, conn: sqlite3.Connection, who: Dict[str, Any], op: str,
                      spec: KindSpec, record_id: str, old: Optional[Dict[str, Any]],
                      new: Optional[Dict[str, Any]],
                      detail: Optional[Dict[str, Any]] = None) -> None:
        if not spec.audit:
            return
        shown = new if new is not None else old
        resource = {"kind": spec.name, "id": record_id}
        label = shown.get(spec.label) if spec.label and isinstance(shown, dict) else None
        if isinstance(label, str) and spec.label not in spec.private:
            resource["name"] = label[:200]
        # A kind made from events carries only the fields it lists (`KindSpec.audit_body`).
        before = summarize(spec.audit_body(self._public(spec, old))) if old is not None else None  # type: ignore[attr-defined]
        after = summarize(spec.audit_body(self._public(spec, new))) if new is not None else None  # type: ignore[attr-defined]
        changed = changed_paths(old, new) if old is not None and new is not None else None
        self._audit_event(conn, who, "%s.%s" % (spec.singular, op), resource, "success",
                          detail, before, after, changed)

    def record_audit(self, actor: Any, action: str,
                     resource: Optional[Dict[str, Any]] = None, outcome: str = "success",
                     detail: Optional[Dict[str, Any]] = None) -> str:
        """Write an audit event for something that is not a store change.

        Use it for sign-ins, denied requests, queries and exports. `action` is
        `<area>.<verb>`, for example `auth.login` or `query.run`. `outcome` is
        `success`, `failure` or `denied`. Returns the event id.
        """
        if not isinstance(action, str) or not action:
            raise ValidationError("audit action must be a non-empty string")
        if outcome not in ("success", "failure", "denied"):
            raise ValidationError("audit outcome must be success, failure or denied")
        who = actor_dict(actor)
        with self.transaction() as conn:  # type: ignore[attr-defined]
            return self._audit_event(conn, who, action, scrub(resource) if resource else None,
                                     outcome, detail)

    def drain_audit(self, limit: int = 500, after: Optional[int] = None) -> List[Dict[str, Any]]:
        """The oldest events not yet acknowledged, oldest first.

        Each event is the document to index, plus `id`: the outbox id to pass to
        `ack_audit`. Draining does not remove anything; a second call before the ack
        returns the same events.

        after: an outbox id: only the events behind it. A drainer that leaves events
        where they are reads on behind the last one it has read. An outbox id is
        given once and never again, and the ids grow as the events were written.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValidationError("limit must be a positive integer", field="limit")
        if after is not None and (isinstance(after, bool) or not isinstance(after, int)):
            raise ValidationError("after must be an outbox id", field="after")
        most = min(limit, MAX_DRAIN)
        with self._reading() as conn:  # type: ignore[attr-defined]
            if after is None:
                rows = conn.execute("SELECT id, event FROM audit_outbox ORDER BY id LIMIT ?",
                                    (most,)).fetchall()
            else:
                rows = conn.execute("SELECT id, event FROM audit_outbox WHERE id > ? "
                                    "ORDER BY id LIMIT ?", (after, most)).fetchall()
        events = []
        for outbox_id, text in rows:
            event = json.loads(text)
            event["id"] = outbox_id
            events.append(event)
        return events

    def last_audit_id(self) -> Optional[int]:
        """The outbox id of the event that was written last among those that wait;
        None when none waits. The ids grow as the events are written, so every event
        that is written from now on has a greater one: a drainer that starts takes this
        as the line between what waited before it and what came after."""
        with self._reading() as conn:  # type: ignore[attr-defined]
            return conn.execute("SELECT MAX(id) FROM audit_outbox").fetchone()[0]

    def waiting_audit(self, below: Optional[Tuple[int, str]] = None,
                      since: Optional[int] = None, limit: int = 500) -> List[Dict[str, Any]]:
        """The events that wait, newest first, without taking any out.

        The order is by the millisecond of the time and, inside a millisecond, by
        `event_id`, the greater first: the order of the audit log, which an event keeps
        when it moves to the index (see the top of this file).

        below: a place in that order, `(millisecond since 1970, event id)`: only the
            events after it. `(m, "")` is every event before millisecond `m`; the place
            of the last event of one read is where the next read goes on.
        since: a millisecond since 1970: only events at it or later.
        limit: how many at most.

        Each event is what `drain_audit` gives: the document to index, plus `id`. The
        read follows the index of the outbox on this order: it costs what it returns,
        whatever the outbox holds.
        """
        if below is not None and not (
                isinstance(below, tuple) and len(below) == 2 and type(below[0]) is int
                and isinstance(below[1], str)):
            raise ValidationError("below must be (millisecond, event id)", field="below")
        if since is not None and type(since) is not int:
            raise ValidationError("since must be whole milliseconds since 1970",
                                  field="since")
        if type(limit) is not int or limit < 1:
            raise ValidationError("limit must be a positive integer", field="limit")
        top = floor = None      # the milliseconds of the two bounds, as the table has them
        after = ""              # the id of the place, where it names an event
        if below is not None and below[0] <= _LAST_MILLI:
            if below[0] < 0:
                return []
            top, after = _milli_text(below[0]), below[1]
        if since is not None and since > 0:
            if since > _LAST_MILLI:
                return []
            floor = _milli_text(since)
        if top is not None and floor is not None and floor > top:
            return []
        rows = []  # type: List[Tuple[int, str]]
        with self._reading() as conn:  # type: ignore[attr-defined]
            if after:
                # What is left of the millisecond of the place: the events after the id.
                rows = conn.execute(_REST_OF_MILLI, (top, after, limit)).fetchall()
            if len(rows) < limit:
                # Then the milliseconds before it, or every one where there is no place.
                where, values = [], []  # type: List[str], List[Any]
                if top is not None:
                    where.append("%s < ?" % MILLI_SQL)
                    values.append(top)
                if floor is not None:
                    where.append("%s >= ?" % MILLI_SQL)
                    values.append(floor)
                text = _WAITING + (" WHERE " + " AND ".join(where) if where else "")
                rows += conn.execute(text + _NEWEST_FIRST,
                                     values + [limit - len(rows)]).fetchall()
        events = []
        for outbox_id, body in rows:
            event = json.loads(body)
            event["id"] = outbox_id
            events.append(event)
        return events

    def audit_events(self, ids: Iterable[int]) -> Dict[int, Dict[str, Any]]:
        """The events that wait under some outbox ids, by outbox id. Each is what
        `drain_audit` gives: the document to index, plus `id`. An id whose event is no
        longer in the outbox (it was acknowledged since) is left out."""
        wanted = []
        for item in ids:
            if isinstance(item, bool) or not isinstance(item, int):
                raise ValidationError("audit ids must be integers", field="ids")
            wanted.append(item)
        found = {}  # type: Dict[int, Dict[str, Any]]
        for start in range(0, len(wanted), ID_BATCH):
            chunk = wanted[start:start + ID_BATCH]
            with self._reading() as conn:  # type: ignore[attr-defined]
                rows = conn.execute("SELECT id, event FROM audit_outbox WHERE id IN (%s)"
                                    % ", ".join("?" * len(chunk)), chunk).fetchall()
            for outbox_id, text in rows:
                event = json.loads(text)
                event["id"] = outbox_id
                found[outbox_id] = event
        return found

    def ack_audit(self, ids: Iterable[int]) -> int:
        """Remove delivered events from the outbox. Returns how many were removed."""
        wanted = []
        for item in ids:
            if isinstance(item, bool) or not isinstance(item, int):
                raise ValidationError("audit ids must be integers", field="ids")
            wanted.append(item)
        removed = 0
        with self.transaction() as conn:  # type: ignore[attr-defined]
            for start in range(0, len(wanted), 500):
                chunk = wanted[start:start + 500]
                cursor = conn.execute("DELETE FROM audit_outbox WHERE id IN (%s)"
                                      % ", ".join("?" * len(chunk)), chunk)
                removed += cursor.rowcount
        return removed

    def audit_backlog(self, most: Optional[int] = None) -> int:
        """How many events wait in the outbox. A number that keeps growing means the
        drainer is not running.

        most: count no further than this. The answer is `most` when that many wait or
        more, and the count costs what it counted, not what the outbox holds: for a
        caller that answers a request and must not take longer the more events wait.
        """
        if most is not None and (type(most) is not int or most < 1):
            raise ValidationError("most must be a positive integer", field="most")
        with self._reading() as conn:  # type: ignore[attr-defined]
            if most is None:
                return conn.execute("SELECT COUNT(*) FROM audit_outbox").fetchone()[0]
            return conn.execute("SELECT COUNT(*) FROM (SELECT 1 FROM audit_outbox LIMIT ?)",
                                (most,)).fetchone()[0]
