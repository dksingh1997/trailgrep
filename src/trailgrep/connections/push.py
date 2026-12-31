"""The push receivers: find the connection by its token, store the events, count them.

    POST /v1/collect/http/{receiver_id}   one JSON object, an array, or NDJSON
    POST /services/collector/event        Splunk HEC events
    POST /services/collector/raw          Splunk HEC raw lines
    GET  /services/collector/health

A request is answered once its events are in object storage, as one gzipped NDJSON
object under `collect/<receiver id>/`, and that object is remembered as pending. The
service's next tick indexes it. Nothing waits in memory, so a restart between the
answer and the tick loses nothing.

Tokens. Only the SHA-256 of a token is kept, on the collect rule, so a token is found
by hashing what the sender sent. It is read from `Authorization: Bearer <token>`,
`Authorization: Splunk <token>`, basic auth (the password) or `X-Trailgrep-Token`; never
from the URL, where proxies and logs would keep it.

Rotation. After a rotation the old and the new token both work. The old one stops when
the first events that arrived with the new one are stored (`_keep`), and not before: a
request with the new token that stores nothing (a client's first question, an empty
body, a request that is refused, one the store could not take) ends nothing, because
the sender that still has the old token would be refused from then on while nothing
has arrived with the new one.

Lines of text. A sender that does not parse what it reads delivers each event as a line:
the HEC raw endpoint, an HEC `event` that is text, a syslog listener. The connection's
source type reads the line. One with a line parser parses it (`source_records`). One
that reads JSON opens a line that is a JSON object (`line_reader`), so the event has
its fields, its own time and its normalized fields, as it would from a file.
"""

from __future__ import annotations

import base64
import json
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from trailgrep.ingest import PushBuffer, make_time_extractor
from trailgrep.ingest.push import MAX_BYTES, NotWritable, encode_event
from trailgrep.sources import SourceType, get_source, source_records
from trailgrep.store.records import Record

from . import rejects as rejected
from .ingestrules import collect_prefix
from .manager import token_digest
from .runtime import Written
from .receivers import (HEC_HEALTHY, HEC_INVALID_AUTHORIZATION, HEC_INVALID_DATA,
                        HEC_INVALID_TOKEN, HEC_SERVER_BUSY, HEC_SUCCESS, HEC_TOKEN_REQUIRED,
                        MAX_ERRORS_SHOWN, PushRejected, decode_body, hec_invalid, json_line,
                        parse_hec_events, parse_hec_raw, parse_json_events)
from .senders import MAX_BODY_BYTES

NEVER = 365 * 86400.0
#: Formats in which every record of a file is a JSON object.
JSON_FORMATS = ("jsonl", "json_array", "json_concat", "cloudtrail")
#: What a door puts beside a line it hands over as `{"message": line}`.
LINE_KEYS = frozenset(("message", "syslog"))
#: What a sender is told about an event that can never be written to storage.
NOT_WRITABLE = ("text that cannot be written as UTF-8 (half of a surrogate pair, such "
                "as a cut emoji), or a value that cannot be written as JSON")


def _as_sent(record: Any) -> Optional[str]:
    """An event that cannot be written, as text that can be: plain ASCII, with what
    UTF-8 cannot hold as a `\\u` escape. None when there is no such text."""
    try:
        return json.dumps(record, separators=(",", ":"), default=str)
    except (ValueError, TypeError, RecursionError):
        return None


def line_reader(source: Optional[SourceType]) -> Optional[Callable[[str], Any]]:
    """What turns a line of text into a record for this source type, before its line
    parser is asked: `json_line` for a source type that reads JSON, else None (the
    line stays `{"message": line}`, which a line parser then reads)."""
    if source is None or source.parse_line is not None or source.line_parser is not None:
        return None
    return json_line if source.default_format in JSON_FORMATS else None


def time_reader(source: Optional[SourceType]) -> Optional[Callable[[Dict[str, Any]], Any]]:
    """What finds the event time this source type reads from a record, or None for a
    source type that names no time field."""
    if source is None or not source.timestamp_paths:
        return None
    return make_time_extractor(source.timestamp_paths)


def open_lines(source: Optional[SourceType],
               records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The records, with each one that is only a line of text (`message`, and where a
    listener took it from under `syslog`) opened when the source type reads JSON and
    the line is a JSON object. Any other record is returned as it is."""
    read = line_reader(source)
    if read is None:
        return records
    out = []
    for record in records:
        line = record.get("message") if isinstance(record, dict) else None
        if isinstance(line, str) and LINE_KEYS.issuperset(record):
            opened = read(line)
            if opened is not None:
                for name, value in record.items():
                    if name != "message":
                        opened.setdefault(name, value)
                record = opened
        out.append(record)
    return out


def read_token(headers: Mapping[str, str]) -> Tuple[Optional[str], bool]:
    """`(token or None, whether an Authorization header was sent)`. `headers` has
    lower-case names."""
    header = (headers.get("authorization") or "").strip()
    scheme, _, rest = header.partition(" ")
    rest = rest.strip()
    if scheme.lower() in ("bearer", "splunk") and rest:
        return rest, True
    if scheme.lower() == "basic" and rest:
        try:
            decoded = base64.b64decode(rest.encode("ascii"), validate=True).decode("utf-8")
        except (ValueError, UnicodeError):
            return None, True
        return (decoded.partition(":")[2] or None), True
    other = (headers.get("x-trailgrep-token") or "").strip()
    return (other or None), bool(header)


class _NewToken(Record):
    """The collect rule, as `Receivers.authorize` returns it for a request that showed
    the token a rotation handed out. `showed` is the digest of that token: when the
    events of the request are stored, the old token stops (`Receivers._keep`)."""

    __slots__ = ("showed",)

    def __init__(self, record: Record, showed: str):
        Record.__init__(self, record.id, record.kind, record.body, record.version,
                        record.created_at, record.updated_at, record.created_by)
        self.showed = showed


class _Noted(object):
    """See `Receivers._noted`."""

    def __init__(self, svc: Any, connection: Any, receiver: str):
        self.svc, self.connection, self.receiver = svc, connection, receiver

    def __enter__(self) -> "_Noted":
        return self

    def __exit__(self, kind: Any, err: Any, trace: Any) -> bool:
        if isinstance(err, PushRejected):
            # HEC counts its events from 0; an entry counts records from 1.
            number = (err.hec or {}).get("invalid-event-number")
            rejected.request_refused(self.svc, self.connection, self.receiver, err.message,
                                     number + 1 if isinstance(number, int) else None)
        return False


class Receivers(object):
    """The receiving side of push connections."""

    def __init__(self, svc: Any):
        self.svc = svc
        #: For a connection whose receive note could not be written (`_keep`): when
        #: its first batch without a note arrived, and how many events are not counted.
        self._owed: Dict[str, Tuple[float, int]] = {}
        self._owed_lock = threading.Lock()

    # -- who is sending ------------------------------------------------------------------

    def _find(self, token: str) -> Tuple[Any, bool]:
        """`(collect rule, whether the token is the rotated-in one)` or `(None, False)`."""
        digest = token_digest(token)
        for field in ("token_hash", "next_token_hash"):
            found = self.svc.store.list("collect_rules", {"mode": "push", field: digest},
                                        limit=1).items
            if found:
                return found[0], field == "next_token_hash"
        return None, False

    def authorize(self, headers: Mapping[str, str], receiver_id: Optional[str] = None,
                  query: Optional[Mapping[str, str]] = None) -> Tuple[Any, Any]:
        """The `(connection, collect rule)` a request may send to. Raises `PushRejected`
        with both the JSON error and HEC's reply."""
        token, had_header = read_token(headers)
        if token is None:
            if had_header:
                raise PushRejected(401, "unauthenticated",
                                   "The Authorization header was not understood. Send "
                                   "`Authorization: Bearer <token>` or `Authorization: "
                                   "Splunk <token>`.", dict(HEC_INVALID_AUTHORIZATION))
            hint = " Tokens in the URL are not accepted." if (query or {}).get("token") else ""
            raise PushRejected(401, "unauthenticated",
                               "Send the receiver token in an `Authorization: Bearer "
                               "<token>` header (or `X-Trailgrep-Token`).%s The token was "
                               "shown when the connection was created; rotate it to get a "
                               "new one." % (hint,), dict(HEC_TOKEN_REQUIRED))
        collect, rotated = self._find(token)
        if collect is None or (receiver_id is not None and collect.id != receiver_id):
            raise PushRejected(403, "invalid_token",
                               "This token is not valid for this endpoint. Check that the "
                               "sender uses the token of this connection, and that the "
                               "token was not rotated since. The token of a deleted "
                               "connection stops working too.", dict(HEC_INVALID_TOKEN))
        owners = self.svc.store.list("connections", {"collect_rule_id": collect.id},
                                     limit=1).items
        if not owners:
            raise PushRejected(403, "invalid_token",
                               "This token belongs to a receiver that no connection uses "
                               "any more. Create a push connection and use its token.",
                               dict(HEC_INVALID_TOKEN))
        connection = owners[0]
        if connection.body.get("status") == "paused":
            raise PushRejected(503, "paused",
                               "This connection is paused, so the events were not "
                               "accepted. Resume it with POST /v1/connections/%s/resume "
                               "and send them again." % (connection.id,),
                               dict(HEC_SERVER_BUSY))
        if rotated:
            # Nothing ends here: the request has stored no event yet, and it may never.
            collect = _NewToken(collect, token_digest(token))
        return connection, collect

    def _promote(self, collect_id: str, showed: str) -> None:
        """The first event with the new token arrived: the old token stops working.
        `showed` is the digest of the token the event arrived with. Only that token is
        made the current one: after another rotation in the meantime it is the newer
        token that waits for its first event, and this changes nothing."""
        def change(collect: Dict[str, Any]) -> None:
            if showed and collect.get("next_token_hash") == showed:
                collect["token_hash"] = collect.pop("next_token_hash")
                collect["token_hint"] = collect.pop("next_token_hint", None)
        self.svc.store.mutate("collect_rules", collect_id, change)

    def _arrived(self, connection: Any, collect: Any) -> None:
        """The events of a request are stored. When it showed the token of a rotation,
        that is the first event with the new token and the old one stops. Never
        raises: the events are stored, so the request is not refused for this; the old
        token then works until the next events arrive with the new one."""
        showed = getattr(collect, "showed", None)
        if not showed:
            return
        try:
            self._promote(collect.id, showed)
        except Exception as err:  # noqa: BLE001 - the events are stored; do not refuse them
            self.svc.app.log("connections: the old token of %s could not be ended: %s: "
                             "%s. Both tokens work until the next events arrive with the "
                             "new one." % (connection.id, type(err).__name__, err))

    # -- storing -------------------------------------------------------------------------

    def _keep(self, connection: Any, collect: Any, records: List[Dict[str, Any]],
              size: int, receiver: str = "push", numbers: Optional[List[int]] = None,
              unwritable: Optional[List[int]] = None) -> int:
        """Write the records as one object and remember it. Returns how many were kept.

        A record that can never be written (`trailgrep.ingest.push.NotWritable`) is no
        reason to refuse the others, and no reason to ask for the request again: the
        same request would fail the same way for ever. It is left out, the others are
        stored, and it is added to the connection's rejected records.

        receiver: the door, as the rejected records name it.
        numbers: the number each record has for its sender, from 1 (its position in
            `records` when not given).
        unwritable: a list that gets the position in `records`, from 0, of each record
            that was left out, so the door can tell its sender.
        """
        svc = self.svc
        source_type = connection.body.get("source_type") or ""
        source = get_source(source_type)
        position = [0]

        def numbered() -> Any:
            # A line parser reads a record and gives its events before it takes the
            # next one, so `position` is where the event in hand came from.
            for position[0], record in enumerate(opened):
                yield record
        opened = open_lines(source, records)
        kept: List[bytes] = []
        refused: List[Any] = []
        for record in source_records(source, numbered()):
            if not (isinstance(record, dict) and record):
                continue
            try:
                kept.append(encode_event(record))
            except NotWritable:
                where = position[0]
                if unwritable is not None and where not in unwritable[-1:]:
                    unwritable.append(where)
                number = numbers[where] if numbers and where < len(numbers) else where + 1
                refused.append((number, rejected.RECORD_NOT_WRITABLE,
                                _as_sent(record) if len(refused) < rejected.PER_OBJECT
                                else None))
        if not kept:
            rejected.push_refused(svc, connection, receiver, refused)
            return 0
        store: Any = None
        listed: List[str] = []
        try:
            # A buffer of its own: when the store refuses the write nothing stays
            # behind, so the sender's retry cannot double the events. Each object is
            # written under a provisional name, and whatever becomes of the request
            # from here on, a file under such a name is never indexed: not by the
            # connection, not by a backfill, not by the look through the folder
            # after a restore (`unlisted.look`). Each is announced before it is
            # written, as before, which is what an older file is told by.
            store = Written(svc.clients.system_store(),
                            lambda key: svc.state.arriving(connection.id, key, svc.now()))
            buffer = PushBuffer(store, collect_prefix(collect.id),
                                source_type, max_bytes=MAX_BYTES, max_age=NEVER,
                                clock=svc.now)
            keys = [key for key in map(buffer.add_line, kept) if key]
            last = buffer.flush()
            if last:
                keys.append(last)
            svc.state.add_pending(connection.id, keys)
            listed = keys
            # The step that accepts the request, and the last one that can refuse
            # it: the files get their own names. It comes after the list, so that a
            # file with its own name is always one the list was told of; and it is
            # a rename, which needs no room on a disk and no database. A process
            # that dies before it has accepted nothing, and its sender sends again.
            # One that dies after it and before the answer has stored events whose
            # sender sends them again: that is the at-least-once of a push.
            store.finish()
        except Exception as err:  # noqa: BLE001 - the sender is told to send again
            # None of its buffer files is on the list (`add_pending` takes all or
            # none), and none is left for a backfill to read as events that came.
            left = self._undone(connection.id, store, listed) if store is not None else []
            svc.app.log("connections: push to %s could not be stored: %s: %s%s"
                        % (connection.id, type(err).__name__, err,
                           ". %d buffer file(s) of it could not be removed and are not "
                           "indexed: %s" % (len(left), left[0]) if left else ""))
            raise PushRejected(503, "storage_unavailable",
                               "Trailgrep could not store the events just now, so none were "
                               "accepted. Send the request again.", dict(HEC_SERVER_BUSY))
        # After the others are stored: a request that is sent again because storage
        # was away does not list its rejected record twice.
        rejected.push_refused(svc, connection, receiver, refused)
        self._arrived(connection, collect)
        now = svc.now()
        with self._owed_lock:
            first, count = self._owed.pop(connection.id, (now, 0))
        count += len(kept)

        def change(state: Dict[str, Any]) -> None:
            state.setdefault("first_received_at", first)
            state["last_received_at"] = now
            state["received_total"] = int(state.get("received_total") or 0) + count
        try:
            svc.state.mutate(connection.id, change)
        except Exception as err:  # noqa: BLE001 - the events are stored; do not refuse them
            # They are pending, and the next tick indexes them. An error from here
            # would tell the sender that they are not, it would send them again, and
            # every one would be indexed twice. What could not be noted is noted with
            # the connection's next batch.
            with self._owed_lock:
                later = self._owed.get(connection.id, (first, 0))
                self._owed[connection.id] = (min(first, later[0]), count + later[1])
            svc.app.log("connections: when %s received its events could not be noted: "
                        "%s: %s. The events are stored." % (connection.id,
                                                            type(err).__name__, err))
        try:
            dimensions = {"connection_id": connection.id, "source_type": source_type,
                          "index": connection.body.get("index")}
            svc.app.record_usage("events_collected", len(kept), **dimensions)
            svc.app.record_usage("bytes_collected", size, **dimensions)
        except Exception as err:  # noqa: BLE001 - the events are stored; do not refuse them
            svc.app.log("connections: collected usage for %s was not recorded: %s: %s"
                        % (connection.id, type(err).__name__, err))
        return len(kept)

    def _undone(self, connection_id: str, store: Any, listed: List[str]) -> List[str]:
        """Take back what a request that is refused has done. Returns the keys of its
        buffer files that are still in the store. Never raises.

        listed: the keys, when the files were on the list already and one of them
        could not get its own name. They are taken off the list first, and only then
        are the files deleted. When the list cannot be written to, the files stay,
        under their provisional names: by them the connection knows that what the
        list still names is of a request that was never accepted, and it drops both
        (`unlisted.finishing`)."""
        off = True
        if listed:
            try:
                self.svc.state.remove_pending(connection_id, listed)
            except Exception:  # noqa: BLE001 - the answer is the refusal all the same
                off = False
        if off:
            left = store.remove()
            # Off the list, so nothing is written down about them any more.
            again = left if listed else []
        else:
            # Still on the list: only what the name of the file does not say.
            again = store.unfinish()
            left = list(store.keys)
        self._given_up(connection_id, store.announced, left, again)
        return left

    def _given_up(self, connection_id: str, announced: List[str], left: List[str],
                  again: Any = ()) -> None:
        """After a request was refused: none of its buffer files is on its way to the
        list any more. A file that could not be removed stays written down, as given
        up, and the look through the folder tries the removal again
        (`unlisted.look`). Never raises: when the state cannot be written to, a file
        under a provisional name is not indexed all the same.

        again: the files that are left and whose announcement has ended, because they
        had been put on the list. They are announced again, to be written down as
        given up like the others. One of them may have its own name, when it could
        not be given the provisional one again: nothing but what is written down
        here says that such a file was refused."""
        try:
            for key in again:
                self.svc.state.arriving(connection_id, key, self.svc.now())
            if left:
                self.svc.state.withdraw(connection_id, left)
            self.svc.state.forget_arriving(
                connection_id, [key for key in announced if key not in left])
        except Exception:  # noqa: BLE001 - the answer is the refusal all the same
            pass

    #: The same, for another front door (`trailgrep.intake`): hand over the records of one
    #: request of an authorized connection, already decoded, and they are stored like a
    #: push. `connection` and `collect` are what `authorize` returns; `size` is the
    #: request's bytes, for usage. Raises `PushRejected` (503) when storage or the state
    #: database refuses, and for nothing a sender can put into an event.
    keep = _keep

    def _noted(self, connection: Any, receiver: str) -> "_Noted":
        """Around reading a request: one that is refused as a whole is added to the
        connection's rejected records, without any of its text."""
        return _Noted(self.svc, connection, receiver)

    # -- the endpoints -------------------------------------------------------------------

    def json(self, receiver_id: str, headers: Mapping[str, str], body: bytes,
             query: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        """`POST /v1/collect/http/{receiver_id}`. Returns the counts; raises
        `PushRejected` when nothing could be accepted."""
        connection, collect = self.authorize(headers, receiver_id, query)
        refused: List[Any] = []
        with self._noted(connection, "http"):
            data = decode_body(body, headers.get("content-encoding"), MAX_BODY_BYTES)
            records, errors, received = parse_json_events(data, refused)
        rejected.push_refused(self.svc, connection, "http", refused)
        if not records:
            first = errors[0] if errors else {}
            raise PushRejected(400, "invalid_request",
                               "No event was accepted: none of the %d item%s is a JSON "
                               "object (item %s: %s). Send one JSON object, an array of "
                               "objects, or one object per line."
                               % (received, "" if received == 1 else "s",
                                  first.get("item", 1), first.get("error", "not usable")))
        turned_away = set(error["item"] for error in errors)
        numbers = [number for number in range(1, received + 1) if number not in turned_away]
        unwritable: List[int] = []
        accepted = self._keep(connection, collect, records, len(data), "http", numbers,
                              unwritable)
        for where in unwritable:
            error: Dict[str, Any] = {"item": numbers[where]}
            if len(errors) < MAX_ERRORS_SHOWN:
                error["error"] = NOT_WRITABLE
            errors.append(error)
        errors.sort(key=lambda error: error["item"])
        if unwritable and not accepted:
            raise PushRejected(400, "invalid_request",
                               "No event was accepted: item %d holds %s. Sending the "
                               "same request again would fail the same way; correct the "
                               "sender." % (numbers[unwritable[0]], NOT_WRITABLE))
        return {"accepted": accepted, "rejected": received - len(records) + len(unwritable),
                "received": received, "errors": errors,
                "connection_id": connection.id}

    def hec_event(self, headers: Mapping[str, str], body: bytes) -> Dict[str, Any]:
        """`POST /services/collector/event`: HEC's reply body on success."""
        connection, collect = self.authorize(headers)
        source = get_source(connection.body.get("source_type") or "")
        with self._noted(connection, "hec_event"):
            data = decode_body(body, headers.get("content-encoding"), MAX_BODY_BYTES)
            records = parse_hec_events(data, line_reader(source), time_reader(source))
        self._hec_keep(connection, collect, records, len(data), "hec_event")
        return dict(HEC_SUCCESS)

    def hec_raw(self, headers: Mapping[str, str], body: bytes,
                query: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
        """`POST /services/collector/raw`: one event per line."""
        connection, collect = self.authorize(headers)
        source = get_source(connection.body.get("source_type") or "")
        with self._noted(connection, "hec_raw"):
            data = decode_body(body, headers.get("content-encoding"), MAX_BODY_BYTES)
            records = parse_hec_raw(data, query or {}, line_reader(source))
        self._hec_keep(connection, collect, records, len(data), "hec_raw")
        return dict(HEC_SUCCESS)

    def _hec_keep(self, connection: Any, collect: Any, records: List[Dict[str, Any]],
                  size: int, receiver: str) -> None:
        """`_keep` for an HEC request. HEC's reply has no place for counts: an event
        that cannot be written is left out and listed in the connection's rejected
        records, and the request succeeds with the others. A request of which nothing
        could be written is answered as HEC answers bad data, with the event's number,
        and not as a busy server."""
        unwritable: List[int] = []
        if not self._keep(connection, collect, records, size, receiver, None,
                          unwritable) and unwritable:
            raise hec_invalid(HEC_INVALID_DATA, unwritable[0])

    def hec_health(self) -> Dict[str, Any]:
        """`GET /services/collector/health`."""
        return dict(HEC_HEALTHY)


__all__ = ["JSON_FORMATS", "NOT_WRITABLE", "Receivers", "line_reader", "open_lines", "read_token",
           "time_reader"]
