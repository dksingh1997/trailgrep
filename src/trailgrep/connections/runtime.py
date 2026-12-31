"""Small parts the running side is built from.

    Claims, ClaimedState   two runners never read the same object at the same time
    RecordingBuffer        a push buffer that reports every object it writes
    PrefixedStreamState    one checkpoint table shared by many stream connections
    event_id, Answer       which events of a vendor's answer are already indexed
    explain                what went wrong in a run, in words, and what to do
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import gzip
import hashlib
import json
import threading
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Set, Tuple

from trailgrep.collect.errors import AuthError, CollectorError, RateLimited
from trailgrep.ingest import DONE, FileRecord, PushBuffer, RunAborted
from trailgrep.ingest.push import encode_event
from trailgrep.objstore import move

from .checks import pull_failure, queue_failure, scrub, storage_failure
from .errors import ConnectionsError
from .landed import provisional_key

#: The status `ClaimedState` reports for an object another runner is reading. It is not
#: one of the ingest statuses, so the ingest runner treats the object as needing no work.
BUSY = "busy"
_AUTH_CODES = ("AccessDenied", "AccessDeniedException", "InvalidAccessKeyId",
               "SignatureDoesNotMatch", "ExpiredToken", "InvalidToken",
               "InvalidClientTokenId", "UnrecognizedClientException", "403")


class Claims(object):
    """Which runner is reading which object. Shared by every runner in the process."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._owners: Dict[Tuple[str, str, str], str] = {}

    def claim(self, slot: Tuple[str, str, str], owner: str) -> bool:
        """True when `owner` holds the object now (it was free, or already its own)."""
        with self._lock:
            return self._owners.setdefault(slot, owner) == owner

    def release(self, slot: Tuple[str, str, str], owner: str) -> None:
        with self._lock:
            if self._owners.get(slot) == owner:
                del self._owners[slot]

    def release_all(self, owner: str) -> None:
        with self._lock:
            for slot in [slot for slot, held in self._owners.items() if held == owner]:
                del self._owners[slot]


class ClaimedState(object):
    """A `FileState` for one runner that hides objects another runner is reading.

    A live run and a backfill of the same index rule share the record of what is done,
    which stops an object from being read twice one after the other. This stops it
    from being read twice at once: the first runner to ask about an object holds it
    until it records the outcome, and the other one is told the object needs no work.
    """

    def __init__(self, inner: Any, claims: Claims, owner: str):
        self.inner = inner
        self.claims = claims
        self.owner = owner

    def get(self, rule_id: str, key: str, etag: str) -> Optional[FileRecord]:
        slot = (rule_id, key, etag)
        if not self.claims.claim(slot, self.owner):
            return FileRecord(rule_id=rule_id, key=key, etag=etag, status=BUSY)
        found = self.inner.get(rule_id, key, etag)
        if found is not None and found.status == DONE:
            self.claims.release(slot, self.owner)
        return found

    def put(self, record: FileRecord) -> None:
        self.inner.put(record)
        self.claims.release((record.rule_id, record.key, record.etag), self.owner)

    def checkpoint(self, records: List[FileRecord]) -> None:
        """Persist a request still in progress without releasing its object claims."""
        save = getattr(self.inner, "checkpoint", None)
        if callable(save):
            save(records)
        else:
            for record in records:
                self.inner.put(record)

    def release_all(self) -> None:
        """Give up every object still held, at the end of a run."""
        self.claims.release_all(self.owner)


class Arriving(object):
    """A store that says what it is about to write: `before(key)` is called before an
    object is written, and an object is written only when that call returned. So no
    object is in the store that was not announced (`RuntimeState.arriving`)."""

    def __init__(self, inner: Any, before: Optional[Callable[[str], Any]] = None):
        self.inner = inner
        self.before = before

    def put(self, key: str, data: Any) -> None:
        if self.before is not None:
            self.before(key)
        self.inner.put(key, data)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class Written(Arriving):
    """A store for the buffer objects of one request, which is accepted as a whole or
    refused as a whole.

    An object is written under a provisional name (`landed.provisional_key`), in a
    folder that nothing reads, and gets the key the caller knows it by only when the
    caller says that the request is accepted (`finish`). The caller says so when the
    objects are on the list of what waits to be indexed, as its last step before the
    answer. So the name of a file says whether its request was accepted, and says it
    without the database, which a restore replaces: a file under a provisional name is
    of a request that was refused, or whose process was killed, and no reader takes
    it for events that were accepted.

    `keys` holds the objects that were written, `final` those of them that have their
    own key or may have it, `announced` the keys `before` was told of, written or not.
    What a request that is refused in the end has written is taken away again
    (`remove`)."""

    def __init__(self, inner: Any, before: Optional[Callable[[str], Any]] = None):
        Arriving.__init__(self, inner, before)
        self.keys: List[str] = []
        self.announced: List[str] = []
        self.final: List[str] = []

    def put(self, key: str, data: Any) -> None:
        if self.before is not None:
            self.before(key)
            self.announced.append(key)
        self.inner.put(provisional_key(key), data)
        self.keys.append(key)

    def finish(self) -> None:
        """Give every object that was written its own key: from the first of them on
        the request is accepted. In a local folder each is one rename, which is done
        or is not. An error leaves the others under their provisional names, and the
        caller refuses the request and takes back those that had got their key
        (`unfinish`)."""
        for key in self.keys:
            if key not in self.final:
                # Written down first: a store that copies may have put the object
                # under its key and then failed.
                self.final.append(key)
                move(self.inner, provisional_key(key), key)

    def _back(self, key: str) -> None:
        """Make sure that nothing is under the object's own key, and that what was
        there is under the provisional name. Raises when that cannot be said."""
        inner, name = self.inner, provisional_key(key)
        if not inner.exists(key):
            return
        if getattr(inner, "move", None) is not None:
            move(inner, key, name)
            return
        # A store that copies. Not `move`: that an object stays under the key it had
        # is no error there, and here it is the one thing that must not be.
        if not inner.exists(name):
            with contextlib.closing(inner.open(key)) as stream:
                inner.put(name, stream.read())
        inner.delete(key)

    def unfinish(self) -> List[str]:
        """Give the objects that have their own key the provisional name again, for a
        request that is refused after all. Returns the keys of those that keep their
        own, or may: such a file says that it was accepted, and it was not."""
        for key in list(self.final):
            try:
                self._back(key)
            except Exception:  # noqa: BLE001 - the caller says which are left
                continue
            self.final.remove(key)
        return list(self.final)

    def remove(self) -> List[str]:
        """Delete what was written. Returns the keys of the objects that could not be
        deleted; all of them are under their provisional names, but for those that
        `unfinish` could not take back (`final`)."""
        left = self.unfinish()
        for key in self.keys:
            if key in left:
                continue
            try:
                self.inner.delete(provisional_key(key))
            except Exception:  # noqa: BLE001 - the caller says which are left
                left.append(key)
        self.keys = left
        return left


class RecordingBuffer(object):
    """A `PushBuffer` that tells `on_key` about every object it writes.

    `flush_if_due` always flushes: the caller decides when a batch ends (the end of a
    push request, the end of a stream read), so nothing waits in memory for a timer.

    An object is stored for the caller only when `on_key` has taken its key. When
    `on_key` fails after the object was written, the key is kept (`unrecorded`) and
    handed over again before anything else is done, however often it takes.
    """

    def __init__(self, inner: Any, on_key: Callable[[str], Any]):
        self.inner = inner
        self.on_key = on_key
        self.lock = threading.Lock()  # one request or one stream read at a time
        #: Objects that are written and that `on_key` has not taken yet. Only what
        #: `on_key` is told of is indexed later, so while one waits here the buffer
        #: takes no event and writes nothing: every call fails with what `on_key`
        #: failed with, and the caller commits no position past such an object.
        self.unrecorded: List[str] = []

    def __len__(self) -> int:
        return len(self.inner)

    def _record(self) -> None:
        """Tell `on_key` of every object written that it has not taken, oldest first."""
        while self.unrecorded:
            self.on_key(self.unrecorded[0])
            del self.unrecorded[0]

    def _note(self, key: Optional[str]) -> Optional[str]:
        if key:
            self.unrecorded.append(key)
            self._record()
        return key

    def add(self, event: Dict[str, Any]) -> Optional[str]:
        """Buffer one event. An event that can never be written raises `NotWritable`
        before anything is done with it: it says nothing about the store."""
        return self.add_line(encode_event(event))

    def add_line(self, line: bytes) -> Optional[str]:
        """Buffer one event that is already a line (`encode_event`)."""
        self._record()
        key = self.inner.add_line(line)
        try:
            return self._note(key)
        except Exception as err:
            # The event is in the object that was just written: it must not be handed
            # over a second time when the caller tries again (`StreamRunner._drain`).
            try:
                err.taken = True  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001 - an error that takes no mark: at least once
                pass
            raise

    def add_many(self, events: Any) -> List[str]:
        keys = []
        for event in events:
            key = self.add(event)
            if key:
                keys.append(key)
        return keys

    def flush(self) -> Optional[str]:
        self._record()
        return self._note(self.inner.flush())

    def flush_if_due(self) -> Optional[str]:
        return self.flush()


class PrefixedStreamState(object):
    """A stream checkpoint store whose keys all start with one connection's id."""

    def __init__(self, inner: Any, prefix: str):
        self.inner = inner
        self.prefix = prefix

    def get(self, key: str) -> Optional[str]:
        return self.inner.get(self.prefix + key)

    def put(self, key: str, value: str) -> None:
        self.inner.put(self.prefix + key, value)

    def put_many(self, items: Dict[str, str]) -> None:
        self.inner.put_many({self.prefix + key: value for key, value in items.items()})

    def items(self, prefix: str = "") -> Iterator[Tuple[str, str]]:
        cut = len(self.prefix)
        for key, value in self.inner.items(self.prefix + prefix):
            yield key[cut:], value

    def remove(self, keys: Iterable[str]) -> None:
        self.inner.remove([self.prefix + key for key in keys])


def _secret_values(values: Optional[Mapping[str, Any]]) -> List[str]:
    found: List[str] = []
    for value in (values or {}).values():
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, dict):
            found.extend(_secret_values(value))
    return found


class BufferGone(Exception):
    """Buffer objects that are remembered as waiting to be indexed are not in the store.
    `message` says which and what happens to their events, `fix` what to check."""

    def __init__(self, message: str, fix: str):
        super().__init__(message)
        self.message = message
        self.fix = fix


class StoreAway(Exception):
    """Files could not be read because the store that holds them did not answer: one
    could not be opened, or its bytes stopped coming. That says nothing about a file,
    so it is none of the attempts a file has, and the files are read again by the next
    runs. `message` says which files, `fix` what to check."""

    def __init__(self, message: str, fix: str):
        super().__init__(message)
        self.message = message
        self.fix = fix


#: Bytes kept of the SHA-256 that names one polled event (`event_id`). Twelve bytes: two
#: different events of one connection get the same name once in about 10**19 pairs.
ID_BYTES = 12
#: The buffer size of `buffer_payload`: no number of events fills it.
_NEVER_FULL = 1 << 62


def event_id(event: Dict[str, Any]) -> bytes:
    """What names one polled event among the events of its connection: the first
    `ID_BYTES` bytes of the SHA-256 of its JSON with the keys sorted. An event the
    vendor sends a second time has the same name, in whatever order its fields come.

    Never raises. An event that cannot be written as JSON in UTF-8 is in no buffer
    object (`trailgrep.ingest.push.NotWritable`); it gets a name all the same, so
    that the events around it can be told apart."""
    try:
        text = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        raw = text.encode("utf-8")
    except (ValueError, TypeError, RecursionError):   # UnicodeError is a ValueError
        try:
            raw = repr(event).encode("utf-8", "backslashreplace")
        except RecursionError:
            raw = b"an event that is nested too deep to write"
    return hashlib.sha256(raw).digest()[:ID_BYTES]


def unwritable_text(event: Any) -> Optional[str]:
    """An event that cannot be written, as text that can be, for the rejected records:
    plain ASCII, with what UTF-8 cannot hold as a `\\u` escape. None when there is no
    such text."""
    try:
        return json.dumps(event, separators=(",", ":"), default=str)
    except (ValueError, TypeError, RecursionError):
        return None


def pack_ids(ids: Iterable[bytes]) -> str:
    """Event ids as the text that is saved with a connection's state."""
    return base64.b64encode(b"".join(ids)).decode("ascii")


def unpack_ids(text: Any) -> List[bytes]:
    """The ids of `pack_ids`. Nothing for what is not such a text: an id that cannot be
    read names no event, and an event without a name is indexed like any other."""
    if not isinstance(text, str) or not text:
        return []
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        return []
    if len(raw) % ID_BYTES:
        return []
    return [raw[at:at + ID_BYTES] for at in range(0, len(raw), ID_BYTES)]


class Kept(object):
    """Takes the objects a `PushBuffer` writes, in place of a store: `objects` is
    `(key, bytes)` for each, in the order they were written. Nothing is stored."""

    def __init__(self) -> None:
        self.objects: List[Tuple[str, bytes]] = []

    def put(self, key: str, data: bytes) -> None:
        self.objects.append((key, data))


def buffer_payload(events: Iterable[Dict[str, Any]]) -> bytes:
    """The bytes of one buffer object that holds these events, exactly as the buffer
    of a poll writes them (`PushBuffer`)."""
    kept = Kept()
    buffer = PushBuffer(kept, "", "again", max_bytes=_NEVER_FULL,  # type: ignore[arg-type]
                        max_age=float("inf"))
    for event in events:
        buffer.add_line(encode_event(event))
    buffer.flush()
    return kept.objects[-1][1] if kept.objects else b""


def buffer_ids(store: Any, key: str) -> Optional[List[bytes]]:
    """The ids of the events a buffer object holds, in their order. None when the
    object is not there or is not, to its end, what a buffer writes: a file that was
    cut short, an empty one, one with other content."""
    try:
        with store.open(key) as stream:
            data = gzip.decompress(stream.read())
        ids = []
        for line in data.split(b"\n"):
            if line:
                event = json.loads(line.decode("utf-8"))
                if not isinstance(event, dict):
                    return None
                ids.append(event_id(event))
        return ids or None
    except Exception:  # noqa: BLE001 - whatever is wrong with it, it is not the buffer
        return None


class Answer(object):
    """The events of one answer of a vendor, from which some are taken out by their
    ids (`event_id`). An id that several events of the answer have names each of them
    once, the earliest first."""

    def __init__(self, events: Iterable[Dict[str, Any]]):
        self.events = list(events)
        self.ids = [event_id(event) for event in self.events]
        self._where: Dict[bytes, List[int]] = {}
        for position in range(len(self.ids) - 1, -1, -1):
            self._where.setdefault(self.ids[position], []).append(position)
        self._taken: Set[int] = set()

    def take(self, ids: List[bytes]) -> Optional[List[Dict[str, Any]]]:
        """These events, in this order: they are out of the answer. None, with nothing
        taken out, when the answer does not hold every one of them."""
        found: List[Tuple[bytes, int]] = []
        for ident in ids:
            positions = self._where.get(ident)
            if not positions:
                for name, position in reversed(found):
                    self._where[name].append(position)
                return None
            found.append((ident, positions.pop()))
        self._taken.update(position for _, position in found)
        return [self.events[position] for _, position in found]

    def drop(self, ids: Iterable[bytes]) -> List[bytes]:
        """Take the events with these ids out of the answer. Returns the ids that named
        no event of it."""
        left = []
        for ident in ids:
            positions = self._where.get(ident)
            if positions:
                self._taken.add(positions.pop())
            else:
                left.append(ident)
        return left

    def rest(self) -> Tuple[List[Dict[str, Any]], List[bytes]]:
        """What is still in the answer: `(the events, their ids)`, in their order."""
        kept = [position for position in range(len(self.events))
                if position not in self._taken]
        return [self.events[position] for position in kept], \
            [self.ids[position] for position in kept]


def not_among(wanted: Iterable[bytes], have: Iterable[bytes]) -> List[bytes]:
    """The ids of `wanted` that `have` does not hold, each id of `have` counting once."""
    count: Dict[bytes, int] = {}
    for ident in have:
        count[ident] = count.get(ident, 0) + 1
    left = []
    for ident in wanted:
        if count.get(ident):
            count[ident] -= 1
        else:
            left.append(ident)
    return left


def explain(err: BaseException, method: str, source_type: str,
            settings: Optional[Mapping[str, Any]] = None, prefix: str = "",
            stage: str = "") -> Dict[str, Any]:
    """Why a run failed: `{"kind", "message", "fix", "retry_after"}`.

    kind: `auth` (credentials rejected or not allowed), `throttled` (the vendor asked
    Trailgrep to slow down), `engine` (the search engine did not take the events),
    `config` (a saved setting cannot be used) or `other`.
    settings: the storage account or the collector config, for wording and so that no
    secret in it can appear in the message. stage: `queue` when reading the queue.
    """
    secrets = _secret_values(settings)
    if isinstance(err, RunAborted):
        cause = err.__cause__ or err
        return {"kind": "engine", "retry_after": None,
                "message": "The search engine did not accept the events: %s"
                           % (scrub(cause, secrets),),
                "fix": "Check that the engine is running (GET /v1/status). Nothing is "
                       "lost: Trailgrep continues from where it stopped."}
    if isinstance(err, ConnectionsError):
        return {"kind": "config", "retry_after": None, "message": err.message,
                "fix": "Edit the connection and correct that setting."}
    if isinstance(err, (BufferGone, StoreAway)):
        return {"kind": "other", "retry_after": None, "message": err.message,
                "fix": err.fix}
    if isinstance(err, CollectorError):
        found = pull_failure(err, source_type, secrets)
        kind = "other"
        if isinstance(err, RateLimited):
            kind = "throttled"
        elif isinstance(err, AuthError):
            kind = "auth"
        fix = found["fix"]
        if kind == "auth":
            fix = "Rotate the credentials of this connection. " + (fix or "")
        return {"kind": kind, "message": found["detail"], "fix": fix,
                "retry_after": getattr(err, "retry_after", None)}
    if method == "s3":
        found = queue_failure(err, settings or {}) if stage == "queue" \
            else storage_failure(err, settings or {}, prefix)
        code = str(getattr(err, "code", "") or "")
        auth = code in _AUTH_CODES or type(err).__name__ == "CredentialsError"
        throttled = code in ("SlowDown", "Throttling", "ThrottlingException",
                             "RequestLimitExceeded", "TooManyRequestsException")
        if (settings or {}).get("type") in ("gcs", "azure"):
            # Google and Azure have their own codes; the check already sorted them.
            auth = found["cause"] in ("bad_credentials", "no_permission")
            throttled = found["cause"] == "rate_limited"
        return {"kind": "auth" if auth else "throttled" if throttled else "other",
                "message": found["detail"], "fix": found["fix"], "retry_after": None}
    code = str(getattr(err, "code", "") or "")
    kind = "auth" if code in _AUTH_CODES or type(err).__name__ in (
        "CredentialsError", "KafkaAuthError") else "other"
    return {"kind": kind, "retry_after": None,
            "message": "The %s could not be read: %s: %s"
                       % ("stream" if method == "stream" else "source",
                          type(err).__name__, scrub(err, secrets)),
            "fix": "Test the connection (POST /v1/connections/test with its "
                   "connection_id) to see which step fails. Trailgrep keeps retrying."}


__all__ = ["Answer", "Arriving", "BUSY", "BufferGone", "ClaimedState", "Claims", "ID_BYTES",
           "Kept",
           "PrefixedStreamState", "RecordingBuffer",
           "StoreAway", "Written", "buffer_ids", "buffer_payload",
           "event_hook", "event_id", "explain", "not_among", "pack_ids", "unpack_ids",
           "unwritable_text"]


def event_hook(detect: Any, plan: Any) -> Any:
    """The hook ingest calls with every event of one index rule: the detection service's
    stream matcher, told which index the events go to (an alert has to know where its
    events came from so that a reader's data scope can be applied to it). None when
    there is no detection service."""
    if detect is None:
        return None
    index = getattr(getattr(plan, "rule", None), "index", None)
    observer = getattr(detect, "observer", None)
    if callable(observer) and isinstance(index, str) and index:
        return observer(index)
    return getattr(detect, "observe", None)
