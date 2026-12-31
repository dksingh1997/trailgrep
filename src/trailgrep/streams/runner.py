"""Move events from a stream into object storage, at least once.

A `StreamRunner` reads batches from a source (Kafka or Kinesis) and hands every event to
a `PushBuffer`, which writes gzipped newline-delimited JSON objects. The normal ingest
path picks those objects up, so every log is in object storage before it is indexed.

Five rules make this safe:

- At-least-once. A position is committed to the source's checkpoint store only after the
  object holding the events up to that position was written, and, where the buffer
  remembers its objects for a later step (`RecordingBuffer`), remembered: the buffer
  fails every call until it is. A crash therefore re-reads some events; it never
  skips any.
- Back-pressure. The runner does not read from the stream while the store is refusing
  writes or while an earlier batch is still waiting to be buffered, so what it holds in
  memory is bounded by the buffer size plus one poll.
- One event that can never be written does not hold the others. An event whose text
  UTF-8 cannot hold (half of a surrogate pair), or with a value JSON has no form for,
  fails the same way on every try. It is left out, counted and kept for whoever runs
  the stream (`take_unwritable`), and the position moves past it with the batch.
- A stop stores nothing twice. One read can hold more than an object takes, so an
  object is written in the middle of a batch whose position cannot be committed yet.
  What such a batch has in objects already is written down beside the positions, in the
  same write (`AHEAD`: the ids of those events). `close()` first tries to write the
  rest of what was read; when it cannot, the next runner reads the batch again from
  the committed position and leaves out the events that are written down.
- Neither does a stop between two writes. With `store` given, what an object is going
  to hold is written down before the object is written (`OPEN`, and its record under
  `OBJECTS`), and it stays written down until the positions after its events are
  saved. A runner that finds such a record when it starts (`reconcile`) looks whether
  the object was written: when it was, its events are left out of what is read again
  from the saved positions; when it was not, the record is taken away and the events
  are read again as if nothing had been tried. So a process that dies between the
  write of an object and the write of its positions, or a checkpoint store that
  refuses that second write, stores nothing twice and loses nothing.

What the runner keeps in the source's `StreamState`, beside the positions:

    runner/ahead           the events after the committed positions that are in
                           objects already: for each batch that was begun, the keys
                           of its positions and the ids, `[{"keys", "ids"}, ...]`
    runner/open            with `store` given: the keys of the objects that are
                           written down and whose positions are not saved yet
    runner/objects/<key>   with `store` given: one object that is not indexed yet,
                           `{"etag", "n", "sum", "parts"}`: how many events it holds,
                           a digest of their ids in their order, and where they are
                           in the stream (`parts`: for each run of events of one
                           partition or shard its key, the mark of the first and of
                           the last event, and how many they are; None when the
                           source gives no marks). Its size does not grow with the
                           number of events. `etag` is there once the object is
                           written and its positions are saved; until then the
                           record also holds the ids of its events (`ahead`), which
                           is what `reconcile` leaves out. Whoever indexes the
                           objects takes the records away (`forget`).
    runner/gaps            notes of the source about records it left unread
                           (`gap_note`), each saved in the same write as the position
                           after its records, not before it and not after, until
                           they are taken (`gaps`, `gaps_taken`)
"""

from __future__ import annotations

import bisect
import hashlib
import json
import logging
import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Tuple

from .state import StreamBatch

log = logging.getLogger("trailgrep.streams")

AHEAD = "runner/ahead"
OBJECTS = "runner/objects/"
GAPS = "runner/gaps"
OPEN = "runner/open"
#: How many events that can never be written a runner keeps, until they are taken
#: (`StreamRunner.take_unwritable`). The others are counted.
UNWRITABLE_KEPT = 100

_NAMES: List[Any] = []


def _names() -> Tuple[Any, Any, Any]:
    """`event_id`, `pack_ids` and `unpack_ids`: how the connections package names the
    events of a buffer file. Imported when first needed, because that package imports
    this one."""
    if not _NAMES:
        from trailgrep.connections import runtime
        _NAMES.extend([runtime.event_id, runtime.pack_ids, runtime.unpack_ids])
    return _NAMES[0], _NAMES[1], _NAMES[2]


def digest_of(ids: Iterable[bytes]) -> str:
    """What stands for the events of one object in its record: a digest of their ids
    (`trailgrep.connections.runtime.event_id`) in their order. Two objects have the
    same one when they hold the same events in the same order."""
    return hashlib.sha256(b"".join(ids)).hexdigest()[:32]


def _record(text: Any) -> Optional[Dict[str, Any]]:
    """The record of one object as it is saved, or None."""
    if not text:
        return None
    try:
        found = json.loads(text)
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


class _Watched(object):
    """The store a buffer writes to, with its runner told of every object before it
    is written and after."""

    def __init__(self, inner: Any, runner: "StreamRunner"):
        self.inner = inner
        self._runner = runner

    def put(self, key: str, data: Any) -> Any:
        self._runner._about_to_write(key)  # raises: then nothing is written
        try:
            done = self.inner.put(key, data)
        except BaseException:
            self._runner._not_written(key)
            raise
        self._runner._written(key)
        return done

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class RunnerStats(object):
    """Counters of one runner, for status pages and tests."""

    def __init__(self) -> None:
        self.polls = 0
        self.events = 0
        self.objects = 0
        self.commits = 0
        self.store_errors = 0
        self.errors = 0
        self.last_error: Optional[str] = None
        #: Events that were read a second time and left out, because an object written
        #: before a stop holds them already.
        self.left_out = 0
        #: Objects whose events were read again from the stream (`read_again`), and the
        #: batches that were read a second time for them.
        self.read_again = 0
        self.replays = 0
        #: Events that can never be written to an object and were left out.
        self.not_writable = 0

    def as_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


class _Read(object):
    """One batch that was read, and how far it is handed to the buffer."""

    __slots__ = ("batch", "next", "ids", "before", "keys", "notes")

    def __init__(self, batch: StreamBatch, before: Optional[List[bytes]] = None):
        self.batch = batch
        self.next = 0                    # index of the next event to hand over
        self.ids: List[bytes] = []       # ids of the first events, as far as asked for
        #: Ids of events of this batch that were left out of it when it was read: an
        #: object written before a stop holds them.
        self.before: List[bytes] = before or []
        self.keys: Tuple[str, ...] = tuple(sorted(batch.positions))
        #: Notes of the source about records the positions of this batch move past.
        self.notes: List[Dict[str, Any]] = []


class StreamRunner(object):
    """Reads from `source`, writes through `buffer`, commits what is stored.

    source: anything with `poll()`, `commit(positions)` and `close()`; see
        `trailgrep.streams.state.StreamSource` for what else it may offer.
    buffer: a `trailgrep.ingest.push.PushBuffer` (anything with `add`, `flush`,
        `flush_if_due` and `__len__`). It belongs to this runner: after `close()` it
        may still hold events that could not be written, and must not be used again.
    idle_sleep: pause after a round that read nothing.
    max_backoff: longest pause after repeated failures.
    sleep: replaceable in tests.
    store: the object store the buffer writes to. With it, the runner writes down what
        each object holds (`described`) before the object is written, so that a stop
        between that write and the one of the positions stores nothing twice
        (`reconcile`), and so that the events of an object that is lost before it was
        indexed can be read again from the stream (`read_again`). The runner watches
        the writes of the buffer for that: the buffer writes through it from then on.

    `step`, `close` and the calls about objects may come from different threads.
    """

    def __init__(self, source: Any, buffer: Any, idle_sleep: float = 0.5,
                 max_backoff: float = 60.0, sleep: Callable[[float], None] = time.sleep,
                 store: Any = None):
        self.source = source
        self.buffer = buffer
        self.idle_sleep = idle_sleep
        self.max_backoff = max_backoff
        self._sleep = sleep
        self.store = store
        self.stats = RunnerStats()
        self._lock = threading.RLock()
        self._state = getattr(source, "state", None)
        # Batches read but not yet fully buffered.
        self._backlog: Deque[_Read] = deque()
        # Positions of batches that are fully buffered but not yet in an object.
        self._pending: Dict[str, str] = {}
        self._store_failed = False
        self._failures = 0
        # What `AHEAD` held when this runner started, one entry for each batch that
        # was begun: the keys of its positions, and the events to leave out of the
        # batches with one of these keys, each id as often as it is listed.
        self._skip: List[Tuple[set, Dict[bytes, int]]] = []
        self._ahead_saved = False
        # Notes of the source about records it left unread, not yet taken, whose
        # positions are saved or go with the next write; and how many of them, from
        # the first, are saved. A note whose batch is not handed over to its end
        # waits with the batch (`_Read.notes`).
        self._gaps: List[Dict[str, Any]] = []
        self._gaps_kept = 0
        # With `store`: what is written down about the objects.
        self._noting = store is not None and self._state is not None
        # What the buffer holds: where its events are in the stream (`parts` of a
        # record), their ids for each batch they came from, and whether one of them
        # has no mark.
        self._parts: List[List[Any]] = []
        self._held: List[Tuple[Tuple[str, ...], List[bytes]]] = []
        self._plain = False
        # The event that is being handed to the buffer: it is in the object when the
        # buffer writes one in that call.
        self._adding: Optional[Tuple[_Read, int, bytes]] = None
        # Objects that are written down and whose positions are not saved: key -> the
        # record. Of them, those that are written (`_landed`); and the records to be
        # taken away because their object was not written (`_void`).
        self._open: Dict[str, Dict[str, Any]] = {}
        self._landed: List[str] = []
        self._void: set = set()
        self._open_saved = ""
        self._reconciled = False
        # Objects whose events are read again: key -> `{"parts", "got", "n", "sum"}`,
        # the parts of its record and the events found so far for each of them.
        self._wanted: Dict[str, Dict[str, Any]] = {}
        #: Objects whose events were read again, until they are taken: key ->
        #: `{"events": the events that came, in the object's order, "missing": how many
        #: did not come}`.
        #: `"other": True` beside them when every position gave an event and they are
        #: not the events the object held (a stream that was made again): nothing of
        #: it is handed over then.
        self.restored: Dict[str, Dict[str, Any]] = {}
        # Events that can never be written, until they are taken, and how many more
        # there were than are kept.
        self._unwritable: List[Dict[str, Any]] = []
        self._unwritable_more = 0
        # Of them, those passed since the last object was written: the keys of their
        # batch and their id. They are in no object, and a batch that is read again
        # after a stop between two writes leaves them out with the events around them.
        self._passed: List[Tuple[Tuple[str, ...], bytes]] = []
        if self._noting:
            inner = getattr(buffer, "inner", buffer)
            target = getattr(inner, "store", None)
            if callable(getattr(target, "put", None)) and not isinstance(target, _Watched):
                inner.store = _Watched(target, self)
        self._load()

    @property
    def blocked(self) -> bool:
        """True while the object store is refusing writes."""
        return self._store_failed

    @property
    def failing(self) -> bool:
        """True while the error of one partition or shard waits to be raised by the
        next read (`StreamSource.failing`)."""
        return bool(getattr(self.source, "failing", False))

    @property
    def more(self) -> bool:
        """True when the last read was cut by a limit of the stream and more is there
        now (`StreamSource.more`)."""
        return bool(getattr(self.source, "more", False))

    @property
    def reconciled(self) -> bool:
        """True once `reconcile` has looked at what a runner before this one left."""
        return self._reconciled

    # -- what is kept beside the positions ---------------------------------------------

    def _load(self) -> None:
        """Read what a runner before this one left: the events of an unfinished batch
        that are in objects already, and notes that were not taken."""
        if self._state is None:
            return
        try:
            ahead = json.loads(self._state.get(AHEAD) or "null")
            gaps = json.loads(self._state.get(GAPS) or "null")
        except ValueError:
            ahead = gaps = None
        self._open_saved = self._state.get(OPEN) or ""
        for part in ahead if isinstance(ahead, list) else [ahead]:
            if not isinstance(part, dict) or not part.get("ids"):
                continue
            counts: Dict[bytes, int] = {}
            for ident in _names()[2](part.get("ids")):
                counts[ident] = counts.get(ident, 0) + 1
            self._skip.append((set(str(key) for key in part.get("keys") or []), counts))
        self._ahead_saved = bool(self._skip)
        if isinstance(gaps, list) and gaps:
            self._gaps = [note for note in gaps if isinstance(note, dict)]
            self._gaps_kept = len(self._gaps)

    def _ahead(self) -> str:
        """What `AHEAD` has to hold now: the events after the positions that are about
        to be committed that are in objects. Called when the buffer is empty."""
        parts: List[Tuple[List[str], List[bytes]]] = []
        for number, read in enumerate(self._backlog):
            handed = read.next if number == 0 and read.next < len(read.batch.events) else 0
            if not handed and not read.before:
                continue
            parts.append((sorted(read.batch.positions),
                          list(read.before) + self._ids_of(read, handed)))
        # Each batch on its own: where one of them ends says nothing about another.
        for keys, counts in self._skip:
            left = [ident for ident, count in counts.items() for _ in range(count)]
            if left:
                parts.append((sorted(keys), left))
        if not parts:
            return ""
        pack = _names()[1]
        return json.dumps([{"keys": keys, "ids": pack(ids)} for keys, ids in parts],
                          separators=(",", ":"))

    @staticmethod
    def _ids_of(read: _Read, count: int) -> List[bytes]:
        """The ids of the first `count` events of a batch."""
        if len(read.ids) < count:
            event_id = _names()[0]
            read.ids.extend(event_id(event)
                            for event in read.batch.events[len(read.ids):count])
        return read.ids[:count]

    def _commit(self) -> None:
        """Commit the positions whose events are now all in object storage, and with
        them, in the same write, what was written down since the last commit. Called
        while the buffer is empty: every event that was handed over is in an object."""
        while self._backlog and self._backlog[0].next >= len(self._backlog[0].batch.events):
            # Handed over to its end: its positions go with this write, and not with
            # one after it that a stop could come before.
            self._stored(self._backlog.popleft())
        changes: Dict[str, str] = dict(self._pending)
        ahead = "" if self._state is None else self._ahead()
        if ahead or self._ahead_saved:
            changes[AHEAD] = ahead
        confirmed: List[str] = []
        if self._noting:
            # An object the buffer could not hand on yet is not among those that wait
            # to be indexed, so nothing says yet that it will be.
            coming = set(getattr(self.buffer, "unrecorded", None) or [])
            confirmed = [key for key in self._landed if key not in coming]
            for key in confirmed:
                found = dict(self._open[key], etag=self._etag(key))
                found.pop("ahead", None)  # the positions after its events are saved now
                changes[OBJECTS + key] = json.dumps(found, separators=(",", ":"))
            for key in self._void:
                changes[OBJECTS + key] = ""
            left = sorted(key for key in self._open if key not in confirmed)
            still = json.dumps(left, separators=(",", ":")) if left else ""
            if still != self._open_saved:
                changes[OPEN] = still
        if len(self._gaps) > self._gaps_kept and self._state is not None:
            # Each note with the position after its records (`_stored`). Saved before
            # that position, a stop would have the records met, and said, a second
            # time; saved after it, a stop would leave them unsaid.
            changes[GAPS] = json.dumps(self._gaps, separators=(",", ":"))
        if not changes:
            return
        self.source.commit(changes)
        # Only reached when the commit succeeded.
        if AHEAD in changes:
            self._ahead_saved = bool(ahead)
        if GAPS in changes:
            self._gaps_kept = len(self._gaps)
        if OPEN in changes:
            self._open_saved = changes[OPEN]
        for key in confirmed:
            del self._open[key]
            self._landed.remove(key)
        self._void.clear()
        if self._pending:
            self._pending.clear()
            self.stats.commits += 1

    def _stored(self, read: _Read) -> None:
        """A batch is handed over to its end: its positions go with the next write,
        and with them what the source said about records they move past."""
        self._pending.update(read.batch.positions)
        self._gaps.extend(read.notes)
        read.notes = []

    def _store_problem(self, err: Exception) -> None:
        self._store_failed = True
        self.stats.store_errors += 1
        self.stats.last_error = "%s: %s" % (type(err).__name__, err)
        log.warning("object store refused a write; reading from the stream is paused: %s",
                    self.stats.last_error)

    # -- what each object holds --------------------------------------------------------

    @staticmethod
    def _lay(parts: List[List[Any]], held: List[Tuple[Tuple[str, ...], List[bytes]]],
             read: _Read, index: int, ident: bytes) -> bool:
        """Add one event to what is noted of a buffer. False when it has no mark."""
        if held and held[-1][0] == read.keys:
            held[-1][1].append(ident)
        else:
            held.append((read.keys, [ident]))
        batch = read.batch
        if batch.key is None or batch.marks is None or index >= len(batch.marks):
            return False
        mark = (int(batch.marks[index][0]), int(batch.marks[index][1]))
        last = parts[-1] if parts else None
        if last is not None and last[0] == batch.key and (last[3], last[4]) < mark:
            last[3], last[4] = mark  # the next event of the same run
            last[5] += 1
        else:
            parts.append([batch.key, mark[0], mark[1], mark[0], mark[1], 1])
        return True

    def _taken(self) -> None:
        """The event that was being handed over is in the buffer, and in no object."""
        adding, self._adding = self._adding, None
        if adding is not None and not self._lay(self._parts, self._held, *adding):
            self._plain = True

    def _about_to_write(self, key: str) -> None:
        """Write down what an object is going to hold, before it is written: the
        events the buffer holds and the one that is being handed to it. Raises when it
        cannot be written down, and the object is not written then."""
        with self._lock:
            if not self._noting or key in self._open:
                return
            parts = [list(part) for part in self._parts]
            held = [(keys, list(ids)) for keys, ids in self._held]
            plain = self._plain
            if self._adding is not None and not self._lay(parts, held, *self._adding):
                plain = True
            ids = [ident for _, group in held for ident in group]
            pack = _names()[1]
            found: Dict[str, Any] = {
                "n": len(ids), "sum": digest_of(ids), "parts": None if plain else parts,
                "ahead": [{"keys": list(keys), "ids": pack(group)} for keys, group in held]
                + [{"keys": list(keys), "ids": pack([ident])} for keys, ident in self._passed]}
            names = sorted(set(self._open) | set([key]))
            changes = {OBJECTS + key: json.dumps(found, separators=(",", ":")),
                       OPEN: json.dumps(names, separators=(",", ":"))}
            for gone in self._void:
                changes[OBJECTS + gone] = ""
            self._state.put_many(changes)
            self._open[key] = found
            self._open_saved = changes[OPEN]
            self._void.clear()

    def _not_written(self, key: str) -> None:
        """The store refused the object: what was written down about it is void. The
        buffer keeps its events, and a later object holds them."""
        with self._lock:
            if self._open.pop(key, None) is not None:
                self._void.add(key)

    def _written(self, key: str) -> None:
        """The object is in the store, with everything that was noted of the buffer."""
        with self._lock:
            if key in self._open and key not in self._landed:
                self._landed.append(key)
            self._parts, self._held, self._plain = [], [], False
            self._adding = None
            self._passed = []

    def _etag(self, key: str) -> str:
        """What the store calls an object; nothing when it does not say."""
        try:
            for info in self.store.list(key):
                if info.key == key:
                    return str(info.etag or "")
        except Exception as err:  # noqa: BLE001 - the object is written all the same
            log.warning("could not look at the object %s that was written: %s: %s",
                        key, type(err).__name__, err)
        return ""

    def _wrote(self, key: Optional[str]) -> Optional[str]:
        """The buffer handed over the key of an object it wrote."""
        if not key:
            return key
        self.stats.objects += 1
        if self._noting and key not in self._open:
            # A buffer whose store cannot be watched: written down after the fact.
            self._about_to_write(key)
            self._written(key)
        return key

    def _adopt(self) -> None:
        """After a call of the buffer failed: an object it wrote and could not hand on
        (`RecordingBuffer.unrecorded`) holds what was noted, though its key was never
        returned."""
        for key in list(getattr(self.buffer, "unrecorded", None) or []):
            if key not in self._open:  # a buffer whose store cannot be watched
                self._about_to_write(key)
                self._written(key)

    def reconcile(self, waiting: Optional[Iterable[str]] = None) -> None:
        """Look at the objects a runner before this one wrote down and did not get to
        save the positions of (`OPEN`): it was stopped between two writes, or the
        checkpoint store refused the second one. Called once, before the first read
        (`step` calls it when nobody did).

        waiting: the keys of the objects that wait to be indexed, where somebody keeps
            them (the pending list of a connection). An object that is written down
            and is not among them was never written, or was written and never handed
            on: its events are read again from the saved positions, its record is
            taken away, and what there is of it in the store is deleted, because
            nobody will ever index it. An object that is among them was written: its
            events are left out of what is read again (`AHEAD`). Without `waiting`
            the store is asked whether the object is there.
        Raises when the checkpoint store or the object store does not answer; nothing
        is read before it went through.
        """
        with self._lock:
            if self._reconciled:
                return
            if self._noting and self._open_saved:
                self._settle_open(None if waiting is None else set(waiting))
            self._reconciled = True

    def _settle_open(self, waiting: Optional[set]) -> None:
        try:
            names = json.loads(self._open_saved)
        except ValueError:
            names = []
        changes: Dict[str, str] = {OPEN: ""}
        unpack = _names()[2]
        groups: List[Tuple[set, Dict[bytes, int]]] = []
        orphans: List[str] = []
        for key in [name for name in names if isinstance(name, str)] \
                if isinstance(names, list) else []:
            found = _record(self._state.get(OBJECTS + key))
            if found is None or "etag" in found:
                continue  # taken away since, or its positions were saved after all
            if waiting is not None:
                there = key in waiting
            else:
                there = any(info.key == key for info in self.store.list(key))
            if not there:
                changes[OBJECTS + key] = ""
                if waiting is not None:
                    orphans.append(key)
                continue
            for part in found.pop("ahead", None) or []:
                if isinstance(part, dict) and part.get("ids"):
                    counts: Dict[bytes, int] = {}
                    for ident in unpack(part.get("ids")):
                        counts[ident] = counts.get(ident, 0) + 1
                    groups.append((set(str(name) for name in part.get("keys") or []), counts))
            found["etag"] = self._etag(key)
            changes[OBJECTS + key] = json.dumps(found, separators=(",", ":"))
        skip = self._skip + groups
        if groups:
            pack = _names()[1]
            changes[AHEAD] = json.dumps(
                [{"keys": sorted(keys), "ids": pack(
                    [ident for ident, count in counts.items() for _ in range(count)])}
                 for keys, counts in skip if counts], separators=(",", ":"))
        self._state.put_many(changes)
        self._skip = skip
        self._ahead_saved = self._ahead_saved or bool(groups)
        self._open_saved = ""
        delete = getattr(self.store, "delete", None)
        for key in orphans if callable(delete) else []:
            # Its events are read again and written to another object. Left in the
            # store it would be a file of events that nobody knows about.
            try:
                delete(key)
            except Exception as err:  # noqa: BLE001 - it is not indexed either way
                log.warning("could not delete the object %s, which was written and never "
                            "handed on: %s: %s", key, type(err).__name__, err)

    def described(self, key: str) -> Optional[Dict[str, Any]]:
        """What is written down about an object this runner, or one before it, wrote:
        `{"etag", "n", "sum", "parts"}`. Without `etag` while the positions after its
        events are not saved: it is not to be indexed before they are. None when
        nothing is written down."""
        with self._lock:
            found = self._open.get(key)
            if found is not None:
                return dict(found)
            return _record(self._state.get(OBJECTS + key)) if self._state is not None else None

    def describe(self, key: str, **changes: Any) -> None:
        """Change what is written down about an object whose positions are saved, at
        once: its `etag` after it was written again, `n` and `sum` when it holds other
        events than before."""
        with self._lock:
            if self._state is None or key in self._open:
                return
            found = _record(self._state.get(OBJECTS + key))
            if found is None:
                return
            found.update(changes)
            self._state.put(OBJECTS + key, json.dumps(found, separators=(",", ":")))

    def forget(self, keys: Optional[Iterable[str]] = None) -> None:
        """Take away what is written down about these objects: they are indexed, or
        given up. Without keys: about every object. Not about an object whose
        positions are not saved yet, or that the buffer wrote and could not hand on
        yet: it is not among the objects that wait so far, and will be."""
        with self._lock:
            keep = set(self._open) | set(getattr(self.buffer, "unrecorded", None) or [])
            if keys is None:
                names = [name for name, _ in self._state.items(OBJECTS)] \
                    if self._state is not None else []
            else:
                names = [OBJECTS + key for key in keys]
            names = [name for name in names if name[len(OBJECTS):] not in keep]
            reading = bool(self._wanted)
            for key in [name[len(OBJECTS):] for name in names]:
                self._wanted.pop(key, None)
                self.restored.pop(key, None)
            if reading and not self._wanted:
                forward = getattr(self.source, "forward", None)
                if callable(forward):
                    forward()  # nobody wants what is left of the stretch
            if not names or self._state is None:
                return
            remove = getattr(self._state, "remove", None)
            if callable(remove):
                remove(names)
            else:  # a state that cannot forget: an empty value says the same
                self._state.put_many({name: "" for name in names})

    # -- reading the events of a lost object again -------------------------------------

    def read_again(self, key: str) -> bool:
        """Read the events of an object again that is lost before it was indexed: read
        the stretches of the stream that held them a second time and take the events
        at the places the object's record names, leaving everything else out. What
        came is in `restored` once the stretches are read to their end. False when the
        source cannot go back, or nothing says where to."""
        with self._lock:
            if key in self._wanted or key in self.restored:
                return True
            found = self.described(key)
            rewind = getattr(self.source, "rewind", None)
            parts = found.get("parts") if found is not None else None
            if not parts or not isinstance(parts, list) or "etag" not in found \
                    or not callable(rewind):
                return False
            spans: Dict[str, List[int]] = {}
            wanted: List[Tuple[str, Tuple[int, int], Tuple[int, int]]] = []
            try:
                for name, first, first_index, last, last_index, _count in parts:
                    span = spans.setdefault(str(name), [int(first), int(last)])
                    span[0], span[1] = min(span[0], int(first)), max(span[1], int(last))
                    wanted.append((str(name), (int(first), int(first_index)),
                                   (int(last), int(last_index))))
            except (TypeError, ValueError):
                return False
            if not rewind({name: (span[0], span[1]) for name, span in spans.items()}):
                return False
            self._wanted[key] = {"parts": wanted, "got": [[] for _ in wanted],
                                 "n": int(found.get("n") or 0), "sum": found.get("sum")}
            self.stats.read_again += 1
            return True

    @property
    def reading_again(self) -> List[str]:
        """The objects whose events are being read again."""
        with self._lock:
            return list(self._wanted)

    def _take(self, batch: StreamBatch) -> None:
        """Keep the events of a stretch that is read again that a lost object held:
        those at the places its record names."""
        self.stats.replays += 1
        if not self._wanted or batch.key is None or not batch.marks:
            return
        marks = [(int(mark[0]), int(mark[1])) for mark in batch.marks]
        for want in self._wanted.values():
            for number, (name, first, last) in enumerate(want["parts"]):
                if name != batch.key:
                    continue
                got = want["got"][number]
                for at in range(bisect.bisect_left(marks, first),
                                bisect.bisect_right(marks, last)):
                    if not got or got[-1][0] < marks[at]:  # a place is taken once
                        got.append((marks[at], batch.events[at]))

    def _settle_wanted(self) -> None:
        """Hand over the objects whose events were read again: all of them once the
        stretches are read to their end, each one as soon as it is whole."""
        if not self._wanted:
            return
        over = not getattr(self.source, "replaying", False)
        event_id = _names()[0]
        for key in list(self._wanted):
            want = self._wanted[key]
            events = [event for got in want["got"] for _, event in got]
            if len(events) < want["n"] and not over:
                continue
            del self._wanted[key]
            if len(events) >= want["n"] \
                    and digest_of(event_id(event) for event in events) != want["sum"]:
                # Every place gave an event, and they are not the events the object
                # held: the stream was made again. Nothing of it is the object's.
                self.restored[key] = {"events": [], "missing": want["n"], "other": True}
            else:
                self.restored[key] = {"events": events,
                                      "missing": max(0, want["n"] - len(events))}
        if not self._wanted and not over:
            forward = getattr(self.source, "forward", None)
            if callable(forward):
                forward()  # nothing more is wanted of those stretches

    # -- notes of the source -----------------------------------------------------------

    def _collect_gaps(self, reads: Iterable[_Read] = ()) -> None:
        """Take the notes of the source. A note that names the key whose position
        moves past its records (`key`) waits with the batch of this read that moves
        it; any other one goes with the next write."""
        gaps = getattr(self.source, "gaps", None)
        if not isinstance(gaps, list) or not gaps:
            return
        notes = [note for note in gaps if isinstance(note, dict)]
        del gaps[:]
        for note in notes:
            for read in reads:
                if note.get("key") is not None and note.get("key") in read.batch.positions:
                    read.notes.append(note)
                    break
            else:
                self._gaps.append(note)

    def gaps(self) -> List[Dict[str, Any]]:
        """The notes of the source about records it left unread (`gap_note`) that
        nobody has taken yet.

        A note is handed out once it is saved, which happens in the same write as the
        position after the records it is about. So a stop between the read and
        `gaps_taken` does not lose a note, and a position that could not be saved,
        whose records are therefore met again after a start, is not said twice.
        Without a checkpoint store a note is handed out once its batch is handed
        over to its end."""
        with self._lock:
            self._collect_gaps()
            return list(self._gaps if self._state is None else self._gaps[:self._gaps_kept])

    def gaps_taken(self, count: int) -> None:
        """The first `count` notes of `gaps()` are written down where they belong."""
        with self._lock:
            if self._state is None:
                del self._gaps[:max(0, int(count))]
                return
            count = max(0, min(int(count), self._gaps_kept))
            if not count:
                return
            del self._gaps[:count]
            self._gaps_kept -= count
            if self._gaps_kept:
                self._state.put(GAPS, json.dumps(self._gaps[:self._gaps_kept],
                                                 separators=(",", ":")))
                return
            remove = getattr(self._state, "remove", None)
            if callable(remove):
                remove([GAPS])
            else:
                self._state.put(GAPS, "")

    # -- reading -----------------------------------------------------------------------

    def _leave_out(self, batch: StreamBatch) -> List[bytes]:
        """Take out of a batch the events an object already holds (`AHEAD`). Returns
        their ids. The stretch that was stored is over at the first event that is not
        among them: what is left of the list of that batch then names events the
        stream does not give again, and is dropped. What is written down about a
        batch with other position keys stays."""
        mine = [part for part in self._skip if part[0].intersection(batch.positions)]
        if not mine:
            return []
        counts = mine[0][1]
        for keys, more in mine[1:]:  # written down in two pieces: one list
            mine[0][0].update(keys)
            for ident, count in more.items():
                counts[ident] = counts.get(ident, 0) + count
        rest = [part for part in self._skip if not any(part is one for one in mine)]
        event_id = _names()[0]
        kept: List[Dict[str, Any]] = []
        out: List[bytes] = []
        for number, event in enumerate(batch.events):
            ident = event_id(event)
            if not counts.get(ident):
                kept.extend(batch.events[number:])
                counts.clear()
                break
            counts[ident] -= 1
            if not counts[ident]:
                del counts[ident]
            out.append(ident)
        self._skip = rest + ([mine[0]] if counts else [])
        batch.events = kept
        if batch.marks is not None:
            batch.marks = list(batch.marks[len(out):])  # what is left out comes first
        self.stats.left_out += len(out)
        return out

    def take_unwritable(self) -> Tuple[List[Dict[str, Any]], int]:
        """The events that were left out because they can never be written, since this
        was last called: `(the first UNWRITABLE_KEPT of them, how many more there
        were)`. They are handed over once."""
        with self._lock:
            events, more = self._unwritable, self._unwritable_more
            self._unwritable, self._unwritable_more = [], 0
            return events, more

    def _leave_unwritable(self, event: Dict[str, Any]) -> None:
        self.stats.not_writable += 1
        if len(self._unwritable) < UNWRITABLE_KEPT:
            self._unwritable.append(event)
        else:
            self._unwritable_more += 1

    def _drain(self) -> int:
        """Hand backlog events to the buffer. Stops at the first store failure."""
        # The line of a buffer object is made as the buffer makes it, by the one function
        # that does: reached for here, where it is needed, because `ingest` is the layer
        # above this one.
        from trailgrep.ingest.push import NotWritable, encode_event
        added = 0
        event_id = _names()[0] if self._noting else None
        add_line = getattr(self.buffer, "add_line", None)
        while self._backlog:
            read = self._backlog[0]
            batch = read.batch
            while read.next < len(batch.events):
                event = batch.events[read.next]
                try:
                    line = encode_event(event)
                except NotWritable:
                    # It fails the same way on every try, and says nothing about the
                    # store. It counts as handed over: a batch that is read again
                    # leaves it out like the events before it (`AHEAD`).
                    self._leave_unwritable(event)
                    if event_id is not None:
                        self._passed.append((read.keys, event_id(event)))
                    read.next += 1
                    continue
                held = len(self.buffer)
                if event_id is not None:
                    self._adding = (read, read.next, event_id(event))
                try:
                    key = add_line(line) if add_line is not None else self.buffer.add(event)
                except Exception as err:
                    # The buffer keeps an event whose flush failed, and an event can be
                    # in an object that was written and could not be remembered (the
                    # error is then marked `taken`). Neither is added twice.
                    if self._noting:
                        self._adopt()
                    if len(self.buffer) > held or getattr(err, "taken", False):
                        read.next += 1
                        added += 1
                        self._taken()
                    self._adding = None
                    self._store_problem(err)
                    self.stats.events += added
                    return added
                read.next += 1
                added += 1
                if key:
                    self._wrote(key)
                self._taken()
                if key and read.next < len(batch.events):
                    self._commit()  # every batch before this one is stored
            self._stored(self._backlog.popleft())
            if len(self.buffer) == 0:
                self._commit()  # this batch is stored too
        self.stats.events += added
        return added

    def _flush(self, due: bool = False) -> bool:
        """Write what the buffer holds. False, with `blocked` set, when it could not."""
        try:
            key = self.buffer.flush_if_due() if due else self.buffer.flush()
        except Exception as err:
            if self._noting:
                self._adopt()
            self._store_problem(err)
            return False
        self._wrote(key)
        return True

    def step(self) -> int:
        """One round: retry a failed write, read, buffer, flush what is due, commit.

        Returns the number of events buffered. Raises whatever the source raises; a
        store failure is not raised, it sets `blocked` and is retried on the next step.
        """
        with self._lock:
            if not self._reconciled:
                self.reconcile()
            if self._store_failed:
                if not self._flush():
                    return 0
                self._store_failed = False
                self._commit()  # every fully buffered batch is stored now
            if not self._backlog:
                self.stats.polls += 1
                try:
                    polled = self.source.poll()
                except BaseException:
                    self._collect_gaps()
                    raise
                reads: List[_Read] = []
                for batch in polled:
                    if batch.replay:
                        self._take(batch)
                    else:
                        reads.append(_Read(batch, self._leave_out(batch)))
                self._collect_gaps(reads)
                self._backlog.extend(reads)
                self._settle_wanted()
            added = self._drain()
            if self._store_failed:
                return added
            if not self._flush(due=True):
                return added
            if len(self.buffer) == 0:
                self._commit()
            return added

    def run(self, stop: Optional[threading.Event] = None,
            max_steps: Optional[int] = None) -> None:
        """Call `step()` until `stop` is set (or `max_steps` rounds passed).

        A failing source or store is retried with a growing pause; the error is logged
        and kept in `stats.last_error`. Call `close()` afterwards.
        """
        steps = 0
        while not (stop is not None and stop.is_set()):
            if max_steps is not None and steps >= max_steps:
                return
            steps += 1
            try:
                added = self.step()
            except Exception as err:
                self.stats.errors += 1
                self.stats.last_error = "%s: %s" % (type(err).__name__, err)
                log.error("stream read failed: %s", self.stats.last_error)
                self._failures += 1
                self._pause(min(self.max_backoff, 2.0 ** min(self._failures, 10)), stop)
                continue
            if self._store_failed:
                self._failures += 1
                self._pause(min(self.max_backoff, 2.0 ** min(self._failures, 10)), stop)
                continue
            self._failures = 0
            if added == 0:
                self._pause(self.idle_sleep, stop)

    def _pause(self, seconds: float, stop: Optional[threading.Event]) -> None:
        if stop is not None and self._sleep is time.sleep:
            stop.wait(seconds)
        else:
            self._sleep(seconds)

    def close(self) -> None:
        """Write what was read, commit it, and close the source.

        What was read and is not in the buffer yet is written too, so that the batch it
        belongs to is stored whole and its position can be committed. If the store
        refuses a write, nothing is committed for what it did not take: those events
        are read again after the next start, and the part of their batch that is in
        objects already is left out then (`AHEAD`). The buffer may still hold the
        events that could not be written, and is not to be used again.
        """
        with self._lock:
            try:
                self._store_failed = False
                self._drain()
                if not self._store_failed and self._flush():
                    self._commit()
            except Exception as err:
                self._store_problem(err)
            finally:
                self.source.close()


__all__ = ["AHEAD", "GAPS", "OBJECTS", "OPEN", "RunnerStats", "StreamBatch", "StreamRunner",
           "UNWRITABLE_KEPT", "digest_of"]
