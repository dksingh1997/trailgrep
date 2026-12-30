"""Move events from a stream into object storage, at least once.

A `StreamRunner` reads batches from a source (Kafka or Kinesis) and hands every event to
a `PushBuffer`, which writes gzipped newline-delimited JSON objects. The normal ingest
path picks those objects up, so every log is in object storage before it is indexed.

Three rules make this safe:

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

What the runner keeps in the source's `StreamState`, beside the positions:

    runner/ahead           the events after the committed positions that are in
                           objects already: for each batch that was begun, the keys
                           of its positions and the ids, `[{"keys", "ids"}, ...]`
    runner/objects/<key>   with `store` given: one object that was written and is not
                           indexed yet, `{"etag", "ids", "from", "to"}`: the ids of
                           its events in their order, and the stretch of the stream
                           that holds them, as the positions before and after it
                           (`read_again`). Whoever indexes the objects takes these
                           away (`forget`).
    runner/gaps            notes of the source about records it left unread
                           (`gap_note`), saved in the same write as the position
                           after those records, until they are taken (`gaps`,
                           `gaps_taken`)
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Tuple

from trailgrep.ingest.push import NotWritable, encode_event

from .state import StreamBatch

log = logging.getLogger("trailgrep.streams")

AHEAD = "runner/ahead"
OBJECTS = "runner/objects/"
GAPS = "runner/gaps"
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

    __slots__ = ("batch", "next", "ids", "before")

    def __init__(self, batch: StreamBatch, before: Optional[List[bytes]] = None):
        self.batch = batch
        self.next = 0                    # index of the next event to hand over
        self.ids: List[bytes] = []       # ids of the first events, as far as asked for
        #: Ids of events of this batch that were left out of it when it was read: an
        #: object written before a stop holds them.
        self.before: List[bytes] = before or []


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
        each object holds (`described`), so that the events of an object that is lost
        before it was indexed can be read again from the stream (`read_again`).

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
        # Notes of the source about records it left unread, not yet taken, and how
        # many of them, from the first, are saved with the positions.
        self._gaps: List[Dict[str, Any]] = []
        self._gaps_kept = 0
        # What the buffer holds: the ids of its events, and the stretch of the stream
        # they came from (the positions before its first batch and after its last).
        self._ids: List[bytes] = []
        self._from: Optional[Dict[str, str]] = {}
        self._to: Dict[str, str] = {}
        self._marked: Optional[StreamBatch] = None
        self._adopted: set = set()
        # Records of objects that are written, to be saved with the next commit.
        self._described: Dict[str, str] = {}
        # Objects whose events are read again: key -> the events found so far, one
        # place for each id of the object; and where each id is still wanted.
        self._wanted: Dict[str, List[Any]] = {}
        self._places: Dict[bytes, List[Tuple[str, int]]] = {}
        #: Objects whose events were read again, until they are taken: key ->
        #: `{"events": the events that came, in the object's order, "missing": how many
        #: did not come}`.
        self.restored: Dict[str, Dict[str, Any]] = {}
        # Events that can never be written, until they are taken, and how many more
        # there were than are kept.
        self._unwritable: List[Dict[str, Any]] = []
        self._unwritable_more = 0
        self._load()

    @property
    def blocked(self) -> bool:
        """True while the object store is refusing writes."""
        return self._store_failed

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
        them, in the same write, what was written down since the last commit."""
        changes: Dict[str, str] = dict(self._pending)
        head = self._backlog[0] if self._backlog else None
        complete = head is not None and head.next >= len(head.batch.events)
        ahead = "" if self._state is None or complete else self._ahead()
        if (ahead or self._ahead_saved) and not complete:
            changes[AHEAD] = ahead
        changes.update(self._described)
        if len(self._gaps) > self._gaps_kept and self._state is not None:
            changes[GAPS] = json.dumps(self._gaps, separators=(",", ":"))
        if not changes:
            return
        self.source.commit(changes)
        # Only reached when the commit succeeded.
        if AHEAD in changes:
            self._ahead_saved = bool(ahead)
        if GAPS in changes:
            self._gaps_kept = len(self._gaps)
        self._described.clear()
        if self._pending:
            self._pending.clear()
            self.stats.commits += 1

    def _store_problem(self, err: Exception) -> None:
        self._store_failed = True
        self.stats.store_errors += 1
        self.stats.last_error = "%s: %s" % (type(err).__name__, err)
        log.warning("object store refused a write; reading from the stream is paused: %s",
                    self.stats.last_error)

    # -- what each object holds --------------------------------------------------------

    def _mark(self, batch: StreamBatch) -> None:
        """Note, for the object the buffer is filling, the stretch of the stream that
        holds the events of this batch: where to go back to in order to read them
        again, and where they end."""
        if self._marked is batch:
            return
        self._marked = batch
        if self._from is None:
            return
        if batch.start is None or set(batch.start) != set(batch.positions):
            self._from = None  # this source cannot go back
            return
        for key, value in batch.start.items():
            self._from.setdefault(key, value)
        self._to.update(batch.positions)

    def _wrote(self, key: Optional[str]) -> Optional[str]:
        """An object was written: what was noted of the buffer is what it holds."""
        if not key:
            return key
        self.stats.objects += 1
        if self.store is not None and self._state is not None and self._ids:
            etag = ""
            try:
                for info in self.store.list(key):
                    if info.key == key:
                        etag = info.etag
            except Exception as err:  # noqa: BLE001 - the object is written all the same
                log.warning("could not look at the object %s that was just written: %s: %s",
                            key, type(err).__name__, err)
            self._described[OBJECTS + key] = json.dumps(
                {"etag": etag, "ids": _names()[1](self._ids), "from": self._from,
                 "to": self._to if self._from is not None else None},
                separators=(",", ":"))
        self._ids = []
        self._from = {}
        self._to = {}
        self._marked = None
        return key

    def _adopt(self) -> None:
        """After a call of the buffer failed: an object it wrote and could not hand on
        (`RecordingBuffer.unrecorded`) holds what was noted, though its key was never
        returned."""
        waiting = list(getattr(self.buffer, "unrecorded", None) or [])
        self._adopted.intersection_update(waiting)
        for key in waiting:
            if key not in self._adopted:
                self._adopted.add(key)
                self._wrote(key)
                self.stats.objects -= 1  # as before: only a key the buffer returned counts

    def described(self, key: str) -> Optional[Dict[str, Any]]:
        """What was written down about an object this runner, or one before it, wrote:
        `{"etag", "ids", "from", "to"}`. None when nothing was."""
        with self._lock:
            text = self._described.get(OBJECTS + key)
            if text is None and self._state is not None:
                text = self._state.get(OBJECTS + key)
        if not text:
            return None
        try:
            found = json.loads(text)
        except ValueError:
            return None
        return found if isinstance(found, dict) else None

    def describe(self, key: str, **changes: Any) -> None:
        """Change what is written down about an object, at once: its `etag` after it
        was written again, its `ids` when it holds other events than before."""
        found = self.described(key)
        if found is None or self._state is None:
            return
        found.update(changes)
        text = json.dumps(found, separators=(",", ":"))
        with self._lock:
            if OBJECTS + key in self._described:
                self._described[OBJECTS + key] = text
            else:
                self._state.put(OBJECTS + key, text)

    def forget(self, keys: Optional[Iterable[str]] = None) -> None:
        """Take away what is written down about these objects: they are indexed, or
        given up. Without keys: about every object."""
        with self._lock:
            if keys is None:
                # Not an object the buffer wrote and could not hand on yet: it is not
                # among the objects that wait so far, and will be.
                coming = set(getattr(self.buffer, "unrecorded", None) or [])
                names = list(self._described)
                if self._state is not None:
                    names += [name for name, _ in self._state.items(OBJECTS)]
                names = [name for name in names if name[len(OBJECTS):] not in coming]
            else:
                names = [OBJECTS + key for key in keys]
            for name in names:
                self._described.pop(name, None)
            reading = bool(self._wanted)
            for key in [name[len(OBJECTS):] for name in names]:
                self._drop_wanted(key)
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
        the stretch of the stream that held them a second time and collect them,
        leaving everything else of that stretch out. What came is in `restored` once
        the stretch is read to its end. False when the source cannot go back, or
        nothing says where to."""
        with self._lock:
            if key in self._wanted or key in self.restored:
                return True
            found = self.described(key)
            rewind = getattr(self.source, "rewind", None)
            if found is None or not callable(rewind):
                return False
            begin, end = found.get("from"), found.get("to")
            if not isinstance(begin, dict) or not begin or not isinstance(end, dict) \
                    or set(begin) != set(end):
                return False
            ids = _names()[2](found.get("ids"))
            if not ids or not rewind(dict(begin), dict(end)):
                return False
            self._wanted[key] = [None] * len(ids)
            for place in range(len(ids) - 1, -1, -1):
                self._places.setdefault(ids[place], []).append((key, place))
            self.stats.read_again += 1
            return True

    @property
    def reading_again(self) -> List[str]:
        """The objects whose events are being read again."""
        with self._lock:
            return list(self._wanted)

    def _drop_wanted(self, key: str) -> None:
        if self._wanted.pop(key, None) is not None:
            for ident in list(self._places):
                left = [place for place in self._places[ident] if place[0] != key]
                if left:
                    self._places[ident] = left
                else:
                    del self._places[ident]

    def _take(self, batch: StreamBatch) -> None:
        """Keep the events of a stretch that is read again that a lost object held."""
        if not self._places:
            self.stats.replays += 1
            return
        event_id = _names()[0]
        self.stats.replays += 1
        for event in batch.events:
            ident = event_id(event)
            places = self._places.get(ident)
            if places:
                key, place = places.pop()
                if not places:
                    del self._places[ident]
                self._wanted[key][place] = event

    def _settle_wanted(self) -> None:
        """Hand over the objects whose events were read again: all of them once the
        stretch is read to its end, each one as soon as it is whole."""
        if not self._wanted:
            return
        over = not getattr(self.source, "replaying", False)
        for key in list(self._wanted):
            events = self._wanted[key]
            missing = sum(1 for event in events if event is None)
            if missing and not over:
                continue
            self._drop_wanted(key)
            self.restored[key] = {"events": [event for event in events if event is not None],
                                  "missing": missing}
        if not self._wanted and not over:
            forward = getattr(self.source, "forward", None)
            if callable(forward):
                forward()  # nothing more is wanted of that stretch

    # -- notes of the source -----------------------------------------------------------

    def _collect_gaps(self) -> None:
        gaps = getattr(self.source, "gaps", None)
        if isinstance(gaps, list) and gaps:
            self._gaps.extend(note for note in gaps if isinstance(note, dict))
            del gaps[:]

    def gaps(self) -> List[Dict[str, Any]]:
        """The notes of the source about records it left unread (`gap_note`) that
        nobody has taken yet.

        A note is handed out once it is saved, which happens in the same write as the
        position after the records it is about. So a stop between the read and
        `gaps_taken` does not lose a note, and a position that could not be saved,
        whose records are therefore met again after a start, is not said twice."""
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
        added = 0
        noting = self.store is not None and self._state is not None
        event_id = _names()[0] if noting else None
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
                    read.next += 1
                    continue
                held = len(self.buffer)
                ident = event_id(event) if event_id is not None else None
                if noting:
                    self._mark(batch)
                try:
                    key = add_line(line) if add_line is not None else self.buffer.add(event)
                except Exception as err:
                    # The buffer keeps an event whose flush failed, and an event can be
                    # in an object that was written and could not be remembered (the
                    # error is then marked `taken`). Neither is added twice.
                    if len(self.buffer) > held or getattr(err, "taken", False):
                        read.next += 1
                        added += 1
                        if ident is not None:
                            self._ids.append(ident)
                    if noting:
                        self._adopt()
                    self._store_problem(err)
                    self.stats.events += added
                    return added
                read.next += 1
                added += 1
                if ident is not None:
                    self._ids.append(ident)
                if key:
                    self._wrote(key)
                    self._commit()  # every batch before this one is stored
            self._backlog.popleft()
            self._pending.update(batch.positions)
            if len(self.buffer) == 0:
                self._commit()  # this batch is stored too
        self.stats.events += added
        return added

    def _flush(self, due: bool = False) -> bool:
        """Write what the buffer holds. False, with `blocked` set, when it could not."""
        try:
            key = self.buffer.flush_if_due() if due else self.buffer.flush()
        except Exception as err:
            if self.store is not None and self._state is not None:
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
            if self._store_failed:
                if not self._flush():
                    return 0
                self._store_failed = False
                self._commit()  # every fully buffered batch is stored now
            if not self._backlog:
                self.stats.polls += 1
                try:
                    polled = self.source.poll()
                finally:
                    self._collect_gaps()
                for batch in polled:
                    if batch.replay:
                        self._take(batch)
                    else:
                        self._backlog.append(_Read(batch, self._leave_out(batch)))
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


__all__ = ["AHEAD", "GAPS", "OBJECTS", "RunnerStats", "StreamBatch", "StreamRunner",
           "UNWRITABLE_KEPT"]
