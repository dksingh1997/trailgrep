"""Buffered, retrying writes to the built-in indexes.

    writer = Writer(engine)
    writer.add("usage", event)        # buffered; sent when the buffer is large
    writer.flush()                    # send everything now (the service's tick does this)
    writer.stats()                    # written, buffered, dropped, failures, per index

Rules the writer keeps:

- An event stays in the buffer until the engine has accepted it. A failed write puts the
  batch back in front of the buffer, in order, and the next flush sends it again.
- One batch is one engine request, so a batch is either accepted or not. Each event has a
  fixed `_id`; the writer remembers the ids it wrote lately and skips a repeat.
- A batch the engine could not tell of (`EngineError.unknown`) is never sent again on a
  guess. The writer asks what became of it (`resolve`) and, while the engine still cannot
  say, holds the batch aside and sends nothing more to that index: sent again, a batch
  that was stored after all would be in the index twice. It asks again before every
  later request. Stored: its events count as written. Not stored: they go back to the
  front of the buffer.
- The buffer is bounded by a number of events and a number of bytes. When it is full the
  oldest events are dropped and counted. `take_unreported()` hands those counts to the
  service, which writes them to the `_audit` index, so a loss is never silent.
"""

import threading
from collections import OrderedDict, deque
from typing import Any, Callable, Deque, Dict, Iterable, List, Mapping, Optional, Tuple

from .events import encoded_size

FLUSH_EVENTS = 500               # a buffer this long is sent without waiting for a tick
FLUSH_BYTES = 2 * 1024 * 1024
BATCH_EVENTS = 500               # at most this many events in one engine request
BATCH_BYTES = 4 * 1024 * 1024    # below the engine client's 8 MB payload limit
MAX_BUFFER_EVENTS = 50000        # per index; beyond this the oldest events are dropped
MAX_BUFFER_BYTES = 64 * 1024 * 1024
RECENT_IDS = 20000               # how many written ids are remembered, per index

Item = Tuple[Dict[str, Any], int]


class _Buffer(object):
    """The state of one built-in index."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.items = deque()  # type: Deque[Item]
        self.bytes = 0
        self.pending_ids = set()  # type: set
        self.recent = OrderedDict()  # type: OrderedDict
        # A batch the engine could not tell of and still cannot: what `resolve` takes,
        # the events as they were sent, and their buffer items when they came out of
        # the buffer (None for `send`, whose caller keeps them).
        self.unsure = None  # type: Optional[tuple]
        self.sending = threading.Lock()
        self.failing = False
        self.counters = {"accepted": 0, "written": 0, "duplicates": 0, "dropped": 0,
                         "rejected": 0, "failures": 0, "flushes": 0}
        self.unreported = {"dropped": 0, "rejected": 0}  # type: Dict[str, Any]
        self.last_error = None  # type: Optional[str]
        self.last_success = None  # type: Optional[float]
        self.last_failure = None  # type: Optional[float]


class Writer(object):
    """See the module docstring.

    engine: anything with `ingest(name, events) -> {"ingested": n, "rejected": m}`.
    now: a clock returning epoch seconds. log: called with one line when writes start to
    fail and when they recover.
    """

    def __init__(self, engine: Any, now: Optional[Callable[[], float]] = None,
                 log: Optional[Callable[[str], None]] = None,
                 flush_events: int = FLUSH_EVENTS, flush_bytes: int = FLUSH_BYTES,
                 batch_events: int = BATCH_EVENTS, batch_bytes: int = BATCH_BYTES,
                 max_events: int = MAX_BUFFER_EVENTS, max_bytes: int = MAX_BUFFER_BYTES,
                 recent_ids: int = RECENT_IDS) -> None:
        import time
        self.engine = engine
        self.now = now or time.time
        self.log = log
        self.flush_events = max(1, int(flush_events))
        self.flush_bytes = max(1, int(flush_bytes))
        self.batch_events = max(1, int(batch_events))
        self.batch_bytes = max(1, int(batch_bytes))
        self.max_events = max(1, int(max_events))
        self.max_bytes = max(1, int(max_bytes))
        self.recent_ids = max(0, int(recent_ids))
        self._lock = threading.Lock()
        self._buffers = {}  # type: Dict[str, _Buffer]

    def _buffer(self, index: str) -> _Buffer:
        found = self._buffers.get(index)
        if found is None:
            with self._lock:
                found = self._buffers.setdefault(index, _Buffer(index))
        return found

    # -- accepting events ------------------------------------------------------------

    def seen(self, index: str, event_id: str) -> bool:
        """True when an event with this `_id` is buffered or was written lately."""
        buffer = self._buffer(index)
        with self._lock:
            return event_id in buffer.pending_ids or event_id in buffer.recent

    def add(self, index: str, event: Dict[str, Any]) -> bool:
        """Buffer one finished event. Returns False when its `_id` was already accepted.

        Sends the buffer at once when it has grown large, unless the engine is known to
        be failing; then the next `flush` retries.
        """
        buffer = self._buffer(index)
        size = encoded_size(event)
        event_id = event.get("_id")
        with self._lock:
            if event_id is not None:
                if event_id in buffer.pending_ids or event_id in buffer.recent:
                    buffer.counters["duplicates"] += 1
                    return False
                buffer.pending_ids.add(event_id)
            buffer.items.append((event, size))
            buffer.bytes += size
            buffer.counters["accepted"] += 1
            self._bound(buffer)
            large = (len(buffer.items) >= self.flush_events
                     or buffer.bytes >= self.flush_bytes) and not buffer.failing
        if large:
            self._send_buffer(buffer, wait=False)
        return True

    def _bound(self, buffer: _Buffer) -> None:
        """Drop the oldest events while the buffer is over its limits. Lock held."""
        while buffer.items and (len(buffer.items) > self.max_events
                                or buffer.bytes > self.max_bytes):
            event, size = buffer.items.popleft()
            buffer.bytes -= size
            buffer.pending_ids.discard(event.get("_id"))
            buffer.counters["dropped"] += 1
            self._note_loss(buffer, "dropped", 1, event.get("_time"))

    @staticmethod
    def _note_loss(buffer: _Buffer, what: str, count: int, when: Any = None) -> None:
        pending = buffer.unreported
        pending[what] += count
        if isinstance(when, str):
            if not pending.get("oldest") or when < pending["oldest"]:
                pending["oldest"] = when
            if not pending.get("newest") or when > pending["newest"]:
                pending["newest"] = when

    # -- sending ---------------------------------------------------------------------

    def _take(self, buffer: _Buffer) -> List[Item]:
        """Remove and return the next batch. Lock held."""
        batch = []  # type: List[Item]
        size = 0
        while buffer.items and len(batch) < self.batch_events:
            item = buffer.items[0]
            if batch and size + item[1] > self.batch_bytes:
                break
            batch.append(buffer.items.popleft())
            size += item[1]
        buffer.bytes -= size
        return batch

    def _remember(self, buffer: _Buffer, ids: Iterable[Any]) -> None:
        """Record ids as written. Lock held."""
        for event_id in ids:
            buffer.pending_ids.discard(event_id)
            if self.recent_ids and event_id is not None:
                buffer.recent[event_id] = None
                buffer.recent.move_to_end(event_id)
        while len(buffer.recent) > self.recent_ids:
            buffer.recent.popitem(last=False)

    @staticmethod
    def _counts(pending: Mapping, sent: int) -> Tuple[int, int]:
        """How many events of a request, from the first, the engine has when it says
        that the request is stored, and how many of those it refused for good: what
        its error carried. All of them, none refused, when the error did not say."""
        accepted, rejected = pending.get("accepted"), pending.get("rejected")
        if not isinstance(accepted, int) or isinstance(accepted, bool):
            accepted = sent
        if not isinstance(rejected, int) or isinstance(rejected, bool):
            rejected = 0
        accepted = min(max(accepted, 0), sent)
        return accepted, min(max(rejected, 0), accepted)

    def _verdict(self, name: str, pending: Dict[str, Any]) -> Optional[bool]:
        """What the engine says became of a request it could not tell of: True stored,
        False not stored, None when it still cannot say or fails when asked."""
        try:
            verdict = self.engine.resolve(name, pending)
        except Exception:  # noqa: BLE001 - it still cannot say
            return None
        return verdict if verdict is True or verdict is False else None

    def _failed(self, buffer: _Buffer, failure: str) -> None:
        with self._lock:
            buffer.counters["failures"] += 1
            buffer.last_error = failure
            buffer.last_failure = self.now()
            began = not buffer.failing
            buffer.failing = True
        if began and self.log is not None:
            self.log("sysindex: writes to the %s index are failing and will be retried: %s"
                     % (buffer.name, buffer.last_error))

    def _written(self, buffer: _Buffer, events: List[Dict[str, Any]], rejected: int) -> None:
        """Count events the engine has: stored, or `rejected` of them refused for good."""
        with self._lock:
            recovered = buffer.failing
            buffer.failing = False
            buffer.last_success = self.now()
            buffer.counters["flushes"] += 1
            buffer.counters["written"] += len(events) - rejected
            if rejected:
                buffer.counters["rejected"] += rejected
                self._note_loss(buffer, "rejected", rejected)
            self._remember(buffer, [event.get("_id") for event in events])
        if recovered and self.log is not None:
            self.log("sysindex: writes to the %s index work again" % buffer.name)

    def _ingest(self, buffer: _Buffer, events: List[Dict[str, Any]],
                items: Optional[List[Item]] = None) -> Optional[int]:
        """One engine request. Returns how many of its events, from the first, the
        engine has (stored, or refused for good); they are counted and remembered as
        written. All of them: the request went through. Fewer: it failed, and the rest
        is the caller's to send again. None: the engine does not know what became of
        the request and cannot find out yet. The request is then held in
        `buffer.unsure` (with `items` when its events came out of the buffer), and
        nothing more is sent to the index until the engine can say (`_ask_again`)."""
        try:
            result = self.engine.ingest(buffer.name, events)
        except Exception as err:  # noqa: BLE001 - any failure keeps the events
            failure = "%s: %s" % (type(err).__name__, err)
            pending = getattr(err, "pending", None)
            if getattr(err, "unknown", False) and isinstance(pending, dict) \
                    and callable(getattr(self.engine, "resolve", None)):
                verdict = self._verdict(buffer.name, pending)
                if verdict is None:
                    with self._lock:
                        buffer.unsure = (pending, events, items)
                    self._failed(buffer, "the engine cannot say yet whether %d events are "
                                         "stored; nothing is sent until it can: %s"
                                         % (len(events), failure))
                    return None
                if verdict:
                    taken, refused = self._counts(pending, len(events))
                    if taken:
                        self._written(buffer, events[:taken], refused)
                    if taken < len(events):
                        self._failed(buffer, failure)
                    return taken
            self._failed(buffer, failure)
            return 0
        counts = result if isinstance(result, Mapping) else {}
        self._written(buffer, events, int(counts.get("rejected") or 0))
        return len(events)

    def _ask_again(self, buffer: _Buffer) -> bool:
        """Before anything is sent to an index: ask about the request the engine could
        not tell of, when there is one. False while it still cannot say. Stored: its
        events count as written, as far as the engine took them. Not stored, or the
        ones it did not take: back to the front of the buffer, when they came from
        there; a caller of `send` has kept its own."""
        with self._lock:
            unsure = buffer.unsure
        if unsure is None:
            return True
        pending, events, items = unsure
        verdict = self._verdict(buffer.name, pending)
        if verdict is None:
            self._failed(buffer, "the engine still cannot say whether %d events are stored"
                         % (len(events),))
            return False
        settled, refused = self._counts(pending, len(events)) if verdict else (0, 0)
        if settled:
            self._written(buffer, events[:settled], refused)
        with self._lock:
            buffer.unsure = None
            if items is not None and settled < len(items):
                rest = items[settled:]
                buffer.items.extendleft(reversed(rest))
                buffer.bytes += sum(size for _, size in rest)
                self._bound(buffer)
        return True

    def _send_buffer(self, buffer: _Buffer, wait: bool = True) -> bool:
        """Send the buffer batch by batch. Returns False when a batch failed."""
        if not buffer.sending.acquire(wait):
            return True  # another thread is already sending this buffer
        try:
            while True:
                if not self._ask_again(buffer):
                    return False
                with self._lock:
                    batch = self._take(buffer)
                if not batch:
                    return True
                taken = self._ingest(buffer, [event for event, _ in batch], batch)
                if taken is None:
                    return False        # held in `buffer.unsure`, not in the buffer
                if taken < len(batch):
                    rest = batch[taken:]
                    with self._lock:
                        buffer.items.extendleft(reversed(rest))
                        buffer.bytes += sum(size for _, size in rest)
                        self._bound(buffer)
                    return False
        finally:
            buffer.sending.release()

    def flush(self, index: Optional[str] = None) -> bool:
        """Send what is buffered, for one index or for all. Returns True when nothing is
        left waiting because of a failure."""
        with self._lock:
            buffers = [self._buffers[index]] if index in self._buffers else (
                [] if index is not None else list(self._buffers.values()))
        done = True
        for buffer in buffers:
            done = self._send_buffer(buffer) and done
        return done

    def send(self, index: str, events: List[Dict[str, Any]]) -> bool:
        """Write events that are kept safe somewhere else (the store's audit outbox),
        without buffering them. Returns True when every event was written or was a repeat
        of one already written; on False the caller keeps them and tries again later."""
        buffer = self._buffer(index)
        with buffer.sending:
            return self._send_direct(buffer, events)

    def _send_direct(self, buffer: _Buffer, events: List[Dict[str, Any]]) -> bool:
        if not self._ask_again(buffer):
            return False
        with self._lock:
            fresh = []
            for event in events:
                if event.get("_id") in buffer.recent:
                    buffer.counters["duplicates"] += 1
                else:
                    fresh.append(event)
        for batch in self._batches(fresh):
            if self._ingest(buffer, batch) != len(batch):
                return False
        return True

    def _batches(self, events: List[Dict[str, Any]]) -> Iterable[List[Dict[str, Any]]]:
        batch = []  # type: List[Dict[str, Any]]
        size = 0
        for event in events:
            weight = encoded_size(event)
            if batch and (len(batch) >= self.batch_events
                          or size + weight > self.batch_bytes):
                yield batch
                batch, size = [], 0
            batch.append(event)
            size += weight
        if batch:
            yield batch

    # -- reporting -------------------------------------------------------------------

    def take_unreported(self) -> Dict[str, Dict[str, Any]]:
        """Losses not yet written to the audit index, per index. Nothing is cleared; call
        `mark_reported` with the same value once the report is written."""
        with self._lock:
            return {name: dict(buffer.unreported) for name, buffer in self._buffers.items()
                    if buffer.unreported["dropped"] or buffer.unreported["rejected"]}

    def mark_reported(self, index: str, counts: Mapping) -> None:
        buffer = self._buffer(index)
        with self._lock:
            pending = buffer.unreported
            for what in ("dropped", "rejected"):
                pending[what] = max(0, pending[what] - int(counts.get(what) or 0))
            if not pending["dropped"] and not pending["rejected"]:
                pending.pop("oldest", None)
                pending.pop("newest", None)

    def buffered(self, index: Optional[str] = None) -> int:
        with self._lock:
            if index is not None:
                return self._waiting(self._buffers[index]) if index in self._buffers else 0
            return sum(self._waiting(buffer) for buffer in self._buffers.values())

    @staticmethod
    def _waiting(buffer: _Buffer) -> int:
        """Events of the buffer that are not written: the ones in it, and the ones of
        a request the engine cannot tell of that came out of it."""
        held = buffer.unsure
        return len(buffer.items) + (len(held[2]) if held is not None and held[2] is not None
                                    else 0)

    def stats(self) -> Dict[str, Any]:
        """Counters per index and in total.

        accepted: events taken by `add`. written: accepted by the engine (buffered and
        direct). duplicates: skipped because the `_id` was already accepted. dropped: lost
        because the buffer was full. rejected: refused by the engine. failures: engine
        requests that failed. buffered, buffered_bytes: waiting now.
        """
        with self._lock:
            indexes = {}
            for name, buffer in sorted(self._buffers.items()):
                entry = dict(buffer.counters)
                entry.update({
                    "buffered": self._waiting(buffer), "buffered_bytes": buffer.bytes,
                    "failing": buffer.failing, "last_error": buffer.last_error,
                    "last_success": buffer.last_success, "last_failure": buffer.last_failure,
                    "unreported_dropped": buffer.unreported["dropped"],
                    "unreported_rejected": buffer.unreported["rejected"]})
                indexes[name] = entry
        totals = {}  # type: Dict[str, Any]
        for name in ("accepted", "written", "duplicates", "dropped", "rejected", "failures",
                     "buffered", "buffered_bytes"):
            totals[name] = sum(entry[name] for entry in indexes.values())
        totals["failing"] = any(entry["failing"] for entry in indexes.values())
        totals["indexes"] = indexes
        return totals
