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
  say, holds the batch aside: sent again, a batch that was stored after all would be in
  the index twice. It asks again at the start of every later sending. Stored: its events
  count as written. Not stored: they go back to the front of the buffer.
- While a batch is held, nothing else is sent to its index either, for `UNSURE_SECONDS`.
  After that the batch stays held and is still asked about, and newer events are written
  again: one request the engine can never tell of does not stop an index for good. At
  most `HELD_REQUESTS` requests of an index are held; with as many, nothing more is sent
  to it until the engine can tell of one.
- No caller waits for the engine without a limit. The requests of an index are made on a
  thread of their own, one sending at a time. `flush` and `send` wait for one request
  `REQUEST_SECONDS` at most and `FLUSH_SECONDS` in all, over every request and every
  index of the call, and `add`, which runs on a thread that serves a request,
  `INLINE_SECONDS` at most. A request the engine has not answered by then goes on. Its
  events are neither lost nor sent a second time: they are out of the buffer, or with
  the caller of `send`, until it ends. Nothing else is sent to that index and no second
  request is started meanwhile, and a later caller does not wait for it again. A
  sending whose caller's time is up goes on as well, with the same care.
- Events that wait in the store (the audit outbox, `send(..., waiting=...)`) are stored
  once across a restart, a kill and a second process as well. A request for them is
  written down in the store before the engine makes its events part of the index
  (`trailgrep.sysindex.journal`), with what `resolve` takes, and every such sending
  first asks the engine about the requests that are written down, whoever made them.
  The record goes in the transaction that takes the events out of the store.
- Such a caller need not stop at a request the engine cannot tell of. `state` says of
  each event of a `send` that was False whether it is written, held or neither, so
  the caller takes the written ones out of the store, leaves the held ones there and
  sends what waits behind them. It then sends a part of the place at a time, so it
  says where each event waits (`where`) and whether the events of a record still do
  (`present`): a record is not done with because one sending names none of its events.
- The store does not always know what the index has: after a restore of the store,
  after a server that wrote nothing down, after a kill on an engine that names no
  request. A caller that cannot vouch for events says so (`send(..., doubt=...)`), and
  those are looked for in the index by their `_id` before they are sent: what the
  index has is not sent again. The question is one more engine request of the
  sending, made on its thread and waited for within the same limits. While the index
  cannot be asked nothing of the call is sent. An engine that does not show an event
  as soon as it has taken it is asked only when what a sender before could have
  written must be showing.
- What is buffered when the server stops is handed to its owner (`hand_over`), which
  keeps it in the store. From there it is written like the audit outbox: with
  `send(..., waiting=..., scope=...)`, a message at a time, and it leaves the store
  when the engine has it. What is with the engine in a request at the stop stays
  with it.
- An event that reached the index by another way while it waited in the buffer (a
  direct write of the same `_id`) is not sent again: the buffer drops it when its
  turn comes.
- The buffer is bounded by a number of events and a number of bytes. When it is full the
  oldest events are dropped and counted. `take_unreported()` hands those counts to the
  service, which writes them to the `_audit` index, so a loss is never silent.

`stats()` and the log say when a request is not answered and when a batch is held.
"""

import os
import threading
import time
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
#: How many requests the engine cannot tell of are held for one index at most. Each
#: holds one batch, so this bounds the memory they take.
HELD_REQUESTS = 8
#: How often a caller that waits for a sending looks at how long its request is out.
LOOK_SECONDS = 0.02

#: Seconds `flush` and `send` wait for one engine request at most. A request that is
#: not answered by then goes on by itself, and nothing else is sent to its index.
REQUEST_VARIABLE = "TRAILGREP_SYSINDEX_REQUEST_SECONDS"
DEFAULT_REQUEST_SECONDS = 30.0
REQUEST_SECONDS_LEAST, REQUEST_SECONDS_MOST = 1.0, 3600.0
#: Seconds `add` waits at most when the event it took made the buffer large enough to
#: send. The thread that adds is one that serves a request, so this is short. 0: `add`
#: never waits, and a large buffer is sent behind its back.
INLINE_VARIABLE = "TRAILGREP_SYSINDEX_INLINE_SECONDS"
DEFAULT_INLINE_SECONDS = 2.0
#: Seconds nothing else is sent to an index while the engine cannot say what became of
#: one of its requests. After that the request stays held and newer events are written
#: again. 0: newer events never wait.
UNSURE_VARIABLE = "TRAILGREP_SYSINDEX_UNSURE_SECONDS"
DEFAULT_UNSURE_SECONDS = 60.0
UNSURE_SECONDS_MOST = 30 * 86400.0
#: Seconds one `flush` or one `send` waits in all: for every request it makes, one
#: after the other, and for every index. The limit of one request does not bound a
#: sending of many batches to an engine that answers each of them just in time. What
#: is not sent by then goes on being sent, and the caller is told that it waits.
FLUSH_VARIABLE = "TRAILGREP_SYSINDEX_FLUSH_SECONDS"
DEFAULT_FLUSH_SECONDS = 60.0
FLUSH_SECONDS_LEAST, FLUSH_SECONDS_MOST = 1.0, 86400.0


def seconds_setting(variable: str, default: float, least: float, most: float) -> float:
    """A number of seconds from the environment, read once when the program starts:
    from `least` to `most`; the default when the variable is not set or is no number."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else default
    except ValueError:
        found = default
    if found != found:
        found = default
    return max(least, min(found, most))


REQUEST_SECONDS: float = seconds_setting(REQUEST_VARIABLE, DEFAULT_REQUEST_SECONDS,
                                         REQUEST_SECONDS_LEAST, REQUEST_SECONDS_MOST)
INLINE_SECONDS: float = seconds_setting(INLINE_VARIABLE, DEFAULT_INLINE_SECONDS,
                                        0.0, REQUEST_SECONDS_MOST)
UNSURE_SECONDS: float = seconds_setting(UNSURE_VARIABLE, DEFAULT_UNSURE_SECONDS,
                                        0.0, UNSURE_SECONDS_MOST)
FLUSH_SECONDS: float = seconds_setting(FLUSH_VARIABLE, DEFAULT_FLUSH_SECONDS,
                                       FLUSH_SECONDS_LEAST, FLUSH_SECONDS_MOST)

#: When a search shows what an engine has taken, for one that does not show an event
#: as soon as `ingest` returns (it does not say `commits_immediately`): so many of the
#: index's commit timeouts and so many seconds after the event was sent, and never
#: less than the floor. A commit timeout only starts a commit. These are the numbers
#: of the live tail's look-back window (`trailgrep.queryapi.tail`), which were measured.
SHOWN_FACTOR = 3.0
SHOWN_MARGIN_SECONDS = 10.0
SHOWN_FLOOR_SECONDS = 30.0
#: The commit timeout that is taken for an engine that cannot say its own.
SHOWN_COMMIT_SECONDS = 60.0
#: How many `_id`s one question to the index names at most: the size of its answer.
LOOK_IDS = 500

Item = Tuple[Dict[str, Any], int]


class Doubt(object):
    """What the caller of a `send` cannot vouch for: events of the call that may be
    in the index already without this writer or the journal knowing it. They were
    sent by a server that wrote nothing down, or the store they wait in is older
    than the index (it was restored from a backup).

    ids: the `_id`s of those events; None for every event of the call.
    since: a moment of the writer's clock after which nobody else has sent them. An
    engine that shows an event some time after it took it is asked only when that
    time has passed since then; None when the caller knows that it has.
    start, end: whole seconds since 1970, the range `[start, end)` in which the
    `_time` of every one of the events is; None for no bound."""

    __slots__ = ("ids", "since", "start", "end")

    def __init__(self, ids: Optional[Iterable[Any]] = None, since: Optional[float] = None,
                 start: Optional[int] = None, end: Optional[int] = None) -> None:
        self.ids = None if ids is None else frozenset(ids)
        self.since = since
        self.start = start
        self.end = end


class _Held(object):
    """A request the engine could not tell of and still cannot: what `resolve` takes,
    the events of it that are not settled, as they were sent, their buffer items when
    they came out of the buffer (None for `send`, whose caller keeps them), when the
    engine first could not say, and whether newer events have stopped waiting for it
    (`UNSURE_SECONDS`). seq: its record in the journal, when it has one. known,
    refused: how many events of the request were settled before these, and how many
    of those the engine refused; the counts of `pending` start at the first event."""

    __slots__ = ("pending", "events", "items", "since", "passed", "seq", "known", "refused")

    def __init__(self, pending: Dict[str, Any], events: List[Dict[str, Any]],
                 items: Optional[List[Item]], since: float, seq: Optional[int] = None,
                 known: int = 0, refused: int = 0) -> None:
        self.pending = pending
        self.events = events
        self.items = items
        self.since = since
        self.passed = False
        self.seq = seq
        self.known = known
        self.refused = refused


class _Sending(object):
    """One sending of an index: the engine requests of one `flush`, one `send` or one
    large `add`, made on a thread of their own.

    asked: when the engine request that is out now began (`time.monotonic`), None
    between two requests. given_up: a caller stopped waiting for it because the engine
    did not answer a request. left: the caller that started it stopped waiting because
    its own time was up. events: what a `send` handed over, None for the buffer."""

    __slots__ = ("done", "result", "ended", "asked", "given_up", "left", "events", "thread")

    def __init__(self, events: Optional[List[Dict[str, Any]]] = None) -> None:
        self.done = threading.Event()
        self.result = False
        self.ended = False
        self.asked = None  # type: Optional[float]
        self.given_up = False
        self.left = False
        self.events = events
        self.thread = None  # type: Optional[threading.Thread]


class _Buffer(object):
    """The state of one built-in index."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.items = deque()  # type: Deque[Item]
        self.bytes = 0
        self.pending_ids = set()  # type: set
        self.recent = OrderedDict()  # type: OrderedDict
        # Ids a `send` wrote without its caller being told (it had stopped waiting, or
        # was told False for another event of the call). They are kept until the
        # caller sends them again, however many other ids are written meanwhile.
        self.kept = OrderedDict()  # type: OrderedDict
        # The requests the engine could not tell of and still cannot, oldest first,
        # and the ids of their events.
        self.held = []  # type: List[_Held]
        self.held_ids = set()  # type: set
        # Records of the journal whose events this process knows to be stored, and
        # which their caller has not acknowledged in the store yet: number to ids.
        self.claims = {}  # type: Dict[int, List[str]]
        # The sending that runs, or the last one that ran, and how many events of the
        # buffer are with the engine in its request: out of `items`, not written yet.
        self.sending = None  # type: Optional[_Sending]
        self.flying = 0
        self.failing = False
        self.late = False       # the last `flush` or `send` did not end within its time
        # How long after a write a search of this index shows it (`_shown_after`),
        # once the engine has said; and what the log was told about the question to
        # the index: that events wait for that time, that the engine cannot be asked.
        self.shown = None  # type: Optional[float]
        self.biding = False
        self.unasked = False
        self.counters = {"accepted": 0, "written": 0, "duplicates": 0, "dropped": 0,
                         "rejected": 0, "failures": 0, "flushes": 0, "stalls": 0,
                         "timeouts": 0}
        self.unreported = {"dropped": 0, "rejected": 0}  # type: Dict[str, Any]
        self.last_error = None  # type: Optional[str]
        self.last_success = None  # type: Optional[float]
        self.last_failure = None  # type: Optional[float]


class Writer(object):
    """See the module docstring.

    engine: anything with `ingest(name, events) -> {"ingested": n, "rejected": m}`.
    now: a clock returning epoch seconds. log: called with one line when writes start to
    fail and when they recover. request_seconds, inline_seconds, unsure_seconds,
    flush_seconds: the limits of the module docstring, when they are not the ones of
    the environment.
    journal: `trailgrep.sysindex.journal.Journal`, where the requests for events that
    wait in the store are written down; without one they are known in memory only.
    """

    def __init__(self, engine: Any, now: Optional[Callable[[], float]] = None,
                 log: Optional[Callable[[str], None]] = None,
                 flush_events: int = FLUSH_EVENTS, flush_bytes: int = FLUSH_BYTES,
                 batch_events: int = BATCH_EVENTS, batch_bytes: int = BATCH_BYTES,
                 max_events: int = MAX_BUFFER_EVENTS, max_bytes: int = MAX_BUFFER_BYTES,
                 recent_ids: int = RECENT_IDS, request_seconds: Optional[float] = None,
                 inline_seconds: Optional[float] = None,
                 unsure_seconds: Optional[float] = None,
                 held_requests: int = HELD_REQUESTS, journal: Any = None,
                 flush_seconds: Optional[float] = None) -> None:
        self.engine = engine
        self.journal = journal
        self.now = now or time.time
        self.log = log
        self.flush_events = max(1, int(flush_events))
        self.flush_bytes = max(1, int(flush_bytes))
        self.batch_events = max(1, int(batch_events))
        self.batch_bytes = max(1, int(batch_bytes))
        self.max_events = max(1, int(max_events))
        self.max_bytes = max(1, int(max_bytes))
        self.recent_ids = max(0, int(recent_ids))
        self.request_seconds = max(LOOK_SECONDS, float(
            REQUEST_SECONDS if request_seconds is None else request_seconds))
        self.inline_seconds = min(self.request_seconds, max(0.0, float(
            INLINE_SECONDS if inline_seconds is None else inline_seconds)))
        self.unsure_seconds = max(0.0, float(
            UNSURE_SECONDS if unsure_seconds is None else unsure_seconds))
        self.held_requests = max(1, int(held_requests))
        self.flush_seconds = max(LOOK_SECONDS, float(
            FLUSH_SECONDS if flush_seconds is None else flush_seconds))
        self._lock = threading.Lock()
        self._buffers = {}  # type: Dict[str, _Buffer]

    def _buffer(self, index: str) -> _Buffer:
        found = self._buffers.get(index)
        if found is None:
            with self._lock:
                found = self._buffers.setdefault(index, _Buffer(index))
        return found

    def _say(self, line: str) -> None:
        """One line for the log. A log that fails must not stop a write."""
        if self.log is None:
            return
        try:
            self.log(line)
        except Exception:  # noqa: BLE001
            pass

    # -- accepting events ------------------------------------------------------------

    @staticmethod
    def _known(buffer: _Buffer, event_id: Any) -> bool:
        """An event with this id is written, or is with the engine in a request it
        cannot tell of. Lock held."""
        return event_id in buffer.recent or event_id in buffer.kept \
            or event_id in buffer.held_ids

    def seen(self, index: str, event_id: str) -> bool:
        """True when an event with this `_id` is buffered or was written lately."""
        buffer = self._buffer(index)
        with self._lock:
            return event_id in buffer.pending_ids or self._known(buffer, event_id)

    def add(self, index: str, event: Dict[str, Any]) -> bool:
        """Buffer one finished event. Returns False when its `_id` was already accepted.

        Sends the buffer at once when it has grown large, unless the engine is known to
        be failing; then the next `flush` retries. It waits for that sending no longer
        than `inline_seconds`, and not at all when another one is already running.
        """
        buffer = self._buffer(index)
        size = encoded_size(event)
        event_id = event.get("_id")
        with self._lock:
            if event_id is not None:
                if event_id in buffer.pending_ids or self._known(buffer, event_id):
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
            self._run(buffer, lambda: self._send_buffer(buffer),
                      patience=self.inline_seconds, behind=False)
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

    # -- one sending at a time, and no wait without a limit --------------------------

    def _run(self, buffer: _Buffer, work: Callable[[], bool],
             patience: Optional[float] = None, behind: bool = True,
             events: Optional[List[Dict[str, Any]]] = None,
             needed: Optional[Callable[[], bool]] = None,
             counted: bool = False) -> Optional[bool]:
        """Have `work`, a sending of one index, done on a thread of its own, and wait
        for it. Returns what it returned, or None when the wait ended first: the
        sending goes on, and what it sends is neither lost nor sent a second time.

        The wait ends when one engine request has been out for `request_seconds`, and
        after `patience` seconds in all when that is given. One sending of an index
        runs at a time. A caller that finds one waits for it first, within the same
        limits, and then starts its own; with `behind` false it returns True at once
        instead, as another thread is already sending. `needed`, asked with the lock
        held when the index is free: False when there is nothing to send after all.
        `counted`: a wait that `patience` ended is counted and said in the log."""
        until = None if patience is None else time.monotonic() + patience
        while True:
            gone = False
            with self._lock:
                other = buffer.sending
                if other is not None and not other.ended and other.thread is not None \
                        and not other.thread.is_alive():
                    # Its thread is gone and never said so (`_sending` always does).
                    other.ended, gone = True, True
                    other.done.set()
                if other is None or other.ended:
                    if needed is not None and not needed():
                        mine = None
                    else:
                        mine = _Sending(events)
                        buffer.sending = mine
                    free = True
                else:
                    free = False
            if gone:
                self._failed(buffer, "the thread that wrote to the index is gone; "
                                     "what it had not sent is sent by the next one")
            if free:
                break
            if not behind:
                return True
            if not self._wait(buffer, other, until):
                return self._leave(buffer, other, False, counted)
        if mine is None:
            return True
        try:
            thread = threading.Thread(target=self._sending, args=(buffer, mine, work),
                                      name="trailgrep-sysindex-" + buffer.name, daemon=True)
            thread.start()
        except Exception as err:  # noqa: BLE001 - "can't start new thread"
            with self._lock:
                mine.ended = True
            mine.done.set()
            self._failed(buffer, "no thread could be started for the write: %s: %s"
                         % (type(err).__name__, err))
            return False
        mine.thread = thread
        if not self._wait(buffer, mine, until):
            return self._leave(buffer, mine, True, counted)
        if counted:
            buffer.late = False
        return mine.result

    def _leave(self, buffer: _Buffer, sending: _Sending, own: bool,
               counted: bool) -> Optional[bool]:
        """A caller stops waiting for a sending. Returns None, or what the sending
        returned when it is the caller's own and ended at that very moment.

        The caller's own sending is marked as left: whatever it writes from now on,
        its caller was not told, so the ids of a `send` are kept for the repeat. When
        the time of the caller was up, and not the patience with one request, that is
        counted, and the log says so when it begins."""
        with self._lock:
            if own:
                if sending.ended:
                    return sending.result
                sending.left = True
            timed = counted and not sending.given_up
            if timed:
                buffer.counters["timeouts"] += 1
            began, buffer.late = timed and not buffer.late, buffer.late or timed
        if began:
            self._say("sysindex: the %s index was not written within %g seconds; the "
                      "sending goes on, and its events are kept until it ends"
                      % (buffer.name, self.flush_seconds))
        return None

    def _sending(self, buffer: _Buffer, sending: _Sending, work: Callable[[], bool]) -> None:
        """The thread of one sending. It always says that it ended, whatever happened
        to it, so that the next sending can start."""
        result, recovered = False, False
        try:
            result = work() is True
        except BaseException as err:  # noqa: BLE001 - the thread ends here; say so
            self._failed(buffer, "the thread that writes to the index stopped: %s: %s"
                         % (type(err).__name__, err))
        finally:
            with self._lock:
                sending.result = result
                sending.ended = True
                if sending.events is not None:
                    self._told(buffer, sending.events,
                               result and not sending.given_up and not sending.left)
                if sending.given_up and result and buffer.failing and not buffer.held:
                    # A caller had stopped waiting just as the last request ended.
                    buffer.failing, recovered = False, True
            sending.done.set()
            if recovered:
                self._say("sysindex: writes to the %s index work again" % buffer.name)

    def _told(self, buffer: _Buffer, events: List[Dict[str, Any]], told: bool) -> None:
        """A `send` ended. Its caller was told that everything is written: the ids
        need no keeping. It was not: the ids that are written are kept until it
        sends them again, so that the repeat is not written a second time. Lock held."""
        for event in events:
            event_id = event.get("_id")
            if event_id is None:
                continue
            if told:
                buffer.kept.pop(event_id, None)
            elif event_id in buffer.recent or event_id in buffer.kept:
                buffer.kept[event_id] = None
                buffer.kept.move_to_end(event_id)
        while len(buffer.kept) > max(self.recent_ids, self.batch_events):
            buffer.kept.popitem(last=False)

    def _wait(self, buffer: _Buffer, sending: _Sending, until: Optional[float]) -> bool:
        """Wait for a sending to end. True when it did. False when one of its engine
        requests has been out for `request_seconds` (it is then given up, once, for
        every caller), or when `until` came."""
        while True:
            now = time.monotonic()
            asked = sending.asked
            limits = [now + LOOK_SECONDS]
            if asked is not None:
                if now - asked >= self.request_seconds:
                    return not self._give_up(buffer, sending, now - asked)
                limits.append(asked + self.request_seconds)
            if until is not None:
                if now >= until:
                    return sending.ended
                limits.append(until)
            if sending.done.wait(max(0.0, min(limits) - now)):
                return True

    def _give_up(self, buffer: _Buffer, sending: _Sending, out: float) -> bool:
        """A caller stops waiting for a sending whose request the engine does not
        answer. False when it ended meanwhile. The index counts as failing from the
        first caller on, and the log says so once."""
        with self._lock:
            if sending.ended:
                return False
            first, sending.given_up = not sending.given_up, True
            began = False
            if first:
                buffer.counters["stalls"] += 1
                buffer.last_error = (
                    "the engine has not answered a request for %.0f seconds; its events "
                    "are kept, and nothing else is sent to the index until it answers"
                    % out)
                buffer.last_failure = self.now()
                began, buffer.failing = not buffer.failing, True
        if began:
            self._say("sysindex: writes to the %s index are failing and will be retried: %s"
                      % (buffer.name, buffer.last_error))
        return True

    def _engine(self, buffer: _Buffer, call: Callable[..., Any], *args: Any) -> Any:
        """One request to the engine for an index. The sending that makes it notes when
        it began, which is what its callers measure their wait by."""
        sending = buffer.sending
        if sending is not None and not sending.ended:
            sending.asked = time.monotonic()
        try:
            return call(*args)
        finally:
            if sending is not None:
                sending.asked = None

    # -- sending ---------------------------------------------------------------------

    def _take(self, buffer: _Buffer) -> List[Item]:
        """Remove and return the next batch. Lock held.

        An event whose `_id` was written meanwhile, or is in a request the engine
        cannot tell of, came to the index by another way (a direct write of events
        that wait in the store): it is not sent a second time from here."""
        batch = []  # type: List[Item]
        size = taken = 0
        claimed = None  # type: Optional[set]
        while buffer.items and len(batch) < self.batch_events:
            item = buffer.items[0]
            event_id = item[0].get("_id")
            if event_id is not None:
                if claimed is None:
                    claimed = set(one for ids in buffer.claims.values() for one in ids)
                if self._known(buffer, event_id) or event_id in claimed:
                    buffer.items.popleft()
                    taken += item[1]
                    buffer.pending_ids.discard(event_id)
                    buffer.counters["duplicates"] += 1
                    continue
            if batch and size + item[1] > self.batch_bytes:
                break
            batch.append(buffer.items.popleft())
            size += item[1]
        buffer.bytes -= size + taken
        return batch

    def _back(self, buffer: _Buffer, items: List[Item]) -> None:
        """Put items that came out of the buffer back in front of it, in order."""
        with self._lock:
            buffer.flying = 0
            buffer.items.extendleft(reversed(items))
            buffer.bytes += sum(size for _, size in items)
            self._bound(buffer)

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

    def _verdict(self, buffer: _Buffer, pending: Dict[str, Any]) -> Optional[bool]:
        """What the engine says became of a request it could not tell of: True stored,
        False not stored, None when it still cannot say or fails when asked."""
        try:
            verdict = self._engine(buffer, self.engine.resolve, buffer.name, pending)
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
        if began:
            self._say("sysindex: writes to the %s index are failing and will be retried: %s"
                      % (buffer.name, failure))

    def _written(self, buffer: _Buffer, events: List[Dict[str, Any]], rejected: int) -> None:
        """Count events the engine has: stored, or `rejected` of them refused for good."""
        with self._lock:
            recovered = buffer.failing
            buffer.failing = False
            buffer.last_success = self.now()
            buffer.counters["flushes"] += 1
            buffer.counters["written"] += len(events) - rejected
            buffer.flying = max(0, buffer.flying - len(events))
            if rejected:
                buffer.counters["rejected"] += rejected
                self._note_loss(buffer, "rejected", rejected)
            self._remember(buffer, [event.get("_id") for event in events])
        if recovered:
            self._say("sysindex: writes to the %s index work again" % buffer.name)

    def _hold(self, buffer: _Buffer, pending: Dict[str, Any], events: List[Dict[str, Any]],
              items: Optional[List[Item]], seq: Optional[int] = None, known: int = 0,
              refused: int = 0) -> None:
        with self._lock:
            if items is not None:
                buffer.flying = 0
            buffer.held.append(_Held(pending, events, items, self.now(), seq, known, refused))
            buffer.held_ids.update(self._ids(events))

    @staticmethod
    def _ids(events: Iterable[Mapping]) -> List[Any]:
        return [event.get("_id") for event in events if event.get("_id") is not None]

    @staticmethod
    def _prefix(err: BaseException, sent: int) -> Tuple[int, int]:
        """How many events of a failed request, from the first, the engine settled
        before it failed (stored, or refused for good), and how many of those it
        refused: `EngineError.accepted` and `rejected`. None when it does not say."""
        accepted, rejected = getattr(err, "accepted", None), getattr(err, "rejected", None)
        if not isinstance(accepted, int) or isinstance(accepted, bool):
            accepted = 0
        if not isinstance(rejected, int) or isinstance(rejected, bool):
            rejected = 0
        accepted = min(max(accepted, 0), sent)
        return accepted, min(max(rejected, 0), accepted)

    # -- what is written down in the store -------------------------------------------

    def _close(self, buffer: _Buffer, seqs: List[int]) -> None:
        """Remove records of the journal that claim nothing any more. One that cannot
        be removed now is asked about again by the next sending and removed then."""
        try:
            self.journal.close(seqs)
        except Exception:  # noqa: BLE001 - the store is away; see above
            pass

    def _claimed(self, buffer: _Buffer, rows: List[Tuple[int, int, int]],
                 events: List[Dict[str, Any]], stored: int) -> None:
        """A request ended: `stored` of its events, from the first, are settled. The
        records made for it before the engine published (`rows`: number, from, to)
        stand for the events that are stored, until their caller has acknowledged
        them in the store; the others claim nothing and go."""
        void = []
        with self._lock:
            for seq, first, last in rows:
                if first < stored:
                    buffer.claims[seq] = self._ids(events[first:min(last, stored)])
                else:
                    void.append(seq)
        if void:
            self._close(buffer, void)

    @staticmethod
    def _places(where: Optional[Mapping], ids: List[Any]) -> Dict[str, Any]:
        """What a record says about where its events wait in the store, as the
        keyword of `Journal.claim`: their places, when the caller named one for
        every one of them. A record that named some only would be taken for done
        with once those have left the store."""
        if where is None or not ids or any(item not in where for item in ids):
            return {}
        return {"where": [where[item] for item in ids]}

    def _note(self, buffer: _Buffer, events: List[Dict[str, Any]], pending: Dict[str, Any],
              rows: List[Tuple[int, int, int]], known: int, refused: int,
              scope: Optional[str] = None, where: Optional[Mapping] = None) -> Optional[int]:
        """Write a request the engine cannot tell of down in the store, so that a
        process that starts later asks about it too. Returns the number of the record;
        None when it could not be written: the request is then held in memory only."""
        try:
            ids = self._ids(events)
            seq = self.journal.claim(scope or buffer.name, ids, pending,
                                     [row[0] for row in rows], None, known, refused,
                                     **self._places(where, ids))
        except Exception as err:  # noqa: BLE001 - the store is away, or the body too large
            self._say("sysindex: a request of the %s index that the engine cannot tell of "
                      "could not be written down in the store (%s: %s). It is held in "
                      "memory only: a restart before it is settled sends its %d events "
                      "again" % (buffer.name, type(err).__name__, err, len(events)))
            return None
        # It says all that the records made before the engine published said.
        later = [row[0] for row in rows if row[2] > known]
        if later:
            self._close(buffer, later)
        return seq

    def _recall(self, buffer: _Buffer, events: List[Dict[str, Any]],
                scope: Optional[str] = None,
                present: Optional[Callable[[Any], bool]] = None) -> bool:
        """Before events that wait in the store are sent: read what is written down
        about them (`scope`: where they wait; the index when it has one such place),
        by this process or by another. A record whose events have all left the store
        says nothing any more, and goes. The others are held, and asked about before
        anything is sent (`_ask_again`). False when the store cannot be read: nothing
        may be sent without knowing.

        present: asked with a record, it says whether one of its events still waits
        in the store. Without it a record that names none of these events is taken for
        one whose events have left, which is right where every sending holds the whole
        place (a kept message). It is wrong for a caller that sends a part at a time:
        the request the engine cannot tell of, whose events it leaves where they are,
        would be done with at the first part that does not hold them, and its events
        would be sent a second time."""
        try:
            rows = self.journal.rows(scope or buffer.name)
            if present is None:
                ids = set(self._ids(events))
                stale = [row.seq for row in rows if not ids.intersection(row.ids)]
            else:
                stale = [row.seq for row in rows if not present(row)]
        except Exception as err:  # noqa: BLE001
            self._failed(buffer, "what was sent before could not be read from the store: "
                                 "%s: %s" % (type(err).__name__, err))
            return False
        with self._lock:
            for seq in stale:
                buffer.claims.pop(seq, None)
            if stale:
                buffer.held = [item for item in buffer.held if item.seq not in stale]
            known = set(buffer.claims)
            known.update(item.seq for item in buffer.held if item.seq is not None)
            for row in rows:
                if row.seq in known or row.seq in stale:
                    continue
                buffer.held.append(_Held(row.pending, [{"_id": item} for item in row.ids],
                                         None, row.at, row.seq, row.known, row.refused))
            buffer.held_ids = set(event.get("_id") for item in buffer.held
                                  for event in item.events if event.get("_id") is not None)
        if stale:
            self._close(buffer, stale)
        return True

    def settled(self, index: str, events: List[Dict[str, Any]]) -> None:
        """The caller has taken these events out of the store, in a transaction that is
        still open: the records of the journal that name no other events go with them.
        Raises what the store raises; the caller's transaction is then undone, and the
        records are read again by the next sending."""
        buffer = self._buffer(index)
        ids = set(self._ids(events))
        with self._lock:
            done = [seq for seq, named in buffer.claims.items() if ids.issuperset(named)]
            for seq in done:
                del buffer.claims[seq]
            for event_id in ids:
                buffer.kept.pop(event_id, None)
        if done and self.journal is not None:
            self.journal.close(done)

    def _ingest(self, buffer: _Buffer, events: List[Dict[str, Any]],
                items: Optional[List[Item]] = None,
                waiting: Optional[Callable[[], bool]] = None,
                scope: Optional[str] = None,
                where: Optional[Mapping] = None) -> Optional[int]:
        """One engine request. Returns how many of its events, from the first, the
        engine has (stored, or refused for good); they are counted and remembered as
        written. All of them: the request went through. Fewer: it failed, and the rest
        is the caller's to send again. None: the engine does not know what became of
        the request and cannot find out yet. What is not settled of it is then held
        (`buffer.held`, with `items` when its events came out of the buffer) and is
        asked about at the start of every later sending (`_ask_again`).

        waiting: given for events that wait in the store; it says, in the transaction
        that asks, whether they still do. Their request is written down in the journal
        before the engine makes any of them part of the index, when the engine can say
        beforehand what `resolve` will take (`checkpoint_publication`), and in any case
        when it ends without the engine knowing what became of it. where: the place
        of each event in the store, by `_id`, which is written down with the request."""
        durable = waiting is not None and self.journal is not None
        rows = []  # type: List[Tuple[int, int, int]]     # number, from, to

        def before(pending: Dict[str, Any], known: int, refused: int) -> None:
            # The engine is about to make events[known:taken] part of the index. An
            # error here keeps it from doing so: the engine cancels the publication.
            taken, _ = self._counts(pending, len(events))
            ids = self._ids(events[known:taken])
            seq = self.journal.claim(scope or buffer.name, ids, pending,
                                     [row[0] for row in rows], waiting, known, refused,
                                     **self._places(where, ids))
            rows.append((seq, known, taken))

        observe = getattr(self.engine, "checkpoint_publication", None) if durable else None
        try:
            if callable(observe):
                with observe(before):
                    result = self._engine(buffer, self.engine.ingest, buffer.name, events)
            else:
                result = self._engine(buffer, self.engine.ingest, buffer.name, events)
        except Exception as err:  # noqa: BLE001 - any failure keeps the events
            failure = "%s: %s" % (type(err).__name__, err)
            # What the engine settled before it failed is settled whatever follows.
            known, refused = self._prefix(err, len(events))
            pending = getattr(err, "pending", None)
            verdict = False     # type: Optional[bool]
            if getattr(err, "unknown", False) and isinstance(pending, dict) \
                    and callable(getattr(self.engine, "resolve", None)):
                verdict = self._verdict(buffer, pending)
            if verdict:
                taken, rejected = self._counts(pending, len(events))
                if taken > known:
                    known, refused = taken, rejected
            if known:
                self._written(buffer, events[:known], refused)
            if verdict is None:
                seq = self._note(buffer, events[known:], pending, rows, known, refused,
                                 scope, where) if durable else None
                self._claimed(buffer, [row for row in rows if row[2] <= known], events, known)
                self._hold(buffer, pending, events[known:],
                           None if items is None else items[known:], seq, known, refused)
                self._failed(buffer, "the engine cannot say yet whether %d events are "
                                     "stored; they are held and not sent again: %s"
                                     % (len(events) - known, failure))
                return None
            self._claimed(buffer, rows, events, known)
            if known < len(events):
                self._failed(buffer, failure)
            return known
        # The engine has the request. Nothing from here on may send it again.
        rejected = 0
        try:
            if isinstance(result, Mapping):
                rejected = min(max(int(result.get("rejected") or 0), 0), len(events))
        except (TypeError, ValueError):
            rejected = 0
        self._written(buffer, events, rejected)
        self._claimed(buffer, rows, events, len(events))
        return len(events)

    def _ask_again(self, buffer: _Buffer) -> bool:
        """At the start of a sending: ask about every request the engine could not
        tell of. Stored: its events count as written, as far as the engine took them.
        Not stored, or the ones it did not take: back to the front of the buffer, when
        they came from there; a caller of `send` has kept its own.

        Returns whether the index may be sent to. Not while a request is held for less
        than `unsure_seconds`, and not while as many as `held_requests` are held."""
        with self._lock:
            held = list(buffer.held)
        if not held:
            return True
        verdicts = [(item, self._verdict(buffer, item.pending)) for item in held]
        # The newest first, so that what goes back to the buffer is in order again.
        for item, verdict in reversed(verdicts):
            if verdict is not None:
                self._settle(buffer, item, verdict)
        with self._lock:
            left, now = list(buffer.held), self.now()
            waited_for = [item for item in left
                          if now - item.since < self.unsure_seconds]
            passed = [item for item in left if item not in waited_for and not item.passed]
            for item in passed:
                item.passed = True
            full = len(left) >= self.held_requests
        for item in passed:
            self._say("sysindex: the engine could not say for %.0f seconds whether %d "
                      "events of the %s index are stored. They stay held and are asked "
                      "about; newer events are written again"
                      % (max(0.0, now - item.since), len(item.events), buffer.name))
        if waited_for:
            self._failed(buffer, "the engine still cannot say whether %d events are stored"
                         % sum(len(item.events) for item in waited_for))
            return False
        if full:
            self._failed(buffer, "the engine cannot say what became of %d requests; "
                                 "nothing more is sent until it can" % len(left))
            return False
        return True

    def _settle(self, buffer: _Buffer, held: _Held, stored: bool) -> None:
        """The engine could say what became of a held request."""
        settled, refused = 0, 0
        if stored:
            # The counts of `pending` start at the first event of the request.
            taken, rejected = self._counts(held.pending, held.known + len(held.events))
            settled = max(0, taken - held.known)
            refused = min(settled, max(0, rejected - held.refused))
        if settled:
            self._written(buffer, held.events[:settled], refused)
        void = None
        with self._lock:
            if held in buffer.held:
                buffer.held.remove(held)
            buffer.held_ids = set(event.get("_id") for item in buffer.held
                                  for event in item.events if event.get("_id") is not None)
            if held.seq is not None:
                # Its record stands for what is stored, until the caller has taken
                # those events out of the store; a record of nothing goes.
                if settled:
                    buffer.claims[held.seq] = self._ids(held.events[:settled])
                else:
                    void = held.seq
            if held.items is None:
                # The caller of `send` was told False and will send these again.
                self._told(buffer, held.events[:settled], False)
            elif settled < len(held.items):
                rest = held.items[settled:]
                buffer.items.extendleft(reversed(rest))
                buffer.bytes += sum(size for _, size in rest)
                self._bound(buffer)
        if void is not None:
            self._close(buffer, [void])

    def _send_buffer(self, buffer: _Buffer) -> bool:
        """Send the buffer batch by batch. Returns False when a batch failed, and
        while a request is held. It sends what waited when it began: events that are
        added while it runs are the next sending's, so it ends however fast they come."""
        if not self._ask_again(buffer):
            return False
        with self._lock:
            left = len(buffer.items)
        while True:
            with self._lock:
                batch = self._take(buffer) if left > 0 else []
                held = bool(buffer.held)
                buffer.flying = len(batch)
            left -= len(batch)
            if not batch:
                return not held
            try:
                taken = self._ingest(buffer, [event for event, _ in batch], batch)
            except BaseException:
                # Not an answer of the engine: this thread is ending. Nothing says
                # that the engine took the batch, so it goes back to the buffer.
                self._back(buffer, batch)
                raise
            if taken is None:
                return False        # held, not in the buffer
            if taken < len(batch):
                self._back(buffer, batch[taken:])
                return False

    def _has_work(self, buffer: _Buffer) -> bool:
        """Something of the buffer waits to be sent or asked about. Lock held."""
        return bool(buffer.items or buffer.held)

    def flush(self, index: Optional[str] = None) -> bool:
        """Send what is buffered, for one index or for all. Returns True when nothing is
        left waiting because of a failure. It waits for no engine request longer than
        `request_seconds`, and no longer than `flush_seconds` in all, for every index
        together; what is not sent by then is still waiting, so False. The sending of
        every index is started even so, and goes on behind the caller's back."""
        with self._lock:
            buffers = [self._buffers[index]] if index in self._buffers else (
                [] if index is not None else list(self._buffers.values()))
        until = time.monotonic() + self.flush_seconds
        done = True
        for buffer in buffers:
            sent = self._run(buffer, lambda buffer=buffer: self._send_buffer(buffer),
                             patience=max(0.0, until - time.monotonic()), counted=True,
                             needed=lambda buffer=buffer: self._has_work(buffer))
            done = sent is True and done
        return done

    def send(self, index: str, events: List[Dict[str, Any]],
             waiting: Optional[Callable[[], bool]] = None,
             within: Optional[float] = None, scope: Optional[str] = None,
             where: Optional[Mapping] = None,
             present: Optional[Callable[[Any], bool]] = None,
             doubt: Optional[Doubt] = None) -> bool:
        """Write events that are kept safe somewhere else (the store's audit outbox),
        without buffering them. Returns True when every event was written or was a repeat
        of one already written; on False the caller keeps them and tries again later.
        False also when the engine did not answer within `request_seconds`, or the call
        took `flush_seconds` in all (`within` seconds, when that is less): the sending
        goes on, and what it writes is not written again when the caller repeats it.

        waiting: for events that wait in the store. It is asked in a transaction of the
        store and answers whether all of them still wait there. With it the requests
        are written down in the journal, so that the events are stored once across a
        restart, a kill and a second process too; the caller says `settled` in the
        transaction that takes them out of the store.

        scope: a name for the place in the store where these events wait, when an
        index has more than one (the audit outbox is the index itself; a message a
        stopped server left has a scope of its own). The requests of a scope are
        written down apart, so what is known of one place says nothing of another.

        where, present: for a caller that sends a part of the place at a time and
        goes on past events it must leave there (`state`). where: the place of each
        event in the store, by `_id`; it is written down with the request. present:
        asked with a record of the journal (`Claim`) before anything is sent, it says
        whether one of the record's events still waits in the store; a record of
        which none does goes. Without `present` a record that names none of `events`
        goes, which is right only where every `send` holds the whole place.

        doubt: the events of the call that may be in the index already without this
        writer or the journal knowing (`Doubt`). They are looked for in the index
        first, and the ones it has are not sent: they count as written, and `state`
        says so. False, with nothing sent, while the index cannot be asked."""
        buffer = self._buffer(index)
        events = list(events)
        patience = self.flush_seconds if within is None else max(
            0.0, min(float(within), self.flush_seconds))
        return self._run(buffer, lambda: self._send_direct(buffer, events, waiting, scope,
                                                           where, present, doubt),
                         patience=patience, events=events, counted=True) is True

    def unsure(self, index: str, events: List[Dict[str, Any]]) -> bool:
        """The engine cannot say yet whether one of these events is stored: a `send`
        of them was False for that reason, and stays False until it can."""
        buffer = self._buffer(index)
        with self._lock:
            return any(event.get("_id") in buffer.held_ids for event in events
                       if event.get("_id") is not None)

    def asks(self, index: str) -> bool:
        """Whether the index can be asked for events by their `_id` (`Doubt`): the
        engine has a search, and did not refuse the question the last time it was
        put. False says that what was sent in doubt was sent without the question."""
        buffer = self._buffer(index)
        with self._lock:
            return callable(getattr(self.engine, "search", None)) and not buffer.unasked

    def state(self, index: str, events: List[Dict[str, Any]]) -> List[Optional[bool]]:
        """What is known of each of these events, in their order, after a `send` of
        them: True, the engine has it (this writer wrote it, or the engine said so
        when it was asked); None, it is in a request the engine cannot tell of, and is
        held; False, it is not written.

        A caller whose `send` was False reads from this what it may take out of the
        store, and what it leaves there while it sends the events behind: the held
        ones are neither sent again on a guess nor in the way of the rest."""
        buffer = self._buffer(index)
        found = []      # type: List[Optional[bool]]
        with self._lock:
            claimed = set(item for ids in buffer.claims.values() for item in ids)
            for event in events:
                event_id = event.get("_id")
                if event_id is not None and event_id in buffer.held_ids:
                    found.append(None)
                else:
                    found.append(event_id is not None and (
                        event_id in buffer.recent or event_id in buffer.kept
                        or event_id in claimed))
        return found

    def _send_direct(self, buffer: _Buffer, events: List[Dict[str, Any]],
                     waiting: Optional[Callable[[], bool]] = None,
                     scope: Optional[str] = None, where: Optional[Mapping] = None,
                     present: Optional[Callable[[Any], bool]] = None,
                     doubt: Optional[Doubt] = None) -> bool:
        if waiting is not None and self.journal is not None \
                and not self._recall(buffer, events, scope, present):
            return False
        if not self._ask_again(buffer):
            return False
        with self._lock:
            fresh, held = [], False
            claimed = set(item for ids in buffer.claims.values() for item in ids)
            for event in events:
                event_id = event.get("_id")
                if event_id in buffer.recent or event_id in buffer.kept \
                        or event_id in claimed:
                    buffer.counters["duplicates"] += 1
                elif event_id is not None and event_id in buffer.held_ids:
                    held = True     # the engine cannot say yet whether it has it
                else:
                    fresh.append(event)
        if doubt is not None and fresh:
            # What nothing here knows of may be in the index all the same.
            left = self._look(buffer, fresh, doubt)
            if left is None:
                return False
            fresh = left
        for batch in self._batches(fresh):
            if self._ingest(buffer, batch, None, waiting, scope, where) != len(batch):
                return False
        return not held

    # -- asking the index ------------------------------------------------------------

    def _look(self, buffer: _Buffer, events: List[Dict[str, Any]],
              doubt: Doubt) -> Optional[List[Dict[str, Any]]]:
        """Before events are sent that may be in the index already (`Doubt`): ask the
        index for them. Returns the events that are to be sent, in their order; the
        ones the index has count as written and are left out. None when the index
        cannot be asked now: nothing of the call may be sent then.

        An engine that has no search is sent to without the question, and so is one
        that cannot run it (status 400), which the log says once. An index that is not
        there (status 404) holds nothing."""
        search = getattr(self.engine, "search", None)
        asked = [event.get("_id") for event in events if event.get("_id") is not None
                 and (doubt.ids is None or event.get("_id") in doubt.ids)]
        if not asked or not callable(search):
            return events
        wait = self._shown_after(buffer)
        if wait is None:
            return None
        if wait and doubt.since is not None and self.now() - doubt.since < wait:
            with self._lock:
                began, buffer.biding = not buffer.biding, True
            if began:
                self._say("sysindex: %d events of the %s index that waited in the store "
                          "may be in the index already. The engine shows what it has "
                          "taken within %.0f seconds, so they are looked for, and sent "
                          "when they are not there, once that time has passed"
                          % (len(asked), buffer.name, wait))
            return None
        found = set()  # type: set
        for first in range(0, len(asked), LOOK_IDS):
            part = self._in_index(buffer, search, asked[first:first + LOOK_IDS], doubt)
            if part is None:
                return None
            found.update(part)
        with self._lock:
            buffer.biding = False
            if found:
                buffer.counters["duplicates"] += len(found)
                self._remember(buffer, found)
        if not found:
            return events
        self._say("sysindex: %d events of the %s index that waited in the store were in "
                  "the index already; they are not written a second time"
                  % (len(found), buffer.name))
        return [event for event in events if event.get("_id") not in found]

    def _in_index(self, buffer: _Buffer, search: Callable[..., Any], ids: List[Any],
                  doubt: Doubt) -> Optional[set]:
        """Which of these `_id`s the index holds: one search for them all. When the
        answer is as long as it was allowed to be, an event that is there several
        times may have kept another out of it, so the ones not found are asked for
        again, until an answer has room to spare. None when the engine fails."""
        found, missing = set(), list(ids)   # type: set, List[Any]
        while missing:
            body = {"size": len(missing), "query": {"terms": {"_id": missing}}}
            try:
                answer = self._engine(buffer, search, [buffer.name], body, doubt.start,
                                      doubt.end)
                hits = answer["hits"]["hits"]
                seen = set(hit["_source"].get("_id") for hit in hits).intersection(missing)
            except Exception as err:  # noqa: BLE001 - the index did not say
                if getattr(err, "status", None) == 404:
                    # The index is not there, so it holds none of them. Sending is
                    # what makes it, or what fails for the lack of it.
                    return found
                if getattr(err, "status", None) == 400:
                    with self._lock:
                        began, buffer.unasked = not buffer.unasked, True
                    if began:
                        self._say("sysindex: the engine cannot look for events of the %s "
                                  "index by their id (%s: %s). Events that waited in the "
                                  "store are sent without the question; one that a server "
                                  "before this one stored is then in the index twice"
                                  % (buffer.name, type(err).__name__, err))
                    return found
                self._failed(buffer, "the index could not be asked whether it holds %d "
                                     "events that waited in the store, so they are not "
                                     "sent: %s: %s" % (len(missing), type(err).__name__, err))
                return None
            with self._lock:
                buffer.unasked = False
            found.update(seen)
            if not seen or len(hits) < len(missing):
                break
            missing = [item for item in missing if item not in found]
        return found

    def _shown_after(self, buffer: _Buffer) -> Optional[float]:
        """Seconds after a write at which a search of the index shows it: 0 for an
        engine that shows an event as soon as it has taken it. None when the engine
        could not say how long it holds an event back; the log says so."""
        declared = getattr(self.engine, "commits_immediately", None)
        if declared is None:
            # The engine of the tests shows an event at once and does not say so.
            from trailgrep.engine.fake import FakeEngine
            declared = isinstance(self.engine, FakeEngine)
        if declared:
            return 0.0
        if buffer.shown is not None:
            return buffer.shown
        seconds = SHOWN_COMMIT_SECONDS
        read = getattr(self.engine, "commit_timeout", None)
        if callable(read):
            try:
                said = self._engine(buffer, read, buffer.name)
            except Exception as err:  # noqa: BLE001 - asked again by the next sending
                self._failed(buffer, "the engine could not say how long it holds an event "
                                     "of the index back, so events that waited in the "
                                     "store are not sent: %s: %s" % (type(err).__name__, err))
                return None
            if isinstance(said, (int, float)) and not isinstance(said, bool) and said > 0:
                seconds = float(said)
        buffer.shown = max(SHOWN_FLOOR_SECONDS, SHOWN_FACTOR * seconds + SHOWN_MARGIN_SECONDS)
        return buffer.shown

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

    # -- handing over, and taking back -----------------------------------------------

    def hand_over(self) -> Dict[str, Dict[str, Any]]:
        """Take everything that is not written out of the buffers, for a caller that
        keeps it somewhere safe (the service, when the server stops). Per index:
        `events`, oldest first, and `held`, the requests the engine could not tell of
        whose events came out of the buffer, each with what `resolve` takes (`pending`,
        `events`, `known`, `refused`), and `flying`, how many events are with the
        engine in a request at this moment.

        Those stay with it: nobody can say yet what becomes of them. They come back to
        the buffer when the request fails, and are counted by `buffered()` until then."""
        out = {}  # type: Dict[str, Dict[str, Any]]
        with self._lock:
            for name, buffer in self._buffers.items():
                requests = [item for item in buffer.held
                            if item.items is not None and item.seq is None]
                if not buffer.items and not requests and not buffer.flying:
                    continue
                events = [event for event, _ in buffer.items]
                buffer.items.clear()
                buffer.bytes = 0
                buffer.held = [item for item in buffer.held if item not in requests]
                buffer.held_ids = set(event.get("_id") for item in buffer.held
                                      for event in item.events
                                      if event.get("_id") is not None)
                for event in events:
                    buffer.pending_ids.discard(event.get("_id"))
                for item in requests:
                    for event in item.events:
                        buffer.pending_ids.discard(event.get("_id"))
                out[name] = {"events": events, "held": [
                    {"pending": item.pending, "events": item.events, "known": item.known,
                     "refused": item.refused} for item in requests],
                    "flying": buffer.flying}
        return out

    def take_back(self, index: str, events: List[Dict[str, Any]],
                  pending: Optional[Dict[str, Any]] = None, known: int = 0,
                  refused: int = 0, front: bool = True) -> int:
        """Put events that were handed over into the buffer again, without sending
        them: the next flush does. In front of it, or behind what is buffered with
        `front` false. With `pending` they are a request the engine could not tell of:
        they are held, and asked about before anything is sent. Returns how many were
        taken; an event whose `_id` is already buffered or written is not."""
        buffer = self._buffer(index)
        items = []  # type: List[Item]
        with self._lock:
            for event in events:
                event_id = event.get("_id")
                if pending is None and event_id is not None:
                    if event_id in buffer.pending_ids or self._known(buffer, event_id):
                        buffer.counters["duplicates"] += 1
                        continue
                if event_id is not None:
                    buffer.pending_ids.add(event_id)
                items.append((event, encoded_size(event)))
            if not items:
                return 0
            if pending is not None:
                buffer.held.append(_Held(pending, [event for event, _ in items], items,
                                         self.now(), None, known, refused))
                buffer.held_ids.update(self._ids(event for event, _ in items))
            else:
                if front:
                    buffer.items.extendleft(reversed(items))
                else:
                    buffer.items.extend(items)
                buffer.bytes += sum(size for _, size in items)
                self._bound(buffer)
        return len(items)

    def lose(self, index: str, events: List[Dict[str, Any]]) -> None:
        """Count events that were handed over and could not be kept as dropped. The
        loss is reported like any other (`take_unreported`)."""
        buffer = self._buffer(index)
        with self._lock:
            for event in events:
                buffer.counters["dropped"] += 1
                self._note_loss(buffer, "dropped", 1, event.get("_time"))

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
        """Events of the buffer that are not written: the ones in it, the ones that
        are with the engine in a request now, and the ones of the requests the engine
        cannot tell of that came out of it."""
        return len(buffer.items) + buffer.flying + sum(
            len(held.items) for held in buffer.held if held.items is not None)

    def _out(self, buffer: _Buffer) -> Optional[float]:
        """Seconds the engine request of the index that is out now has been out; None
        when none is. Lock held."""
        sending = buffer.sending
        asked = None if sending is None or sending.ended else sending.asked
        return None if asked is None else max(0.0, time.monotonic() - asked)

    def stats(self) -> Dict[str, Any]:
        """Counters per index and in total.

        accepted: events taken by `add`. written: accepted by the engine (buffered and
        direct). duplicates: skipped because the `_id` was already accepted. dropped: lost
        because the buffer was full. rejected: refused by the engine. failures: engine
        requests that failed. buffered, buffered_bytes: waiting now. stalls: times a
        caller stopped waiting for a request the engine did not answer. timeouts: times
        a `flush` or a `send` stopped waiting because it had taken `flush_seconds`.
        waiting_seconds: how long the request that is out now has been out, None when
        none is; stalled: longer than `request_seconds`. held, held_requests: events
        and requests the engine cannot tell of; held_seconds: for how long, the oldest.
        """
        with self._lock:
            indexes = {}
            now = self.now()
            for name, buffer in sorted(self._buffers.items()):
                entry = dict(buffer.counters)
                out = self._out(buffer)
                entry.update({
                    "buffered": self._waiting(buffer), "buffered_bytes": buffer.bytes,
                    "failing": buffer.failing, "last_error": buffer.last_error,
                    "last_success": buffer.last_success, "last_failure": buffer.last_failure,
                    "unreported_dropped": buffer.unreported["dropped"],
                    "unreported_rejected": buffer.unreported["rejected"],
                    "waiting_seconds": out,
                    "stalled": out is not None and out >= self.request_seconds,
                    "held": sum(len(held.events) for held in buffer.held),
                    "held_requests": len(buffer.held),
                    "held_seconds": max(0.0, now - buffer.held[0].since)
                    if buffer.held else None})
                indexes[name] = entry
        totals = {}  # type: Dict[str, Any]
        for name in ("accepted", "written", "duplicates", "dropped", "rejected", "failures",
                     "buffered", "buffered_bytes", "stalls", "timeouts", "held",
                     "held_requests"):
            totals[name] = sum(entry[name] for entry in indexes.values())
        totals["failing"] = any(entry["failing"] for entry in indexes.values())
        totals["stalled"] = any(entry["stalled"] for entry in indexes.values())
        totals["indexes"] = indexes
        return totals
