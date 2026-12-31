"""Find objects that have not been ingested, process them and send them to the engine.

Events of many small objects travel in one engine request; a large object fills several
requests of its own. Delivery rules:

- An object is recorded `done` only after the engine accepted the request that holds its
  last event. It is never read again.
- When the engine (or the `on_event` hook) fails, every object with events that were not
  accepted is recorded `partial` with the number of its events the engine did accept,
  and the run stops with RunAborted. The next run resumes after those events. Events of
  the request that was not accepted pass through `on_event` a second time then.
- An engine that fails after it took a part of a request can say how much of it is
  settled (`accepted` on the error it raises, see `engine.EngineError`). Those events
  are counted as accepted, each on the object it came from, and the next run resumes
  after them: they are not sent twice.
- An engine that fails without knowing whether the events of the request are stored
  (`unknown` on its error) is asked what became of them before anything is sent again
  (`resolve`, for up to `TRAILGREP_INGEST_RESOLVE_SECONDS`). When it says they are
  stored, they are counted as accepted and the run goes on; when it says they are
  not, they are sent again. The request token is checkpointed before it is polled.
  A later run checks the same token before reading each affected object and stops
  if the engine still cannot confirm the outcome.
- The answer of the engine has to account for every event of the request: `ingested`
  and `rejected` add up to the number that was sent. An answer that does not (an
  empty one, a short one, one that counts more than was sent) is a failed request,
  and is handled as one: nothing is recorded `done` on the word of such an answer.
- When the object itself cannot be read to its end, the events before the damage are
  sent, the object is recorded `failed`, and later runs retry it up to `max_attempts`
  times, again skipping what was already sent.
- A read can also fail because of the store and not of the object: it could not be
  opened, or its bytes stopped coming (`ObjectResult.store_failed`). Such a failure
  is counted like the other, unless the caller asks for it not to be
  (`retry_store_failures`): then it uses up none of the attempts, the object stays
  one that is still to be read, and the caller decides when it is read again. A
  store that was away must not leave objects behind that nobody reads any more.
- With chunk receipts, the runner checkpoints the per-file offsets and the
  receipt before the engine publishes each segment. With persistent file state
  a new process can verify that receipt after a crash. Without such checkpoints,
  a process killed after acceptance but before saving its progress can send those
  events twice. The copies share an `_id`.
- An object is read as the one the listing, or the announcement, described
  (`pipeline.process_object`). When it was replaced or written to since, nothing is
  recorded for it and the run goes on: under that etag the object does not exist any
  more, and the next listing shows it as what it is then. Events of the content that
  took its place are not sent. Events of the listed object that were read before the
  change was seen (a file that is written to while it is read, a body that breaks
  off) are taken out of the request they wait in; those an earlier request has
  carried stay in the index, and are stored again when the object is read from its
  start as what it is then.
- A store that cannot hold a read to the listing (see `objstore.open_listed`) is asked
  for the object again after it was read. There the change is seen only then, and
  the events an earlier request has carried may be those of the other content.
- What is recorded about a rule's objects is true of one index. A caller that knows
  what the engine says the index is (`Engine.index_uid`) says so with
  `IngestRunner.bind`. When the index was deleted and created again since, the
  records on file do not count for it and every object is read again: an object
  recorded `done` for the index that is gone would otherwise be left out of the new
  one for good. An index that is a copy of the one the records were written for,
  made and compared by `engine.move` (`Engine.index_origins`), starts with those
  records as they were when it was copied, and has its own from then on: nothing
  the copy holds is sent to it again, and nothing that only one of the two holds is
  taken to be in the other.
- A caller whose runs can overlap (two commands for the same files) asks for claims
  (`IngestRunner.claim_files`): an object is claimed in the state before it is read,
  and a run that finds it claimed leaves it alone. A run renews its claims for as
  long as it works. It looks at them before every request and writes a record or a
  checkpoint only while the object is its own, so a run that lost a claim (its
  process was stopped for longer than a claim may get old) sends nothing more.
  With an engine that gives receipts, a request that was on its way then is
  settled by the run that took the object over (`_resume`): it is stored once.
  A run whose claims could not be renewed for as long as a claim may get old (its
  state cannot be written) stops the same way, and says what the renewal failed
  with; with worker processes it does not wait for them.
- What the state raises when it cannot write ends the run with that error: the
  outcome of an object (`put`; with claims `save_claimed`, which writes the record
  and gives the claim back in one step), the position of a request (`checkpoint`),
  a claim, the look at the claims. The outcome of an object always goes through the
  state's `put`, never through `checkpoint`: a state of the caller's own keeps the
  two apart.
- A backfill with worker processes ends when its workers were told to, also when one
  of them does not: a worker that has not ended `WORKER_EXIT_SECONDS` after it was
  asked to is terminated, and one that is still there
  `TRAILGREP_INGEST_WORKER_KILL_SECONDS` after that (it is stopped, or deaf to the
  signal) is killed, waited for as long again, and named in the log. The objects such
  a worker had not answered for are not recorded, so the next run reads them.
"""

from __future__ import annotations

import itertools
import logging
import multiprocessing
import os
import queue
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple, Union

from trailgrep.objstore import ObjectInfo, ObjectStore

from .pipeline import (
    CompiledRule,
    IndexRule,
    ObjectError,
    ObjectReplaced,
    ObjectStats,
    Reject,
    compile_rule,
    process_object,
)
from .state import DONE, FAILED, PARTIAL, FileRecord, FileState, MemoryFileState, SqliteFileState

log = logging.getLogger("trailgrep.ingest.runner")

# The status of an ObjectResult only, never of a record: the object changed after it
# was listed, and nothing is written down for it.
CHANGED = "changed"
# A request is sent once it holds this many events, or once this many bytes of input
# were read for it. Events grow on the way (`ecs`, `_all`, the reserved fields) and a
# parser reads up to one chunk ahead; measured on CloudTrail, 2 MiB of input makes a
# payload of 4 to 6 MB, inside the engine's 8 MB limit. Should a batch come out larger,
# the engine client splits it into several requests.
BATCH_EVENTS = 2000
BATCH_BYTES = 2 * 1024 * 1024
MAX_ATTEMPTS = 3
# The most objects a backfill hands to a worker as one unit.
CHUNK_OBJECTS = 1000
# How long `watch` lets events wait for a request to fill up.
FLUSH_SECONDS = 5.0
# How often the backfill checks that its workers are alive while it waits for a result.
WORKER_POLL_SECONDS = 1.0
# How long the workers get to finish their current object when a backfill ends.
WORKER_EXIT_SECONDS = 30.0
#: How long a worker that was terminated gets to end before it is killed, and how
#: long a killed one is waited for (`_Workers.__exit__`): seconds, 0.1 to 600.
WORKER_KILL_VARIABLE = "TRAILGREP_INGEST_WORKER_KILL_SECONDS"
DEFAULT_WORKER_KILL_SECONDS = 5.0
WORKER_KILL_LEAST, WORKER_KILL_MOST = 0.1, 600.0


def _worker_kill_seconds() -> float:
    """`TRAILGREP_INGEST_WORKER_KILL_SECONDS`, read once when the program starts: the
    default when it is not set or is no number, and never outside its range."""
    text = os.environ.get(WORKER_KILL_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_WORKER_KILL_SECONDS
    except ValueError:
        found = DEFAULT_WORKER_KILL_SECONDS
    if found != found:  # "nan"
        found = DEFAULT_WORKER_KILL_SECONDS
    return max(WORKER_KILL_LEAST, min(found, WORKER_KILL_MOST))


WORKER_KILL_SECONDS: float = _worker_kill_seconds()

#: How long an engine that does not know what became of a request is asked again
#: before the run stops (`_Batcher._resolved`): seconds, 0 to 86,400.
RESOLVE_VARIABLE = "TRAILGREP_INGEST_RESOLVE_SECONDS"
DEFAULT_RESOLVE_SECONDS = 300.0
#: The first pause between two such questions, and the longest.
_RESOLVE_PAUSE = 0.2
_RESOLVE_LONGEST = 5.0


def _resolve_seconds() -> float:
    """`TRAILGREP_INGEST_RESOLVE_SECONDS`, read once when the program starts; the
    default when it is not set or is no number."""
    text = os.environ.get(RESOLVE_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_RESOLVE_SECONDS
    except ValueError:
        found = DEFAULT_RESOLVE_SECONDS
    if found != found:
        found = DEFAULT_RESOLVE_SECONDS
    return max(0.0, min(found, 86400.0))


RESOLVE_SECONDS: float = _resolve_seconds()

#: The key (and the empty etag) of the record that says which index the file records
#: of a rule are true of (`IngestRunner.bind`). No object has an empty key, so no
#: listing and no notification leads to it.
BINDING_KEY = ""
#: The rule id of the records that say what an index is a copy of, for an engine that
#: has no place to keep it (`note_origins`). Each has the index as its key. No rule
#: has an empty id.
ORIGINS_RULE = ""

OnEvent = Callable[[Dict[str, Any]], Any]


def note_origins(state: FileState, index_uid: str, origins: List[Dict[str, Any]]) -> None:
    """Keep in the state what the index `index_uid` is a copy of (`Engine.index_origins`),
    for an engine that could not be told: `trailgrep engine move` does, and
    `noted_origins` gives it back to the ingest command that works on that state."""
    state.put(FileRecord(rule_id=ORIGINS_RULE, key=str(index_uid), etag="", status=DONE,
                         pending={"origins": list(origins)}))


def noted_origins(state: FileState, index_uid: Optional[str]) -> List[Dict[str, Any]]:
    """What `note_origins` kept for the index; empty when it kept nothing."""
    found = state.get(ORIGINS_RULE, str(index_uid), "") if index_uid is not None else None
    kept = found.pending.get("origins") if found is not None \
        and isinstance(found.pending, dict) else None
    return list(kept) if isinstance(kept, list) else []


class RunAborted(RuntimeError):
    """A run stopped because the engine or the `on_event` hook failed.

    `totals` holds what was done before the stop. Nothing is lost: the next run resumes.
    """

    def __init__(self, message: str, totals: Optional["Totals"] = None):
        RuntimeError.__init__(self, message)
        self.totals = totals


class _HookFailed(Exception):
    """Carries an exception raised by `on_event` out of the event loop."""


class _WorkerDied(Exception):
    """A backfill worker process ended without being asked to."""


class ClaimLost(RuntimeError):
    """An object this run had claimed is not its own any more: the claim was not
    renewed in time (the process was stopped as a whole, or could not write to the
    state), and another run took the object over. This run sends nothing more."""


#: What `IngestRunner._todo` answers for an object that another run holds.
_HELD = -1


def claimer_text(owner: Any) -> str:
    """How a sentence names the owner of a claim (`IngestRunner.claimer`):
    `process 4711 on host`. Any other text is given as it is."""
    parts = str(owner).rsplit(":", 2)
    return "process %s on %s" % (parts[1], parts[0]) if len(parts) == 3 else str(owner)


@dataclass
class Totals:
    """What one run did.

    objects: objects read to the end. failed: objects that could not be.
    events: events sent to the engine. raw_bytes: bytes read, after decompression.
    changed: objects that were left out because they were replaced or written to
        after they were listed; the next listing shows them as what they are then.
    """

    objects: int = 0
    events: int = 0
    raw_bytes: int = 0
    seconds: float = 0.0
    failed: int = 0
    bad_records: int = 0
    rejected: int = 0
    changed: int = 0


@dataclass
class ObjectResult:
    """The outcome of sending one object to the engine.

    events counts every event sent so far, including earlier attempts; new_events counts
    only this call. Every field is a plain value, so a result can be sent from a worker
    process.

    status is that of the record that is written (`done`, `partial`, `failed`), or
    CHANGED: the object was replaced or written to after it was listed, and no record
    is written.
    """

    key: str
    etag: str
    status: str = DONE
    events: int = 0
    new_events: int = 0
    raw_bytes: int = 0
    bad_records: int = 0
    rejected: int = 0
    error: Optional[str] = None
    cause: Optional[BaseException] = field(default=None, repr=False, compare=False)
    # How many times reading the object has failed, this outcome included. Set when the
    # outcome is recorded.
    attempts: int = field(default=0, compare=False)
    # With the status `failed`: it was the store that failed, or the way to it, and
    # not what the object holds (`pipeline.ObjectError.store`).
    store_failed: bool = field(default=False, compare=False)
    # With `max_rejects`: the first records the format reader refused (see
    # `pipeline.Reject`), and how many more it refused, by reason. An object that is
    # read again reports the same ones again.
    rejects: List[Reject] = field(default_factory=list, repr=False, compare=False)
    more_rejects: Dict[str, int] = field(default_factory=dict, repr=False, compare=False)
    # Of the events this call read (`checked`; the ones an earlier attempt sent are not
    # among them): how many got a fallback time, how many of a normalizing source type
    # came out without `ecs`, how many still carry their JSON document as text. And for
    # each kind that was counted a few field names of the newest such event, never a
    # value (`pipeline.ObjectStats.examples`).
    checked: int = field(default=0, compare=False)
    time_fallbacks: int = field(default=0, compare=False)
    empty_ecs: int = field(default=0, compare=False)
    wrapped_json: int = field(default=0, compare=False)
    examples: Dict[str, List[str]] = field(default_factory=dict, repr=False, compare=False)
    # Only needed when the engine gave a receipt but could not confirm publication.
    pending: Optional[Dict[str, Any]] = field(default=None, repr=False, compare=False)
    checkpointed_rejected: int = field(default=0, repr=False, compare=False)


class _SendFailed(Exception):
    """Carries an exception raised by the engine out of the event loop."""


def _whole(value: Any) -> Optional[int]:
    """A count as an engine gives it: a whole number of 0 or more, else None."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _settled_before(err: BaseException, sent: int) -> Optional[Tuple[int, int]]:
    """What an engine that raised says it had settled of the `sent` events of the
    call: `(events from the first on, how many of those it rejected for good)`. None
    when the error does not say, or says what cannot be: nothing is then taken to be
    settled, and the events are sent again."""
    accepted = _whole(getattr(err, "accepted", None))
    if accepted is None or accepted > sent:
        return None
    rejected = _whole(getattr(err, "rejected", None)) or 0
    return accepted, min(rejected, accepted)


def _receipt(reply: Dict[str, Any], sent: int) -> Tuple[Optional[str], int]:
    """Check the answer of an engine against the number of events it was given:
    `(what is wrong with it or None, the events it rejected)`."""
    ingested = _whole(reply.get("ingested") or 0)
    rejected = _whole(reply.get("rejected") or 0)
    if ingested is None or rejected is None:
        return ("the engine answered %d events with counts that cannot be read "
                "(ingested %r, rejected %r)"
                % (sent, reply.get("ingested"), reply.get("rejected"))), 0
    if ingested + rejected != sent:
        return ("the engine was given %d events and its answer accounts for %d "
                "(ingested %d, rejected %d): the request is taken as failed and its "
                "events are sent again" % (sent, ingested + rejected, ingested, rejected)), 0
    return None, rejected


class EngineAnswerError(RuntimeError):
    """The answer of the engine to a request does not account for every event of it
    (`_receipt`). The request is handled as one the engine failed.

    It is an error of this module, not `engine.EngineError`: the engine is handed to
    the runner, which does not import it."""


class _Waiting(object):
    """An object the engine has not accepted all events of yet."""

    __slots__ = ("result", "count", "finished")

    def __init__(self, result: ObjectResult):
        self.result = result
        self.count = 0          # its events in the request being collected
        self.finished = False   # it was read to its end, or to the damage


class _Batcher(object):
    """Collects the events of one rule's objects into engine requests.

    `add` reads an object. Its events join the request being collected, which is sent
    once it holds `batch_events` events or once `batch_bytes` bytes of input were read
    for it. So many small objects share one request, and a large object is sent as a
    stream of requests while it is read. The byte limit is there to keep a request
    within one engine payload, and it bounds the memory in use.

    `settle` is called with an object's ObjectResult as soon as nothing of the object is
    waiting any more: after the engine accepted the request that holds its last event,
    never before.

    When the engine or the `on_event` hook fails, every object that still has events
    waiting is settled as `partial` with the number of events the engine did accept,
    `stopped` is set to the first of them, and the batcher takes no more objects.

    An object that changed after it was listed is settled as CHANGED at once, and its
    events that wait for a request are taken out of it (`_leave`). The batcher goes on.

    The engine reports rejected events per request, not per event. When a request holds
    several objects they are counted on the object with the most events in it, and what
    is more than that object has in the request on the next largest: a guess, which
    never says of an object that more of its events were rejected than it sent. The
    total of a run is exact; which object the rejected events came from is not known.
    """

    def __init__(self, store: ObjectStore, engine: Any, rule: Union[IndexRule, CompiledRule],
                 settle: Callable[[ObjectResult], Any], on_event: Optional[OnEvent] = None,
                 batch_events: int = BATCH_EVENTS, batch_bytes: int = BATCH_BYTES,
                 now: Any = None, max_rejects: int = 0):
        self.store = store
        self.engine = engine
        self.plan = compile_rule(rule)
        self.settle = settle
        self.on_event = on_event
        self.now = now   # see `IngestRunner`: the ingest time, or what gives it
        self.max_rejects = max_rejects   # see `IngestRunner`
        self.batch_events = batch_events
        self.batch_bytes = batch_bytes
        self.stopped: Optional[ObjectResult] = None
        #: Called after each request the engine accepted, when the objects it
        #: completed are settled, with `(key, etag, events sent so far)` of every
        #: object that is still being read: where a later attempt can go on when this
        #: process dies before the object is settled.
        self.on_progress: Optional[Callable[[List[Tuple[str, str, int]]], Any]] = None
        #: How long an engine that does not know what became of a request is asked.
        self.resolve_seconds = RESOLVE_SECONDS
        self.on_uncertain: Optional[Callable[[List[ObjectResult]], None]] = None
        #: Called just before each request, with the results of the objects that
        #: have events in it: the last moment to find that they must not be sent
        #: (`IngestRunner._hold`). A ClaimLost it raises stops the batcher like a
        #: request the engine failed, before anything is sent.
        self.before_send: Optional[Callable[[List[ObjectResult]], None]] = None
        self._events: List[Dict[str, Any]] = []
        self._waiting: List[_Waiting] = []
        self._raw = 0  # input bytes read since the last request

    def __len__(self) -> int:
        """Number of events waiting for the next request."""
        return len(self._events)

    def add(self, info: ObjectInfo, skip: int = 0) -> bool:
        """Read one object, sending requests as they fill up.

        skip: number of leading events an earlier attempt already delivered.
        Returns False once the batcher has stopped; see `stopped`. Never raises for a
        bad object or a failing engine; the settled results say what happened.
        """
        if self.stopped is not None:
            return False
        entry = _Waiting(ObjectResult(key=info.key, etag=info.etag, events=skip))
        self._waiting.append(entry)
        try:
            self._read(info, skip, entry)
            entry.finished = True
            if entry.result.status == CHANGED:
                self._leave(entry)
            elif not entry.count:
                self._waiting.pop()
                self.settle(entry.result)
            elif len(self._events) >= self.batch_events or self._raw >= self.batch_bytes:
                self._send()
        except _HookFailed as failed:
            cause = failed.args[0]
            try:
                self._send()  # the events the hook has already seen
            except _SendFailed:
                pass
            self._stop(cause, "on_event failed: %s: %s" % (type(cause).__name__, cause))
        except _SendFailed as failed:
            self._stop(failed.args[0])
        return self.stopped is None

    def _leave(self, entry: _Waiting) -> None:
        """The object that was just read changed after it was listed: take its events
        out of the request being collected and settle it as CHANGED. It was read last,
        so its events are the last ones waiting. `on_event` has seen them, and sees
        them again when the object is read as what it is then."""
        if entry.count:
            del self._events[len(self._events) - entry.count:]
            entry.count = 0
        self._waiting.remove(entry)
        self.settle(entry.result)

    def flush(self) -> bool:
        """Send the events that are waiting. Returns False once the batcher has stopped."""
        if self.stopped is None:
            try:
                self._send()
            except _SendFailed as failed:
                self._stop(failed.args[0])
        return self.stopped is None

    def _read(self, info: ObjectInfo, skip: int, entry: _Waiting) -> None:
        """Move the events of one object into the request, sending it whenever it is full."""
        result = entry.result
        on_event = self.on_event
        events = self._events
        stats = ObjectStats(self.max_rejects, self.plan.text_mask)
        counted = 0  # bytes of this object already added to `_raw`
        position = 0
        before = (0, 0, 0, 0)  # `stats.quality()` after the events an earlier call sent
        try:
            now = self.now() if callable(self.now) else self.now
            for event in process_object(self.store, info, self.plan, now=now, stats=stats):
                position += 1
                if position <= skip:
                    counted = stats.raw_bytes
                    before = stats.quality()
                    continue
                if on_event is not None:
                    try:
                        on_event(event)
                    except Exception as err:
                        raise _HookFailed(err)
                events.append(event)
                entry.count += 1
                if stats.raw_bytes != counted:
                    self._raw += stats.raw_bytes - counted
                    counted = stats.raw_bytes
                if len(events) >= self.batch_events or self._raw >= self.batch_bytes:
                    self._send()
        except ObjectReplaced as err:
            result.status = CHANGED
            result.error = str(err)
        except ObjectError as err:
            result.status = FAILED
            result.error = str(err)
            result.store_failed = bool(getattr(err, "store", False))
        finally:
            self._raw += stats.raw_bytes - counted
            result.raw_bytes = stats.raw_bytes
            result.bad_records = stats.bad_records
            result.rejects = stats.rejects
            result.more_rejects = stats.more_rejects
            if result.error is None:
                result.error = stats.error
            after = stats.quality()
            result.checked = max(0, after[0] - before[0])
            result.time_fallbacks = max(0, after[1] - before[1])
            result.empty_ecs = max(0, after[2] - before[2])
            result.wrapped_json = max(0, after[3] - before[3])
            result.examples = stats.examples()

    def _send(self) -> None:
        """Send the waiting events in one engine call; settle the objects it completes.

        Raises _SendFailed when the engine raises, and when its answer does not
        account for every event of the call. What the engine says it settled before
        it failed is counted first (`_advance`)."""
        self._raw = 0
        if not self._events:
            return
        sent = len(self._events)
        if self.before_send is not None:
            try:
                self.before_send([entry.result for entry in self._waiting if entry.count])
            except ClaimLost as lost:
                raise _SendFailed(lost)
        try:
            observe = getattr(self.engine, "checkpoint_publication", None)
            if self.on_uncertain is not None and callable(observe):
                with observe(self._before_publish):
                    reply = self.engine.ingest(self.plan.rule.index, self._events)
            else:
                reply = self.engine.ingest(self.plan.rule.index, self._events)
        except Exception as err:
            known, rejected = _settled_before(err, sent) or (0, 0)
            if known:
                self._advance(known, rejected, failed=True)
            resolved = self._resolved(err, sent, known, rejected)
            if resolved is None:
                raise _SendFailed(err)
            self._advance(resolved[0] - known, resolved[1] - rejected,
                          failed=resolved[0] < sent)
            if resolved[0] < sent:
                raise _SendFailed(err)
        else:
            rejected = 0
            if isinstance(reply, dict):  # an engine that answers nothing is taken at its word
                problem, rejected = _receipt(reply, sent)
                if problem is not None:
                    raise _SendFailed(EngineAnswerError(problem))
            self._advance(sent, rejected)
        if self.on_progress is not None:
            self.on_progress([(entry.result.key, entry.result.etag, entry.result.events)
                              for entry in self._waiting])

    def _before_publish(self, pending: Dict[str, Any], known: int, rejected: int) -> None:
        """Save both possible resume offsets before the segment becomes visible.

        The ordinary file record or progress write replaces this checkpoint. If
        the process dies first, the next runner asks about this specific receipt.
        A request can span several files or several segments. Earlier segments of
        this call are already settled, only the last one is in doubt.
        """
        assert self.on_uncertain is not None
        left = pending["accepted"] - known
        extra = pending["rejected"] - rejected
        affected = []
        originals = []
        for entry in self._waiting:
            previous = min(known, entry.count)
            known -= previous
            take = min(left, entry.count - previous)
            left -= take
            if previous or take:
                result = entry.result
                before = result.events + previous
                token = None
                if take:
                    token = {"request": pending, "end": before + take,
                             "rejected": min(take, extra)}
                    extra -= min(take, extra)
                originals.append(result)
                affected.append(replace(result, events=before, pending=token,
                                        rejected=result.rejected + min(previous, rejected)))
                rejected -= min(previous, rejected)
            if not left:
                break
        if left or known or not affected:
            raise ValueError("engine publication exceeds the current request")
        self.on_uncertain(affected)
        # The checkpoint used copies so it could expose the provisional offsets.
        # Keep the rejection accounting in sync with the next progress update.
        for original, saved in zip(originals, affected):
            original.checkpointed_rejected = saved.checkpointed_rejected

    def _resolved(self, err: BaseException, sent: int, known: int,
                  rejected: int) -> Optional[Tuple[int, int]]:
        """Checkpoint an uncertain prefix, then ask whether it was stored.

        A request can contain the end of one file and the start of another. The
        checkpoint stores each file's own resume position for both outcomes. It
        remains valid if the next run changes batch sizes or reads files in a
        different order. Engines without publication callbacks need this write
        only when the outcome is uncertain.
        """
        pending = getattr(err, "pending", None)
        resolve = getattr(self.engine, "resolve", None)
        if not getattr(err, "unknown", False) or not isinstance(pending, dict) \
                or not callable(resolve):
            return None
        accepted = _whole(pending.get("accepted"))
        refused = _whole(pending.get("rejected", 0))
        if accepted is None or not known <= accepted <= sent or refused is None \
                or not rejected <= refused <= rejected + accepted - known:
            return None
        remaining, extra = accepted - known, refused - rejected
        affected: List[ObjectResult] = []
        shares = []
        for entry in self._waiting:
            take = min(entry.count, remaining)
            if take:
                remaining -= take
                affected.append(entry.result)
                shares.append((entry.result, take))
        for result, take in sorted(shares, key=lambda item: -item[1]):
            result.pending = {"request": pending, "end": result.events + take,
                              "rejected": min(take, extra)}
            extra -= min(take, extra)
        if affected and self.on_uncertain is not None:
            try:
                self.on_uncertain(affected)
            except ClaimLost as lost:  # not this run's objects any more: it stops
                raise _SendFailed(lost)
        until, pause = time.monotonic() + self.resolve_seconds, 0.0
        while True:
            if pause:
                time.sleep(pause)
            try:
                verdict = resolve(self.plan.rule.index, pending)
            except Exception:  # noqa: BLE001 - keep the checkpoint on stop or store failure
                return None
            if verdict is True or verdict is False:
                for result in affected:
                    result.pending = None
                return (accepted, refused) if verdict else None
            left = until - time.monotonic()
            if left <= 0:
                log.warning("ingest into %s: the engine could not confirm a request in "
                            "%g seconds. Check its outcome before retrying the events.",
                            self.plan.rule.index, self.resolve_seconds)
                return None
            pause = min(max(pause * 2, _RESOLVE_PAUSE), _RESOLVE_LONGEST, left)

    def _advance(self, count: int, rejected: int = 0, failed: bool = False) -> None:
        """The engine has settled the first `count` events of the request: count them
        on the objects they were read from, which wait in that order, and settle the
        objects that have nothing left to send. `rejected` of them it rejected for good.

        failed: the call failed after it took those events. When every object of the
        request could be settled, the last one stays waiting all the same, so that
        `_stop` has an object to record the failure with: the next run finds nothing
        of it left to send and records it as done.
        """
        del self._events[:count]
        waiting, self._waiting = self._waiting, []
        shares: List[Tuple[_Waiting, int]] = []
        left = count
        for entry in waiting:
            taken = min(entry.count, left)
            left -= taken
            entry.count -= taken
            entry.result.events += taken
            entry.result.new_events += taken
            if taken:
                shares.append((entry, taken))
        # The largest share first; of equal ones the object that was read first.
        for entry, taken in sorted(shares, key=lambda share: -share[1]):
            if rejected <= 0:
                break
            entry.result.rejected += min(taken, rejected)
            rejected -= taken
        for position, entry in enumerate(waiting):
            complete = entry.finished and not entry.count
            if complete and failed and not self._waiting and position == len(waiting) - 1:
                complete = False
            if complete:
                self.settle(entry.result)
            else:
                self._waiting.append(entry)

    def _stop(self, cause: BaseException, message: Optional[str] = None) -> None:
        """Settle every object that still has events waiting as `partial`; take no more."""
        if message is None:
            message = "%s: %s" % (type(cause).__name__, cause)
        waiting, self._waiting = self._waiting, []
        del self._events[:]
        self._raw = 0
        for entry in waiting:
            result = entry.result
            result.status = PARTIAL
            result.error = message
            result.cause = cause
            if self.stopped is None:
                self.stopped = result
            self.settle(result)


def ingest_object(store: ObjectStore, engine: Any, rule: Union[IndexRule, CompiledRule],
                  info: ObjectInfo, on_event: Optional[OnEvent] = None, skip: int = 0,
                  batch_events: int = BATCH_EVENTS,
                  batch_bytes: int = BATCH_BYTES, now: Any = None,
                  max_rejects: int = 0) -> ObjectResult:
    """Process one object on its own and send its events to the engine in batches.

    now: the ingest time of its events, or a callable that gives it; see `IngestRunner`.
    max_rejects: keep this many refused records on the result; see `IngestRunner`.

    on_event: called with each event just before it is queued for the engine.
    skip: number of leading events an earlier attempt already sent.
    batch_events, batch_bytes: a batch is sent once it holds this many events, or once
        this many bytes of the object were read since the last batch.
    Never raises for a bad object or a failing engine; the result says what happened.
    Its status is CHANGED when the object is not the one `info` describes any more:
    nothing is to be recorded for it then.
    """
    settled: List[ObjectResult] = []
    batcher = _Batcher(store, engine, rule, settled.append, on_event, batch_events, batch_bytes,
                       now, max_rejects)
    batcher.add(info, skip)
    batcher.flush()
    return settled[0]


class _Notice(object):
    """One notification given to `watch`, and how many rules are still working on it."""

    __slots__ = ("item", "open")

    def __init__(self, item: Any):
        self.item = item
        self.open = 0


def _object_info(item: Any) -> ObjectInfo:
    """The ObjectInfo of a notification: an object with `key`, `size` and `etag`
    attributes, or a `(key, size, etag)` sequence with an optional last-modified time."""
    if isinstance(item, ObjectInfo):
        return item
    if hasattr(item, "key"):
        key, size, etag = item.key, item.size, item.etag
        modified = getattr(item, "last_modified", None)
    else:
        key, size, etag = item[0], item[1], item[2]
        modified = item[3] if len(item) > 3 else None
    return ObjectInfo(key=key, size=int(size or 0), etag=etag,
                      last_modified=modified or datetime.now(timezone.utc))


# -- worker processes ------------------------------------------------------------------


def _chunks(tasks: Iterable[Tuple[ObjectInfo, int]], max_objects: int,
            max_bytes: int) -> Iterator[List[Tuple[ObjectInfo, int]]]:
    """Group `(object, events to skip)` tasks into the lists a worker ingests as one unit.

    Small objects are grouped until they add up to `max_bytes` of stored size or to
    `max_objects`, so that they can share engine requests. An object of `max_bytes` or
    more is a chunk of its own.
    """
    chunk: List[Tuple[ObjectInfo, int]] = []
    size = 0
    for task in tasks:
        weight = task[0].size
        if weight >= max_bytes:
            if chunk:
                yield chunk
            yield [task]
            chunk, size = [], 0
            continue
        chunk.append(task)
        size += weight
        if len(chunk) >= max_objects or size >= max_bytes:
            yield chunk
            chunk, size = [], 0
    if chunk:
        yield chunk


def _worker_main(tasks: Any, results: Any, stop: Any, store: ObjectStore, engine: Any,
                 rule: IndexRule, on_event: Optional[OnEvent], batch_events: int,
                 batch_bytes: int, now: Any = None, max_rejects: int = 0,
                 worker: int = 0, saved: Any = None, fenced: bool = False) -> None:
    """Body of one backfill worker process: ingest chunks of objects until told to stop.

    Every chunk is answered with the list of its settled ObjectResults. Once `stop` is
    set the worker finishes the object it is on, sends what is waiting and answers the
    chunks still queued with empty lists.

    fenced: the parent claims the objects. The worker then asks it before every
        request whether the objects in it are still the run's own, and sends
        nothing when they are not.
    """
    plan, problem = None, None
    try:
        plan = compile_rule(rule)
    except Exception as err:
        problem = "worker could not start: %s: %s" % (type(err).__name__, err)
    parent = multiprocessing.parent_process()
    cancelled = False

    def ask(message: Tuple[Any, ...], what: str) -> None:
        nonlocal cancelled
        # The parent owns the state database. Never publish before its acknowledgement.
        # A private pipe closes on parent death or cancellation, unlike an event
        # that would leave the worker waiting indefinitely.
        results.put(message)
        try:
            answer = saved.recv_bytes()
        except (EOFError, OSError) as err:
            cancelled = True
            results.cancel_join_thread()  # the parent is no longer draining this queue
            raise RuntimeError("backfill stopped before %s" % what) from err
        if answer:  # the parent found a claim lost, and says which
            raise ClaimLost(answer.decode("utf-8", "replace"))

    def checkpoint(affected: List[ObjectResult]) -> None:
        ask((worker, affected), "the checkpoint was saved")
        for result in affected:
            result.checkpointed_rejected = result.rejected

    def hold(waiting: List[ObjectResult]) -> None:
        # The parent holds the claims. No request leaves before it has looked at them.
        try:
            ask((worker, [(result.key, result.etag) for result in waiting], "hold"),
                "the claims were looked at")
        except ClaimLost:
            raise
        except RuntimeError as err:
            raise ClaimLost(str(err)) from err

    while True:
        try:
            chunk = tasks.get(timeout=WORKER_POLL_SECONDS)
        except queue.Empty:
            if parent is not None and not parent.is_alive():
                results.cancel_join_thread()
                return
            continue
        if chunk is None:
            return
        settled: List[ObjectResult] = []
        if plan is None:
            settled = [ObjectResult(key=info.key, etag=info.etag, status=PARTIAL, events=skip,
                                    error=problem) for info, skip in chunk]
        elif not stop.is_set():
            batcher = _Batcher(store, engine, plan, settled.append, on_event, batch_events,
                               batch_bytes, now, max_rejects)
            if saved is not None:
                batcher.on_uncertain = checkpoint
                if fenced:
                    batcher.before_send = hold
            for info, skip in chunk:
                if stop.is_set() or not batcher.add(info, skip):
                    break
            batcher.flush()
            if cancelled:
                return
            for result in settled:
                result.cause = None  # exceptions do not always survive the trip
        results.put(settled)


class _Workers(object):
    """A fixed set of worker processes that ingest the objects of one rule.

    Used as a context manager. Compared with `multiprocessing.Pool` it does two things
    this job needs: it notices a worker that died, where Pool would wait for that
    worker's result for ever, and it takes chunks from an iterator a few at a time, so a
    store with millions of objects is never held in memory as a task queue.

    Workers are started with `spawn` on every platform, so they do not inherit threads
    or open connections.
    """

    def __init__(self, count: int, setup: Tuple[Any, ...],
                 checkpoint: Callable[[List[ObjectResult]], None],
                 hold: Optional[Callable[[List[Tuple[str, str]]], None]] = None,
                 beating: Optional[Callable[[], None]] = None):
        context = multiprocessing.get_context("spawn")
        self._checkpoint = checkpoint
        #: With a runner that claims: called each time the wait for a result ran
        #: out. It raises ClaimLost when the claims could not be renewed for too
        #: long, and `run` raises it on: the workers are ended, whatever they do.
        self._beating = beating
        #: With a runner that claims: called with the `(key, etag)` of the objects a
        #: worker is about to send events of. It raises ClaimLost when they are not
        #: the run's own any more, and the worker is told not to send.
        self._hold = hold
        self._tasks = context.Queue()
        self._results = context.Queue()
        self._stop = context.Event()
        self._saved = [context.Pipe(duplex=False) for _ in range(count)]
        self._processes = [
            context.Process(target=_worker_main, daemon=True,
                            args=(self._tasks, self._results, self._stop) + setup
                            + (i, saved, hold is not None))
            for i, (saved, _) in enumerate(self._saved)]

    def __enter__(self) -> "_Workers":
        try:
            for process, (receiver, _) in zip(self._processes, self._saved):
                process.start()
                receiver.close()  # the child is the only reader
        except BaseException:  # for example the setup cannot be pickled
            self.__exit__()
            raise
        return self

    def __exit__(self, *error: Any) -> None:
        # Ask the workers to stop after the object they are on, then stop waiting.
        self._stop.set()
        for receiver, sender in self._saved:
            receiver.close()
            sender.close()
        for _ in self._processes:
            self._tasks.put(None)
        deadline = time.monotonic() + WORKER_EXIT_SECONDS
        for number, process in enumerate(self._processes):
            if process.pid is None:  # never started
                continue
            process.join(max(0.0, deadline - time.monotonic()))
            if process.is_alive():
                process.terminate()
                process.join(WORKER_KILL_SECONDS)
            if process.is_alive():
                # Terminating it did not end it: it is stopped, or something it runs
                # has made it deaf to the signal. Waiting on would wait for ever.
                process.kill()
                process.join(WORKER_KILL_SECONDS)
                log.warning("backfill worker %d (process %d) did not end when it was "
                            "told to and %s. The objects it had not answered for are "
                            "not recorded, so the next run reads them.", number,
                            process.pid, "is still there after it was killed: end it "
                            "by hand" if process.is_alive() else "was killed")
        for channel in (self._tasks, self._results):
            channel.close()
            channel.cancel_join_thread()

    def run(self, chunks: Iterable[List[Tuple[ObjectInfo, int]]]
            ) -> Iterator[List[ObjectResult]]:
        """Hand chunks of tasks to the workers; yield each chunk's results as it finishes.

        After a chunk reports a failure no new chunk is handed out and the workers are
        told to stop, but the chunks already handed out are still collected, so that
        what the engine accepted in the meantime is recorded.
        """
        chunks = iter(chunks)
        window = 2 * len(self._processes)
        outstanding = 0
        stopping = False
        unresolved: Optional[RunAborted] = None
        while True:
            if not stopping:
                try:
                    for chunk in itertools.islice(chunks, window - outstanding):
                        self._tasks.put(chunk)
                        outstanding += 1
                except RunAborted as err:
                    # A pending file could not be resolved. Drain already dispatched
                    # work, including any worker waiting for a checkpoint.
                    unresolved = err
                    stopping = True
                    self._stop.set()
            if not outstanding:
                if unresolved is not None:
                    raise unresolved
                return
            try:
                results = self._results.get(timeout=WORKER_POLL_SECONDS)
            except queue.Empty:
                if not all(process.is_alive() for process in self._processes):
                    raise _WorkerDied()
                if self._beating is not None:
                    self._beating()
                continue
            if isinstance(results, tuple):
                # A worker asks before it publishes (a checkpoint) or sends (a look
                # at the claims). An empty answer lets it go on; any other is the
                # reason why it must not.
                worker, asked = results[0], results[1]
                answer = b""
                try:
                    if len(results) == 3 and self._hold is not None:
                        self._hold(asked)
                    elif len(results) == 2:
                        self._checkpoint(asked)
                except ClaimLost as lost:
                    answer = (str(lost) or "the claim on an object was lost").encode("utf-8")
                try:
                    self._saved[worker][1].send_bytes(answer)
                except OSError as err:
                    raise _WorkerDied() from err
                continue
            outstanding -= 1
            if not stopping and any(result.status == PARTIAL for result in results):
                stopping = True
                self._stop.set()
            yield results


# -- runner ----------------------------------------------------------------------------


class _Running(object):
    """One run of a runner, as a context manager. With `claim_files` it holds the
    keeper of the runner's claims (`state.ClaimKeeper`) for as long as the run goes
    on: the claims are renewed while it works and given back when it ends, however
    it ends. A run that is started inside another one shares the outer one's. For
    a runner that does not claim it does nothing."""

    def __init__(self, runner: "IngestRunner"):
        self.runner = runner
        self.claims = False
        self.outermost = False
        self.keeper: Any = None

    def __enter__(self) -> "_Running":
        runner = self.runner
        self.claims = runner._claims("claim") is not None
        if not self.claims:
            return self
        self.outermost = not runner._runs
        if self.outermost:
            runner._lost = runner._lost_for = None
            keeper = runner._claims("keeper")
            if keeper is not None:
                self.keeper = keeper(runner.claimer)
                self.keeper.__enter__()
            runner._keeper = self.keeper
        runner._runs += 1   # counted once the keeper is there: `__exit__` ends it
        return self

    def __exit__(self, *error: Any) -> None:
        runner = self.runner
        if not self.claims:
            return
        runner._runs -= 1
        if not self.outermost:
            return
        runner._keeper = None
        if self.keeper is not None:
            self.keeper.__exit__(*error)
        else:
            runner._let_go()  # a state that claims and keeps no thread for it


class IngestRunner(object):
    """Applies index rules to a store and sends the events to the engine.

    store: where the objects are. engine: anything with `ingest(index, events)`.
    rules: the IndexRule list; they are compiled once, here.
    state: a FileState that remembers which objects are done.

    `run_once` ingests what is new in the store, `backfill` does one rule with several
    processes, and `watch` ingests objects as a caller-supplied source announces them.
    on_event: called with every event before it is indexed. In `backfill` with several
        workers it is copied into each worker process and runs there, so it must be
        picklable and any state it keeps is per worker.
    on_object: set it to a callable to be told each object's outcome (an ObjectResult)
        right after it was recorded, in `run_once` and `watch`. A caller uses it to
        measure how long after an object appeared its events were indexed.
    on_changed: set it to a callable to be told of each object that was left out
        because it changed after it was listed (an ObjectResult with the status
        CHANGED). Nothing is recorded for such an object, and `on_object` is not called.
    now: what `_ingest_time` is set to. None (the default) is the clock, read once for
        each object. A fixed instant (a datetime, an RFC 3339 string or epoch seconds)
        is written to every event; a callable is asked once for each object, just
        before it is read, and may return any of those. In `backfill` with several
        workers it is copied into each worker process like `on_event`, so a callable
        must be picklable.
    max_rejects: keep the first this many records of each object that the format reader
        refused, on the object's ObjectResult (`rejects`, and `more_rejects` for the
        count of the others), for `on_object` to look at. Their text has been through
        the rule's privacy steps as far as that is possible (`transforms.TextMask`).
        0, the default, keeps none: such records are only counted, in `bad_records`.
    retry_store_failures: False, the default: every failed read of an object is one of
        its `max_attempts`, and after that many the object is left. True: a read that
        failed because of the store (`ObjectResult.store_failed`) is recorded `failed`
        and counted in the totals, and is none of the attempts. The object is then one
        the runner reads again whenever it is asked to, for as long as the store
        fails: whoever sets this decides how long to wait between two tries
        (`cluster.ingestnode` does). Reads that failed for what the object holds are
        counted as before.
    claim_files: set it to True and every object is claimed in the state before it
        is read, in `run_once`, `backfill` and `watch` (`SqliteFileState.claim`). An
        object that another run holds is left to that run: nothing of it is read or
        sent here, `on_held` is told, and `watch` does not acknowledge its
        notification. While a run goes on, its claims are renewed all the time
        (`state.ClaimKeeper`), however long it works on one object; they are given
        back when an object is recorded and when the run ends. A claim that was not
        renewed for `TRAILGREP_INGEST_CLAIM_SECONDS` was left by a run that died,
        and the next run takes the object over. A run that was only stopped for
        that long finds out before its next write: it looks at its claims before
        every request to the engine, and writes a record only while the object is
        its own. When a claim is gone it sends nothing more and stops with
        RunAborted. So does a run whose claims could not be renewed for that long
        because the state cannot be written. One runner that claims does one run at
        a time.
    retry_given_up: set it to True and an object that failed `max_attempts` times is
        read again, as if it had one attempt left.
    on_held: set it to a callable to be told `(key, (holder, since))` for each object
        that was left to another run.
    on_given_up: set it to a callable to be told `(key, error)` for each object that
        is not read because it failed `max_attempts` times, and for each one that
        reaches that number in this run. Such an object is not in the index.
    """

    def __init__(self, store: ObjectStore, engine: Any, rules: Iterable[IndexRule],
                 state: FileState, on_event: Optional[OnEvent] = None,
                 batch_events: int = BATCH_EVENTS, batch_bytes: int = BATCH_BYTES,
                 max_attempts: int = MAX_ATTEMPTS, now: Any = None, max_rejects: int = 0,
                 retry_store_failures: bool = False):
        self.store = store
        self.engine = engine
        self.state = state
        self.on_event = on_event
        self.now = now
        self.max_rejects = max_rejects
        self.batch_events = batch_events
        self.batch_bytes = batch_bytes
        self.max_attempts = max_attempts
        self.retry_store_failures = retry_store_failures
        self.claim_files = False
        self.retry_given_up = False
        self.on_held: Optional[Callable[[str, Tuple[str, float]], Any]] = None
        self.on_given_up: Optional[Callable[[str, Optional[str]], Any]] = None
        #: What is wrong when a claim of the run that goes on was found lost, and
        #: the error that came to, when there is one (`_beating`).
        self._lost: Optional[str] = None
        self._lost_for: Optional[BaseException] = None
        #: What renews the claims of the run that goes on (`_Running`).
        self._keeper: Any = None
        self._runs = 0  # runs that are going on, one inside the other
        #: Who claims: the host, the process and a part no other runner has, so that
        #: two runners in one process are two claimers.
        self.claimer = "%s:%d:%s" % (
            os.uname().nodename if hasattr(os, "uname") else os.environ.get(
                "COMPUTERNAME", "host"), os.getpid(), os.urandom(6).hex())
        self.on_object: Optional[Callable[[ObjectResult], Any]] = None
        self.on_changed: Optional[Callable[[ObjectResult], Any]] = None
        #: Set it to a callable to be told, in `run_once`, how far the objects that
        #: are still being read have got (`_Batcher.on_progress`).
        self.on_progress: Optional[Callable[[List[Tuple[str, str, int]]], Any]] = None
        self.plans = [compile_rule(rule) for rule in rules]
        #: Rule id -> the id its file records are kept under, for a rule that `bind`
        #: has tied to an index. Any other rule keeps them under its own id.
        self._kept_under: Dict[str, str] = {}

    def bind(self, rule_id: str, index_uid: Optional[str], created: bool = False,
             origins: Optional[Iterable[Dict[str, Any]]] = None) -> bool:
        """Tie what is recorded about the objects of a rule to the index as it is now.

        index_uid: what the engine says the index is (`Engine.index_uid`): another
            text for every creation of the name. None when the engine cannot tell.
        created: the index did not exist and the caller is about to create it. Call
            this before it does: should the caller die in between, the records on
            file are already known not to count.
        origins: what the engine says the index is a copy of, nearest first
            (`Engine.index_origins`): `[{"uid", "at"}]`. None or empty for an index
            that was not copied.

        The records of a rule are true of the index they were written for. They are
        kept as they are for as long as the index is that one. For a new index (it
        is created now, or the engine says it is one the rule has not been bound to
        before) they do not count: the rule starts over, and every object is read
        again. The records of every index the rule was bound to are kept apart, each
        set under the text the engine gave for its index: a rule that goes back to
        an index it was bound to before (one folder ingested into two engines in
        turn) finds what it wrote down for that one, and reads only what is new to
        it. An engine that cannot tell one creation of a name from another is
        trusted for as long as an index of that name exists; so are the records of a
        rule that was never bound, when its index exists.

        An index that is a copy of one the rule was bound to does not start over. It
        gets the records of that index that were written up to the moment it was
        copied (`at`): the objects they are about are in the copy. From then on the
        two have records of their own, so an object that was sent to one of them
        after the copy is still read for the other. When the engine says later that
        the copy holds more of that index than before (the move was run again, and
        `at` is later), it gets the records up to then that it has none of. A state
        that cannot hand records on (`inherit`) leaves the copy to start over.

        Returns True when the index is new to the rule and records that were written
        for another index were set aside. Raises what the state raises when the
        binding cannot be written; no object is read then.
        """
        marker = self.state.get(rule_id, BINDING_KEY, "")
        known = marker.pending if marker is not None and isinstance(marker.pending, dict) \
            else None
        generation = (_whole(known.get("generation")) or 0) if known else 0
        recorded = known.get("index_uid") if known else None
        seen = known.get("indexes") if known else None    # index text -> generation
        seen = {str(uid): _whole(number) or 0 for uid, number in seen.items()} \
            if isinstance(seen, dict) else {}
        if recorded is not None:
            seen[str(recorded)] = generation
        copies = known.get("copies") if known else None   # index text -> {"of", "at"}
        copies = dict(copies) if isinstance(copies, dict) else {}
        other = created or (recorded is not None and index_uid is not None
                            and str(recorded) != str(index_uid))
        back = other and not created and str(index_uid) in seen
        if back:
            generation = seen[str(index_uid)]
        elif other:
            generation = max([generation] + list(seen.values())) + 1
        inherited = None  # type: Optional[int]
        if index_uid is not None:
            seen[str(index_uid)] = generation
            if not created:
                inherited = self._inherit(rule_id, str(index_uid), origins, seen, copies)
        if known is None or other or inherited is not None \
                or (recorded is None and index_uid is not None):
            pending = {"index_uid": index_uid, "generation": generation,
                       "indexes": seen}  # type: Dict[str, Any]
            if copies:
                pending["copies"] = copies
            self.state.put(FileRecord(rule_id=rule_id, key=BINDING_KEY, etag="",
                                      status=DONE, pending=pending))
        self._kept_under[rule_id] = self._under(rule_id, generation)
        return other and known is not None and not back and not inherited

    @staticmethod
    def _under(rule_id: str, generation: int) -> str:
        """The id the records of one index of a rule are kept under."""
        return "%s@%d" % (rule_id, generation) if generation else rule_id

    def _inherit(self, rule_id: str, uid: str, origins: Optional[Iterable[Dict[str, Any]]],
                 seen: Dict[str, int], copies: Dict[str, Any]) -> Optional[int]:
        """Give the records of the index `uid` what its origin had written down when
        it was copied; see `bind`. Returns how many records it got, or None when
        there was nothing to do: the index is no copy of one the rule has records
        for, it got them before, or the state cannot hand them on.

        The origin is the nearest one in `origins` that the rule was bound to. What
        lies between is a chain of copies, and the index holds of that origin what
        the earliest link of the chain took. `copies` remembers for each index what
        it got and up to when, and is changed here; the caller writes it down after
        the records are there, so a call that was interrupted is made again."""
        link = None  # type: Optional[Tuple[str, float]]
        at = None  # type: Optional[float]
        for entry in origins or ():
            parent = entry.get("uid") if isinstance(entry, dict) else None
            moment = entry.get("at") if isinstance(entry, dict) else None
            if not isinstance(parent, str) or isinstance(moment, bool) \
                    or not isinstance(moment, (int, float)):
                break               # not what an engine answers: what follows is not known
            at = float(moment) if at is None else min(at, float(moment))
            if parent != uid and parent in seen and seen[parent] != seen[uid]:
                link = (parent, at)
                break
        inherit = getattr(self.state, "inherit", None)
        if link is None or not callable(inherit):
            return None
        had = copies.get(uid)
        if isinstance(had, dict) and had.get("of") == link[0] \
                and isinstance(had.get("at"), (int, float)) and had["at"] >= link[1]:
            return None
        count = int(inherit(self._under(rule_id, seen[uid]),
                            self._under(rule_id, seen[link[0]]), link[1]) or 0)
        copies[uid] = {"of": link[0], "at": link[1]}
        return count

    def _kept(self, plan: CompiledRule) -> str:
        """The id the file records of a rule are kept under: see `bind`."""
        return self._kept_under.get(plan.rule.id, plan.rule.id)

    def _save(self, records: List[FileRecord]) -> None:
        save = getattr(self.state, "checkpoint", None)
        if callable(save):
            save(records)
        else:
            for record in records:
                self.state.put(record)

    def _checkpoint(self, plan: CompiledRule, affected: List[ObjectResult]) -> None:
        """Persist all the positions of a request before its outcome is probed."""
        records = []
        kept = self._kept(plan)
        for result in affected:
            before = self.state.get(kept, result.key, result.etag)
            rejected = (before.rejected if before else 0) + result.rejected \
                - result.checkpointed_rejected
            records.append(FileRecord(
                rule_id=kept, key=result.key, etag=result.etag, status=PARTIAL,
                events=result.events, raw_bytes=result.raw_bytes, bad_records=result.bad_records,
                rejected=rejected, attempts=before.attempts if before else 0,
                pending=result.pending))
        if not self._write(records):
            raise ClaimLost(self._lost)
        for result in affected:
            result.checkpointed_rejected = result.rejected

    def _resume(self, plan: CompiledRule, record: FileRecord) -> int:
        """Do not resend an uncertain prefix until the engine gives a verdict."""
        item = record.pending
        request = item.get("request") if isinstance(item, dict) else None
        end = _whole(item.get("end")) if isinstance(item, dict) else None
        rejected = _whole(item.get("rejected")) if isinstance(item, dict) else None
        if not isinstance(request, dict) or request.get("index") != plan.rule.index \
                or end is None or end <= record.events or rejected is None \
                or rejected > end - record.events:
            raise RunAborted("invalid pending receipt for %s: no events replayed" % record.key)
        try:
            stored = self.engine.resolve(plan.rule.index, request)
        except Exception as err:
            raise RunAborted("cannot check the pending receipt for %s: %s"
                             % (record.key, err)) from err
        if stored is not True and stored is not False:
            raise RunAborted("pending receipt for %s is still unresolved: no events replayed"
                             % record.key)
        progress = replace(record, events=end if stored else record.events,
                           rejected=record.rejected + (rejected if stored else 0),
                           updated_at=0.0, pending=None)
        if not self._write([progress]):
            raise RunAborted("ingest stopped: %s" % self._lost)
        return progress.events

    def _wanted(self, seen: Optional[FileRecord], key: str) -> bool:
        """Whether an object with this record still has to be read. One that was
        given up is said to `on_given_up`: it is not read, and it is not ingested."""
        if seen is None or seen.pending is not None or seen.status == PARTIAL:
            return True
        if seen.status == FAILED:
            if seen.attempts < self.max_attempts or self.retry_given_up:
                return True
            if self.on_given_up is not None:
                self.on_given_up(key, seen.error)
        return False

    def _claims(self, name: str) -> Optional[Callable[..., Any]]:
        """A claim operation of the state (`claim`, `release`, `release_all`, `hold`,
        `save_claimed`, `keeper`), when this runner claims and the state can."""
        found = getattr(self.state, name, None) if self.claim_files else None
        return found if callable(found) else None

    def _running(self) -> _Running:
        """What `run_once`, `backfill` and `watch` do their work in."""
        return _Running(self)

    def _lose(self, key: str, holder: Optional[Tuple[str, float]]) -> None:
        """Note that the claim on an object is not this runner's any more. The run
        stops before its next write (`_hold`)."""
        if self._lost is None:
            self._lost = (
                "this run lost its claim on %s: the claim was not renewed in time (the "
                "process was stopped, or could not write to its state), and %s took the "
                "object over. Nothing more is sent"
                % (key, "another run (%s)" % claimer_text(holder[0]) if holder
                   else "another run"))
            log.info("%s.", self._lost)   # the run ends with it: see `_gone`

    def _beating(self) -> None:
        """Raise ClaimLost when the claims of this run could not be renewed for as
        long as a claim may get old (`state.ClaimKeeper.failed`): the state cannot
        be written, and the objects may be another run's by now. The run ends with
        what the renewal failed with. It is asked before every request, and while
        the run waits for its worker processes."""
        failed = getattr(self._keeper, "failed", None)
        if failed is not None and self._lost is None:
            self._lost_for = failed
            self._lost = (
                "the claims of this run could not be renewed for %d seconds (%s: %s), "
                "so another run may take its objects over. Nothing more is sent"
                % (round(getattr(self._keeper, "silent", 0.0)), type(failed).__name__,
                   failed))
        if failed is not None:
            raise ClaimLost(self._lost)

    def _hold(self, plan: CompiledRule, slots: Iterable[Tuple[str, str]]) -> None:
        """The look before a request: renew this runner's claims on these objects,
        each as `(key, etag)`, and raise ClaimLost when one of them is not its own
        any more, or when a claim was found lost earlier in the run."""
        look = self._claims("hold")
        if look is None:
            return
        self._beating()
        if self._lost is None:
            kept = self._kept(plan)
            lost = look(self.claimer, [(kept, key, etag) for key, etag in slots])
            if lost:
                self._lose(lost[0][0][1], lost[0][1])
        if self._lost is not None:
            raise ClaimLost(self._lost)

    def _write(self, records: List[FileRecord], release: bool = False) -> bool:
        """Write records: with `release` the outcomes of their objects, else the
        positions of a request that is on its way. A runner that claims writes them
        only while their objects are its own, and with `release` gives those claims
        back in the same transaction (`SqliteFileState.save_claimed`). False when a
        claim was lost: nothing was written then. What the state raises is raised,
        but for a run that is ending because its claims could not be renewed."""
        save = self._claims("save_claimed")
        if save is not None:
            try:
                lost = save(records, self.claimer, release=release)
            except Exception:  # noqa: BLE001 - raised, but for one case
                if self._lost_for is None:
                    raise
                # The run is ending because its claims could not be renewed: the
                # state cannot be written. That is the error to tell, not this one.
                return False
            if lost:
                self._lose(lost[0][0][1], lost[0][1])
            return not lost
        if release:
            # The outcome of an object is written with `put`, the one write every
            # state has: a state of the caller's own keeps the outcomes it is given
            # that way, and one that cannot write says so there. `checkpoint` is for
            # the positions of a request that is on its way.
            for record in records:
                self.state.put(record)
        else:
            self._save(records)
        give_back = self._claims("release") if release else None
        if give_back is not None:
            for record in records:
                give_back(record.rule_id, record.key, record.etag, self.claimer)
        return True

    def _gone(self, totals: Totals, started: float) -> None:
        """Raise RunAborted when this run found one of its claims lost. It is asked
        before `_abort`: the request that was not sent for it is no failure of the
        engine, and is not said as one."""
        if self._lost is not None:
            totals.seconds = time.monotonic() - started
            raise RunAborted("ingest stopped: %s" % self._lost, totals) from self._lost_for

    def _let_go(self, plan: Optional[CompiledRule] = None, key: str = "",
                etag: str = "") -> None:
        """Give back the claim on one object, or with no plan every claim: the run
        is over."""
        if plan is None:
            release = self._claims("release_all")
            if release is not None:
                release(self.claimer)
            return
        release = self._claims("release")
        if release is not None:
            release(self._kept(plan), key, etag, self.claimer)

    def _todo(self, plan: CompiledRule, info: ObjectInfo) -> Optional[int]:
        """How many events of an object were already sent; None when it needs no
        work (it is done, or it was given up); `_HELD` when another run holds it.

        With `claim_files` the object is claimed before anything of it is read, and
        its record is read again under the claim: what another run wrote down between
        the first look and the claim counts.
        """
        kept = self._kept(plan)
        seen = self.state.get(kept, info.key, info.etag)
        if not self._wanted(seen, info.key):
            return None
        take = self._claims("claim")
        if take is not None:
            holder = take(kept, info.key, info.etag, self.claimer)
            if holder is not None:
                log.info("%s is left to the run that holds it (%s)", info.key, holder[0])
                if self.on_held is not None:
                    self.on_held(info.key, holder)
                return _HELD
            seen = self.state.get(kept, info.key, info.etag)
            if not self._wanted(seen, info.key):
                self._let_go(plan, info.key, info.etag)
                return None
        if seen is None:
            return 0
        if seen.pending is not None:
            return self._resume(plan, seen)
        return seen.events

    def pending(self, plan: CompiledRule) -> Iterator[Tuple[ObjectInfo, int]]:
        """Yield `(object, events already sent)` for each object the rule still has to read."""
        for info in self.store.list(plan.rule.prefix):
            if plan.matches(info.key):
                skip = self._todo(plan, info)
                if skip is not None and skip != _HELD:
                    yield info, skip

    def _record(self, plan: CompiledRule, result: ObjectResult, totals: Totals) -> int:
        """Save the outcome of one object and add it to the totals.

        Returns how many times reading the object has failed so far, or -1 when
        nothing was written down because this runner's claim on the object was lost:
        the run that took the object over writes down what becomes of it.

        An object that changed after it was listed is not saved: it is counted, said
        in the log, and left for the next listing.
        """
        if result.status == CHANGED:
            totals.changed += 1
            totals.events += result.new_events
            log.warning("%s. Nothing is written down for it%s; the next listing shows it "
                        "as what it is now.", result.error or result.key,
                        " (%d of its events had been sent)" % (result.new_events,)
                        if result.new_events else "")
            self._let_go(plan, result.key, result.etag)
            if self.on_changed is not None:
                self.on_changed(result)
            return 0
        rule_id = self._kept(plan)
        before = self.state.get(rule_id, result.key, result.etag)
        attempts = before.attempts if before else 0
        if result.status == FAILED and not (result.store_failed
                                            and self.retry_store_failures):
            attempts += 1
        result.attempts = attempts
        # With claims: the record is written and the claim given back in one
        # transaction, and only while the object is this runner's. A run that claims
        # the object after this reads the record under its claim.
        if not self._write([FileRecord(
                rule_id=rule_id, key=result.key, etag=result.etag, status=result.status,
                events=result.events, raw_bytes=result.raw_bytes,
                bad_records=result.bad_records,
                rejected=result.rejected + (before.rejected if before else 0)
                - result.checkpointed_rejected, error=result.error, attempts=attempts,
                pending=result.pending)], release=True):
            totals.events += result.new_events
            return -1
        if result.status == FAILED and attempts >= self.max_attempts \
                and self.on_given_up is not None:
            self.on_given_up(result.key, result.error)
        totals.events += result.new_events
        totals.raw_bytes += result.raw_bytes
        totals.bad_records += result.bad_records
        totals.rejected += result.rejected
        if result.status == DONE:
            totals.objects += 1
        elif result.status == FAILED:
            totals.failed += 1
        if self.on_object is not None:
            self.on_object(result)
        return attempts

    def _abort(self, result: ObjectResult, totals: Totals, started: float) -> None:
        """Raise RunAborted for the first object whose events were not all accepted."""
        totals.seconds = time.monotonic() - started
        raise RunAborted("ingest stopped at %s: %s" % (result.key, result.error),
                         totals) from result.cause

    def _run_here(self, plan: CompiledRule, tasks: Iterable[Tuple[ObjectInfo, int]],
                  totals: Totals, started: float) -> None:
        """Ingest one rule's tasks in this process, recording each object as it settles."""
        batcher = _Batcher(self.store, self.engine, plan,
                           lambda result: self._record(plan, result, totals), self.on_event,
                           self.batch_events, self.batch_bytes, self.now, self.max_rejects)
        batcher.on_progress = self.on_progress
        batcher.on_uncertain = lambda affected: self._checkpoint(plan, affected)
        if self._claims("hold") is not None:
            batcher.before_send = lambda waiting: self._hold(
                plan, [(result.key, result.etag) for result in waiting])
        for info, skip in tasks:
            if not batcher.add(info, skip) or self._lost is not None:
                break
        batcher.flush()
        self._gone(totals, started)
        if batcher.stopped is not None:
            self._abort(batcher.stopped, totals, started)

    def run_once(self) -> Totals:
        """Ingest every object, of every rule, that has not been ingested yet.

        Returns the totals of this run. Raises RunAborted when the engine or the
        `on_event` hook fails; calling again later resumes where it stopped.
        """
        started = time.monotonic()
        totals = Totals()
        with self._running():
            for plan in self.plans:
                self._run_here(plan, self.pending(plan), totals, started)
        totals.seconds = time.monotonic() - started
        return totals

    def watch(self, notifications: Iterable[Any], ack: Optional[Callable[[Any], Any]] = None,
              flush_seconds: float = FLUSH_SECONDS) -> Totals:
        """Ingest objects as a source announces them, until the source ends.

        notifications: an iterator of new-object notifications. Each is an ObjectInfo,
            any object with `key`, `size` and `etag` attributes, or a `(key, size, etag)`
            tuple. The etag must be the one the store lists for the object, because the
            record of what is done is kept per etag. The iterator may also yield None
            to say "nothing new for now"; whatever is waiting is then sent at once.
        ack: called with a notification once it needs no more work: the object is done
            under every rule that matches it, or was already, or matches no rule, or
            has failed `max_attempts` times, or is not the announced one any more (it
            was replaced since, and what it is now is announced by itself). A source
            that redelivers notifications which were not acknowledged (a queue) gets
            failed objects retried that way.
        flush_seconds: events wait at most about this long for a request to fill up.
            It is checked each time the source yields, so a source that can block for
            long should yield None in between.

        Objects go through the same shared requests as in `run_once`. The next
        notification is taken only when the one before has been read, so a slow engine
        slows the source down, and at most one request of events per rule is in memory.

        Returns the totals. Raises RunAborted when the engine or the `on_event` hook
        fails; notifications whose objects were not accepted are not acknowledged.

        With `claim_files` an object that another run holds is left to that run and
        its notification is not acknowledged: it is not done here. A source that
        delivers the notification again finds the object done, or free to read.
        """
        with self._running():
            return self._watch(notifications, ack, flush_seconds)

    def _watch(self, notifications: Iterable[Any], ack: Optional[Callable[[Any], Any]],
               flush_seconds: float) -> Totals:
        started = time.monotonic()
        totals = Totals()
        batchers: Dict[str, _Batcher] = {}
        # Objects that are being read or have events waiting, with their notifications.
        waiting: Dict[Tuple[str, str, str], List[_Notice]] = {}
        ready: List[Any] = []  # notifications to acknowledge

        def close(notice: _Notice) -> None:
            notice.open -= 1
            if not notice.open:
                ready.append(notice.item)

        def settle(plan: CompiledRule, result: ObjectResult) -> None:
            attempts = self._record(plan, result, totals)
            notices = waiting.pop((plan.rule.id, result.key, result.etag), ())
            if attempts < 0:  # the claim was lost: the object is not done here
                return
            if result.status in (DONE, CHANGED) or (result.status == FAILED
                                                    and attempts >= self.max_attempts):
                for notice in notices:
                    close(notice)

        def acknowledge() -> None:
            while ready:
                item = ready.pop(0)
                if ack is not None:
                    ack(item)

        def check(batcher: _Batcher) -> None:
            acknowledge()
            self._gone(totals, started)
            if batcher.stopped is not None:
                self._abort(batcher.stopped, totals, started)

        since: Optional[float] = None  # when events started to wait
        for item in notifications:
            if item is not None:
                info = _object_info(item)
                notice = _Notice(item)
                notice.open = 1  # held open while the rules are gone through
                for plan in self.plans:
                    if not plan.matches(info.key):
                        continue
                    slot = (plan.rule.id, info.key, info.etag)
                    if slot in waiting:  # announced again while it is being worked on
                        notice.open += 1
                        waiting[slot].append(notice)
                        continue
                    skip = self._todo(plan, info)
                    if skip is None:
                        continue
                    if skip == _HELD:
                        notice.open += 1  # never closed: it is not acknowledged
                        continue
                    batcher = batchers.get(plan.rule.id)
                    if batcher is None:
                        batcher = batchers[plan.rule.id] = _Batcher(
                            self.store, self.engine, plan,
                            lambda result, plan=plan: settle(plan, result), self.on_event,
                            self.batch_events, self.batch_bytes, self.now,
                            self.max_rejects)
                        batcher.on_uncertain = lambda affected, plan=plan: self._checkpoint(
                            plan, affected)
                        if self._claims("hold") is not None:
                            batcher.before_send = lambda held, plan=plan: self._hold(
                                plan, [(result.key, result.etag) for result in held])
                    notice.open += 1
                    waiting[slot] = [notice]
                    batcher.add(info, skip)
                    check(batcher)
                close(notice)
                acknowledge()
            now = time.monotonic()
            if not any(len(batcher) for batcher in batchers.values()):
                since = None
            elif since is None:
                since = now
            if since is not None and (item is None or now - since >= flush_seconds):
                since = None
                for batcher in batchers.values():
                    batcher.flush()
                    check(batcher)
        for batcher in batchers.values():
            batcher.flush()
            check(batcher)
        totals.seconds = time.monotonic() - started
        return totals

    def backfill(self, rule: Union[IndexRule, CompiledRule], workers: int = 1) -> Totals:
        """Ingest all of one rule's outstanding objects, using `workers` processes.

        Each worker parses objects and posts to the engine itself; this process only
        hands out object keys and records the results. Small objects are handed out in
        chunks, so that a worker can send many of them in one request. With several
        workers the store, the engine, the rule and `on_event` are copied to the
        workers, so they must be picklable (give Python steps as `module:function`
        names).

        Returns the totals: objects, events, raw bytes and seconds. Raises RunAborted
        when the engine fails or a worker process dies; run it again to continue.
        """
        with self._running():
            return self._backfill(rule, workers)

    def _backfill(self, rule: Union[IndexRule, CompiledRule], workers: int) -> Totals:
        started = time.monotonic()
        totals = Totals()
        plan = compile_rule(rule)
        todo: Iterator[Tuple[ObjectInfo, int]] = self.pending(plan)
        head = list(itertools.islice(todo, 2))
        todo = itertools.chain(head, todo)
        if workers <= 1 or len(head) < 2:
            self._run_here(plan, todo, totals, started)
        else:
            setup = (self.store, self.engine, plan.rule, self.on_event, self.batch_events,
                     self.batch_bytes, self.now, self.max_rejects)
            stopped: Optional[ObjectResult] = None
            hold = None
            if self._claims("hold") is not None:
                def hold(slots: List[Tuple[str, str]]) -> None:
                    self._hold(plan, slots)
            try:
                with _Workers(workers, setup, lambda rows: self._checkpoint(plan, rows),
                              hold, self._beating if hold is not None else None) as pool:
                    for results in pool.run(_chunks(todo, CHUNK_OBJECTS, self.batch_bytes)):
                        for result in results:
                            self._record(plan, result, totals)
                            if result.status == PARTIAL and stopped is None:
                                stopped = result
            except _WorkerDied:
                totals.seconds = time.monotonic() - started
                raise RunAborted("a backfill worker process died", totals)
            except ClaimLost:
                # The claims could not be renewed (`_beating`), and the workers
                # were ended for it. `_gone` says so.
                pass
            self._gone(totals, started)
            if stopped is not None:
                self._abort(stopped, totals, started)
        totals.seconds = time.monotonic() - started
        return totals


__all__ = [
    "BATCH_EVENTS", "BINDING_KEY", "CHANGED", "DONE", "FAILED", "MAX_ATTEMPTS", "PARTIAL",
    "ClaimLost",
    "FileRecord",
    "FileState",
    "IngestRunner", "MemoryFileState", "ObjectResult", "RunAborted", "SqliteFileState", "Totals",
    "ingest_object",
]
