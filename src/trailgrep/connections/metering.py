"""The price meter: bytes ingested, counted when the engine accepts an event.

`docs/spec/product.md`, section 8: the one meter is GB ingested, "the uncompressed size
in bytes of each event's source fields as indexed (before we add normalised fields)".
Here that is the length of the event as compact UTF-8 JSON after leaving out

- every reserved field (their names start with `_`: `_time`, `_type`, `_id`, `_file`,
  `_ingest_time`, `_all`; source keys can never start with `_`, ingest renames them), and
- `ecs`, the normalised fields Trailgrep adds.

Fields a transform step adds or removes are part of the event as indexed, so they
count or stop counting. `MeteredEngine` wraps the engine and reports what the engine
has, once, and nothing it has not, so an event that is sent twice after an engine
failure is billed once. It goes by the rules the ingest runner goes by
(`ingest.runner`), so that the two never disagree about an event: what the runner
does not send again is counted, and what it sends again is counted with the request
that carries it.

    a request the engine accepted       counted when it answers
    an answer that does not account     not counted: the runner takes it for a failed
    for every event of the request      request and sends the events again
    a request that failed after the     the events the error says are settled
    engine took a part of it            (`EngineError.accepted`) are counted with the
                                        failure; the runner goes on after them
    a request the engine could not      the events in question are counted when the
    tell of (`EngineError.unknown`)     engine says that they are stored (`resolve`),
                                        and never when it says that they are not

The last one can take long: the run that sent the request stops when the engine still
cannot tell, and the question is asked again by a later run, or by the process that
is started after a restart. What the request is billed is therefore written down
where the question is: in what the error carries (`pending`, under `TOKEN_KEY`), which
the runner saves with the files of the request. It is a name and four numbers, and
holds nothing of an event. A request whose events came from several files is asked about once for
each file, and is one request: it is counted for the first that is told "stored". The
meter remembers which requests it counted, and `first_time` remembers it where a
restart finds it (`first_time` of this module keeps it in the state of the
connection), so that a file that asks after a restart does not count the request a
second time.

A process can also be gone between the engine's write and its answer. An engine that
goes by receipts (the chunk engine) hands the runner, before it makes a segment part
of the index, the receipt to ask about after a restart (`checkpoint_publication`), and
the runner saves it with the files of the request. That goes through the meter, which
writes into it what the request is billed if the answer never comes: the events of
that segment, counted when the engine says that they are stored, and the events of
the segments before it in the same request (`settled`), which are stored whatever
the engine says of this one. The process that starts afterwards asks about the
receipt, and the meter counts then what the process that is gone did not.

Such a receipt stays with a file until the runner writes the file's next position
down, which can be after the request was counted: a file that is read as several
requests keeps the receipt of one while the next is gathered. A process that is gone
then leaves a receipt whose request is counted already. So that it is not counted a
second time, the meter of a connection writes down the request it counts at the
engine's answer, just before it counts it (`claim` of this module: one name for each
meter, the newest request it counted). The meter of a backfill worker has no state to
write to: it says with each request which receipt it has (`Batch.receipt`), and the
backfill writes those down before it counts them, and lets go of them when the files
are written down as read (`release`).

Counting comes after the engine's answer and is no part of it. A meter that fails (a
state file that cannot be written, a store that is away) does not fail the request:
the engine has the events, and a caller that was told otherwise would send them
again. The failure is counted (`MeteredEngine.failures`) and handed to `on_failure`
with what was not counted.
"""

from __future__ import annotations

import json
import os
import threading
from collections import OrderedDict
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from trailgrep.core import TimeError, UTC, parse_rfc3339
# The rules of the ingest runner for what an engine settled: one rule, read in both
# places, so that the meter counts exactly what the runner does not send again.
from trailgrep.ingest.runner import _receipt, _settled_before, _whole
from trailgrep.query.predicate import rfc3339_micros

NORMALISED_FIELD = "ecs"
#: At most this many events of one engine request have their lag measured.
LAG_SAMPLES_PER_BATCH = 40
#: At most this many requests whose outcome the engine did not know are remembered
#: with their lag samples, for the run that sent them. Whoever sent one asks about it
#: before it sends the next. What such a request is billed does not depend on this:
#: it is written down in what the error carries (`TOKEN_KEY`).
UNSURE_KEPT = 16
#: Where the meter writes down, in what the error of a request the engine could not
#: tell of carries (`EngineError.pending`), what the events in question are billed
#: when they turn out to be stored: `{"id", "events", "bytes", "rejected", "newest"}`.
#: The engine never sees it: `resolve` is asked with what the engine itself gave.
TOKEN_KEY = "_metering"
#: At most this many requests that were counted after the fact are remembered by one
#: meter, so that a second question about one of them counts nothing.
COUNTED_KEPT = 1024
#: The same, in the state of a connection (`first_time`): the name of the list, and
#: how many requests it keeps. A request is asked about again only while one of its
#: files still waits for the answer: in the next run of the connection, or in the
#: next backfill of its files.
STATE_KEY = "metered_requests"
REQUESTS_KEPT = 200
#: Where the state of a connection keeps, for each meter that counted a request with
#: a receipt at the engine's answer, the names in the receipts of the newest such
#: request (`claim`). Only the newest can still be written with a file: the runner
#: replaces the receipt of a request before the engine publishes the next one. A
#: backfill keeps there the requests it is counting, until their files are written
#: down as read (`release`). As many meters are kept as requests above; a connection
#: gets a new meter when it is changed or its process starts.
CLAIMS_KEY = "metered_answers"


def source_fields(event: Dict[str, Any]) -> Dict[str, Any]:
    """The event without reserved fields and without the normalised `ecs` object."""
    return {name: value for name, value in event.items()
            if name[:1] != "_" and name != NORMALISED_FIELD}


def source_bytes(event: Dict[str, Any]) -> int:
    """Bytes of one event's source fields: compact JSON, UTF-8, not escaped to ASCII."""
    return len(json.dumps(source_fields(event), separators=(",", ":"), ensure_ascii=False,
                          default=str).encode("utf-8"))


class Batch(object):
    """What the engine has of one request: all of an accepted one, the settled part
    of one that failed, or the part that was in question and is stored after all."""

    __slots__ = ("index", "events", "bytes", "rejected", "newest", "lags", "times",
                 "request", "receipt")

    def __init__(self, index: str, events: int, size: int, rejected: int,
                 newest: Optional[float], lags: List[float],
                 times: Optional[List[Tuple[Optional[float], Optional[float]]]] = None,
                 request: Optional[str] = None):
        self.index = index
        self.events = events      # events the engine indexed
        self.bytes = size         # source-field bytes of those events
        self.rejected = rejected  # events the engine refused; not billed
        self.newest = newest      # newest `_time` in the request, epoch seconds
        self.lags = lags          # seconds between event time and now, for a sample
        # For the same sample: (event time, the vendor's publish time or None).
        self.times = times or []
        # Set on what is counted after the fact (`MeteredEngine.resolve`): the name
        # the meter gave the request, which is the same however often, and from
        # whatever process, the engine is asked about it. None on every other batch.
        self.request = request
        # Set on what is counted at the engine's answer for a request that has a
        # receipt: the names the meter wrote into the receipts a file may still hold
        # (one, or two when the newer one could not be saved for certain). Whoever
        # counts the batch writes those names down first (`claim`).
        self.receipt: Optional[List[str]] = None


def _epoch(text: Any) -> Optional[float]:
    if not isinstance(text, str):
        return None
    try:
        return parse_rfc3339(text).timestamp()
    except TimeError:
        return None


def _newest_time(events: Iterable[Dict[str, Any]]) -> Optional[str]:
    """The `_time` of the newest of these events, as it is written; None when none of
    them carries a time.

    Newest is by the instant, read as an engine reads `_time` (`rfc3339_micros`: RFC
    3339 text, where no zone is UTC; a number is no time of an event). The greatest
    text is not the newest time: a whole second reads later than its own fractions, a
    time with an offset reads by its local clock, and a `_time` that is no time at all
    reads later than a year and would hide every real time of the request."""
    newest: Optional[int] = None
    found: Optional[str] = None
    for event in events:
        text = event.get("_time")
        if isinstance(text, str):
            micros = rfc3339_micros(text)
            if micros is not None and (newest is None or micros > newest):
                newest, found = micros, text
    return found


class _Request(object):
    """One call of `ingest` while the engine works on it: what the receipts it hands
    out on the way are measured against."""

    __slots__ = ("name", "held", "sizes", "notes")

    def __init__(self, name: str, held: List[Dict[str, Any]]):
        self.name = name
        self.held = held
        #: The source bytes of the events, from the first, as far as they were
        #: measured for a receipt: an event is measured once.
        self.sizes: List[int] = []
        #: The names the meter gave the receipts of the request that a file may
        #: hold: the newest that was saved, and after it those whose saving failed,
        #: of which nobody knows how far it got.
        self.notes: List[str] = []


def _figures(held: List[Dict[str, Any]], sizes: List[int], start: int, stop: int,
             rejected: int) -> Dict[str, Any]:
    """What the events `held[start:stop]` are billed, `rejected` of them refused by
    the engine: as `MeteredEngine._batch` counts a request, without its lag samples."""
    total = stop - start
    indexed = max(0, total - rejected)
    size = sum(sizes[start:stop])
    if rejected and total:
        size = size * indexed // total
    return {"events": indexed, "bytes": size, "rejected": rejected,
            "newest": _epoch(_newest_time(held[start:stop]))}


def _read_figures(noted: Any) -> Tuple[int, int, int, Optional[float]]:
    """`(events, bytes, rejected, newest)` as `_figures` wrote them and a file state
    gave them back. Raises ValueError for what cannot be those."""
    events, size, rejected = (_whole(noted.get(key)) if isinstance(noted, dict) else None
                              for key in ("events", "bytes", "rejected"))
    newest = noted.get("newest") if isinstance(noted, dict) else None
    if events is None or size is None or rejected is None or isinstance(newest, bool) \
            or not (newest is None or isinstance(newest, (int, float))):
        raise ValueError("what was written down for a request the engine could not "
                         "tell of cannot be read")
    return events, size, rejected, newest


class MeteredEngine(object):
    """An engine whose `ingest` reports to `on_batch` what the engine has of every
    request (see the module), and whose `resolve` reports a request the engine could
    not tell of when it turns out to be stored.

    Everything else is passed straight to the wrapped engine. When the engine rejects
    some events of a request it does not say which, so the bytes of that request are
    billed in proportion to the events it did index, rounded down.

    first_time: called with the name of a request (`Batch.request`) before it is
    counted after the fact; False when that request was counted before, by this
    process or by an earlier one. Without it the meter knows only what it counted
    itself.
    claim: called with the name of this meter and the names in the receipts of a
    request (`Batch.receipt`), before that request is counted at the engine's answer:
    it writes down, where `first_time` looks, that those receipts are not to be
    counted when a later process finds them. Without it the meter writes nothing
    down, and whoever is told of the batch has to (a backfill does, `Batch.receipt`).
    """

    def __init__(self, engine: Any, on_batch: Callable[[Batch], Any],
                 clock: Optional[Callable[[], float]] = None,
                 published: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
                 on_failure: Optional[Callable[[BaseException, str, Optional[Batch]],
                                               Any]] = None,
                 first_time: Optional[Callable[[str], bool]] = None,
                 claim: Optional[Callable[[str, List[str]], Any]] = None):
        self._engine = engine
        self._on_batch = on_batch
        self._clock = clock
        # Reads the vendor's publish time from an event, for sources that carry one.
        self._published = published
        # Told when the meter failed for a request the engine has: the error, the index
        # and what was not counted (None when it could not even be measured).
        self._on_failure = on_failure
        self._first_time = first_time
        self._claim = claim
        # The name of this meter, under which `claim` keeps its newest request.
        self._meter = os.urandom(8).hex()
        #: Requests the engine has and the meter failed to count.
        self.failures = 0
        # Requests the engine failed without knowing whether they are stored, by the
        # name the meter gave them: what the error carried, and what the events in
        # question would be billed, with their lag samples.
        self._unsure: "OrderedDict[str, Tuple[Any, Batch]]" = OrderedDict()
        # The names of the requests that were counted after the fact.
        self._counted: "OrderedDict[str, bool]" = OrderedDict()
        self._lock = threading.Lock()
        # The request each thread has with the engine (`_Request`).
        self._local = threading.local()

    def __getattr__(self, name: str) -> Any:
        found = getattr(self._engine, name)
        if name == "checkpoint_publication" and callable(found):
            # An engine that hands out receipts hands them out through the meter.
            return lambda save: found(self._noting(save))
        return found

    def ingest(self, name: str, events: Iterable[Dict[str, Any]], *args: Any,
               **kwargs: Any) -> Dict[str, int]:
        held = events if isinstance(events, list) else list(events)
        request = _Request(name, held)
        outer = getattr(self._local, "request", None)
        self._local.request = request
        try:
            reply = self._engine.ingest(name, held, *args, **kwargs)
        except Exception as err:
            # The caller needs the engine's error, whatever the meter makes of it:
            # it says where to go on, and what to ask before anything is sent again.
            try:
                self._after_failure(request, err)
            except Exception as failure:  # noqa: BLE001 - counted and said, never raised
                self._failed(failure, name, None)
            raise
        finally:
            self._local.request = outer
        # The engine has the events. Nothing from here on may turn its answer into a
        # failure: whoever sent the events would send them again.
        batch = None
        try:
            rejected = 0
            if isinstance(reply, dict):  # an engine that answers nothing is taken at its word
                problem, rejected = _receipt(reply, len(held))
                if problem is not None:
                    # Not an answer the caller goes by: it sends the events again,
                    # and they are counted with the request that is accepted.
                    return reply
            batch = self._batch(name, held, rejected, request.sizes)
            if batch is not None:
                self._count(request, batch)
        except Exception as failure:  # noqa: BLE001 - counted and said, never raised
            self._failed(failure, name, batch)
        return reply

    def _count(self, request: _Request, batch: Batch) -> None:
        """Report what the engine has of a request when it answers. A request with a
        receipt is written down first (`claim`): the receipt may still be with a file
        when this process is gone, and whoever finds it then must not count it again.
        Written down and then not counted is a request that is missing; counted and
        then not written down would be one that is there twice."""
        if request.notes:
            batch.receipt = list(request.notes)
            if self._claim is not None:
                self._claim(self._meter, batch.receipt)
        self._on_batch(batch)

    def _noting(self, save: Callable[..., Any]) -> Callable[..., Any]:
        """What the engine calls, in place of the runner's `save`, before it makes a
        segment part of the index: `save` with the receipt, and in the receipt what
        the request is billed when the answer of this `ingest` never comes (see the
        module). `known` events of the request, from the first, are settled by then,
        `rejected` of them refused; the receipt says how many the segment adds."""
        def noting(pending: Any, known: Any, rejected: Any, *more: Any) -> Any:
            request = getattr(self._local, "request", None)
            noted = pending
            if request is not None:
                try:
                    noted = self._note(request, pending, known, rejected)
                except Exception:  # noqa: BLE001 - see below
                    # An event that cannot be measured. The positions are saved all
                    # the same, and the engine publishes: the meter is no part of
                    # that. The same measurement fails again when the engine answers,
                    # and is counted and said there (`_failed`).
                    noted = pending
            if noted is pending:
                return save(pending, known, rejected, *more)
            name = noted[TOKEN_KEY]["id"]
            try:
                answer = save(noted, known, rejected, *more)
            except BaseException:
                request.notes.append(name)    # saved or not: nobody knows
                raise
            # Saved, and with it every file that held the receipt before this one
            # has a new position (`_Batcher._before_publish`).
            request.notes = [name]
            return answer
        return noting

    def _note(self, request: _Request, pending: Any, known: Any, rejected: Any) -> Any:
        """The receipt `pending` with what the meter writes into it, as a table of
        its own; `pending` itself when it does not say what `_Batcher._before_publish`
        goes by, which then refuses it."""
        held = request.held
        settled, turned = _whole(known), _whole(rejected)
        accepted = _whole(pending.get("accepted")) if isinstance(pending, dict) else None
        refused = _whole(pending.get("rejected", 0)) if isinstance(pending, dict) else None
        if settled is None or turned is None or accepted is None or refused is None \
                or not settled < accepted <= len(held) or turned > settled \
                or not turned <= refused <= turned + accepted - settled:
            return pending
        sizes = request.sizes
        while len(sizes) < accepted:
            sizes.append(source_bytes(held[len(sizes)]))
        note = _figures(held, sizes, settled, accepted, refused - turned)
        note["id"] = os.urandom(8).hex()
        if settled:
            # Stored by the segments before this one, and not counted yet: the
            # request is counted when the engine answers it.
            note["settled"] = _figures(held, sizes, 0, settled, turned)
        noted = dict(pending)
        noted[TOKEN_KEY] = note
        return noted

    def resolve(self, name: str, pending: Any) -> Any:
        """What became of a request the engine could not tell of (`EngineError.unknown`
        and `pending`, see `engine.contract`). When the engine says that its events
        are stored, the request is reported now, as an accepted one is: whoever asked
        does not send the events again, so no later request reports them.

        `pending` is what the error carried, or the receipt the engine handed out
        before it published (`_noting`), or what a file state gave back of either: it
        says what the request is billed (`TOKEN_KEY`). The engine is asked with its
        own words, without that. A request is reported once, however often and for
        however many of its files it is asked about."""
        noted = pending.get(TOKEN_KEY) if isinstance(pending, dict) else None
        asked = pending
        if noted is not None:
            asked = dict((key, value) for key, value in pending.items() if key != TOKEN_KEY)
        verdict = self._engine.resolve(name, asked)
        if noted is None or (verdict is not True and verdict is not False):
            return verdict   # nothing was written down for it, or it is still not known
        batch = None
        try:
            batch = self._settle(name, pending, noted, verdict)
            if batch is not None and (self._first_time is None
                                      or self._first_time(batch.request)):
                self._on_batch(batch)
        except Exception as failure:  # noqa: BLE001 - the verdict is the answer
            self._failed(failure, name, batch)
        return verdict

    def _settle(self, name: str, pending: Any, noted: Any, stored: bool) -> Optional[Batch]:
        """The engine has said what became of the request `noted` names: forget what
        was kept for the question, and return what is to be counted now. That is the
        events in question when they are stored, and with them or without them the
        events of the same request that were stored before and not counted (`settled`
        of a receipt). None when there is nothing of either, and when this meter
        counted the request before."""
        ident = noted.get("id") if isinstance(noted, dict) else None
        before = noted.get("settled") if isinstance(noted, dict) else None
        if not isinstance(ident, str) or not ident:
            if not stored and before is None:
                return None
            raise ValueError("what was written down for a request the engine could not "
                             "tell of cannot be read")
        with self._lock:
            kept = self._unsure.pop(ident, None)
            if (not stored and before is None) or ident in self._counted:
                return None
            self._counted[ident] = True
            while len(self._counted) > COUNTED_KEPT:
                self._counted.popitem(last=False)
        if stored and before is None and kept is not None and kept[0] is pending:
            return kept[1]   # the run that sent it asks: its lag samples still hold
        events, size, rejected, newest = _read_figures(noted) if stored else (0, 0, 0, None)
        if before is not None:
            more = _read_figures(before)
            events, size, rejected = events + more[0], size + more[1], rejected + more[2]
            if more[3] is not None and (newest is None or more[3] > newest):
                newest = more[3]
        return Batch(name, events, size, rejected, newest, [], request=ident)

    def _failed(self, failure: BaseException, name: str, batch: Optional[Batch]) -> None:
        """The meter failed for a request whose answer the engine has given. Count it
        and say it. Neither may fail in its turn: this runs where an error would be
        taken for the engine's."""
        with self._lock:
            self.failures += 1
        if self._on_failure is not None:
            try:
                self._on_failure(failure, name, batch)
            except Exception:  # noqa: BLE001 - nowhere left to say it
                pass

    def _after_failure(self, request: _Request, err: BaseException) -> None:
        """The engine failed a request. Count what its error says is settled, which the
        caller does not send again, and write down what the events in question are
        billed when the engine does not know whether they are stored."""
        name, held = request.name, request.held
        known, refused = _settled_before(err, len(held)) or (0, 0)
        if known:
            batch = self._batch(name, held[:known], refused, request.sizes[:known])
            try:
                # A receipt of this request names those events as well (`settled`),
                # and is not to count them a second time: see `_count`.
                self._count(request, batch)
            except Exception as failure:  # noqa: BLE001 - counted and said, never raised
                self._failed(failure, name, batch)
        self._remember(name, held, err, known, refused)

    def _remember(self, name: str, held: List[Dict[str, Any]], err: BaseException,
                  known: int, refused: int) -> None:
        """Write down what a request would be billed when the engine does not know
        whether it is stored and says how to find out. `pending` counts the events the
        engine had taken, from the first, and how many of those it rejected; the first
        `known` of them are settled, `refused` of those rejected, and are counted
        already. What `pending` cannot say (`ingest.runner._Batcher._resolved` reads
        it the same way) is not asked about by the caller, and is left as it is."""
        pending = getattr(err, "pending", None)
        if not getattr(err, "unknown", False) or not isinstance(pending, dict):
            return
        accepted = _whole(pending.get("accepted"))
        rejected = _whole(pending.get("rejected", 0))
        if accepted is None or not known <= accepted <= len(held) or rejected is None \
                or not refused <= rejected <= refused + accepted - known:
            return
        batch = self._batch(name, held[known:accepted], rejected - refused)
        if batch is None:
            return   # nothing is in question
        batch.request = os.urandom(8).hex()
        noted = dict(pending)
        noted[TOKEN_KEY] = {"id": batch.request, "events": batch.events,
                            "bytes": batch.bytes, "rejected": batch.rejected,
                            "newest": batch.newest}
        try:
            # A table of its own: what the engine made is left as the engine made it.
            err.pending = noted  # type: ignore[attr-defined]
        except AttributeError:
            pending[TOKEN_KEY] = noted[TOKEN_KEY]
            noted = pending
        with self._lock:
            self._unsure[batch.request] = (noted, batch)
            while len(self._unsure) > UNSURE_KEPT:
                self._unsure.popitem(last=False)

    def _batch(self, name: str, held: List[Dict[str, Any]], rejected: int,
               sizes: Optional[List[int]] = None) -> Optional[Batch]:
        """What a request of these events is billed, `rejected` of them refused by the
        engine; None for a request without events. sizes: the source bytes of the
        first of them, where a receipt had them measured already."""
        total = len(held)
        if not total:
            return None
        measured = sizes or []
        size = sum(measured) + sum(source_bytes(event) for event in held[len(measured):])
        indexed = max(0, total - rejected)
        if rejected:
            size = size * indexed // total
        newest = _epoch(_newest_time(held))
        lags: List[float] = []
        times: List[Tuple[Optional[float], Optional[float]]] = []
        if self._clock is not None:
            now = self._clock()
            step = max(1, total // LAG_SAMPLES_PER_BATCH)
            for event in held[::step][:LAG_SAMPLES_PER_BATCH]:
                when = _epoch(event.get("_time"))
                if when is not None:
                    lags.append(max(0.0, now - when))
                times.append((when, self._published(event) if self._published else None))
        return Batch(name, indexed, size, rejected, newest, lags, times)


def first_time(state: Any, connection_id: str, request: str) -> bool:
    """Write down in the state of a connection (`state.RuntimeState`) that a request
    is counted after the fact: True the first time, False when it was written down
    before. `MeteredEngine` asks this before it counts such a request, so that it is
    counted once also when the process was started again in between.

    The newest `REQUESTS_KEPT` are kept. It is written before the request is counted:
    a process that ends between the two leaves the request uncounted, never counted
    twice. A request that a meter counted when the engine answered it (`claim`) is
    not counted either."""
    fresh: List[bool] = []

    def change(body: Dict[str, Any]) -> None:
        kept = [item for item in body.get(STATE_KEY) or [] if isinstance(item, str)]
        if request in kept or any(request in names for names in _claims(body).values()):
            return
        fresh.append(True)
        body[STATE_KEY] = (kept + [request])[-REQUESTS_KEPT:]
    state.mutate(connection_id, change)
    return bool(fresh)


def _claims(body: Dict[str, Any]) -> Dict[str, List[str]]:
    """What `claim` keeps in the state of a connection: for each meter the names of
    the requests it wrote down last. What is there and is not that is left out."""
    answered = body.get(CLAIMS_KEY)
    if not isinstance(answered, dict):
        return {}
    return dict((meter, [name for name in names if isinstance(name, str)])
                for meter, names in answered.items() if isinstance(names, list))


def claim(state: Any, connection_id: str, meter: str, requests: Any) -> None:
    """Write down in the state of a connection that `meter` counts these requests,
    each of which has a receipt, at the engine's answer: one name or a list of them.
    `first_time` then says of each that it was counted, so a receipt that a later
    process finds with a file is not counted a second time.

    What a meter wrote down before is replaced: the receipts of the requests before
    are with no file any more (see `CLAIMS_KEY`). The meters that wrote last are
    kept, `REQUESTS_KEPT` of them."""
    names = [requests] if isinstance(requests, str) else list(requests)

    def change(body: Dict[str, Any]) -> None:
        kept = _claims(body)
        kept.pop(meter, None)
        kept[meter] = names    # the meter that wrote last is the last
        for name in list(kept)[:max(0, len(kept) - REQUESTS_KEPT)]:
            del kept[name]
        body[CLAIMS_KEY] = kept
    state.mutate(connection_id, change)


def release(state: Any, connection_id: str, meter: str) -> None:
    """Forget what `meter` wrote down with `claim`: no file holds the receipts of
    those requests any more."""
    def change(body: Dict[str, Any]) -> None:
        kept = _claims(body)
        kept.pop(meter, None)
        body[CLAIMS_KEY] = kept
    state.mutate(connection_id, change)


def rfc3339(epoch: Optional[float]) -> Optional[str]:
    """Epoch seconds as `2026-12-24T10:00:00Z`, or None."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(float(epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = ["Batch", "CLAIMS_KEY", "COUNTED_KEPT", "MeteredEngine", "NORMALISED_FIELD",
           "REQUESTS_KEPT", "STATE_KEY", "TOKEN_KEY", "UNSURE_KEPT", "claim", "first_time",
           "release", "rfc3339", "source_bytes", "source_fields"]
