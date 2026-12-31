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

Written down before it is stored
--------------------------------

A process can be gone at any line: between the engine's write and its answer, between
the answer and the count, in the middle of the count. And the answer to "are these
events stored" can come long after the request: from a later run, or from the process
that is started after a restart. So what the meter can still be asked about is written
down before it can be true, and counting it is taking it out of what is written down.

An engine that goes by receipts (the chunk engine) hands the runner, before it makes a
segment part of the index, the receipt to ask about after a restart
(`checkpoint_publication`), and the runner saves it with the files of the request.
That goes through the meter. The meter gives the segment a name, has what the segment
is billed written down under that name (`intend`: see `Owed` and `write_down`), and
writes the name into the receipt (`TOKEN_KEY`), with the names of the segments before
it in the same request, which are stored whatever becomes of this one. A request the
engine could not tell of gets a name in the same way, in what its error carries
(`EngineError.pending`), which the runner saves with the files as well.

Whoever learns that a named part is stored reports it with its name (`Batch.key`): the
meter that sent the request, when the engine answers; a meter that finds the receipt
with a file after a restart and asks the engine; the pass over what has waited long
(`settle_waiting`), which asks the engine about what nobody asked about. Whoever is
told counts it only if the name is still written down, and takes the name out in the
same transaction as the count. So a part is counted once, however many learn of it and
in whatever order, and a process that is gone between two of these steps leaves
either the name, which the next one counts, or the count. What the engine says is not
stored is taken out without a count (`Batch.void`).

A part without a name is counted as it always was, when the engine answers: the
events of an engine that hands out no receipts, and a part whose name could not be
written down. For those a process that is gone between the answer and the count
leaves nothing to count them by.

Counting comes after the engine's answer and is no part of it. A meter that fails (a
state file that cannot be written, a store that is away) does not fail the request:
the engine has the events, and a caller that was told otherwise would send them
again. The failure is counted (`MeteredEngine.failures`) and handed to `on_failure`
with what was not counted; a part with a name stays written down and is counted by
the pass over what has waited.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import weakref
from collections import OrderedDict
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from trailgrep.core import TimeError, UTC, parse_rfc3339
# The rules of the ingest runner for what an engine settled: one rule, read in both
# places, so that the meter counts exactly what the runner does not send again.
from trailgrep.ingest.runner import _receipt, _settled_before, _whole
from trailgrep.query.predicate import rfc3339_micros

log = logging.getLogger(__name__)

NORMALISED_FIELD = "ecs"
#: At most this many events of one engine request have their lag measured.
LAG_SAMPLES_PER_BATCH = 40
#: At most this many requests whose outcome the engine did not know are remembered
#: with their lag samples, for the run that sent them. Whoever sent one asks about it
#: before it sends the next. What such a request is billed does not depend on this:
#: it is written down (`Owed`), and its name is in what the error carries.
UNSURE_KEPT = 16
#: Where the meter writes, in a receipt and in what the error of a request the engine
#: could not tell of carries (`EngineError.pending`), the names of the parts to count
#: when the answer comes: `{"id", "events", "bytes", "rejected", "newest"}` for the
#: part in question, `"settled"` for the named parts of the same request that are
#: stored whatever the answer, `"also"` for named parts that stand or fall with this
#: one; each of those a list of `[name, events, bytes, rejected, newest]`. The engine
#: never sees it: `resolve` is asked with what the engine itself gave.
TOKEN_KEY = "_metering"
#: At most this many names are remembered by one meter as told to `on_batch`, so that
#: a second question about one of them (a request is asked about once for each of
#: its files) tells nothing twice.
COUNTED_KEPT = 1024
#: Where the state of a connection keeps the names of the parts its own counters are
#: still to count: a list. See `write_down` and `taken`.
OWED_KEY = "metering_owed"
#: The two records a named part is counted in, as `Batch.loose` names them.
USAGE, STATE = "usage", "state"
#: How long a named part waits for whoever sent it, or whoever finds its receipt, to
#: learn what became of it, before the pass over what has waited asks the engine
#: itself (`settle_waiting`). Shorter, and a request that is still being stored is
#: asked about: the engine then cancels a segment it has not published, the request
#: fails and is sent again. Longer, and what a process that was killed did not live
#: to count shows in the usage figures that much later.
SETTLE_VARIABLE = "TRAILGREP_METERING_SETTLE_SECONDS"
DEFAULT_SETTLE_SECONDS = 300.0
SETTLE_LEAST, SETTLE_MOST = 1.0, 86400.0
#: At most this many parts are asked about in one pass: the pass runs where a request
#: is counted, and must not hold it up for long.
SETTLED_AT_ONCE = 50


def _settle_seconds() -> float:
    """`TRAILGREP_METERING_SETTLE_SECONDS`, read once when the program starts: from one
    second to one day; the default when it is not set or is no number."""
    text = os.environ.get(SETTLE_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_SETTLE_SECONDS
    except ValueError:
        found = DEFAULT_SETTLE_SECONDS
    if found != found:
        found = DEFAULT_SETTLE_SECONDS
    return max(SETTLE_LEAST, min(found, SETTLE_MOST))


SETTLE_SECONDS: float = _settle_seconds()

# The names of the parts that a request of this process is storing right now. The
# pass over what has waited leaves them alone however long they take.
_FLYING: Set[str] = set()
_FLYING_LOCK = threading.Lock()


def source_fields(event: Dict[str, Any]) -> Dict[str, Any]:
    """The event without reserved fields and without the normalised `ecs` object."""
    return {name: value for name, value in event.items()
            if name[:1] != "_" and name != NORMALISED_FIELD}


def source_bytes(event: Dict[str, Any]) -> int:
    """Bytes of one event's source fields: compact JSON, UTF-8, not escaped to ASCII."""
    return len(json.dumps(source_fields(event), separators=(",", ":"), ensure_ascii=False,
                          default=str).encode("utf-8"))


class Batch(object):
    """What the engine has of one request, or of one named part of it: all of an
    accepted one, the settled part of one that failed, or the part that was in
    question and is stored after all."""

    __slots__ = ("index", "events", "bytes", "rejected", "newest", "lags", "times",
                 "key", "void", "loose")

    def __init__(self, index: str, events: int, size: int, rejected: int,
                 newest: Optional[float], lags: List[float],
                 times: Optional[List[Tuple[Optional[float], Optional[float]]]] = None,
                 key: Optional[str] = None, void: bool = False,
                 loose: Sequence[str] = ()):
        if void:
            # Nothing of it is stored: whoever adds a batch up adds nothing.
            events = size = rejected = 0
            newest, lags, times = None, [], None
        self.index = index
        self.events = events      # events the engine indexed
        self.bytes = size         # source-field bytes of those events
        self.rejected = rejected  # events the engine refused; not billed
        self.newest = newest      # newest `_time` in the request, epoch seconds
        self.lags = lags          # seconds between event time and now, for a sample
        # For the same sample: (event time, the vendor's publish time or None).
        self.times = times or []
        # The name under which what the batch counts is written down (see the
        # module): it is counted by whoever finds the name still there, and the name
        # is taken out with the count. None for what has no name: it is counted as
        # it comes.
        self.key = key
        # True when the engine has said that the named part is not stored: the name
        # is taken out and nothing is counted. Such a batch says nothing else: its
        # figures are zero.
        self.void = void
        # The records (`USAGE`, `STATE`) in which the name could not be written
        # down, as the meter that named the part knows it: there the batch is
        # counted as one without a name. Whoever finds the name later does not know
        # this, and leaves the part out of such a record rather than count it twice.
        self.loose = tuple(loose)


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


class _Part(object):
    """A part of one request that has a name: the events `held[start:stop]`, which
    one segment holds, and what they are billed."""

    __slots__ = ("key", "start", "stop", "figures", "loose")

    def __init__(self, key: str, start: int, stop: int, figures: Dict[str, Any],
                 loose: Tuple[str, ...]):
        self.key, self.start, self.stop = key, start, stop
        self.figures, self.loose = figures, loose


class _Request(object):
    """One call of `ingest` while the engine works on it: what the receipts it hands
    out on the way are measured against."""

    __slots__ = ("name", "held", "sizes", "parts")

    def __init__(self, name: str, held: List[Dict[str, Any]]):
        self.name = name
        self.held = held
        #: The source bytes of each event, None until it is measured: once.
        self.sizes: List[Optional[int]] = [None] * len(held)
        #: The parts of the request that have a name, in the order of their events.
        self.parts: List[_Part] = []

    def size(self, start: int, stop: int) -> int:
        """The source bytes of the events `held[start:stop]`."""
        sizes, held, total = self.sizes, self.held, 0
        for at in range(start, stop):
            found = sizes[at]
            if found is None:
                found = sizes[at] = source_bytes(held[at])
            total += found
        return total


def _figures(request: _Request, start: int, stop: int, rejected: int) -> Dict[str, Any]:
    """What the events `held[start:stop]` are billed, `rejected` of them refused by
    the engine: as `MeteredEngine._batch` counts a request, without its lag samples."""
    total = stop - start
    indexed = max(0, total - rejected)
    size = request.size(start, stop)
    if rejected and total:
        size = size * indexed // total
    return {"events": indexed, "bytes": size, "rejected": rejected,
            "newest": _epoch(_newest_time(request.held[start:stop]))}


def _rest(request: _Request, start: int, stop: int, parts: List[_Part],
          rejected: int) -> Optional[Dict[str, Any]]:
    """What the events `held[start:stop]` that none of `parts` names are billed, when
    the engine refused `rejected` of all the events from `start` to `stop`; None when
    every one of them has a name."""
    gaps, at = [], start
    for part in sorted(parts, key=lambda item: item.start):
        if part.start > at:
            gaps.append((at, min(part.start, stop)))
        at = max(at, part.stop)
    if at < stop:
        gaps.append((at, stop))
    total = sum(high - low for low, high in gaps)
    if total <= 0:
        return None
    refused = rejected - sum(part.figures["rejected"] for part in parts)
    refused = max(0, min(total, refused))
    size = sum(request.size(low, high) for low, high in gaps)
    if refused:
        size = size * (total - refused) // total
    newest: Optional[float] = None
    for low, high in gaps:
        when = _epoch(_newest_time(request.held[low:high]))
        if when is not None and (newest is None or when > newest):
            newest = when
    return {"events": total - refused, "bytes": size, "rejected": refused,
            "newest": newest}


def _row(key: str, figures: Dict[str, Any]) -> List[Any]:
    """A named part as a note lists it: `[name, events, bytes, rejected, newest]`."""
    return [key, figures["events"], figures["bytes"], figures["rejected"],
            figures["newest"]]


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


def _read_rows(listed: Any) -> List[Tuple[str, int, int, int, Optional[float]]]:
    """The named parts a note lists (`_row`), as a file state gave them back. Raises
    ValueError for what cannot be those."""
    if listed is None:
        return []
    found = []
    for row in listed if isinstance(listed, (list, tuple)) else [None]:
        if not isinstance(row, (list, tuple)) or len(row) != 5 \
                or not isinstance(row[0], str) or not row[0]:
            raise ValueError("what was written down for a request the engine could not "
                             "tell of cannot be read")
        figures = _read_figures({"events": row[1], "bytes": row[2], "rejected": row[3],
                                 "newest": row[4]})
        found.append((row[0],) + figures)
    return found


class MeteredEngine(object):
    """An engine whose `ingest` reports to `on_batch` what the engine has of every
    request (see the module), and whose `resolve` reports a request the engine could
    not tell of when it turns out to be stored.

    Everything else is passed straight to the wrapped engine. When the engine rejects
    some events of a request it does not say which, so the bytes of that request are
    billed in proportion to the events it did index, rounded down; a request that the
    engine stored as several segments with receipts is billed segment by segment.

    intend: called with a name and `{"index", "events", "bytes", "rejected", "newest",
    "words"}` before the part of that name can be stored: it writes down what the part
    is billed (`write_down`), and `words` is what the engine is asked with about it.
    It returns the records the name could not be written to (`Batch.loose`), and
    raises when it could be written nowhere: the part then gets no name. Without
    `intend` the meter names the parts and writes nothing down itself: whoever saves
    the receipts does (a backfill does, for the meters of its workers).

    A name is told to `on_batch` once by one meter, also when the engine is asked
    about it once for each file of its request. `on_batch` is told as well, with
    `Batch.void`, of a named part that the engine says is not stored, so that the
    name can be taken out: such a batch counts nothing.
    """

    def __init__(self, engine: Any, on_batch: Callable[[Batch], Any],
                 clock: Optional[Callable[[], float]] = None,
                 published: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
                 on_failure: Optional[Callable[[BaseException, str, Optional[Batch]],
                                               Any]] = None,
                 intend: Optional[Callable[[str, Dict[str, Any]], Any]] = None):
        self._engine = engine
        self._on_batch = on_batch
        self._clock = clock
        # Reads the vendor's publish time from an event, for sources that carry one.
        self._published = published
        # Told when the meter failed for a request the engine has: the error, the index
        # and what was not counted (None when it could not even be measured).
        self._on_failure = on_failure
        self._intend = intend
        #: Requests the engine has and the meter failed to count.
        self.failures = 0
        #: Parts that got no name because nothing could be written down for them.
        self.unnamed = 0
        # Requests the engine failed without knowing whether they are stored, by the
        # name the meter gave what is in question: what the error carried, and what
        # the events in question would be billed, with their lag samples.
        self._unsure: "OrderedDict[str, Tuple[Any, Batch]]" = OrderedDict()
        # The names this meter has told to `on_batch`.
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
            if request.parts:
                with _FLYING_LOCK:
                    _FLYING.difference_update(part.key for part in request.parts)
        # The engine has the events. Nothing from here on may turn its answer into a
        # failure: whoever sent the events would send them again.
        try:
            rejected = 0
            if isinstance(reply, dict):  # an engine that answers nothing is taken at its word
                problem, rejected = _receipt(reply, len(held))
                if problem is not None:
                    # Not an answer the caller goes by: it sends the events again,
                    # and they are counted with the request that is accepted. What
                    # this one stored under a name stays written down, and is
                    # counted when the engine is asked about it.
                    return reply
            self._count(request, len(held), rejected)
        except Exception as failure:  # noqa: BLE001 - counted and said, never raised
            self._failed(failure, name, None)
        return reply

    def _count(self, request: _Request, stop: int, rejected: int) -> None:
        """Report the first `stop` events of a request, which the engine has settled,
        `rejected` of them refused: each named part with its name, and what has no
        name as one more. The lag samples of the request go with the first."""
        name, held = request.name, request.held
        parts = [part for part in request.parts if part.stop <= stop]
        if not parts:
            batch = self._batch(name, held[:stop], rejected, request.size(0, stop))
            if batch is not None:
                self._tell(batch)
            return
        batches = [Batch(name, part.figures["events"], part.figures["bytes"],
                         part.figures["rejected"], part.figures["newest"], [],
                         key=part.key, loose=part.loose) for part in parts]
        rest = _rest(request, 0, stop, parts, rejected)
        if rest is not None:
            batches.append(Batch(name, rest["events"], rest["bytes"], rest["rejected"],
                                 rest["newest"], []))
        batches[0].lags, batches[0].times = self._samples(held[:stop])
        for batch in batches:
            self._tell(batch)

    def _tell(self, batch: Batch) -> None:
        """Hand one batch to `on_batch`: a named one once. A count that fails is
        counted and said (`_failed`), and never raised: this runs where an error would
        be taken for the engine's."""
        key = batch.key
        if key is not None:
            with self._lock:
                if key in self._counted:
                    return
        try:
            self._on_batch(batch)
        except Exception as failure:  # noqa: BLE001 - counted and said, never raised
            self._failed(failure, batch.index, batch)
            return
        if key is not None:
            with self._lock:
                self._counted[key] = True
                while len(self._counted) > COUNTED_KEPT:
                    self._counted.popitem(last=False)

    def _noting(self, save: Callable[..., Any]) -> Callable[..., Any]:
        """What the engine calls, in place of the runner's `save`, before it makes a
        segment part of the index: `save` with the receipt, and in the receipt the
        name under which the segment is counted (see the module). `known` events of
        the request, from the first, are settled by then, `rejected` of them refused;
        the receipt says how many the segment adds."""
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
            return save(noted, known, rejected, *more)
        return noting

    def _note(self, request: _Request, pending: Any, known: Any, rejected: Any) -> Any:
        """The receipt `pending` with the name the meter gives its segment, as a table
        of its own; `pending` itself when it does not say what
        `_Batcher._before_publish` goes by, which then refuses it, and when nothing
        could be written down for the segment."""
        held = request.held
        settled, turned = _whole(known), _whole(rejected)
        accepted = _whole(pending.get("accepted")) if isinstance(pending, dict) else None
        refused = _whole(pending.get("rejected", 0)) if isinstance(pending, dict) else None
        if settled is None or turned is None or accepted is None or refused is None \
                or not settled < accepted <= len(held) or turned > settled \
                or not turned <= refused <= turned + accepted - settled:
            return pending
        figures = _figures(request, settled, accepted, refused - turned)
        key = os.urandom(8).hex()
        loose = self._write_down(key, request.name, figures, pending)
        if loose is None:
            return pending
        # A segment that is written a second time has a receipt of its own: what the
        # first was named stays written down until the engine says that it is void.
        again = [part for part in request.parts
                 if not (part.stop <= settled or part.start >= accepted)]
        if again:
            request.parts = [part for part in request.parts if part not in again]
            with _FLYING_LOCK:
                _FLYING.difference_update(part.key for part in again)
        note = dict(figures, id=key)
        before = [_row(part.key, part.figures) for part in request.parts
                  if part.stop <= settled]
        if before:
            # Stored by the segments before this one whatever becomes of it.
            note["settled"] = before
        if loose:
            note["loose"] = list(loose)
        request.parts.append(_Part(key, settled, accepted, figures, loose))
        request.parts.sort(key=lambda part: part.start)
        with _FLYING_LOCK:
            _FLYING.add(key)
        noted = dict(pending)
        noted[TOKEN_KEY] = note
        return noted

    def _write_down(self, key: str, name: str, figures: Dict[str, Any],
                    words: Any) -> Optional[Tuple[str, ...]]:
        """Have what a part is billed written down under its name, before it can be
        stored (`intend`). Returns the records it could not be written to; None when
        it could be written nowhere, and the part is to go without a name."""
        if self._intend is None:
            return ()
        try:
            return tuple(self._intend(key, dict(figures, index=name, words=words)) or ())
        except Exception as failure:  # noqa: BLE001 - the meter is no part of the request
            with self._lock:
                self.unnamed += 1
                first = self.unnamed == 1
            if first:
                log.warning("metering: what a request into %s is billed could not be "
                            "written down before it was stored (%s: %s). Such a request "
                            "is counted when the engine answers it; one that a stop of "
                            "the process cuts off in between is not counted.",
                            name, type(failure).__name__, failure)
            return None

    def resolve(self, name: str, pending: Any) -> Any:
        """What became of a request the engine could not tell of (`EngineError.unknown`
        and `pending`, see `engine.contract`). When the engine says that its events
        are stored, the request is reported now, as an accepted one is: whoever asked
        does not send the events again, so no later request reports them.

        `pending` is what the error carried, or the receipt the engine handed out
        before it published (`_noting`), or what a file state gave back of either: it
        names the parts to report (`TOKEN_KEY`). The engine is asked with its own
        words, without that. A part is reported once by one meter, however often and
        for however many of its files it is asked about, and is counted once by
        however many meters report it (`Batch.key`)."""
        noted = pending.get(TOKEN_KEY) if isinstance(pending, dict) else None
        asked = pending
        if noted is not None:
            asked = dict((key, value) for key, value in pending.items() if key != TOKEN_KEY)
        verdict = self._engine.resolve(name, asked)
        if noted is None or (verdict is not True and verdict is not False):
            return verdict   # nothing was written down for it, or it is still not known
        try:
            batches = self._settle(name, pending, noted, verdict)
        except Exception as failure:  # noqa: BLE001 - the verdict is the answer
            self._failed(failure, name, None)
            return verdict
        for batch in batches:
            self._tell(batch)
        return verdict

    def _settle(self, name: str, pending: Any, noted: Any, stored: bool) -> List[Batch]:
        """The engine has said what became of what `noted` names: forget what was
        kept for the question, and return what is to be reported now. The named parts
        of the same request that were stored before (`settled` of a receipt) are
        reported as stored whatever the answer; the part in question, and the named
        parts that stand or fall with it (`also`), as stored or as void."""
        if not isinstance(noted, dict):
            raise ValueError("what was written down for a request the engine could not "
                             "tell of cannot be read")
        batches = [Batch(name, events, size, rejected, newest, [], key=key)
                   for key, events, size, rejected, newest
                   in _read_rows(noted.get("settled"))]
        batches.extend(Batch(name, events, size, rejected, newest, [], key=key,
                             void=not stored)
                       for key, events, size, rejected, newest
                       in _read_rows(noted.get("also")))
        ident = noted.get("id")
        if ident is None:
            return batches
        if not isinstance(ident, str) or not ident:
            raise ValueError("what was written down for a request the engine could not "
                             "tell of cannot be read")
        with self._lock:
            kept = self._unsure.pop(ident, None)
        mine = kept is not None and kept[0] is pending
        if noted.get("loose") is True:
            # Nothing is written down for it anywhere. The meter that sent the
            # request counts it, once; a meter that finds it later cannot know
            # whether that one did, and leaves it out.
            if stored and mine:
                with self._lock:
                    first = ident not in self._counted
                    self._counted[ident] = True
                if first:
                    batches.append(kept[1])   # type: ignore[index]
            return batches
        events, size, rejected, newest = _read_figures(noted)
        if mine and stored:
            batch = kept[1]   # type: ignore[index]  # its lag samples still hold
        else:
            batch = Batch(name, events, size, rejected, newest, [], key=ident,
                          void=not stored)
        batches.append(batch)
        return batches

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
        held = request.held
        known, refused = _settled_before(err, len(held)) or (0, 0)
        if known:
            try:
                self._count(request, known, refused)
            except Exception as failure:  # noqa: BLE001 - counted and said, never raised
                self._failed(failure, request.name, None)
        self._remember(request, err, known, refused)

    def _remember(self, request: _Request, err: BaseException, known: int,
                  refused: int) -> None:
        """Name what is in question when the engine does not know whether a request
        is stored and says how to find out. `pending` counts the events the engine had
        taken, from the first, and how many of those it rejected; the first `known` of
        them are settled, `refused` of those rejected, and are counted already. What
        `pending` cannot say (`ingest.runner._Batcher._resolved` reads it the same
        way) is not asked about by the caller, and is left as it is.

        The segments in question that have a name keep it (`also`): they were written
        down when the engine handed out their receipts. What has no name gets one
        now, before the caller saves what the error carries."""
        name, held = request.name, request.held
        pending = getattr(err, "pending", None)
        if not getattr(err, "unknown", False) or not isinstance(pending, dict):
            return
        accepted = _whole(pending.get("accepted"))
        rejected = _whole(pending.get("rejected", 0))
        if accepted is None or not known <= accepted <= len(held) or rejected is None \
                or not refused <= rejected <= refused + accepted - known:
            return
        named = [part for part in request.parts
                 if known <= part.start and part.stop <= accepted]
        rest = _rest(request, known, accepted, named, rejected - refused)
        if not named and rest is None:
            return   # nothing is in question
        note: Dict[str, Any] = {}
        batch = None
        if named:
            note["also"] = [_row(part.key, part.figures) for part in named]
        if rest is not None:
            key = os.urandom(8).hex()
            loose = self._write_down(key, name, rest, pending)
            note.update(rest, id=key)
            if loose is None:
                note["loose"] = True
            elif loose:
                note["loose"] = list(loose)
            lags, times = self._samples(held[known:accepted])
            batch = Batch(name, rest["events"], rest["bytes"], rest["rejected"],
                          rest["newest"], lags, times,
                          key=None if loose is None else key, loose=loose or ())
        noted = dict(pending)
        noted[TOKEN_KEY] = note
        try:
            # A table of its own: what the engine made is left as the engine made it.
            err.pending = noted  # type: ignore[attr-defined]
        except AttributeError:
            pending[TOKEN_KEY] = note
            noted = pending
        if batch is not None:
            with self._lock:
                self._unsure[note["id"]] = (noted, batch)
                while len(self._unsure) > UNSURE_KEPT:
                    self._unsure.popitem(last=False)

    def _samples(self, held: List[Dict[str, Any]]
                 ) -> Tuple[List[float], List[Tuple[Optional[float], Optional[float]]]]:
        """For a sample of these events: how long after its time each was indexed,
        and `(event time, the vendor's publish time or None)`."""
        lags: List[float] = []
        times: List[Tuple[Optional[float], Optional[float]]] = []
        if self._clock is not None and held:
            now = self._clock()
            step = max(1, len(held) // LAG_SAMPLES_PER_BATCH)
            for event in held[::step][:LAG_SAMPLES_PER_BATCH]:
                when = _epoch(event.get("_time"))
                if when is not None:
                    lags.append(max(0.0, now - when))
                times.append((when, self._published(event) if self._published else None))
        return lags, times

    def _batch(self, name: str, held: List[Dict[str, Any]], rejected: int,
               size: Optional[int] = None) -> Optional[Batch]:
        """What a request of these events is billed, `rejected` of them refused by the
        engine; None for a request without events. size: the source bytes of the
        events, where they are measured already."""
        total = len(held)
        if not total:
            return None
        if size is None:
            size = sum(source_bytes(event) for event in held)
        indexed = max(0, total - rejected)
        if rejected:
            size = size * indexed // total
        lags, times = self._samples(held)
        return Batch(name, indexed, size, rejected, _epoch(_newest_time(held)), lags, times)


# -- what is written down ---------------------------------------------------------------

_TABLE = ("CREATE TABLE IF NOT EXISTS usage_owed ("
          "key TEXT PRIMARY KEY, at REAL NOT NULL, asked REAL NOT NULL, "
          "body TEXT NOT NULL)")


class Owed(object):
    """What the usage record is owed: the named parts that may be stored and are not
    counted yet, in the metadata store, which holds the usage counters as well. A
    part is counted by taking it out (`take`), in one transaction with the counters.

    One row for each part: its name, when it was written down, when the engine was
    last asked about it by the pass over what has waited, and
    `{"index", "events", "bytes", "rejected", "newest", "words", ...}`: what it is
    billed, what the engine is asked with, and whatever else the one who wrote it
    needs to count it (a server writes the connection and the source type). Rows are
    no store records: no version, no audit event.
    """

    def __init__(self, store: Any):
        self.store = store
        self._lock = threading.Lock()
        self._next: Optional[float] = None   # when the next pass is due

    @staticmethod
    def _table(conn: Any) -> None:
        # Every time, not once: a part may be written down inside a transaction that
        # is undone, and the table made there is undone with it.
        conn.execute(_TABLE)

    def add(self, key: str, entry: Dict[str, Any], now: float) -> None:
        """Write a part down under its name. A name that is there stays as it is."""
        text = json.dumps(entry, separators=(",", ":"), sort_keys=True, default=str)
        with self.store.transaction() as conn:
            self._table(conn)
            conn.execute("INSERT OR IGNORE INTO usage_owed (key, at, asked, body) "
                         "VALUES (?, ?, 0, ?)", (key, float(now), text))

    def take(self, key: str,
             count: Optional[Callable[[Dict[str, Any]], Any]] = None
             ) -> Optional[Dict[str, Any]]:
        """Take a part out and count it, as one change: `count` is called with what
        was written down, inside the transaction that removes it, so that what it adds
        to the store is there if and only if the name is gone. Returns what was
        written down, or None when the name is not there: the part was counted, or
        the engine said that it is not stored. Raises what the store or `count`
        raises, and then nothing has changed."""
        with self.store.transaction() as conn:
            self._table(conn)
            row = conn.execute("SELECT body FROM usage_owed WHERE key = ?",
                               (key,)).fetchone()
            if row is None:
                return None
            conn.execute("DELETE FROM usage_owed WHERE key = ?", (key,))
            try:
                entry = json.loads(row[0])
            except ValueError:
                entry = {}
            if count is not None:
                count(entry if isinstance(entry, dict) else {})
        return entry if isinstance(entry, dict) else {}

    def waiting(self, before: Optional[float] = None,
                limit: int = 1000) -> List[Tuple[str, Dict[str, Any]]]:
        """The parts written down at or before `before` (all of them without it), the
        one the engine was asked about longest ago first: `(name, what was written)`."""
        with self.store.transaction() as conn:
            self._table(conn)
            rows = conn.execute(
                "SELECT key, body FROM usage_owed WHERE at <= ? ORDER BY asked, at, key "
                "LIMIT ?", (float("inf") if before is None else float(before),
                            max(1, int(limit)))).fetchall()
        found = []
        for key, text in rows:
            try:
                entry = json.loads(text)
            except ValueError:
                entry = None
            found.append((key, entry if isinstance(entry, dict) else {}))
        return found

    def asked(self, key: str, now: float) -> None:
        """The engine was asked about a part and could not tell: the next pass asks
        about the others first."""
        with self.store.transaction() as conn:
            self._table(conn)
            conn.execute("UPDATE usage_owed SET asked = ? WHERE key = ?", (float(now), key))

    def due(self, now: float) -> bool:
        """Whether it is time for a pass over what has waited: the first time it is
        asked, and then a tenth of `SETTLE_SECONDS` after each pass."""
        with self._lock:
            if self._next is not None and self._next - SETTLE_SECONDS <= now < self._next:
                return False
            self._next = now + SETTLE_SECONDS / 10.0
            return True


_OWED: "weakref.WeakKeyDictionary[Any, Owed]" = weakref.WeakKeyDictionary()
_OWED_LOCK = threading.Lock()


def owed(store: Any) -> Owed:
    """The `Owed` of a metadata store: one for all who count into that store in this
    process, so that they share one pass over what has waited."""
    with _OWED_LOCK:
        found = _OWED.get(store)
        if found is None:
            found = _OWED[store] = Owed(store)
        return found


def write_down(store: Any, state: Any, connection_id: Optional[str], key: str,
               entry: Dict[str, Any], now: float) -> Tuple[str, ...]:
    """Write down what a named part is billed, before it can be stored: in the
    metadata store (`Owed`), and its name in the state of the connection it belongs
    to (`state.RuntimeState`, under `OWED_KEY`), whose own counters count it apart.
    What `MeteredEngine` takes as `intend`.

    The store first: every name in the state of a connection is in the store as
    well, so the pass over what the store has waiting finds all that is left over.
    Raises when the store cannot be written, and then nothing is written down.
    Returns the records the name is not in: `(STATE,)` when the state of the
    connection could not be written."""
    owed(store).add(key, entry, now)
    if not connection_id:
        return ()

    def change(body: Dict[str, Any]) -> None:
        names = [name for name in body.get(OWED_KEY) or [] if isinstance(name, str)]
        if key not in names:
            names.append(key)
        body[OWED_KEY] = names
    try:
        state.mutate(connection_id, change)
    except Exception:  # noqa: BLE001 - the store has it: the usage record is exact
        return (STATE,)
    return ()


def taken(body: Dict[str, Any], batch: Batch) -> bool:
    """Inside a change of a connection's state (`RuntimeState.mutate`): whether the
    counters of the connection are to count this batch, or have its name taken out
    for a part that is not stored. True for a batch without a name; for a named one,
    when the name is still there, and then it is taken out: the change that counts
    the batch removes the name with it. False when the name is gone: this process or
    another counted the part before."""
    if batch.key is None or STATE in batch.loose:
        return True
    names = body.get(OWED_KEY)
    if not isinstance(names, list) or batch.key not in names:
        return False
    names = [name for name in names if name != batch.key]
    if names:
        body[OWED_KEY] = names
    else:
        body.pop(OWED_KEY, None)
    return True


def named(request: Any) -> Optional[Tuple[str, Dict[str, Any]]]:
    """The name of the part in question in a receipt, or in what the error of a
    request the engine could not tell of carried, as a runner saves it with a file:
    `(name, what `write_down` writes for it)`. None when it names no part of its
    own, and when what it says of it cannot be read. For the one that saves such
    receipts and writes the names down itself (`MeteredEngine`, without `intend`)."""
    note = request.get(TOKEN_KEY) if isinstance(request, dict) else None
    key = note.get("id") if isinstance(note, dict) else None
    if not isinstance(key, str) or not key or note.get("loose") is True:
        return None
    try:
        events, size, rejected, newest = _read_figures(note)
    except ValueError:
        return None
    words = dict((name, value) for name, value in request.items() if name != TOKEN_KEY)
    return key, {"index": request.get("index"), "events": events, "bytes": size,
                 "rejected": rejected, "newest": newest, "words": words}


def batch_of(key: str, entry: Dict[str, Any], stored: bool) -> Batch:
    """The batch that reports a part as it was written down (`Owed`), now that the
    engine has said whether it is stored. Raises ValueError for what cannot be read."""
    events, size, rejected, newest = _read_figures(entry)
    return Batch(str(entry.get("index") or ""), events, size, rejected, newest, [],
                 key=key, void=not stored)


def settle_waiting(waiting: Owed, engine: Any, now: float,
                   settle: Callable[[str, Dict[str, Any], bool], Any],
                   limit: int = SETTLED_AT_ONCE) -> int:
    """The pass over what has waited: ask the engine about the parts that were
    written down more than `SETTLE_SECONDS` ago and that nobody has counted or
    cancelled, and hand each one the engine can tell of to `settle(name, what was
    written down, whether it is stored)`. Returns how many were handed over.

    Those are the parts of a process that was gone before it learned what became of
    them, where no file is left that holds the receipt (the next run of a file asks
    by itself); and the parts whose count failed when the engine answered. The engine
    is asked with its own words, as a runner asks after a restart: for a receipt that
    was never published the answer cancels it, for good. The parts a request of this
    process is storing right now are left alone. At most `limit` parts in one pass,
    and a pass only when one is due (`Owed.due`): the caller calls this wherever it
    counts.

    A part that `settle` fails for stays written down and does not hold up the
    others: it is asked about last the next time, and what `settle` raised for the
    first such part is raised when the pass is over."""
    if not waiting.due(now):
        return 0
    resolve = getattr(engine, "resolve", None)
    if not callable(resolve):
        return 0
    done = 0
    failure: Optional[BaseException] = None
    for key, entry in waiting.waiting(now - SETTLE_SECONDS, limit):
        with _FLYING_LOCK:
            if key in _FLYING:
                continue
        verdict = None
        try:
            verdict = resolve(entry.get("index"), entry.get("words"))
        except Exception:  # noqa: BLE001 - it cannot tell now: the next pass asks again
            verdict = None
        if verdict is True or verdict is False:
            try:
                settle(key, entry, verdict)
                done += 1
                continue
            except Exception as err:  # noqa: BLE001 - raised below, after the others
                if failure is None:
                    failure = err
        waiting.asked(key, now)
    if failure is not None:
        raise failure
    return done


def rfc3339(epoch: Optional[float]) -> Optional[str]:
    """Epoch seconds as `2026-12-24T10:00:00Z`, or None."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(float(epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = ["Batch", "COUNTED_KEPT", "MeteredEngine", "NORMALISED_FIELD", "OWED_KEY",
           "Owed", "SETTLE_SECONDS", "SETTLE_VARIABLE", "STATE", "TOKEN_KEY",
           "UNSURE_KEPT", "USAGE", "batch_of", "named", "owed", "rfc3339",
           "settle_waiting", "source_bytes", "source_fields", "taken", "write_down"]
