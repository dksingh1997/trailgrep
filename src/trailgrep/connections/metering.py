"""The price meter: bytes ingested, counted when the engine accepts an event.

`docs/spec/product.md`, section 8: the one meter is GB ingested, "the uncompressed size
in bytes of each event's source fields as indexed (before we add normalised fields)".
Here that is the length of the event as compact UTF-8 JSON after leaving out

- every reserved field (their names start with `_`: `_time`, `_type`, `_id`, `_file`,
  `_ingest_time`, `_all`; source keys can never start with `_`, ingest renames them), and
- `ecs`, the normalised fields Trailgrep adds.

Fields a transform step adds or removes are part of the event as indexed, so they
count or stop counting. `MeteredEngine` wraps the engine and reports each request the
engine accepted, never one it refused, so an event that is sent twice after an engine
failure is billed once. A request the engine could not tell of, and that it later
says is stored (`resolve`), is reported then: its events are not sent again.

Counting comes after the engine's answer and is no part of it. A meter that fails (a
state file that cannot be written, a store that is away) does not fail the request:
the engine has the events, and a caller that was told otherwise would send them
again. The failure is counted (`MeteredEngine.failures`) and handed to `on_failure`
with what was not counted.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from trailgrep.core import TimeError, UTC, parse_rfc3339
from trailgrep.query.predicate import rfc3339_micros

NORMALISED_FIELD = "ecs"
#: At most this many events of one engine request have their lag measured.
LAG_SAMPLES_PER_BATCH = 40
#: At most this many requests whose outcome the engine did not know are remembered,
#: for `resolve`. Whoever sent one asks about it before it sends the next.
UNSURE_KEPT = 16


def source_fields(event: Dict[str, Any]) -> Dict[str, Any]:
    """The event without reserved fields and without the normalised `ecs` object."""
    return {name: value for name, value in event.items()
            if name[:1] != "_" and name != NORMALISED_FIELD}


def source_bytes(event: Dict[str, Any]) -> int:
    """Bytes of one event's source fields: compact JSON, UTF-8, not escaped to ASCII."""
    return len(json.dumps(source_fields(event), separators=(",", ":"), ensure_ascii=False,
                          default=str).encode("utf-8"))


class Batch(object):
    """What one accepted engine request held."""

    __slots__ = ("index", "events", "bytes", "rejected", "newest", "lags", "times")

    def __init__(self, index: str, events: int, size: int, rejected: int,
                 newest: Optional[float], lags: List[float],
                 times: Optional[List[Tuple[Optional[float], Optional[float]]]] = None):
        self.index = index
        self.events = events      # events the engine indexed
        self.bytes = size         # source-field bytes of those events
        self.rejected = rejected  # events the engine refused; not billed
        self.newest = newest      # newest `_time` in the request, epoch seconds
        self.lags = lags          # seconds between event time and now, for a sample
        # For the same sample: (event time, the vendor's publish time or None).
        self.times = times or []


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


class MeteredEngine(object):
    """An engine whose `ingest` reports every accepted request to `on_batch`.

    Everything else is passed straight to the wrapped engine. When the engine rejects
    some events of a request it does not say which, so the bytes of that request are
    billed in proportion to the events it did index, rounded down.
    """

    def __init__(self, engine: Any, on_batch: Callable[[Batch], Any],
                 clock: Optional[Callable[[], float]] = None,
                 published: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
                 on_failure: Optional[Callable[[BaseException, str, Optional[Batch]],
                                               Any]] = None):
        self._engine = engine
        self._on_batch = on_batch
        self._clock = clock
        # Reads the vendor's publish time from an event, for sources that carry one.
        self._published = published
        # Told when the meter failed for a request the engine has: the error, the index
        # and what was not counted (None when it could not even be measured).
        self._on_failure = on_failure
        #: Requests the engine has and the meter failed to count.
        self.failures = 0
        # Requests the engine failed without knowing whether they are stored: what its
        # error carried (`pending`), by identity, to what the request would be billed.
        self._unsure: Dict[int, Tuple[Any, Optional[Batch]]] = {}
        self._lock = threading.Lock()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._engine, name)

    def ingest(self, name: str, events: Iterable[Dict[str, Any]], *args: Any,
               **kwargs: Any) -> Dict[str, int]:
        held = events if isinstance(events, list) else list(events)
        try:
            reply = self._engine.ingest(name, held, *args, **kwargs)
        except Exception as err:
            try:
                self._remember(name, held, err)
            except Exception as failure:  # noqa: BLE001 - the caller needs the engine's error
                self._failed(failure, name, None)
            raise                # nothing billed, unless `resolve` finds it stored
        # The engine has the events. Nothing from here on may turn its answer into a
        # failure: whoever sent the events would send them again.
        batch = None
        try:
            rejected = int(reply.get("rejected") or 0) if isinstance(reply, dict) else 0
            batch = self._batch(name, held, rejected)
            if batch is not None:
                self._on_batch(batch)
        except Exception as failure:  # noqa: BLE001 - counted and said, never raised
            self._failed(failure, name, batch)
        return reply

    def resolve(self, name: str, pending: Any) -> Any:
        """What became of a request the engine could not tell of (`EngineError.unknown`
        and `pending`, see `engine.contract`). When the engine says that its events
        are stored, the request is reported now, as an accepted one is: whoever asked
        does not send the events again, so no later request reports them."""
        verdict = self._engine.resolve(name, pending)
        if verdict is not None:
            with self._lock:
                kept = self._unsure.pop(id(pending), None)
            if verdict is True and kept is not None and kept[0] is pending \
                    and kept[1] is not None:
                try:
                    self._on_batch(kept[1])
                except Exception as failure:  # noqa: BLE001 - the verdict is the answer
                    self._failed(failure, name, kept[1])
        return verdict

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

    def _remember(self, name: str, held: List[Dict[str, Any]], err: BaseException) -> None:
        """Keep what a request would be billed when the engine does not know whether
        it is stored and says how to find out. `pending` counts the events the engine
        had taken, from the first, and how many of those it rejected."""
        pending = getattr(err, "pending", None)
        if not getattr(err, "unknown", False) or not isinstance(pending, dict):
            return
        accepted, rejected = pending.get("accepted"), pending.get("rejected") or 0
        for count in (accepted, rejected):
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                return
        if accepted > len(held) or rejected > accepted:
            return
        batch = self._batch(name, held[:accepted], rejected)
        with self._lock:
            self._unsure[id(pending)] = (pending, batch)
            while len(self._unsure) > UNSURE_KEPT:
                del self._unsure[next(iter(self._unsure))]

    def _batch(self, name: str, held: List[Dict[str, Any]], rejected: int) -> Optional[Batch]:
        """What a request of these events is billed, `rejected` of them refused by the
        engine; None for a request without events."""
        total = len(held)
        if not total:
            return None
        size = sum(source_bytes(event) for event in held)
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


def rfc3339(epoch: Optional[float]) -> Optional[str]:
    """Epoch seconds as `2026-12-24T10:00:00Z`, or None."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(float(epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = ["Batch", "MeteredEngine", "NORMALISED_FIELD", "UNSURE_KEPT", "rfc3339",
           "source_bytes", "source_fields"]
