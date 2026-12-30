"""Move events from a stream into object storage, at least once.

A `StreamRunner` reads batches from a source (Kafka or Kinesis) and hands every event to
a `PushBuffer`, which writes gzipped newline-delimited JSON objects. The normal ingest
path picks those objects up, so every log is in object storage before it is indexed.

Two rules make this safe:

- At-least-once. A position is committed to the source's checkpoint store only after the
  object holding the events up to that position was written, and, where the buffer
  remembers its objects for a later step (`RecordingBuffer`), remembered: the buffer
  fails every call until it is. A crash therefore re-reads some events; it never
  skips any.
- Back-pressure. The runner does not read from the stream while the store is refusing
  writes or while an earlier batch is still waiting to be buffered, so what it holds in
  memory is bounded by the buffer size plus one poll.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Optional

from .state import StreamBatch

log = logging.getLogger("trailgrep.streams")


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

    def as_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


class StreamRunner(object):
    """Reads from `source`, writes through `buffer`, commits what is stored.

    source: anything with `poll()`, `commit(positions)` and `close()`; see
        `trailgrep.streams.state.StreamSource`.
    buffer: a `trailgrep.ingest.push.PushBuffer` (anything with `add`, `flush`,
        `flush_if_due` and `__len__`).
    idle_sleep: pause after a round that read nothing.
    max_backoff: longest pause after repeated failures.
    sleep: replaceable in tests.
    """

    def __init__(self, source: Any, buffer: Any, idle_sleep: float = 0.5,
                 max_backoff: float = 60.0, sleep: Callable[[float], None] = time.sleep):
        self.source = source
        self.buffer = buffer
        self.idle_sleep = idle_sleep
        self.max_backoff = max_backoff
        self._sleep = sleep
        self.stats = RunnerStats()
        # Batches read but not yet fully buffered: [batch, index of the next event].
        self._backlog: Deque[List[Any]] = deque()
        # Positions of batches that are fully buffered but not yet in an object.
        self._pending: Dict[str, str] = {}
        self._store_failed = False
        self._failures = 0

    @property
    def blocked(self) -> bool:
        """True while the object store is refusing writes."""
        return self._store_failed

    def _commit(self) -> None:
        """Commit the positions whose events are now all in object storage."""
        if not self._pending:
            return
        self.source.commit(dict(self._pending))
        self._pending.clear()  # only reached when the commit succeeded
        self.stats.commits += 1

    def _store_problem(self, err: Exception) -> None:
        self._store_failed = True
        self.stats.store_errors += 1
        self.stats.last_error = "%s: %s" % (type(err).__name__, err)
        log.warning("object store refused a write; reading from the stream is paused: %s",
                    self.stats.last_error)

    def _drain(self) -> int:
        """Hand backlog events to the buffer. Stops at the first store failure."""
        added = 0
        while self._backlog:
            entry = self._backlog[0]
            batch: StreamBatch = entry[0]
            while entry[1] < len(batch.events):
                event = batch.events[entry[1]]
                held = len(self.buffer)
                try:
                    key = self.buffer.add(event)
                except Exception as err:
                    # The buffer keeps an event whose flush failed, and an event can be
                    # in an object that was written and could not be remembered (the
                    # error is then marked `taken`). Neither is added twice.
                    if len(self.buffer) > held or getattr(err, "taken", False):
                        entry[1] += 1
                        added += 1
                    self._store_problem(err)
                    self.stats.events += added
                    return added
                entry[1] += 1
                added += 1
                if key:
                    self.stats.objects += 1
                    self._commit()  # every batch before this one is stored
            self._backlog.popleft()
            self._pending.update(batch.positions)
            if len(self.buffer) == 0:
                self._commit()  # this batch is stored too
        self.stats.events += added
        return added

    def step(self) -> int:
        """One round: retry a failed write, read, buffer, flush what is due, commit.

        Returns the number of events buffered. Raises whatever the source raises; a
        store failure is not raised, it sets `blocked` and is retried on the next step.
        """
        if self._store_failed:
            try:
                key = self.buffer.flush()
            except Exception as err:
                self._store_problem(err)
                return 0
            self._store_failed = False
            if key:
                self.stats.objects += 1
            self._commit()  # every fully buffered batch is stored now
        if not self._backlog:
            self.stats.polls += 1
            for batch in self.source.poll():
                self._backlog.append([batch, 0])
        added = self._drain()
        if self._store_failed:
            return added
        try:
            key = self.buffer.flush_if_due()
        except Exception as err:
            self._store_problem(err)
            return added
        if key:
            self.stats.objects += 1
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
        """Write what is buffered, commit it, and close the source.

        If the store still refuses the write, nothing is committed; the events are read
        again after the next start.
        """
        try:
            key = self.buffer.flush()
            if key:
                self.stats.objects += 1
            self._commit()
        except Exception as err:
            self._store_problem(err)
        finally:
            self.source.close()


__all__ = ["RunnerStats", "StreamRunner"]
