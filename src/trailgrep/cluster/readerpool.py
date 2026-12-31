"""Bound request count and bytes before reading scan bodies into memory."""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from contextlib import contextmanager
from typing import Iterator

from .. import searchguard
from . import telemetry


class Busy(Exception):
    """This reader cannot accept a new share now. Another can answer it."""


def _limit(variable: str, default: int, least: int, most: int) -> int:
    text = os.environ.get(variable, "").strip() or str(default)
    if not text.isascii() or not text.isdigit() or len(text) > 12 or not least <= int(text) <= most:
        raise ValueError("%s must be between %d and %d" % (variable, least, most))
    return int(text)


class ReaderPool:
    """FIFO admission to shared chunk workers. Control requests bypass this queue.

    A request that waited starts under the rules of one that did not: when a place
    comes free, the first of the queue is started only if the node would take new work
    then (`_may_start`). While the node is under pressure, or one of its requests is
    stuck, the queue waits, and a request whose wait runs out is told to go elsewhere.
    Pressure that ends is seen without a notice: a request with a caller to watch wakes
    four times a second (`searchguard.wait_time`)."""

    def __init__(self) -> None:
        self.capacity = _limit("TRAILGREP_READER_MAX_INFLIGHT", 8, 1, 256)
        self.queue_capacity = _limit("TRAILGREP_READER_QUEUE_SIZE", 32, 0, 1024)
        self.byte_capacity = _limit(
            "TRAILGREP_READER_MAX_INFLIGHT_BYTES", 128 << 20, 1, 16 << 30)
        self.queue_seconds = _limit("TRAILGREP_READER_QUEUE_TIMEOUT_MS", 1000, 1, 60000) / 1000
        self.timeout = _limit("TRAILGREP_READER_TASK_TIMEOUT_SECONDS", 120, 1, 3600)
        self.closing = threading.Event()
        self._cv = threading.Condition()
        self._queue: deque = deque()
        self._active: dict = {}
        self._queued_bytes = 0
        self._bytes = 0
        self._totals = dict.fromkeys(("completed_total", "failed_total", "rejected_total",
                                     "timed_out_total", "cancelled_total"), 0)

    def _places(self, pressure: bool) -> int:
        """How many requests may run at once: half as many while the node is under
        pressure, and never fewer than one."""
        return max(1, self.capacity // 2) if pressure else self.capacity

    def _stuck(self) -> bool:
        """Whether a request has run for longer than any request may."""
        return bool(self._active) and \
            time.monotonic() - min(self._active.values()) >= self.timeout

    def _may_start(self, pressure: bool) -> bool:
        """Whether work may begin now. The one rule for a request that just arrived
        and for the first of the queue when a place comes free."""
        return not self._stuck() and len(self._active) < self._places(pressure)

    def _available(self, size: int, pressure: bool) -> bool:
        if self.closing.is_set() or self._bytes + self._queued_bytes + size > self.byte_capacity:
            return False
        if self._stuck():
            return False
        if pressure and len(self._active) >= self._places(True):
            return False
        return ((not self._queue and len(self._active) < self.capacity)
                or len(self._queue) < self.queue_capacity)

    def ready(self) -> bool:
        pressure = telemetry.pressure()
        with self._cv:
            return self._available(1, pressure)

    def stats(self) -> dict:
        with self._cv:
            now = time.monotonic()
            return dict(self._totals, active=len(self._active), capacity=self.capacity,
                        queued=len(self._queue), queue_capacity=self.queue_capacity,
                        queued_bytes=self._queued_bytes, inflight_bytes=self._bytes,
                        byte_capacity=self.byte_capacity,
                        oldest_queued_seconds=now - self._queue[0][1] if self._queue else 0,
                        oldest_active_seconds=now - min(self._active.values(), default=now))

    def _admit(self, ticket: object, size: int, started: float, pressure: bool) -> float:
        with self._cv:
            if not self._available(size, pressure):
                raise Busy
            if self._queue or len(self._active) >= self.capacity:
                waiting = (ticket, started)
                self._queue.append(waiting)
                self._queued_bytes += size
                try:
                    while True:
                        left = started + self.queue_seconds - time.monotonic()
                        if self.closing.is_set() or left <= 0:
                            raise Busy
                        # Looked at again now, and not as it was on arrival: under
                        # pressure the queue must not fill the places that a request
                        # which just arrived is refused. The deadline and the caller
                        # were checked after the wait below, with nothing in between.
                        if self._queue[0] == waiting and \
                                self._may_start(telemetry.pressure()):
                            break
                        self._cv.wait(searchguard.wait_time(left))
                        searchguard.check()
                finally:
                    self._queue.remove(waiting)
                    self._queued_bytes -= size
                    self._cv.notify_all()
            entered = self._active[ticket] = time.monotonic()
            self._bytes += size
            return entered

    @contextmanager
    def request(self, size: int) -> Iterator[None]:
        ticket = object()
        started = time.monotonic()
        entered = None
        outcome = "failed_total"
        try:
            entered = self._admit(ticket, size, started, telemetry.pressure())
            telemetry.observe("search_queue_wait_seconds", entered - started)
            yield
            outcome = "completed_total"
        except Busy:
            outcome = "rejected_total"
            telemetry.inc("search_rejected_total")
            raise
        except searchguard.SearchTimeout:
            outcome = "timed_out_total"
            raise
        except searchguard.SearchCancelled:
            outcome = "cancelled_total"
            raise
        finally:
            with self._cv:
                self._totals[outcome] += 1
                if entered is not None:
                    self._bytes -= size
                    del self._active[ticket]
                    self._cv.notify_all()
            if entered is not None:
                telemetry.observe("search_execution_seconds", time.monotonic() - entered)

    def stop(self, seconds: float = 3.0) -> None:
        """Reject new requests, wake queued ones and allow running handlers to stop."""
        self.closing.set()
        with self._cv:
            self._cv.notify_all()
            self._cv.wait_for(lambda: not self._active, timeout=seconds)
