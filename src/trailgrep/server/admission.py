"""Bound the planner independently of per-caller HTTP rate limits."""

import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator, Mapping

from .. import searchguard, searchlimits
from ..api import ApiError
from ..cluster import telemetry
from ..cluster.limits import number
from .config import SETTINGS


def outcome(meta: Mapping[str, Any]) -> str:
    if meta.get("unacknowledged"):
        return "integrity"
    if meta.get("partial"):
        return "partial"
    if meta.get("approximate"):
        return "approximate"
    if meta.get("more") or meta.get("truncated"):
        return "limited"
    return "success"


class SystemAdmission:
    """FIFO for system reads. Waiting and execution consume one shared deadline."""

    # Two simultaneous 16-worker hunts plus room for scheduled and stream reads.
    max_waiters = 64

    def __init__(self, config: Mapping[str, Any]) -> None:
        self.limit = number("TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT", 2, 1, 256)
        self.seconds = number("TRAILGREP_SYSTEM_SEARCH_TIMEOUT_SECONDS", 120, 1, 3600)
        self.condition = threading.Condition()
        self.active = 0
        self.queue = []  # type: list
        self.max_bytes = config.get("search_max_aggregation_bytes",
                                    SETTINGS["search_max_aggregation_bytes"][1])
        self.max_groups = config.get("search_max_buckets", SETTINGS["search_max_buckets"][1])

    def _enter(self) -> None:
        with self.condition:
            if self.queue or self.active >= self.limit:
                if len(self.queue) >= self.max_waiters:
                    raise searchguard.SearchBusy("System search queue is full.", status=429)
                ticket = object()
                self.queue.append(ticket)
                try:
                    while self.queue[0] is not ticket or self.active >= self.limit:
                        self.condition.wait(searchguard.wait_time(None))
                    searchguard.check()
                finally:
                    self.queue.remove(ticket)
                    self.condition.notify_all()
            self.active += 1

    @contextmanager
    def slot(self) -> Iterator[None]:
        with searchguard.budget(self.seconds):
            self._enter()
            try:
                with searchlimits.budget(self.max_bytes, self.max_groups):
                    searchguard.check()
                    yield
                    searchguard.check()
            finally:
                with self.condition:
                    self.active -= 1
                    self.condition.notify_all()


class Admission:
    """A FIFO with a bounded count and combined size of waiting queries."""

    def __init__(self, config: Mapping[str, Any]) -> None:
        self.config = config
        self.condition = threading.Condition()
        self.active = self.pending_bytes = 0
        self.queue = []  # type: list

    def _report(self) -> None:
        telemetry.gauge("search_active", self.active)
        telemetry.gauge("search_queued", len(self.queue))

    def _full(self) -> bool:
        limit = self.config["search_max_concurrent"]
        if telemetry.pressure():
            limit = max(1, limit // 2)
        return self.active >= limit

    def _reject(self) -> None:
        telemetry.inc("search_rejected_total")
        raise ApiError(429, "search_overloaded", "Search capacity is busy. Retry later.",
                       retry_after=1)

    def _enter(self, size: int) -> None:
        started = time.monotonic()
        until = started + self.config["search_queue_timeout_ms"] / 1000
        with self.condition:
            if self.queue or self._full():
                if (len(self.queue) >= self.config["search_queue_size"] or
                        self.pending_bytes + size > self.config["search_max_queue_bytes"]):
                    self._reject()
                item = object()
                self.queue.append(item)
                self.pending_bytes += size
                self._report()
                try:
                    while True:
                        searchguard.check()
                        left = until - time.monotonic()
                        if left <= 0:
                            self._reject()
                        if self.queue[0] is item and not self._full():
                            break
                        self.condition.wait(searchguard.wait_time(min(left, 0.25)))
                finally:
                    self.queue.remove(item)
                    self.pending_bytes -= size
                    self._report()
                    self.condition.notify_all()
            self.active += 1
            self._report()
        telemetry.observe("search_queue_wait_seconds", time.monotonic() - started)

    @contextmanager
    def slot(self, text: str, request: Any) -> Iterator[None]:
        cancel = getattr(request, "cancelled", None)
        with searchguard.budget(self.config["search_timeout_seconds"], cancel):
            self._enter(len(text.encode("utf-8")))
            started = time.monotonic()
            try:
                with searchlimits.budget(self.config["search_max_aggregation_bytes"],
                                         self.config["search_max_buckets"]):
                    searchguard.check()
                    yield
                    searchguard.check()
            finally:
                with self.condition:
                    self.active -= 1
                    self._report()
                    self.condition.notify_all()
                telemetry.observe("search_execution_seconds", time.monotonic() - started)
