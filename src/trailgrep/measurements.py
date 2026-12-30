"""Bounded in-process and worker measurements shared by all Trailgrep layers.

Only the names and label values declared here can be recorded. This module
uses the standard library and has no dependency on HTTP, the engine or the
server. Exporters render a snapshot without retaining application payloads.
"""

from __future__ import annotations

import bisect
import itertools
import math
import os
import threading
import time
from typing import Any, Mapping, Optional

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0)
_OPS = {"get", "put", "list", "head", "delete", "other"}
_SEARCH = {"success", "partial", "limited", "approximate", "integrity", "cancelled",
           "timeout", "denied", "error", "rejected"}
_LOCK_TYPES = {"metadata", "folder", "bucket"}
_LABELS = {
    "lock_wait_seconds": {"lock": _LOCK_TYPES},
    "lock_held_seconds": {"lock": _LOCK_TYPES},
    "lock_refusals_total": {"lock": _LOCK_TYPES},
    "storage_requests_total": {"operation": _OPS, "outcome": {
        "ok", "error", "not_found", "conditional", "client_error", "server_error", "aborted"}},
    "storage_retries_total": {"operation": _OPS},
    "storage_wait_seconds": {"operation": _OPS},
    "storage_duration_seconds": {"operation": _OPS},
    "search_outcomes_total": {"outcome": _SEARCH},
    "search_reader_connections_total": {"kind": {"new", "reused"}},
}
_COUNTERS = {
    "lock_refusals_total",
    "storage_requests_total", "storage_retries_total", "storage_rejected_total",
    "node_metric_worker_errors_total", "node_scrape_disconnects_total",
    "node_tls_handshake_failures_total",
    "writer_merges_deferred_total", "writer_maintenance_failures_total",
    "writer_chunks_created_total", "writer_segments_created_total",
    "search_outcomes_total", "search_rejected_total", "search_hedged_chunks_total",
    "search_moved_chunks_total", "search_local_fallback_chunks_total",
    "search_remote_failures_total", "search_abandoned_total", "search_reader_connections_total",
}
_GAUGES = {"search_active", "search_queued", "storage_inflight"}
_TIMINGS = {"lock_wait_seconds", "lock_held_seconds",
            "search_recovery_seconds", "writer_recovery_seconds",
            "search_execution_seconds", "search_queue_wait_seconds",
            "storage_duration_seconds", "storage_wait_seconds"}
_LOCK = threading.RLock()
_events: dict[str, dict] = {}


# Each child owns one row of a small shared array, so a worker dying while
# reporting a GET can never leave the node waiting on a cross-process lock.
# Only allocation of a pool worker's row uses a semaphore, with a deadline.
def _layout() -> dict:
    fields = {}
    offset = 1  # owner PID
    for name in sorted(_COUNTERS | _GAUGES | _TIMINGS):
        schema = _LABELS.get(name, {})
        keys = sorted(schema)
        for combo in itertools.product(*(sorted(schema[key]) for key in keys)):
            width = len(BUCKETS) + 2 if name in _TIMINGS else 1
            fields[name, tuple(zip(keys, combo))] = offset, width
            offset += width
    return fields


_LAYOUT = _layout()
_STRIDE = 1 + sum(width for _, width in _LAYOUT.values())
_groups: dict[int, Any] = {}
_worker = None


def _alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass
    return True


def _combine(events: dict, rows: Any, retired: bool = False) -> None:
    for start in range(0, len(rows), _STRIDE):
        pid = int(rows[start])
        if not pid:
            continue
        active = not retired and _alive(pid)
        for (name, key), (offset, width) in _LAYOUT.items():
            pos = start + offset
            if name in _TIMINGS:
                if not rows[pos + width - 2]:
                    continue
                series = events.setdefault(name, {})
                cells = series.setdefault(key, [0] * width)
                for i in range(width):
                    cells[i] += rows[pos + i]
            elif rows[pos] and (active or name not in _GAUGES):
                series = events.setdefault(name, {})
                series[key] = series.get(key, 0) + rows[pos]


def _retire(identity: int) -> None:
    with _LOCK:
        rows = _groups.pop(identity, None)
        if rows is not None:
            _combine(_events, rows, retired=True)


class _WorkerSlots:
    def __init__(self, count: int):
        import multiprocessing
        import weakref
        ctx = multiprocessing.get_context("spawn")
        self.rows = ctx.RawArray("d", count * _STRIDE)
        self.lock = ctx.Lock()
        with _LOCK:
            _groups[id(self)] = self.rows
        # Keep counters cumulative across pool replacement. The callback does
        # not retain a reference to self and is registered only by the parent.
        weakref.finalize(self, _retire, id(self)).atexit = False


def worker_slots(count: int) -> Optional[_WorkerSlots]:
    """Pass as a spawn argument. Instrumentation cannot prevent creating a pool."""
    if count <= 0:
        return None
    try:
        return _WorkerSlots(count)
    except (OSError, RuntimeError, ImportError, AttributeError):
        inc("node_metric_worker_errors_total")
        return None


def attach_worker(slots: Optional[_WorkerSlots], number: Optional[int] = None) -> Optional[int]:
    """Return the exclusive row number or None when instrumentation is unavailable."""
    global _worker
    if slots is None:
        return
    rows = slots.rows
    if not slots.lock.acquire(timeout=0.25):
        return
    try:
        if number is None:
            start = next((i for i in range(0, len(rows), _STRIDE)
                          if not _alive(int(rows[i]))), None)
        else:
            start = number * _STRIDE
        if start is None or not 0 <= start < len(rows):
            return
        for name in _GAUGES:
            rows[start + _LAYOUT[name, ()][0]] = 0
        rows[start] = os.getpid()
        _worker = rows, start
        return start // _STRIDE
    finally:
        slots.lock.release()


def _row(name: str, key: tuple) -> tuple:
    rows, start = _worker
    return rows, start + _LAYOUT[name, key][0]


def _key(name: str, labels: Optional[Mapping[str, str]]) -> Optional[tuple]:
    allowed = _LABELS.get(name)
    if not allowed:
        return None if labels else ()
    if not labels or labels.keys() != allowed.keys():
        return None
    if any(labels[k] not in allowed[k] for k in allowed):
        return None
    return tuple(sorted(labels.items()))


def inc(name: str, amount: float = 1, labels: Optional[Mapping[str, str]] = None) -> None:
    """Count an event without retaining an arbitrary identifier or exception."""
    if name not in _COUNTERS or not math.isfinite(amount) or amount <= 0:
        return
    key = _key(name, labels)
    if key is not None:
        with _LOCK:
            if _worker is not None:
                rows, pos = _row(name, key)
                rows[pos] += amount
                return
            counts = _events.setdefault(name, {})
            counts[key] = counts.get(key, 0) + amount


def gauge(name: str, value: float) -> None:
    if name in _GAUGES and math.isfinite(value):
        with _LOCK:
            if _worker is not None:
                rows, pos = _row(name, ())
                rows[pos] = value
                return
            _events[name] = {(): value}


def observe(name: str, value: float, labels: Optional[Mapping[str, str]] = None) -> None:
    if name not in _TIMINGS or not math.isfinite(value) or value < 0:
        return
    key = _key(name, labels)
    if key is not None:
        with _LOCK:
            if _worker is not None:
                rows, pos = _row(name, key)
                bound = bisect.bisect_left(BUCKETS, value)
                if bound < len(BUCKETS):
                    rows[pos + bound] += 1
                rows[pos + len(BUCKETS) + 1] += value
                rows[pos + len(BUCKETS)] += 1
                return
            series = _events.setdefault(name, {})
            if key not in series:
                series[key] = [0] * (len(BUCKETS) + 2)
            cells = series[key]
            at = bisect.bisect_left(BUCKETS, value)
            if at < len(BUCKETS):
                cells[at] += 1
            cells[-2] += 1
            cells[-1] += value


class LockTiming:
    """One acquisition. Report waiting separately from work while holding the lock."""

    def __init__(self, kind: str):
        self.labels = {"lock": kind}
        self.start = time.monotonic()

    def acquired(self, held: bool = True) -> None:
        now = time.monotonic()
        observe("lock_wait_seconds", now - self.start, self.labels)
        if not held:
            inc("lock_refusals_total", labels=self.labels)
        self.start = now

    def released(self) -> None:
        observe("lock_held_seconds", time.monotonic() - self.start, self.labels)


def snapshot(role: str) -> list:
    """Copy the cumulative event rows, including the node's spawned workers."""
    with _LOCK:
        events = {name: {key: list(v) if name in _TIMINGS else v
                         for key, v in values.items()} for name, values in _events.items()}
        groups = list(_groups.values())
    for rows in groups:
        _combine(events, rows)
    # A rate can see the first failed request only if a zero baseline exists.
    events.setdefault("storage_rejected_total", {}).setdefault((), 0)
    if role in ("reader", "writer"):
        events.setdefault("node_tls_handshake_failures_total", {}).setdefault((), 0)
    if role in ("reader", "planner"):
        events.setdefault("search_rejected_total", {}).setdefault((), 0)
    if role in ("writer", "planner"):
        # Both write indexes and tidy them. A round that fails is rare: without a
        # zero its first failure would be the first sample.
        events.setdefault("writer_maintenance_failures_total", {}).setdefault((), 0)
    if role == "planner":
        # Chunks the planner reads itself are rare: without a zero the first of them
        # would be the first sample, and an increase needs one before it.
        events.setdefault("search_local_fallback_chunks_total", {}).setdefault((), 0)
        for kind in ("new", "reused"):
            events.setdefault("search_reader_connections_total", {}).setdefault((("kind", kind),), 0)
        for outcome in sorted(_SEARCH):
            events.setdefault("search_outcomes_total", {}).setdefault((("outcome", outcome),), 0)
    recovery = {"planner": "search_recovery_seconds", "writer": "writer_recovery_seconds"}
    if role in recovery:
        events.setdefault(recovery[role], {}).setdefault((), [0] * (len(BUCKETS) + 2))
    for kind in sorted(_LOCK_TYPES):
        events.setdefault("lock_refusals_total", {}).setdefault((("lock", kind),), 0)
    for op in sorted(_OPS):
        events.setdefault("storage_retries_total", {}).setdefault((("operation", op),), 0)

    return [(name, "histogram" if name in _TIMINGS else
             "counter" if name in _COUNTERS else "gauge", values)
            for name, values in events.items()]
