"""Bounded operational measurements for an API, search or ingest process.

Only the names and labels below can appear on the metrics endpoint. In particular
neither errors nor the raw dictionaries from node.stats() go over this wire.
Node identity, deployment and the set of expected nodes belong to the scraper.
"""

from __future__ import annotations

import bisect
import contextlib
import hmac
import itertools
import math
import os
import threading
import time
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable, Mapping, Optional

from .transport import NodeServer

BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)
LISTEN = "TRAILGREP_NODE_METRICS_LISTEN"
TOKEN = "TRAILGREP_METRICS_TOKEN"
_OPS = {"get", "put", "list", "head", "delete", "other"}
_SEARCH = {"success", "partial", "limited", "approximate", "integrity", "cancelled",
           "timeout", "denied", "error", "rejected"}
_LABELS = {
    "storage_requests_total": {"operation": _OPS, "outcome": {"ok", "error"}},
    "storage_retries_total": {"operation": _OPS},
    "storage_wait_seconds": {"operation": _OPS},
    "storage_duration_seconds": {"operation": _OPS},
    "search_outcomes_total": {"outcome": _SEARCH},
}
_COUNTERS = {
    "storage_requests_total", "storage_retries_total", "storage_rejected_total",
    "node_metric_worker_errors_total", "writer_merges_deferred_total",
    "writer_chunks_created_total", "writer_segments_created_total",
    "search_outcomes_total", "search_rejected_total", "search_hedged_chunks_total",
    "search_moved_chunks_total", "search_local_fallback_chunks_total",
    "search_remote_failures_total", "search_abandoned_total",
}
_GAUGES = {"search_active", "search_queued", "storage_inflight"}
_TIMINGS = {"search_execution_seconds", "search_queue_wait_seconds",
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


def attach_worker(slots: Optional[_WorkerSlots], number: Optional[int] = None) -> None:
    """The writer can reuse its exact row. Scan workers claim a vacant row."""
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


def event_samples(role: str = "planner") -> list:
    # A native worker that only increments counters need not load the API server.
    from ..server.metrics import Sample
    with _LOCK:
        events = {name: {key: list(v) if name in _TIMINGS else v
                         for key, v in values.items()} for name, values in _events.items()}
        groups = list(_groups.values())
    for rows in groups:
        _combine(events, rows)
    # A rate can see the first failed request only if a zero baseline exists.
    if role == "planner":
        for outcome in sorted(_SEARCH):
            events.setdefault("search_outcomes_total", {}).setdefault((("outcome", outcome),), 0)
    for op in sorted(_OPS):
        events.setdefault("storage_retries_total", {}).setdefault((("operation", op),), 0)

    return [Sample("trailgrep_" + name,
                   "histogram" if name in _TIMINGS else
                   "counter" if name in _COUNTERS else "gauge",
                   name.replace("_", " ").capitalize() + ".",
                   [(dict(key), v) for key, v in values.items()])
            for name, values in events.items()]


def _file(path: str) -> str:
    try:
        with open(path, encoding="ascii", errors="replace") as handle:
            return handle.read(65536).strip()
    except OSError:
        return ""


def _group() -> str:
    root = "/sys/fs/cgroup"
    for line in _file("/proc/self/cgroup").splitlines():
        if line.startswith("0::"):
            relative = line[3:].strip("/")
            if relative and ".." not in relative.split("/"):
                candidate = os.path.join(root, relative)
                if os.path.isdir(candidate):
                    return candidate
    return root


def _pairs(path: str) -> dict[str, int]:
    pairs = {}
    for line in _file(path).splitlines():
        words = line.split()
        if len(words) == 2 and words[1].isdigit():
            pairs[words[0]] = int(words[1])
    return pairs


def _memory(group: str) -> tuple[int, int, int]:
    current = _file(os.path.join(group, "memory.current"))
    limit = _file(os.path.join(group, "memory.max"))
    passive = _pairs(os.path.join(group, "memory.stat")).get("inactive_file", 0)
    return (int(current) if current.isdigit() else 0,
            int(limit) if limit.isdigit() else 0, passive)


class _Pressure:
    """Cache one cgroup observation across concurrent callers.

    Inactive file pages can be reclaimed. Only sustained CPU throttling with
    substantial time lost counts, so healthy CPU-bound workers can still run.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.next = 0.0
        self.previous = None
        self.since = None
        self.high = False

    def __call__(self) -> bool:
        now = time.monotonic()
        if now < self.next or not self.lock.acquire(False):
            return self.high
        try:
            if now >= self.next:
                group = _group()
                used, limit, passive = _memory(group)
                cpu = _pairs(os.path.join(group, "cpu.stat"))
                count = cpu.get("nr_throttled", 0)
                periods = cpu.get("nr_periods", 0)
                lost = cpu.get("throttled_usec", 0)
                stressed = False
                if self.previous:
                    at, old_count, old_periods, old_lost = self.previous
                    stressed = (0 < now - at <= 6 and periods > old_periods and
                                count - old_count >= (periods - old_periods) * 0.8 and
                                lost - old_lost >= 500000 * (now - at))
                self.previous = now, count, periods, lost
                self.since = (self.since or now) if stressed else None
                self.high = ((limit > 0 and used - passive >= 0.9 * limit)
                             or (self.since is not None and now - self.since >= 10))
                self.next = now + 2
            return self.high
        finally:
            self.lock.release()


pressure = _Pressure()


class NodeMetrics:
    """A reader calls response on its listener. A writer starts one using serve()."""

    def __init__(self, role: str, stats: Callable, ready: Callable):
        if role not in ("reader", "writer"):
            raise ValueError("unknown node role")
        token = os.environ.get(TOKEN, "").strip()
        if token and (len(token) < 16 or not token.isascii() or not token.isprintable()):
            raise ValueError(TOKEN + " must be at least 16 printable ASCII characters")
        self._bearer = ("Bearer " + token).encode() if token else b""
        self.role, self.stats, self.ready = role, stats, ready
        self.started = time.monotonic()
        self._registry = None
        self._init_lock = threading.Lock()

    def _ready(self) -> bool:
        try:
            state = self.ready()
            if isinstance(state, dict):
                state = state.get("ready", state.get("ok"))
            return bool(state)
        except Exception:  # noqa: BLE001 - never leak diagnostic text to an anonymous probe
            return False

    def samples(self) -> list:
        from ..server.metrics import Sample
        return [Sample("trailgrep_node_ready", "gauge", "Can take new work.",
                       [({"role": self.role}, int(self._ready()))]),
                Sample("trailgrep_node_uptime_seconds", "gauge", "Node uptime in seconds.",
                       [({}, time.monotonic() - self.started)])]

    def response(self, path: str, authorization: str = "") -> tuple[int, str, bytes]:
        plain = "text/plain; charset=utf-8"
        if path == "/healthz":
            return 200, plain, b"ok\n"
        if path == "/readyz":
            return (200, plain, b"ready\n") if self._ready() else (503, plain, b"unavailable\n")
        if path != "/metrics":
            return 404, plain, b"not found\n"
        if not self._bearer or not hmac.compare_digest(self._bearer, authorization.encode()):
            return 401, plain, b"unauthorized\n"
        from ..server.metrics import CONTENT_TYPE, Metrics
        from .node_samples import application, resources
        with self._init_lock:
            if self._registry is None:
                registry = Metrics(standard=False)
                registry.add_collector(lambda: application(self.role, self.stats()), "application")
                registry.add_collector(lambda: resources(self.role), "resources")
                registry.add_collector(self.samples, "node")
                registry.add_collector(lambda: event_samples(self.role), "events")
                self._registry = registry
        return 200, CONTENT_TYPE, self._registry.render().encode()

    @contextlib.contextmanager
    def serve(self):
        address = os.environ.get(LISTEN, "").strip()
        if not address:
            yield None
            return
        host, _, port = address.rpartition(":")
        if not host or ":" in host or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError(LISTEN + " must be host:port")
        monitor = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass  # Do not log paths, even on malformed requests.

            def do_GET(self) -> None:  # noqa: N802
                auth = self.headers.get_all("Authorization", [])
                code, kind, body = monitor.response(self.path, auth[0] if len(auth) == 1 else "")
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

        with _Listener((host, int(port)), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True,
                                      name="trailgrep-telemetry")
            thread.start()
            try:
                yield server
            finally:
                server.shutdown()
                thread.join()


class _Listener(NodeServer):
    """A slow scraper must not consume arbitrary writer threads."""

    def __init__(self, address: tuple, handler: type):
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(address, handler)

    def process_request(self, request: Any, address: Any) -> None:
        request.settimeout(3)
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request: Any, address: Any) -> None:
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()
