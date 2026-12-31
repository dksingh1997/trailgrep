"""Authenticated node scrapes, readiness and process resource pressure."""

from __future__ import annotations

import contextlib
import hmac
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable

from ..measurements import BUCKETS, attach_worker, gauge, inc, observe, snapshot, worker_slots
from .transport import NodeServer

__all__ = ["BUCKETS", "LISTEN", "TOKEN", "NodeMetrics", "attach_worker", "event_samples",
           "gauge", "inc", "observe", "pressure", "worker_slots"]

LISTEN = "TRAILGREP_NODE_METRICS_LISTEN"
TOKEN = "TRAILGREP_METRICS_TOKEN"


def event_samples(role: str = "planner") -> list:
    from ..server.metrics import Sample
    return [Sample("trailgrep_" + name, kind, name.replace("_", " ").capitalize() + ".",
                   [(dict(key), v) for key, v in values.items()])
            for name, kind, values in snapshot(role)]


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
    if not limit.isdigit() or int(limit) == 0:
        # With no cgroup limit, use one consistent host view. MemAvailable
        # already includes reclaimable cache, so do not subtract it twice.
        host = {}
        for line in _file("/proc/meminfo").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                host[parts[0]] = int(parts[1]) * 1024
        if "MemTotal:" in host and "MemAvailable:" in host:
            total = host["MemTotal:"]
            return max(0, total - host["MemAvailable:"]), total, 0
    return (int(current) if current.isdigit() else 0,
            int(limit) if limit.isdigit() else 0, passive)


class _Pressure:
    """Cache one cgroup observation across concurrent callers.

    Inactive file pages can be reclaimed. Only sustained CPU throttling with
    substantial time lost counts, so healthy CPU-bound workers can still run.
    """

    def __init__(self) -> None:
        from .limits import number as _number
        self.memory = _number("TRAILGREP_PRESSURE_MEMORY_PERCENT", 90, 10, 100) / 100
        self.periods = _number("TRAILGREP_PRESSURE_CPU_PERCENT", 80, 1, 100) / 100
        self.lost = _number("TRAILGREP_PRESSURE_CPU_LOST_MS", 500, 1, 60000) * 1000
        self.duration = _number("TRAILGREP_PRESSURE_CPU_SECONDS", 10, 1, 3600)
        self.memory_high = False
        self.memory_previous = False
        self.clear = 0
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
                                count - old_count >= (periods - old_periods) * self.periods and
                                lost - old_lost >= self.lost * (now - at))
                self.previous = now, count, periods, lost
                if not stressed:
                    self.since = None
                elif self.since is None:
                    self.since = now
                over = limit > 0 and used - passive >= self.memory * limit
                if over and self.memory_previous:
                    self.memory_high = True
                elif not limit or used - passive < (self.memory - 0.05) * limit:
                    self.memory_high = False
                self.memory_previous = over
                if self.memory_high or (self.since is not None and now - self.since >= self.duration):
                    self.high = True
                    self.clear = 0
                else:
                    self.clear += 1
                    if self.clear >= 2:
                        self.high = False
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

    def handle_error(self, request: Any, client_address: Any) -> None:
        # A probe can time out while this node is suspended. Keep the signal
        # without printing a stack for each disconnected scraper on resume.
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            inc("node_scrape_disconnects_total")
            return
        super().handle_error(request, client_address)
