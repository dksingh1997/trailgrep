"""Bound bucket traffic for all processes in a node, including streaming bodies.

On POSIX the holder of each slot owns a file description lock. A killed worker
therefore cannot permanently consume permits. Keep these files on the node's
private temporary filesystem, separate from shared object or index storage.
"""

from __future__ import annotations

import functools
import io
import os
import stat
import tempfile
import threading
import time
from typing import Any, Callable

from .. import measurements
from .http import Request, Response, TransportError

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore

_guard = threading.Lock()
_inflight = 0


def operation(method: str, url: str) -> str:
    if method == "GET" and ("list-type=" in url or "comp=list" in url):
        return "list"
    return method.lower() if method in ("GET", "HEAD", "PUT", "DELETE") else "other"


def _count(change: int) -> None:
    global _inflight
    with _guard:
        _inflight += change
        measurements.gauge("storage_inflight", _inflight)


@functools.lru_cache(maxsize=1)
def limits() -> dict:
    settings = {}
    for name, variable, default in (("reads", "TRAILGREP_STORAGE_MAX_READS", 32),
                                    ("writes", "TRAILGREP_STORAGE_MAX_WRITES", 8)):
        value = os.environ.get(variable, str(default))
        if not value.isdecimal() or not 1 <= int(value) <= 1024:
            raise ValueError("%s must be between 1 and 1024" % variable)
        settings[name] = int(value)
    settings["control"] = 2
    return settings


@functools.lru_cache(maxsize=1)
def _folder() -> str:
    root = os.path.join(tempfile.gettempdir(), "trailgrep-io-%d" % os.getuid())
    os.makedirs(root, mode=0o700, exist_ok=True)
    info = os.lstat(root)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise TransportError("unsafe local storage permit directory")
    return root


@functools.lru_cache(maxsize=3)
def _semaphore(pool: str) -> threading.BoundedSemaphore:
    return threading.BoundedSemaphore(limits()[pool])


def _take(pool: str, deadline: float) -> Callable:
    from .. import searchguard
    limit = limits()[pool]
    if fcntl is None:
        gate = _semaphore(pool)
        while time.monotonic() < deadline:
            searchguard.check()
            if gate.acquire(timeout=min(0.05, max(0, deadline - time.monotonic()))):
                return gate.release
    else:
        folder = _folder()
        offset = (os.getpid() + threading.get_native_id()) % limit
        while time.monotonic() < deadline:
            searchguard.check()
            for num in range(limit):
                path = os.path.join(folder, "%s-%d" % (pool, (offset + num) % limit))
                fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    os.close(fd)
                except BaseException:
                    os.close(fd)
                    raise
                else:
                    return functools.partial(os.close, fd)
            time.sleep(min(0.005, max(0, deadline - time.monotonic())))
    measurements.inc("storage_rejected_total")
    raise TransportError("object storage admission timed out")


class _Stream(io.RawIOBase):
    def __init__(self, stream: Any, finish: Callable, expected: int) -> None:
        self.stream = stream
        self.finish = finish
        self.expected = expected

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self.closed:
            return b""
        try:
            data = self.stream.read(size)
        except BaseException:
            self.finish(False)
            self.close()
            raise
        if self.expected >= 0:
            self.expected -= len(data)
        if self.expected == 0 or (size != 0 and not data) or size is None or size < 0:
            self.finish(self.expected <= 0)
        return data

    def readinto(self, buffer: Any) -> int:
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def close(self) -> None:
        if not self.closed:
            try:
                self.stream.close()
            finally:
                self.finish(self.expected <= 0)
                super().close()


def send(request: Request, transport: Callable[[Request], Response]) -> Response:
    from .. import searchguard
    op = operation(request.method, request.url)
    pool = "reads" if request.method in ("GET", "HEAD") else "writes"
    if threading.current_thread().name.startswith("trailgrep-lease"):
        pool = "control"
    started = time.monotonic()
    deadline = started + request.timeout
    release = _take(pool, deadline)
    admitted = time.monotonic()
    _count(1)
    measurements.observe("storage_wait_seconds", admitted - started, {"operation": op})
    settled = False
    successful = False
    settle_lock = threading.Lock()

    def finish(ok: bool) -> None:
        nonlocal settled
        # A cancellation may close the stream at the same time as EOF. Never
        # release a file descriptor twice, even if its number was reused.
        with settle_lock:
            if settled:
                return
            settled = True
        release()
        _count(-1)
        measurements.inc("storage_requests_total", labels={
            "operation": op, "outcome": "ok" if ok and successful else "error"})
        measurements.observe("storage_duration_seconds", time.monotonic() - admitted,
                          {"operation": op})

    try:
        searchguard.check()
        remaining = searchguard.remaining()
        if remaining is not None:
            request.timeout = max(0.001, min(remaining, deadline - admitted))
        response = transport(request)
        value = response.header("content-length") or ""
        length = int(value) if value.isdecimal() else -1
        # Error replies also consume a connection until their body is drained
        # or closed. Capture only the status, never the response in its own callback.
        successful = response.status < 300
        if (request.method == "HEAD" or length == 0 or response.status in (204, 304) or
                response._stream is None):
            finish(successful)
        else:
            response._stream = _Stream(response.stream, finish, length)
        return response
    except BaseException:
        finish(False)
        raise


def retry(op: str, sleep: Callable, delay: float) -> None:
    from .. import searchguard
    measurements.inc("storage_retries_total", labels={"operation": op})
    remaining = searchguard.remaining()
    if remaining is None:
        sleep(delay)
        return
    end = time.monotonic() + min(delay, remaining)
    while True:
        searchguard.check()
        left = end - time.monotonic()
        if left <= 0:
            break
        sleep(min(0.25, left))
