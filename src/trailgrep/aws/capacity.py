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
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Callable, Iterator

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
    for name, variable, default, high in (
        ("reads", "TRAILGREP_STORAGE_MAX_READS", 32, 1024),
        ("writes", "TRAILGREP_STORAGE_MAX_WRITES", 8, 1024),
        ("control", "TRAILGREP_STORAGE_MAX_CONTROL", 2, 256),
    ):
        value = os.environ.get(variable, "").strip() or str(default)
        if (not value.isascii() or not value.isdecimal() or len(value) > 12
                or not 1 <= int(value) <= high):
            raise ValueError("%s must be between 1 and %d" % (variable, high))
        settings[name] = int(value)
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


_control: ContextVar[bool] = ContextVar("trailgrep_storage_control", default=False)


@contextmanager
def control_requests() -> Iterator[None]:
    """Reserve capacity for lease renewal, independently of thread names."""
    token = _control.set(True)
    try:
        yield
    finally:
        _control.reset(token)


class _Queue:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.waiters: deque = deque()
        self.offset = os.getpid()
        self.held: set[int] = set()

    def wake_head(self) -> None:
        if self.waiters:
            self.waiters[0].notify()

    def attempt(self, pool: str) -> Any:
        if fcntl is None:
            gate = _semaphore(pool)
            return gate.release if gate.acquire(False) else None
        limit = limits()[pool]
        for n in range(limit):
            number = (self.offset + n) % limit
            if number in self.held:
                continue
            path = os.path.join(_folder(), "%s-%d" % (pool, number))
            fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
            except BaseException:
                os.close(fd)
                raise
            else:
                self.offset = number + 1
                self.held.add(number)

                def release() -> None:
                    self.held.remove(number)
                    os.close(fd)

                return release
        return None


_queues = {name: _Queue() for name in ("reads", "writes", "control")}


def _after_fork() -> None:
    global _guard, _inflight, _queues
    _guard = threading.Lock()
    _inflight = 0
    _queues = {name: _Queue() for name in _queues}
    _semaphore.cache_clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _take(pool: str, deadline: float) -> Callable:
    from .. import searchguard
    queue = _queues[pool]
    # One condition per waiter, all sharing the queue lock. Only the next
    # eligible thread needs to wake on release or a head change.
    ticket = threading.Condition(queue.lock)
    backoff = 0.006
    quick_probes = 512
    with queue.lock:
        queue.waiters.append(ticket)
        try:
            while time.monotonic() < deadline:
                searchguard.check()
                delay = deadline - time.monotonic()
                if queue.waiters[0] is ticket:
                    unlock = queue.attempt(pool)
                    if unlock:
                        def release() -> None:
                            with queue.lock:
                                unlock()
                                queue.wake_head()
                        return release
                    # Only the head probes cross-process locks. A local release
                    # wakes it immediately, other processes cannot signal this CV.
                    if fcntl is not None and len(queue.held) < limits()[pool]:
                        # Without a local holder there is no local wake-up.
                        # Give a starved process a chance to catch the next
                        # release. Bound the extra file probes on slow stores.
                        if not queue.held and quick_probes >= limits()[pool]:
                            quick_probes -= limits()[pool]
                            delay = min(delay, 0.001)
                        else:
                            delay = min(delay, backoff)
                            backoff = min(0.020, backoff * 2)
                ticket.wait(searchguard.wait_time(max(0, delay)))
        finally:
            was_head = queue.waiters[0] is ticket
            queue.waiters.remove(ticket)
            if was_head:
                queue.wake_head()
    measurements.inc("storage_rejected_total")
    raise TransportError("object storage admission timed out")


def _outcome(status: int) -> str:
    if status == 404:
        return "not_found"
    if status in (304, 412):
        return "conditional"
    if status >= 500:
        return "server_error"
    return "client_error" if status >= 300 else "ok"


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
            self.finish("error")
            self.close()
            raise
        if self.expected >= 0:
            self.expected -= len(data)
        if self.expected == 0 or (size != 0 and not data) or size is None or size < 0:
            self.finish(None if self.expected <= 0 else "error")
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
                self.finish("aborted")
                super().close()


def send(request: Request, transport: Callable[[Request], Response]) -> Response:
    from .. import searchguard
    op = operation(request.method, request.url)
    pool = "reads" if request.method in ("GET", "HEAD") else "writes"
    if _control.get():
        pool = "control"
    started = time.monotonic()
    deadline = started + request.timeout
    release = _take(pool, deadline)
    admitted = time.monotonic()
    _count(1)
    measurements.observe("storage_wait_seconds", admitted - started, {"operation": op})
    settled = False
    outcome = "error"
    settle_lock = threading.Lock()

    def finish(override: Any = None) -> None:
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
            "operation": op, "outcome": override or outcome})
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
        outcome = _outcome(response.status)
        if (request.method == "HEAD" or length == 0 or response.status in (204, 304) or
                response._stream is None):
            finish()
        else:
            response._stream = _Stream(response.stream, finish, length)
        return response
    except BaseException:
        finish("error")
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
