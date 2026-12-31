"""One monotonic deadline and a cooperative cancellation signal for each search.

The planner, local chunk engine and HTTP handlers are synchronous. Thread-pool
and remote dispatchers carry the *remaining* time explicitly across boundaries.
"""

from __future__ import annotations

import math
import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Callable, Iterator, Optional, Tuple

from .engine import EngineError


class SearchBusy(EngineError):
    """All readers refused the work. Do not retry as an unbounded serial scan."""


class SearchTimeout(EngineError):
    """The request's execution budget was exhausted."""


class SearchCancelled(EngineError):
    """The caller went away while the search ran."""


_Cancel = Callable[[], bool]
_CURRENT: ContextVar[Optional[Tuple[float, Optional[_Cancel]]]] = ContextVar(
    "trailgrep_search_budget", default=None)


@contextmanager
def budget(seconds: float, cancelled: Optional[_Cancel] = None) -> Iterator[None]:
    """Nesting a budget never lengthens the request or drops a cancellation."""
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("the search budget must be finite and positive")
    deadline = time.monotonic() + seconds
    outer = _CURRENT.get()
    if outer is not None:
        deadline = min(deadline, outer[0])
        earlier = outer[1]
        if earlier is not None:
            current = cancelled
            cancelled = earlier if current is None else lambda: earlier() or current()
    token = _CURRENT.set((deadline, cancelled))
    try:
        check()
        yield
    finally:
        _CURRENT.reset(token)


def remaining() -> Optional[float]:
    """Seconds left, clamped to zero. None when no budget is in force."""
    state = _CURRENT.get()
    return None if state is None else max(0.0, state[0] - time.monotonic())


def check() -> None:
    """At work boundaries and around blocking waits, stop abandoned work."""
    state = _CURRENT.get()
    if state is not None:
        if time.monotonic() >= state[0]:
            raise SearchTimeout("search deadline exceeded", status=504)
        if state[1] is not None and state[1]():
            raise SearchCancelled("search cancelled by caller", status=499)


def wait_time(seconds: Optional[float]) -> Optional[float]:
    """Limit one blocking wait, checking for disconnection at least 4 times/s."""
    state = _CURRENT.get()
    if state is None:
        return seconds
    check()
    left = max(0.0, state[0] - time.monotonic())
    if state[1] is not None:
        left = min(left, 0.25)
    return left if seconds is None else min(seconds, left)
