"""Per-request limits on new aggregation state. Estimates supplement the cgroup guard."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Iterator, Optional


class LimitExceeded(Exception):
    """The planner must abort the whole query, including optimized execution paths."""


@dataclass
class _Budget:
    available: int
    groups: int


_current: ContextVar[Optional[_Budget]] = ContextVar("aggregation_budget", default=None)


@contextmanager
def budget(max_bytes: int, max_groups: int) -> Iterator[None]:
    if max_bytes < 1 or max_groups < 1:
        raise ValueError("positive aggregation limits required")
    previous = _current.get()
    if previous is not None:
        # Subqueries share the original allocation instead of refilling it.
        yield
        return
    token = _current.set(_Budget(max_bytes, max_groups))
    try:
        yield
    finally:
        _current.reset(token)


def charge(nbytes: int) -> None:
    state = _current.get()
    if state is not None:
        state.available -= max(0, nbytes)
        if state.available < 0:
            raise LimitExceeded("Aggregation memory budget exceeded. Narrow the search.")


def group(key: object) -> None:
    state = _current.get()
    if state is not None:
        state.groups -= 1
        if state.groups < 0:
            raise LimitExceeded("Aggregation group limit exceeded. Narrow the search.")
        # The group mapping, key, accumulator and display entry all retain memory.
        charge(384 + 4 * len(str(key)))


def active() -> bool:
    return _current.get() is not None
