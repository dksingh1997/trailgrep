"""Per-request limits on new aggregation state. Estimates supplement the cgroup guard.

What a search keeps is charged (`charge`, `group`); what an expression holds only while
it works on one record is lent (`lend`). And one limit that is not per request: how long a text one function of a query may make
(`max_value_chars`). It holds wherever the query language runs, inside a search and
outside one (a detection, a template), so it is read from the environment of the process
and not handed to a search.
"""

import os
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Iterator, Mapping, Optional, Set

#: The setting that says how many characters the longest text is that one function of a
#: query may make, its default and the range it is taken in. The default is the size of
#: the largest event the push intake takes (`connections.senders.MAX_EVENT_BYTES`): what
#: an event can hold, a function can hand on.
VALUE_CHARS_SETTING = "TRAILGREP_QUERY_MAX_VALUE_CHARS"
DEFAULT_VALUE_CHARS = 1 << 20
MIN_VALUE_CHARS = 1 << 10
MOST_VALUE_CHARS = 1 << 30


class LimitExceeded(Exception):
    """The planner must abort the whole query, including optimized execution paths."""


@dataclass
class _Budget:
    available: int
    groups: int
    #: What an expression holds on the way to its value (`lend`): how much, and for
    #: which record, which expression and which calls of it.
    lent: int = 0
    row: object = None
    root: object = None
    sites: Set[object] = field(default_factory=set)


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


def lend(nbytes: int, row: object, root: object, site: object) -> None:
    """Count memory that an expression holds only while it works out its value for one
    record: what its functions make on the way. `concat(lower(a), upper(b), ...)` holds
    every one of its arguments until it has them all, and a query can write thousands.

    Nothing is taken from the budget, since nothing is kept: what is held is set against
    what the budget has left, and the search ends when one record's expression holds more
    than that at once.

    Nobody says when an expression is done with a record, and asking would cost every
    record of every search a call. `row` is the record, `root` the expression and `site`
    the call in it that made the value. A call is made at most once for a record, so
    another record, another expression or the same call a second time each say that what
    was held before has gone."""
    state = _current.get()
    if state is None:
        return
    if state.row is row and state.root is root and site not in state.sites:
        state.sites.add(site)
        state.lent += max(0, nbytes)
    else:
        state.row, state.root, state.sites, state.lent = row, root, {site}, max(0, nbytes)
    if state.lent > state.available:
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


def read_value_chars(env: Mapping[str, str]) -> int:
    """`TRAILGREP_QUERY_MAX_VALUE_CHARS` in `env`, or its default when it is not set.
    Anything but a whole number in its range is a ValueError that says what it must be.
    The server's settings (`trailgrep.server.config`) declare the same name, default and
    range, and refuse the same values when the server starts."""
    raw = (env.get(VALUE_CHARS_SETTING) or "").strip()
    if not raw:
        return DEFAULT_VALUE_CHARS
    if raw.isdigit() and len(raw) <= 20 and MIN_VALUE_CHARS <= int(raw) <= MOST_VALUE_CHARS:
        return int(raw)
    raise ValueError("%s must be a whole number between %d and %d, not %r"
                     % (VALUE_CHARS_SETTING, MIN_VALUE_CHARS, MOST_VALUE_CHARS, raw[:40]))


_value_chars: Optional[int] = None


def max_value_chars() -> int:
    """The most characters a text may have that one function of a query makes
    (`trailgrep.query.expr`). Read from the environment of the process the first time it
    is asked for. The server has checked the same variable by then, with its other
    settings, and does not start with a value that cannot be used."""
    global _value_chars
    if _value_chars is None:
        _value_chars = read_value_chars(os.environ)
    return _value_chars
