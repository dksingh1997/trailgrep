"""Time ranges as the API takes them. The query layer wants epoch seconds, start
inclusive and end exclusive.

A bound is one of:

- RFC 3339, `2026-12-24T10:00:00Z`;
- a time relative to now, a sign, a whole number and a unit: `-15m`, `-24h`, `-7d`, `-2w`,
  `-1y`. The units are `s`, `m` (minutes), `h`, `d`, `w` (7 days) and `y` (365 days);
- `now`;
- epoch seconds, as a number;
- for `start` only, `all`: no lower bound, which is also what a missing `start` means.
"""

import math
import re
from datetime import datetime
from typing import Any, Optional, Tuple

from ..core.timeutil import UTC, TimeError, parse_duration, parse_time
from .errors import QueryApiError, bad_request

__all__ = ["resolve_time", "resolve_range", "duration_seconds", "rfc3339", "is_all",
           "QueryApiError", "ALL", "UNIT_SECONDS"]

#: `start` written as this means "from the first event": no lower bound.
ALL = "all"
UNIT_SECONDS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400,
                "y": 365 * 86400}

_PLAIN_NUMBER = re.compile(r"\d+(\.\d+)?\Z")
_RELATIVE = re.compile(r"([+-])\s*(\d+)\s*(ms|s|m|h|d|w|y)\Z")
_HINT = ("use RFC 3339 (2026-12-24T10:00:00Z), a relative time (-15m, -24h, -7d, -2w, -1y; "
         "the units are s, m, h, d, w and y) or now")
_START_HINT = _HINT + ', or "all" for no lower bound'


def is_all(value: Any) -> bool:
    """True for `start` written as `all` (any case, spaces around it ignored)."""
    return isinstance(value, str) and value.strip().lower() == ALL


def _relative(text: str, now: float) -> Optional[float]:
    """Epoch seconds for `-15m`, `+1h`, `-2w`, `-1y`; None when the text is not relative."""
    match = _RELATIVE.match(text)
    if match is None:
        return None
    shift = int(match.group(2)) * UNIT_SECONDS[match.group(3)]
    return now - shift if match.group(1) == "-" else now + shift


def resolve_time(value: Any, now: float, name: str = "time", ceil: bool = False) -> Optional[int]:
    """Epoch seconds for one bound, or None when it is absent. A bound with a fraction of
    a second is rounded down, or up with `ceil` (an exclusive end must not cut events)."""
    if value is None or value == "":
        return None
    hint = _START_HINT if name == "start" else _HINT
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise bad_request("`%s` is not a time; %s." % (name, hint), name)
    try:
        moment = _relative(value.strip(), now) if isinstance(value, str) else None
        if moment is None:
            moment = parse_time(value, datetime.fromtimestamp(now, UTC)).timestamp()
        if not moment < 1e11:  # also refuses NaN
            raise ValueError("out of range")
        whole = int(math.ceil(moment)) if ceil else int(math.floor(moment))
    except (TimeError, ValueError, OverflowError):
        raise bad_request("`%s` is not a time: %r; %s." % (name, value, hint), name)
    if whole < 0:
        # No event is that old, and the engine counts time from 1970.
        raise bad_request("`%s` is before 1970: %r.%s" % (
            name, value, ' Use "all" for no lower bound.' if name == "start" else ""), name)
    return whole


def resolve_range(start: Any, end: Any, now: float) -> Tuple[Optional[int], Optional[int]]:
    """`(start, end)` in epoch seconds. A missing bound stays None (unbounded), and so
    does a `start` of `all`."""
    first = None if is_all(start) else resolve_time(start, now, "start")
    if is_all(end):
        raise bad_request('`end` cannot be "all"; leave `end` out, or write now, to read up '
                          "to the newest event.", "end")
    last = resolve_time(end, now, "end", ceil=True)
    if first is not None and last is not None and first >= last:
        raise bad_request("`start` must be before `end`.", "start")
    return first, last


def duration_seconds(value: Any, name: str, default: int, maximum: int) -> int:
    """A span such as `5m` (or a number of seconds) for `before=` and `after=`."""
    if value is None or value == "":
        return default
    try:
        if isinstance(value, bool):
            raise ValueError("not a duration")
        text = str(value).strip()
        # A bare number is seconds: a query string carries `after=60` as text.
        seconds = float(text) if _PLAIN_NUMBER.match(text) else parse_duration(text)
    except (TimeError, ValueError, OverflowError):
        raise bad_request("`%s` is not a duration; use forms like 30s, 5m, 1h, or a number "
                          "of seconds." % name, name)
    if not 0 <= seconds <= maximum:  # also refuses NaN
        raise bad_request("`%s` must be between 0 and %d seconds." % (name, maximum), name)
    return int(seconds)


def rfc3339(epoch: Optional[float]) -> Optional[str]:
    """`2026-12-24T10:00:00Z` for epoch seconds; None stays None."""
    if epoch is None:
        return None
    return datetime.fromtimestamp(float(epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
