"""Times and sizes as people type them on the command line.

Times accept RFC 3339 (`2026-12-24T10:00:00Z`), epoch seconds, `now`, or an offset from
now such as `-15m`, `-24h`, `-7d`, `-2w`, `-1y`: a sign, a whole number and a unit, `s`,
`m` (minutes), `h`, `d`, `w` (7 days) or `y` (365 days), as the API reads them. They are
resolved here, against one clock reading per command, and sent to the API as RFC 3339.
Where a command says so, a start may be `all`: from the first event, no lower bound.
"""

import re
from datetime import datetime, timezone
from typing import Optional

from trailgrep.core.timeutil import TimeError, parse_time, to_rfc3339

from .errors import UsageError

__all__ = ["resolve_time", "epoch_of", "parse_size", "is_all", "TIME_HELP", "ALL"]

TIME_HELP = "RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y"
#: A start written as this means "from the first event".
ALL = "all"
_YEARS = re.compile(r"^\s*([+-])\s*([0-9]+)\s*y\s*$")
YEAR_SECONDS = 365 * 86400
_SIZE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([kmgt]?i?b?)\s*$", re.IGNORECASE)
_UNITS = {"": 1, "b": 1, "k": 1000, "kb": 1000, "m": 1000 ** 2, "mb": 1000 ** 2,
          "g": 1000 ** 3, "gb": 1000 ** 3, "t": 1000 ** 4, "tb": 1000 ** 4,
          "kib": 1024, "mib": 1024 ** 2, "gib": 1024 ** 3, "tib": 1024 ** 4}


def is_all(value: Optional[str]) -> bool:
    """True for a start written as `all` (any case)."""
    return isinstance(value, str) and value.strip().lower() == ALL


def _moment(value: str, now: float, option: str) -> datetime:
    current = datetime.fromtimestamp(now, timezone.utc)
    try:
        years = _YEARS.match(str(value))
        if years:  # a year is 365 days, as the API counts it
            shift = int(years.group(2)) * YEAR_SECONDS
            return datetime.fromtimestamp(
                now - shift if years.group(1) == "-" else now + shift, timezone.utc)
        return parse_time(str(value), current)
    except (TimeError, ValueError, OverflowError, OSError):
        raise UsageError("%s: %r is not a time. Use RFC 3339 (2026-12-24T10:00:00Z), epoch "
                         "seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y."
                         % (option, value))


def resolve_time(value: Optional[str], now: float, option: str,
                 allow_all: bool = False) -> Optional[str]:
    """The time a command-line value names, as RFC 3339, or None for no value. With
    `allow_all`, `all` is passed on as it is: the API reads it as no lower bound."""
    if value is None or value == "":
        return None
    if allow_all and is_all(value):
        return ALL
    moment = _moment(value, now, option)
    return to_rfc3339(moment, "ms" if moment.microsecond else "s")


def epoch_of(value: Optional[str], now: float, option: str,
             allow_all: bool = False) -> Optional[float]:
    """The same as epoch seconds; None for `all` where it is allowed."""
    if value is None or value == "" or (allow_all and is_all(value)):
        return None
    return _moment(value, now, option).timestamp()


def parse_size(value: str, option: str = "--size") -> int:
    """`200MB`, `1.5GB`, `64MiB` or a plain number of bytes, as bytes."""
    match = _SIZE.match(str(value))
    unit = match.group(2).lower() if match else None
    if match is None or unit not in _UNITS:
        raise UsageError("%s: %r is not a size. Use a number with a unit, such as 50MB, "
                         "200MB or 2GB." % (option, value))
    size = int(float(match.group(1)) * _UNITS[unit])
    if size < 1:
        raise UsageError("%s: the size must be more than zero." % option)
    return size
