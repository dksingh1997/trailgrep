"""Time parsing shared by ingest, query and detections. All times are UTC."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Optional, Union

UTC = timezone.utc
# The same units as `trailgrep.queryapi.timerange.UNIT_SECONDS`: a week is 7 days and a year
# is 365 days, so `-1y` means the same moment wherever a time is read.
_DURATION = re.compile(r"^(\d+)\s*(ms|s|m|h|d|w|y)$")
_UNIT_SECONDS = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800,
                 "y": 365 * 86400}
_RFC3339 = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?"
    r"\s*([Zz]|[+-]\d{2}:?\d{2})?$"
)


class TimeError(ValueError):
    pass


#: The longest duration that is read, in days: the longest a `timedelta` holds.
LONGEST_DAYS = timedelta.max.days
_LONGEST_SECONDS = LONGEST_DAYS * 86400
#: The digits of the longest duration written in the smallest unit, milliseconds.
_MOST_DIGITS = len(str(_LONGEST_SECONDS * 1000))
#: How much of a duration that is too long an error message shows.
_SHOWN = 24


def parse_duration(text: str) -> float:
    """`5m` -> 300.0. Units: ms, s, m, h, d, w (7 days), y (365 days). More than
    `LONGEST_DAYS` days is a TimeError.

    The digits are counted before the number is read: Python 3.11 and later refuse
    to read a number of more than 4,300 digits from text, with a ValueError that is
    not a TimeError, and older ones read it."""
    match = _DURATION.match(str(text).strip())
    if not match:
        raise TimeError("not a duration: %r (use forms like 30s, 5m, 1h, 7d)" % (text,))
    digits = match.group(1).lstrip("0")
    seconds = None
    if len(digits) <= _MOST_DIGITS:
        seconds = int(digits or "0") * _UNIT_SECONDS[match.group(2)]
    if seconds is None or seconds > _LONGEST_SECONDS:
        shown = str(text).strip()
        if len(shown) > _SHOWN:
            shown = shown[:_SHOWN] + "..."
        raise TimeError("the duration %s is too long: the longest is %d days"
                        % (shown, LONGEST_DAYS))
    return seconds


def parse_rfc3339(text: str) -> datetime:
    match = _RFC3339.match(text.strip())
    if not match:
        raise TimeError("not an RFC 3339 time: %r" % (text,))
    year, month, day, hour, minute, second, frac, zone = match.groups()
    micro = int((frac or "0").ljust(9, "0")[:6])
    if zone in (None, "Z", "z"):
        tz = UTC
    else:
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        tz = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))
    try:
        value = datetime(int(year), int(month), int(day), int(hour), int(minute),
                         min(int(second), 59), micro, tzinfo=tz)
    except ValueError as err:
        raise TimeError("invalid time %r: %s" % (text, err))
    return value.astimezone(UTC)


def from_epoch(value: Union[int, float]) -> datetime:
    """Accept epoch seconds, milliseconds, microseconds or nanoseconds."""
    number = float(value)
    magnitude = abs(number)
    if magnitude >= 1e17:
        number /= 1e9
    elif magnitude >= 1e14:
        number /= 1e6
    elif magnitude >= 1e11:
        number /= 1e3
    try:
        return datetime.fromtimestamp(number, UTC)
    except (OverflowError, OSError, ValueError) as err:
        raise TimeError("epoch out of range %r: %s" % (value, err))


def parse_time(value: Union[str, int, float, datetime], now: Optional[datetime] = None) -> datetime:
    """Parse an absolute time, an epoch number, `now`, or a relative form like `-15m`,
    `-2w` or `-1y` (the units of `parse_duration`)."""
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, bool):
        raise TimeError("not a time: %r" % (value,))
    if isinstance(value, (int, float)):
        return from_epoch(value)
    text = str(value).strip()
    current = now or datetime.now(UTC)
    if text.lower() == "now":
        return current
    if text[:1] in "+-" and _DURATION.match(text[1:].strip()):
        delta = timedelta(seconds=parse_duration(text[1:]))
        return current - delta if text[0] == "-" else current + delta
    if re.match(r"^-?\d+(\.\d+)?$", text):
        return from_epoch(float(text))
    return parse_rfc3339(text)


def to_rfc3339(value: datetime, precision: str = "ms") -> str:
    """Format as `2026-12-20T10:00:01.123Z` (`ms`) or `2026-12-20T10:00:01Z` (`s`)."""
    value = value.astimezone(UTC)
    base = value.isoformat(timespec="seconds")[:19]
    if precision == "s":
        return base + "Z"
    return "%s.%03dZ" % (base, value.microsecond // 1000)


def epoch_seconds(value: datetime) -> int:
    return int(value.timestamp())


def event_id(file_key: str, ordinal: int) -> str:
    """Stable 16-hex id for the `ordinal`-th record of an object."""
    digest = hashlib.sha1(("%s#%d" % (file_key, ordinal)).encode("utf-8")).hexdigest()
    return digest[:16]
