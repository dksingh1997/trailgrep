"""Time helpers. The generator keeps every time as integer milliseconds since the epoch."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Tuple

UTC = timezone.utc
DAY_MS = 86400000
HOUR_MS = 3600000
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

_FORMATS = ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%MZ", "%Y-%m-%d")


def parse_time(text: str) -> int:
    """Parse `2026-12-21`, `2026-12-21T00:00Z` or `2026-12-21T00:00:00[.123]Z` into ms."""
    cleaned = str(text).strip()
    for pattern in _FORMATS:
        try:
            value = datetime.strptime(cleaned, pattern).replace(tzinfo=UTC)
        except ValueError:
            continue
        delta = value - _EPOCH
        return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000
    raise ValueError("not a UTC time: %r (use 2026-12-21 or 2026-12-21T00:00:00Z)" % (text,))


def to_datetime(ms: int) -> datetime:
    return _EPOCH + timedelta(milliseconds=int(ms))


def iso_seconds(ms: int) -> str:
    """`2026-12-20T10:00:01Z`."""
    return to_datetime(ms).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_millis(ms: int) -> str:
    """`2026-12-20T10:00:01.123Z`."""
    return "%s.%03dZ" % (to_datetime(ms).strftime("%Y-%m-%dT%H:%M:%S"), int(ms) % 1000)


def date_of(ms: int) -> str:
    """`2026-12-20`."""
    return to_datetime(ms).strftime("%Y-%m-%d")


def hour_of_week(ms: int) -> int:
    """0 to 167, where 0 is Monday 00:00 UTC. 1 January 1970 was a Thursday."""
    hours = int(ms) // HOUR_MS
    return (hours + 3 * 24) % 168


_HMS: List[str] = []


def hms_table() -> List[str]:
    """`HH:MM:SS` for every second of a day, built once per process."""
    if not _HMS:
        _HMS.extend("%02d:%02d:%02d" % (s // 3600, s // 60 % 60, s % 60) for s in range(86400))
    return _HMS


class Clock(object):
    """Fast formatting of many times that fall on a few days.

    `datetime.strftime` costs about a microsecond; this looks the day up in a small cache
    and the time of day in a table.
    """

    def __init__(self) -> None:
        self._hms = hms_table()
        self._days = {}  # type: dict

    def _day(self, day: int) -> Tuple[str, str]:
        found = self._days.get(day)
        if found is None:
            value = to_datetime(day * DAY_MS)
            found = (value.strftime("%Y-%m-%dT"), value.strftime("%Y/%m/%d"))
            self._days[day] = found
        return found

    def seconds(self, ms: int) -> str:
        """`2026-12-20T10:00:01Z`."""
        return self._day(ms // DAY_MS)[0] + self._hms[ms // 1000 % 86400] + "Z"

    def millis(self, ms: int) -> str:
        """`2026-12-20T10:00:01.123Z`."""
        return "%s%s.%03dZ" % (self._day(ms // DAY_MS)[0], self._hms[ms // 1000 % 86400], ms % 1000)

    def day_path(self, ms: int) -> str:
        """`2026/12/20`."""
        return self._day(ms // DAY_MS)[1]
