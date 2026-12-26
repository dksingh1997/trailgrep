"""Reading an event's time out of a field value."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, Optional, Sequence

from trailgrep.core import UTC, TimeError, parse_time, to_rfc3339

from .fields import Event, TransformError, get_path, split_path

TIME_FIELD = "_time"
TIME_CACHE_SIZE = 8192
_MISSING = object()
_OFFSET = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


def parse_timestamp(value: Any, pattern: Optional["re.Pattern[str]"] = None,
                    time_format: Optional[str] = None,
                    zone: Optional[timezone] = None) -> Optional[str]:
    """Read a time from a field value and return it as RFC 3339 with milliseconds.

    Accepts RFC 3339, RFC 2822 and epoch numbers in seconds, milliseconds, microseconds
    or nanoseconds, as numbers or as text. With `pattern`, the time is the text its one
    capture group matches. With `time_format` (a `strptime` format such as
    `%d/%b/%Y:%H:%M:%S %z`), only that format is tried; a time without an offset is in
    `zone` (UTC when omitted). Returns None when the value is not a time.
    """
    if isinstance(value, bool) or value is None:
        return None
    if pattern is not None:
        found = pattern.search(value if isinstance(value, str) else str(value))
        if not found:
            return None
        value = found.group(1)
    try:
        if time_format is not None:
            if not isinstance(value, str):
                value = str(value)
            when = datetime.strptime(value.strip(), time_format)
            if when.tzinfo is None:
                when = when.replace(tzinfo=zone or UTC)
            if when.year == 1900 and "%y" not in time_format.lower():
                # A format without a year (classic syslog): assume the current year, or
                # the previous one when that would put the time in the future.
                now = datetime.now(UTC)
                when = when.replace(year=now.year)
                if when - now > timedelta(days=1):
                    when = when.replace(year=now.year - 1)
            return to_rfc3339(when)
        if isinstance(value, (int, float)):
            return to_rfc3339(parse_time(value))
        if not isinstance(value, str):
            return None
        text = value.strip()
        if not text:
            return None
        if text[0].isdigit():
            # RFC 3339 and epoch digits. Text that starts otherwise must not reach
            # parse_time, which would read `now` or `-5m` as a relative time.
            try:
                return to_rfc3339(parse_time(text))
            except TimeError:
                pass
        when = parsedate_to_datetime(text)
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return to_rfc3339(when)
    except (TimeError, TypeError, ValueError, IndexError, OverflowError):
        return None


def parse_zone(text: Any) -> timezone:
    """`UTC`, `Z` or an offset such as `+05:30` as a timezone. Raises TransformError."""
    if isinstance(text, str):
        if text.upper() in ("UTC", "Z", "GMT"):
            return UTC
        found = _OFFSET.match(text.strip())
        if found:
            minutes = int(found.group(2)) * 60 + int(found.group(3))
            if minutes <= 24 * 60:
                return timezone(timedelta(minutes=-minutes if found.group(1) == "-" else minutes))
    raise TransformError("'timezone' must be UTC or an offset like +05:30, not %r" % (text,))


def make_time_extractor(paths: Sequence[str], regex: Optional[str] = None,
                        time_format: Optional[str] = None,
                        zone: Optional[timezone] = None) -> Callable[[Event], Optional[str]]:
    """Build `extract(event)`, which returns the event's time or None.

    paths: field paths tried in order; the first that holds a time wins.
    regex: optional pattern with exactly one capture group that picks the time out of
        a longer string.
    time_format: optional `strptime` format for times that are neither RFC 3339,
        RFC 2822 nor epoch numbers.
    zone: the timezone of times that carry none (UTC when omitted).
    """
    pattern = None
    if regex:
        try:
            pattern = re.compile(regex)
        except re.error as err:
            raise TransformError("invalid regex %r: %s" % (regex, err))
        if pattern.groups != 1:
            raise TransformError("regex %r must have exactly one capture group" % (regex,))
    if time_format is not None:
        if not isinstance(time_format, str) or "%" not in time_format:
            raise TransformError("'format' must be a strptime format such as "
                                 "'%%Y-%%m-%%d %%H:%%M:%%S', not %r" % (time_format,))
        try:
            datetime.strptime(datetime(2026, 12, 20, 10, 0, 1, tzinfo=UTC).strftime(time_format),
                              time_format)
        except (ValueError, TypeError) as err:
            raise TransformError("'format' %r is not a usable strptime format: %s"
                                 % (time_format, err))
    fields = [split_path(path) for path in paths]
    if not fields:
        raise TransformError("no timestamp field given")
    # Timestamps repeat a lot (many events in the same second), so remember results.
    cache: Dict[Any, Optional[str]] = {}

    def extract(event: Event) -> Optional[str]:
        for parts in fields:
            value = event.get(parts[0]) if len(parts) == 1 else get_path(event, parts)
            kind = type(value)
            if kind is not str and kind is not int and kind is not float:
                continue
            found = cache.get(value, _MISSING)
            if found is _MISSING:
                if len(cache) >= TIME_CACHE_SIZE:
                    cache.clear()
                found = cache[value] = parse_timestamp(value, pattern, time_format, zone)
            if found is not None:
                return found  # type: ignore
        return None

    return extract
