"""Report schedules: when a report is due.

    schedule = parse("weekly monday 08:00")
    zone = time_zone("Europe/Berlin")
    previous_slot(schedule, zone, now)     # the latest scheduled time at or before now
    next_slot(schedule, zone, now)         # the first scheduled time after now

Three forms, all with a 24-hour wall-clock time in the report's time zone:

    daily HH:MM
    weekly <day> HH:MM         day: monday ... sunday (or mon ... sun)
    monthly <day> HH:MM        day: 1 to 31, or last

Rules for the awkward dates:

- `monthly 31` (or 29, 30) in a shorter month runs on that month's last day, so a
  monthly report never skips a month.
- A wall-clock time that does not exist on the day the clocks go forward runs once, as
  soon as the clocks have moved (02:30 becomes 03:30 that day).
- A wall-clock time that happens twice on the day the clocks go back runs once, at the
  first of the two.

A slot is epoch seconds. Nothing here reads the clock.
"""

import calendar
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Iterator, Optional

__all__ = ["Schedule", "ScheduleError", "parse", "time_zone", "previous_slot", "next_slot",
           "describe", "WEEKDAYS"]

WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_SHORT = {name[:3]: number for number, name in enumerate(WEEKDAYS)}
_CLOCK = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)\Z")
_OFFSET = re.compile(r"^(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?\Z", re.IGNORECASE)
#: How far to look for a slot. A monthly schedule has one in every month.
_SEARCH_DAYS = 64
FORMS = "daily HH:MM, weekly <day> HH:MM or monthly <day> HH:MM"


class ScheduleError(ValueError):
    """The schedule or the time zone is not one this module understands."""

    def __init__(self, message: str, field: str = "schedule"):
        ValueError.__init__(self, message)
        self.message = message
        self.field = field


class Schedule(object):
    """A parsed schedule. `weekday` is 0 for Monday; `monthday` is 1 to 31, or 0 for
    the last day of the month."""

    __slots__ = ("kind", "hour", "minute", "weekday", "monthday")

    def __init__(self, kind: str, hour: int, minute: int, weekday: Optional[int] = None,
                 monthday: Optional[int] = None):
        self.kind = kind
        self.hour = hour
        self.minute = minute
        self.weekday = weekday
        self.monthday = monthday

    def text(self) -> str:
        """The canonical spelling, which `parse` reads back to the same schedule."""
        clock = "%02d:%02d" % (self.hour, self.minute)
        if self.kind == "weekly":
            return "weekly %s %s" % (WEEKDAYS[self.weekday or 0], clock)
        if self.kind == "monthly":
            return "monthly %s %s" % ("last" if not self.monthday else self.monthday, clock)
        return "daily %s" % clock

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Schedule) and self.text() == other.text()

    def __hash__(self) -> int:
        return hash(self.text())

    def __repr__(self) -> str:
        return "Schedule(%s)" % self.text()

    def on(self, day: date) -> bool:
        """True when the schedule has a slot on this local date."""
        if self.kind == "daily":
            return True
        if self.kind == "weekly":
            return day.weekday() == self.weekday
        last = calendar.monthrange(day.year, day.month)[1]
        return day.day == (last if not self.monthday else min(self.monthday, last))


def _clock(text: str) -> Any:
    found = _CLOCK.match(text)
    if not found:
        raise ScheduleError("The time %r is not a 24-hour time. Write it as HH:MM, for "
                            "example 08:00 or 17:30." % text)
    return int(found.group(1)), int(found.group(2))


def parse(text: Any) -> Schedule:
    """Read a schedule. Raises `ScheduleError` that says what to write instead."""
    if not isinstance(text, str) or not text.strip():
        raise ScheduleError("A schedule is required. Use %s." % FORMS)
    parts = text.strip().lower().split()
    kind = parts[0]
    if kind == "daily" and len(parts) == 2:
        hour, minute = _clock(parts[1])
        return Schedule("daily", hour, minute)
    if kind == "weekly" and len(parts) == 3:
        name = parts[1]
        if name in WEEKDAYS:
            weekday = WEEKDAYS.index(name)
        elif name in _SHORT:
            weekday = _SHORT[name]
        else:
            raise ScheduleError("%r is not a day of the week. Use monday, tuesday, "
                                "wednesday, thursday, friday, saturday or sunday." % parts[1])
        hour, minute = _clock(parts[2])
        return Schedule("weekly", hour, minute, weekday=weekday)
    if kind == "monthly" and len(parts) == 3:
        if parts[1] == "last":
            monthday = 0
        elif parts[1].isdigit() and 1 <= int(parts[1]) <= 31:
            monthday = int(parts[1])
        else:
            raise ScheduleError("%r is not a day of the month. Use 1 to 31, or last for "
                                "the last day of every month." % parts[1])
        hour, minute = _clock(parts[2])
        return Schedule("monthly", hour, minute, monthday=monthday)
    raise ScheduleError("The schedule %r is not understood. Use %s." % (text.strip(), FORMS))


def time_zone(name: Any) -> Any:
    """A tzinfo for `UTC`, a fixed offset (`+02:00`, `UTC-5`) or an IANA name
    (`Europe/Berlin`). Raises `ScheduleError` for anything else."""
    if name is None or name == "":
        return timezone.utc
    if not isinstance(name, str):
        raise ScheduleError("timezone must be text such as UTC or Europe/Berlin.", "timezone")
    text = name.strip()
    if text.upper() in ("UTC", "Z", "GMT"):
        return timezone.utc
    found = _OFFSET.match(text)
    if found:
        hours, minutes = int(found.group(2)), int(found.group(3) or 0)
        if hours > 14 or minutes > 59:
            raise ScheduleError("The time zone offset %r is out of range." % text, "timezone")
        delta = timedelta(hours=hours, minutes=minutes)
        return timezone(delta if found.group(1) == "+" else -delta)
    try:
        import zoneinfo
        return zoneinfo.ZoneInfo(text)
    except Exception:  # noqa: BLE001 - unknown key, bad key or no time zone data
        raise ScheduleError("The time zone %r is not known on this server. Use UTC, a fixed "
                            "offset such as +02:00, or an IANA name such as Europe/Berlin."
                            % text, "timezone")


def _slot(schedule: Schedule, zone: Any, day: date) -> float:
    """Epoch seconds of the slot on local date `day`. With `fold=0` a time inside the
    spring gap takes the offset from before the change (so it lands just after the
    gap), and a time that happens twice takes its first occurrence."""
    local = datetime(day.year, day.month, day.day, schedule.hour, schedule.minute,
                     tzinfo=zone)
    return local.timestamp()


def _days(start: date, step: int) -> Iterator[date]:
    for number in range(_SEARCH_DAYS):
        try:
            yield start + timedelta(days=step * number)
        except OverflowError:
            return


def previous_slot(schedule: Schedule, zone: Any, now: float) -> Optional[float]:
    """The latest slot at or before `now`, or None when there is none in reach."""
    today = datetime.fromtimestamp(now, zone).date()
    for day in _days(today + timedelta(days=1), -1):
        if schedule.on(day):
            slot = _slot(schedule, zone, day)
            if slot <= now:
                return slot
    return None


def next_slot(schedule: Schedule, zone: Any, after: float) -> Optional[float]:
    """The first slot strictly after `after`, or None when there is none in reach."""
    today = datetime.fromtimestamp(after, zone).date()
    for day in _days(today - timedelta(days=1), 1):
        if schedule.on(day):
            slot = _slot(schedule, zone, day)
            if slot > after:
                return slot
    return None


def describe(schedule: Schedule, zone_name: str = "UTC") -> str:
    """The schedule in words, for lists and emails."""
    clock = "%02d:%02d" % (schedule.hour, schedule.minute)
    if schedule.kind == "weekly":
        when = "Every %s at %s" % (WEEKDAYS[schedule.weekday or 0].capitalize(), clock)
    elif schedule.kind == "monthly":
        if not schedule.monthday:
            when = "On the last day of every month at %s" % clock
        else:
            when = "On day %d of every month at %s" % (schedule.monthday, clock)
            if schedule.monthday > 28:
                when += " (the last day in shorter months)"
    else:
        when = "Every day at %s" % clock
    return "%s %s" % (when, zone_name or "UTC")
