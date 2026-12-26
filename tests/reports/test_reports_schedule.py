"""Report schedules: parsing, time zones, month ends and clock changes."""

from datetime import datetime, timezone

import pytest

from trailgrep.reports.schedule import (ScheduleError, describe, next_slot, parse, previous_slot,
                                     time_zone)


def utc(year, month, day, hour=0, minute=0, second=0):
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp()


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_parse_and_canonical_text():
    assert parse("daily 07:05").text() == "daily 07:05"
    assert parse("  Daily   7:05 ").text() == "daily 07:05"
    assert parse("weekly Mon 08:00").text() == "weekly monday 08:00"
    assert parse("weekly sunday 23:59").text() == "weekly sunday 23:59"
    assert parse("monthly 1 06:00").text() == "monthly 1 06:00"
    assert parse("monthly last 06:00").text() == "monthly last 06:00"
    assert parse("monthly 31 00:00") == parse("MONTHLY 31 0:00")


@pytest.mark.parametrize("text", [
    "", "hourly 10:00", "daily", "daily 24:00", "daily 8:60", "daily 8am", "weekly 08:00",
    "weekly funday 08:00", "monthly 0 08:00", "monthly 32 08:00", "monthly first 08:00",
    "daily 08:00 UTC", "every Monday 08:00 UTC", None, 5])
def test_parse_refuses_what_it_does_not_understand(text):
    with pytest.raises(ScheduleError) as caught:
        parse(text)
    assert caught.value.field == "schedule" and caught.value.message


def test_time_zones():
    assert time_zone(None) is timezone.utc and time_zone("utc") is timezone.utc
    assert time_zone("+05:30").utcoffset(None).total_seconds() == 19800
    assert time_zone("UTC-5").utcoffset(None).total_seconds() == -18000
    assert str(time_zone("Europe/Berlin")) == "Europe/Berlin"
    for bad in ("Mars/Olympus", "+25:00", 7, "../etc/passwd"):
        with pytest.raises(ScheduleError) as caught:
            time_zone(bad)
        assert caught.value.field == "timezone"


def test_daily_in_utc():
    schedule = parse("daily 08:00")
    zone = time_zone("UTC")
    assert previous_slot(schedule, zone, utc(2026, 12, 21, 12)) == utc(2026, 12, 21, 8)
    assert previous_slot(schedule, zone, utc(2026, 12, 21, 7, 59, 59)) == utc(2026, 12, 20, 8)
    # the slot itself is due at that very second
    assert previous_slot(schedule, zone, utc(2026, 12, 21, 8)) == utc(2026, 12, 21, 8)
    assert next_slot(schedule, zone, utc(2026, 12, 21, 8)) == utc(2026, 12, 22, 8)
    assert next_slot(schedule, zone, utc(2026, 12, 21, 7, 59, 59)) == utc(2026, 12, 21, 8)


def test_daily_follows_the_wall_clock_of_the_zone():
    schedule = parse("daily 08:00")
    new_york = time_zone("America/New_York")
    # winter: UTC-5, summer: UTC-4
    assert iso(previous_slot(schedule, new_york, utc(2026, 12, 21, 20))) == "2026-12-21T13:00:00Z"
    assert iso(previous_slot(schedule, new_york, utc(2026, 7, 1, 20))) == "2026-07-01T12:00:00Z"
    assert iso(previous_slot(schedule, time_zone("+05:30"), utc(2026, 12, 21, 20))) == \
        "2026-12-21T02:30:00Z"


def test_a_zone_ahead_of_utc_has_its_slot_on_the_previous_utc_date():
    schedule = parse("daily 00:30")
    auckland = time_zone("Pacific/Auckland")          # UTC+13 in December
    assert iso(next_slot(schedule, auckland, utc(2026, 12, 24, 0))) == "2026-12-24T11:30:00Z"
    assert iso(previous_slot(schedule, auckland, utc(2026, 12, 24, 12))) == "2026-12-24T11:30:00Z"


def test_weekly():
    schedule = parse("weekly monday 08:00")
    zone = time_zone("UTC")
    thursday = utc(2026, 12, 24, 12)
    assert datetime.fromtimestamp(thursday, timezone.utc).strftime("%A") == "Thursday"
    assert iso(previous_slot(schedule, zone, thursday)) == "2026-12-21T08:00:00Z"
    assert iso(next_slot(schedule, zone, thursday)) == "2026-12-28T08:00:00Z"
    # the day of the week is the local one: Monday 08:00 in Auckland is Sunday in UTC
    assert iso(next_slot(schedule, time_zone("Pacific/Auckland"), thursday)) == \
        "2026-12-27T19:00:00Z"


def test_monthly_day_that_a_month_does_not_have_runs_on_its_last_day():
    schedule = parse("monthly 31 09:00")
    zone = time_zone("UTC")
    slots = []
    moment = utc(2027, 1, 1)
    for _ in range(5):
        moment = next_slot(schedule, zone, moment)
        slots.append(iso(moment))
    assert slots == ["2027-01-31T09:00:00Z", "2027-02-28T09:00:00Z", "2027-03-31T09:00:00Z",
                     "2027-04-30T09:00:00Z", "2027-05-31T09:00:00Z"]
    # a leap year has 29 days in February
    assert iso(next_slot(parse("monthly 30 09:00"), zone, utc(2028, 2, 1))) == \
        "2028-02-29T09:00:00Z"
    assert iso(next_slot(parse("monthly last 09:00"), zone, utc(2028, 2, 1))) == \
        "2028-02-29T09:00:00Z"
    assert iso(previous_slot(parse("monthly last 09:00"), zone, utc(2027, 3, 15))) == \
        "2027-02-28T09:00:00Z"


def test_monthly_across_the_end_of_the_year():
    schedule = parse("monthly 1 06:00")
    zone = time_zone("UTC")
    assert iso(next_slot(schedule, zone, utc(2026, 12, 24, 12))) == "2027-01-01T06:00:00Z"
    assert iso(previous_slot(schedule, zone, utc(2027, 1, 1, 5, 59))) == "2026-12-01T06:00:00Z"


def test_a_time_inside_the_spring_gap_runs_once_after_the_gap():
    # Europe/Berlin: 2026-03-29, 02:00 becomes 03:00, so 02:30 does not exist
    schedule = parse("daily 02:30")
    berlin = time_zone("Europe/Berlin")
    slots = []
    moment = utc(2026, 3, 28, 12)
    for _ in range(3):
        moment = next_slot(schedule, berlin, moment)
        slots.append(iso(moment))
    assert slots == ["2026-03-29T01:30:00Z",       # 03:30 summer time
                     "2026-03-30T00:30:00Z", "2026-03-31T00:30:00Z"]


def test_a_time_that_happens_twice_in_autumn_runs_once_at_the_first():
    # Europe/Berlin: 2026-10-25, 03:00 becomes 02:00, so 02:30 happens twice
    schedule = parse("daily 02:30")
    berlin = time_zone("Europe/Berlin")
    first = next_slot(schedule, berlin, utc(2026, 10, 24, 12))
    assert iso(first) == "2026-10-25T00:30:00Z"                 # still summer time
    assert iso(next_slot(schedule, berlin, first)) == "2026-10-26T01:30:00Z"
    # an hour later, at the second 02:30, the slot that is due is still the first one
    assert previous_slot(schedule, berlin, utc(2026, 10, 25, 1, 30)) == first


def test_describe():
    assert describe(parse("daily 08:00"), "UTC") == "Every day at 08:00 UTC"
    assert describe(parse("weekly fri 17:30"), "Europe/Berlin") == \
        "Every Friday at 17:30 Europe/Berlin"
    assert describe(parse("monthly 31 06:00")) == \
        "On day 31 of every month at 06:00 (the last day in shorter months) UTC"
    assert describe(parse("monthly last 06:00")) == "On the last day of every month at 06:00 UTC"
