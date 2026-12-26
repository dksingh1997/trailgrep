"""The time units of `trailgrep.core.timeutil`: weeks and years beside the shorter ones, and
the same length for each unit as the query API's time ranges use."""

from datetime import datetime, timedelta, timezone

import pytest

from trailgrep.core import timeutil
from trailgrep.core.timeutil import TimeError, parse_duration, parse_time

NOW = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("text, seconds", [
    ("250ms", 0.25), ("30s", 30), ("5m", 300), ("1h", 3600), ("7d", 604800),
    ("1w", 604800), ("2w", 1209600), ("1y", 31536000), ("3y", 94608000), ("2 w", 1209600),
])
def test_a_duration_is_a_number_and_a_unit(text, seconds):
    assert parse_duration(text) == seconds


def test_a_week_is_seven_days_and_a_year_is_365_days():
    assert parse_duration("1w") == parse_duration("7d")
    assert parse_duration("1y") == parse_duration("365d")


@pytest.mark.parametrize("text, back", [
    ("-2w", timedelta(days=14)), ("-1y", timedelta(days=365)), ("-15m", timedelta(minutes=15)),
])
def test_a_relative_time_takes_weeks_and_years(text, back):
    assert parse_time(text, NOW) == NOW - back


def test_a_relative_time_can_look_ahead_in_the_same_units():
    assert parse_time("+1w", NOW) == NOW + timedelta(days=7)
    assert parse_time("+1y", NOW) == NOW + timedelta(days=365)


@pytest.mark.parametrize("text", ["1mo", "1M", "2 weeks", "1.5y", "y", "-1q", "w1"])
def test_a_unit_nobody_declared_is_refused_and_not_guessed(text):
    with pytest.raises(TimeError):
        parse_duration(text)
    with pytest.raises(TimeError):
        parse_time("-" + text.lstrip("-"), NOW)


def test_the_units_are_the_ones_the_query_api_uses():
    """`-1y` must mean the same moment in a rule, a query and a request to the API."""
    timerange = pytest.importorskip("trailgrep.queryapi.timerange")
    assert timeutil._UNIT_SECONDS == timerange.UNIT_SECONDS
    for unit in ("w", "y"):
        assert unit in timeutil._UNIT_SECONDS
