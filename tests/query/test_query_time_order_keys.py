"""The two keys that put events in order of time: `newest_first_key`, `oldest_first_key`.

The text of `_time` does not order the way instants do. A whole second is written
without a fraction and reads later than every fraction of it, `.5` reads later than
`.51`, a time written with an offset reads by its local clock, and what YAML makes of
an unquoted timestamp is no text at all. Every place that orders events by time uses
one of these keys, so all of them read a time the same way.
"""

import random
from datetime import datetime, timedelta, timezone

import pytest

from trailgrep.query import stages
from trailgrep.query.stages import newest_first_key, oldest_first_key


def event(moment):
    return {"_time": moment}


def newest_first(moments):
    events = [event(moment) for moment in moments]
    events.sort(key=newest_first_key, reverse=True)
    return [item["_time"] for item in events]


def oldest_first(moments):
    events = [event(moment) for moment in moments]
    events.sort(key=oldest_first_key)
    return [item["_time"] for item in events]


#: One instant after the other, each spelled a different way.
RISING = [
    "2026-12-20T09:59:59.999Z",
    "2026-12-20T10:00:00Z",                # the whole second: the oldest of its second
    "2026-12-20T10:00:00.5Z",
    "2026-12-20T15:30:00.51+05:30",        # .51 of the same second, on another clock
    "2026-12-20T10:00:00.9Z",
    "2026-12-20T02:00:01-08:00",           # one second on, far to the west
    "2026-12-20T10:00:02",                 # no zone is UTC, as an engine reads `_time`
    "2026-12-20 10:00:03+00:00",           # a space, as `str(datetime)` writes it
    "2026-12-20T10:00:04.123456Z",
]


def test_spellings_of_rising_instants_come_out_in_their_order():
    for seed in range(20):
        mixed = list(RISING)
        random.Random(seed).shuffle(mixed)
        assert oldest_first(mixed) == RISING, seed
        assert newest_first(mixed) == RISING[::-1], seed


def test_text_order_is_wrong_for_these_so_the_test_means_something():
    assert sorted(RISING) != RISING


@pytest.mark.parametrize("one,other", [
    ("2026-12-20T10:00:00Z", "2026-12-20T10:00:00+00:00"),
    ("2026-12-20T10:00:00Z", "2026-12-20T10:00:00.000Z"),
    ("2026-12-20T10:00:00Z", "2026-12-20T15:30:00+05:30"),
    ("2026-12-20T10:00:00Z", "2026-12-20T10:00:00"),
    ("2026-12-20T10:00:00.5Z", "2026-12-20T10:00:00.500000Z"),
    ("2026-12-20T10:00:00Z", datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)),
    ("2026-12-20T10:00:00Z", datetime(2026, 12, 20, 10, 0)),
    ("2026-12-20T10:00:00Z",
     datetime(2026, 12, 20, 15, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))),
    ("2026-12-20T10:00:00Z", 1797760800),               # seconds since the epoch
    ("2026-12-20T10:00:00Z", 1797760800000),            # milliseconds
    ("2026-12-20T10:00:00.25Z", 1797760800.25),
    ("2026-12-20T10:00:00Z", "1797760800"),             # a number written as text
])
def test_two_spellings_of_one_instant_have_one_key(one, other):
    assert newest_first_key(event(one)) == newest_first_key(event(other))
    assert oldest_first_key(event(one)) == oldest_first_key(event(other))


def test_the_key_is_the_millisecond_so_one_read_keeps_its_own_order():
    """An engine orders its hits by the millisecond: two events of one millisecond are
    equal here, and the stable sort leaves them as they came."""
    first, second = "2026-12-20T10:00:00.0001Z", "2026-12-20T10:00:00.0009Z"
    assert newest_first_key(event(first)) == newest_first_key(event(second))
    assert newest_first([first, second]) == [first, second]
    assert newest_first([second, first]) == [second, first]
    assert oldest_first([second, first]) == [second, first]
    assert newest_first_key(event("2026-12-20T10:00:00.001Z")) \
        > newest_first_key(event("2026-12-20T10:00:00.0009Z"))


NOT_TIMES = [None, "", "soon", "2026-12-20", "10:00:00", True, False, [], {}, float("nan"),
             float("inf"), "2026-13-45T10:00:00Z", "9" * 400]


@pytest.mark.parametrize("value", NOT_TIMES)
def test_what_is_no_time_has_one_place_and_never_raises(value):
    assert newest_first_key(event(value)) == newest_first_key({})
    assert oldest_first_key(event(value)) == oldest_first_key({})


def test_an_event_without_a_time_comes_last_in_both_orders_and_keeps_its_place():
    real = ["2026-12-20T10:00:00Z", "2026-12-20T10:00:01Z"]
    mixed = ["soon", real[0], None, real[1], "later"]
    assert newest_first(mixed) == [real[1], real[0], "soon", None, "later"]
    assert oldest_first(mixed) == [real[0], real[1], "soon", None, "later"]
    # Something that is no event at all is ordered like an event without a time.
    assert newest_first_key("x") == newest_first_key({}) < newest_first_key(event(real[0]))
    assert oldest_first_key(7) == oldest_first_key({}) > oldest_first_key(event(real[0]))


def test_the_engine_spelling_keeps_the_key_it_had():
    """What the engines hand back (`...:SSZ`, `...:SS.fffZ`) is read without parsing a
    date: the key of such a time is what it was before other spellings were read."""
    assert newest_first_key(event("2026-12-24T09:55:00Z")) == (1, "2026-12-24T09:55:00000")
    assert newest_first_key(event("2026-12-24T09:55:00.5Z")) == (1, "2026-12-24T09:55:00500")
    assert newest_first_key(event("2026-12-24T15:25:00+05:30")) == (1, "2026-12-24T09:55:00000")
    assert oldest_first_key(event("2026-12-24T09:55:00Z")) == (0, "2026-12-24T09:55:00000")


def test_every_key_of_a_time_has_one_width():
    """Keys are compared as text, so they must all be as wide: the year in four digits,
    the millisecond in three."""
    widths = set()
    for value in RISING + [0, 1, 999999999, 1797760800, "0001-01-01T00:00:00Z",
                           "9999-12-31T23:59:59.999999Z", datetime(1, 1, 1),
                           datetime(9999, 12, 31, 23, 59, 59, 999999)]:
        marker, text = newest_first_key(event(value))
        assert marker == 1, value
        widths.add(len(text))
    assert widths == {stages.TIME_KEY_WIDTH} == {22}


def test_times_before_the_epoch_order_too():
    assert oldest_first(["1970-01-01T00:00:00Z", "1969-12-31T23:59:59.9Z", -1, -0.5]) == \
        [-1, -0.5, "1969-12-31T23:59:59.9Z", "1970-01-01T00:00:00Z"]
