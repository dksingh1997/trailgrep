"""The newest event of a request is the one with the latest instant.

`MeteredEngine` tells whoever counts a request which `_time` in it is the newest: the
"last event" a connection shows, and what its health reads to say whether data still
arrives. It took the greatest `_time` as text. A whole second reads later than its own
fractions, a time written with an offset reads by its local clock, and one event
whose `_time` is no time at all and reads later than a year hid every real time of
its request.
"""

import pytest

from trailgrep.connections import metering
from trailgrep.connections.metering import MeteredEngine
from trailgrep.core import parse_rfc3339


class Taking(object):
    """An engine that takes every event it is given."""

    def ingest(self, name, events, *args, **kwargs):
        return {"ingested": len(events), "rejected": 0}


def batch_of(moments, clock=None):
    told = []
    engine = MeteredEngine(Taking(), told.append, clock=clock)
    assert engine.ingest("trail", [{"_time": moment, "msg": "m%d" % number}
                                   for number, moment in enumerate(moments)]) \
        == {"ingested": len(moments), "rejected": 0}
    assert engine.failures == 0
    batch, = told
    return batch


def newest(*moments):
    return batch_of(moments).newest


def at(text):
    return parse_rfc3339(text).timestamp()


def test_the_whole_second_is_not_newer_than_its_fractions():
    assert newest("2026-12-20T05:00:05Z", "2026-12-20T05:00:05.9Z", "2026-12-20T05:00:05.51Z") \
        == at("2026-12-20T05:00:05.9Z")
    assert newest("2026-12-20T05:00:05.5Z", "2026-12-20T05:00:05.51Z") \
        == at("2026-12-20T05:00:05.51Z")


def test_an_offset_is_read_as_its_instant():
    """`10:00+05:30` is half past four in UTC, half an hour before five."""
    assert newest("2026-12-20T10:00:00+05:30", "2026-12-20T05:00:00Z") \
        == at("2026-12-20T05:00:00Z")
    assert newest("2026-12-20T05:00:00Z", "2026-12-19T21:00:01-08:00") \
        == at("2026-12-20T05:00:01Z")


def test_z_and_a_zero_offset_are_the_same_clock():
    assert newest("2026-12-20T05:00:00Z", "2026-12-20T05:00:00.5+00:00",
                  "2026-12-20T05:00:00+00:00") == at("2026-12-20T05:00:00.5Z")


def test_a_time_without_a_zone_is_utc_as_the_engines_read_it():
    assert newest("2026-12-20T05:00:07", "2026-12-20T10:30:06+05:30") \
        == at("2026-12-20T05:00:07Z")
    assert newest("2026-12-20T05:00:07", "2026-12-20T05:00:06.5Z") == at("2026-12-20T05:00:07Z")


@pytest.mark.parametrize("junk", ["zebra", "soon", "a week ago", "2026-12-20", "~", "9999"])
def test_one_event_that_carries_no_time_does_not_hide_the_others(junk):
    assert newest("2026-12-20T05:00:00Z", junk, "2026-12-20T05:00:03Z") \
        == at("2026-12-20T05:00:03Z")
    assert newest(junk, "2026-12-20T05:00:03Z") == at("2026-12-20T05:00:03Z")


def test_a_request_without_any_time_has_no_newest():
    assert newest("zebra", "soon") is None
    assert newest(None, "", 12) is None


def test_a_number_is_no_time_of_an_event():
    """An engine keeps no time for a `_time` that is a number (`fake._nanos`), so the
    number is not the newest time of the request either, written as text or not."""
    assert newest(1797742900, "2026-12-20T05:00:00Z", 1797742900000) \
        == at("2026-12-20T05:00:00Z")
    assert newest("1797742900", "2026-12-20T05:00:00Z") == at("2026-12-20T05:00:00Z")
    assert newest(1797742900) is None


def test_the_newest_is_the_same_number_as_before_where_the_text_was_right():
    """One spelling, one width: there the text ordered like the instants, and the value
    handed on is still that time read the same way."""
    moments = ["2026-12-20T05:00:0%d.%03dZ" % (number % 10, number * 7 % 1000)
               for number in range(50)]
    assert newest(*moments) == metering._epoch(max(moments))
    whole = ["2026-12-20T05:%02d:00Z" % minute for minute in (3, 59, 12)]
    assert newest(*whole) == metering._epoch("2026-12-20T05:59:00Z")


def test_the_lag_sample_is_measured_as_before():
    clock = lambda: at("2026-12-20T05:01:00Z")  # noqa: E731
    batch = batch_of(["2026-12-20T05:00:00Z", "2026-12-20T10:30:30+05:30", "zebra"], clock)
    assert batch.lags == [60.0, 30.0]
    assert [when for when, _ in batch.times] == [at("2026-12-20T05:00:00Z"),
                                                 at("2026-12-20T05:00:30Z"), None]
    assert batch.newest == at("2026-12-20T05:00:30Z")
