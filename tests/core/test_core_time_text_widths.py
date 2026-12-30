"""The places that still order times as text are right only while the text they read
has one width, in UTC, from one formatter. This pins each formatter's width.

Read as text and why that is right:

- `store.records.timestamp` (27 wide, microseconds): the `created_at` of a store record
  in `compliance/evidence.py` (the oldest connection of a source type), `server/home.py`
  (the oldest open alert, and the UTC day an alert is counted in: the first ten
  characters), `entities/risk.py` (the newest alert among equals),
  `connections/manager.py` (the newest backfill); the notes, tasks, pins and activity of
  a case in `cases/manager.py`; the `last_used_at` of an API key in
  `auth/serviceaccounts.py`.
- `detect.alerting.iso` (24 wide, milliseconds): the `_time` of a detection, which is
  the `time` of its alert, in `detect/service.py` (when a rule last fired).
- `core.timeutil.to_rfc3339` (24 wide): `first_seen` and `last_seen` of an indicator in
  `enrich/threatintel.py`, on both sides of each comparison.
- `queryapi.timerange.rfc3339` (20 wide, whole seconds): the `created_at` of a deletion
  in `lifecycle/deletions.py`.
- `connections.cloudstorage.rfc3339` and `connections.metering.rfc3339` (20 wide): the
  day of a link's expiry in `connections/cloudlink.py`, and what a connection reports.

A formatter that drops a zero fraction or follows the local zone would break every one
of them without a failing test anywhere else.
"""

from datetime import datetime, timedelta, timezone

import pytest

from trailgrep.connections import cloudstorage, metering
from trailgrep.core.timeutil import to_rfc3339
from trailgrep.detect.alerting import iso
from trailgrep.queryapi import timerange
from trailgrep.store.records import timestamp

MICRO_WIDTH = 27        # 2026-12-20T05:00:00.000000Z
MILLI_WIDTH = 24        # 2026-12-20T05:00:00.000Z
SECOND_WIDTH = 20       # 2026-12-20T05:00:00Z
DAY_WIDTH = 10          # 2026-12-20

#: Epoch seconds, rising. Whole seconds, fractions of several lengths, the first second
#: of 1970 and the last of 9999.
RISING = [0.0, 0.5, 1.0, 59.25, 1797742800.0, 1797742800.001, 1797742800.5,
          1797742800.51, 1797742800.9, 1797742801.0, 1797829200.0, 4102444800.0,
          253402300799.0]


def _milli(seconds):
    return to_rfc3339(datetime.fromtimestamp(seconds, timezone.utc))


def _second(seconds):
    return to_rfc3339(datetime.fromtimestamp(seconds, timezone.utc), "s")


FORMATTERS = [
    ("store.records.timestamp", timestamp, MICRO_WIDTH, True),
    ("detect.alerting.iso", iso, MILLI_WIDTH, True),
    ("core.timeutil.to_rfc3339", _milli, MILLI_WIDTH, True),
    ("core.timeutil.to_rfc3339 in seconds", _second, SECOND_WIDTH, False),
    ("queryapi.timerange.rfc3339", timerange.rfc3339, SECOND_WIDTH, False),
    ("connections.cloudstorage.rfc3339", cloudstorage.rfc3339, SECOND_WIDTH, False),
    ("connections.metering.rfc3339", metering.rfc3339, SECOND_WIDTH, False),
]
NAMES = [name for name, _, _, _ in FORMATTERS]


@pytest.mark.parametrize("name,spell,width,fine", FORMATTERS, ids=NAMES)
def test_every_time_has_the_one_width_and_is_in_utc(name, spell, width, fine):
    for seconds in RISING:
        text = spell(seconds)
        assert len(text) == width and text.endswith("Z") and text[10] == "T", (name, text)
        assert text[:DAY_WIDTH] == datetime.fromtimestamp(
            seconds, timezone.utc).strftime("%Y-%m-%d"), "the first ten are the UTC day"


@pytest.mark.parametrize("name,spell,width,fine", FORMATTERS, ids=NAMES)
def test_text_order_is_time_order(name, spell, width, fine):
    texts = [spell(seconds) for seconds in RISING]
    assert texts == sorted(texts), name
    if fine:
        assert len(set(texts)) == len(texts), "a fraction of a second is told apart"
    assert max(texts) == texts[-1] and min(texts) == texts[0]


def test_a_whole_second_keeps_its_zeros():
    """The spelling that text order gets wrong is the one that drops them."""
    assert timestamp(1797742800.0) == "2026-12-20T05:00:00.000000Z"
    assert iso(1797742800.0) == "2026-12-20T05:00:00.000Z"
    assert _milli(1797742800.0) == "2026-12-20T05:00:00.000Z"
    assert timerange.rfc3339(1797742800.9) == "2026-12-20T05:00:00Z"


def test_a_time_given_in_another_zone_is_written_in_utc():
    east = datetime(2026, 12, 20, 10, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert to_rfc3339(east) == "2026-12-20T05:00:00.000Z"
    assert to_rfc3339(east, "s") == "2026-12-20T05:00:00Z"
