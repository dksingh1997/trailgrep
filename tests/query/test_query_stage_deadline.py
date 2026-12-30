"""A stage takes no more time than the search has.

No stage looked at the deadline of the search or at whether its caller had gone
(`trailgrep.searchguard.check`), so a stage went on for as long as its records, or the
combinations of the leaves of one record, lasted: the search was only stopped between two
steps of the engine. Every stage now looks before it starts and every `LOOK_EVERY` records.
"""

import time

import pytest

from trailgrep import searchguard, searchlimits
from trailgrep.query import parse, run_stages, stages
from trailgrep.query.stages import LOOK_EVERY

MIB = 1 << 20


def _wide(fields, leaves):
    """One event whose `fields` each hold `leaves` different values."""
    event = {"_time": "2026-12-30T10:00:00Z"}
    for number in range(fields):
        event["f%d" % number] = ["f%d-%05d" % (number, i) for i in range(leaves)]
    return event


class _Looks(object):
    """Stands in for the caller of a search: counts how often a stage asks whether the
    caller has gone, and says yes from the `gone_at`-th time on."""

    def __init__(self, gone_at=None):
        self.count = 0
        self.gone_at = gone_at

    def __call__(self):
        self.count += 1
        return self.gone_at is not None and self.count >= self.gone_at


def test_a_distinct_count_of_several_fields_stops_when_the_caller_has_gone():
    """2.25 million combinations in one event, all of them walked before: without a look
    on the way the stage ends only when it has walked them all."""
    plan = parse("* | stats dc(f0, f1) as n")
    looks = _Looks(gone_at=6)
    began = time.monotonic()
    with pytest.raises(searchguard.SearchCancelled):
        with searchguard.budget(60, looks):
            run_stages([_wide(2, 1500)], plan.stages)
    assert looks.count == 6
    assert time.monotonic() - began < 5


def test_a_distinct_count_of_several_fields_stops_at_the_deadline():
    plan = parse("* | stats dc(f0, f1, f2) as n")       # 27 million combinations
    began = time.monotonic()
    with pytest.raises(searchguard.SearchTimeout):
        with searchguard.budget(0.2):
            run_stages([_wide(3, 300)], plan.stages)
    assert time.monotonic() - began < 5


def test_a_group_by_fields_that_hold_lists_stops_when_the_caller_has_gone():
    """One record is in 22,500 groups: below the limit on groups, so only time is spent."""
    plan = parse("* | stats count() by f0, f1")
    events = [_wide(2, 150)] * 3
    with searchguard.budget(60, _Looks()):
        with searchlimits.budget(64 * MIB, 50000):
            assert len(run_stages(events, plan.stages).rows) == 22500
    looks = _Looks(gone_at=8)
    with pytest.raises(searchguard.SearchCancelled):
        with searchguard.budget(60, looks):
            run_stages(events, plan.stages)
    assert looks.count == 8


_ROWS = 3 * LOOK_EVERY + 1          # four runs of records
_EVENTS = [{"_time": "2026-12-30T10:%02d:%02d.000Z" % (i // 60 % 60, i % 60), "user": "u%d" % (i % 9),
            "n": i, "tags": ["a", "b"] if i % 2 else ["a"]} for i in range(_ROWS)]
_STAGES = [
    "stats count()", "stats count(), sum(n) by user", "stats dc(user, tags)",
    "stats count() by tags, user", "timechart span=1m count() by user", "top 3 user",
    "rare user", "where n > 10", "eval m = n + 1", "dedup user", "fields user, n",
    "fields - n", "rename user as who", "rex field=user \"u(?P<digit>\\d)\"",
    "lookup names user output name", "join type=inner lookuptable(\"names\") on user",
    "join type=anti lookuptable(\"names\") on user",
    "stats count() by user | where count > 0", "fields user, n | eval m = n * 2",
    "fields user, n | rename n as m", "fields user, n | fields - n",
    "fields user, n | rex field=user \"u(?P<digit>\\d)\"",
    "fields user, n | lookup names user output name",
]
_LOOKUPS = {"names": [{"user": "u%d" % i, "name": "User %d" % i} for i in range(9)]}


@pytest.mark.parametrize("text", _STAGES)
def test_every_stage_looks_at_the_deadline_as_it_reads_its_records(text):
    """A look before each stage, and one for each run of `LOOK_EVERY` records in the
    first: with four runs of records that is five, and the budget's own makes six."""
    plan = parse("* | " + text)
    looks = _Looks()
    with searchguard.budget(60, looks):
        run_stages(list(_EVENTS), plan.stages, lookups=_LOOKUPS)
    assert looks.count >= 6, "%d looks over %d records" % (looks.count, _ROWS)


@pytest.mark.parametrize("text", _STAGES)
def test_every_stage_stops_among_its_records_when_the_caller_has_gone(text):
    """Gone at the fourth look: that is after the stage began and before it read every
    record."""
    plan = parse("* | " + text)
    looks = _Looks(gone_at=4)
    with pytest.raises(searchguard.SearchCancelled):
        with searchguard.budget(60, looks):
            run_stages(list(_EVENTS), plan.stages, lookups=_LOOKUPS)
    assert looks.count == 4


def test_a_sort_looks_at_the_deadline_before_each_of_its_keys():
    plan = parse("* | sort user, -n")
    looks = _Looks()
    with searchguard.budget(60, looks):
        run_stages(list(_EVENTS), plan.stages)
    assert looks.count == 4            # the budget's own, before the stage, and one a key


def test_stages_outside_a_search_are_not_looked_at_and_give_the_same_rows():
    for text in _STAGES:
        plan = parse("* | " + text)
        outside = run_stages(list(_EVENTS), plan.stages, lookups=_LOOKUPS)
        with searchguard.budget(60, _Looks()):
            with searchlimits.budget(256 * MIB, 50000):
                inside = run_stages(list(_EVENTS), plan.stages, lookups=_LOOKUPS)
        assert (outside.columns, outside.rows, outside.events) == \
            (inside.columns, inside.rows, inside.events), text


def test_the_runs_of_records_hold_every_record_once_and_in_order():
    for count in (0, 1, LOOK_EVERY - 1, LOOK_EVERY, LOOK_EVERY + 1, 5 * LOOK_EVERY + 7):
        records = [{"n": i} for i in range(count)]
        runs = list(stages._runs(records))
        assert [record for run in runs for record in run] == records
        assert all(len(run) <= LOOK_EVERY for run in runs)
        assert len(runs) == max(1, -(-count // LOOK_EVERY))
