"""Claims on objects in the file state: who reads an object is settled before it is
read, for two runners in one process and for two processes on one database file. A
run keeps its claims by renewing them while it works, looks at them before it sends,
and writes a record only while the object is its own."""

import logging
import sqlite3
import threading

import pytest

from trailgrep.ingest import state as state_module
from trailgrep.ingest.state import DONE, PARTIAL, FileRecord, MemoryFileState, SqliteFileState

SLOT = ("rule", "app.jsonl", "1-1")
FIRST, SECOND, THIRD = ("rule", "first", "1-1"), ("rule", "second", "1-1"), ("rule", "third", "1-1")
#: A `stale_seconds` with which a claim takes nothing over.
NEVER = float("inf")


@pytest.fixture(params=["memory", "sqlite"])
def states(request, tmp_path):
    """Two views of one state: one object twice in memory, two connections to one
    database file otherwise."""
    if request.param == "memory":
        one = MemoryFileState()
        yield one, one
        return
    one = SqliteFileState(str(tmp_path / "ingest.db"))
    two = SqliteFileState(str(tmp_path / "ingest.db"))
    yield one, two
    one.close()
    two.close()


class Clock(object):
    """Stands in for the `time` module of the state: the time is what a test says."""

    def __init__(self, now):
        self.now = now

    def time(self):
        return self.now


def holder(state, slot):
    """Who holds an object that is held, and since when. It is asked as a claim of
    somebody else that takes nothing over."""
    return state.claim(*slot, owner="somebody-else", stale_seconds=NEVER, now=0.0)


def record(slot, status=DONE, events=3):
    return FileRecord(rule_id=slot[0], key=slot[1], etag=slot[2], status=status, events=events)


def beats(state, fail=0):
    """Make the renewals of a state countable: a semaphore that is released after
    each of them. The first `fail` of them raise, as a database does that is busy."""
    real, done, left = state.renew, threading.Semaphore(0), [fail]

    def renew(owner, now=None):
        try:
            if left[0]:
                left[0] -= 1
                raise sqlite3.OperationalError("database is locked")
            return real(owner, now)
        finally:
            done.release()

    state.renew = renew
    return done


def after(beat, count=2, seconds=30.0):
    """Wait for `count` renewals that ended after this was called. The last of two
    began after it was called, too: it saw the clock as the test had set it."""
    while beat.acquire(blocking=False):
        pass
    for _ in range(count):
        assert beat.acquire(timeout=seconds), "no renewal in %g seconds" % seconds


def test_the_second_claimer_is_refused_and_told_who_holds_the_object(states):
    one, two = states
    assert one.claim(*SLOT, owner="a", now=100.0) is None
    assert two.claim(*SLOT, owner="b", now=101.0) == ("a", 100.0)
    assert one.claim(*SLOT, owner="a", now=102.0) is None          # its own
    assert two.claim("rule", "app.jsonl", "2-2", owner="b", now=103.0) is None  # changed
    assert two.claim("other", "app.jsonl", "1-1", owner="b", now=103.0) is None
    two.release(*SLOT, owner="b")                                  # not b's to give back
    assert two.claim(*SLOT, owner="b", now=104.0) == ("a", 102.0)
    one.release(*SLOT, owner="a")
    assert two.claim(*SLOT, owner="b", now=105.0) is None
    assert one.claim(*SLOT, owner="a", now=106.0) == ("b", 105.0)


def test_a_claim_is_taken_over_when_it_is_old_and_not_a_moment_before(states):
    one, two = states
    assert one.claim(*SLOT, owner="a", now=1000.0) is None
    assert two.claim(*SLOT, owner="b", stale_seconds=60, now=1059.5) == ("a", 1000.0)
    one.renew("a", now=1050.0)                                     # a is alive
    assert two.claim(*SLOT, owner="b", stale_seconds=60, now=1109.5) == ("a", 1050.0)
    assert two.claim(*SLOT, owner="b", stale_seconds=60, now=1110.0) is None
    assert one.claim(*SLOT, owner="a", stale_seconds=60, now=1111.0) == ("b", 1110.0)


def test_a_claim_writes_its_own_object_only_and_the_end_of_a_run_gives_all_back(states):
    one, two = states
    assert one.claim(*FIRST, owner="a", now=1000.0) is None
    assert one.claim(*SECOND, owner="a", now=1050.0) is None
    assert holder(two, FIRST) == ("a", 1000.0)                     # the second left it alone
    assert one.renew("a", now=1055.0) == 2                         # a renewal is for all
    assert two.claim(*FIRST, owner="b", stale_seconds=60, now=1100.0) == ("a", 1055.0)
    one.release_all("a")
    assert two.claim(*FIRST, owner="b", now=1101.0) is None
    assert two.claim(*SECOND, owner="b", now=1101.0) is None
    two.release_all("a")                                           # nothing of a's is left
    assert one.claim(*FIRST, owner="a", now=1102.0) == ("b", 1101.0)
    assert one.renew("a", now=1103.0) == 0 and holder(one, FIRST) == ("b", 1101.0)


def test_what_a_claim_costs_does_not_grow_with_what_its_owner_holds(tmp_path):
    """A run with worker processes holds the claims of thousands of small files at a
    time. A claim that renewed all of them wrote all of them, for every file."""
    state = SqliteFileState(str(tmp_path / "ingest.db"))
    for number in range(200):
        assert state.claim("rule", "held-%d" % number, "1-1", owner="a", now=1000.0) is None
    before = state._db.total_changes
    assert state.claim("rule", "one-more", "1-1", owner="a", now=2000.0) is None
    written = state._db.total_changes - before
    state.close()
    assert written == 1, (
        "the owner holds 200 claims; one more claim wrote %d rows of the database"
        % written)


def test_the_look_renews_what_it_looks_at_and_names_what_is_not_its_owners(states):
    one, two = states
    for slot in (FIRST, SECOND, THIRD):
        assert one.claim(*slot, owner="a", now=1000.0) is None
    assert one.hold("a", [FIRST, SECOND], now=1040.0) == []
    assert holder(two, FIRST) == ("a", 1040.0) and holder(two, SECOND) == ("a", 1040.0)
    assert holder(two, THIRD) == ("a", 1000.0)                     # not looked at
    # Another run takes over what grew old, and only that.
    assert two.claim(*THIRD, owner="b", stale_seconds=60, now=1070.0) is None
    assert two.claim(*FIRST, owner="b", stale_seconds=60, now=1070.0) == ("a", 1040.0)
    never = ("rule", "never-claimed", "1-1")
    assert one.hold("a", [FIRST, THIRD, never], now=1080.0) == [
        (THIRD, ("b", 1070.0)), (never, None)]
    assert holder(two, FIRST) == ("a", 1080.0)                     # its own all the same
    assert holder(one, THIRD) == ("b", 1070.0)                     # and not b's
    assert one.hold("a", [], now=1090.0) == [] and one.hold("b", [THIRD], now=1090.0) == []
    two.release(*THIRD, owner="b")                                 # b is done with it
    assert one.hold("a", [THIRD], now=1095.0) == [(THIRD, None)]   # still not a's


def test_a_record_is_written_only_while_the_object_is_its_owners(states):
    one, two = states
    assert one.save_claimed([record(SLOT)], "a") == [(SLOT, None)]  # never claimed
    assert one.get(*SLOT) is None
    assert one.claim(*SLOT, owner="a", now=1000.0) is None
    assert one.save_claimed([record(SLOT, PARTIAL, 1)], "a", now=1010.0) == []
    assert two.get(*SLOT).events == 1 and holder(two, SLOT) == ("a", 1010.0)  # still held
    # Another run takes the object over. What the first run writes then is refused.
    assert two.claim(*SLOT, owner="b", stale_seconds=60, now=1070.0) is None
    assert one.save_claimed([record(SLOT)], "a", release=True, now=1071.0) == [
        (SLOT, ("b", 1070.0))]
    assert two.get(*SLOT).status == PARTIAL and two.get(*SLOT).events == 1
    assert holder(one, SLOT) == ("b", 1070.0)
    # The run that holds it writes, and gives it back in the same step.
    assert two.save_claimed([record(SLOT)], "b", release=True, now=1072.0) == []
    assert one.get(*SLOT).status == DONE and one.get(*SLOT).events == 3
    assert one.claim(*SLOT, owner="a", now=1073.0) is None         # free at once


def test_the_records_of_several_objects_are_written_all_or_not_at_all(states):
    one, two = states
    for slot in (FIRST, SECOND):
        assert one.claim(*slot, owner="a", now=1000.0) is None
    assert two.claim(*SECOND, owner="b", stale_seconds=60, now=1060.0) is None
    both = [record(FIRST, PARTIAL, 5), record(SECOND, PARTIAL, 5)]
    assert one.save_claimed(both, "a", now=1061.0) == [(SECOND, ("b", 1060.0))]
    assert one.get(*FIRST) is None and one.get(*SECOND) is None
    assert one.save_claimed(both[:1], "a", now=1062.0) == [] and two.get(*FIRST).events == 5


def test_the_keeper_renews_while_the_run_is_inside_it_and_gives_all_back_after(
        states, monkeypatch):
    one, two = states
    clock = Clock(1000.0)
    monkeypatch.setattr(state_module, "time", clock)
    beat = beats(one)
    assert one.claim(*FIRST, owner="a") is None and one.claim(*SECOND, owner="a") is None
    assert two.claim(*THIRD, owner="b") is None
    with state_module.ClaimKeeper(one, "a", seconds=0.005):
        for clock.now in (5000.0, 90000.0):                        # far beyond the bound
            after(beat)
            assert holder(two, FIRST) == ("a", clock.now)
            assert holder(two, SECOND) == ("a", clock.now)
            assert two.claim(*FIRST, owner="b") == ("a", clock.now)   # so it is refused
        assert holder(one, THIRD) == ("b", 1000.0)                 # not its own to renew
    assert two.claim(*FIRST, owner="b") is None and two.claim(*SECOND, owner="b") is None
    assert not [thread for thread in threading.enumerate()
                if thread.name == "trailgrep-ingest-claims"]


def test_a_renewal_that_fails_is_said_and_the_next_one_is_tried(states, monkeypatch, caplog):
    one, two = states
    clock = Clock(1000.0)
    monkeypatch.setattr(state_module, "time", clock)
    assert one.claim(*SLOT, owner="a") is None
    clock.now = 4000.0
    beat = beats(one, fail=2)
    with caplog.at_level(logging.WARNING, logger="trailgrep.ingest.state"):
        with state_module.ClaimKeeper(one, "a", seconds=0.005):
            for _ in range(3):                                     # two that fail, and one
                assert beat.acquire(timeout=30.0)
            assert holder(two, SLOT) == ("a", 4000.0)
    said = [entry.getMessage() for entry in caplog.records
            if "could not be renewed" in entry.getMessage()]
    assert len(said) == 2 and "OperationalError: database is locked" in said[0]


def test_the_keeper_gives_the_claims_back_when_the_run_ends_with_an_error(states):
    one, two = states
    assert one.claim(*SLOT, owner="a") is None
    with pytest.raises(RuntimeError, match="the run failed"):
        with state_module.ClaimKeeper(one, "a", seconds=3600.0):
            raise RuntimeError("the run failed")
    assert two.claim(*SLOT, owner="b") is None


def test_the_keeper_gives_the_claims_back_when_the_wait_for_its_thread_is_broken_off(states):
    """An interrupt that arrives while the run is on its way out, waiting for a
    renewal that is still going on."""
    one, two = states

    class BrokenOff(object):
        def __init__(self, thread):
            self.thread = thread

        def join(self, timeout=None):
            self.thread.join(timeout)
            raise KeyboardInterrupt()

        def is_alive(self):
            return self.thread.is_alive()

    assert one.claim(*SLOT, owner="a") is None
    keeper = state_module.ClaimKeeper(one, "a", seconds=3600.0)
    with pytest.raises(KeyboardInterrupt):
        with keeper:
            keeper._thread = BrokenOff(keeper._thread)
    assert two.claim(*SLOT, owner="b") is None


def test_claims_that_cannot_be_given_back_do_not_hide_the_error_of_the_run(states, caplog):
    one, _two = states

    def away(owner):
        raise sqlite3.OperationalError("database is locked")

    one.release_all = away
    with caplog.at_level(logging.WARNING, logger="trailgrep.ingest.state"):
        with pytest.raises(RuntimeError, match="the run failed"):
            with state_module.ClaimKeeper(one, "a", seconds=3600.0):
                raise RuntimeError("the run failed")
    assert "could not be given back (OperationalError: database is locked)" in caplog.text
    with pytest.raises(sqlite3.OperationalError):                  # the only error: raised
        with state_module.ClaimKeeper(one, "a", seconds=3600.0):
            pass


@pytest.mark.parametrize("text, seconds", [
    ("", 300.0), ("  ", 300.0), ("soon", 300.0), ("nan", 300.0), ("120", 120.0),
    ("60", 60.0), ("59.9", 60.0), ("0", 60.0), ("-5", 60.0), ("604800", 604800.0),
    ("1e12", 604800.0), ("inf", 604800.0)])
def test_how_old_a_claim_may_get_is_a_setting_with_a_range(monkeypatch, text, seconds):
    monkeypatch.setenv("TRAILGREP_INGEST_CLAIM_SECONDS", text)
    assert state_module._claim_seconds() == seconds


def test_the_setting_has_a_default_when_it_is_not_set(monkeypatch):
    monkeypatch.delenv("TRAILGREP_INGEST_CLAIM_SECONDS", raising=False)
    assert state_module._claim_seconds() == 300.0


def test_a_run_renews_its_claims_five_times_within_the_bound(monkeypatch):
    monkeypatch.setattr(state_module, "CLAIM_SECONDS", 300.0)
    assert state_module._beat_seconds() == 60.0
    assert state_module.ClaimKeeper(MemoryFileState(), "a").seconds == 60.0
    monkeypatch.setattr(state_module, "CLAIM_SECONDS", 60.0)       # the least it can be
    assert state_module.MemoryFileState().keeper("a").seconds == 12.0
