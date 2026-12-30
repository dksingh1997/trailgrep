"""Claims on objects in the file state: who reads an object is settled before it is
read, for two runners in one process and for two processes on one database file."""

import pytest

from trailgrep.ingest import state as state_module
from trailgrep.ingest.state import MemoryFileState, SqliteFileState

SLOT = ("rule", "app.jsonl", "1-1")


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


def test_a_new_claim_renews_what_its_owner_holds_and_the_end_of_a_run_gives_all_back(states):
    one, two = states
    assert one.claim("rule", "first", "1-1", owner="a", now=1000.0) is None
    assert one.claim("rule", "second", "1-1", owner="a", now=1050.0) is None
    assert two.claim("rule", "first", "1-1", owner="b", stale_seconds=60,
                     now=1100.0) == ("a", 1050.0)
    one.release_all("a")
    assert two.claim("rule", "first", "1-1", owner="b", now=1101.0) is None
    assert two.claim("rule", "second", "1-1", owner="b", now=1101.0) is None
    two.release_all("a")                                           # nothing of a's is left
    assert one.claim("rule", "first", "1-1", owner="a", now=1102.0) == ("b", 1101.0)


@pytest.mark.parametrize("text, seconds", [
    ("", 900.0), ("  ", 900.0), ("soon", 900.0), ("nan", 900.0), ("120", 120.0),
    ("60", 60.0), ("59.9", 60.0), ("0", 60.0), ("-5", 60.0), ("604800", 604800.0),
    ("1e12", 604800.0), ("inf", 604800.0)])
def test_how_old_a_claim_may_get_is_a_setting_with_a_range(monkeypatch, text, seconds):
    monkeypatch.setenv("TRAILGREP_INGEST_CLAIM_SECONDS", text)
    assert state_module._claim_seconds() == seconds


def test_the_setting_has_a_default_when_it_is_not_set(monkeypatch):
    monkeypatch.delenv("TRAILGREP_INGEST_CLAIM_SECONDS", raising=False)
    assert state_module._claim_seconds() == 900.0
