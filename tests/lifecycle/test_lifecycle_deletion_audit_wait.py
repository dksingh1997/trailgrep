"""How long a check leaves the audit event of a deletion to the request that asked.

A deletion owes its audit event `events.delete` from the moment it is stored, and the
periodic check writes the event of a deletion whose request did not. The check cannot
see a request: it may be at work in another process on the same data directory. It
used to write the event of every deletion that owed one, so a check that ran while a
request was on its way (waiting for the gate of the index, or for the engine) wrote
the event first: marked `recovered`, without the address and the session of the
request and without the opstamp, for a deletion nothing had gone wrong with.

A check now leaves a deletion to its request for `AUDIT_WAIT_SECONDS` from the moment
it was asked for (`TRAILGREP_DELETION_AUDIT_WAIT_SECONDS`, three minutes unless it is
set), and writes the event after that. The clock of the tests is moved by hand. The
last test starts a real second process whose request stands in the engine.
"""

import os

import pytest
from lifecycle_testlib import NOW, Clock, data, make_events, stamp
from test_lifecycle_deletion_gate_window import Other
from test_lifecycle_deletion_interrupted import (
    REASON, Killed, Process, ask, asked, failing_audit, killed, owed, shown)
from test_lifecycle_deletion_list_processes import Process as Shared

from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import deletions, holds
from trailgrep.lifecycle.deletions import SETTING

WAIT = deletions.DEFAULT_AUDIT_WAIT_SECONDS


@pytest.fixture(autouse=True)
def the_wait_as_it_comes(monkeypatch):
    """Three minutes, whatever the environment of this run sets."""
    monkeypatch.setattr(deletions, "AUDIT_WAIT_SECONDS", WAIT)


@pytest.fixture
def pair(tmp_path):
    """Two server processes on one data directory, as far as each has things of its
    own: a store object, a lifecycle service and an audit log."""
    engine = FakeEngine()
    engine.create_index("main", profile="lean")
    engine.add("main", make_events())
    clock = Clock()
    made = [Process(tmp_path / "data", engine, clock), Process(tmp_path / "data", engine, clock)]
    yield made
    for process in made:
        process.close()


def die_after_the_delete_request(api, app, **options):
    """Ask for the deletion with a request that dies when the engine has the delete
    request and before the audit event."""
    real = failing_audit(app, Killed())
    assert killed(api, **options)
    app.audit = real


# ----------------------------------------------------------- a request that is at work


def test_a_check_of_another_process_during_a_request_leaves_the_event_to_the_request(
        pair, monkeypatch):
    taking, checking = pair
    real = FakeEngine.delete_matching
    began, checked = [], []

    def delete_matching(engine, *args, **kwargs):
        if not began:                       # the request stands in the engine
            began.append(True)
            checked.append(checking.life.tick()["deletions"])
        return real(engine, *args, **kwargs)

    monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
    response = ask(taking.api)
    assert response.status == 201 and len(checked) == 1
    early = asked(checking.app)
    assert early == [], (
        "the check of another process wrote the event of a request that was at work, "
        "with the detail %r" % (early[0]["detail"] if early else None,))
    [event] = asked(taking.app)
    assert event["detail"]["opstamp"] == data(response)["opstamp"]
    assert event["detail"]["reason"] == REASON and "recovered" not in event["detail"]
    later = taking.app.now() + WAIT
    taking.life.tick(later)
    checking.life.tick(later)
    assert len(asked(taking.app, checking.app)) == 1


def test_the_request_at_work_in_this_process_writes_its_event_however_long_it_takes(
        api, app, life, monkeypatch):
    """The check of the same process knows which requests are at work: it leaves their
    deletions alone also after the wait. That held before, and holds."""
    real = FakeEngine.delete_matching
    began, checked = [], []

    def delete_matching(engine, *args, **kwargs):
        if not began:
            began.append(True)
            checked.append(life.tick(app.now() + 10 * WAIT))
        return real(engine, *args, **kwargs)

    monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
    response = ask(api)
    assert response.status == 201 and len(checked) == 1
    [event] = asked(app)
    assert "recovered" not in event["detail"]
    assert event["detail"]["opstamp"] == data(response)["opstamp"]


# -------------------------------------------------------------- a request that is gone


def test_the_event_of_a_request_that_died_is_written_when_the_request_has_had_its_time(
        api, app, life, clock, user):
    die_after_the_delete_request(api, app, principal=user("ann", "admin"))
    life.tick()
    early = asked(app)
    assert early == [] and owed(app) == [True], (
        "the check wrote the event at once, as for a request that is known to be gone: "
        "%r" % (early[0]["detail"] if early else None,))
    clock.advance(WAIT - 1)
    life.tick()
    assert asked(app) == [] and owed(app) == [True]
    clock.advance(1)
    life.tick()
    [event] = asked(app)
    assert event["detail"]["recovered"] is True and event["detail"]["asked_at"] == stamp(NOW)
    assert event["detail"]["reason"] == REASON and event["actor"]["name"] == "ann"
    assert owed(app) == [False]
    clock.advance(WAIT)
    life.tick()
    assert len(asked(app)) == 1


def test_a_deletion_that_ended_within_the_wait_still_gets_its_event(api, app, life, clock):
    """The deletion is not kept waiting for its audit event, and the event is not
    forgotten when the deletion has ended: it says when the deletion was asked for."""
    die_after_the_delete_request(api, app)
    app.engine.mature()
    assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    assert shown(api)["state"] == "applied"
    assert asked(app) == [] and owed(app) == [True]
    clock.advance(WAIT)
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 0}
    [event] = asked(app)
    assert event["detail"]["recovered"] is True and event["detail"]["asked_at"] == stamp(NOW)
    assert event["time"] == NOW + WAIT and owed(app) == [False]
    actions = [entry["action"] for entry in app.audit_log]
    assert actions.index("events.delete_applied") < actions.index("events.delete")


def test_an_event_the_audit_log_did_not_take_is_written_after_the_wait(api, app, life, clock):
    """The request was answered 201 and could not write its audit event. The check
    cannot tell that request from one that is at work, and waits as well."""
    real = failing_audit(app, OSError("database or disk is full"))
    assert ask(api).status == 201
    app.audit = real
    life.tick()
    assert asked(app) == [] and owed(app) == [True]
    clock.advance(WAIT)
    life.tick()
    [event] = asked(app)
    assert event["detail"]["recovered"] is True and owed(app) == [False]


# ---------------------------------------------------------------------- the edges of it


def test_a_deletion_that_does_not_say_when_it_was_asked_for_is_not_waited_for(api, app, life):
    """A server of the version before stored it: it owes its event and has no time.
    How long its request has been at work is not known, so its event is written."""
    die_after_the_delete_request(api, app)
    value = app.store.get_setting(SETTING)
    for item in value["items"]:
        item.pop("asked_epoch", None)
    app.store.set_setting(SETTING, value)
    life.tick()
    [event] = asked(app)
    assert event["detail"]["recovered"] is True and owed(app) == [False]


def test_a_clock_that_was_set_back_does_not_keep_the_event_waiting(api, app, life, clock):
    die_after_the_delete_request(api, app)
    clock.advance(-3600)
    life.tick()
    [event] = asked(app)
    assert event["detail"]["recovered"] is True and owed(app) == [False]


def test_with_a_wait_of_nothing_the_next_check_writes_the_event(api, app, life, monkeypatch):
    monkeypatch.setattr(deletions, "AUDIT_WAIT_SECONDS", 0.0)
    die_after_the_delete_request(api, app)
    life.tick()
    [event] = asked(app)
    assert event["detail"]["recovered"] is True and owed(app) == [False]


def test_the_moment_a_deletion_was_asked_for_is_kept_and_not_shown(api, app):
    response = ask(api)
    assert response.status == 201
    [item] = app.store.get_setting(SETTING)["items"]
    assert item["asked_epoch"] == NOW
    assert "asked_epoch" not in data(response) and "asked_epoch" not in shown(api)


@pytest.mark.parametrize("text, seconds", [
    (None, 180.0), ("", 180.0), ("0", 0.0), ("45", 45.0), (" 7.5 ", 7.5), ("-5", 0.0),
    ("86400", 86400.0), ("86401", 86400.0), ("1e12", 86400.0), ("inf", 86400.0),
    ("nan", 180.0), ("soon", 180.0)])
def test_the_wait_is_read_from_the_environment_and_kept_in_its_range(monkeypatch, text,
                                                                     seconds):
    assert deletions.AUDIT_WAIT_VARIABLE == "TRAILGREP_DELETION_AUDIT_WAIT_SECONDS"
    if text is None:
        monkeypatch.delenv(deletions.AUDIT_WAIT_VARIABLE, raising=False)
    else:
        monkeypatch.setenv(deletions.AUDIT_WAIT_VARIABLE, text)
    assert deletions._audit_wait_seconds() == seconds


# ----------------------------------------------------------------- a real second process


@pytest.fixture
def here(tmp_path):
    """This process, on a data directory and an engine folder that the second process
    opens as well."""
    os.makedirs(str(tmp_path / "data"))
    engine = ChunkEngine(str(tmp_path / "engine"), scan_workers=0)
    engine.create_index("main")
    engine.ingest("main", make_events(6))             # 2 each of alice, bob, carol
    made = Shared(tmp_path / "data", engine)
    yield made
    made.close()
    engine.close()


@pytest.mark.skipif(getattr(holds, "fcntl", True) is None,
                    reason="this system has no POSIX file locks")
def test_a_check_here_leaves_the_event_to_a_request_at_work_in_another_process(
        here, tmp_path, monkeypatch):
    monkeypatch.setattr(holds, "GATE_WAIT_SECONDS", 0.2, raising=False)
    other = Other(tmp_path, "request")      # its deletion is stored, it stands in the engine
    try:
        assert sorted(here.states().values()) == ["pending"]
        counts = here.tick()                # this check cannot see that request
        written = asked(here.app)
        said = other.go_on()
    finally:
        other.stop()
    assert said["status"] == 201
    assert written == [], (
        "the check wrote the event of a request that was at work in another process, "
        "with the detail %r" % (written[0]["detail"] if written else None,))
    [detail] = said["asked"]                # the request wrote its own
    assert detail["opstamp"] == said["opstamp"] and detail["opstamp"] is not None
    assert detail["reason"] == "Erasure request of alice" and "recovered" not in detail
    # The check could not get the gate that the request held, and left the deletion.
    assert counts == {"applied": 0, "requeued": 0, "pending": 1}
    here.life.tick(here.app.now() + WAIT)
    assert asked(here.app) == [] and sorted(here.states().values()) == ["applied"]
