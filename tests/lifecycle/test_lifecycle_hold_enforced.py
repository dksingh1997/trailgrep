"""A legal hold against a deletion that was asked for before it.

A deletion has two halves: the events are hidden at once, and the engine is sent delete
requests until a count finds none of them left. The second half can go on for hours.
A hold that is placed in between has answered 200, and from then on no request that
removes an event may leave this server for the index: not the next round of a pending
deletion, not the request of one whose first try the engine did not confirm, and not
the request of a deletion that was on its way when the hold was written.
"""

import threading

import pytest
from lifecycle_testlib import NOW, data, error, stamp

from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import deletions, holds

URL = "/v1/indexes/main/deletions"
HOLD = "/v1/indexes/main/legal-hold"
ALICE = {"query": "user.name=alice"}
REASON = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}
LATE = {"_time": stamp(NOW - 3600), "_id": "late-1", "user": {"name": "alice"}}


def count(api, query="_index=main user.name=alice"):
    found = data(api("POST", "/v1/query", {"query": query + " | stats count() as n",
                                           "start": "all"}))
    return found["rows"][0][0]


def ask(api, body=ALICE):
    preview = data(api("POST", URL, dict(body, dry_run=True)))
    return api("POST", URL, dict(body, reason="Erasure request 7", confirm=preview["count"]))


def delete(api, body=ALICE):
    response = ask(api, body)
    assert response.status == 201, data(response)
    return data(response)


def stored(app, name="alice"):
    """How many events of `name` the engine holds, hidden or not."""
    return len([event for event in app.engine.events("main")
                if event.get("user", {}).get("name") == name])


def shown(api):
    return data(api("GET", URL))["items"][0]


def hold(api):
    response = api("POST", HOLD, REASON)
    assert response.status == 200, data(response)
    return data(response)


def release(api):
    response = api("DELETE", HOLD, {"reason": "Matter closed"})
    assert response.status == 200, data(response)


def test_a_pending_deletion_sends_no_further_request_once_the_index_is_held(api, app, life):
    delete(api)
    assert app.engine.mature() == 10            # the engine applied the first task
    app.engine.add("main", [LATE])              # an old event arrives late: it matches
    hold(api)
    tasks = len(app.engine.delete_tasks("main"))
    for _ in range(3):
        assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
        assert app.engine.mature() == 0
    assert len(app.engine.delete_tasks("main")) == tasks, "a delete request under a hold"
    assert stored(app) == 1                     # the event is kept
    assert count(api) == 0                      # and it stays hidden, as it was
    item = shown(api)
    assert item["state"] == "pending" and "legal hold" in item["note"]
    assert "no delete request is sent" in item["note"]


def test_the_deletion_goes_on_when_the_hold_is_released(api, app, life):
    made = delete(api)
    app.engine.mature()
    app.engine.add("main", [LATE])
    hold(api)
    assert life.tick()["deletions"]["pending"] == 1
    release(api)
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    assert "legal hold" not in shown(api)["note"]
    assert app.engine.mature() == 1
    assert life.tick()["deletions"]["applied"] == 1
    item = shown(api)
    assert item["id"] == made["id"] and item["state"] == "applied" and stored(app) == 0


def test_a_request_the_engine_did_not_confirm_is_not_sent_again_under_a_hold(
        api, app, life, monkeypatch):
    def away(self, name, query, start=None, end=None):
        raise EngineError("cannot reach the engine: timed out")

    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "delete_matching", away)
        assert ask(api).status == 502
    assert app.engine.delete_tasks("main") == [] and stored(app) == 10
    hold(api)
    for _ in range(3):
        assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
    assert app.engine.delete_tasks("main") == []
    assert app.engine.mature() == 0 and stored(app) == 10
    assert "legal hold" in shown(api)["note"]
    release(api)
    assert life.tick()["deletions"]["requeued"] == 1
    assert app.engine.mature() == 10


def test_a_deletion_on_its_way_when_the_hold_is_written_is_refused(api, app, monkeypatch):
    """The hold is placed after the request passed its first look at the index and
    before its delete request leaves: the second look refuses it."""
    preview = data(api("POST", URL, dict(ALICE, dry_run=True)))
    real = deletions.Deletions._copies
    placed = []

    def copies_then_hold(self, scan, start, end, found):
        out = real(self, scan, start, end, found)
        placed.append(hold(api))                # answered 200 before the engine is asked
        return out

    monkeypatch.setattr(deletions.Deletions, "_copies", copies_then_hold)
    refused = api("POST", URL, dict(ALICE, reason="Erasure request 7",
                                    confirm=preview["count"]))
    assert len(placed) == 1
    assert refused.status == 409 and error(refused)["code"] == "legal_hold"
    assert app.engine.delete_tasks("main") == []
    assert app.engine.mature() == 0 and stored(app) == 10
    item = shown(api)
    assert item["state"] == "failed" and "legal hold" in item["note"]
    assert count(api) == 10                     # nothing is hidden by a deletion not made


def test_a_held_deletion_still_ends_when_a_count_finds_nothing_left(api, app, life):
    delete(api)
    assert app.engine.mature() == 10
    hold(api)
    tasks = len(app.engine.delete_tasks("main"))
    assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    assert len(app.engine.delete_tasks("main")) == tasks
    assert shown(api)["state"] == "applied"


def test_the_hold_says_which_deletions_were_waiting(api, app):
    delete(api)                                 # the engine has the task and has not applied it
    found = hold(api)
    assert found["legal_hold"]["on"] is True
    note, = found["notes"]
    assert "1 deletion" in note and "no further delete request" in note
    # The fake engine applies a task late, as Quickwit does: the hold cannot take a
    # task back that the engine already has, and it says so instead of keeping quiet.
    assert "already has a delete task" in note
    placed = [entry for entry in app.audit_log if entry["action"] == "index.hold"][-1]
    assert placed["detail"]["pending_deletions"] == 1
    assert placed["detail"]["engine_may_still_remove"] == 1


def test_a_hold_with_nothing_waiting_answers_as_before(api, app):
    found = hold(api)
    assert "notes" not in found
    placed = [entry for entry in app.audit_log if entry["action"] == "index.hold"][-1]
    assert "pending_deletions" not in placed["detail"]


def test_a_hold_waits_for_a_delete_request_that_is_in_flight(api, app, life, monkeypatch):
    """The hold answers once the request that was already on its way has come back, so
    that its 200 is true from the moment it is given."""
    delete(api)
    app.engine.mature()
    app.engine.add("main", [LATE])
    real = FakeEngine.delete_matching
    entered, leave, order = threading.Event(), threading.Event(), []

    def slow(self, name, query, start=None, end=None):
        entered.set()
        assert leave.wait(10)
        order.append("delete request answered")
        return real(self, name, query, start, end)

    monkeypatch.setattr(FakeEngine, "delete_matching", slow)
    ticking = threading.Thread(target=life.tick)
    ticking.start()
    assert entered.wait(10)

    def place():
        hold(api)
        order.append("hold answered")

    holding = threading.Thread(target=place)
    holding.start()
    holding.join(0.3)
    assert holding.is_alive(), "the hold answered while a delete request was in flight"
    leave.set()
    ticking.join(10)
    holding.join(10)
    assert order == ["delete request answered", "hold answered"]


@pytest.mark.parametrize("kind", ["later round", "unconfirmed"])
def test_no_delete_request_leaves_for_a_held_index_whatever_the_deletion_is(
        api, app, life, monkeypatch, kind):
    calls = []
    real = FakeEngine.delete_matching

    def counted(self, name, query, start=None, end=None):
        calls.append(name)
        if kind == "unconfirmed" and len(calls) == 1:
            raise EngineError("cannot reach the engine: timed out")
        return real(self, name, query, start, end)

    monkeypatch.setattr(FakeEngine, "delete_matching", counted)
    assert ask(api).status == (502 if kind == "unconfirmed" else 201)
    app.engine.mature()
    app.engine.add("main", [LATE])
    hold(api)
    before = len(calls)
    for _ in range(5):
        life.tick()
    assert len(calls) == before
    assert holds.view(app.store.get("indexes", "main").body)["on"] is True


def test_a_deletion_asked_for_under_a_hold_is_refused_and_sends_nothing(api, app):
    hold(api)
    refused = api("POST", URL, dict(ALICE, reason="Erasure request 7", confirm=10))
    assert refused.status == 409 and error(refused)["code"] == "legal_hold"
    assert app.engine.delete_tasks("main") == []
    assert stored(app) == 10 and count(api) == 10       # kept, and not hidden either


def test_old_events_of_a_held_index_are_not_expired(api, app, life, monkeypatch):
    asked = []

    def apply_retention(self, name, now=None):
        asked.append(name)
        return 0

    # An engine that leaves the removal of old events to its caller, as the built-in one.
    monkeypatch.setattr(FakeEngine, "apply_retention", apply_retention, raising=False)
    hold(api)
    life.expire(NOW)
    assert "other" in asked and "main" not in asked
