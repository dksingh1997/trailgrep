"""A deletion of events whose request is cut short, or cannot write the audit log.

A request for a deletion stores the deletion as pending (its events are hidden from
then on), sends the delete request to the engine, notes the opstamp, and writes the
audit event `events.delete`: who asked, the filter, the count and the reason. The
deletion goes on without its request from the first of these steps. So a request that
stops after it must not leave a deletion nobody asked for in the audit log, and a
request that only fails to write the audit log must not be answered as a failed
deletion.

The deletion owes its audit event from the moment it is stored, and the periodic check
writes the event a deletion still owes. The event is written once, by the request or
by the check, in whichever process.

A check leaves a deletion to its request for a while before it writes the event
(`deletions.AUDIT_WAIT_SECONDS`): it cannot see whether a request of another process
is still at work. In this file the request is over when the check runs, so the wait
is set to nothing here, and test_lifecycle_deletion_audit_wait.py is about the wait.
"""

import pytest
from lifecycle_testlib import NOW, Clock, data, error, make_events, stamp
from test_lifecycle_deletions import ALICE, URL, count

from trailgrep import lifecycle
from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import deletions
from trailgrep.lifecycle.deletions import SETTING
from trailgrep.store.records import actor_dict

HOLD = "/v1/indexes/main/legal-hold"
REASON = "Erasure request 7"


class Killed(BaseException):
    """The process dies here: no `except Exception` may clean up."""


@pytest.fixture(autouse=True)
def the_request_is_over(monkeypatch):
    """Every check in this file runs after the request of the deletion died or was
    answered, and the tests say what "the next check" does then. A server cannot know
    that the request is over, so its check waits three minutes before it writes the
    audit event of a deletion. That wait is not what these tests are about, and with
    it each of their checks would have to come three minutes later: it is set to
    nothing."""
    monkeypatch.setattr(deletions, "AUDIT_WAIT_SECONDS", 0.0)


def failing_audit(app, failure, action="events.delete"):
    """Make the audit log raise `failure` for `action`. Returns the method to put
    back."""
    real = app.audit

    def audit(request, name, *args, **kwargs):
        if name == action:
            raise failure
        return real(request, name, *args, **kwargs)

    app.audit = audit
    return real


def at_the_list_write(app, nth, act):
    """Call `act()` in place of nothing, right before the `nth` write of the list of
    deletions from now on."""
    store = app.store
    real = store.set_setting
    seen = []

    def set_setting(name, value, actor=None):
        if name == SETTING:
            seen.append(name)
            if len(seen) == nth:
                act()
        return real(name, value, actor=actor)

    store.set_setting = set_setting
    return seen


def ask(api, **options):
    """Preview, then ask for the deletion with the previewed count."""
    preview = data(api("POST", URL, dict(ALICE, dry_run=True)))
    return api("POST", URL, dict(ALICE, reason=REASON, confirm=preview["count"]), **options)


def killed(api, **options):
    """Ask for the deletion; True when the request died on the way."""
    try:
        ask(api, **options)
    except Killed:
        return True
    return False


def asked(*apps):
    """The audit events `events.delete` of these processes."""
    return [event for app in apps for event in app.audit_log
            if event["action"] == "events.delete"]


def shown(api):
    return data(api("GET", URL))["items"][0]


def owed(app):
    return [item.get("audit_owed") for item in app.store.get_setting(SETTING)["items"]]


# ------------------------------------------------------------------ the reported cases


def test_a_kill_after_the_delete_task_was_sent_removes_the_events_and_nothing_else(
        api, app, life):
    """The data side: it held before, and holds."""
    real = failing_audit(app, Killed())
    assert killed(api)
    app.audit = real
    assert count(api) == 20                         # hidden at once
    app.engine.mature()
    life.tick()
    assert shown(api)["state"] == "applied"
    assert len(app.engine.events("main")) == 20 and count(api) == 20
    assert len(app.engine.events("other")) == 6


def test_a_kill_after_the_delete_task_was_sent_still_leaves_who_and_why_in_the_audit_log(
        api, app, life, user):
    ann = user("ann", "admin")
    real = failing_audit(app, Killed())
    assert killed(api, principal=ann)
    app.audit = real
    app.engine.mature()
    life.tick()
    removed = 30 - len(app.engine.events("main"))
    found = asked(app)
    assert found and found[0]["detail"].get("reason") == REASON, (
        "the deletion is %r and removed %d events; the audit log holds %r: no event says "
        "who asked for it or why"
        % (shown(api)["state"], removed, [event["action"] for event in app.audit_log]))
    [event] = found
    assert event["target"] == "main" and event["outcome"] == "success"
    detail = event["detail"]
    assert detail["deletion_id"] == shown(api)["id"] and detail["count"] == 10
    assert detail["query"] == "user.name=alice" and detail["recovered"] is True
    assert detail["asked_at"] == stamp(NOW) and detail["opstamp"] is not None
    # The actor is the person, not the system: without the address of the request.
    whole = actor_dict(ann)
    assert event["actor"] == {key: whole[key] for key in deletions.ASKER_KEYS if key in whole}
    assert event["actor"]["name"] == "ann"
    assert removed == 10 and shown(api)["state"] == "applied"
    life.tick()
    assert len(asked(app)) == 1, "the event was written a second time"


def test_an_audit_write_that_fails_after_the_delete_task_is_not_answered_as_a_failed_deletion(
        api, app, life):
    real = failing_audit(app, OSError("database or disk is full"))
    try:
        status = ask(api).status
    except Exception as err:  # noqa: BLE001 - the router did not turn it into an answer
        status = "raised %s" % type(err).__name__
    app.audit = real
    hidden = 30 - count(api)
    tasks = len(app.engine.delete_tasks("main"))
    items = data(api("GET", URL))["items"]
    # Either the deletion was made and the caller is told so, or it was not made.
    assert status == 201 or (hidden == 0 and tasks == 0), (
        "the request was answered %r, yet %d events are hidden, the engine holds %d delete "
        "task(s) and the deletion is %r"
        % (status, hidden, tasks, items[0]["state"] if items else None))
    assert (status, hidden, tasks, items[0]["state"]) == (201, 10, 1, "pending")
    assert asked(app) == [] and owed(app) == [True]
    assert any("audit event of the deletion" in line for line in app.logs)
    life.tick()                                     # the audit log works again
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and event["detail"]["recovered"] is True
    assert owed(app) == [False]
    life.tick()
    assert len(asked(app)) == 1


# ------------------------------------------------------------ one step earlier and later


def test_a_kill_before_the_delete_request_was_sent_is_carried_out_and_audited(
        api, app, life, monkeypatch):
    real = FakeEngine.delete_matching
    dying = [True]

    def delete_matching(engine, *args, **kwargs):
        if dying:
            dying.pop()
            raise Killed()
        return real(engine, *args, **kwargs)

    monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
    assert killed(api)
    assert app.engine.delete_tasks("main") == [] and count(api) == 20     # hidden, not sent
    assert asked(app) == []
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and event["detail"]["opstamp"] is None
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1
    assert len(app.engine.events("main")) == 20 and len(asked(app)) == 1


def test_a_kill_between_the_delete_task_and_its_opstamp_is_audited(api, app, life):
    def die():
        raise Killed()

    at_the_list_write(app, 2, die)          # 1: the deletion is stored, 2: its opstamp
    assert killed(api)
    assert len(app.engine.delete_tasks("main")) == 1 and asked(app) == []
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and event["detail"]["recovered"] is True
    assert len(app.engine.events("main")) == 20


def test_an_opstamp_that_cannot_be_saved_is_not_answered_as_a_failed_deletion(api, app, life):
    def fail():
        raise OSError("database or disk is full")

    at_the_list_write(app, 2, fail)
    response = ask(api)
    assert response.status == 201, data(response)
    assert data(response)["state"] == "pending" and count(api) == 20
    [event] = asked(app)                     # the request wrote its own event
    assert event["detail"]["reason"] == REASON and "recovered" not in event["detail"]
    assert any("opstamp of the deletion" in line for line in app.logs)
    app.engine.mature()
    life.tick()
    assert shown(api)["state"] == "applied" and len(asked(app)) == 1


def test_a_request_the_engine_did_not_confirm_is_audited_when_the_audit_log_failed(
        api, app, life, monkeypatch):
    real = FakeEngine.delete_matching
    failing = [True]

    def delete_matching(engine, *args, **kwargs):
        if failing:
            failing.pop()
            raise EngineError("engine returned 503: no healthy node", status=503)
        return real(engine, *args, **kwargs)

    monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
    put_back = failing_audit(app, OSError("database or disk is full"))
    response = ask(api)
    app.audit = put_back
    assert response.status == 502 and error(response)["code"] == "deletion_unconfirmed"
    assert count(api) == 20 and asked(app) == []
    life.tick()
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and event["detail"]["recovered"] is True
    app.engine.mature()
    life.tick()
    assert shown(api)["state"] == "applied" and len(asked(app)) == 1


def test_an_audit_log_that_still_fails_is_tried_at_every_check_and_written_once(
        api, app, life):
    real = failing_audit(app, OSError("database or disk is full"))
    assert ask(api).status == 201
    app.engine.mature()
    # The deletion is not kept waiting for its audit event.
    assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    assert asked(app) == [] and owed(app) == [True]
    life.tick()
    assert asked(app) == [] and owed(app) == [True]
    app.audit = real
    life.tick()
    life.tick()
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and owed(app) == [False]
    assert [entry["action"] for entry in app.audit_log].count("events.delete_applied") == 1


# ------------------------------------------------------------------- what is not changed


def test_a_deletion_that_went_through_has_the_event_of_its_request_and_no_other(
        api, app, life, user):
    ann = user("ann", "admin")
    response = ask(api, principal=ann)
    assert response.status == 201
    made = data(response)
    assert "audit_owed" not in made and "asked_by" not in made
    assert "audit_owed" not in shown(api) and "asked_by" not in shown(api)
    [event] = asked(app)
    assert event["detail"]["opstamp"] == made["opstamp"] and "recovered" not in event["detail"]
    assert event["detail"]["reason"] == REASON and event["actor"] == ann.audit_actor()
    app.engine.mature()
    life.tick()
    life.tick()
    assert len(asked(app)) == 1


def test_a_deletion_that_failed_before_anything_was_sent_owes_no_event(
        api, app, life, monkeypatch):
    def refuse(engine, *args, **kwargs):
        raise EngineError("engine returned 400: cannot parse", status=400)

    monkeypatch.setattr(FakeEngine, "delete_matching", refuse)
    response = ask(api)
    assert response.status >= 400 and shown(api)["state"] == "failed"
    assert count(api) == 30
    life.tick()
    life.tick()
    assert asked(app) == [] and owed(app) in ([False], [None])


def test_a_deletion_stopped_by_a_hold_on_its_way_owes_no_event(api, app, life, monkeypatch):
    from trailgrep.lifecycle import holds
    real = holds.held
    placing = [True]

    def held(found, name):
        if placing:                 # the hold is written after the request looked
            placing.pop()
            assert api("POST", HOLD, {"reason": "Litigation notice 2026-17"}).status == 200
        return real(found, name)

    preview = data(api("POST", URL, dict(ALICE, dry_run=True)))
    monkeypatch.setattr(holds, "held", held)
    response = api("POST", URL, dict(ALICE, reason=REASON, confirm=preview["count"]))
    assert response.status == 409 and error(response)["code"] == "legal_hold"
    assert shown(api)["state"] == "failed"
    life.tick()
    life.tick()
    assert asked(app) == [] and app.engine.delete_tasks("main") == []
    assert owed(app) in ([False], [None])


def test_a_deletion_stored_before_this_was_kept_gets_no_event_made_up(api, app, life):
    """The empty case: a pending deletion that an older version stored says nothing
    about an event that is owed. Its request wrote the event, or was answered with an
    error, and none is made up for it."""
    assert ask(api).status == 201
    value = app.store.get_setting(SETTING)
    for item in value["items"]:
        item.pop("audit_owed", None)
        item.pop("asked_by", None)
    app.store.set_setting(SETTING, value)
    del app.audit_log[:]
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1
    assert asked(app) == [] and shown(api)["state"] == "applied"


# ----------------------------------------------------------------- more than one process


class Process(object):
    """What one server process has of its own on a shared data directory: a store
    object, a lifecycle service and an audit log. The engine is the one both use."""

    def __init__(self, data_dir, engine, clock):
        from trailgrep.api.routes import indexes, query
        from trailgrep.api.routes import lifecycle as lifecycle_routes
        self.app = FakeApp(data_dir=str(data_dir), engine=engine, now=clock)
        self.router = Router()
        for module in (query, indexes, lifecycle_routes):
            module.register(self.router)
        self.life = lifecycle.get(self.app)

    def api(self, method, url, body=None, **options):
        return call(self.app, self.router, method, url, body, **options)

    def close(self):
        service = self.app.services.get("queryapi")
        if service is not None:
            service.stop()
        self.app.store.close()


@pytest.fixture
def pair(tmp_path):
    engine = FakeEngine()
    engine.create_index("main", profile="lean")
    engine.add("main", make_events())
    clock = Clock()
    made = [Process(tmp_path / "data", engine, clock), Process(tmp_path / "data", engine, clock)]
    yield made
    for process in made:
        process.close()


def test_the_check_of_another_process_writes_the_event_of_a_request_that_died(pair):
    taking, checking = pair
    failing_audit(taking.app, Killed())
    assert killed(taking.api)                # this process is gone from here on
    checking.app.engine.mature()
    assert checking.life.tick()["deletions"]["applied"] == 1
    [event] = asked(checking.app)
    assert event["detail"]["reason"] == REASON and event["detail"]["recovered"] is True
    checking.life.tick()
    assert len(asked(taking.app, checking.app)) == 1


def test_a_check_in_another_process_during_the_request_leaves_one_event(pair, monkeypatch):
    """The other process checks the deletions while the request is still at work, and
    the request has taken longer than the check waits for one (nothing, in this file):
    it finds a deletion that owes its event and writes it. The request finds that
    done, writes none, and tells whoever serves it that the event is taken care of."""
    taking, checking = pair
    real = FakeEngine.delete_matching
    ran = []

    def delete_matching(engine, *args, **kwargs):
        if not ran:
            ran.append(True)
            checking.life.tick()
        return real(engine, *args, **kwargs)

    marked = []
    mark = deletions._mark_audited
    monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
    monkeypatch.setattr(deletions, "_mark_audited",
                        lambda request: (marked.append(request), mark(request))[1])
    response = ask(taking.api)
    assert response.status == 201, data(response)
    [event] = asked(taking.app, checking.app)
    assert event in checking.app.audit_log and event["detail"]["reason"] == REASON
    assert len(marked) == 1 and marked[0].audited is True
    taking.life.tick()
    checking.life.tick()
    assert len(asked(taking.app, checking.app)) == 1


# ------------------------------------------------------- an audit log that is the store


def into_the_store(app, after=None):
    """Write the audit events of `app` through its store, in the transaction that is
    open, as the server does. `after(action)` runs when an event has been written."""
    def audit(request, action, target=None, detail=None, outcome="success"):
        principal = getattr(request, "principal", request)
        app.store.record_audit(principal, action, {"id": target}, outcome, detail)
        if after is not None:
            after(action)

    app.audit = audit


def stored_events(app, action="events.delete"):
    return [event for event in app.store.drain_audit(10000) if event["action"] == action]


def test_the_event_and_the_note_that_it_is_written_are_one_change(api, app, life):
    """With the audit log in the store, as on a server: a process that dies after the
    event was written and before the deletion says so has written neither."""
    into_the_store(app)

    def die():
        raise Killed()

    at_the_list_write(app, 3, die)          # 3: the deletion no longer owes its event
    assert killed(api)
    assert stored_events(app) == [] and owed(app) == [True]
    life.tick()
    [event] = stored_events(app)
    assert event["detail"]["reason"] == REASON and event["detail"]["recovered"] is True
    assert owed(app) == [False]
    life.tick()
    assert len(stored_events(app)) == 1


def test_a_server_that_counts_a_lost_audit_event_leaves_the_event_owed(api, app, life):
    """The server's own `audit` never raises: it logs the event it could not write and
    counts it. The deletion must not take that for an event that was written."""
    app.audit_state = {"failed": 0}
    real = app.audit
    failing = [True]

    def audit(request, action, *args, **kwargs):
        if action == "events.delete" and failing:
            app.audit_state["failed"] += 1
            return None
        return real(request, action, *args, **kwargs)

    app.audit = audit
    assert ask(api).status == 201
    assert asked(app) == []
    failing.pop()
    life.tick()
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and owed(app) == [False]
    life.tick()
    assert len(asked(app)) == 1


def test_a_deletion_ends_together_with_its_audit_event(api, app, life):
    """The same for `events.delete_applied`: a process that dies between the end of a
    deletion and the event that says so has done neither, and the next check does
    both."""
    assert ask(api).status == 201
    app.engine.mature()
    dying = [True]

    def die(action):
        if action == "events.delete_applied" and dying:
            dying.pop()
            raise Killed()

    into_the_store(app, after=die)
    with pytest.raises(Killed):
        life.tick()
    assert shown(api)["state"] == "pending" and count(api) == 20
    assert stored_events(app, "events.delete_applied") == []
    assert life.tick()["deletions"]["applied"] == 1
    assert len(stored_events(app, "events.delete_applied")) == 1
    assert shown(api)["state"] == "applied"
