"""A legal hold against what happens to the index at the same moment.

A hold that answered 200 has to be true from that moment on. Three things used to get
past it, each with both requests answered 200:

- the deletion of the index looked at the hold, then asked the engine, which takes a
  while; a hold written in between was a hold on an index that was gone a moment later;
- a change of the description (or of the retention period) read the record, and wrote
  the whole record back; a hold written in between was written over, and one released
  in between was put back;
- the creation of an index wrote its record after the engine had the index; a hold
  placed in between was written over.

Every one of them now happens with the gate of the index held (`lifecycle.holds.gate`),
and reads the record again once it has the gate. The tests drive the interleaving with
an event at the step in question, not with a sleep: the first request stands still
there, the second is sent, and it must still be waiting when the first goes on.
"""

import threading

import pytest
from lifecycle_testlib import NOW, data, error

from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import holds, retention

INDEX = "/v1/indexes/main"
HOLD = INDEX + "/legal-hold"
DELETIONS = INDEX + "/deletions"
REASON = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}
#: How long the second request is given to answer while the first stands still. It must
#: not answer at all; without the gate it answers in a few milliseconds.
EARLY = 0.5


class Killed(BaseException):
    """The thread is gone: nothing after this line of the request runs."""


class Step(object):
    """A method of the fake engine that stands still until it is told to go on."""

    def __init__(self, monkeypatch, name, raising=True):
        self.entered, self.leave = threading.Event(), threading.Event()
        self.calls = 0
        real = getattr(FakeEngine, name, None)
        step = self

        def slow(engine, *args, **kwargs):
            step.calls += 1
            if step.calls == 1:
                step.entered.set()
                assert step.leave.wait(20)
            return real(engine, *args, **kwargs) if real is not None else 0

        monkeypatch.setattr(FakeEngine, name, slow, raising=raising)


class Sent(object):
    """A request sent on a thread of its own."""

    def __init__(self, api, method, url, body=None):
        self.response = None
        self.error = None

        def run():
            try:
                self.response = api(method, url, body)
            except BaseException as err:  # noqa: BLE001 - kept for the test to look at
                self.error = err

        self.thread = threading.Thread(target=run)
        self.thread.start()

    def answered_within(self, seconds):
        self.thread.join(seconds)
        return not self.thread.is_alive()

    def done(self):
        self.thread.join(20)
        assert not self.thread.is_alive(), "the request never came back"
        assert self.error is None, self.error
        return self.response


def held(app, name="main"):
    record = app.store.find("indexes", name)
    return bool(record is not None and holds.view(record.body)["on"])


def placed(app):
    return [entry for entry in app.audit_log if entry["action"] == "index.hold"]


def at_the_write(monkeypatch, app, then):
    """Call `then()` once, on the thread that asks, right before that thread's first
    write of an index record: after it has read the record and decided."""
    store = app.store
    asking = threading.current_thread
    fired = []

    def hooked(real):
        def call(kind, *args, **kwargs):
            if kind == "indexes" and not fired and asking() is fired_by[0]:
                fired.append(True)
                then()
            return real(kind, *args, **kwargs)
        return call

    fired_by = [None]
    monkeypatch.setattr(store, "update", hooked(store.update))
    monkeypatch.setattr(store, "mutate", hooked(store.mutate))
    return fired_by, fired


# ------------------------------------------------------------ the index is being deleted


def test_a_hold_asked_for_while_the_index_is_being_deleted_does_not_answer_200(
        api, app, monkeypatch):
    """The reviewer's case: both answered 200 and the index was gone."""
    step = Step(monkeypatch, "delete_index")
    deleting = Sent(api, "DELETE", INDEX)
    assert step.entered.wait(10)                # it looked at the hold and asked the engine
    holding = Sent(api, "POST", HOLD, REASON)
    early = holding.answered_within(EARLY)
    step.leave.set()
    gone, answer = deleting.done(), holding.done()
    assert gone.status == 200 and "main" not in app.engine.list_indexes()
    assert answer.status != 200, "a hold answered 200 for an index that was deleted"
    assert not early, "the hold answered while the deletion of the index was in flight"
    assert answer.status == 404 and error(answer)["code"] == "not_found"
    assert app.store.find("indexes", "main") is None, "a hold recorded for no index"
    assert placed(app) == []


def test_the_record_of_a_deleted_index_goes_with_it_and_takes_no_hold_along(
        api, app, monkeypatch):
    assert api("PATCH", INDEX, {"description": "Production logs"}).status == 200
    step = Step(monkeypatch, "delete_index")
    deleting = Sent(api, "DELETE", INDEX)
    assert step.entered.wait(10)
    holding = Sent(api, "POST", HOLD, REASON)
    assert not holding.answered_within(EARLY)
    step.leave.set()
    assert deleting.done().status == 200
    assert holding.done().status == 404
    assert app.store.find("indexes", "main") is None


def test_a_deletion_asked_for_while_a_hold_is_being_written_is_refused(api, app, monkeypatch):
    step = Step(monkeypatch, "set_retention")   # the hold tells the engine, then writes
    holding = Sent(api, "POST", HOLD, REASON)
    assert step.entered.wait(10)
    deleting = Sent(api, "DELETE", INDEX)
    early = deleting.answered_within(EARLY)
    step.leave.set()
    answer, refused = holding.done(), deleting.done()
    assert answer.status == 200 and data(answer)["legal_hold"]["on"] is True
    assert "main" in app.engine.list_indexes(), "a held index was deleted"
    assert len(app.engine.events("main")) == 30
    assert not early
    assert refused.status == 409 and error(refused)["code"] == "legal_hold"
    assert held(app)


def test_of_a_hold_and_a_deletion_sent_together_exactly_one_wins(api, app):
    """No step stands still: whatever the threads do, never both."""
    # The test app builds its store and its services at their first use, and two
    # threads that are both the first would each build one. A server has them before
    # it answers anything.
    assert api("GET", INDEX).status == 200 and app.store.find("indexes", "main") is None
    for round_number in range(25):
        name = "race-%d" % round_number
        app.engine.add(name, [{"_time": "2026-12-24T11:00:00Z", "_id": "e-%d" % round_number}])
        start = threading.Barrier(2)
        answers = {}

        def send(what, method, url, body=None):
            start.wait(10)
            answers[what] = api(method, url, body)

        threads = [threading.Thread(target=send, args=("hold", "POST",
                                                       "/v1/indexes/%s/legal-hold" % name,
                                                       REASON)),
                   threading.Thread(target=send, args=("delete", "DELETE",
                                                       "/v1/indexes/%s" % name))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        exists = name in app.engine.list_indexes()
        outcome = (answers["hold"].status, answers["delete"].status)
        record = app.store.find("indexes", name)
        assert outcome in ((200, 409), (404, 200)), (
            outcome, "index exists" if exists else "index gone",
            record.body if record is not None else None, round_number)
        assert exists == (outcome == (200, 409))
        assert held(app, name) == exists


# --------------------------------------------------------------- the record is rewritten


def test_a_change_of_the_description_does_not_write_over_a_hold_placed_meanwhile(
        api, app, monkeypatch):
    """The reviewer's second case: a concurrent description update cleared the hold."""
    assert api("PATCH", INDEX, {"description": "Before"}).status == 200
    seen = {}

    def hold_now():
        seen["hold"] = Sent(api, "POST", HOLD, REASON)
        seen["early"] = seen["hold"].answered_within(EARLY)

    asking, fired = at_the_write(monkeypatch, app, hold_now)
    asking[0] = threading.current_thread()
    changed = api("PATCH", INDEX, {"description": "After"})
    assert fired and changed.status == 200
    assert seen["hold"].done().status == 200
    body = app.store.get("indexes", "main").body
    assert body.get("legal_hold") is True and body["hold"]["reference"] == "MATTER-17", \
        "the change of the description wrote over the hold"
    assert body["description"] == "After"
    assert data(api("GET", INDEX))["legal_hold"]["on"] is True
    assert api("DELETE", INDEX).status == 409


def test_a_change_of_the_retention_does_not_write_over_a_hold_placed_meanwhile(
        api, app, monkeypatch):
    assert api("PATCH", INDEX, {"description": "Before"}).status == 200
    real = FakeEngine.retention
    asking = threading.current_thread()
    seen = {}

    def read(engine, name):
        if "hold" not in seen and threading.current_thread() is asking:
            # The change has read the record; before it tells the engine, a hold.
            seen["hold"] = Sent(api, "POST", HOLD, REASON)
            seen["early"] = seen["hold"].answered_within(EARLY)
        return real(engine, name)

    monkeypatch.setattr(FakeEngine, "retention", read)
    changed = api("PATCH", INDEX, {"retention_days": 30, "confirm": "main"})
    assert changed.status == 200 and "hold" in seen
    assert seen["hold"].done().status == 200
    body = app.store.get("indexes", "main").body
    assert body.get("legal_hold") is True, "the change of the retention wrote over the hold"
    assert body["retention_days"] == 30 and body["description"] == "Before"
    assert real(app.engine, "main") is None, \
        "the engine removes old events of an index under legal hold"


def test_a_change_made_while_a_hold_is_released_does_not_put_the_hold_back(
        api, app, monkeypatch):
    assert api("POST", HOLD, REASON).status == 200
    seen = {}

    def release_now():
        seen["release"] = Sent(api, "DELETE", HOLD, {"reason": "Matter closed"})
        seen["early"] = seen["release"].answered_within(EARLY)

    asking, fired = at_the_write(monkeypatch, app, release_now)
    asking[0] = threading.current_thread()
    changed = api("PATCH", INDEX, {"description": "After"})
    assert fired and changed.status == 200
    assert seen["release"].done().status == 200
    body = app.store.get("indexes", "main").body
    assert not body.get("legal_hold") and "hold" not in body, \
        "a hold that was released is on again"
    assert body["last_hold"]["release_reason"] == "Matter closed"
    assert body["description"] == "After"


@pytest.mark.parametrize("days", [None, 30])
def test_a_hold_placed_while_the_index_is_created_is_kept(api, app, monkeypatch, days):
    real = FakeEngine.create_index
    asking = threading.current_thread()
    seen = {}

    def create(engine, name, *args, **kwargs):
        made = real(engine, name, *args, **kwargs)
        if name == "fresh" and "hold" not in seen and threading.current_thread() is asking:
            # The engine has the index and its record is not written yet.
            seen["hold"] = Sent(api, "POST", "/v1/indexes/fresh/legal-hold", REASON)
            seen["early"] = seen["hold"].answered_within(EARLY)
        return made

    monkeypatch.setattr(FakeEngine, "create_index", create)
    body = {"name": "fresh", "description": "Made now"}
    if days is not None:
        body["retention_days"] = days
    made = api("POST", "/v1/indexes", body)
    assert made.status == 201 and "hold" in seen
    assert seen["hold"].done().status == 200
    assert held(app, "fresh"), "the record of the new index was written over the hold"
    assert app.engine.retention("fresh") is None
    stored = app.store.get("indexes", "fresh").body
    assert stored["description"] == "Made now" and stored.get("retention_days") == days


def test_an_index_made_again_under_a_name_that_is_held_is_held(api, app):
    """The record of an index that was removed in the engine itself stays, with its
    hold. Creating the index again must not end that hold."""
    assert api("POST", HOLD, REASON).status == 200
    app.engine.delete_index("main")             # behind the server's back
    made = api("POST", "/v1/indexes", {"name": "main", "retention_days": 30})
    assert made.status == 201
    assert data(made)["legal_hold"]["on"] is True and held(app)
    assert app.store.get("indexes", "main").body["hold"]["reference"] == "MATTER-17"
    assert app.engine.retention("main") is None, "the period waits for the release"
    assert api("DELETE", INDEX).status == 409


def test_the_reconcile_does_not_give_the_engine_a_period_for_an_index_just_held(
        api, app, monkeypatch):
    assert api("PATCH", INDEX, {"retention_days": 30, "confirm": "main"}).status == 200
    app.engine.set_retention("main", 60)        # the engine drifted: the reconcile acts
    real = FakeEngine.set_retention
    asking = threading.current_thread()
    seen = {}

    def tell(engine, name, days):
        if "hold" not in seen and threading.current_thread() is asking:
            # The reconcile read the record, which had no hold, and is about to tell
            # the engine the period.
            seen["hold"] = Sent(api, "POST", HOLD, REASON)
            seen["early"] = seen["hold"].answered_within(EARLY)
        return real(engine, name, days)

    monkeypatch.setattr(FakeEngine, "set_retention", tell)
    retention.reconcile(app, NOW)
    assert "hold" in seen and seen["hold"].done().status == 200
    assert held(app)
    assert app.engine.retention("main") is None, \
        "the engine was given a retention period for an index under legal hold"


def test_a_whole_record_is_not_written_over_a_change_its_writer_did_not_see(api, app):
    """What takes no gate (another build, a tool) still cannot be written over."""
    assert api("PATCH", INDEX, {"description": "Before"}).status == 200
    record = app.store.get("indexes", "main")
    stale = dict(record.body, retention_days=30, retention_managed=True)
    app.store.mutate("indexes", "main", lambda body: body.update(legal_hold=True, hold={
        "reason": "Placed by something that takes no gate", "at": None}))
    with pytest.raises(Exception) as refused:
        retention.apply(app, "main", body=stale, base=record.body)
    assert getattr(refused.value, "code", None) == "index_changed"
    assert refused.value.status == 409
    assert held(app) and app.engine.retention("main") is None


# ------------------------------------------------------------ old events are being removed


def test_a_hold_waits_for_the_expiry_of_old_events_that_is_in_flight(
        api, app, life, monkeypatch):
    step = Step(monkeypatch, "apply_retention", raising=False)
    expiring = threading.Thread(target=life.expire, args=(NOW,))
    expiring.start()
    assert step.entered.wait(10)                # for `main`, the first index asked
    holding = Sent(api, "POST", HOLD, REASON)
    early = holding.answered_within(EARLY)
    step.leave.set()
    expiring.join(20)
    assert holding.done().status == 200 and not early
    calls = step.calls
    life._expired = None
    life.expire(NOW)                            # the next round passes the held index over
    assert step.calls == calls + 1              # `other` only


# ----------------------------------------------------------------- when a step fails


def test_a_deletion_the_engine_fails_leaves_the_index_free_to_be_held(api, app, monkeypatch):
    def broken(engine, name, missing_ok=True):
        raise EngineError("the engine could not remove the index", status=500)

    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "delete_index", broken)
        failed = api("DELETE", INDEX)
    assert failed.status >= 500 and "main" in app.engine.list_indexes()
    assert api("POST", HOLD, REASON).status == 200      # the gate was given back
    assert api("DELETE", INDEX).status == 409


def test_a_request_that_dies_with_the_gate_held_does_not_keep_it(api, app, monkeypatch):
    def killed(engine, name, missing_ok=True):
        raise Killed()

    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "delete_index", killed)
        dying = Sent(api, "DELETE", INDEX)
        dying.thread.join(20)
        assert isinstance(dying.error, Killed)
    answer = Sent(api, "POST", HOLD, REASON)
    assert answer.answered_within(10), "the gate stayed with a request that is gone"
    assert answer.done().status == 200 and held(app)


def test_a_hold_the_engine_does_not_take_is_still_a_hold_for_a_deletion(api, app, monkeypatch):
    def refuses(engine, name, days):
        raise EngineError("cannot reach the engine: timed out")

    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "set_retention", refuses)
        answer = api("POST", HOLD, REASON)
    assert answer.status == 200 and "notes" in data(answer)
    assert api("DELETE", INDEX).status == 409 and "main" in app.engine.list_indexes()


def test_a_hold_gives_up_and_says_so_when_the_index_stays_busy(api, app, monkeypatch):
    monkeypatch.setattr(holds, "GATE_WAIT_SECONDS", 0.2, raising=False)
    step = Step(monkeypatch, "delete_index")
    deleting = Sent(api, "DELETE", INDEX)
    assert step.entered.wait(10)
    answer = api("POST", HOLD, REASON)
    assert answer.status == 503 and error(answer)["code"] == "index_busy"
    assert error(answer)["index"] == "main"
    assert app.store.find("indexes", "main") is None and placed(app) == []
    step.leave.set()
    assert deleting.done().status == 200


def test_a_deletion_of_events_that_cannot_get_the_gate_hides_and_sends_nothing(
        api, app, monkeypatch):
    preview = data(api("POST", DELETIONS, {"query": "user.name=alice", "dry_run": True}))
    monkeypatch.setattr(holds, "GATE_WAIT_SECONDS", 0.2, raising=False)
    step = Step(monkeypatch, "set_retention")           # a hold is being written
    holding = Sent(api, "POST", HOLD, REASON)
    assert step.entered.wait(10)
    answer = api("POST", DELETIONS, {"query": "user.name=alice", "reason": "Erasure 7",
                                     "confirm": preview["count"]})
    assert answer.status == 503 and error(answer)["code"] == "index_busy"
    assert app.engine.delete_tasks("main") == []
    step.leave.set()
    assert holding.done().status == 200
    item = data(api("GET", DELETIONS))["items"][0]
    assert item["state"] == "failed" and "No delete request was sent" in item["note"]
    counted = data(api("POST", "/v1/query", {
        "query": "_index=main user.name=alice | stats count() as n", "start": "all"}))
    assert counted["rows"][0][0] == 10          # nothing is hidden by a deletion not made


def test_a_check_that_waited_for_the_gate_sends_nothing_for_a_deletion_that_gave_up(
        api, app, life, monkeypatch):
    """A request stored its deletion and could not get the gate in time: it answers
    503 and the deletion says that no delete request was sent. The periodic check had
    read the list while that deletion was pending and waits for the same gate. When it
    gets the gate it must not send the delete request after all."""
    body = {"query": "user.name=alice"}
    preview = data(api("POST", DELETIONS, dict(body, dry_run=True)))
    real = holds.gate
    requesting = threading.current_thread()
    at_the_gate, go_on = threading.Event(), threading.Event()
    checked = []
    checking = threading.Thread(target=lambda: checked.append(life.deletions.tick()))

    def gate(found, name):
        if threading.current_thread() is requesting:
            checking.start()                    # it reads the list: the deletion is pending
            assert at_the_gate.wait(10)
            raise holds.busy(name)              # the request did not get the gate in time
        at_the_gate.set()
        assert go_on.wait(10)
        return real(found, name)

    monkeypatch.setattr(holds, "gate", gate)
    refused = api("POST", DELETIONS, dict(body, reason="Erasure request 7",
                                          confirm=preview["count"]))
    assert refused.status == 503 and error(refused)["code"] == "index_busy"
    go_on.set()
    checking.join(20)
    assert not checking.is_alive()
    assert app.engine.delete_tasks("main") == [], (
        "a delete request left for a deletion whose request was told that none was sent")
    [item] = data(api("GET", DELETIONS))["items"]
    assert item["state"] == "failed" and item["opstamp"] is None
    assert checked == [{"applied": 0, "requeued": 0, "pending": 0}]
    assert len(app.engine.events("main")) == 30


def test_the_gate_is_one_for_each_index_and_can_be_taken_again_inside(app):
    main, other = holds.gate(app, "main"), holds.gate(app, "other")
    assert main is holds.gate(app, "main") and main is not other
    with main:
        with main:                              # `place` inside `apply` inside `update`
            taken = []
            thread = threading.Thread(target=lambda: (other.__enter__(), taken.append(1),
                                                      other.__exit__(None, None, None)))
            thread.start()
            thread.join(10)
            assert taken == [1], "the gate of one index kept another index waiting"
