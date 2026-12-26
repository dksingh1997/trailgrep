"""What the data lifecycle does when the engine fails in the middle: a deletion whose
request the engine did not confirm, a check that gets no answer or half an answer, and
old events of an index whose retention period is not known to be in force.

Each test says what must never happen. The engine is the in-memory one with one method
replaced by a fault.
"""

import pytest
from lifecycle_testlib import NOW, Clock, data, error, make_events, stamp

from trailgrep import lifecycle
from trailgrep.api.testing import FakeApp
from trailgrep.engine import EngineError
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import deletions, retention
from trailgrep.lifecycle.service import EXPIRY_SECONDS, Lifecycle

URL = "/v1/indexes/main/deletions"
ALICE = {"query": "user.name=alice"}


def count(api, query="_index=main"):
    found = data(api("POST", "/v1/query", {"query": query + " | stats count() as n",
                                           "start": "all"}))
    return found["rows"][0][0]


def ask(api, body=ALICE):
    """Preview, then ask for the deletion with the previewed count. The response."""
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


def raises(fault):
    """A method that raises `fault` whatever it is called with."""
    def broken(self, *args, **kwargs):
        raise fault
    return broken


def fail(monkeypatch, app, method, fault_or_function):
    """Replace a method of the engine: with a function, or with one that raises."""
    function = raises(fault_or_function) if isinstance(fault_or_function, BaseException) \
        else fault_or_function
    monkeypatch.setattr(type(app.engine), method, function, raising=False)


# ----------------------------------------------------------- a deletion: the request


@pytest.mark.parametrize("fault", [
    EngineError("engine returned 500 for POST delete-tasks", status=500),
    EngineError("engine returned 503 for POST delete-tasks", status=503),
    EngineError("engine returned 409: version conflict", status=409),
    EngineError("engine returned 429: rejected execution", status=429),
    EngineError("cannot reach the engine: timed out"),
    OSError("connection reset"),
])
def test_a_request_the_engine_did_not_confirm_keeps_the_events_hidden(api, app, monkeypatch,
                                                                     fault):
    """A delete request that failed in a way that leaves open whether events were
    removed must never show the events again or be called `failed`."""
    fail(monkeypatch, app, "delete_matching", fault)
    response = ask(api)
    assert response.status == 502 and error(response)["code"] == "deletion_unconfirmed"
    assert "hidden" in error(response)["message"]
    item = shown(api)
    assert error(response)["deletion_id"] == item["id"]
    assert item["state"] == "pending" and item["opstamp"] is None
    assert item["attempts"] == 1 and item["stuck"] is False
    assert "did not confirm" in item["note"]
    assert "attempt_epoch" not in item and "exclusion" not in item
    assert count(api) == 20 and count(api, "_index=main user.name=alice") == 0
    assert lifecycle.pending_exclusions(["main"], app=app) != []
    # Who asked for it and why is in the audit log although the request failed.
    record = app.audit_log[-1]
    assert record["action"] == "events.delete" and record["target"] == "main"
    assert record["detail"]["reason"] == "Erasure request 7"
    assert record["detail"]["opstamp"] is None and record["detail"]["unconfirmed"]
    assert any("did not confirm the delete request" in line for line in app.logs)
    # The same request again finds nothing to delete: there is no second deletion.
    again = api("POST", URL, dict(ALICE, reason="again", confirm=10))
    assert again.status == 409 and len(data(api("GET", URL))["items"]) == 1


@pytest.mark.parametrize("status", deletions.REFUSALS)
def test_a_request_the_engine_turned_down_fails_and_hides_nothing(api, app, monkeypatch,
                                                                 status):
    """Only an answer that says the engine did not start may end a deletion as `failed`
    and show the events again."""
    fail(monkeypatch, app, "delete_matching",
         EngineError("engine returned %d for POST delete-tasks" % status, status=status))
    response = ask(api)
    assert response.status == 502 and error(response)["code"] == "engine_error"
    item = shown(api)
    assert item["state"] == "failed" and "did not take" in item["note"]
    assert count(api) == 30 and stored(app) == 10
    assert lifecycle.pending_exclusions(["main"], app=app) == []
    assert [entry["action"] for entry in app.audit_log] == ["events.delete_preview"]


def test_a_deletion_that_stopped_halfway_stays_hidden_and_is_finished(api, app, life,
                                                                      monkeypatch):
    """An engine that removed some of the events and then failed: the rest must never
    come back into view, and the deletion must be finished, not forgotten."""
    real = FakeEngine.delete_matching
    asked = []

    def halfway(self, name, query, start=None, end=None):
        """Removes at once, as the built-in engine does; the first call stops after the
        older events and leaves no task."""
        asked.append(query)
        if len(asked) == 1:
            real(self, name, "(%s) AND _time:[* TO %d}" % (query, NOW - 300), start, end)
            self.mature(name)
            raise EngineError("chunk engine: the second removal failed")
        task = real(self, name, query, start, end)
        self.mature(name)
        return task

    fail(monkeypatch, app, "delete_matching", halfway)
    response = ask(api)
    assert response.status == 502 and error(response)["code"] == "deletion_unconfirmed"
    assert stored(app) == 2                                 # eight of ten are gone
    assert count(api, "_index=main user.name=alice") == 0   # and the two are not shown
    assert count(api) == 20
    assert shown(api)["state"] == "pending"

    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    item = shown(api)
    assert len(asked) == 2 and asked[1] == item["engine_query"]
    assert item["state"] == "pending" and item["attempts"] == 0 and item["opstamp"]
    assert "sent again" in item["note"] and stored(app) == 0

    assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    assert shown(api)["state"] == "applied" and count(api) == 20
    assert lifecycle.pending_exclusions(["main"], app=app) == []
    assert [entry["action"] for entry in app.audit_log] == [
        "events.delete_preview", "events.delete", "events.delete_applied"]


def test_an_answer_that_was_lost_is_made_up_for_by_a_second_request(api, app, life,
                                                                    monkeypatch):
    """The engine took the task and its answer never arrived. The events must stay
    hidden until a count finds none of them."""
    real = FakeEngine.delete_matching

    def lost(self, name, query, start=None, end=None):
        real(self, name, query, start, end)
        raise EngineError("cannot reach the engine: timed out")

    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "delete_matching", lost)
        assert ask(api).status == 502
    assert len(app.engine.delete_tasks("main")) == 1 and stored(app) == 10
    # The engine has not applied the first task yet: the request goes out again.
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    assert len(app.engine.delete_tasks("main")) == 2 and shown(api)["opstamp"] == 2
    assert count(api, "_index=main user.name=alice") == 0
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1 and stored(app) == 0


def test_an_unconfirmed_deletion_whose_events_are_gone_is_ended_by_the_count(api, app, life,
                                                                           monkeypatch):
    """No second request is sent for events a complete count no longer finds."""
    real = FakeEngine.delete_matching
    asked = []

    def lost(self, name, query, start=None, end=None):
        asked.append(query)
        real(self, name, query, start, end)
        self.mature(name)
        raise EngineError("cannot reach the engine: timed out")

    fail(monkeypatch, app, "delete_matching", lost)
    assert ask(api).status == 502 and stored(app) == 0
    assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    item = shown(api)
    assert len(asked) == 1 and item["state"] == "applied"
    assert "count found none" in item["note"] and item["applied_at"] == stamp(NOW)


def test_a_deletion_the_server_never_sent_is_sent_by_the_next_tick(api, app, life):
    """The server stopped between hiding the events and asking the engine: the deletion
    is in the list with no opstamp, and must be carried out, not left."""
    made = delete(api)
    app.engine.delete_index("main")                 # the engine never heard of it
    app.engine.create_index("main", profile="lean")
    app.engine.add("main", make_events())
    life.deletions._change(made["id"], {"opstamp": None, "rounds": 0})
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    item = shown(api)
    assert (item["opstamp"], item["rounds"], item["note"]) == (1, 1, None)
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1 and stored(app) == 0


def test_the_request_is_sent_again_a_few_times_and_then_left_for_a_person(api, app, life,
                                                                         clock, monkeypatch):
    """An engine that keeps failing must not be asked without end, and the deletion
    must never be dropped or shown again: it stays hidden and is flagged."""
    asked = []

    def broken(self, name, query, start=None, end=None):
        asked.append(query)
        raise EngineError("engine returned 500: no space left on device", status=500)

    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "delete_matching", broken)
        assert ask(api).status == 502
        assert life.health_items() == []
        for attempt in range(2, deletions.MAX_ATTEMPTS + 1):
            clock.advance(60)
            assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
            assert shown(api)["attempts"] == attempt == len(asked)
        item = shown(api)
        assert item["stuck"] is True and item["state"] == "pending"
        assert "%d times in a row" % deletions.MAX_ATTEMPTS in item["note"]
        assert "no space left" in item["note"]
        found = [entry for entry in life.health_items() if entry["kind"] == "deletion_stuck"]
        assert len(found) == 1 and found[0]["detail"] == item["note"]
        # Left alone now: nothing is sent for an hour, and the events stay hidden.
        for _ in range(10):
            clock.advance(60)
            assert life.tick()["deletions"]["pending"] == 1
        assert len(asked) == deletions.MAX_ATTEMPTS
        assert count(api, "_index=main user.name=alice") == 0 and stored(app) == 10
        clock.advance(deletions.RETRY_SECONDS)
        life.tick()
        assert len(asked) == deletions.MAX_ATTEMPTS + 1
        assert shown(api)["attempts"] == deletions.MAX_ATTEMPTS + 1
    # The engine is repaired: the hourly request gets through and the deletion ends.
    clock.advance(deletions.RETRY_SECONDS)
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    item = shown(api)
    assert (item["stuck"], item["attempts"], item["opstamp"]) == (False, 0, 1)
    assert life.health_items() == []
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1
    assert shown(api)["state"] == "applied" and stored(app) == 0


def test_a_further_task_that_fails_is_counted_and_the_events_stay_hidden(api, app, life,
                                                                        monkeypatch):
    """A late event needs a further task. When the engine fails on that one the events
    must stay hidden, and the failure is on the deletion, not only in a log."""
    delete(api)
    app.engine.add("main", [{"_time": stamp(NOW - 3600), "_id": "late-1",
                             "user": {"name": "alice"}}])
    app.engine.mature()
    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "delete_matching",
                        raises(EngineError("engine returned 503", status=503)))
        assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
    item = shown(api)
    assert item["attempts"] == 1 and item["opstamp"] == 1 and "did not confirm" in item["note"]
    assert count(api, "_index=main user.name=alice") == 0 and stored(app) == 1
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    assert shown(api)["attempts"] == 0 and shown(api)["rounds"] == 2


# -------------------------------------------------------------- a deletion: the check


@pytest.mark.parametrize("method", ["count_delete_query", "splits", "index_exists"])
@pytest.mark.parametrize("fault", [
    EngineError("engine returned 503: a part of the index did not answer", status=503),
    EngineError("cannot reach the engine: timed out"),
    ValueError("the answer has no total"),
])
def test_a_check_that_raises_leaves_the_deletion_pending_and_hidden(api, app, life,
                                                                   monkeypatch, method, fault):
    """An engine that cannot say whether the events are gone must never make a deletion
    `applied`: that would show whatever is still there."""
    delete(api)
    app.engine.mature()             # every split has had the task: the count is next
    app.engine.add("main", [{"_time": stamp(NOW - 3600), "_id": "late-1",
                             "user": {"name": "alice"}}])       # and one event is left
    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, method, raises(fault))
        assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
    item = shown(api)
    assert item["state"] == "pending" and item["applied_at"] is None
    assert count(api, "_index=main user.name=alice") == 0 and stored(app) == 1
    assert lifecycle.pending_exclusions(["main"], app=app) != []
    assert any("deletion %s could not be checked" % item["id"] in line
               and str(fault) in line for line in app.logs)
    assert "events.delete_applied" not in [entry["action"] for entry in app.audit_log]
    # Once the engine answers in full, the deletion goes on as usual.
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1 and stored(app) == 0


@pytest.mark.parametrize("answer", [None, False, -1, "0", 0.0, {"value": 0}])
def test_an_answer_that_is_no_count_never_ends_a_deletion(api, app, life, monkeypatch, answer):
    """Zero events left has to be a number the engine gave. Anything else that happens
    to compare equal to nothing must not end the deletion."""
    delete(api)
    app.engine.mature()             # every split has had the task: the count is next
    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "count_delete_query",
                        lambda self, *args, **kwargs: answer)
        assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
    assert shown(api)["state"] == "pending"
    assert lifecycle.pending_exclusions(["main"], app=app) != []
    assert any("did not say how many" in line for line in app.logs)
    assert life.tick()["deletions"]["applied"] == 1


def test_an_index_that_is_only_missing_from_a_listing_keeps_its_deletions(api, app, life,
                                                                          monkeypatch):
    """A listing can leave an index out that exists and holds the events: it may be a
    moment old, or name only a part of what the engine holds. That must never end a
    deletion or show its events."""
    delete(api)
    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "list_indexes",
                        lambda self: [name for name in sorted(self._indexes) if name != "main"])
        assert app.engine.index_exists("main") and "main" not in app.engine.list_indexes()
        assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
        item = shown_from(life)
        assert item["state"] == "pending" and item["exclusion"] and item["note"] is None
        app.engine.mature()
        assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
        assert shown_from(life)["note"] is None        # by the count, not as a deleted index
    assert stored(app) == 0


def shown_from(life):
    """The newest deletion as it is stored (the API needs the index in the listing)."""
    return life.deletions.items(fresh=True)[0]


def test_a_deleted_index_ends_its_deletions_when_the_engine_says_so_by_name(api, app, life,
                                                                            monkeypatch):
    """The other side of the rule above: gone is what `index_exists` says, and an
    engine that says both "gone" and "listed" has not said anything for sure."""
    delete(api)
    with monkeypatch.context() as patched:
        patched.setattr(FakeEngine, "index_exists", lambda self, name: False)
        assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
        assert any("lists the index main and says that it does not exist" in line
                   for line in app.logs)
    assert shown_from(life)["state"] == "pending"
    app.engine.delete_index("main")
    assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    item = shown_from(life)
    assert item["state"] == "applied" and "index was deleted" in item["note"]
    assert item["exclusion"] is None


def test_a_complete_answer_ends_the_deletion(api, app, life):
    """The engine has applied the task to every split and counts no matching event:
    that, and nothing less, makes a deletion `applied`."""
    made = delete(api)
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 0, "pending": 1}
    app.engine.mature()
    assert app.engine.count_delete_query("main", made["engine_query"]) == 0
    assert life.tick()["deletions"] == {"applied": 1, "requeued": 0, "pending": 0}
    item = shown(api)
    assert item["state"] == "applied" and item["note"] is None and item["stuck"] is False
    assert lifecycle.pending_exclusions(["main"], app=app) == []


def test_an_index_made_again_does_not_pass_for_the_one_that_had_the_task(api, app, life,
                                                                        monkeypatch):
    """An opstamp is of one creation of an index. After the index was deleted and made
    again it must not be read as "this index had the task", and the matching events in
    the new index must stay hidden until they are gone."""
    uid = ["first"]
    fail(monkeypatch, app, "index_uid", lambda self, name: "%s-%s" % (name, uid[0]))
    made = delete(api)
    assert shown_from(life)["index_uid"] == "main-first" and "index_uid" not in made
    app.engine.delete_index("main")
    app.engine.create_index("main", profile="lean")
    app.engine.add("main", make_events())           # the same events, ingested again
    uid[0] = "second"
    # The task the deletion knows (opstamp 1) was of the index that is gone.
    assert app.engine.delete_tasks("main") == []
    assert life.tick()["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    item = shown_from(life)
    assert item["index_uid"] == "main-second" and "made again" in item["note"]
    assert [task["query"] for task in app.engine.delete_tasks("main")] == [made["engine_query"]]
    assert count(api, "_index=main user.name=alice") == 0 and stored(app) == 10
    app.engine.mature()
    assert life.tick()["deletions"]["applied"] == 1 and stored(app) == 0


def test_a_stored_pending_deletion_stays_so_when_the_engine_answers_in_part():
    """The shape of the review's check, on a stub engine: a pending deletion in the
    store, and an engine whose count fails because a part of the index did not answer.
    The deletion must stay pending and keep its exclusion."""
    from types import SimpleNamespace

    from trailgrep.lifecycle.deletions import SETTING, Deletions
    from trailgrep.store import Store

    class Partial(FakeEngine):
        def count_delete_query(self, name, query, start=None, end=None, within=None):
            raise EngineError("a part of the index did not answer, so the count is not "
                              "complete", status=503)

    engine = Partial()
    engine.add("web", [{"_time": stamp(NOW - 5), "_id": "one", "user": {"name": "alice"}}])
    task = engine.delete_matching("web", "*")
    engine.mature()                 # every split has had the task; the count is what fails
    db = Store(":memory:", secret_key="local-review-only-00000000000000")
    try:
        db.set_setting(SETTING, {"items": [dict(
            id="example", state="pending", index="web", engine_query="*",
            opstamp=task["opstamp"], exclusion="*", rounds=1)]})
        logs = []
        made = Deletions(SimpleNamespace(store=db, engine=engine, log=logs.append,
                                         audit=lambda *args, **kwargs: None))
        assert made.tick(float(NOW)) == {"applied": 0, "requeued": 0, "pending": 1}
        item = made.items(fresh=True)[0]
        assert item["state"] == "pending" and item["exclusion"] == "*"
        assert len(logs) == 1 and "count is not complete" in logs[0]
    finally:
        db.close()


# ------------------------------------------------- old events and an unsettled period


class Expiring(FakeEngine):
    """An engine that leaves the removal of old events to its caller, as the built-in
    engine does. `broken` holds `(method, index)` pairs that raise."""

    def __init__(self):
        super().__init__()
        self.expired = []
        self.broken = {}

    def _fault(self, method, name):
        if (method, name) in self.broken:
            raise self.broken[(method, name)]

    def apply_retention(self, name, now=None):
        self.expired.append(name)
        return 3

    def set_retention(self, name, days):
        self._fault("set_retention", name)
        return FakeEngine.set_retention(self, name, days)

    def retention(self, name):
        self._fault("retention", name)
        return FakeEngine.retention(self, name)


@pytest.fixture
def aging():
    """`(app, service, clock)`: three indexes on an engine that needs `apply_retention`.
    `kept` is to be kept 30 days and `short` 7, both set here; nobody set a period for
    `plain`, which has the engine's own."""
    clock = Clock()
    app = FakeApp(now=clock, engine=Expiring())
    for name in ("kept", "plain", "short"):
        app.engine.create_index(name)
    app.engine.set_retention("plain", 45)
    for name, days in (("kept", 30), ("short", 7)):
        app.store.create("indexes", {"name": name, "retention_days": days,
                                     "retention_managed": True})
    return app, Lifecycle(app), clock


def passed_over(app, name):
    return [line for line in app.logs
            if "old events of %s were not removed in this round" % name in line]


@pytest.mark.parametrize("fault", [
    EngineError("engine returned 503 for PUT /kept", status=503),
    RuntimeError("the connection was closed"),
])
def test_old_events_wait_while_a_period_could_not_be_brought_in_line(aging, fault):
    """`kept` holds one day in the engine and its record asks for thirty. While the
    engine does not take the change, its old events must not be removed: they would go
    by a period that is no longer wanted. The other indexes are not held up."""
    app, service, clock = aging
    FakeEngine.set_retention(app.engine, "kept", 1)
    app.engine.broken[("set_retention", "kept")] = fault
    found = service.tick()
    assert found["retention"]["failed"] == ["kept"]
    assert found["retention"]["changed"] == ["short"]
    assert sorted(app.engine.expired) == ["plain", "short"]
    assert found["expiry"] == {"plain": 3, "short": 3}
    assert len(passed_over(app, "kept")) == 1 and app.engine.retention("kept") == 1
    # The engine takes the change: an hour later the index is asked like the others.
    app.engine.broken.clear()
    clock.advance(EXPIRY_SECONDS)
    found = service.tick()
    assert app.engine.retention("kept") == 30
    assert sorted(app.engine.expired[2:]) == ["kept", "plain", "short"]


def test_old_events_wait_while_the_engine_cannot_say_its_period(aging):
    """An engine that does not answer which period it holds for an index must not be
    asked to remove that index's old events."""
    app, service, clock = aging
    assert service.tick()["retention"]["changed"] == ["kept", "short"]
    app.engine.expired[:] = []
    app.engine.broken[("retention", "short")] = EngineError("cannot reach the engine")
    clock.advance(EXPIRY_SECONDS)
    found = service.tick()
    assert found["retention"]["failed"] == [] and sorted(app.engine.expired) == ["kept", "plain"]
    assert "could not say" in passed_over(app, "short")[0]
    app.engine.broken[("retention", "short")] = RuntimeError("half an answer")
    app.engine.expired[:] = []
    clock.advance(EXPIRY_SECONDS)
    service.tick()
    assert sorted(app.engine.expired) == ["kept", "plain"]
    assert any("old events of short could not be removed" in line and "half an answer" in line
               for line in app.logs)


def test_old_events_wait_while_the_engine_holds_another_period_than_the_record(aging):
    """Between two daily comparisons someone shortened the period in the engine. Expiry
    must not remove events by it."""
    app, service, clock = aging
    service.tick()
    app.engine.expired[:] = []
    FakeEngine.set_retention(app.engine, "kept", 1)
    clock.advance(EXPIRY_SECONDS)
    assert service.tick()["retention"]["checked"] == []       # not a day yet: not compared
    assert sorted(app.engine.expired) == ["plain", "short"]
    assert "holds 1 days" in passed_over(app, "kept")[0]
    assert "asks for 30 days" in passed_over(app, "kept")[0]


def test_old_events_of_an_index_under_legal_hold_are_never_removed(aging):
    """A hold whose "keep everything" did not reach the engine: the engine still holds
    a period, and expiry must not act on it. A hold that did reach it is passed over
    without a word."""
    app, service, clock = aging
    service.tick()
    for name in ("kept", "short"):
        body = dict(app.store.get("indexes", name).body, legal_hold=True)
        app.store.update("indexes", name, body)
    app.engine.broken[("set_retention", "kept")] = EngineError("engine returned 503",
                                                               status=503)
    app.engine.expired[:] = []
    del app.logs[:]
    clock.advance(86400)
    found = service.tick()
    assert found["retention"]["failed"] == ["kept"] and found["retention"]["changed"] == ["short"]
    assert app.engine.retention("kept") == 30 and app.engine.retention("short") is None
    assert app.engine.expired == ["plain"]
    assert len(passed_over(app, "kept")) == 1 and passed_over(app, "short") == []


def test_no_old_event_is_removed_in_a_round_whose_retention_step_failed(aging, monkeypatch):
    """When the step that brings the periods in line fails as a whole, which period is
    in force is not known for any index: expiry must not run after it."""
    app, service, clock = aging

    def broken(*args, **kwargs):
        raise OSError("the store is locked")
    with monkeypatch.context() as patched:
        patched.setattr(retention, "reconcile", broken)
        found = service.tick()
    assert found["retention"] is None and found["expiry"] is None
    assert app.engine.expired == []
    assert any("no old events were removed in this round" in line for line in app.logs)
    # Not counted as done: the next round, a minute later, does it.
    clock.advance(60)
    assert service.tick()["expiry"] == {"kept": 3, "plain": 3, "short": 3}


def test_one_index_that_cannot_be_brought_in_line_does_not_stop_the_others(aging):
    """A fault on one index used to end the whole retention step, so that the periods
    of the indexes after it were not pushed either."""
    app, service, _ = aging
    app.engine.broken[("set_retention", "kept")] = RuntimeError("the connection was closed")
    found = retention.reconcile(app, NOW)
    assert found == {"checked": ["kept", "short"], "changed": ["short"], "failed": ["kept"]}
    assert app.engine.retention("short") == 7
    assert any("retention period of kept could not be brought in line" in line
               for line in app.logs)


def test_an_index_nobody_set_a_period_for_is_expired_by_the_engines_own(aging):
    """The rule above is for periods set here. An index with the engine's own period is
    asked as before, and so is every index of an app that keeps no records."""
    app, service, _ = aging
    assert retention.may_expire(app, "plain") == (True, None)
    assert retention.may_expire(app, "kept")[0] is False       # not pushed yet
    service.tick()
    assert retention.may_expire(app, "kept") == (True, None)
