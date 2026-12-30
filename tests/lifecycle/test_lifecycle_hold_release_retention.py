"""Releasing a legal hold, and a retention period that is saved at the same moment.

While a hold is on, a change of `retention_days` is saved and not applied, and its
answer says: "The period is saved and takes effect when the hold is released." The
release reads the record of the index, takes the hold off its copy and writes the copy
back, with the period of that copy sent to the engine. A period saved between that
read and that write was gone, with both requests answered 200, and the engine removed
events by the old, shorter period.

The release now decides with the gate of the index held, and a whole record is never
written over a change its writer did not see. Nothing but the engine and the store is
between its read and its write. The tests stop the release at a step and send the
other request then: it has to wait, and afterwards the record and the engine hold the
period that was saved.
"""

from lifecycle_testlib import data, error
from test_lifecycle_hold_races import EARLY, Sent, Step, held

from trailgrep.lifecycle import holds, retention

INDEX = "/v1/indexes/main"
HOLD = INDEX + "/legal-hold"
REASON = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}
CLOSED = {"reason": "Matter closed"}


def held_index_with_30_days(api, app):
    response = api("PATCH", INDEX, {"retention_days": 30, "confirm": "main"})
    assert response.status == 200, data(response)
    response = api("POST", HOLD, REASON)
    assert response.status == 200, data(response)
    assert app.engine.retention("main") is None          # the engine keeps everything


def period(api, app):
    """`(what the record says, what the engine holds)`."""
    return data(api("GET", INDEX))["retention_days"], app.engine.retention("main")


def released(app):
    return [entry for entry in app.audit_log if entry["action"] == "index.hold_release"]


def test_a_period_saved_during_a_hold_takes_effect_when_the_hold_is_released(
        api, app, monkeypatch):
    """The case as it was reported: the change comes on the releasing request's own
    thread, at the point where the release finds out who releases. That was after it
    had read the record."""
    held_index_with_30_days(api, app)
    answers = []
    real = holds._who

    def who(request):
        if not answers:
            answers.append(None)
            answers[0] = api("PATCH", INDEX, {"retention_days": 365})
        return real(request)

    monkeypatch.setattr(holds, "_who", who)
    freed = api("DELETE", HOLD, CLOSED)
    assert len(answers) == 1 and answers[0].status == 200, "the change did not run"
    changed = data(answers[0])
    assert changed["retention_days"] == 365 and retention.HELD in changed["notes"]
    assert period(api, app)[0] == 365, "the release wrote back the record it had read"
    assert freed.status == 200, data(freed)
    assert period(api, app) == (365, 365) and not held(app)
    assert len(released(app)) == 1


def test_the_same_change_before_the_release_is_kept(api, app):
    """The two requests one after the other: what every other test here must equal."""
    held_index_with_30_days(api, app)
    assert api("PATCH", INDEX, {"retention_days": 365}).status == 200
    assert api("DELETE", HOLD, CLOSED).status == 200
    assert period(api, app) == (365, 365)


def test_a_period_saved_by_another_request_while_the_hold_is_released_is_kept(
        api, app, monkeypatch):
    held_index_with_30_days(api, app)
    step = Step(monkeypatch, "set_retention")
    releasing = Sent(api, "DELETE", HOLD, CLOSED)
    assert step.entered.wait(10)            # it read the record and tells the engine
    changing = Sent(api, "PATCH", INDEX, {"retention_days": 365})
    early = changing.answered_within(EARLY)
    step.leave.set()
    assert releasing.done().status == 200
    changed = changing.done()
    assert changed.status == 200, data(changed)
    assert period(api, app) == (365, 365), (
        "a period was saved with 200 and the release wrote the record back without it")
    assert not early, "the change answered while the release was deciding"
    assert not held(app) and len(released(app)) == 1


def test_a_release_does_not_write_over_a_period_it_did_not_see(api, app, monkeypatch):
    """Something that does not take the gate saves a period after the release read
    the record: a server of an older version during an upgrade, or another process on
    a system without file locks. The release gives way, and nothing is half done."""
    held_index_with_30_days(api, app)
    real = app.store.mutate
    done = []

    def mutate(kind, ident, change, *args, **kwargs):
        if kind == "indexes" and not done:
            done.append(True)
            real("indexes", "main", lambda body: body.update(retention_days=365))
        return real(kind, ident, change, *args, **kwargs)

    monkeypatch.setattr(app.store, "mutate", mutate)
    refused = api("DELETE", HOLD, CLOSED)
    assert refused.status == 409 and error(refused)["code"] == "index_changed"
    assert app.store.get("indexes", "main").body["retention_days"] == 365
    assert held(app), "the hold is off although its release was refused"
    assert app.engine.retention("main") is None, "the engine removes events under a hold"
    assert released(app) == []
    assert api("DELETE", HOLD, CLOSED).status == 200
    assert period(api, app) == (365, 365) and len(released(app)) == 1


def test_two_releases_at_once_release_the_hold_once(api, app, monkeypatch):
    held_index_with_30_days(api, app)
    step = Step(monkeypatch, "set_retention")
    first = Sent(api, "DELETE", HOLD, CLOSED)
    assert step.entered.wait(10)
    second = Sent(api, "DELETE", HOLD, {"reason": "Closed, sent twice"})
    early = second.answered_within(EARLY)
    step.leave.set()
    assert first.done().status == 200
    refused = second.done()
    assert refused.status == 409 and error(refused)["code"] == "no_legal_hold"
    assert not early
    assert [entry["detail"]["reason"] for entry in released(app)] == ["Matter closed"]
    assert app.store.get("indexes", "main").body["last_hold"]["release_reason"] == \
        "Matter closed"
    assert period(api, app) == (30, 30)


def test_a_hold_placed_again_while_the_release_is_written_is_in_force(api, app, monkeypatch):
    held_index_with_30_days(api, app)
    step = Step(monkeypatch, "set_retention")
    releasing = Sent(api, "DELETE", HOLD, CLOSED)
    assert step.entered.wait(10)
    holding = Sent(api, "POST", HOLD, {"reason": "Second notice", "reference": "MATTER-18"})
    early = holding.answered_within(EARLY)
    step.leave.set()
    assert releasing.done().status == 200
    again = holding.done()
    assert again.status == 200, data(again)
    assert not early and held(app)
    body = app.store.get("indexes", "main").body
    assert body["hold"]["reference"] == "MATTER-18" and body["retention_days"] == 30
    assert body["last_hold"]["release_reason"] == "Matter closed"
    assert app.engine.retention("main") is None, "the engine removes events under a hold"


def test_a_release_whose_write_fails_leaves_the_hold_and_the_engine_as_they_were(
        api, app, monkeypatch):
    """One step later: the engine has the period back and the record cannot be
    written. The hold is still on, so the engine must keep everything again."""
    held_index_with_30_days(api, app)
    real = app.store.mutate
    failed = []

    def mutate(kind, ident, change, *args, **kwargs):
        if kind == "indexes" and not failed:
            failed.append(app.engine.retention("main"))
            raise OSError("database or disk is full")
        return real(kind, ident, change, *args, **kwargs)

    monkeypatch.setattr(app.store, "mutate", mutate)
    try:
        status = api("DELETE", HOLD, CLOSED).status
    except OSError:
        status = 500
    assert status == 500 and failed == [30]     # the engine had been given the period
    assert held(app) and app.engine.retention("main") is None
    assert released(app) == []
    assert api("DELETE", HOLD, CLOSED).status == 200
    assert period(api, app) == (30, 30)


def test_a_release_of_an_index_that_is_not_held_changes_nothing(api, app):
    """The empty case: no hold, with and without a record of the index."""
    refused = api("DELETE", HOLD, CLOSED)
    assert refused.status == 409 and error(refused)["code"] == "no_legal_hold"
    assert app.store.find("indexes", "main") is None
    assert api("PATCH", INDEX, {"retention_days": 30, "confirm": "main"}).status == 200
    refused = api("DELETE", HOLD, CLOSED)
    assert refused.status == 409 and error(refused)["code"] == "no_legal_hold"
    assert period(api, app) == (30, 30) and released(app) == []
