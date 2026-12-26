"""How an expired run is stored: with the status `expired` when the store's check of a
run takes that state, and as `cancelled` with `expired_at` when the store does not.

The engine finds out by trying the store's check, so both stores are covered here: the
one as shipped, and one whose list of run states has no `expired` (an added hook that
refuses it the way the store did before it learned the state).
"""

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import playbooks as routes
from trailgrep.api.testing import call
from trailgrep.respond.engine import FINAL_STATUSES, store_takes
from trailgrep.store import ValidationError, kind_spec
from respond_helpers import (alert, audit_actions, caller, make, note_step, okta_step, person,
                             playbook)

HOUR = 3600.0
EARLIER = ("pending_approval", "approved", "rejected", "running", "succeeded", "failed",
           "cancelled")


def no_expired_state(body, context):
    """The store's earlier rule for the status of a run."""
    if body.get("status") not in EARLIER:
        raise ValidationError("status must be one of: %s" % ", ".join(EARLIER),
                              field="status")


def older(monkeypatch):
    """Make the store's check of a run refuse the state `expired`."""
    spec = kind_spec("playbook_runs")
    monkeypatch.setattr(spec, "validators", list(spec.validators) + [no_expired_state])


@pytest.fixture
def older_store(monkeypatch):
    older(monkeypatch)


def setup():
    app, service, clock, wire = make()
    people = dict((name, person(app, name, role)) for name, role in (
        ("tomas", "analyst"), ("dana", "admin")))
    record = service.create(playbook(note_step(), okta_step()), actor=people["dana"])
    return app, service, clock, wire, people, record


def waiting(app, service, people, record):
    run = service.run(caller(app, people["tomas"]), record.id, alert(app).id)
    assert run["status"] == "pending_approval"
    return run


def expired_run(app, service, clock, people, record):
    run = waiting(app, service, people, record)
    clock.now += 7 * 24 * HOUR
    assert service.tick()["expired"] == 1
    return run


def stored(service, run):
    return service.run_record(run["id"]).body


def listed(app, status):
    router = Router()
    routes.register(router)
    answer = call(app, router, "GET", "/v1/playbook-runs?status=%s" % status)
    assert answer.status == 200, answer.json_body()
    return [item["id"] for item in answer.json_body()["items"]], answer.json_body()["total"]


def test_a_store_that_knows_expired_keeps_the_run_as_expired():
    app, service, clock, wire, people, record = setup()
    run = expired_run(app, service, clock, people, record)
    body = stored(service, run)
    assert body["status"] == "expired"
    assert body["expired_at"] == body["finished_at"] == "2026-12-28T12:00:00.000000Z"
    shown = service.run_view(service.run_record(run["id"]))
    assert shown["status"] == "expired" and shown["finished"] is True
    assert shown["expires_at"] is None and shown["approvals_remaining"] == 0
    assert [(step["step"], step["status"]) for step in shown["steps"]] == [
        ("note", "succeeded"), ("suspend", "skipped")]
    assert wire.requests == []
    assert audit_actions(app)[-1] == ("playbook_run.expire", "success")
    assert app.audit_log[-1]["detail"]["status"] == "expired"


def test_a_store_that_does_not_know_expired_keeps_the_run_as_cancelled(older_store):
    app, service, clock, wire, people, record = setup()
    # the refusal is real: this store does not take the state at all
    with pytest.raises(ValidationError):
        app.store.create("playbook_runs", {"playbook_id": record.id, "status": "expired"})
    run = expired_run(app, service, clock, people, record)
    body = stored(service, run)
    assert body["status"] == "cancelled"
    assert body["expired_at"] == body["finished_at"] == "2026-12-28T12:00:00.000000Z"
    # everyone who reads it through the service sees the same as on the other store
    shown = service.run_view(service.run_record(run["id"]))
    assert shown["status"] == "expired" and shown["finished"] is True
    assert "Nobody approved this run within 7 days" in shown["error"]
    assert [(step["step"], step["status"]) for step in shown["steps"]] == [
        ("note", "succeeded"), ("suspend", "skipped")]
    assert wire.requests == []
    assert audit_actions(app)[-1] == ("playbook_run.expire", "success")
    assert app.audit_log[-1]["detail"]["status"] == "expired"


@pytest.mark.parametrize("refuses", [False, True])
def test_an_expired_run_is_closed_for_good_however_it_is_stored(refuses, monkeypatch):
    if refuses:
        older(monkeypatch)
    app, service, clock, wire, people, record = setup()
    run = expired_run(app, service, clock, people, record)
    assert stored(service, run)["status"] == ("cancelled" if refuses else "expired")
    for act, who, code in ((service.approve, "dana", "not_pending_approval"),
                           (service.reject, "dana", "not_pending_approval"),
                           (service.cancel, "tomas", "run_finished")):
        with pytest.raises(Exception) as caught:
            act(caller(app, people[who]), run["id"])
        assert getattr(caught.value, "code", None) == code, caught.value
        assert "its status is expired" in caught.value.message
    assert service.tick()["expired"] == 0                    # it does not expire twice
    assert wire.requests == []
    # approving after the limit, before the timer has run, closes it the same way
    late = waiting(app, service, people, record)
    clock.now += 7 * 24 * HOUR + 5
    with pytest.raises(Exception) as caught:
        service.approve(caller(app, people["dana"]), late["id"])
    assert getattr(caught.value, "code", None) == "run_expired"
    assert stored(service, late)["status"] == ("cancelled" if refuses else "expired")
    assert service.run_view(service.run_record(late["id"]))["status"] == "expired"


@pytest.mark.parametrize("refuses", [False, True])
def test_the_list_filters_expired_and_cancelled_apart_on_both_stores(refuses, monkeypatch):
    if refuses:
        older(monkeypatch)
    app, service, clock, wire, people, record = setup()
    gone = expired_run(app, service, clock, people, record)
    stopped = waiting(app, service, people, record)
    service.cancel(caller(app, people["tomas"]), stopped["id"], "not needed")
    assert stored(service, stopped)["status"] == "cancelled"
    assert "expired_at" not in stored(service, stopped)
    assert listed(app, "expired") == ([gone["id"]], 1)
    assert listed(app, "cancelled") == ([stopped["id"]], 1)
    assert listed(app, "pending_approval") == ([], 0)


def test_runs_expired_on_the_older_store_stay_expired_after_the_store_learns_the_state(
        monkeypatch):
    app, service, clock, wire, people, record = setup()
    with monkeypatch.context() as patch:
        older(patch)
        before = expired_run(app, service, clock, people, record)
    assert stored(service, before)["status"] == "cancelled"
    after = expired_run(app, service, clock, people, record)
    assert stored(service, after)["status"] == "expired"
    stopped = waiting(app, service, people, record)
    service.cancel(caller(app, people["tomas"]), stopped["id"])
    found, total = listed(app, "expired")
    assert sorted(found) == sorted([before["id"], after["id"]]) and total == 2
    assert listed(app, "cancelled") == ([stopped["id"]], 1)
    for run in (before, after):
        shown = service.run_view(service.run_record(run["id"]))
        assert shown["status"] == "expired" and shown["finished"] is True


def test_trying_the_check_writes_nothing_and_says_what_the_store_takes(monkeypatch):
    app, service, clock, wire, people, record = setup()
    run = waiting(app, service, people, record)
    body = dict(stored(service, run), status="expired")
    before = (app.store.count("playbook_runs"), len(app.audit_log),
              service.run_record(run["id"]).version)
    assert "expired" in FINAL_STATUSES
    assert store_takes(app.store, body, run["id"], stored(service, run)) is True
    older(monkeypatch)
    assert store_takes(app.store, body, run["id"], stored(service, run)) is False
    assert store_takes(app.store, dict(body, status="cancelled"), run["id"]) is True
    assert (app.store.count("playbook_runs"), len(app.audit_log),
            service.run_record(run["id"]).version) == before
    assert stored(service, run)["status"] == "pending_approval"
