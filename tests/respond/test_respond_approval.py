"""Approval beyond the first rule: runs that wait too long expire, a playbook can ask
for approval from several people, and the playbook settings that govern both."""

import pytest

from trailgrep.api.http import ApiError
from trailgrep.api.router import Router
from trailgrep.api.routes import playbooks as routes
from trailgrep.api.testing import call
from trailgrep.respond import model
from trailgrep.respond.engine import DEFAULT_EXPIRY_HOURS
from respond_helpers import (alert, audit_actions, caller, make, note_step, okta_step, person,
                             playbook)

HOUR = 3600.0


def setup(*steps, **changes):
    app, service, clock, wire = make()
    people = dict((name, person(app, name, role)) for name, role in (
        ("tomas", "analyst"), ("dana", "admin"), ("erin", "admin"), ("femi", "admin")))
    record = service.create(playbook(*(steps or (note_step(), okta_step())), **changes),
                            actor=people["dana"])
    return app, service, clock, wire, people, record, alert(app)


def refused(code, status, function, *args, **kwargs):
    with pytest.raises(ApiError) as caught:
        function(*args, **kwargs)
    assert (caught.value.status, caught.value.code) == (status, code), caught.value.to_dict()
    return caught.value


def waiting(app, service, people, record, found):
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    assert run["status"] == "pending_approval"
    return run


# ------------------------------------------------------------------------ expiry

def test_a_waiting_run_says_when_it_expires_and_the_timer_expires_it():
    app, service, clock, wire, people, record, found = setup()
    run = waiting(app, service, people, record, found)
    assert DEFAULT_EXPIRY_HOURS == 168                       # seven days
    assert run["expires_at"] == "2026-12-28T12:00:00.000000Z"
    clock.now += 7 * 24 * HOUR - 1
    assert service.tick()["expired"] == 0
    assert service.run_view(service.run_record(run["id"]))["status"] == "pending_approval"
    clock.now += 1
    assert service.tick()["expired"] == 1 and service.tick()["expired"] == 0
    done = service.run_view(service.run_record(run["id"]))
    assert done["status"] == "expired" and done["finished"] is True
    assert done["expired_at"] == "2026-12-28T12:00:00.000000Z" and done["expires_at"] is None
    assert "Nobody approved this run within 7 days" in done["error"]
    assert [(step["step"], step["status"]) for step in done["steps"]] == [
        ("note", "succeeded"), ("suspend", "skipped")]
    assert wire.requests == []                                # nothing was ever sent
    assert audit_actions(app)[-1] == ("playbook_run.expire", "success")
    event = app.audit_log[-1]
    assert event["actor"].kind == "system" if hasattr(event["actor"], "kind") else True
    assert event["detail"]["status"] == "expired"
    assert event["detail"]["approval_expiry_hours"] == 168


def test_an_expired_run_cannot_be_approved_rejected_or_cancelled():
    app, service, clock, wire, people, record, found = setup()
    run = waiting(app, service, people, record, found)
    clock.now += 8 * 24 * HOUR
    service.tick()
    error = refused("not_pending_approval", 409, service.approve, caller(app, people["dana"]),
                    run["id"])
    assert "its status is expired" in error.message
    refused("not_pending_approval", 409, service.reject, caller(app, people["dana"]), run["id"])
    error = refused("run_finished", 409, service.cancel, caller(app, people["tomas"]), run["id"])
    assert "its status is expired" in error.message
    assert wire.requests == []


def test_approving_after_the_limit_expires_the_run_even_before_the_timer_runs():
    app, service, clock, wire, people, record, found = setup()
    run = waiting(app, service, people, record, found)
    clock.now += 7 * 24 * HOUR + 5                            # the timer has not run yet
    error = refused("run_expired", 409, service.approve, caller(app, people["dana"]), run["id"])
    assert "expired" in error.message and wire.requests == []
    assert service.run_view(service.run_record(run["id"]))["status"] == "expired"
    assert ("playbook_run.expire", "success") in audit_actions(app)


def test_the_expiry_is_a_playbook_setting_from_one_hour_to_thirty_days():
    app, service, clock, wire, people, record, found = setup()
    dana = caller(app, people["dana"])
    assert service.settings()["approval_expiry_hours"] == 168
    changed = service.configure(dana, {"approval_expiry_hours": 2})
    assert changed["approval_expiry_hours"] == 2 and changed["enabled"] is True
    assert app.audit_log[-1]["detail"] == {"approval_expiry_hours": 2}
    for wrong in (0, 721, 1.5, "24", True, None):
        error = refused("invalid_request", 400, service.configure, dana,
                        {"approval_expiry_hours": wrong})
        assert "from 1 to 720" in error.message
    # The off switch keeps the expiry, and the expiry keeps the off switch.
    assert service.set_enabled(dana, False, "maintenance")["approval_expiry_hours"] == 2
    assert service.configure(dana, {"approval_expiry_hours": 720})["enabled"] is False
    service.set_enabled(dana, True)
    service.configure(dana, {"approval_expiry_hours": 2})
    run = waiting(app, service, people, record, found)
    assert run["expires_at"] == "2026-12-21T14:00:00.000000Z"
    clock.now += 2 * HOUR
    assert service.tick()["expired"] == 1
    assert "within 2 hours" in service.run_view(service.run_record(run["id"]))["error"]
    error = refused("invalid_request", 400, service.configure, dana, {"expiry": 3})
    assert "expiry is not a playbook setting" in error.message
    assert "enabled, reason, approval_expiry_hours" in error.message
    refused("invalid_request", 400, service.configure, dana, {"reason": "why"})
    refused("invalid_request", 400, service.configure, dana, {})


def test_expired_runs_are_listed_as_expired_and_not_as_cancelled():
    app, service, clock, wire, people, record, found = setup()
    old = waiting(app, service, people, record, found)
    clock.now += 8 * 24 * HOUR
    service.tick()
    stopped = waiting(app, service, people, record, alert(app))
    service.cancel(caller(app, people["tomas"]), stopped["id"], "not needed")
    router = Router()
    routes.register(router)
    listed = call(app, router, "GET", "/v1/playbook-runs?status=expired").json_body()
    assert [run["id"] for run in listed["items"]] == [old["id"]] and listed["total"] == 1
    assert listed["items"][0]["status"] == "expired"
    listed = call(app, router, "GET", "/v1/playbook-runs?status=cancelled").json_body()
    assert [run["id"] for run in listed["items"]] == [stopped["id"]]
    wrong = call(app, router, "GET", "/v1/playbook-runs?status=timed_out")
    assert wrong.status == 400 and "expired" in wrong.json_body()["error"]["message"]


# ------------------------------------------------------- more than one approver

def test_a_playbook_can_require_approval_from_two_different_people():
    app, service, clock, wire, people, record, found = setup(approvals_required=2)
    assert service.view(record)["approvals_required"] == 2
    run = waiting(app, service, people, record, found)
    assert (run["approvals_required"], run["approvals_remaining"], run["approvals"]) == (2, 2, [])
    first = service.approve(caller(app, people["dana"]), run["id"], "looks right")
    assert first["status"] == "pending_approval" and first["approvals_remaining"] == 1
    assert first["approvals"] == [{"by": "dana", "at": "2026-12-21T12:00:00.000000Z",
                                   "comment": "looks right"}]
    assert wire.requests == []                                # one approval sends nothing
    error = refused("forbidden", 403, service.approve, caller(app, people["dana"]), run["id"])
    assert error.details["reason"] == "already_approved" and "2 approvals" in error.message
    refused("forbidden", 403, service.approve, caller(app, people["tomas"]), run["id"])
    done = service.approve(caller(app, people["erin"]), run["id"])
    assert done["status"] == "succeeded" and done["approvals_remaining"] == 0
    assert done["approved_by"] == "dana, erin"
    assert [entry["by"] for entry in done["approvals"]] == ["dana", "erin"]
    assert len(wire.requests) == 1
    approvals = [event for event in app.audit_log if event["action"] == "playbook_run.approve"]
    assert [(event["outcome"], event["detail"].get("approvals")) for event in approvals] == [
        ("success", 1), ("denied", None), ("denied", None), ("success", 2)]


def test_a_second_approval_through_a_key_of_the_first_approver_does_not_count():
    app, service, clock, wire, people, record, found = setup(approvals_required=2)
    run = waiting(app, service, people, record, found)
    service.approve(caller(app, people["dana"]), run["id"])
    _secret, key = app.auth.keys.create(people["dana"].user_id, "dana's automation")
    from trailgrep.auth import Principal
    through_key = Principal("api_key", user_id=people["dana"].user_id, username="dana",
                            key_id=key.id)
    error = refused("forbidden", 403, service.approve, caller(app, through_key), run["id"])
    assert error.details["reason"] == "already_approved"
    assert service.run_view(service.run_record(run["id"]))["approvals_remaining"] == 1


def test_a_partly_approved_run_can_still_be_rejected_or_expire():
    app, service, clock, wire, people, record, found = setup(approvals_required=3)
    run = waiting(app, service, people, record, found)
    service.approve(caller(app, people["dana"]), run["id"])
    gone = service.reject(caller(app, people["erin"]), run["id"], "not this user")
    assert gone["status"] == "rejected" and wire.requests == []
    other = waiting(app, service, people, record, alert(app))
    service.approve(caller(app, people["dana"]), other["id"])
    clock.now += 7 * 24 * HOUR                                # an approval does not reset the wait
    assert service.tick()["expired"] == 1
    assert service.run_view(service.run_record(other["id"]))["status"] == "expired"


def test_the_number_of_approvals_is_checked_when_the_playbook_is_saved():
    assert model.clean(playbook(note_step()))["approvals_required"] == 1
    for wrong in (0, 6, "2", True, 1.5):
        with pytest.raises(Exception) as caught:
            model.clean(playbook(note_step(), approvals_required=wrong))
        assert "from 1 to 5" in str(caught.value)


# ------------------------------------------------------------------- over the API

def test_settings_and_unknown_fields_over_the_api():
    app, service, clock, wire, people, record, found = setup()
    router = Router()
    routes.register(router)
    shown = call(app, router, "GET", "/v1/playbooks/settings").json_body()
    assert shown["approval_expiry_hours"] == 168 and shown["enabled"] is True
    put = call(app, router, "PUT", "/v1/playbooks/settings", {"approval_expiry_hours": 24})
    assert put.status == 200 and put.json_body()["approval_expiry_hours"] == 24
    wrong = call(app, router, "PUT", "/v1/playbooks/settings", {"expires": 24})
    assert wrong.status == 400 and wrong.json_body()["error"]["field"] == "expires"
    # Unknown query parameters and body fields are named, never ignored.
    for method, url, body, field in (
            ("GET", "/v1/playbooks?triger=alert", None, "triger"),
            ("GET", "/v1/playbooks?trigger=sometimes", None, "trigger"),
            ("GET", "/v1/playbook-runs?playbook=%s" % record.id, None, "playbook"),
            ("GET", "/v1/playbooks/%s/runs?playbook_id=x" % record.id, None, "playbook_id"),
            ("GET", "/v1/playbooks/%s?expand=runs" % record.id, None, "expand"),
            ("POST", "/v1/playbooks/%s/run" % record.id, {"alert": found.id}, "alert"),
            ("POST", "/v1/playbooks/%s/run?dry_run=true" % record.id, {}, "dry_run"),
            ("POST", "/v1/playbooks/%s/dry-run" % record.id, {"range": "-1d"}, "range")):
        answer = call(app, router, method, url, body)
        assert answer.status == 400, (url, answer.json_body())
        error = answer.json_body()["error"]
        assert error["field"] == field and field in error["message"], error
    run = waiting(app, service, people, record, found)
    wrong = call(app, router, "POST", "/v1/playbook-runs/%s/approve" % run["id"],
                 {"note": "ok"}, principal=people["dana"])
    assert wrong.status == 400 and "it accepts: comment" in wrong.json_body()["error"]["message"]
    wrong = call(app, router, "POST", "/v1/playbook-runs/%s/reject" % run["id"],
                 {"comment": "no"}, principal=people["dana"])
    assert wrong.status == 400 and wrong.json_body()["error"]["accepted"] == ["reason"]
    assert service.run_view(service.run_record(run["id"]))["status"] == "pending_approval"
