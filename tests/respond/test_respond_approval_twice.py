"""One person cannot give two of the approvals a run needs by sending them together.

`approvals_required` is "how many different people must approve a run"
(docs/site/respond/api.md), and the threat model counts on it for "one person disables
an account alone". `approve` looks at who has approved before it does anything, and
writes the approval afterwards. Two requests of one person that arrive together both
pass that look, so who has approved is asked again inside the write.

Every test here answers the second request from start to finish between the look of the
first and its write. Nothing is timed.
"""

import json

import pytest

from trailgrep.api.http import ApiError
from trailgrep.api.router import Router
from trailgrep.api.routes import playbooks as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.respond.service import RespondService
from respond_helpers import (Clock, Wire, alert, audit_actions, caller, make, note_step,
                             okta_step, person, playbook)

SUSPEND = "POST https://example.okta.com/api/v1/users/alice%40example.com/lifecycle/suspend"


def waiting_run(approvals_required, made=None):
    app, service, clock, wire = made or make()
    people = dict((name, person(app, name, role)) for name, role in (
        ("tomas", "analyst"), ("dana", "admin"), ("erin", "admin"), ("femi", "admin")))
    record = service.create(playbook(note_step(), okta_step(),
                                     approvals_required=approvals_required),
                            actor=people["dana"])
    run = service.run(caller(app, people["tomas"]), record.id, alert(app).id)
    assert run["status"] == "pending_approval"
    assert run["approvals_remaining"] == approvals_required
    assert wire.requests == []
    return app, service, wire, people, run


def in_the_gap(service, second):
    """Answer `second()` after `service.approve` has looked at who approved and before
    it writes. Returns the list its outcome is put in."""
    real = service._approver_problem
    outcome = []

    def looked_then_the_other_request(request, principal, run):
        problem = real(request, principal, run)
        if not outcome:
            outcome.append(None)                 # the other request meets no gap itself
            try:
                outcome[0] = second()
            except ApiError as err:
                outcome[0] = err
        return problem

    service._approver_problem = looked_then_the_other_request
    return outcome


def attempt(function, *args):
    try:
        return function(*args)
    except ApiError as err:
        return err


def names(service, run):
    now = service.run_view(service.run_record(run["id"]))
    return now, [entry["by"] for entry in now["approvals"]]


def refused_as_already_approved(answer):
    return isinstance(answer, ApiError) and answer.status == 403 \
        and answer.details.get("reason") == "already_approved"


def test_the_same_person_twice_at_once_is_counted_once():
    app, service, wire, people, run = waiting_run(2)
    dana = people["dana"]
    other = in_the_gap(service, lambda: service.approve(caller(app, dana), run["id"],
                                                        "second click"))
    first = attempt(service.approve, caller(app, dana), run["id"], "first click")

    # The request in the gap was written first: it is the one approval of two.
    assert not isinstance(other[0], ApiError) and other[0]["status"] == "pending_approval"
    assert other[0]["approvals_remaining"] == 1
    now, given = names(service, run)
    assert refused_as_already_approved(first), first
    assert "needs 2 approvals from different people" in first.message
    assert now["status"] == "pending_approval" and given == ["dana"], (
        "one person approved twice at the same moment: status %r, approvals %r, "
        "approved_by %r, sent %r" % (now["status"], given, now.get("approved_by"), wire.urls()))
    assert now["approvals_remaining"] == 1 and now.get("approved_by") is None
    assert wire.requests == []                      # the high-risk step was not sent
    # The approval that was not counted is in the audit trail as a refusal.
    approvals = [event for event in app.audit_log if event["action"] == "playbook_run.approve"]
    assert [event["outcome"] for event in approvals] == ["success", "denied"]
    assert approvals[1]["detail"]["reason"] == "already_approved"
    # A second person still completes it, and the step is then sent once.
    done = service.approve(caller(app, people["erin"]), run["id"])
    assert done["status"] == "succeeded" and done["approved_by"] == "dana, erin"
    assert wire.urls() == [SUSPEND]


def test_the_same_two_requests_one_after_the_other():
    """The control: without the gap the second approval was always refused."""
    app, service, wire, people, run = waiting_run(2)
    dana = people["dana"]
    first = service.approve(caller(app, dana), run["id"], "first click")
    assert first["status"] == "pending_approval" and first["approvals_remaining"] == 1
    assert refused_as_already_approved(attempt(service.approve, caller(app, dana), run["id"]))
    assert names(service, run)[1] == ["dana"] and wire.requests == []


def test_a_session_and_an_api_key_of_one_person_at_once_are_one_approval():
    app, service, wire, people, run = waiting_run(2)
    dana = people["dana"]
    _secret, made = app.auth.keys.create(dana.user_id, "automation")
    key = Principal("api_key", user_id=dana.user_id, username="dana", key_id=made.id)
    other = in_the_gap(service, lambda: service.approve(caller(app, key), run["id"]))
    first = attempt(service.approve, caller(app, dana), run["id"])

    assert not isinstance(other[0], ApiError), other[0]
    now, given = names(service, run)
    assert refused_as_already_approved(first), first
    assert now["status"] == "pending_approval" and len(given) == 1 and wire.requests == []


def test_three_approvals_are_not_completed_by_a_person_who_gave_one():
    app, service, wire, people, run = waiting_run(3)
    dana, erin = people["dana"], people["erin"]
    assert service.approve(caller(app, dana), run["id"])["approvals_remaining"] == 2
    # Erin sends hers twice at once: with Dana's that would make three of three.
    other = in_the_gap(service, lambda: service.approve(caller(app, erin), run["id"]))
    again = attempt(service.approve, caller(app, erin), run["id"])
    assert not isinstance(other[0], ApiError) and other[0]["approvals_remaining"] == 1
    assert refused_as_already_approved(again), again
    now, given = names(service, run)
    assert now["status"] == "pending_approval" and given == ["dana", "erin"]
    assert now["approvals_remaining"] == 1 and wire.requests == []
    # The third person completes it.
    done = service.approve(caller(app, people["femi"]), run["id"])
    assert done["status"] == "succeeded" and done["approved_by"] == "dana, erin, femi"
    assert wire.urls() == [SUSPEND]


def test_two_different_people_at_once_are_two_approvals():
    app, service, wire, people, run = waiting_run(2)
    other = in_the_gap(service, lambda: service.approve(caller(app, people["erin"]),
                                                        run["id"]))
    first = service.approve(caller(app, people["dana"]), run["id"])
    assert other[0]["status"] == "pending_approval" and other[0]["approvals_remaining"] == 1
    assert first["status"] == "succeeded" and first["approved_by"] == "erin, dana"
    assert wire.urls() == [SUSPEND]                 # sent once, after both


def test_the_requester_is_still_refused_inside_the_write():
    """What the write asks again is the whole of what the run says about people."""
    app, service, wire, people, run = waiting_run(1)
    real = service._approver_problem
    service._approver_problem = lambda request, principal, body: None   # the look is skipped
    again = attempt(service.approve, caller(app, people["tomas"]), run["id"])
    service._approver_problem = real
    assert isinstance(again, ApiError) and again.status == 403
    assert again.details.get("reason") == "requester"
    assert names(service, run)[0]["status"] == "pending_approval" and wire.requests == []
    assert audit_actions(app)[-1] == ("playbook_run.approve", "denied")


def test_through_the_api_the_second_request_is_answered_403():
    app, service, wire, people, run = waiting_run(2)
    router = Router()
    routes.register(router)
    dana = people["dana"]
    url = "/v1/playbook-runs/%s/approve" % run["id"]
    other = []
    real = service._approver_problem

    def looked_then_the_other_request(request, principal, body):
        problem = real(request, principal, body)
        if not other:
            other.append(None)
            other[0] = call(app, router, "POST", url, {"comment": "second"}, principal=dana)
        return problem

    service._approver_problem = looked_then_the_other_request
    first = call(app, router, "POST", url, {"comment": "first"}, principal=dana)
    assert other[0].status == 200
    assert first.status == 403, first.body
    assert json.loads(first.body)["error"]["reason"] == "already_approved"
    now, given = names(service, run)
    assert now["status"] == "pending_approval" and given == ["dana"] and wire.requests == []


def test_two_server_processes_count_one_person_once(tmp_path):
    """Each process has its own store connection and its own service; the data
    directory is the one thing they share."""
    clock = Clock()
    first_app = FakeApp(tmp_path, now=clock)
    wire = Wire()
    first = RespondService(first_app, transport=wire, sleep=wire.sleeps.append)
    first_app.services["respond"] = first
    app, service, wire, people, run = waiting_run(2, (first_app, first, clock, wire))

    second_app = FakeApp(tmp_path, now=clock)
    wire2 = Wire()
    second = RespondService(second_app, transport=wire2, sleep=wire2.sleeps.append)
    second_app.services["respond"] = second
    dana = people["dana"]
    try:
        other = in_the_gap(first, lambda: second.approve(caller(second_app, dana), run["id"]))
        mine = attempt(first.approve, caller(first_app, dana), run["id"])
        assert not isinstance(other[0], ApiError), other[0]
        assert refused_as_already_approved(mine), mine
        now, given = names(first, run)
        assert now["status"] == "pending_approval" and given == ["dana"]
        assert wire.requests == [] and wire2.requests == []
    finally:
        second_app.store.close()
        first_app.store.close()


@pytest.mark.parametrize("required", [1, 2])
def test_an_approval_of_a_run_that_was_closed_in_the_gap_is_refused(required):
    """The step before: the state of the run is asked again in the write as well."""
    app, service, wire, people, run = waiting_run(required)
    other = in_the_gap(service, lambda: service.reject(caller(app, people["erin"]),
                                                       run["id"], "not needed"))
    mine = attempt(service.approve, caller(app, people["dana"]), run["id"])
    assert other[0]["status"] == "rejected"
    assert isinstance(mine, ApiError) and mine.code == "not_pending_approval"
    now, given = names(service, run)
    assert now["status"] == "rejected" and given == [] and wire.requests == []
