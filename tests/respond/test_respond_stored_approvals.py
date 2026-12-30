"""A run that is stored with fewer approvals than its version of the playbook asks for.

An earlier release read the playbook twice when a run was requested. A run requested
while its playbook was being saved could be recorded with the version and the steps of
the saved playbook and with the number of approvals, or the "enabled", of the one before
(test_respond_run_during_save.py is about the request itself). Such a run can be in the
store when the server is upgraded: waiting for approval, or approved and not carried on
because the server stopped at that moment.

What holds for such a run:

- It needs the approvals its version of the playbook asks for. It is shown with that
  number, an approval that is not the last one leaves it waiting, and the first
  approval puts the number in its record right.
- If it was approved by too few people and not carried on, it is not carried on: it
  waits again, and the approval it has still counts.
- If its version of the playbook is disabled it is cancelled, when someone approves it
  or when the server carries it on.

A run that the earlier release already carried out is not changed: what it sent is sent.

The runs here are written the way the earlier release could leave them, by changing a
stored run. Nothing is timed.
"""

import pytest

from trailgrep.api.http import ApiError
from trailgrep.respond.runs import who
from trailgrep.store.records import timestamp

from respond_helpers import NOW, alert, caller, make, note_step, okta_step, person, playbook

SUSPEND = "POST https://example.okta.com/api/v1/users/alice%40example.com/lifecycle/suspend"


def waiting(asked=2, recorded=1):
    """A waiting run of the stored version of its playbook, which asks for `asked`
    approvals; the run says `recorded`."""
    app, service, clock, wire = make()
    people = dict((name, person(app, name, role)) for name, role in (
        ("tomas", "analyst"), ("dana", "admin"), ("erin", "admin"), ("femi", "admin")))
    record = service.create(playbook(note_step(), okta_step(), approvals_required=asked),
                            actor=people["dana"])
    found = alert(app)
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    assert run["status"] == "pending_approval" and run["approvals_required"] == asked
    assert run["playbook_version"] == service.get(record.id).version
    app.store.mutate("playbook_runs", run["id"],
                     lambda body: body.update({"approvals_required": recorded}))
    return app, service, clock, wire, people, record, run["id"]


def approved_by_one(app, run_id, approver):
    """The same run after one person approved it under the earlier release, which took
    the run's own number: approved, and the server stopped before the step started."""
    moment = timestamp(NOW)
    name = who(approver)

    def leave(body):
        body.update({"status": "approved", "approved_by": name["name"], "approver": name,
                     "approved_at": moment, "touched_at": moment,
                     "approvals": [{"by": name["name"], "at": moment, "comment": None,
                                    "approver": name}]})
        for step in body["results"]:
            if step["status"] == "awaiting_approval":
                step["status"] = "pending"

    app.store.mutate("playbook_runs", run_id, leave)


def shown(service, run_id):
    return service.run_view(service.run_record(run_id))


def stored(app, run_id):
    return app.store.get("playbook_runs", run_id).body


def test_a_waiting_run_needs_the_approvals_its_version_of_the_playbook_asks_for():
    app, service, _clock, wire, people, record, run_id = waiting(asked=2, recorded=1)
    # It is shown with what it is held to, alone and in a list.
    before = shown(service, run_id)
    assert (before["approvals_required"], before["approvals_remaining"]) == (2, 2)
    listed = service.runs(status="pending_approval")["items"]
    assert [(item["id"], item["approvals_required"]) for item in listed] == [(run_id, 2)]

    after = service.approve(caller(app, people["erin"]), run_id, "looks right")
    assert after["status"] == "pending_approval" and wire.requests == [], (
        "version %d of the playbook asks for 2 approvals; the run said 1 and was carried "
        "on with the approval of %r alone: %r"
        % (service.get(record.id).version, after.get("approved_by"), wire.urls()))
    assert (after["approvals_required"], after["approvals_remaining"]) == (2, 1)
    assert stored(app, run_id)["approvals_required"] == 2, "the record is put right"

    with pytest.raises(ApiError) as twice:
        service.approve(caller(app, people["erin"]), run_id)
    assert twice.value.status == 403 and wire.requests == []

    done = service.approve(caller(app, people["femi"]), run_id)
    assert done["status"] == "succeeded" and wire.urls() == [SUSPEND]
    assert done["approved_by"] == "erin, femi"


def test_a_run_approved_by_too_few_and_not_carried_on_waits_again():
    app, service, clock, wire, people, _record, run_id = waiting(asked=2, recorded=1)
    approved_by_one(app, run_id, people["erin"])
    clock.now += 600                       # the server is back and its timer comes round
    assert service.tick()["recovered"] == 1
    now = shown(service, run_id)
    assert now["status"] == "pending_approval" and wire.requests == [], (
        "a run of a playbook version that asks for 2 approvals was carried on with one: "
        "status %r, sent %r" % (now["status"], wire.urls()))
    assert (now["approvals_required"], now["approvals_remaining"]) == (2, 1)
    body = stored(app, run_id)
    assert body["approvals_required"] == 2 and "approved_by" not in body
    assert [step["status"] for step in body["results"]] == ["succeeded", "awaiting_approval"]
    assert service.tick()["recovered"] == 0 and wire.requests == []

    # The approval it has still counts, and its giver is not asked twice.
    with pytest.raises(ApiError) as twice:
        service.approve(caller(app, people["erin"]), run_id)
    assert twice.value.status == 403
    done = service.approve(caller(app, people["femi"]), run_id)
    assert done["status"] == "succeeded" and wire.urls() == [SUSPEND]


def test_carrying_such_a_run_on_directly_does_not_send_its_step_either():
    """The other way to the step: not the timer, whoever calls `advance`."""
    app, service, _clock, wire, people, _record, run_id = waiting(asked=3, recorded=1)
    approved_by_one(app, run_id, people["erin"])
    record = service.engine.advance(run_id, people["erin"])
    assert record.body["status"] == "pending_approval" and wire.requests == []
    assert record.body["approvals_required"] == 3
    assert shown(service, run_id)["approvals_remaining"] == 2


def of_a_disabled_version(approved=False):
    """A run that names the stored version of its playbook, and that version is
    disabled: the earlier release recorded it while the playbook was being disabled."""
    app, service, clock, wire = make()
    people = dict((name, person(app, name, role)) for name, role in (
        ("tomas", "analyst"), ("dana", "admin"), ("erin", "admin")))
    record = service.create(playbook(note_step(), okta_step()), actor=people["dana"])
    found = alert(app)
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    saved = service.update(record.id, {"enabled": False}, actor=people["dana"], partial=True)
    assert shown(service, run["id"])["status"] == "cancelled"

    def leave(body):
        for key in ("finished_at", "error"):
            body.pop(key, None)
        body.update({"status": "pending_approval", "playbook_version": saved.version})
        body["results"][1]["status"] = "awaiting_approval"

    app.store.mutate("playbook_runs", run["id"], leave)
    if approved:
        approved_by_one(app, run["id"], people["erin"])
    return app, service, clock, wire, people, run["id"]


def test_a_waiting_run_of_a_disabled_version_is_cancelled_when_someone_approves_it():
    app, service, _clock, wire, people, run_id = of_a_disabled_version()
    with pytest.raises(ApiError) as refused:
        service.approve(caller(app, people["erin"]), run_id)
    assert refused.value.status == 409 and refused.value.code == "playbook_disabled", (
        "a run of a disabled version of the playbook was approved: %r" % wire.urls())
    now = shown(service, run_id)
    assert now["status"] == "cancelled" and "disabled" in now["error"]
    assert wire.requests == []


def test_an_approved_run_of_a_disabled_version_is_not_carried_on():
    app, service, clock, wire, _people, run_id = of_a_disabled_version(approved=True)
    clock.now += 600
    assert service.tick()["recovered"] == 1
    now = shown(service, run_id)
    assert now["status"] == "cancelled" and "disabled" in now["error"], (
        "a run of a disabled version of the playbook was carried on: status %r, sent %r"
        % (now["status"], wire.urls()))
    assert wire.requests == []


def test_a_run_that_says_what_its_version_asks_for_is_as_it_was():
    """The control: nothing changes for a run whose record is whole."""
    app, service, _clock, wire, people, _record, run_id = waiting(asked=2, recorded=2)
    assert shown(service, run_id)["approvals_remaining"] == 2
    assert service.approve(caller(app, people["erin"]), run_id)["status"] == "pending_approval"
    done = service.approve(caller(app, people["femi"]), run_id)
    assert done["status"] == "succeeded" and wire.urls() == [SUSPEND]


def test_a_run_that_says_more_than_its_version_asks_for_keeps_its_own_number():
    """The control the other way: the number is never lowered. (During the save that
    such a run was recorded in, the number was lowered from 2 to 1.)"""
    app, service, _clock, wire, people, _record, run_id = waiting(asked=1, recorded=2)
    assert shown(service, run_id)["approvals_required"] == 2
    after = service.approve(caller(app, people["erin"]), run_id)
    assert after["status"] == "pending_approval" and wire.requests == []
    done = service.approve(caller(app, people["femi"]), run_id)
    assert done["status"] == "succeeded" and wire.urls() == [SUSPEND]
