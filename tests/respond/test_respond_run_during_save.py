"""A run asked for while its playbook is being saved is a run of one version, whole.

What a user would lose otherwise: an administrator raises `approvals_required` of a
playbook from 1 to 2 (two people must agree before the account is suspended). A run that
is asked for at that moment must not be recorded as a run of the saved version that
still carries the number of approvals of the version before: one person would approve it
and the high-risk step would be sent. The same mix would let a run of a playbook that
was just disabled start and send its low-risk steps.

What the docs promise (docs/site/respond/): a playbook can ask for more than one
approver, and the run keeps waiting until that many different people have approved;
`approvals_required` of a run is copied from the playbook when the run was requested;
the approval is for the playbook as it was when the run was requested, and a playbook
that is changed while a run waits cancels the run; a disabled playbook cannot be run.

`RunsMixin.run` reads the playbook once (`store.reveal`), inside the transaction that
creates the run. Every test here lets a save happen at that read, or just before or
after the run is created. Nothing is timed.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from trailgrep.api.http import ApiError  # noqa: E402
from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.respond.service import RespondService  # noqa: E402
from trailgrep.store.records import timestamp  # noqa: E402
from respond_helpers import (NOW, Clock, Wire, alert, caller, make, note_step,  # noqa: E402
                             okta_step, person, playbook)

SUSPEND = "POST https://example.okta.com/api/v1/users/alice%40example.com/lifecycle/suspend"


def setup(**changes):
    app, service, clock, wire = make()
    people = dict((name, person(app, name, role)) for name, role in (
        ("tomas", "analyst"), ("dana", "admin"), ("erin", "admin"), ("femi", "admin")))
    record = service.create(playbook(note_step(), okta_step(), **changes),
                            actor=people["dana"])
    return app, service, wire, people, record


def save_at_the_read(app, service, playbook_id, changes, actor):
    """Let `service.update(changes)` happen while `run` is on its way: at the moment it
    reads the playbook with `store.reveal`, before that read is answered."""
    real = app.store.reveal
    saved = []

    def reveal(kind, ident, *args, **kwargs):
        if kind == "playbooks" and not saved:
            saved.append(None)
            saved[0] = service.update(playbook_id, changes, actor=actor, partial=True)
        return real(kind, ident, *args, **kwargs)

    app.store.reveal = reveal
    return saved


def test_a_run_of_the_saved_version_needs_the_approvals_the_saved_version_asks_for():
    """One approver sends the suspend of a playbook that, at the version the run is
    recorded for, asks for two."""
    app, service, wire, people, record = setup(approvals_required=1)
    alert_id = alert(app).id
    saved = save_at_the_read(app, service, record.id, {"approvals_required": 2},
                                   people["dana"])
    run = service.run(caller(app, people["tomas"]), record.id, alert_id)
    stored = service.get(record.id)
    assert saved and saved[0].version == stored.version
    assert stored.body["approvals_required"] == 2
    # The save did not cancel the run, and the run says it is a run of the saved version.
    assert run["status"] == "pending_approval"
    assert run["playbook_version"] == stored.version
    assert wire.requests == []

    after = service.approve(caller(app, people["erin"]), run["id"], "looks right")
    assert after["status"] == "pending_approval" and wire.requests == [], (
        "a run of version %d of the playbook, which asks for %d approvals, was approved by "
        "%r alone: approvals_required of the run is %r, its status is %r and this was sent: "
        "%r" % (stored.version, stored.body["approvals_required"], after.get("approved_by"),
                run["approvals_required"], after["status"], wire.urls()))


def test_the_same_save_before_the_run_is_asked_for():
    """The control: the save is complete before the request, and two people are needed."""
    app, service, wire, people, record = setup(approvals_required=1)
    alert_id = alert(app).id
    service.update(record.id, {"approvals_required": 2}, actor=people["dana"], partial=True)
    run = service.run(caller(app, people["tomas"]), record.id, alert_id)
    assert run["approvals_required"] == 2 and run["approvals_remaining"] == 2
    after = service.approve(caller(app, people["erin"]), run["id"])
    assert after["status"] == "pending_approval" and wire.requests == []
    done = service.approve(caller(app, people["femi"]), run["id"])
    assert done["status"] == "succeeded" and wire.urls() == [SUSPEND]


def test_the_same_save_after_the_run_is_asked_for():
    """The control: a save that lands after the request cancels the run of the version
    before, as the docs say."""
    app, service, wire, people, record = setup(approvals_required=1)
    run = service.run(caller(app, people["tomas"]), record.id, alert(app).id)
    assert run["status"] == "pending_approval"
    service.update(record.id, {"approvals_required": 2}, actor=people["dana"], partial=True)
    now = service.run_view(service.run_record(run["id"]))
    assert now["status"] == "cancelled" and wire.requests == []
    try:
        service.approve(caller(app, people["erin"]), run["id"])
    except ApiError as err:
        assert err.status == 409
    else:
        raise AssertionError("a cancelled run was approved")


def test_a_playbook_that_was_disabled_gets_no_run_of_the_disabled_version():
    """A run recorded for the version that is disabled starts and writes its note."""
    app, service, wire, people, record = setup()
    found = alert(app)
    saved = save_at_the_read(app, service, record.id, {"enabled": False},
                                   people["dana"])
    try:
        run = service.run(caller(app, people["tomas"]), record.id, found.id)
    except ApiError as err:
        assert err.status == 409 and err.code == "playbook_disabled"
        return
    stored = service.get(record.id)
    notes = app.store.get("alerts", found.id).body.get("notes") or []
    assert saved and stored.body["enabled"] is False
    assert not (run["playbook_version"] == stored.version and notes), (
        "version %d of the playbook is disabled, and a run of version %d was started: "
        "status %r, %d note(s) written to the alert"
        % (stored.version, run["playbook_version"], run["status"], len(notes)))


def test_the_saved_limit_of_runs_per_hour_is_the_one_a_run_of_the_saved_version_is_held_to():
    """The third thing a run takes from its playbook: how often it may run."""
    app, service, wire, people, record = setup()
    service.run(caller(app, people["tomas"]), record.id, alert(app).id)   # one this hour
    saved = save_at_the_read(app, service, record.id, {"max_runs_per_hour": 1},
                             people["dana"])
    try:
        run = service.run(caller(app, people["tomas"]), record.id, alert(app).id)
    except ApiError as err:
        assert saved and err.status == 429 and err.code == "rate_limited"
        return
    stored = service.get(record.id)
    assert run["playbook_version"] != stored.version, (
        "version %d of the playbook may run once an hour and had run once; a second run "
        "of that version was started (status %r)" % (stored.version, run["status"]))


def test_a_run_the_timer_starts_during_a_save_is_whole_too():
    """The other way into `run`: the timer, for an alert. The save arrives when the
    timer has read the playbook and is asking for the run. Whatever the timer then
    starts, it is never a run of the saved version with the approvals of the version
    before."""
    app, service, clock, wire = make()
    dana, erin = person(app, "dana", "admin"), person(app, "erin", "admin")
    record = service.create(playbook(note_step(), okta_step(), trigger="alert",
                                     match={"severity": ["high"]}), actor=dana)
    found = alert(app, time=timestamp(NOW + 60))
    clock.now = NOW + 120
    real = service._alert
    saved = []

    def alert_then_the_save(*args, **kwargs):
        if not saved:
            saved.append(service.update(record.id, {"approvals_required": 2}, actor=dana,
                                        partial=True))
        return real(*args, **kwargs)

    service._alert = alert_then_the_save
    service.tick(clock.now)
    service._alert = real
    stored = service.get(record.id)
    assert saved and stored.version == 2 and stored.body["approvals_required"] == 2
    for run in service.runs(alert_id=found.id)["items"]:
        if run["playbook_version"] != stored.version or run["status"] != "pending_approval":
            continue
        after = service.approve(caller(app, erin), run["id"])
        assert after["status"] == "pending_approval" and wire.requests == [], (
            "the timer started a run of version %d, which asks for 2 approvals; one "
            "person approved it and this was sent: %r" % (stored.version, wire.urls()))
    assert wire.requests == []


def test_a_save_by_another_process_while_the_run_is_asked_for(tmp_path):
    """Two server processes on one data directory: each has its own store connection
    and its own service. The save is made by the second while the first is between
    taking the request and creating the run."""
    clock = Clock()
    apps = [FakeApp(tmp_path, now=clock) for _ in range(2)]
    services = []
    for app in apps:
        wire = Wire()
        services.append(RespondService(app, transport=wire, sleep=wire.sleeps.append))
        app.services["respond"] = services[-1]
        app.wire = wire
    (first_app, second_app), (first, second) = apps, services
    try:
        people = dict((name, person(first_app, name, role)) for name, role in (
            ("tomas", "analyst"), ("dana", "admin"), ("erin", "admin"), ("femi", "admin")))
        record = first.create(playbook(note_step(), okta_step()), actor=people["dana"])
        alert_id = alert(first_app).id
        real = first._alert
        saved = []

        def alert_then_the_other_process(*args, **kwargs):
            if not saved:
                saved.append(second.update(record.id, {"approvals_required": 2},
                                           actor=people["dana"], partial=True))
            return real(*args, **kwargs)

        first._alert = alert_then_the_other_process
        run = first.run(caller(first_app, people["tomas"]), record.id, alert_id)
        first._alert = real
        stored = first.get(record.id)
        assert saved and stored.version == saved[0].version == 2
        if run["status"] != "cancelled":
            assert run["playbook_version"] == 2 and run["approvals_required"] == 2
            after = first.approve(caller(first_app, people["erin"]), run["id"])
            assert after["status"] == "pending_approval" and first_app.wire.requests == [], (
                "a run of version 2, which asks for 2 approvals, was approved by one "
                "person: sent %r" % first_app.wire.urls())
            done = first.approve(caller(first_app, people["femi"]), run["id"])
            assert done["status"] == "succeeded" and first_app.wire.urls() == [SUSPEND]
    finally:
        for app in reversed(apps):
            app.store.close()


def test_a_save_between_the_run_and_its_first_step_cancels_the_run():
    """One step later: the run exists, nothing of it has started. The save cancels it,
    its note is not written, and nobody can approve it."""
    app, service, wire, people, record = setup(approvals_required=1)
    found = alert(app)
    real = service.engine.advance
    saved = []

    def the_save_then_advance(*args, **kwargs):
        if not saved:
            saved.append(service.update(record.id, {"approvals_required": 2},
                                        actor=people["dana"], partial=True))
        return real(*args, **kwargs)

    service.engine.advance = the_save_then_advance
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    service.engine.advance = real
    assert saved and run["status"] == "cancelled" and run["playbook_version"] == 1
    assert not (app.store.get("alerts", found.id).body.get("notes") or [])
    try:
        service.approve(caller(app, people["erin"]), run["id"])
    except ApiError as err:
        assert err.status == 409
    else:
        raise AssertionError("a cancelled run was approved")
    assert wire.requests == []


def test_what_is_sent_is_of_the_version_whose_approvals_were_given():
    """The save changes the high-risk step and the number of approvers at once. The run
    is of the saved version in both: the step that is sent in the end is the saved
    one, and it is sent only after the two approvals the saved version asks for."""
    app, service, wire, people, record = setup(approvals_required=1)
    alert_id = alert(app).id
    changes = {"approvals_required": 2,
               "steps": [note_step(), okta_step(user="bob@example.com")]}
    saved = save_at_the_read(app, service, record.id, changes, people["dana"])
    run = service.run(caller(app, people["tomas"]), record.id, alert_id)
    stored = service.get(record.id)
    assert saved and stored.version == 2
    assert (run["playbook_version"], run["approvals_required"]) == (2, 2), (
        "a run of version %r that needs %r approval(s); version 2 asks for 2"
        % (run["playbook_version"], run["approvals_required"]))
    after = service.approve(caller(app, people["erin"]), run["id"])
    assert after["status"] == "pending_approval" and wire.requests == []
    done = service.approve(caller(app, people["femi"]), run["id"])
    assert done["status"] == "succeeded"
    assert wire.urls() == [SUSPEND.replace("alice", "bob")]
