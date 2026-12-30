"""A step that was on its way when its worker stopped is never shown as skipped.

What a user would lose otherwise: a worker stops while a webhook that isolates a host is
on its way. The action is safe to repeat, so the run is normally taken over and the step
sent again. But the person on call has switched response actions off in the meantime, or
the playbook was saved while the step was being sent. The run then may not go on. It
used to be cancelled with that step marked `skipped`: a record that says the step was
never started, of a request that left the server. Nobody is told to check the target.

What the docs promise (docs/site/respond/index.md, "Interrupted steps"): the step is
tried again only when the action is safe to repeat and the run may still go on.
Otherwise the run fails and says that the outcome is unknown.

Two workers here are two apps on one data directory. Nothing is timed: the clock is
moved by hand.
"""

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.respond.service import RespondService

from respond_helpers import (HOOK_TOKEN, Clock, Wire, alert, audit_actions, caller, note_step,
                             okta_step, person, playbook)

TOLD = "The receiver was told about {{ alert.group.user }}"


class Stopped(BaseException):
    """The worker process ends here."""


def hook_step():
    """A webhook whose receiver honors the idempotency key: safe to repeat."""
    return {"id": "hook", "action": "webhook", "params": {
        "url": "https://soar.example.com/hooks/contain", "bearer_token": HOOK_TOKEN,
        "json": {"run": "{{ run.id }}", "user": "{{ alert.group.user }}"},
        "idempotent": True}}


def workers(tmp_path):
    clock = Clock()
    made = []
    for _ in range(2):
        app = FakeApp(tmp_path, now=clock)
        wire = Wire()
        service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
        app.services["respond"] = service
        made.append((app, service, wire))
    return clock, made


def waiting(app, service, step):
    """A run of `step` and a note after it, which waits for its one approval."""
    people = dict((name, person(app, name, role)) for name, role in (
        ("tomas", "analyst"), ("dana", "admin")))
    record = service.create(playbook(step, note_step(id="told", params={"note": TOLD})),
                            actor=people["dana"])
    found = alert(app)
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    assert run["status"] == "pending_approval"
    return people, record.id, found.id, run["id"]


def left_in_its_request(app, service, wire, people, run_id, before_it_stops=None):
    """The worker sends the first step and stops in that request."""
    def hook(request):
        if before_it_stops is not None:
            before_it_stops()
        raise Stopped()

    wire.hook = hook
    with pytest.raises(Stopped):
        service.approve(caller(app, people["dana"]), run_id)
    left = app.store.get("playbook_runs", run_id).body
    assert (left["status"], left["results"][0]["status"]) == ("running", "running")
    assert len(wire.requests) == 1


def shown(service, run_id):
    return service.run_view(service.run_record(run_id))


def notes_of(app, alert_id):
    return [note["text"] for note in app.store.get("alerts", alert_id).body.get("notes") or []]


def close(*apps):
    for app in reversed(apps):
        app.store.close()


@pytest.mark.parametrize("why, said", [
    ("switched-off", "response actions are switched off"),
    ("saved", "the playbook was changed or deleted after this run was requested")],
    ids=["switched-off", "saved"])
def test_a_step_that_was_sent_and_may_not_be_sent_again_fails_with_its_outcome_unknown(
        tmp_path, why, said):
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, record_id, alert_id, run_id = waiting(first_app, first, hook_step())
        if why == "saved":
            # Saved in the worker that is sending the step: its own run is not cancelled
            # by the save, it would see the change before its next step. Then it stops.
            left_in_its_request(
                first_app, first, wire1, people, run_id,
                lambda: first.update(record_id, {"description": "Saved meanwhile"},
                                     actor=people["dana"], partial=True))
        else:
            left_in_its_request(first_app, first, wire1, people, run_id)
            second.set_enabled(caller(second_app, people["dana"]), False,
                               "Looking into a bad rule")
        clock.now += 180
        counts = second.tick()
        run = shown(second, run_id)
        step = run["steps"][0]
        assert counts["recovered"] == 1 and wire2.requests == [], "not sent again"
        assert step["status"] == "failed", (
            "the first worker sent this step's request and stopped; the run now shows the "
            "step as %r with %r attempts and its request as sent: %r, and the run as %r: %r"
            % (step["status"], step["attempts"],
               [request.get("sent") for request in step["requests"]], run["status"],
               run["error"]))
        assert "outcome is unknown" in step["error"] and said in step["error"]
        assert run["status"] == "failed" and "outcome is unknown" in run["error"]
        assert [found["status"] for found in run["steps"]] == ["failed", "skipped"]
        assert notes_of(first_app, alert_id) == []
        assert audit_actions(second_app)[-2:] == [("playbook_run.recover", "success"),
                                                  ("playbook_run.finish", "failure")]
        taken = [event["detail"] for event in second_app.audit_log
                 if event["action"] == "playbook_run.recover"]
        assert taken[0]["interrupted_steps"] == 1
        # For good: nothing is picked up or sent later, with the switch back on either.
        second.set_enabled(caller(second_app, people["dana"]), True)
        clock.now += 600
        assert second.tick()["recovered"] == 0 and wire2.requests == []
        assert shown(second, run_id)["status"] == "failed"
    finally:
        close(first_app, second_app)


def test_a_restarted_server_does_the_same_with_its_own_interrupted_step():
    """One server, no second worker: it stops in the request, response actions are
    switched off, and it comes back with nothing in memory."""
    clock = Clock()
    app = FakeApp(now=clock)
    wire = Wire()
    service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
    app.services["respond"] = service
    people, _record_id, alert_id, run_id = waiting(app, service, hook_step())
    left_in_its_request(app, service, wire, people, run_id)
    wire2 = Wire()
    again = RespondService(app, transport=wire2, sleep=wire2.sleeps.append)
    app.services["respond"] = again
    again.set_enabled(caller(app, people["dana"]), False, "Looking into a bad rule")
    clock.now += 180
    assert again.tick()["recovered"] == 1 and wire2.requests == []
    run = shown(again, run_id)
    assert (run["status"], run["steps"][0]["status"]) == ("failed", "failed"), (
        "a step whose request was sent is shown as %r in a run that is %r"
        % (run["steps"][0]["status"], run["status"]))
    assert "response actions are switched off" in run["steps"][0]["error"]
    assert notes_of(app, alert_id) == []


# -- what stays as it was --------------------------------------------------------------------


def test_the_switch_is_asked_when_the_run_is_taken_over_not_before(tmp_path):
    """Switched off and on again while the run lay there: the step is sent again."""
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, _record_id, alert_id, run_id = waiting(first_app, first, hook_step())
        left_in_its_request(first_app, first, wire1, people, run_id)
        second.set_enabled(caller(second_app, people["dana"]), False, "Looking into a rule")
        second.set_enabled(caller(second_app, people["dana"]), True)
        clock.now += 180
        assert second.tick()["recovered"] == 1 and len(wire2.requests) == 1
        run = shown(second, run_id)
        assert [found["status"] for found in run["steps"]] == ["succeeded", "succeeded"]
        assert run["status"] == "succeeded" and len(notes_of(first_app, alert_id)) == 1
    finally:
        close(first_app, second_app)


def test_a_run_of_which_nothing_was_on_its_way_is_cancelled_and_its_steps_are_skipped(
        tmp_path):
    """Approved, and the worker stopped before it started the step. Nothing was sent, so
    `skipped` is what happened."""
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, _record_id, alert_id, run_id = waiting(first_app, first, hook_step())
        real = first.engine.advance
        first.engine.advance = lambda ident, principal: first_app.store.get(
            "playbook_runs", ident)
        first.approve(caller(first_app, people["dana"]), run_id)
        first.engine.advance = real
        assert first_app.store.get("playbook_runs", run_id).body["status"] == "approved"
        second.set_enabled(caller(second_app, people["dana"]), False, "Looking into a rule")
        clock.now += 180
        assert second.tick()["recovered"] == 1
        run = shown(second, run_id)
        assert run["status"] == "cancelled" and "switched off" in run["error"]
        assert [found["status"] for found in run["steps"]] == ["skipped", "skipped"]
        assert wire1.requests == [] and wire2.requests == []
        assert notes_of(first_app, alert_id) == []
    finally:
        close(first_app, second_app)


def test_a_step_that_is_not_safe_to_repeat_says_so_whatever_else_is_in_the_way(tmp_path):
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, _record_id, _alert_id, run_id = waiting(first_app, first, okta_step())
        left_in_its_request(first_app, first, wire1, people, run_id)
        second.set_enabled(caller(second_app, people["dana"]), False, "Looking into a rule")
        clock.now += 180
        assert second.tick()["recovered"] == 1 and wire2.requests == []
        run = shown(second, run_id)
        assert run["status"] == "failed" and run["steps"][0]["status"] == "failed"
        assert "the action is not idempotent" in run["steps"][0]["error"]
    finally:
        close(first_app, second_app)
