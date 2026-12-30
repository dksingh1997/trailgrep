"""A run whose step failed is a failed run, whatever the server does next.

The result of a step and the end of its run were two writes. A server that stopped
between them left a run "in progress" with a failed step. The timer that picks up
such runs then looked for the next step that had not started, ran it, and closed the
run as succeeded: a containment that failed half way was reported as done.

Now the step's failure and the run's end are one write, and a run in progress that
holds a failed step (written by an earlier release) is closed there, with nothing
after it run.
"""

import pytest

from trailgrep.auth import Principal
from trailgrep.sinks.model import Response as Sent

from respond_helpers import (alert, audit_actions, caller, close_step, make, note_step,
                             okta_step, person, playbook, sessions_step)


class Stopped(BaseException):
    """The server process is gone: nothing after this line runs, no handler either."""


def setup(*steps):
    app, service, clock, wire = make()
    people = {"tomas": person(app, "tomas", "analyst"), "dana": person(app, "dana", "admin")}
    record = service.create(playbook(*steps), actor=people["dana"])
    found = alert(app)
    return app, service, clock, wire, people, record, found


def states(run):
    return [(step["step"], step["status"]) for step in run["steps"]]


def shown(service, run_id):
    return service.run_view(service.run_record(run_id))


def stop_after_a_failed_step_is_written(app):
    """The server stops right after the first write that records a failed step.
    Returns a function that brings the store back (the next server)."""
    real = app.store.mutate

    def mutate(kind, key, change, **options):
        record = real(kind, key, change, **options)
        if kind == "playbook_runs" and any(
                step.get("status") == "failed" for step in record.body.get("results") or []):
            raise Stopped()
        return record

    app.store.mutate = mutate

    def restart():
        app.store.mutate = real

    return restart


def test_a_server_that_stops_right_after_a_step_failed_leaves_a_failed_run():
    app, service, clock, wire, people, record, found = setup(sessions_step(), close_step())
    wire.on("/sessions", Sent(403, {}, b"forbidden"))
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    restart = stop_after_a_failed_step_is_written(app)
    with pytest.raises(Stopped):
        service.approve(caller(app, people["dana"]), run["id"])
    restart()

    stored = app.store.get("playbook_runs", run["id"]).body
    assert stored["status"] == "failed", "the step's failure and the run's end are one write"
    assert [step["status"] for step in stored["results"]] == ["failed", "skipped"]
    assert stored["finished_at"] and "Step sessions (okta.user.clear_sessions) failed" \
        in stored["error"]

    # The next server finds nothing to pick up, and the step after the failed one
    # is never run.
    clock.now += 600
    assert service.tick()["recovered"] == 0
    done = shown(service, run["id"])
    assert done["status"] == "failed"
    assert states(done) == [("sessions", "failed"), ("close", "skipped")]
    assert len(wire.requests) == 1
    assert app.store.get("alerts", found.id).body["status"] == "open"


def left_by_an_earlier_release(*steps):
    """A run as the release before could leave it: still in progress, its first step
    failed, the steps after it not started."""
    app, service, clock, wire, people, record, found = setup(*steps)
    run = service.run(caller(app, people["tomas"]), record.id, found.id)

    def leave(body):
        body.update({"status": "running", "approved_by": "dana"})
        body["results"][0].update({"status": "failed", "attempts": 1,
                                   "error": "Okta answered 403.",
                                   "finished_at": body["requested_at"]})

    app.store.mutate("playbook_runs", run["id"], leave)
    return app, service, clock, wire, run, found


def test_a_run_left_in_progress_with_a_failed_step_is_closed_at_that_step():
    app, service, clock, wire, run, found = left_by_an_earlier_release(
        sessions_step(), note_step(), close_step())
    clock.now += 600
    assert service.tick()["recovered"] == 1
    done = shown(service, run["id"])
    assert done["status"] == "failed"
    assert states(done) == [("sessions", "failed"), ("note", "skipped"), ("close", "skipped")]
    assert done["error"] == ("Step sessions (okta.user.clear_sessions) failed: "
                             "Okta answered 403.")
    assert wire.requests == []
    body = app.store.get("alerts", found.id).body
    assert body["status"] == "open" and body["notes"] == []
    assert audit_actions(app)[-2:] == [("playbook_run.recover", "success"),
                                       ("playbook_run.finish", "failure")]
    assert service.tick()["recovered"] == 0


def test_advancing_such_a_run_does_not_run_the_step_after_the_failed_one():
    app, service, _clock, wire, run, found = left_by_an_earlier_release(
        sessions_step(), close_step())
    record = service.engine.advance(run["id"], Principal.system())
    assert record.body["status"] == "failed"
    assert [step["status"] for step in record.body["results"]] == ["failed", "skipped"]
    assert wire.requests == []
    assert app.store.get("alerts", found.id).body["status"] == "open"


def test_a_stop_while_an_interrupted_step_is_written_off_leaves_a_failed_run():
    """Recovery writes a step off whose outcome is unknown. That write and the end of
    the run are one write too."""
    app, service, clock, wire, people, record, found = setup(okta_step(), close_step())
    run = service.run(caller(app, people["tomas"]), record.id, found.id)

    def crash(body):
        body.update({"status": "running", "approved_by": "dana"})
        body["results"][0].update({"status": "running", "attempts": 1})

    app.store.mutate("playbook_runs", run["id"], crash)
    clock.now += 600
    restart = stop_after_a_failed_step_is_written(app)
    with pytest.raises(Stopped):
        service.tick()
    restart()

    stored = app.store.get("playbook_runs", run["id"]).body
    assert stored["status"] == "failed"
    assert [step["status"] for step in stored["results"]] == ["failed", "skipped"]
    clock.now += 600
    assert service.tick()["recovered"] == 0
    done = shown(service, run["id"])
    assert done["status"] == "failed" and states(done) == [("suspend", "failed"),
                                                           ("close", "skipped")]
    assert wire.requests == []
    assert app.store.get("alerts", found.id).body["status"] == "open"


def test_a_failed_step_ends_its_run_with_the_same_records_as_before():
    app, service, _clock, wire, people, record, found = setup(
        note_step(), sessions_step(), close_step())
    wire.on("/sessions", Sent(403, {}, b"forbidden"))
    run = service.run(caller(app, people["tomas"]), record.id, found.id)
    run = service.approve(caller(app, people["dana"]), run["id"])
    assert run["status"] == "failed" and run["finished"] is True
    assert states(run) == [("note", "succeeded"), ("sessions", "failed"), ("close", "skipped")]
    assert run["error"].startswith("Step sessions (okta.user.clear_sessions) failed: ")
    assert run["steps"][1]["error"] in run["error"]
    assert audit_actions(app)[-2:] == [("playbook_run.step", "failure"),
                                       ("playbook_run.finish", "failure")]
    finish = app.audit_log[-1]
    assert finish["action"] == "playbook_run.finish" and finish["outcome"] == "failure"


def test_a_run_cancelled_while_its_step_ran_stays_cancelled_when_the_step_fails():
    app, service, _clock, wire, people, record, found = setup(sessions_step(), close_step())
    run = service.run(caller(app, people["tomas"]), record.id, found.id)

    def cancel(request):
        service.engine.finish(run["id"], "cancelled", "Cancelled while the step ran.",
                              Principal.system(), "playbook_run.cancel")

    wire.hook = cancel
    wire.on("/sessions", Sent(403, {}, b"forbidden"))
    done = service.approve(caller(app, people["dana"]), run["id"])
    assert done["status"] == "cancelled"
    assert done["error"] == "Cancelled while the step ran."
    assert states(done) == [("sessions", "failed"), ("close", "skipped")]
    assert ("playbook_run.finish", "failure") not in audit_actions(app)
