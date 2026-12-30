"""A step that is repeated asks for what its first attempt asked for.

`aws.iam.revoke_role_sessions` denies everything to the sessions of a role "issued before
the moment the step runs ... Sessions started afterwards work". The action is idempotent,
so the engine tries it again after a failure that can pass and repeats it when a stopped
server left it `running`. The moment in the request used to be read from the clock at
every attempt: a repeat twenty minutes later also revoked every session started in those
twenty minutes, which the first request had left working.

The moment a step was first started is kept on the run (`first_started_at`) and every
attempt takes it from there. AWS is never called: the transport records and answers.
"""

import json
from urllib.parse import parse_qs

from trailgrep.respond import get_action
from trailgrep.respond.actions import Env
from trailgrep.respond.service import RespondService
from trailgrep.sinks.errors import TransportError
from trailgrep.sinks.model import Response as Sent

from respond_helpers import (AWS_SECRET, NOW, Wire, alert, caller, close_step, make, person,
                             playbook)
from test_respond_actions import AWS, signature_is_valid

IAM = "iam.amazonaws.com"
FIRST = "2026-12-21T12:00:00.000Z"


class Stopped(BaseException):
    """The server process is gone."""


def issued_before(request):
    form = parse_qs(request.body.decode("ascii"))
    assert form["Action"] == ["PutRolePolicy"]
    policy = json.loads(form["PolicyDocument"][0])
    return policy["Statement"][0]["Condition"]["DateLessThan"]["aws:TokenIssueTime"]


def revoke_step():
    return {"id": "revoke", "action": "aws.iam.revoke_role_sessions",
            "params": dict(AWS, role_name="deploy-role")}


def started(*steps):
    """A run of a playbook with the revoke step, approved, with the transport of the
    test in the way of its first request."""
    app, service, clock, wire = make()
    tomas, dana = person(app, "tomas", "analyst"), person(app, "dana", "admin")
    record = service.create(playbook(*(steps or (revoke_step(), close_step()))), actor=dana)
    found = alert(app)

    def go():
        run = service.run(caller(app, tomas), record.id, found.id)
        assert run["status"] == "pending_approval"
        return service.approve(caller(app, dana), run["id"])

    return app, service, clock, wire, go


def restarted(app):
    """The server is back: a new service with nothing in memory, on the same store."""
    wire = Wire()
    service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
    app.services["respond"] = service
    return service, wire


def to_iam(wire):
    return [request for request in wire.requests if IAM in request.url]


def stop_at_iam(wire):
    def dies(request):
        if IAM in request.url:
            raise Stopped()           # AWS has the request; the server stops right here
    wire.hook = dies


def the_run(app):
    record = app.store.list_all("playbook_runs")[0]
    return record.id, record.body


def test_a_repeat_after_a_restart_keeps_the_moment_of_the_first_request():
    app, service, clock, wire, go = started()
    stop_at_iam(wire)
    try:
        go()
    except Stopped:
        pass
    assert [issued_before(request) for request in to_iam(wire)] == [FIRST]
    run_id, body = the_run(app)
    assert body["status"] == "running" and body["results"][0]["status"] == "running"
    assert body["results"][0]["first_started_at"] == "2026-12-21T12:00:00.000000Z"

    # Twenty minutes later the server is back. In between, the owner of the role
    # signed in again and works with a new session.
    again, wire2 = restarted(app)
    clock.now += 1200
    assert again.tick()["recovered"] == 1
    repeat = to_iam(wire2)
    assert len(repeat) == 1                       # repeated once, as an idempotent step is
    _run_id, body = the_run(app)
    assert body["status"] == "succeeded"
    assert issued_before(repeat[0]) == FIRST, (
        "the first request revoked the sessions issued before %s; the repeat after the "
        "restart revokes those issued before %s, so every session started in between is "
        "revoked too" % (FIRST, issued_before(repeat[0])))
    # The request is signed with the clock of the repeat: a signature has to be fresh.
    assert "20261221T122000Z" == repeat[0].headers["X-Amz-Date"]
    assert signature_is_valid(repeat[0], AWS_SECRET)
    # The run says what was asked for, and when the step ran which time.
    step = body["results"][0]
    assert step["detail"]["issued_before"] == FIRST and FIRST in step["summary"]
    assert step["first_started_at"] == "2026-12-21T12:00:00.000000Z"
    assert step["started_at"] == "2026-12-21T12:20:00.000000Z"
    assert again.tick()["recovered"] == 0 and len(to_iam(wire2)) == 1


def test_two_restarts_in_a_row_keep_the_first_moment():
    app, service, clock, wire, go = started()
    stop_at_iam(wire)
    try:
        go()
    except Stopped:
        pass
    second, wire2 = restarted(app)
    stop_at_iam(wire2)
    clock.now += 600
    try:
        second.tick()
    except Stopped:
        pass
    third, wire3 = restarted(app)
    clock.now += 86400                            # a day later
    assert third.tick()["recovered"] == 1
    sent = to_iam(wire) + to_iam(wire2) + to_iam(wire3)
    assert [issued_before(request) for request in sent] == [FIRST, FIRST, FIRST]
    assert the_run(app)[1]["status"] == "succeeded"


def test_a_retry_after_a_timeout_keeps_the_moment_of_the_first_attempt():
    """The step before a restart: the engine's own second attempt, seconds later."""
    app, service, clock, wire, go = started()
    answers = [TransportError("timed out"), Sent(503, {}, b"busy"), Sent(200, {}, b"{}")]

    def later(request):
        clock.now += 40                           # each attempt takes its time
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    wire.on(IAM, later)
    done = go()
    assert done["status"] == "succeeded"
    sent = to_iam(wire)
    assert len(sent) == 3 and done["steps"][0]["attempts"] == 3
    assert [issued_before(request) for request in sent] == [FIRST, FIRST, FIRST]
    assert [request.headers["X-Amz-Date"] for request in sent] == [
        "20261221T120000Z", "20261221T120040Z", "20261221T120120Z"]


def test_a_step_an_earlier_release_left_interrupted_keeps_the_start_it_recorded():
    """Such a run has `started_at` of the interrupted attempt and no `first_started_at`."""
    app, service, clock, wire, go = started()
    stop_at_iam(wire)
    try:
        go()
    except Stopped:
        pass
    run_id, _body = the_run(app)

    def as_before(body):
        del body["results"][0]["first_started_at"]

    app.store.mutate("playbook_runs", run_id, as_before)
    again, wire2 = restarted(app)
    clock.now += 1200
    assert again.tick()["recovered"] == 1
    assert [issued_before(request) for request in to_iam(wire2)] == [FIRST]
    assert the_run(app)[1]["results"][0]["first_started_at"] == "2026-12-21T12:00:00.000000Z"


def test_a_first_start_that_is_not_a_time_is_the_start_of_this_attempt():
    app, service, clock, wire, go = started()
    stop_at_iam(wire)
    try:
        go()
    except Stopped:
        pass
    run_id, _body = the_run(app)

    def damaged(body):
        body["results"][0]["first_started_at"] = "soon"

    app.store.mutate("playbook_runs", run_id, damaged)
    again, wire2 = restarted(app)
    clock.now += 1200
    assert again.tick()["recovered"] == 1
    assert [issued_before(request) for request in to_iam(wire2)] == ["2026-12-21T12:20:00.000Z"]
    assert the_run(app)[1]["status"] == "succeeded"


def test_the_step_starts_when_it_is_approved_not_when_the_run_was_asked_for():
    """What is revoked is decided at the first start of the step, which is after the
    approval: the preview an approver reads shows the time of the request."""
    app, service, clock, wire = make()
    tomas, dana = person(app, "tomas", "analyst"), person(app, "dana", "admin")
    record = service.create(playbook(revoke_step()), actor=dana)
    run = service.run(caller(app, tomas), record.id, alert(app).id)
    assert run["status"] == "pending_approval" and FIRST in run["steps"][0]["summary"]
    assert run["steps"][0].get("first_started_at") is None
    clock.now += 3600
    done = service.approve(caller(app, dana), run["id"])
    assert done["status"] == "succeeded"
    assert [issued_before(request) for request in to_iam(wire)] == ["2026-12-21T13:00:00.000Z"]
    assert done["steps"][0]["first_started_at"] == "2026-12-21T13:00:00.000000Z"


def test_an_action_run_on_its_own_takes_the_clock_as_its_start():
    """`Env` without `started`, as a dry run and the action tests build it."""
    app, _service, _clock, wire = make()
    params = get_action("aws.iam.revoke_role_sessions").check(dict(AWS, role_name="deploy-role"))
    env = Env(app, params, {"alert": {}, "input": {}}, wire, now=NOW + 5)
    assert env.started == NOW + 5
    detail = get_action("aws.iam.revoke_role_sessions").run(env)
    assert detail["issued_before"] == "2026-12-21T12:00:05.000Z"
    later = Env(app, params, {"alert": {}, "input": {}}, wire, now=NOW + 900, started=NOW + 5)
    assert get_action("aws.iam.revoke_role_sessions").run(later)["issued_before"] \
        == "2026-12-21T12:00:05.000Z"
