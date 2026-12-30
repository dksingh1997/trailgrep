"""A step that is safe to repeat is sent once more when its run changes hands.

What a user would lose otherwise: a worker stops while a step is on its way, say a
webhook to the system that isolates a host. Nobody knows whether the receiver got it.
The action is declared safe to repeat, so the worker that takes the run over must send
it again, or the containment that was approved never happens. It must send the same
request, under the same idempotency key, so that the receiver can tell it is the one it
may already have, and it must send it once: not once per timer pass, and not once more
from the first worker when that one was only held up and comes back.

What the docs promise (docs/site/respond/index.md, "Interrupted steps" and "A step that
takes long, and a server that stops"): the step is tried again only when the action is
safe to repeat, by the process that takes the run over, and a process that comes back to
a step that was taken over changes nothing in the run.

What holds for the worker that lost its step: it ends the attempt it is in and starts
nothing more. No further attempt of that step, no step after it, no outcome written.

Two workers here are two apps on one data directory, each with its own store connection,
service and transport. Nothing is timed: the clock is moved by hand and the other
worker's timer runs inside the first one's request.
"""

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.respond.service import RespondService
from trailgrep.sinks.model import Response as Sent
from trailgrep.store.records import timestamp

from respond_helpers import (HOOK_TOKEN, NOW, Clock, Wire, alert, caller, note_step, person,
                             playbook, sessions_step)

TOLD = "The receiver was told about {{ alert.group.user }}"
NOTE = "The receiver was told about alice@example.com"
RECEIVER = "soar.example.com"


class Stopped(BaseException):
    """The worker process ends here."""


class Silent(object):
    """Stands in for the thread that keeps a step alive, in a worker that is held up as
    a whole: nothing is heard of it."""

    def __call__(self, beat, period, log=None):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


def hook_step():
    """A webhook whose receiver honors the idempotency key: safe to repeat."""
    return {"id": "hook", "action": "webhook", "params": {
        "url": "https://soar.example.com/hooks/contain", "bearer_token": HOOK_TOKEN,
        "json": {"run": "{{ run.id }}", "user": "{{ alert.group.user }}"},
        "idempotent": True}}


def workers(tmp_path, count=2):
    clock = Clock()
    made = []
    for _ in range(count):
        app = FakeApp(tmp_path, now=clock)
        wire = Wire()
        service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
        service.engine.pulse = Silent()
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
    assert run["steps"][0]["idempotent"] is True
    return people, found.id, run["id"]


def stops(request):
    raise Stopped()                 # the receiver has the request; the worker ends here


def record_of(app, run_id):
    return app.store.get("playbook_runs", run_id)


def notes_of(app, alert_id):
    return [note["text"] for note in app.store.get("alerts", alert_id).body.get("notes") or []]


def same_request(one, other):
    return (one.method, one.url, one.body, one.headers.get("Idempotency-Key")) == (
        other.method, other.url, other.body, other.headers.get("Idempotency-Key"))


def late_events(app):
    return [(event["outcome"], event["detail"].get("late_outcome"),
             event["detail"].get("attempts"))
            for event in app.audit_log if event["detail"].get("step_status") == "late"]


def close(*apps):
    for app in reversed(apps):
        app.store.close()


# -- the run changes hands ------------------------------------------------------------------


@pytest.mark.parametrize("step", [hook_step(), sessions_step()], ids=["webhook", "okta-sessions"])
def test_a_step_that_is_safe_to_repeat_is_sent_once_more_by_the_worker_that_takes_over(
        tmp_path, step):
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, alert_id, run_id = waiting(first_app, first, step)
        wire1.hook = stops
        with pytest.raises(Stopped):
            first.approve(caller(first_app, people["dana"]), run_id)
        left = record_of(first_app, run_id).body
        assert (left["status"], left["results"][0]["status"]) == ("running", "running")
        assert len(wire1.requests) == 1 and notes_of(first_app, alert_id) == []

        clock.now += 179
        assert second.tick()["recovered"] == 0 and wire2.requests == [], (
            "taken over before nothing was heard of the run for 180 seconds")
        clock.now += 1
        counts = second.tick()
        assert counts["recovered"] == 1, counts
        assert len(wire2.requests) == 1, (
            "the step was to be sent once more by the worker that took the run over; it "
            "sent %r" % wire2.urls())
        sent, again = wire1.requests[0], wire2.requests[0]
        assert same_request(sent, again), (
            "the repeat is not the request the first worker sent: %s %s with key %r and "
            "body %r, then %s %s with key %r and body %r" % (
                sent.method, sent.url, sent.headers.get("Idempotency-Key"), sent.body,
                again.method, again.url, again.headers.get("Idempotency-Key"), again.body))
        if step["action"] == "webhook":
            assert again.headers["Idempotency-Key"] == left["results"][0]["idempotency_key"]

        run = record_of(second_app, run_id).body
        done = run["results"][0]
        assert run["status"] == "succeeded"
        assert [found["status"] for found in run["results"]] == ["succeeded", "succeeded"]
        assert (done["attempts"], done["first_started_at"], done["started_at"]) == (
            1, timestamp(NOW), timestamp(NOW + 180))
        assert "holder" not in done
        # The step after it was done by the worker that took over, once.
        assert notes_of(first_app, alert_id) == [NOTE]

        # Once: no pass of either timer finds anything more to pick up or to send.
        clock.now += 600
        assert second.tick()["recovered"] == 0 and first.tick()["recovered"] == 0
        assert len(wire1.requests) == 1 and len(wire2.requests) == 1
        assert notes_of(first_app, alert_id) == [NOTE]
        taken = [event["detail"] for event in second_app.audit_log
                 if event["action"] == "playbook_run.recover"]
        assert len(taken) == 1 and taken[0]["interrupted_steps"] == 0
    finally:
        close(first_app, second_app)


def test_a_run_that_changes_hands_twice_is_sent_once_by_each_worker_that_held_it(tmp_path):
    """The worker that took the run over stops in its request as well. The third sends
    the same request and ends the run; the step still says when it was first started."""
    clock, made = workers(tmp_path, 3)
    (first_app, first, wire1), (second_app, second, wire2), (third_app, third, wire3) = made
    try:
        people, alert_id, run_id = waiting(first_app, first, hook_step())
        wire1.hook = wire2.hook = stops
        with pytest.raises(Stopped):
            first.approve(caller(first_app, people["dana"]), run_id)
        clock.now += 180
        with pytest.raises(Stopped):
            second.tick()
        assert third.tick()["recovered"] == 0, "the second worker has only just taken it"
        clock.now += 180
        assert third.tick()["recovered"] == 1
        sent = wire1.requests + wire2.requests + wire3.requests
        assert [len(wire.requests) for wire in (wire1, wire2, wire3)] == [1, 1, 1]
        assert same_request(sent[0], sent[1]) and same_request(sent[0], sent[2])
        run = record_of(third_app, run_id).body
        done = run["results"][0]
        assert run["status"] == "succeeded" and notes_of(first_app, alert_id) == [NOTE]
        assert (done["attempts"], done["first_started_at"], done["started_at"]) == (
            1, timestamp(NOW), timestamp(NOW + 360))
    finally:
        close(first_app, second_app, third_app)


# -- the first worker was only held up, and comes back ---------------------------------------


def held_up_while_the_other_takes_over(clock, second, second_app, run_id, seen):
    """The first worker's request takes 180 seconds, and nothing is heard of the worker
    in that time. The other worker's timer comes round, takes the run over, sends the
    step again and ends the run, all before the first worker's request is answered."""
    def held_up(request):
        if seen:
            return                      # a further request of the first worker, if any
        clock.now += 180
        seen.append(second.tick())
        seen.append(record_of(second_app, run_id))
    return held_up


def test_the_worker_that_was_only_held_up_comes_back_and_changes_nothing(tmp_path):
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, alert_id, run_id = waiting(first_app, first, hook_step())
        seen = []
        wire1.hook = held_up_while_the_other_takes_over(clock, second, second_app, run_id,
                                                        seen)
        answered = first.approve(caller(first_app, people["dana"]), run_id)
        counts, handed = seen
        assert counts["recovered"] == 1 and handed.body["status"] == "succeeded"
        after = record_of(first_app, run_id)
        assert (after.version, after.body) == (handed.version, handed.body), (
            "the worker that took the run over had ended it; the first worker, back from "
            "its request, then changed the run: version %d to %d, step %r"
            % (handed.version, after.version, after.body["results"][0]))
        assert len(wire1.requests) == 1 and len(wire2.requests) == 1
        assert same_request(wire1.requests[0], wire2.requests[0])
        assert notes_of(first_app, alert_id) == [NOTE], "the step after it, once"
        assert answered["status"] == "succeeded", "the first worker answers with the run"
        # The run cannot say that the first request went through as well. The audit can.
        assert late_events(first_app) == [("success", "succeeded", 1)]
        assert late_events(second_app) == []
    finally:
        close(first_app, second_app)


def test_a_worker_that_lost_its_step_does_not_try_it_again(tmp_path):
    """The first worker's own request fails in a way that may pass, which it would try
    again twice. The step is no longer its own: whoever holds it has sent it again."""
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, alert_id, run_id = waiting(first_app, first, hook_step())
        seen = []
        wire1.hook = held_up_while_the_other_takes_over(clock, second, second_app, run_id,
                                                        seen)
        wire1.on(RECEIVER, Sent(503, {}, b"busy"))
        answered = first.approve(caller(first_app, people["dana"]), run_id)
        counts, handed = seen
        assert counts["recovered"] == 1 and len(wire2.requests) == 1
        assert len(wire1.requests) == 1, (
            "the step had been handed on and sent again by the worker that took it over; "
            "the worker that lost it then sent it %d more times: %r"
            % (len(wire1.requests) - 1, wire1.urls()[1:]))
        after = record_of(first_app, run_id)
        assert (after.version, after.body) == (handed.version, handed.body)
        assert answered["status"] == "succeeded" and notes_of(first_app, alert_id) == [NOTE]
        assert late_events(first_app) == [("failure", "failed", 1)]
    finally:
        close(first_app, second_app)


# -- what stays as it was --------------------------------------------------------------------


def test_a_worker_that_still_holds_its_step_tries_it_again(tmp_path):
    """The control: the other worker's timer comes round 100 seconds into the step and
    leaves it alone, and the first worker's second attempt goes through."""
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, alert_id, run_id = waiting(first_app, first, hook_step())
        seen = []

        def slow(request):
            if not seen:
                clock.now += 100
                seen.append(second.tick()["recovered"])

        wire1.hook = slow
        wire1.on(RECEIVER, [Sent(503, {}, b"busy"), Sent(200, {}, b"ok")])
        answered = first.approve(caller(first_app, people["dana"]), run_id)
        assert seen == [0] and wire2.requests == []
        assert answered["status"] == "succeeded" and answered["steps"][0]["attempts"] == 2
        assert len(wire1.requests) == 2 and same_request(*wire1.requests)
        assert notes_of(first_app, alert_id) == [NOTE] and late_events(first_app) == []
    finally:
        close(first_app, second_app)


def test_a_cancelled_run_does_not_take_the_step_from_the_worker_that_is_sending_it(tmp_path):
    """A run that is cancelled while a step is on its way keeps that step with its
    holder, as before: the look before another attempt asks who holds the step, not
    whether the run was cancelled. The step ends as it would have; nothing after it
    starts."""
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = workers(tmp_path)
    try:
        people, alert_id, run_id = waiting(first_app, first, hook_step())
        seen = []

        def cancelled_meanwhile(request):
            if not seen:
                seen.append(second.cancel(caller(second_app, people["tomas"]), run_id))

        wire1.hook = cancelled_meanwhile
        wire1.on(RECEIVER, [Sent(503, {}, b"busy"), Sent(200, {}, b"ok")])
        answered = first.approve(caller(first_app, people["dana"]), run_id)
        assert seen and seen[0]["status"] == "cancelled"
        assert answered["status"] == "cancelled"
        assert [(step["status"], step["attempts"]) for step in answered["steps"]] == [
            ("succeeded", 2), ("skipped", 0)]
        assert len(wire1.requests) == 2 and wire2.requests == []
        assert notes_of(first_app, alert_id) == [] and late_events(first_app) == []
    finally:
        close(first_app, second_app)
