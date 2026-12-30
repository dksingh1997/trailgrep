"""A step that is on its way belongs to the worker that took it, for as long as it lives.

What a user would lose otherwise: a step can take longer than three minutes in a server
that is alive (three attempts of sixty seconds with the waits between them, or one slow
answer). The timer of the worker process used to take every run for abandoned whose
`touched_at` was three minutes old, and `touched_at` was written only when a step
started. It handed the step on: an action that is safe to repeat was sent a second time
while the first request was still on its way, and one that is not was written off as
"the server stopped", with the run failed, while the request went through. When the
first process then ended its step it wrote its outcome over whatever the second had
recorded.

What holds now:

- The holder of a step says that it is alive, every `HEARTBEAT_SECONDS`. A run whose
  step is on its way in a live process is not taken over.
- A run is taken over when nobody has touched it for `STALE_SECONDS`, and that is asked
  again inside the write that takes it over.
- A step is ended by its holder. A process that lost its step while it was away and
  ends it after all changes nothing in the run; the audit trail says what it did.

Two workers here are two apps on one data directory, each with its own store connection,
service and transport. Nothing is timed: the clock is moved by hand, the holder speaks
when the test says so, and the other worker's timer runs inside the first one's request.
The tests of the thread that speaks in a real server wait for an event, never for time.
"""

import threading

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.respond import engine as engine_module
from trailgrep.respond.service import RespondService
from trailgrep.sinks.model import Response as Sent
from trailgrep.store import StoreError
from trailgrep.store.records import timestamp

from respond_helpers import (NOW, Clock, Wire, alert, caller, note_step, okta_step, person,
                             playbook, sessions_step)

Pulse = getattr(engine_module, "Pulse", None)   # absent before the heartbeat existed


class Stopped(BaseException):
    """The worker process ends here."""


class ByHand(object):
    """Stands in for the thread that keeps a step alive: the holder speaks when the test
    says so. It is given what the engine gives the real one."""

    def __init__(self):
        self.beats, self.periods, self.entered, self.left = [], [], 0, 0

    def __call__(self, beat, period, log=None):
        self.beats.append(beat)
        self.periods.append(period)
        return self

    def __enter__(self):
        self.entered += 1
        return self

    def __exit__(self, *exc):
        self.left += 1

    def speak(self):
        """One heartbeat of the step that is on its way; what the engine answered."""
        return [beat() for beat in self.beats[-1:]]


def two_workers(tmp_path, count=2):
    clock = Clock()
    made = []
    for _ in range(count):
        app = FakeApp(tmp_path, now=clock)
        wire = Wire()
        service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
        app.services["respond"] = service
        made.append((app, service, wire))
    return clock, made


def everyone(app):
    return dict((name, person(app, name, role)) for name, role in (
        ("tomas", "analyst"), ("dana", "admin")))


def waiting(app, service, people, *steps):
    """A run of a playbook with these steps that waits for its one approval."""
    record = service.create(playbook(*steps), actor=people["dana"])
    run = service.run(caller(app, people["tomas"]), record.id, alert(app).id)
    assert run["status"] == "pending_approval"
    return run["id"]


def stored(app, run_id):
    return app.store.get("playbook_runs", run_id).body


def late_events(app):
    return [(event["outcome"], event["detail"].get("late_outcome"))
            for event in app.audit_log if event["detail"].get("step_status") == "late"]


def close(*apps):
    for app in reversed(apps):
        app.store.close()


# -- a live holder keeps its step ----------------------------------------------------------


def test_a_step_that_is_slow_in_a_live_worker_is_not_taken_over(tmp_path):
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = two_workers(tmp_path)
    try:
        people = everyone(first_app)
        run_id = waiting(first_app, first, people, sessions_step())
        alive = ByHand()
        first.engine.pulse = alive
        seen = []

        def takes_200_seconds(request):
            clock.now += 100
            alive.speak()                       # the first worker says that it is alive
            clock.now += 100
            seen.append(second.tick())          # the other worker's timer comes round

        wire1.hook = takes_200_seconds
        done = first.approve(caller(first_app, people["dana"]), run_id)
        assert seen and seen[0]["recovered"] == 0 and wire2.requests == [], (
            "a step that had been on its way for 200 seconds in a live worker was taken "
            "over by the other worker's timer (%r), which sent it again: %r"
            % (seen, wire2.urls()))
        assert done["status"] == "succeeded" and len(wire1.requests) == 1
        step = stored(first_app, run_id)["results"][0]
        assert (step["status"], step["attempts"]) == ("succeeded", 1)
    finally:
        close(first_app, second_app)


@pytest.mark.parametrize("silent, taken", [(179, 0), (180, 1)])
def test_a_holder_keeps_its_step_until_it_was_silent_for_the_stale_time(tmp_path, silent,
                                                                        taken):
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = two_workers(tmp_path)
    try:
        people = everyone(first_app)
        run_id = waiting(first_app, first, people, sessions_step())
        alive = ByHand()
        first.engine.pulse = alive
        seen = []

        def spoke_once_then_silent(request):
            clock.now += 100
            alive.speak()
            clock.now += silent
            seen.append(second.tick()["recovered"])

        wire1.hook = spoke_once_then_silent
        first.approve(caller(first_app, people["dana"]), run_id)
        assert seen == [taken] and len(wire2.requests) == taken
        assert stored(first_app, run_id)["status"] == "succeeded"
    finally:
        close(first_app, second_app)


def test_the_step_is_kept_alive_from_its_start_to_its_end_and_at_the_set_period():
    app = FakeApp(now=Clock())
    wire = Wire()
    service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
    app.services["respond"] = service
    people = everyone(app)
    alive = ByHand()
    service.engine.pulse = alive
    record = service.create(playbook(note_step(), sessions_step()), actor=people["dana"])
    plan = service.dry_run(caller(app, people["tomas"]), record.id, alert(app).id)
    assert plan["ok"] and alive.entered == 0, "a dry run has no step on its way"
    run = service.run(caller(app, people["tomas"]), record.id, alert(app).id)
    assert (alive.entered, alive.left) == (1, 1)           # the note; the previews: none
    inside = []
    wire.hook = lambda request: inside.append((alive.entered, alive.left, alive.speak()))
    done = service.approve(caller(app, people["dana"]), run["id"])
    assert done["status"] == "succeeded"
    assert inside == [(2, 1, [True])], "the request was sent while the step was kept alive"
    assert (alive.entered, alive.left) == (2, 2)
    assert alive.periods == [engine_module.HEARTBEAT_SECONDS] * 2
    assert alive.speak() == [False], "a step that has ended is nobody's to keep alive"


def test_a_heartbeat_moves_touched_at_and_nothing_else():
    clock = Clock()
    app = FakeApp(now=clock)
    wire = Wire()
    service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
    app.services["respond"] = service
    people = everyone(app)
    alive = ByHand()
    service.engine.pulse = alive
    run_id = waiting(app, service, people, sessions_step())
    seen = []

    def look(request):
        before = stored(app, run_id)
        clock.now += 45
        assert alive.speak() == [True]
        seen.append((before, stored(app, run_id),
                     service.run_view(service.run_record(run_id))["steps"][0]))

    wire.hook = look
    service.approve(caller(app, people["dana"]), run_id)
    before, after, shown = seen[0]
    assert after["touched_at"] == timestamp(NOW + 45) != before["touched_at"]
    assert dict(after, touched_at=None) == dict(before, touched_at=None)
    # The step says who holds it, in the store. What the API shows of it does not.
    assert before["results"][0]["holder"] and before["results"][0]["status"] == "running"
    assert shown["status"] == "running" and "holder" not in shown
    assert "holder" not in stored(app, run_id)["results"][0], "gone when the step ends"
    # The store records every write of a run in the audit log. This one says what it is.
    beats = [event for event in app.store.drain_audit(limit=500)
             if (event.get("detail") or {}).get("reason") == "heartbeat"]
    assert [(event["action"], event["changed"]) for event in beats] == [
        ("playbook_run.update", ["touched_at"])]


# -- the timer asks again inside its write -----------------------------------------------


def test_a_run_touched_since_the_timer_looked_is_not_handed_on(tmp_path):
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = two_workers(tmp_path)
    try:
        people = everyone(first_app)
        run_id = waiting(first_app, first, people, sessions_step())
        # Approved, and the first worker is held up before it starts the step.
        real = first.engine.advance
        first.engine.advance = lambda ident, principal: first_app.store.get(
            "playbook_runs", ident)
        first.approve(caller(first_app, people["dana"]), run_id)
        first.engine.advance = real
        assert stored(first_app, run_id)["status"] == "approved"
        clock.now += 181

        def in_its_request(request):
            raise Stopped()                     # from here on the first worker is sending

        wire1.hook = in_its_request
        read = second_app.store.list_all
        started = []

        def read_then_the_first_starts(kind, filters=None, *args, **kwargs):
            found = list(read(kind, filters, *args, **kwargs))
            if kind == "playbook_runs" and not started \
                    and "running" in ((filters or {}).get("status") or ()):
                started.append(None)            # the timer has read: untouched for 181 s
                with pytest.raises(Stopped):
                    first.engine.advance(run_id, people["dana"])
            return found

        second_app.store.list_all = read_then_the_first_starts
        counts = second.tick()
        second_app.store.list_all = read
        step = stored(first_app, run_id)["results"][0]
        assert started and counts["recovered"] == 0 and wire2.requests == [], (
            "the timer read the run when nobody had touched it for 181 seconds; the first "
            "worker then started the step, and the timer took it from it all the same "
            "(%r) and sent it again: %r" % (counts, wire2.urls()))
        assert step["status"] == "running" and len(wire1.requests) == 1
    finally:
        close(first_app, second_app)


def test_two_timers_that_both_find_a_run_abandoned_take_it_over_once(tmp_path):
    """The run was left behind by a worker that stopped. The timers of two other workers
    both read it as abandoned, as they can when the worker lease changes hands. The one
    that writes first takes the run over and is sending the step again; the other,
    going by what it read, leaves the run alone."""
    clock, made = two_workers(tmp_path, 3)
    (gone_app, gone, wire0), (second_app, second, wire2), (third_app, third, wire3) = made
    try:
        people = everyone(gone_app)
        run_id = waiting(gone_app, gone, people, sessions_step())

        def in_its_request(request):
            raise Stopped()

        wire0.hook = in_its_request             # the first worker stops in its request
        with pytest.raises(Stopped):
            gone.approve(caller(gone_app, people["dana"]), run_id)
        clock.now += 181
        wire2.hook = in_its_request             # the one that takes over is sending
        read = third_app.store.list_all
        taken = []

        def read_then_the_other_timer(kind, filters=None, *args, **kwargs):
            found = list(read(kind, filters, *args, **kwargs))
            if kind == "playbook_runs" and not taken \
                    and "running" in ((filters or {}).get("status") or ()):
                taken.append(None)
                with pytest.raises(Stopped):
                    second.tick()
            return found

        third_app.store.list_all = read_then_the_other_timer
        counts = third.tick()
        third_app.store.list_all = read
        assert taken and counts["recovered"] == 0 and wire3.requests == [], (
            "two timers took one abandoned run over (%r): the step was sent again by "
            "both, %r and %r" % (counts, wire2.urls(), wire3.urls()))
        assert len(wire2.requests) == 1
        assert stored(gone_app, run_id)["results"][0]["status"] == "running"
    finally:
        close(gone_app, second_app, third_app)


def test_a_run_nobody_touched_is_handed_on(tmp_path):
    """The control: the same run, and the first worker does not come back."""
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = two_workers(tmp_path)
    try:
        people = everyone(first_app)
        run_id = waiting(first_app, first, people, sessions_step())
        real = first.engine.advance
        first.engine.advance = lambda ident, principal: first_app.store.get(
            "playbook_runs", ident)
        first.approve(caller(first_app, people["dana"]), run_id)
        first.engine.advance = real
        clock.now += 179
        assert second.tick()["recovered"] == 0 and wire2.requests == []
        clock.now += 1
        assert second.tick()["recovered"] == 1 and len(wire2.requests) == 1
        assert stored(first_app, run_id)["status"] == "succeeded" and wire1.requests == []
    finally:
        close(first_app, second_app)


# -- a late end changes nothing ------------------------------------------------------------


def test_a_late_end_changes_nothing_of_a_step_the_other_worker_did_again(tmp_path):
    """Safe to repeat: the second worker sends the step again and ends the run. The
    first worker's own request is then refused."""
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = two_workers(tmp_path)
    try:
        people = everyone(first_app)
        run_id = waiting(first_app, first, people, sessions_step())
        alive = ByHand()
        first.engine.pulse = alive
        seen = []

        def held_up_for_181_seconds(request):
            clock.now += 181                    # and nothing was heard of the holder
            seen.append(second.tick()["recovered"])
            seen.append(alive.speak())

        wire1.hook = held_up_for_181_seconds
        wire1.on("/sessions", Sent(403, {}, b"forbidden"))
        done = first.approve(caller(first_app, people["dana"]), run_id)
        run = stored(first_app, run_id)
        step = run["results"][0]
        assert seen[0] == 1 and len(wire2.requests) == 1, "handed on and sent again, once"
        assert (run["status"], step["status"], step["attempts"], step["error"]) == (
            "succeeded", "succeeded", 1, None), (
            "the second worker did the step again and it succeeded; the first worker "
            "then wrote the end of its own attempt over it: run %r, step %r (%r)"
            % (run["status"], step["status"], step["error"]))
        assert step["first_started_at"] == timestamp(NOW)
        assert step["started_at"] == timestamp(NOW + 181) and "holder" not in step
        assert done["status"] == "succeeded", "the first worker answers with the stored run"
        assert seen[1] == [False], "the holder is told that the step is no longer its own"
        assert late_events(first_app) == [("failure", "failed")]
        assert late_events(second_app) == []
    finally:
        close(first_app, second_app)


def test_a_late_end_changes_nothing_of_a_step_the_other_worker_wrote_off(tmp_path):
    """Not safe to repeat: the second worker writes the step off and the run fails with
    "outcome unknown". The first worker's request then goes through."""
    clock, ((first_app, first, wire1), (second_app, second, wire2)) = two_workers(tmp_path)
    try:
        people = everyone(first_app)
        run_id = waiting(first_app, first, people, okta_step(), note_step())
        seen = []

        def held_up_for_181_seconds(request):
            clock.now += 181
            seen.append(second.tick()["recovered"])

        wire1.hook = held_up_for_181_seconds
        done = first.approve(caller(first_app, people["dana"]), run_id)
        run = stored(first_app, run_id)
        assert seen == [1] and wire2.requests == [], "written off, not sent again"
        assert [step["status"] for step in run["results"]] == ["failed", "skipped"], (
            "a run that failed at its first step now shows that step as %r"
            % run["results"][0]["status"])
        assert run["status"] == "failed" and "outcome is unknown" in run["error"]
        assert "outcome is unknown" in run["results"][0]["error"]
        assert done["status"] == "failed" and len(wire1.requests) == 1
        # The run cannot say that the request went through after all. The audit trail can.
        assert late_events(first_app) == [("success", "succeeded")]
    finally:
        close(first_app, second_app)


# -- the thread that speaks in a real server -----------------------------------------------


def test_the_pulse_beats_on_its_own_thread_until_the_step_ends():
    third = threading.Event()
    beats = []

    def beat():
        beats.append(threading.current_thread().name)
        if len(beats) == 3:
            third.set()
        return True

    pulse = Pulse(beat, 0.001)
    with pulse:
        assert third.wait(30), "three beats were to come"
    assert pulse.join(30), "the thread ends with the step"
    count = len(beats)
    assert count >= 3 and set(beats) == {"respond-heartbeat"}
    assert len(beats) == count


def test_the_pulse_ends_when_the_step_is_no_longer_its_holders():
    beats = []

    def beat():
        beats.append(None)
        return len(beats) < 2

    pulse = Pulse(beat, 0.001)
    with pulse:
        assert pulse.join(30), "told that the step was handed on, the thread ends"
    assert len(beats) == 2


def test_a_beat_that_cannot_be_written_is_made_up_for_by_the_next_and_logged_once():
    beats, logged = [], []

    def beat():
        beats.append(None)
        if len(beats) <= 2:
            raise StoreError("database is locked")
        return len(beats) < 4

    pulse = Pulse(beat, 0.001, logged.append)
    with pulse:
        assert pulse.join(30)
    assert len(beats) == 4
    assert len(logged) == 1 and "database is locked" in logged[0]


def test_a_step_whose_heartbeat_cannot_start_is_carried_out_all_the_same(monkeypatch):
    """A process that has no thread left: the step was marked as started, so it must not
    end there with nothing sent and nobody carrying it out."""
    app = FakeApp(now=Clock())
    wire = Wire()
    service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
    app.services["respond"] = service
    people = everyone(app)
    run_id = waiting(app, service, people, sessions_step())
    start = threading.Thread.start
    refused = []

    def no_thread_for_the_heartbeat(thread):
        if thread.name == "respond-heartbeat":
            refused.append(thread.name)
            raise RuntimeError("can't start new thread")
        return start(thread)

    monkeypatch.setattr(threading.Thread, "start", no_thread_for_the_heartbeat)
    done = service.approve(caller(app, people["dana"]), run_id)
    step = stored(app, run_id)["results"][0]
    assert refused == ["respond-heartbeat"]
    assert (done["status"], step["status"], step["attempts"]) == ("succeeded", "succeeded", 1), (
        "the heartbeat of the step could not start; the step is %r in a run that is %r, "
        "and this was sent: %r" % (step["status"], done["status"], wire.urls()))
    assert len(wire.requests) == 1 and "holder" not in step
    said = [line for line in app.logs if "without its heartbeat" in line]
    assert len(said) == 1 and "can't start new thread" in said[0]


def test_a_step_on_its_way_in_a_server_is_kept_alive_by_the_thread(tmp_path):
    """The real thread on a real store file, with a period of a millisecond. The request
    waits for the event of a heartbeat, not for time."""
    clock = Clock()
    app = FakeApp(tmp_path, now=clock)
    wire = Wire()
    service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
    app.services["respond"] = service
    try:
        people = everyone(app)
        run_id = waiting(app, service, people, sessions_step())
        service.engine.pulse = lambda beat, period, log=None: Pulse(beat, 0.001, log)
        heard = threading.Event()
        real = getattr(service.engine, "beat", None)

        def beat(*args, **kwargs):
            began = clock.now
            answer = real(*args, **kwargs)
            if began == NOW + 100:
                # A heartbeat that began after the clock moved. One that was on its
                # way when it moved carries the time before, and does not count.
                heard.set()
            return answer

        service.engine.beat = beat
        seen = []

        def slow(request):
            clock.now += 100
            seen.append(heard.wait(60))         # an event, with a bound for a thread that died
            seen.append(stored(app, run_id)["touched_at"])

        wire.hook = slow
        done = service.approve(caller(app, people["dana"]), run_id)
        assert seen == [True, timestamp(NOW + 100)], (
            "nothing was heard of a step that was on its way: %r" % seen)
        assert done["status"] == "succeeded"
        assert stored(app, run_id)["results"][0]["attempts"] == 1
    finally:
        app.store.close()


# -- the two settings ----------------------------------------------------------------------


@pytest.mark.parametrize("text, expected", [
    (None, 180.0), ("", 180.0), ("soon", 180.0), ("nan", 180.0), ("600", 600.0),
    ("29", 30.0), ("-1", 30.0), ("86401", 86400.0), ("inf", 86400.0)])
def test_the_stale_time_is_a_setting_from_30_seconds_to_a_day(monkeypatch, text, expected):
    if text is None:
        monkeypatch.delenv("TRAILGREP_RESPOND_STALE_SECONDS", raising=False)
    else:
        monkeypatch.setenv("TRAILGREP_RESPOND_STALE_SECONDS", text)
    assert engine_module._stale_seconds() == expected


@pytest.mark.parametrize("text, stale, expected", [
    (None, 180.0, 30.0), ("", 180.0, 30.0), ("often", 180.0, 30.0), ("5", 180.0, 5.0),
    ("0.2", 180.0, 1.0), ("120", 180.0, 60.0), ("30", 30.0, 10.0), ("inf", 600.0, 200.0)])
def test_the_heartbeat_is_a_setting_from_a_second_to_a_third_of_the_stale_time(
        monkeypatch, text, stale, expected):
    if text is None:
        monkeypatch.delenv("TRAILGREP_RESPOND_HEARTBEAT_SECONDS", raising=False)
    else:
        monkeypatch.setenv("TRAILGREP_RESPOND_HEARTBEAT_SECONDS", text)
    assert engine_module._heartbeat_seconds(stale) == expected


def test_the_engine_and_the_timer_use_what_was_read_when_the_program_started():
    from trailgrep.respond import service as service_module
    assert engine_module.STALE_SECONDS == service_module.STALE_SECONDS == 180.0
    assert engine_module.HEARTBEAT_SECONDS == 30.0
    app = FakeApp(now=Clock())
    engine = RespondService(app).engine
    body = {"touched_at": timestamp(NOW)}
    assert engine.untouched(body, NOW + 179.9) is False
    assert engine.untouched(body, NOW + 180) is True
    assert engine.untouched({"touched_at": "yesterday"}, NOW) is True
