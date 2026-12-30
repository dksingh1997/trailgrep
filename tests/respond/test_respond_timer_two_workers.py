"""One alert gets one run of its playbook, and a step is done once, with two workers.

What a user would lose otherwise: when the worker lease passes from one process to
another while the first is still in its pass, both look whether the alert already has a
run, both find none, and both start one. The alert gets two runs and every low-risk step
is done twice (two notes, two tickets), and two runs wait for approval. And when two
processes carry on with one run, a step is sent twice or the step after it starts before
it has finished.

What the docs promise (docs/site/respond/index.md, "Starting a playbook from an
alert"): Trailgrep runs the playbook once per alert. Steps run in order.

Each worker here has its own store connection and its own service; the data directory
is the one thing they share. Nothing is timed: the second worker acts between the look
and the start of the first, or while a step of the first is on its way.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.auth import Principal  # noqa: E402
from trailgrep.respond.service import RespondService  # noqa: E402
from trailgrep.store.records import timestamp  # noqa: E402
from respond_helpers import (NOW, Clock, Wire, alert, caller, note_step, person,  # noqa: E402
                             playbook)

FIRST = "First: look at {{ alert.group.user }}"
SECOND = "Second: {{ alert.group.user }} was told"


def two_workers(tmp_path):
    clock = Clock()
    made = []
    for _ in range(2):
        app = FakeApp(tmp_path, now=clock)
        wire = Wire()
        service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
        app.services["respond"] = service
        made.append((app, service))
    return clock, made


def triggered(app, service, *steps):
    dana = person(app, "dana", "admin")
    steps = steps or (note_step(params={"note": FIRST}),)
    record = service.create(playbook(*steps, trigger="alert", match={"severity": ["high"]}),
                            actor=dana)
    return dana, record


def raised(app, seconds, user):
    return alert(app, time=timestamp(NOW + seconds), group={"user": user},
                 title="Session of %s used from two countries" % user)


def runs_of(service, alert_id):
    return service.runs(alert_id=alert_id)["items"]


def notes_of(app, alert_id):
    return [note["text"] for note in app.store.get("alerts", alert_id).body.get("notes") or []]


def after_the_look(app, act):
    """Let `act()` happen once, right after the timer of `app` has looked whether the
    alert has a run and before it starts one."""
    real = app.store.count
    other = []

    def looked_then(kind, filters=None, *args, **kwargs):
        seen = real(kind, filters, *args, **kwargs)
        if kind == "playbook_runs" and "alert_id" in (filters or {}) and not other:
            other.append(None)
            other[0] = act()
        return seen

    app.store.count = looked_then
    return other, real


def test_two_workers_at_a_hand_over_start_one_run_for_one_alert(tmp_path):
    clock, ((first_app, first), (second_app, second)) = two_workers(tmp_path)
    try:
        _dana, record = triggered(first_app, first)
        found = raised(first_app, 60, "alice@example.com")
        clock.now = NOW + 120
        other, real = after_the_look(first_app, lambda: second.tick(clock.now))
        mine = first.tick(clock.now)
        first_app.store.count = real

        assert other and other[0]["started"] == 1
        runs = runs_of(first, found.id)
        notes = notes_of(first_app, found.id)
        assert len(runs) == 1 and len(notes) == 1, (
            "one alert, one playbook (%s): %d runs were started (%r by the worker that "
            "took over, %r by the one that was in its pass) and the note was written %d "
            "times: %r" % (record.id, len(runs), other[0], mine, len(notes), notes))
        # Not started, and not held back either: nothing is waiting to be tried again.
        assert mine["started"] == 0 and mine["held"] == 0, mine
        assert first.tick(clock.now)["started"] == 0 and len(runs_of(first, found.id)) == 1
    finally:
        second_app.store.close()
        first_app.store.close()


def test_two_workers_one_after_the_other(tmp_path):
    """The control: without the gap the second pass finds the run and starts nothing."""
    clock, ((first_app, first), (second_app, second)) = two_workers(tmp_path)
    try:
        triggered(first_app, first)
        found = raised(first_app, 60, "alice@example.com")
        clock.now = NOW + 120
        assert second.tick(clock.now)["started"] == 1
        assert first.tick(clock.now)["started"] == 0
        assert len(runs_of(first, found.id)) == 1
        assert len(notes_of(first_app, found.id)) == 1
    finally:
        second_app.store.close()
        first_app.store.close()


def test_a_person_who_runs_it_for_the_alert_in_that_gap_leaves_the_timer_nothing_to_start(
        tmp_path):
    """The same gap, the other way in: someone asks for the run through the second
    process after the timer of the first has looked."""
    clock, ((first_app, first), (second_app, second)) = two_workers(tmp_path)
    try:
        _dana, record = triggered(first_app, first)
        tomas = person(first_app, "tomas", "analyst")
        found = raised(first_app, 60, "alice@example.com")
        clock.now = NOW + 120
        other, real = after_the_look(
            first_app, lambda: second.run(caller(second_app, tomas), record.id, found.id))
        mine = first.tick(clock.now)
        first_app.store.count = real
        assert other and other[0]["trigger"] == "manual"
        assert mine["started"] == 0, mine
        assert [run["trigger"] for run in runs_of(first, found.id)] == ["manual"]
        assert len(notes_of(first_app, found.id)) == 1
    finally:
        second_app.store.close()
        first_app.store.close()


def in_progress(first_app, first, clock):
    """A run of two notes that exists and of which nothing has started."""
    dana, record = triggered(first_app, first, note_step(params={"note": FIRST}),
                             note_step(id="told", params={"note": SECOND}))
    found = raised(first_app, 60, "alice@example.com")
    clock.now = NOW + 120
    real = first.engine.advance
    first.engine.advance = lambda run_id, principal: first_app.store.get("playbook_runs",
                                                                         run_id)
    assert first.tick(clock.now)["started"] == 1
    first.engine.advance = real
    run = runs_of(first, found.id)[0]
    assert run["status"] == "running"
    return found, run["id"], dana, record


def while_a_step_is_on_its_way(service, act):
    """Let `act()` happen once, while `service` is carrying out a step for real."""
    real = service.engine.attempt
    seen = []

    def attempt(step, scope, key, dry, *args, **kwargs):
        if not dry and not seen:
            seen.append(None)
            seen[0] = act()
        return real(step, scope, key, dry, *args, **kwargs)

    service.engine.attempt = attempt
    return seen, real


def test_a_second_worker_does_not_start_the_next_step_while_the_first_step_is_on_its_way(
        tmp_path):
    clock, ((first_app, first), (second_app, second)) = two_workers(tmp_path)
    try:
        found, run_id, _dana, _record = in_progress(first_app, first, clock)
        system = Principal.system()
        seen, real = while_a_step_is_on_its_way(
            first, lambda: second.engine.advance(run_id, system))
        done = first.engine.advance(run_id, system)
        first.engine.attempt = real
        assert seen and seen[0].body["status"] == "running", (
            "the second worker left the run as %r while its first step was on its way"
            % seen[0].body["status"])
        assert done.body["status"] == "succeeded"
        assert notes_of(first_app, found.id) == [
            "First: look at alice@example.com", "Second: alice@example.com was told"]
    finally:
        second_app.store.close()
        first_app.store.close()


def test_a_step_two_workers_both_saw_waiting_is_done_by_the_one_that_took_it(tmp_path):
    """Both read the run when its first step had not started. The first takes the step;
    the second, going by what it read, comes to take it while it is on its way."""
    clock, ((first_app, first), (second_app, second)) = two_workers(tmp_path)
    try:
        found, run_id, _dana, _record = in_progress(first_app, first, clock)
        system = Principal.system()
        earlier = second_app.store.get("playbook_runs", run_id)
        real_get = second_app.store.get

        def what_it_read(kind, ident, *args, **kwargs):
            if kind == "playbook_runs" and ident == run_id:
                second_app.store.get = real_get          # once
                return earlier
            return real_get(kind, ident, *args, **kwargs)

        def the_second_comes():
            second_app.store.get = what_it_read
            return second.engine.advance(run_id, system)

        seen, real = while_a_step_is_on_its_way(first, the_second_comes)
        done = first.engine.advance(run_id, system)
        first.engine.attempt = real
        second_app.store.get = real_get
        notes = notes_of(first_app, found.id)
        assert seen and done.body["status"] == "succeeded"
        assert notes == ["First: look at alice@example.com",
                         "Second: alice@example.com was told"], (
            "two workers carried on with one run and its notes were written like this: %r"
            % notes)
    finally:
        second_app.store.close()
        first_app.store.close()


@pytest.mark.parametrize("saver", [0, 1], ids=["saved-in-this-process", "saved-in-the-other"])
def test_a_save_while_a_step_is_on_its_way_lets_the_run_of_the_earlier_version_do_no_more(
        tmp_path, saver):
    """A run is of the playbook as it was when it was asked for. Once the playbook is
    saved, that run does nothing more: the step that is on its way is not recalled, the
    step after it never starts, in whichever process the save is made."""
    clock, made = two_workers(tmp_path)
    (first_app, first), (second_app, _second) = made
    try:
        found, run_id, dana, record = in_progress(first_app, first, clock)
        system = Principal.system()
        seen, real = while_a_step_is_on_its_way(
            first, lambda: made[saver][1].update(record.id, {"approvals_required": 2},
                                                 actor=dana, partial=True))
        done = first.engine.advance(run_id, system)
        first.engine.attempt = real
        assert seen and seen[0].version == 2
        assert done.body["status"] == "cancelled" and done.body["playbook_version"] == 1
        assert [step["status"] for step in done.body["results"]] == ["succeeded", "skipped"]
        assert notes_of(first_app, found.id) == ["First: look at alice@example.com"]
    finally:
        second_app.store.close()
        first_app.store.close()


class Stopped(BaseException):
    """The worker process ends here."""


def test_a_run_handed_on_from_a_worker_that_stopped_is_carried_on_by_one_worker(tmp_path):
    """The run changes hands. The first worker takes the first step and stops before it
    is carried out. The second worker's timer picks the run up when nobody has touched
    it for three minutes and ends it. The first worker, back with what it knew, then
    starts nothing: no step is done by both."""
    clock, ((first_app, first), (second_app, second)) = two_workers(tmp_path)
    try:
        found, run_id, _dana, _record = in_progress(first_app, first, clock)
        system = Principal.system()
        knew = first_app.store.get("playbook_runs", run_id)
        real = first.engine.attempt

        def stop_here(step, scope, key, dry, *args, **kwargs):
            if not dry:
                raise Stopped()
            return real(step, scope, key, dry, *args, **kwargs)

        first.engine.attempt = stop_here
        with pytest.raises(Stopped):
            first.engine.advance(run_id, system)
        first.engine.attempt = real
        left = first_app.store.get("playbook_runs", run_id).body
        assert left["status"] == "running" and left["results"][0]["status"] == "running"

        clock.now = NOW + 120 + 181
        counts = second.tick(clock.now)
        assert counts["recovered"] == 1 and counts["started"] == 0, counts
        handed = second_app.store.get("playbook_runs", run_id)
        notes = notes_of(first_app, found.id)
        # A note is not repeated: the step is written off, the run ends there and
        # nothing was done.
        assert handed.body["status"] == "failed" and notes == []

        # The worker that stopped comes back and goes by the run as it read it.
        real_get = first_app.store.get

        def what_it_knew(kind, ident, *args, **kwargs):
            if kind == "playbook_runs" and ident == run_id:
                first_app.store.get = real_get       # once
                return knew
            return real_get(kind, ident, *args, **kwargs)

        first_app.store.get = what_it_knew
        again = first.engine.advance(run_id, system)
        first_app.store.get = real_get
        assert again.version == handed.version and again.body == handed.body
        assert notes_of(first_app, found.id) == notes
        assert len(runs_of(first, found.id)) == 1
    finally:
        second_app.store.close()
        first_app.store.close()
