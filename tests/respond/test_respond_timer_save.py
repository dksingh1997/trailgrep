"""Saving a playbook while the timer works through the alerts acts on no old alert.

What a user would lose otherwise: an administrator sees a playbook act on too much and
saves it with a narrower `match` and other steps while the timer is working through the
alerts of that pass. If the timer went on with the playbooks it read at the start and
`run` read the playbook again, every alert that was left would get a run of the SAVED
playbook: alerts raised before the save, which the saved `match` does not cover. The new
steps would act on old alerts.

What the docs promise (docs/site/respond/index.md, "Starting a playbook from an
alert"): Trailgrep runs the playbook once per alert, only for alerts raised after the
playbook was last saved and within the last hour, so saving a playbook never acts on old
alerts.

Nothing is timed: the save happens when the timer has finished the run of the first
alert, or at its first look, in this process or in another one.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from trailgrep.api.testing import FakeApp  # noqa: E402
from trailgrep.respond.service import RespondService  # noqa: E402
from trailgrep.store.records import timestamp  # noqa: E402
from respond_helpers import (NOW, Clock, Wire, alert, make, note_step, person,  # noqa: E402
                             playbook)

FIRST = "First version: look at {{ alert.group.user }}"
SECOND = "Second version: {{ alert.group.user }} is locked out"
NARROWER = {"match": {"severity": ["critical"]},
            "steps": [note_step(params={"note": SECOND})]}
OTHER_STEPS = {"steps": [note_step(params={"note": SECOND})]}


def triggered(app, service):
    dana = person(app, "dana", "admin")
    record = service.create(playbook(note_step(params={"note": FIRST}), trigger="alert",
                                     match={"severity": ["high"]}), actor=dana)
    return dana, record


def raised(app, seconds, user, **changes):
    return alert(app, time=timestamp(NOW + seconds), group={"user": user},
                 title="Session of %s used from two countries" % user, **changes)


def runs_of(service, alert_id):
    return service.runs(alert_id=alert_id)["items"]


def notes_of(app, alert_id):
    return [note["text"] for note in app.store.get("alerts", alert_id).body.get("notes") or []]


def of_the_saved_version(app, service, stored, alerts):
    """Every run of the saved version for one of `alerts`, with what it wrote."""
    wrong = []
    for found in alerts:
        for run in runs_of(service, found.id):
            if run["playbook_version"] == stored.version:
                wrong.append((found.body["group"]["user"], found.body["severity"],
                              found.body["time"], run["status"], notes_of(app, found.id)))
    return wrong


def save_after_the_first_run(service, save):
    """Let `save()` happen during the pass, when the run of the first alert is done."""
    real = service.run
    saved = []

    def run_then_the_save(*args, **kwargs):
        out = real(*args, **kwargs)
        if not saved:
            saved.append(save())
        return out

    service.run = run_then_the_save
    return saved, real


@pytest.mark.parametrize("changes", [NARROWER, OTHER_STEPS],
                         ids=["narrower-match", "other-steps"])
def test_a_save_during_the_pass_starts_no_run_of_the_saved_playbook_for_older_alerts(changes):
    app, service, clock, _wire = make()
    dana, record = triggered(app, service)              # saved at NOW, for severity high
    alerts = [raised(app, 60, "alice@example.com"), raised(app, 61, "bob@example.com")]
    clock.now = NOW + 120
    saved, real = save_after_the_first_run(
        service, lambda: service.update(record.id, changes, actor=dana, partial=True))
    counts = service.tick(clock.now)
    service.run = real

    stored = service.get(record.id)
    assert saved and stored.version == saved[0].version == 2
    assert stored.body["saved_at"] == timestamp(NOW + 120)
    wrong = of_the_saved_version(app, service, stored, alerts)
    assert not wrong, (
        "the playbook was saved at %s with %r (version %d); the same pass of the timer "
        "(%r) then started a run of that version for an alert raised before the save: %r"
        % (stored.body["saved_at"], sorted(changes), stored.version, counts, wrong))
    # Nor is it held back and logged pass after pass: the next pass starts nothing.
    clock.now = NOW + 150
    assert service.tick(clock.now)["started"] == 0
    assert not of_the_saved_version(app, service, stored, alerts)
    assert [notes_of(app, found.id) for found in alerts] == [
        ["First version: look at alice@example.com"], []]


def test_the_same_save_before_the_pass():
    """The control: saved before the timer looks, the playbook starts for neither alert."""
    app, service, clock, _wire = make()
    dana, record = triggered(app, service)
    alerts = [raised(app, 60, "alice@example.com"), raised(app, 61, "bob@example.com")]
    clock.now = NOW + 120
    service.update(record.id, NARROWER, actor=dana, partial=True)
    assert service.tick(clock.now)["started"] == 0
    assert [runs_of(service, found.id) for found in alerts] == [[], []]
    assert [notes_of(app, found.id) for found in alerts] == [[], []]


def test_a_save_at_the_first_look_of_the_pass_starts_nothing_in_that_pass():
    """One step earlier: the pass has read the playbooks and the alerts and has started
    nothing yet."""
    app, service, clock, _wire = make()
    dana, record = triggered(app, service)
    alerts = [raised(app, 60, "alice@example.com"), raised(app, 61, "bob@example.com")]
    clock.now = NOW + 120
    real = app.store.count
    saved = []

    def look_then_the_save(kind, filters=None, *args, **kwargs):
        seen = real(kind, filters, *args, **kwargs)
        if kind == "playbook_runs" and "alert_id" in (filters or {}) and not saved:
            saved.append(None)
            saved[0] = service.update(record.id, NARROWER, actor=dana, partial=True)
        return seen

    app.store.count = look_then_the_save
    counts = service.tick(clock.now)
    app.store.count = real
    stored = service.get(record.id)
    assert saved and stored.version == 2
    assert counts["started"] == 0, counts
    assert [runs_of(service, found.id) for found in alerts] == [[], []]
    assert [notes_of(app, found.id) for found in alerts] == [[], []]


def test_the_pass_after_the_save_starts_the_saved_playbook_for_a_new_alert_it_matches():
    """The save stops nothing that should start: an alert raised after it, which the
    saved match covers, gets a run of the saved version in the next pass."""
    app, service, clock, _wire = make()
    dana, record = triggered(app, service)
    old = [raised(app, 60, "alice@example.com"), raised(app, 61, "bob@example.com")]
    clock.now = NOW + 120
    saved, real = save_after_the_first_run(
        service, lambda: service.update(record.id, NARROWER, actor=dana, partial=True))
    service.tick(clock.now)
    service.run = real
    new = raised(app, 130, "carol@example.com", severity="critical")
    clock.now = NOW + 150
    assert saved and service.tick(clock.now)["started"] == 1
    assert [run["playbook_version"] for run in runs_of(service, new.id)] == [2]
    assert notes_of(app, new.id) == ["Second version: carol@example.com is locked out"]
    assert runs_of(service, old[1].id) == [] and notes_of(app, old[1].id) == []


def test_a_save_by_another_process_during_the_pass(tmp_path):
    """Two processes on one data directory: the timer runs in the first, the save is
    made through the second."""
    clock = Clock()
    made = []
    for _ in range(2):
        app = FakeApp(tmp_path, now=clock)
        wire = Wire()
        service = RespondService(app, transport=wire, sleep=wire.sleeps.append)
        app.services["respond"] = service
        made.append((app, service))
    (first_app, first), (second_app, second) = made
    try:
        dana, record = triggered(first_app, first)
        alerts = [raised(first_app, 60, "alice@example.com"),
                  raised(first_app, 61, "bob@example.com")]
        clock.now = NOW + 120
        saved, real = save_after_the_first_run(
            first, lambda: second.update(record.id, NARROWER, actor=dana, partial=True))
        counts = first.tick(clock.now)
        first.run = real
        stored = first.get(record.id)
        assert saved and stored.version == 2
        wrong = of_the_saved_version(first_app, first, stored, alerts)
        assert not wrong, (counts, wrong)
        assert notes_of(first_app, alerts[1].id) == []
    finally:
        second_app.store.close()
        first_app.store.close()
