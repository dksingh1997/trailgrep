"""Two changes of the playbook settings at the same moment.

The settings are one stored value: the off switch with its reason, and how long a run
may wait for approval. `PUT /v1/playbooks/settings` changes the keys that are sent and
keeps the others. It read the value, changed its copy and wrote the copy back, with
nothing held in between. So a change of the expiry that was on its way when someone
turned the switch off wrote the switch back on: the person who stopped every response
action during an incident was answered 200, and playbooks ran on.

The read and the write are one store transaction now. The two requests take turns and
each keeps what the other one changed. `GET` also gives the `version` of the settings
and `PUT` takes it, for a caller that wants to be refused when anything changed since
it read: 409 `version_conflict`, the answer `PUT /v1/settings/{name}` gives.

A worker here has its own store connection on the shared data directory, as a server
process has. Nothing is timed: the second change is sent from inside the first.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from trailgrep.api.router import Router  # noqa: E402
from trailgrep.api.routes import playbooks as routes  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.respond.service import RespondService  # noqa: E402
from trailgrep.store import Store  # noqa: E402
from respond_helpers import Clock, Wire, alert, note_step, person, playbook  # noqa: E402

URL = "/v1/playbooks/settings"
SECRET = "test-secret-key-for-fake-app-0001"        # the key `FakeApp` gives its store


class Worker(object):
    """One server process: its own store connection, service and routes."""

    def __init__(self, tmp_path, clock, store=None):
        self.app = FakeApp(tmp_path, store=store, now=clock)
        wire = Wire()
        self.service = RespondService(self.app, transport=wire, sleep=wire.sleeps.append)
        self.app.services["respond"] = self.service
        self.router = Router()
        routes.register(self.router)

    def send(self, method, url, body=None, who=None):
        return call(self.app, self.router, method, url, body, principal=who)

    def settings(self):
        return self.send("GET", URL).json_body()


@pytest.fixture
def workers(tmp_path):
    """Two workers on one data directory. The second does not wait for a writer: where
    the first holds the write lock it is answered 503 `busy` at once."""
    clock = Clock()
    first = Worker(tmp_path, clock)
    waiting = Store(first.app.store.path, secret_key=SECRET, busy_timeout=0.0)
    second = Worker(tmp_path, clock, store=waiting)
    yield first, second
    waiting.close()
    first.app.store.close()


@pytest.fixture
def people(workers):
    app = workers[0].app
    return {"dana": person(app, "dana", "admin"), "erin": person(app, "erin", "admin"),
            "tomas": person(app, "tomas", "analyst")}


def inside(monkeypatch, owner, name, gap, when=None):
    """Run `gap()` once, right before the first call of `owner.name` that `when`
    accepts."""
    real, state = getattr(owner, name), {"ran": False}

    def wrapped(*args, **kwargs):
        if not state["ran"] and (when is None or when(*args, **kwargs)):
            state["ran"] = True
            gap()
        return real(*args, **kwargs)

    monkeypatch.setattr(owner, name, wrapped)
    return state


def runs_refused(worker, people):
    """True when a playbook that is asked to run is refused because the switch is off."""
    made = worker.send("POST", "/v1/playbooks", playbook(note_step()), people["dana"])
    assert made.status == 201, made.json_body()
    answer = worker.send("POST", "/v1/playbooks/%s/run" % made.json_body()["id"],
                         {"alert_id": alert(worker.app).id}, people["tomas"])
    return answer.status == 409 and answer.json_body()["error"]["code"] == "respond_disabled"


OFF = {"enabled": False, "reason": "Incident: stop every response action"}


def test_an_expiry_change_on_its_way_does_not_turn_the_switch_on_again(
        workers, people, monkeypatch):
    """Erin's change of the expiry has read the settings (the switch is on) and has not
    written yet. Dana, on another server process, turns the switch off."""
    first, second = workers
    answers = {}
    state = inside(monkeypatch, first.service.engine, "stamp", lambda: answers.update(
        off=second.send("PUT", URL, OFF, people["dana"])))

    changed = first.send("PUT", URL, {"approval_expiry_hours": 24}, people["erin"])

    assert state["ran"] and changed.status == 200, changed.json_body()
    off, now = answers["off"], first.settings()
    assert (off.status, now["enabled"], now["approval_expiry_hours"]) == (503, True, 24), (
        "the switch was turned off while a change of the expiry was between its read "
        "and its write: turning it off answered %d, the change of the expiry answered "
        "%d, and the switch is %s" % (off.status, changed.status,
                                      "on" if now["enabled"] else "off"))
    # She was told to send it again, and it holds: both changes are there.
    assert second.send("PUT", URL, OFF, people["dana"]).status == 200
    now = first.settings()
    assert (now["enabled"], now["reason"], now["approval_expiry_hours"]) == (
        False, OFF["reason"], 24)
    assert runs_refused(first, people)


def test_the_switch_turned_off_right_before_an_expiry_change_has_its_turn_stays_off(
        workers, people, monkeypatch):
    """The other order, on one server: Dana's request is answered in full while Erin's
    waits for its turn. Erin's change reads the settings when its turn comes."""
    first, _ = workers
    answers = {}
    state = inside(monkeypatch, first.app.store, "transaction", lambda: answers.update(
        off=first.send("PUT", URL, OFF, people["dana"])),
        when=lambda wait=True: bool(wait))

    changed = first.send("PUT", URL, {"approval_expiry_hours": 24}, people["erin"])

    assert state["ran"] and answers["off"].status == 200, answers["off"].json_body()
    now = first.settings()
    assert (changed.status, now["enabled"], now["approval_expiry_hours"]) == (200, False, 24), (
        "turning the switch off answered 200. The change of the expiry that had been "
        "let in before it then answered %d, and the switch is %s"
        % (changed.status, "on" if now["enabled"] else "off"))
    assert changed.json_body()["enabled"] is False and now["reason"] == OFF["reason"]
    assert runs_refused(first, people)


def test_the_settings_have_a_version(workers, people):
    first, _ = workers
    assert first.settings()["version"] == 0                 # nothing was ever stored
    changed = first.send("PUT", URL, {"approval_expiry_hours": 24, "version": 0},
                         people["dana"])
    assert changed.status == 200 and changed.json_body()["version"] == 1
    assert first.settings()["version"] == 1


def page_save(worker, view, who, **changes):
    """Change the settings as a page does that read them first: with the version it
    read them at, when the view gave one."""
    body = dict(changes)
    if "version" in view:
        body["version"] = view["version"]
    return worker.send("PUT", URL, body, who)


def test_a_change_from_a_version_that_is_gone_is_refused(workers, people):
    """Dana and Erin both read the settings. Dana turns the switch off; Erin, who read
    it as on and means to leave it on, sets it on with a new reason."""
    first, second = workers
    dana = erin = first.settings()
    assert page_save(first, dana, people["dana"], **OFF).status == 200
    events = len(first.app.audit_log) + len(second.app.audit_log)

    late = page_save(second, erin, people["erin"], enabled=True, reason="Tested the switch")

    now = first.settings()
    assert (late.status, now["enabled"], now["reason"]) == (409, False, OFF["reason"]), (
        "the change from the settings as they were before answered %d: the switch is %s"
        % (late.status, "on" if now["enabled"] else "off"))
    refused = late.json_body()["error"]
    assert (refused["code"], refused["expected"], refused["actual"]) == (
        "version_conflict", 0, 1)
    assert len(first.app.audit_log) + len(second.app.audit_log) == events
    assert now["changed_by"] == "dana" and now["version"] == 1


@pytest.mark.parametrize("wrong", ["1", 1.5, True])
def test_a_version_that_is_not_a_whole_number_is_refused(workers, people, wrong):
    first, _ = workers
    refused = first.send("PUT", URL, dict(OFF, version=wrong), people["dana"])
    assert refused.status == 400, refused.json_body()
    problem = refused.json_body()["error"]
    assert problem["field"] == "version" and "integer" in problem["message"], problem
    assert first.settings()["enabled"] is True


def test_a_version_alone_changes_nothing(workers, people):
    first, _ = workers
    refused = first.send("PUT", URL, {"version": 0}, people["dana"])
    assert refused.status == 400 and first.settings()["version"] == 0


def test_without_a_version_each_change_keeps_what_the_other_one_set(workers, people):
    """A change that sends only its own key needs no version: it is made on what is
    stored when its turn comes."""
    first, second = workers
    assert first.send("PUT", URL, OFF, people["dana"]).status == 200
    assert second.send("PUT", URL, {"approval_expiry_hours": 48}, people["erin"]).status == 200
    now = first.settings()
    assert (now["enabled"], now["approval_expiry_hours"], now["version"]) == (False, 48, 2)
