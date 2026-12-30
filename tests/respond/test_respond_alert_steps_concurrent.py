"""A playbook step and somebody else on one alert at the same moment.

Two built-in steps look at the alert before they act. `close_alert` leaves an alert that
is already closed alone, and `create_case` opens no second case for an alert that is in
one: it adds a note to that case. What a step saw must still be so when it writes, so
the look and the write are one store transaction. When they are not, a step that looked
a moment before an analyst closed the alert writes its own verdict and note over the
analyst's and reports that it closed the alert; and a step that looked a moment before
an analyst linked the alert to a case fails, which ends its run and skips the steps
after it.

Every test stops the step when it has read the alert and not yet acted, starts the other
writer, and lets the step go on when the other has finished or has found the store's
write lock taken. Nothing sleeps. Each test runs with two requests in one server
process and with two server processes on one data directory.
"""

import calendar
import threading

import pytest

from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.cases.service import create as create_cases
from trailgrep.engine.fake import FakeEngine
from trailgrep.respond import get_action
from trailgrep.respond.service import RespondService
from trailgrep.server.app import App
from trailgrep.store import Store
from trailgrep.store.errors import BusyError

NOW = calendar.timegm((2026, 12, 24, 10, 0, 0))
WAIT = 30              # seconds until a stuck test gives up; a good run waits for none
KEY = "0123456789abcdef0123456789abcdef"
SECRET = "test-secret-key-for-two-stores-0001"
PROCESSES = ["two requests in one process", "two processes on one data directory"]


def hold_first_after_its_read(store, kind):
    """Stop the thread named `first` when it has read a record of `kind` for the first
    time: it holds a copy now and has written nothing. Returns (reached, go)."""
    reached, go = threading.Event(), threading.Event()
    real = store._need_row
    held = []

    def need_row(conn, spec, record_id):
        row = real(conn, spec, record_id)
        if spec.name == kind and not held and threading.current_thread().name == "first":
            held.append(True)
            reached.set()
            assert go.wait(WAIT), "the step was never let go"
        return row

    store._need_row = need_row
    return reached, go


def tell_when_second_waits(store, moved):
    """Set `moved` when the thread named `second` finds the write lock of `store` taken."""
    real = store._begin

    def begin(conn, wait):
        if not wait or threading.current_thread().name != "second":
            return real(conn, wait)
        try:
            return real(conn, False)
        except BusyError:
            moved.set()
        return real(conn, True)

    store._begin = begin


def race(first, second, first_store, second_store):
    """Run `first` until it has read the alert, then `second` until it has finished or
    waits for the write lock, then let `first` go on. Returns what the two returned."""
    reached, go = hold_first_after_its_read(first_store, "alerts")
    moved = threading.Event()
    tell_when_second_waits(second_store, moved)
    out = {}

    def run(name, work, done):
        try:
            out[name] = work()
        except Exception as err:  # noqa: BLE001 - shown by the check below
            out[name] = err
        finally:
            done.set()

    threads = [threading.Thread(target=run, args=("first", first, reached), name="first"),
               threading.Thread(target=run, args=("second", second, moved), name="second")]
    threads[0].start()
    assert reached.wait(WAIT), "the step never read the alert"
    threads[1].start()
    assert moved.wait(WAIT), "the other writer neither finished nor waited"
    go.set()
    for thread in threads:
        thread.join(WAIT)
        assert not thread.is_alive(), "%s never finished" % thread.name
    for name in ("first", "second"):
        assert not isinstance(out[name], Exception), repr(out[name])
    return out["first"], out["second"]


def step(app, action, params, alert, requested_by="tomas"):
    """One step of a run, executed the way the engine executes it. `alert` is the copy
    the run took when it was requested. Returns (what the step gave back, its error in
    words or None)."""
    scope = {"alert": alert, "input": {}, "steps": {},
             "run": {"id": "run_%s" % requested_by, "requested_by": requested_by},
             "playbook": {"id": "pb_1", "name": "Contain a taken-over account"}}
    planned = {"action": action, "params": get_action(action).check(params)}
    actor = Principal("user", user_id="usr_%s" % requested_by, username=requested_by)
    kept, error = app.services["respond"].engine.attempt(planned, scope, KEY, False, actor)
    return kept["detail"], None if error is None else error.message


# -- the whole server -----------------------------------------------------------------


def server(tmp_path):
    made = App({"data_dir": str(tmp_path / "data")}, engine=FakeEngine(), clock=lambda: NOW,
               env={}, log=lambda message: None)
    for name in ("detect", "cases", "respond"):
        if name not in made.services:
            made.close()
            pytest.skip("the app runs without the %s service here" % name)
    return made


class World(object):
    """The server, once or twice on one data directory. The step runs in `app`; the
    other writer talks to `other`."""

    def __init__(self, tmp_path, processes):
        self.app = server(tmp_path)
        self.other = self.app if processes == PROCESSES[0] else server(tmp_path)

    def alert(self):
        """An open alert, made the way the detect service makes one."""
        return self.app.services["detect"].detections.add_alerted({
            "detection_id": "d_0001", "rule_id": "r1", "rule_name": "Key created",
            "severity": "high", "title": "Access key created for deploy-bot",
            "_time": "2026-12-24T09:00:00.000Z", "group": {"user": "deploy-bot"},
            "dedup_key": "k1", "count": 1})

    def stored(self, alert_id):
        return self.app.services["detect"].detections.get_alert(alert_id)

    def race(self, first, second):
        return race(first, second, self.app.store, self.other.store)

    def ask(self, method, path, body=None):
        return call(self.other, self.other.router, method, path, body)

    def close(self):
        if self.other is not self.app:
            self.other.close()
        self.app.close()


@pytest.fixture(params=PROCESSES)
def world(request, tmp_path):
    made = World(tmp_path, request.param)
    yield made
    made.close()


def test_a_verdict_given_while_a_step_closes_the_alert_is_not_written_over(world):
    alert = world.alert()
    (detail, error), verdict = world.race(
        lambda: step(world.app, "close_alert", {"resolution": "false_positive",
                                                "note": "Closed by the playbook"}, alert),
        lambda: world.ask("PATCH", "/v1/alerts/%s" % alert["id"],
                          {"status": "closed", "verdict": "true_positive",
                           "note": "Confirmed with the owner of the key"}))
    assert error is None and verdict.status == 200, (error, verdict.json_body())
    after = world.stored(alert["id"])
    notes = [note["text"] for note in after["notes"]]
    assert after["status"] == "closed" and after["resolution"] == "true_positive", after
    if detail == {"already_closed": True}:
        # the analyst closed it first, and the step left a closed alert alone
        assert notes == ["Confirmed with the owner of the key"]
        assert after["closed_by"] != "tomas"
    else:
        # the step closed an open alert, and then the analyst gave the verdict
        assert detail == {"closed": True}
        assert notes == ["Closed by the playbook", "Confirmed with the owner of the key"]
        assert after["closed_by"] == "tomas"


def test_an_alert_linked_to_a_case_while_a_step_opens_one_does_not_fail_the_step(world):
    alert = world.alert()
    made = world.ask("POST", "/v1/cases", {"title": "Keys of deploy-bot"})
    assert made.status == 201, made.json_body()
    theirs = made.json_body()["id"]
    (detail, error), linked = world.race(
        lambda: step(world.app, "create_case", {"title": "Key of {{ alert.group.user }}"},
                     alert),
        lambda: world.ask("POST", "/v1/cases/%s/alerts" % theirs, {"alerts": [alert["id"]]}))
    assert error is None, error
    holders = [record.id for record in world.app.store.list_all(
        "cases", {"alerts": {"contains": alert["id"]}})]
    assert holders == [world.stored(alert["id"])["case_id"]]
    if linked.status == 200:
        # the analyst was first: the step opened no case and left a note in theirs
        assert detail == {"case_id": theirs, "existing_case": True,
                          "title": "Keys of deploy-bot"}
        assert holders == [theirs] and world.app.store.count("cases") == 1
        assert len(world.app.store.get("cases", theirs).body["notes"]) == 1
    else:
        # the step was first: the analyst is told which case the alert is in
        assert linked.status == 409, linked.json_body()
        assert detail["case_id"] in linked.json_body()["error"]["message"]
        assert holders == [detail["case_id"]] and detail["title"] == "Key of deploy-bot"
        assert world.app.store.get("cases", theirs).body["alerts"] == []


# -- two runs, also on an install without the detect service ---------------------------


def bare(tmp_path, store=None):
    """An app without the detect service: there a step changes the alert record
    itself."""
    app = FakeApp(data_dir=str(tmp_path), now=lambda: NOW, store=store)
    app.services["respond"] = RespondService(app, transport=None, sleep=lambda seconds: None)
    app.services["cases"] = create_cases(app)
    return app


def shut(app):
    if isinstance(app, FakeApp):
        app.store.close()
    else:
        app.close()


@pytest.mark.parametrize("install", ["the whole server", "no detect service"])
@pytest.mark.parametrize("processes", PROCESSES)
def test_two_runs_that_close_one_alert_close_it_once(tmp_path, install, processes):
    """`close_alert` leaves a closed alert alone: of two runs, one closes the alert and
    the other finds it closed. The alert keeps the verdict and the note of the run
    that closed it."""
    make = server if install == "the whole server" else bare
    one = make(tmp_path)
    two = one if processes == PROCESSES[0] else make(tmp_path)
    try:
        if install == "the whole server":
            alert = one.services["detect"].detections.add_alerted({
                "detection_id": "d_0001", "rule_id": "r1", "rule_name": "Key created",
                "severity": "high", "title": "Access key created for deploy-bot",
                "_time": "2026-12-24T09:00:00.000Z", "group": {"user": "deploy-bot"},
                "dedup_key": "k1", "count": 1})
        else:
            made = one.store.create("alerts", {
                "rule_id": "r1", "rule_name": "Key created", "status": "open",
                "severity": "high", "title": "Access key created for deploy-bot",
                "group": {"user": "deploy-bot"}, "time": "2026-12-24T09:00:00.000000Z",
                "notes": []})
            alert = dict(made.body, id=made.id)
        (first, first_error), (second, second_error) = race(
            lambda: step(one, "close_alert", {"resolution": "false_positive",
                                              "note": "Closed by the run of tomas"}, alert),
            lambda: step(two, "close_alert", {"resolution": "true_positive",
                                              "note": "Closed by the run of dana"}, alert,
                         requested_by="dana"),
            one.store, two.store)
        assert first_error is None and second_error is None, (first_error, second_error)
        after = one.store.get("alerts", alert["id"]).body
        assert after["status"] == "closed"
        assert sorted([first, second], key=repr) == [{"already_closed": True},
                                                     {"closed": True}]
        closer = ("tomas", "false_positive") if first == {"closed": True} \
            else ("dana", "true_positive")
        assert (after["closed_by"], after["resolution"]) == closer
        assert [note["text"] for note in after["notes"]] == ["Closed by the run of %s"
                                                             % closer[0]]
    finally:
        if two is not one:
            shut(two)
        shut(one)


def test_a_step_that_waits_for_the_store_in_vain_says_so_and_changes_nothing(tmp_path):
    """The store lets one writer in at a time. A step that finds it taken for longer
    than it waits fails with the store's own words, as it did when only its write
    waited, and the alert is as it was."""
    one = bare(tmp_path)
    two = bare(tmp_path, Store(one.store.path, secret_key=SECRET, busy_timeout=0))
    try:
        made = one.store.create("alerts", {
            "rule_id": "r1", "rule_name": "Key created", "status": "open",
            "severity": "high", "title": "Access key created for deploy-bot",
            "group": {"user": "deploy-bot"}, "time": "2026-12-24T09:00:00.000000Z",
            "notes": []})
        alert = dict(made.body, id=made.id)
        with one.store.transaction():
            closed = step(two, "close_alert", {"resolution": "benign"}, alert)
            opened = step(two, "create_case", {"title": "Key of deploy-bot"}, alert)
        assert closed == ({}, "The alert was not changed: Another change is still being "
                              "written, so this one was not made. Try again in a moment.")
        assert opened == ({}, "The case was not opened: Another change is still being "
                              "written, so this one was not made. Try again in a moment.")
        assert one.store.get("alerts", made.id).body["status"] == "open"
        assert one.store.count("cases") == 0
    finally:
        shut(two)
        shut(one)
