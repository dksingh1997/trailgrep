"""A deletion of events whose request and whose check meet at the gate of the index.

A deletion is stored before its request takes the gate of the index and sends the
delete request, and it goes on without its request from that moment: a periodic check
that reads the list in between sends the delete request itself, and holds the gate
while the engine works on it. A request that had waited its time for the gate gave up
and said on the deletion that no delete request was sent: `failed`, nothing hidden, no
audit event. The engine had the request of the check, and removed the events of a
deletion that was listed as one that never happened.

A check now says on the deletion that it sends for it, in the change of the store that
finds the deletion pending. A request that gives up ends only a deletion that no check
took over, in one change of the store as well, so one of the two is first.

The tests stop one side at its step with an event, never with a sleep. The only wait
is the wait of a request for the gate, which is set short. The last test starts a real
second process on the same data directory and the same engine folder.
"""

import json
import os
import subprocess
import sys
import threading
import time

import pytest
from lifecycle_testlib import data, error, make_events
from test_lifecycle_deletion_list_processes import Process
from test_lifecycle_deletions import ALICE, URL, count

import trailgrep
from trailgrep.engine import EngineError
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import deletions, holds
from trailgrep.lifecycle.deletions import SETTING

SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
HOLD = "/v1/indexes/main/legal-hold"
REASON = "Erasure request 7"
#: How long a request waits for the gate in these tests before it gives up.
WAIT = 0.2
#: How long anything here may take before the test gives up.
PATIENCE = 60


class Killed(BaseException):
    """The process dies here: no `except Exception` may clean up."""


def ask(api, **options):
    """Preview, then ask for the deletion with the previewed count."""
    preview = data(api("POST", URL, dict(ALICE, dry_run=True)))
    return api("POST", URL, dict(ALICE, reason=REASON, confirm=preview["count"]), **options)


def stored(app):
    """The one deletion, as the store holds it."""
    [item] = app.store.get_setting(SETTING)["items"]
    return item


def asked(app):
    return [event for event in app.audit_log if event["action"] == "events.delete"]


def before_it_sends(monkeypatch, life, *steps):
    """Run `steps` once, on the thread of the request, when the request has stored its
    deletion and is about to take the gate of the index."""
    real = life.deletions._send
    ran = []

    def send(name, item, start, end, pending=False):
        if not pending and not ran:
            ran.append(True)
            for step in steps:
                step()
        return real(name, item, start, end, pending=pending)

    monkeypatch.setattr(life.deletions, "_send", send)


class Check(object):
    """The periodic check on a thread of its own. It starts when the request has
    stored its deletion and is about to take the gate, and it stands in the delete
    request it sends to the engine, with the gate held, until `finish`."""

    def __init__(self, monkeypatch, life, failure=None):
        self.inside, self.leave = threading.Event(), threading.Event()
        self.counts = []
        self.thread = threading.Thread(target=lambda: self.counts.append(life.deletions.tick()))
        real = FakeEngine.delete_matching
        check = self

        def delete_matching(engine, *args, **kwargs):
            if threading.current_thread() is check.thread:
                check.inside.set()
                assert check.leave.wait(PATIENCE)
                if failure is not None:
                    raise failure
            return real(engine, *args, **kwargs)

        def start():
            check.thread.start()
            assert check.inside.wait(PATIENCE), "the check never sent its delete request"

        monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
        before_it_sends(monkeypatch, life, start)

    def finish(self):
        self.leave.set()
        self.thread.join(PATIENCE)
        assert not self.thread.is_alive(), "the check never came back"
        return self.counts[0]


@pytest.fixture
def short_wait(monkeypatch):
    monkeypatch.setattr(holds, "GATE_WAIT_SECONDS", WAIT, raising=False)


# -------------------------------------------------------------------- the reported case


def test_a_request_that_gives_up_while_a_check_sends_for_it_is_not_a_failed_deletion(
        api, app, life, monkeypatch, short_wait):
    check = Check(monkeypatch, life)
    answer = ask(api)
    assert check.finish() == {"applied": 0, "requeued": 1, "pending": 0}
    tasks = len(app.engine.delete_tasks("main"))
    item = stored(app)
    assert tasks == 1
    assert (answer.status, item["state"]) == (201, "pending"), (
        "the request was answered %d and the deletion is %r with the note %r, yet the "
        "engine holds %d delete task of it"
        % (answer.status, item["state"], item["note"], tasks))
    made = data(answer)
    assert made["id"] == item["id"] and made["state"] == "pending" and made["count"] == 10
    assert item["opstamp"] is not None and count(api) == 20         # hidden meanwhile
    app.engine.mature()
    assert life.deletions.tick() == {"applied": 1, "requeued": 0, "pending": 0}
    assert stored(app)["state"] == "applied"
    assert len(app.engine.events("main")) == 20 and count(api) == 20


def test_that_deletion_has_the_audit_event_of_the_one_who_asked(
        api, app, life, user, monkeypatch, short_wait):
    ann = user("ann", "admin")
    check = Check(monkeypatch, life)
    ask(api, principal=ann)
    check.finish()
    app.engine.mature()
    life.deletions.tick()
    removed = 30 - len(app.engine.events("main"))
    found = asked(app)
    assert found, (
        "the engine removed %d events and the audit log holds %r: no event says who "
        "asked for it or why" % (removed, [event["action"] for event in app.audit_log]))
    [event] = found
    assert event["actor"] == ann.audit_actor() and event["target"] == "main"
    detail = event["detail"]
    assert detail["deletion_id"] == stored(app)["id"] and detail["reason"] == REASON
    assert detail["count"] == 10 and detail["query"] == "user.name=alice"
    # Written by the request, which did not send the delete request itself.
    assert detail["sent_by_check"] is True and "recovered" not in detail
    life.deletions.tick()
    assert len(asked(app)) == 1 and removed == 10
    assert [entry["action"] for entry in app.audit_log].count("events.delete_applied") == 1


# ------------------------------------------------------------------ the other order


def test_a_request_that_gives_up_first_ends_its_deletion_and_no_check_sends_for_it(
        api, app, life, short_wait):
    """The gate is held by something else for the whole wait of the request. No check
    took the deletion over, so it is ended, and a check that comes later sends
    nothing: that held before, and holds."""
    held, free = threading.Event(), threading.Event()

    def keep():
        with holds.gate(app, "main"):
            held.set()
            assert free.wait(PATIENCE)

    keeping = threading.Thread(target=keep)
    keeping.start()
    assert held.wait(PATIENCE)
    answer = ask(api)
    free.set()
    keeping.join(PATIENCE)
    assert answer.status == 503 and error(answer)["code"] == "index_busy"
    item = stored(app)
    assert item["state"] == "failed" and "No delete request was sent" in item["note"]
    assert "taken_over" not in item
    assert life.deletions.tick() == {"applied": 0, "requeued": 0, "pending": 0}
    assert app.engine.delete_tasks("main") == [] and asked(app) == []
    assert count(api) == 30                 # nothing is hidden by a deletion not made


# ------------------------------------------------------- the other ways a request gives up


def test_a_hold_found_after_a_check_sent_does_not_end_the_deletion_as_never_sent(
        api, app, life, monkeypatch):
    """The check sent the delete request, then the index was put under legal hold,
    then the request took the gate and found the hold. The engine has the task, which
    a hold cannot take back, so the deletion is not one for which nothing was sent."""
    checked, placed = [], []
    before_it_sends(
        monkeypatch, life,
        lambda: checked.append(life.deletions.tick()),
        lambda: placed.append(api("POST", HOLD, {"reason": "Litigation notice 2026-17"})))
    answer = ask(api)
    assert checked == [{"applied": 0, "requeued": 1, "pending": 0}]
    assert placed[0].status == 200
    tasks = len(app.engine.delete_tasks("main"))
    item = stored(app)
    assert tasks == 1
    assert (answer.status, item["state"]) == (201, "pending"), (
        "the request was answered %d and the deletion is %r with the note %r, yet the "
        "engine holds %d delete task of it"
        % (answer.status, item["state"], item["note"], tasks))
    assert data(answer)["note"].startswith(deletions.HELD)      # no further request leaves
    assert count(api) == 20
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and event["detail"]["sent_by_check"] is True
    app.engine.mature()                     # the engine applies the task it had
    assert len(app.engine.events("main")) == 20
    assert life.deletions.tick()["applied"] == 1 and len(asked(app)) == 1


def test_a_request_the_engine_turns_down_after_a_check_sent_keeps_the_events_hidden(
        api, app, life, monkeypatch):
    """The engine took the delete request of the check and turns the one of the
    request down. What the engine does with the first one is not known to the
    request, so the events are not shown again."""
    real = FakeEngine.delete_matching
    calls = []

    def delete_matching(engine, *args, **kwargs):
        calls.append(True)
        if len(calls) == 2:                 # 1: the check, 2: the request itself
            raise EngineError("engine returned 403: forbidden", status=403)
        return real(engine, *args, **kwargs)

    monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
    before_it_sends(monkeypatch, life, life.deletions.tick)
    answer = ask(api)
    tasks = len(app.engine.delete_tasks("main"))
    item = stored(app)
    assert tasks == 1 and len(calls) == 2
    assert item["state"] == "pending" and count(api) == 20, (
        "the deletion is %r with the note %r and %d events are shown, yet the engine "
        "holds %d delete task of it" % (item["state"], item["note"], count(api), tasks))
    assert answer.status == 502 and error(answer)["code"] == "deletion_unconfirmed"
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and "403" in event["detail"]["unconfirmed"]
    app.engine.mature()
    assert life.deletions.tick()["applied"] == 1
    assert len(app.engine.events("main")) == 20 and len(asked(app)) == 1


def test_a_check_whose_request_the_engine_did_not_confirm_keeps_the_events_hidden(
        api, app, life, monkeypatch, short_wait):
    """The request gave up while the check stood in the engine, and the engine then
    failed without an answer: some of the events may be gone."""
    check = Check(monkeypatch, life,
                  failure=EngineError("engine returned 503: no healthy node", status=503))
    answer = ask(api)
    assert check.finish() == {"applied": 0, "requeued": 0, "pending": 1}
    item = stored(app)
    assert (answer.status, item["state"], count(api)) == (201, "pending", 20), (
        "the request was answered %d, the deletion is %r and %d events are shown after "
        "a delete request that the engine did not confirm"
        % (answer.status, item["state"], count(api)))
    assert item["attempts"] == 1 and "did not confirm" in item["note"]
    assert len(asked(app)) == 1
    assert life.deletions.tick() == {"applied": 0, "requeued": 1, "pending": 0}
    app.engine.mature()
    assert life.deletions.tick()["applied"] == 1
    assert len(app.engine.events("main")) == 20 and len(asked(app)) == 1


def test_a_deletion_a_check_ended_stays_ended_when_its_request_gives_up(
        api, app, life, monkeypatch):
    """The index was removed in the engine itself while the request was on its way.
    The check found it gone and ended the deletion, with its audit event. The engine
    turns the request down: that must not turn a deletion that ended into a failed
    one."""
    checked = []
    before_it_sends(monkeypatch, life,
                    lambda: app.engine.delete_index("main"),
                    lambda: checked.append(life.deletions.tick()))
    answer = ask(api)
    assert checked == [{"applied": 1, "requeued": 0, "pending": 0}]
    assert answer.status >= 400
    item = stored(app)
    assert item["state"] == "applied", (
        "the deletion had ended as applied and is %r now, with the note %r"
        % (item["state"], item["note"]))
    assert item["note"] == "The index was deleted, and its events with it."
    assert [entry["action"] for entry in app.audit_log].count("events.delete_applied") == 1
    # Who asked for it is still told, by a check, once the request has had its time.
    life.deletions.tick(app.now() + deletions.AUDIT_WAIT_SECONDS)
    [event] = asked(app)
    assert event["detail"]["reason"] == REASON and event["detail"]["recovered"] is True


# ------------------------------------------------------------ the check, where it stands


def test_a_check_that_cannot_get_the_gate_counts_no_request_the_engine_left_open(
        api, app, life, monkeypatch, short_wait):
    """The same meeting the other way round: the request stands in the engine with the
    gate held, and the check gives up at the gate. It asked the engine nothing, so the
    deletion must not say that the engine did not confirm a delete request."""
    preview = data(api("POST", URL, dict(ALICE, dry_run=True)))
    inside, leave = threading.Event(), threading.Event()
    real = FakeEngine.delete_matching

    def delete_matching(engine, *args, **kwargs):
        inside.set()
        assert leave.wait(PATIENCE)
        return real(engine, *args, **kwargs)

    monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
    answers = []
    request = threading.Thread(target=lambda: answers.append(
        api("POST", URL, dict(ALICE, reason=REASON, confirm=preview["count"]))))
    request.start()
    assert inside.wait(PATIENCE)
    counts = life.deletions.tick()
    leave.set()
    request.join(PATIENCE)
    assert not request.is_alive() and answers[0].status == 201
    item = stored(app)
    assert (item["attempts"], item["note"], item["stuck"]) == (0, None, False), (
        "a deletion that went through says: %r" % (item["note"],))
    assert counts == {"applied": 0, "requeued": 0, "pending": 1}
    assert any("could not be checked" in line for line in app.logs)
    assert len(app.engine.delete_tasks("main")) == 1 and len(asked(app)) == 1


def test_a_check_that_cannot_note_that_it_sends_sends_nothing(api, app, life, monkeypatch):
    """The store cannot be written at the moment the check is about to send. A request
    that gives up then would find a deletion nobody took over, so the check must not
    send; and the engine, which was not asked, is not blamed."""
    real = FakeEngine.delete_matching
    dying = [True]

    def delete_matching(engine, *args, **kwargs):
        if dying:
            dying.pop()
            raise Killed()                  # the request is gone before it sent anything
        return real(engine, *args, **kwargs)

    monkeypatch.setattr(FakeEngine, "delete_matching", delete_matching)
    with pytest.raises(Killed):
        ask(api)
    write = app.store.set_setting

    def full(name, value, actor=None):
        if name == SETTING:
            raise OSError("database or disk is full")
        return write(name, value, actor=actor)

    app.store.set_setting = full
    counts = life.deletions.tick()
    app.store.set_setting = write
    item = stored(app)
    assert app.engine.delete_tasks("main") == []
    assert counts == {"applied": 0, "requeued": 0, "pending": 1}
    assert (item["state"], item["attempts"], item["note"]) == ("pending", 0, None)
    assert any("could not be checked" in line for line in app.logs)
    assert life.deletions.tick() == {"applied": 0, "requeued": 1, "pending": 0}
    assert len(app.engine.delete_tasks("main")) == 1 and stored(app)[deletions.TAKEN] is True


def test_what_the_check_notes_on_a_deletion_is_not_shown(api, app, life, monkeypatch):
    before_it_sends(monkeypatch, life, life.deletions.tick)
    answer = ask(api)
    assert answer.status == 201 and stored(app)[deletions.TAKEN] is True
    assert deletions.TAKEN not in data(answer)
    assert deletions.TAKEN not in data(api("GET", URL))["items"][0]
    assert len(asked(app)) == 1 and "sent_by_check" not in asked(app)[0]["detail"]


# ----------------------------------------------------------------- a real second process

CHILD = r'''
import json
import os
import sys
import time

mode, folder = sys.argv[1], sys.argv[2]

from trailgrep import lifecycle
from trailgrep.api import Router
from trailgrep.api.routes import indexes, query
from trailgrep.api.routes import lifecycle as lifecycle_routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.engine.chunk.engine import ChunkEngine

READY, GO = os.path.join(folder, "ready"), os.path.join(folder, "go")
URL = "/v1/indexes/main/deletions"


def data(response):
    body = response.body
    if not isinstance(body, (bytes, bytearray)):
        body = b"".join(body)
    return json.loads(body.decode("utf-8"))


def stand_still():
    """Say that this process is at its delete request, and wait to be told to go on."""
    if os.path.exists(READY):
        return
    with open(READY + ".part", "w") as out:
        out.write(str(os.getpid()))
    os.rename(READY + ".part", READY)
    limit = time.time() + 60
    while not os.path.exists(GO):
        if time.time() > limit:
            raise SystemExit("never told to go on")
        time.sleep(0.01)


engine = ChunkEngine(os.path.join(folder, "engine"), scan_workers=0)
app = FakeApp(data_dir=os.path.join(folder, "data"), engine=engine)
real = engine.delete_matching


def delete_matching(*args, **kwargs):
    stand_still()               # with the gate of the index held
    return real(*args, **kwargs)


engine.delete_matching = delete_matching
if mode == "check":
    out = {"deletions": lifecycle.get(app).tick()["deletions"]}
else:
    router = Router()
    for module in (query, indexes, lifecycle_routes):
        module.register(router)
    body = {"query": "user.name=alice"}
    preview = data(call(app, router, "POST", URL, dict(body, dry_run=True)))
    answer = call(app, router, "POST", URL, dict(body, reason="Erasure request of alice",
                                                 confirm=preview["count"]))
    out = {"status": answer.status, "opstamp": data(answer).get("opstamp")}
out["asked"] = [event["detail"] for event in app.audit_log
                if event["action"] == "events.delete"]
print(json.dumps(out))
engine.close()
'''


class Other(object):
    """A second process, standing in the delete request it sends to the engine: its
    periodic check (`check`), or a request for the deletion of the events of alice
    (`request`)."""

    def __init__(self, folder, mode="check"):
        self.folder = str(folder)
        env = dict(os.environ, PYTHONPATH=SOURCE, PYTHONDONTWRITEBYTECODE="1")
        self.process = subprocess.Popen(
            [sys.executable, "-B", "-c", CHILD, mode, self.folder], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        limit = time.time() + PATIENCE
        while not os.path.exists(os.path.join(self.folder, "ready")):
            if self.process.poll() is not None or time.time() > limit:
                self.stop()
                raise AssertionError("the second process never sent its delete request: %s"
                                     % self.process.stderr.read().decode("utf-8", "replace"))
            time.sleep(0.01)

    def go_on(self):
        """Let it finish, and return what it printed."""
        with open(os.path.join(self.folder, "go"), "w"):
            pass
        out, err = self.process.communicate(timeout=PATIENCE)
        assert self.process.returncode == 0, err.decode("utf-8", "replace")
        return json.loads(out.decode("utf-8").strip().splitlines()[-1])

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.communicate()


@pytest.fixture
def here(tmp_path):
    """This process, on a data directory and an engine folder that the second process
    opens as well."""
    os.makedirs(str(tmp_path / "data"))
    engine = ChunkEngine(str(tmp_path / "engine"), scan_workers=0)
    engine.create_index("main")
    engine.ingest("main", make_events(6))             # 2 each of alice, bob, carol
    made = Process(tmp_path / "data", engine)
    yield made
    made.close()
    engine.close()


@pytest.mark.skipif(getattr(holds, "fcntl", True) is None,
                    reason="this system has no POSIX file locks")
def test_a_request_here_that_gives_up_while_another_process_sends_keeps_its_deletion(
        here, tmp_path, monkeypatch, short_wait):
    started = []
    before_it_sends(monkeypatch, here.life, lambda: started.append(Other(tmp_path)))
    try:
        answer = here.ask("alice")          # it waits for the gate the other process has
        said = started[0].go_on()
    finally:
        for process in started:
            process.stop()
    assert said["deletions"] == {"applied": 0, "requeued": 1, "pending": 0}
    states = sorted(here.states().values())
    assert (answer.status, states) == (201, ["pending"]), (
        "the request was answered %d and the deletion is %r, and the other process "
        "sent its delete request" % (answer.status, states))
    assert here.tick() == {"applied": 1, "requeued": 0, "pending": 0}
    assert here.visible("alice") == 0 and here.visible("bob") == 2
    # The check of the other process left the audit event to the request, which was
    # at work: the one event is the one of the request.
    assert said["asked"] == []
    [event] = asked(here.app)
    assert event["detail"]["sent_by_check"] is True and "recovered" not in event["detail"]
