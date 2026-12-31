"""A legal hold against what another process does to the index at the same moment.

Several server processes can share one data directory: the one that answers requests
and the one that works in the background, or two that answer requests. The record of
an index is in the store they share, so a lock inside one process keeps the other one
out of nothing. The gate of an index (`lifecycle.holds.gate`) is a lock file beside the
store's database for that reason.

Each test starts a second process on the same data directory and the same engine
folder, lets it stand still at the step in question (it writes a file and waits for
another one, no sleep decides anything), and sends the other request from this
process: it must still be waiting when the second process is told to go on.
"""

import json
import os
import signal
import subprocess
import sys
import threading
import time

import pytest
from lifecycle_testlib import data, error, lose_index, make_events

import trailgrep
from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.lifecycle import holds

pytestmark = pytest.mark.skipif(getattr(holds, "fcntl", True) is None,
                                reason="this system has no POSIX file locks")

SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
INDEX = "/v1/indexes/main"
HOLD = INDEX + "/legal-hold"
REASON = {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"}
#: How long the request of this process is given to answer while the other process
#: stands still. It must not answer at all; without the gate it answers at once.
EARLY = 0.5
#: How long anything here may take before the test gives up.
PATIENCE = 60

CHILD = r'''
import json
import os
import sys
import time

mode, folder = sys.argv[1], sys.argv[2]

from trailgrep.api import Router
from trailgrep.api.routes import indexes, lifecycle, query
from trailgrep.api.testing import FakeApp, call
from trailgrep.engine.chunk.engine import ChunkEngine

READY, GO = os.path.join(folder, "ready"), os.path.join(folder, "go")


def stand_still():
    """Say that this process is at the step, and wait to be told to go on."""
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


def slow(thing, name, only=None):
    real = getattr(thing, name)

    def step(*args, **kwargs):
        if only is None or args[:1] == (only,):
            stand_still()
        return real(*args, **kwargs)

    setattr(thing, name, step)


engine = ChunkEngine(os.path.join(folder, "engine"), scan_workers=0)
app = FakeApp(data_dir=os.path.join(folder, "data"), engine=engine)
router = Router()
for module in (query, indexes, lifecycle):
    module.register(router)

if mode == "delete":
    slow(engine, "delete_index")        # it looked at the hold and asks the engine
    answer = call(app, router, "DELETE", "/v1/indexes/main")
elif mode == "hold":
    slow(engine, "set_retention")       # it tells the engine, then writes the hold
    answer = call(app, router, "POST", "/v1/indexes/main/legal-hold",
                  {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"})
elif mode == "release":
    slow(engine, "set_retention")       # it read the record and tells the engine
    answer = call(app, router, "DELETE", "/v1/indexes/main/legal-hold",
                  {"reason": "Matter closed"})
elif mode == "connect":
    import types
    from trailgrep.connections.manager import ensure_index
    slow(engine, "create_index")        # it decided the period and asks the engine
    ensure_index(types.SimpleNamespace(app=app), "main", 7)
    answer = types.SimpleNamespace(status=200)
else:
    slow(app.store, "update", "indexes")    # it read the record and writes it back
    slow(app.store, "mutate", "indexes")
    answer = call(app, router, "PATCH", "/v1/indexes/main", {"description": "After"})
print(json.dumps({"status": answer.status}))
engine.close()
'''


class Other(object):
    """The second process, standing still at its step."""

    def __init__(self, folder, mode):
        self.folder = str(folder)
        env = dict(os.environ, PYTHONPATH=SOURCE, PYTHONDONTWRITEBYTECODE="1")
        self.process = subprocess.Popen(
            [sys.executable, "-B", "-c", CHILD, mode, self.folder], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        limit = time.time() + PATIENCE
        while not os.path.exists(os.path.join(self.folder, "ready")):
            if self.process.poll() is not None or time.time() > limit:
                self.stop()
                raise AssertionError("the second process never reached its step: %s"
                                     % self.process.stderr.read().decode("utf-8", "replace"))
            time.sleep(0.01)

    def go_on(self):
        """Let it finish, and return the status of its request."""
        with open(os.path.join(self.folder, "go"), "w"):
            pass
        out, err = self.process.communicate(timeout=PATIENCE)
        assert self.process.returncode == 0, err.decode("utf-8", "replace")
        return json.loads(out.decode("utf-8").strip().splitlines()[-1])["status"]

    def kill(self):
        """End it where it stands: nothing after its step runs."""
        os.kill(self.process.pid, signal.SIGKILL)
        self.process.communicate(timeout=PATIENCE)

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.communicate()


class Sent(object):
    """A request of this process, sent on a thread of its own."""

    def __init__(self, api, method, url, body=None):
        self.response = None
        self.error = None

        def run():
            try:
                self.response = api(method, url, body)
            except BaseException as err:  # noqa: BLE001 - kept for the test to look at
                self.error = err

        self.thread = threading.Thread(target=run)
        self.thread.start()

    def answered_within(self, seconds):
        self.thread.join(seconds)
        return not self.thread.is_alive()

    def done(self):
        self.thread.join(PATIENCE)
        assert not self.thread.is_alive(), "the request never came back"
        assert self.error is None, self.error
        return self.response


@pytest.fixture
def shared(tmp_path):
    """The app of this process, on a data directory and an engine folder that the
    second process opens as well."""
    os.makedirs(str(tmp_path / "data"))
    engine = ChunkEngine(str(tmp_path / "engine"), scan_workers=0)
    for name in ("main", "other"):
        engine.create_index(name)
        engine.ingest(name, make_events(6, tag=name))
    yield FakeApp(data_dir=str(tmp_path / "data"), engine=engine)
    engine.close()


@pytest.fixture
def api(shared):
    from trailgrep.api.routes import indexes, lifecycle, query
    router = Router()
    for module in (query, indexes, lifecycle):
        module.register(router)

    def send(method, url, body=None):
        return call(shared, router, method, url, body)
    return send


@pytest.fixture
def other(tmp_path):
    started = []

    def start(mode):
        started.append(Other(tmp_path, mode))
        return started[-1]

    yield start
    for process in started:
        process.stop()


def held(app, name="main"):
    record = app.store.find("indexes", name)
    return bool(record is not None and holds.view(record.body)["on"])


def test_a_hold_waits_for_the_deletion_of_the_index_that_another_process_is_making(
        api, shared, other):
    """Both answered 200, one in each process, and the index was gone."""
    deleting = other("delete")
    holding = Sent(api, "POST", HOLD, REASON)
    early = holding.answered_within(EARLY)
    assert deleting.go_on() == 200
    answer = holding.done()
    assert not shared.engine.index_exists("main")
    assert answer.status != 200, "a hold answered 200 for an index that was deleted"
    assert not early, "the hold answered while another process was deleting the index"
    assert answer.status == 404 and error(answer)["code"] == "not_found"
    assert shared.store.find("indexes", "main") is None, "a hold recorded for no index"


def test_a_deletion_is_refused_by_the_hold_that_another_process_is_writing(
        api, shared, other):
    holding = other("hold")
    deleting = Sent(api, "DELETE", INDEX)
    early = deleting.answered_within(EARLY)
    assert holding.go_on() == 200
    refused = deleting.done()
    assert shared.engine.index_exists("main"), "a held index was deleted"
    assert not early
    assert refused.status == 409 and error(refused)["code"] == "legal_hold"
    assert held(shared)


def test_a_change_of_the_description_in_another_process_keeps_a_hold_placed_here(
        api, shared, other):
    assert api("PATCH", INDEX, {"description": "Before"}).status == 200
    changing = other("describe")
    holding = Sent(api, "POST", HOLD, REASON)
    early = holding.answered_within(EARLY)
    assert changing.go_on() == 200
    assert holding.done().status == 200
    body = shared.store.get("indexes", "main").body
    assert body.get("legal_hold") is True and body["hold"]["reference"] == "MATTER-17", \
        "the other process wrote its copy of the record over the hold"
    assert body["description"] == "After" and not early
    assert api("DELETE", INDEX).status == 409


def test_a_period_saved_here_is_kept_when_another_process_releases_the_hold(
        api, shared, other):
    """The release wrote back the record it had read, without the period that was
    saved in between, and the engine got the old, shorter one."""
    assert api("PATCH", INDEX, {"retention_days": 30, "confirm": "main"}).status == 200
    assert api("POST", HOLD, REASON).status == 200
    releasing = other("release")
    changing = Sent(api, "PATCH", INDEX, {"retention_days": 365})
    early = changing.answered_within(EARLY)
    assert releasing.go_on() == 200
    assert changing.done().status == 200
    body = shared.store.get("indexes", "main").body
    assert body["retention_days"] == 365, "the release wrote its copy over the period"
    assert shared.engine.retention("main") == 365
    assert not held(shared) and not early


def test_a_hold_says_that_the_index_is_busy_when_another_process_keeps_it(
        api, shared, other, monkeypatch):
    monkeypatch.setattr(holds, "GATE_WAIT_SECONDS", 0.2, raising=False)
    deleting = other("delete")
    answer = api("POST", HOLD, REASON)
    assert answer.status == 503 and error(answer)["code"] == "index_busy"
    assert shared.store.find("indexes", "main") is None
    assert deleting.go_on() == 200
    assert api("POST", HOLD, REASON).status == 404


def test_the_gate_of_a_process_that_is_killed_is_free_again(api, shared, other):
    """It was killed with the gate held, before it asked the engine: the index is
    still there, and nothing has to be cleaned up before it can be held."""
    other("delete").kill()
    holding = Sent(api, "POST", HOLD, REASON)
    assert holding.answered_within(10), "the gate stayed with a process that is gone"
    answer = holding.done()
    assert answer.status == 200 and data(answer)["legal_hold"]["on"] is True
    assert shared.engine.index_exists("main") and held(shared)


def test_another_index_is_not_kept_waiting_by_the_process_that_has_this_one(
        api, shared, other):
    deleting = other("delete")
    holding = Sent(api, "POST", "/v1/indexes/other/legal-hold", REASON)
    assert holding.answered_within(10)
    assert holding.done().status == 200 and held(shared, "other")
    assert deleting.go_on() == 200


# ------------------------------------------------- the index is made by another process


def test_an_index_made_by_another_process_for_a_held_record_has_no_period(
        shared, api, other):
    """The record is in the store both processes share, so the process that makes the
    index reads the hold there."""
    assert api("POST", HOLD, REASON).status == 200
    lose_index(shared.engine, "main")           # the engine lost it; the record stays
    process = other("connect")                  # a connection there makes it again
    assert process.go_on() == 200
    assert shared.engine.index_exists("main")
    assert shared.engine.retention("main") is None, (
        "the engine holds a retention period for an index whose record is under legal "
        "hold")
    assert held(shared)
