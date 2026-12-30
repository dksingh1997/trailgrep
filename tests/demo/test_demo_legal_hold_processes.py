"""Removing the demo in one process against a legal hold placed in another.

`trailgrep demo --remove` on a data folder is a process of its own beside the server
that answers requests on the same folder, and two server processes can share a data
directory. The removal of the demo therefore takes the gates of its indexes, which are
lock files beside the store's database (`lifecycle.holds.gate`), like every other
deletion of an index.

Each test starts a second process on the same data directory and the same engine
folder. Where the order matters the second process stands still at its step (it writes
a file and waits for another one, no sleep decides anything), and the request of this
process must still be waiting when the second process is told to go on.
"""

import json
import os
import signal
import subprocess
import sys
import time

import pytest
from demo_hold_lib import EARLY, NAMES, NOW, PATIENCE, REASON, Sent, data, error, load_light

import trailgrep
from trailgrep import demo, lifecycle
from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.lifecycle import holds

pytestmark = pytest.mark.skipif(getattr(holds, "fcntl", True) is None,
                                reason="this system has no POSIX file locks")

SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
DEMO = "/v1/demo"

CHILD = r'''
import json
import os
import sys
import time

mode, folder = sys.argv[1], sys.argv[2]

from trailgrep.api import Router
from trailgrep.api.routes import demo as demo_routes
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


def slow(thing, name):
    real = getattr(thing, name)

    def step(*args, **kwargs):
        stand_still()
        return real(*args, **kwargs)

    setattr(thing, name, step)


engine = ChunkEngine(os.path.join(folder, "engine"), scan_workers=0)
app = FakeApp(data_dir=os.path.join(folder, "data"), engine=engine)
router = Router()
for module in (query, indexes, lifecycle, demo_routes):
    module.register(router)

if mode == "remove":
    answer = call(app, router, "DELETE", "/v1/demo")
elif mode == "remove-slowly":
    slow(engine, "delete_index")        # it has the indexes and asks for the first one
    answer = call(app, router, "DELETE", "/v1/demo")
else:
    slow(engine, "set_retention")       # it tells the engine, then writes the hold
    answer = call(app, router, "POST", "/v1/indexes/demo-endpoint/legal-hold",
                  {"reason": "Litigation notice 2026-17", "reference": "MATTER-17"})
body = answer.body
if not isinstance(body, (bytes, bytearray)):
    body = b"".join(body)
print(json.dumps({"status": answer.status, "body": json.loads(body.decode("utf-8"))}))
engine.close()
'''


class Other(object):
    """The second process. With `stands_still`, it is at its step when this returns."""

    def __init__(self, folder, mode, stands_still=True):
        self.folder = str(folder)
        env = dict(os.environ, PYTHONPATH=SOURCE, PYTHONDONTWRITEBYTECODE="1")
        self.process = subprocess.Popen(
            [sys.executable, "-B", "-c", CHILD, mode, self.folder], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        limit = time.time() + PATIENCE
        while stands_still and not os.path.exists(os.path.join(self.folder, "ready")):
            if self.process.poll() is not None or time.time() > limit:
                self.stop()
                raise AssertionError("the second process never reached its step: %s"
                                     % self.process.stderr.read().decode("utf-8", "replace"))
            time.sleep(0.01)

    def answer(self):
        """Let it finish, and return `{"status", "body"}` of its request."""
        with open(os.path.join(self.folder, "go"), "w"):
            pass
        out, err = self.process.communicate(timeout=PATIENCE)
        assert self.process.returncode == 0, err.decode("utf-8", "replace")
        return json.loads(out.decode("utf-8").strip().splitlines()[-1])

    def kill(self):
        """End it where it stands: nothing after its step runs."""
        os.kill(self.process.pid, signal.SIGKILL)
        self.process.communicate(timeout=PATIENCE)

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.communicate()


@pytest.fixture
def shared(tmp_path):
    """The app of this process with the light demo in it, on a data directory and an
    engine folder that the second process opens as well."""
    os.makedirs(str(tmp_path / "data"))
    engine = ChunkEngine(str(tmp_path / "engine"), scan_workers=0)
    app = FakeApp(data_dir=str(tmp_path / "data"), engine=engine, now=lambda: NOW)
    assert app.store is not None and app.auth is not None and lifecycle.get(app) is not None
    load_light(app, tmp_path / "data" / "demo" / "logs")
    yield app
    engine.close()


@pytest.fixture
def api(shared):
    from trailgrep.api.routes import demo as demo_routes
    from trailgrep.api.routes import indexes, query
    from trailgrep.api.routes import lifecycle as lifecycle_routes
    router = Router()
    for module in (query, indexes, lifecycle_routes, demo_routes):
        module.register(router)

    def send(method, url, body=None):
        return call(shared, router, method, url, body)

    assert send("GET", "/v1/indexes").status == 200 and send("GET", DEMO).status == 200
    return send


@pytest.fixture
def other(tmp_path):
    started = []

    def start(mode, stands_still=True):
        started.append(Other(tmp_path, mode, stands_still))
        return started[-1]

    yield start
    for process in started:
        process.stop()


def hold_of(name):
    return "/v1/indexes/%s/legal-hold" % name


def held(app, name):
    record = app.store.find("indexes", name)
    return bool(record is not None and holds.view(record.body)["on"])


def whole(app):
    return (sorted(app.engine.list_indexes()) == sorted(NAMES)
            and app.store.count("indexes") == 4 and app.store.count("connections") == 10
            and demo.status(app)["state"] == "ready")


def test_a_hold_waits_for_the_removal_of_the_demo_that_another_process_is_making(
        api, shared, other):
    """Both answered 200, one in each process, and the held index was gone."""
    removing = other("remove-slowly")
    holding = Sent(api, "POST", hold_of("demo-network"), REASON)    # the last one to go
    early = holding.answered_within(EARLY)
    gone = removing.answer()
    answer = holding.done()
    assert gone["status"] == 200 and gone["body"]["removed"]["indexes"] == 4
    assert shared.engine.list_indexes() == []
    assert answer.status != 200, \
        "a hold answered 200 for an index that the removal of the demo deleted"
    assert not early, "the hold answered while another process was removing the demo"
    assert answer.status == 404 and shared.store.count("indexes") == 0


def test_the_removal_in_another_process_is_refused_by_a_hold_placed_here(api, shared, other):
    assert api("POST", hold_of("demo-identity"), REASON).status == 200
    refused = other("remove", stands_still=False).answer()
    assert sorted(shared.engine.list_indexes()) == sorted(NAMES), "a held index was deleted"
    assert refused["status"] == 409 and refused["body"]["error"]["code"] == "legal_hold"
    assert refused["body"]["error"]["index"] == "demo-identity"
    assert whole(shared) and held(shared, "demo-identity")


def test_the_removal_waits_for_the_hold_that_another_process_is_writing(api, shared, other):
    holding = other("hold-slowly")
    removing = Sent(api, "DELETE", DEMO)
    early = removing.answered_within(EARLY)
    assert holding.answer()["status"] == 200
    refused = removing.done()
    assert sorted(shared.engine.list_indexes()) == sorted(NAMES), "a held index was deleted"
    assert not early
    assert refused.status == 409 and error(refused)["index"] == "demo-endpoint"
    assert whole(shared) and held(shared, "demo-endpoint")


def test_of_two_removals_in_two_processes_one_removes_the_demo_and_the_other_finds_it_gone(
        api, shared, other):
    first = other("remove-slowly")
    second = Sent(api, "DELETE", DEMO)
    early = second.answered_within(EARLY)
    gone = first.answer()
    late = second.done()
    assert gone["status"] == 200 and gone["body"]["removed"]["indexes"] == 4
    assert not early, "two processes removed the demo at the same moment"
    assert late.status == 200 and data(late)["removed"]["indexes"] == 0
    assert "nothing was left of it" in data(late)["line"]
    assert shared.engine.list_indexes() == [] and demo.status(shared)["state"] == "absent"


def test_a_removal_that_is_killed_gives_the_indexes_back_and_a_hold_then_stops_the_next(
        api, shared, other):
    """It was killed with every index of the demo in its hands, before it asked the
    engine for the first: nothing has to be cleaned up before one of them can be held,
    and the removal that is asked for next is refused."""
    other("remove-slowly").kill()
    assert sorted(shared.engine.list_indexes()) == sorted(NAMES)
    holding = Sent(api, "POST", hold_of("demo-network"), REASON)
    assert holding.answered_within(10), "the gates stayed with a process that is gone"
    assert holding.done().status == 200 and held(shared, "demo-network")
    refused = api("DELETE", DEMO)
    assert refused.status == 409 and error(refused)["index"] == "demo-network"
    assert sorted(shared.engine.list_indexes()) == sorted(NAMES)
    assert api("DELETE", hold_of("demo-network"), {"reason": "Matter closed"}).status == 200
    assert api("DELETE", DEMO).status == 200 and shared.engine.list_indexes() == []
