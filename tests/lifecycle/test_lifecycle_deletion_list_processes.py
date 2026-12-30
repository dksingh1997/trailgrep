"""The list of deletions when several server processes share one data directory.

The list is one stored value. A process that takes an erasure request adds a deletion
to it, and the process that works in the background ends a deletion in it when the
engine has removed the events. Each of them has to change the list as it is stored at
that moment. A process that writes back the list it read a moment ago drops what
another process added in between: the request was answered 201, its events are shown
again, and nothing follows the deletion up.

In the first half each "process" is what a server process has of its own: a store
object on the shared database file, a lifecycle service with its own lock and its own
five-second copy of the list, and its own audit log. The search engine is the one both
talk to. One process is stopped at the moment it writes the list, and the other one
does its part on a thread: it is watched until it has finished or stands in front of
the store's one-writer lock, so no sleep decides an outcome.

The second half starts a real second process on the same data directory and the same
engine folder. It stands still at its write of the list (it writes a file and waits for
another one), and the request of this process must still be waiting when it goes on.
"""

import json
import os
import signal
import subprocess
import sys
import threading
import time

import pytest
from lifecycle_testlib import Clock, data, error, make_events

import trailgrep
from trailgrep import lifecycle
from trailgrep.api import Router
from trailgrep.api.testing import FakeApp, call
from trailgrep.engine.chunk.engine import ChunkEngine
from trailgrep.engine.fake import FakeEngine
from trailgrep.lifecycle import deletions
from trailgrep.lifecycle.deletions import SETTING

SOURCE = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
URL = "/v1/indexes/main/deletions"
#: How long a process must have stood in front of the store's lock to count as waiting.
EARLY = 0.3
#: How long anything here may take before the test gives up.
PATIENCE = 60


class Killed(BaseException):
    """The process dies here: no `except Exception` may clean up."""


def routes():
    from trailgrep.api.routes import indexes, query
    from trailgrep.api.routes import lifecycle as lifecycle_routes
    made = Router()
    for module in (query, indexes, lifecycle_routes):
        module.register(made)
    return made


class Waits(object):
    """Says when a store stands in front of the lock that lets one writer work."""

    def __init__(self, store):
        self.since = None
        real = store._begin

        def begin(conn, wait):
            self.since = time.monotonic()
            try:
                return real(conn, wait)
            finally:
                self.since = None

        store._begin = begin

    def waited(self, seconds):
        since = self.since
        return since is not None and time.monotonic() - since >= seconds


class Process(object):
    """One server process on the shared data directory."""

    def __init__(self, data_dir, engine, clock=None):
        self.app = FakeApp(data_dir=str(data_dir), engine=engine, now=clock)
        self.router = routes()
        self.life = lifecycle.get(self.app)
        self.waits = Waits(self.app.store)
        assert self.listed() == []      # every part of it is built before a thread runs

    def api(self, method, url, body=None):
        return call(self.app, self.router, method, url, body)

    def ask(self, who):
        """Preview, then ask for the deletion with the previewed count."""
        body = {"query": "user.name=%s" % who}
        preview = data(self.api("POST", URL, dict(body, dry_run=True)))
        return self.api("POST", URL, dict(body, reason="Erasure request of %s" % who,
                                          confirm=preview["count"]))

    def delete(self, who):
        response = self.ask(who)
        assert response.status == 201, data(response)
        return data(response)

    def tick(self):
        return self.life.tick()["deletions"]

    def states(self):
        """Deletion id -> state, as the store holds them."""
        return dict((item["id"], item["state"]) for item in data(self.api("GET", URL))["items"])

    def listed(self):
        return sorted(self.states())

    def visible(self, who):
        found = data(self.api("POST", "/v1/query", {
            "query": "_index=main user.name=%s | stats count() as n" % who, "start": "all"}))
        return found["rows"][0][0]

    def applied(self):
        return [event["detail"]["deletion_id"] for event in self.app.audit_log
                if event["action"] == "events.delete_applied"]

    def close(self):
        service = self.app.services.get("queryapi")
        if service is not None:
            service.stop()
        self.app.store.close()


class Meanwhile(object):
    """What another process does while one stands at a step. `start` returns once it
    is over or waits for the writer before it: `waited` says which."""

    def __init__(self, waits, act):
        self.waits, self.result, self.error, self.waited = waits, None, None, None

        def run():
            try:
                self.result = act()
            except BaseException as err:  # noqa: BLE001 - kept for the test to look at
                self.error = err

        self.thread = threading.Thread(target=run)

    def start(self):
        self.thread.start()
        limit = time.monotonic() + PATIENCE
        while self.thread.is_alive() and not self.waits.waited(EARLY):
            assert time.monotonic() < limit, "the other process neither ended nor waited"
            time.sleep(0.005)
        self.waited = self.thread.is_alive()

    def done(self):
        self.thread.join(PATIENCE)
        assert not self.thread.is_alive(), "the other process never came back"
        if self.error is not None:
            raise self.error
        return self.result


def at_the_write(process, act, nth=1, after=False):
    """Run `act` once, at the `nth` write of the list that `process` makes from now on:
    it has read the list and is about to write it (`after`: it has written it and has
    not finished the change)."""
    store = process.app.store
    real = store.set_setting
    seen = []

    def set_setting(name, value, actor=None):
        if name != SETTING:
            return real(name, value, actor=actor)
        seen.append(name)
        if len(seen) == nth and not after:
            act()
        written = real(name, value, actor=actor)
        if len(seen) == nth and after:
            act()
        return written

    store.set_setting = set_setting
    return seen


@pytest.fixture
def engine():
    made = FakeEngine()
    made.create_index("main", profile="lean")
    made.add("main", make_events())          # 30 events: 10 each of alice, bob, carol
    return made


@pytest.fixture
def pair(tmp_path, engine):
    """Two processes on one data directory: the one that takes requests, and the one
    that checks the deletions in the background."""
    clock = Clock()
    made = [Process(tmp_path / "data", engine, clock), Process(tmp_path / "data", engine, clock)]
    yield made
    for process in made:
        process.close()


def request_during_a_finish(pair, engine):
    """One process takes an erasure request while the other one ends a deletion: the
    request comes between the read and the write of the one that ends. Returns the
    first deletion, the second one, and whether the request had to wait."""
    taking, checking = pair
    first = taking.delete("alice")
    assert first["state"] == "pending" and first["count"] == 10
    engine.mature()                                   # the engine applied the first task
    request = Meanwhile(taking.waits, lambda: taking.delete("bob"))
    at_the_write(checking, request.start)
    assert checking.tick() == {"applied": 1, "requeued": 0, "pending": 0}
    second = request.done()
    assert second["state"] == "pending" and second["count"] == 10
    return first, second, request.waited


def test_a_deletion_taken_by_one_process_stays_listed_when_another_ends_one(pair, engine):
    taking, checking = pair
    first, second, waited = request_during_a_finish(pair, engine)
    states = taking.states()
    assert second["id"] in states, (
        "the request was answered 201 with the deletion %s and the list no longer knows "
        "it: the other process wrote the list back as it had read it" % second["id"])
    assert states == {first["id"]: "applied", second["id"]: "pending"}
    assert checking.states() == states
    assert waited, "the request did not wait for the process that was changing the list"


def test_the_events_of_that_deletion_stay_hidden_and_are_removed(pair, engine):
    taking, checking = pair
    first, second, _ = request_during_a_finish(pair, engine)
    # The engine has not applied the second task: it still holds the 10 events.
    assert len(engine.events("main")) == 20
    assert taking.visible("bob") == 0, "events of a pending deletion are shown again"
    checking.listed()       # a read of the stored list, as each process makes every 5 s
    assert len(lifecycle.pending_exclusions(["main"], app=checking.app)) == 1
    assert checking.visible("bob") == 0
    # And it is followed up: when the engine has caught up it ends, with its event.
    engine.mature()
    assert checking.tick() == {"applied": 1, "requeued": 0, "pending": 0}
    assert taking.states() == {first["id"]: "applied", second["id"]: "applied"}
    assert len(engine.events("main")) == 10
    assert sorted(checking.applied()) == sorted([first["id"], second["id"]])


def test_a_deletion_that_ended_stays_ended_when_a_request_writes_its_opstamp(pair, engine):
    """The other order: the process that takes a request has read the list (to note
    the opstamp of its delete task) while the other one ends an older deletion."""
    taking, checking = pair
    first = taking.delete("alice")
    engine.mature()
    check = Meanwhile(checking.waits, checking.tick)
    at_the_write(taking, check.start, nth=2)      # 1: the deletion is stored, 2: its opstamp
    second = taking.delete("bob")
    check.done()
    states = taking.states()
    assert states[first["id"]] == "applied", (
        "the deletion %s had ended and is %s again: its events were removed, and the "
        "filter is back in every query" % (first["id"], states[first["id"]]))
    assert states[second["id"]] == "pending" and check.waited
    assert checking.applied() + taking.applied() == [first["id"]]
    assert len(lifecycle.pending_exclusions(["main"], app=taking.app)) == 1
    engine.mature()
    checking.tick()
    assert taking.states() == {first["id"]: "applied", second["id"]: "applied"}
    assert sorted(checking.applied() + taking.applied()) == sorted([first["id"], second["id"]])


def test_two_requests_taken_by_two_processes_at_once_are_both_kept(pair, engine):
    one, two = pair
    other = Meanwhile(two.waits, lambda: two.delete("bob"))
    at_the_write(one, other.start)
    first = one.delete("alice")
    second = other.done()
    assert one.listed() == two.listed() == sorted([first["id"], second["id"]])
    assert other.waited
    assert one.visible("alice") == 0 and one.visible("bob") == 0
    assert two.visible("alice") == 0 and two.visible("bob") == 0
    assert len(engine.delete_tasks("main")) == 2


def test_the_limit_of_pending_deletions_counts_what_every_process_took(pair, engine,
                                                                       monkeypatch):
    """Each pending deletion is a clause of every query, so an index takes a limited
    number. Two processes that count at the same moment must not both fit under it."""
    monkeypatch.setattr(deletions, "MAX_PENDING", 1)
    one, two = pair
    other = Meanwhile(two.waits, lambda: two.ask("bob"))
    at_the_write(one, other.start)
    first = one.delete("alice")
    refused = other.done()
    assert refused.status == 409 and error(refused)["code"] == "too_many_pending", (
        "both requests were answered %d: every one of them counted before the other "
        "was stored" % refused.status)
    assert one.listed() == two.listed() == [first["id"]]
    # Nothing of the refused request is left: no delete task, no filter in the queries.
    assert len(engine.delete_tasks("main")) == 1
    assert one.visible("bob") == 10 and two.visible("bob") == 10


def test_two_processes_that_end_the_same_deletion_write_one_audit_event(pair, engine):
    one, two = pair
    first = one.delete("alice")
    engine.mature()
    other = Meanwhile(two.waits, two.tick)
    at_the_write(one, other.start)
    assert one.tick() == {"applied": 1, "requeued": 0, "pending": 0}
    assert other.done() == {"applied": 0, "requeued": 0, "pending": 0}
    assert one.states() == {first["id"]: "applied"}
    assert one.applied() + two.applied() == [first["id"]], (
        "the engine removed the events once and the audit log says so twice")


def test_a_check_that_began_before_a_deletion_ended_sends_nothing_for_it(pair, engine):
    """Once a deletion is applied it is over: events that are ingested later are new
    events. A check that read the list while the deletion was pending must not send a
    delete request for them, nor write its older view over the deletion."""
    one, two = pair
    first = one.delete("alice")
    engine.mature()
    real = engine.count_delete_query
    began, ran = [], []

    def count_delete_query(*args, **kwargs):
        if not began:               # the first count is the one of `one`
            began.append(True)
            ran.append(two.tick())                      # the other process ends it
            engine.add("main", make_events(3, tag="later", newest=one.app.now() - 30))
        return real(*args, **kwargs)

    engine.count_delete_query = count_delete_query
    assert one.tick() == {"applied": 0, "requeued": 0, "pending": 0}
    assert ran == [{"applied": 1, "requeued": 0, "pending": 0}]
    [shown] = data(one.api("GET", URL))["items"]
    assert shown["state"] == "applied" and shown["note"] is None and shown["rounds"] == 1
    assert len(engine.delete_tasks("main")) == 1, "a request was sent for an ended deletion"
    assert one.visible("alice") == 1 and two.visible("alice") == 1    # the new event
    assert one.applied() + two.applied() == [first["id"]]


def test_a_change_that_is_cut_short_leaves_the_list_and_this_process_as_they_were(pair,
                                                                                engine):
    """The process dies after it wrote the list and before the change was complete:
    nothing of it is in the store, and the deletion is ended later, once, with its
    audit event."""
    one, two = pair
    first = one.delete("alice")
    engine.mature()

    def die():
        raise Killed()

    at_the_write(one, die, after=True)
    with pytest.raises(Killed):
        one.tick()
    assert two.states() == {first["id"]: "pending"}
    assert one.life.deletions.items()[0]["state"] == "pending"
    assert one.applied() + two.applied() == []
    assert one.visible("alice") == 0 and two.visible("alice") == 0
    assert two.tick() == {"applied": 1, "requeued": 0, "pending": 0}
    assert one.states() == {first["id"]: "applied"}
    assert one.applied() + two.applied() == [first["id"]]


def test_in_one_process_the_same_two_changes_are_both_kept(tmp_path, engine):
    """What each process keeps alone, and kept before: the lock of its service makes
    the request wait for the change that is being written."""
    only = Process(tmp_path / "data", engine, Clock())
    try:
        first = only.delete("alice")
        engine.mature()
        request = Meanwhile(only.waits, lambda: only.delete("bob"))
        waiting = []

        def start_and_see_it_wait():
            request.thread.start()
            request.thread.join(EARLY)          # it cannot finish: the list is locked
            waiting.append(request.thread.is_alive())

        at_the_write(only, start_and_see_it_wait)
        assert only.tick()["applied"] == 1
        second = request.done()
        assert waiting == [True]
        assert only.states() == {first["id"]: "applied", second["id"]: "pending"}
        assert only.visible("bob") == 0
    finally:
        only.close()


def test_a_request_for_an_index_without_deletions_starts_the_list(pair):
    """The empty case: no list is stored yet when two processes take their first
    requests."""
    one, two = pair
    assert one.app.store.get_setting(SETTING, None) is None
    other = Meanwhile(two.waits, lambda: two.delete("carol"))
    at_the_write(one, other.start)
    first = one.delete("alice")
    second = other.done()
    assert one.listed() == sorted([first["id"], second["id"]])
    assert len(one.app.store.get_setting(SETTING)["items"]) == 2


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
from trailgrep.lifecycle.deletions import SETTING

READY, GO = os.path.join(folder, "ready"), os.path.join(folder, "go")
URL = "/v1/indexes/main/deletions"


def data(response):
    body = response.body
    if not isinstance(body, (bytes, bytearray)):
        body = b"".join(body)
    return json.loads(body.decode("utf-8"))


def stand_still():
    """Say that this process is at its write of the list, and wait to be told to go
    on."""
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
router = Router()
for module in (query, indexes, lifecycle_routes):
    module.register(router)
real = app.store.set_setting


def set_setting(name, value, actor=None):
    if name == SETTING:
        stand_still()
    return real(name, value, actor=actor)


app.store.set_setting = set_setting
if mode == "check":
    out = {"deletions": lifecycle.get(app).tick()["deletions"]}
else:
    body = {"query": "user.name=carol"}
    preview = data(call(app, router, "POST", URL, dict(body, dry_run=True)))
    answer = call(app, router, "POST", URL, dict(body, reason="Erasure request of carol",
                                                 confirm=preview["count"]))
    out = {"status": answer.status, "id": data(answer).get("id")}
print(json.dumps(out))
engine.close()
'''


class Other(object):
    """The second process, standing still at its write of the list."""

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
                raise AssertionError("the second process never reached its write: %s"
                                     % self.process.stderr.read().decode("utf-8", "replace"))
            time.sleep(0.01)

    def go_on(self):
        """Let it finish, and return what it printed."""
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


@pytest.fixture
def other(tmp_path):
    started = []

    def start(mode):
        started.append(Other(tmp_path, mode))
        return started[-1]

    yield start
    for process in started:
        process.stop()


def test_a_request_here_is_kept_when_another_process_ends_a_deletion(here, other):
    first = here.delete("alice")
    checking = other("check")           # it read the list and stands at its write
    request = Meanwhile(here.waits, lambda: here.delete("bob"))
    request.start()
    assert checking.go_on() == {"deletions": {"applied": 1, "requeued": 0, "pending": 0}}
    second = request.done()
    assert here.states() == {first["id"]: "applied", second["id"]: "pending"}, (
        "the other process wrote back the list it had read before this request")
    assert request.waited and here.visible("bob") == 0


def test_a_request_of_another_process_is_kept_when_a_deletion_ends_here(here, other):
    first = here.delete("alice")
    taking = other("request")           # its deletion is about to be stored
    check = Meanwhile(here.waits, here.tick)
    check.start()
    made = taking.go_on()
    assert made["status"] == 201
    assert check.done() == {"applied": 1, "requeued": 0, "pending": 0}
    assert here.states() == {first["id"]: "applied", made["id"]: "pending"}, (
        "a deletion that had ended is pending again, or the request of the other "
        "process is gone")
    assert check.waited and here.visible("carol") == 0
    assert here.applied() == [first["id"]]


def test_a_process_killed_at_its_write_leaves_the_list_whole_and_keeps_nobody_out(here,
                                                                                other):
    first = here.delete("alice")
    checking = other("check")
    checking.kill()                     # with the store's writer lock in its hands
    second = here.delete("bob")
    assert here.states() == {first["id"]: "pending", second["id"]: "pending"}
    assert here.tick() == {"applied": 2, "requeued": 0, "pending": 0}
    assert sorted(here.applied()) == sorted([first["id"], second["id"]])
