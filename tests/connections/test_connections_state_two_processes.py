"""Two server processes on one data directory and the runtime state of a connection.

A process that only answers requests and the process that runs the connections both
open `connections.db`. A request writes to a connection's state too: a rotation and a
resume clear the error streak, a pushed request counts what it received, a cancel marks
a backfill. Each of those read the JSON object, changed it and wrote the whole object
back, under a lock that only the threads of one process share. Whatever the other
process had saved in between (the cursor of a poll) was undone, and the next poll read
the same events from the vendor again.

Now a change that reads before it writes is one transaction that takes the write lock
of the database first, so the second process waits and then reads what the first wrote.

A "process" here is what a process has of its own: a `RuntimeState` (or a whole service)
on the same file; two tests use a real second process. Nothing is timed. The second
actor is started right after the first one has read, and the first goes on when the
second has either finished (it was not made to wait: the fault) or stands in front of
the write lock.
"""

import json
import os
import subprocess
import sys
import threading
from urllib.parse import parse_qs, urlsplit

import pytest
from connections_conftest import Clock, no_feed_network

from trailgrep.api import Router
from trailgrep.api.routes import collect as collect_routes
from trailgrep.api.routes import connections as connection_routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.collect.transport import Response
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.connections.state import RuntimeState
from trailgrep.engine.fake import FakeEngine

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "src")
WAIT = 30.0
HOUR = 495000 * 3600.0


class Watched(object):
    """The database connection of a `RuntimeState`, with a word to the test before
    (`before`) and after (`after`) each statement."""

    def __init__(self, inner, before=None, after=None):
        self._inner, self._before, self._after = inner, before, after

    def execute(self, sql, *args):
        if self._before is not None:
            self._before(sql)
        found = self._inner.execute(sql, *args)
        if self._after is not None:
            self._after(sql)
        return found

    def __getattr__(self, name):
        return getattr(self._inner, name)


class Gap(object):
    """Runs `second` on a thread right after `first` (a `RuntimeState`) has read with a
    statement that starts with `read`, and lets `first` go on when `second` is over or
    has asked for the write lock (`other` is the `RuntimeState` it writes through)."""

    def __init__(self, first, read, second, other):
        self.read, self.second = read, second
        self.armed, self.failed = True, []
        self.thread = None
        self.over_or_waiting = threading.Event()
        first._db = Watched(first._db, after=self._after)
        other._db = Watched(other._db, before=self._before)

    def _before(self, sql):
        if sql.startswith("BEGIN IMMEDIATE"):
            self.over_or_waiting.set()

    def _after(self, sql):
        if not self.armed or not sql.startswith(self.read):
            return
        self.armed = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        assert self.over_or_waiting.wait(WAIT), "the second actor neither ended nor waited"

    def _run(self):
        try:
            self.second()
        except BaseException as err:  # noqa: BLE001 - shown by `finish`
            self.failed.append(err)
        finally:
            self.over_or_waiting.set()

    def finish(self):
        assert self.thread is not None, "the first actor never read"
        self.thread.join(WAIT)
        assert not self.thread.is_alive()
        assert not self.failed, repr(self.failed)


def _two(tmp_path):
    path = str(tmp_path / "connections.db")
    return RuntimeState(path), RuntimeState(path)


def _counted(name, amount):
    def change(body):
        body[name] = int(body.get(name) or 0) + amount
    return change


def test_a_field_one_process_sets_does_not_undo_what_another_saved_meanwhile(tmp_path):
    """What a rotation does last (clear the error streak) against the cursor a poll
    saves."""
    api, worker = _two(tmp_path)
    api.update("con_1", cursor={"value": "after-the-first-poll"}, consecutive_errors=3)
    gap = Gap(api, "SELECT body FROM connection_state",
              lambda: worker.update("con_1", cursor={"value": "after-the-second-poll"},
                                    pending=None), worker)
    api.update("con_1", consecutive_errors=None, auth_failures=None, last_error=None,
               next_run_at=None)
    gap.finish()
    assert api.get("con_1") == {"cursor": {"value": "after-the-second-poll"}}


def test_a_pushed_request_counted_in_one_process_keeps_the_cursor_of_the_other(tmp_path):
    api, worker = _two(tmp_path)
    api.update("con_1", cursor={"value": "after-the-first-poll"})
    gap = Gap(api, "SELECT body FROM connection_state",
              lambda: worker.update("con_1", cursor={"value": "after-the-second-poll"}),
              worker)
    api.mutate("con_1", _counted("received_total", 2))
    gap.finish()
    assert api.get("con_1") == {"cursor": {"value": "after-the-second-poll"},
                                "received_total": 2}


def test_two_processes_that_count_into_one_connection_lose_nothing(tmp_path):
    api, worker = _two(tmp_path)
    gap = Gap(api, "SELECT body FROM connection_state",
              lambda: worker.mutate("con_1", _counted("events_total", 5)), worker)
    api.mutate("con_1", _counted("events_total", 2))
    gap.finish()
    assert api.get("con_1") == {"events_total": 7}


@pytest.mark.parametrize("first", ["cancel", "progress"])
def test_a_cancel_and_the_progress_of_a_backfill_both_stay(tmp_path, first):
    """A cancel a request writes while the backfill writes its progress in another
    process: without `cancel_requested` the backfill would continue after a restart."""
    api, worker = _two(tmp_path)
    worker.update_backfill("bf_1", objects_done=1)

    def cancel(state):
        state.update_backfill("bf_1", cancel_requested=True)

    def progress(state):
        state.update_backfill("bf_1", objects_done=7, phase="reading")
    one, other = (cancel, progress) if first == "cancel" else (progress, cancel)
    gap = Gap(api, "SELECT body FROM backfill_progress", lambda: other(worker), worker)
    one(api)
    gap.finish()
    assert api.backfill("bf_1") == {"objects_done": 7, "phase": "reading",
                                    "cancel_requested": True}


def test_two_processes_that_count_the_first_events_of_an_hour_both_count(tmp_path):
    """Both find no row for the hour. The second to add one was refused by the
    database, and the request or the run it was part of failed."""
    api, worker = _two(tmp_path)
    gap = Gap(api, "SELECT lags FROM connection_hours",
              lambda: worker.add_hour("con_1", HOUR, lags=[2.0], events=4, bytes=40),
              worker)
    api.add_hour("con_1", HOUR, lags=[1.0], events=3, bytes=30)
    gap.finish()
    row, = api.hours("con_1", HOUR)
    assert (row["events"], row["bytes"], sorted(row["lags"])) == (7, 70, [1.0, 2.0])


def test_two_processes_that_measure_a_delay_in_one_window_both_count(tmp_path):
    api, worker = _two(tmp_path)
    gap = Gap(api, "SELECT events, samples FROM connection_delays",
              lambda: worker.add_delay("con_1", HOUR, [2.0], 2, "received"), worker)
    api.add_delay("con_1", HOUR, [1.0], 1, "received")
    gap.finish()
    window, = api.delay_windows("con_1", HOUR)
    assert (window["events"], sorted(window["samples"])) == (3, [1.0, 2.0])


def test_a_change_inside_a_change_is_one_transaction(tmp_path):
    state = RuntimeState(str(tmp_path / "connections.db"))

    def change(body):
        body["seen"] = state.get("con_1").get("cursor")
        state.update("con_2", noted=True)
    state.update("con_1", cursor="c1")
    assert state.mutate("con_1", change) == {"cursor": "c1", "seen": "c1"}
    assert state.get("con_2") == {"noted": True}


def test_a_change_that_fails_writes_nothing_and_leaves_the_state_usable(tmp_path):
    state = RuntimeState(str(tmp_path / "connections.db"))
    state.update("con_1", cursor="c1")

    def change(body):
        body["cursor"] = "never"
        state.update("con_2", noted=True)
        raise ValueError("no")
    with pytest.raises(ValueError):
        state.mutate("con_1", change)
    assert state.get("con_1") == {"cursor": "c1"} and state.get("con_2") == {}
    assert state.update("con_1", cursor="c2") == {"cursor": "c2"}
    other = RuntimeState(state.path)        # and the write lock was given back
    assert other.update("con_1", more=1) == {"cursor": "c2", "more": 1}


def test_state_in_memory_changes_the_same_way():
    state = RuntimeState()
    state.update("con_1", cursor="c1", pending={"keys": ["k"]})
    assert state.update("con_1", pending=None) == {"cursor": "c1"}
    assert state.mutate("con_1", _counted("events_total", 3))["events_total"] == 3
    state.add_hour("con_1", HOUR, events=2)
    state.add_hour("con_1", HOUR, events=3)
    assert state.hours("con_1", HOUR)[0]["events"] == 5


# ------------------------------------------------------------- a real second process

_OTHER_PROCESS = """
import sys
sys.path.insert(0, sys.argv[1])
from trailgrep.connections.state import RuntimeState


class Watched(object):
    def __init__(self, inner):
        self._inner = inner

    def execute(self, sql, *args):
        if sql.startswith("BEGIN IMMEDIATE"):
            print("waiting", flush=True)
        return self._inner.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._inner, name)


state = RuntimeState(sys.argv[2])
state._db = Watched(state._db)
state.update(sys.argv[3], cursor={"value": "after-the-second-poll"}, pending=None)
print("written", flush=True)
state.close()
"""


def test_a_real_second_process_keeps_what_it_saved_meanwhile(tmp_path):
    """The other process is started after this one has read. It says `waiting` when it
    asks for the write lock and `written` when its change is saved; this process goes
    on at the first word it says."""
    path = str(tmp_path / "connections.db")
    state = RuntimeState(path)
    state.update("con_1", cursor={"value": "after-the-first-poll"}, consecutive_errors=3)
    started, said = [], []

    def after(sql):
        if started or not sql.startswith("SELECT body FROM connection_state"):
            return
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", _OTHER_PROCESS, SRC, path, "con_1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        started.append(child)
        reader = threading.Thread(target=lambda: said.append(child.stdout.readline()),
                                  daemon=True)
        reader.start()
        reader.join(WAIT)
        assert said and said[0].strip() in ("waiting", "written"), (
            said, child.poll(), child.stderr.read() if child.poll() is not None else "")
    state._db = Watched(state._db, after=after)
    try:
        state.update("con_1", consecutive_errors=None, auth_failures=None,
                     last_error=None, next_run_at=None)
        assert started, "the other process was never started"
        _, errors = started[0].communicate(timeout=WAIT)
        assert started[0].returncode == 0, errors
    finally:
        for child in started:
            if child.poll() is None:
                child.kill()
    found = state.get("con_1")
    state.close()
    assert found == {"cursor": {"value": "after-the-second-poll"}}, (
        "one process cleared the error streak of a connection while another saved its "
        "new cursor, and the state is %r" % (found,))


# --------------------------------------------------- the requests, with two services


def okta_event(number, minute, second=0):
    return {"uuid": "uuid-%d" % number,
            "published": "2026-12-20T%02d:%02d:%02d.000Z" % (11 + minute // 60, minute % 60,
                                                              second),
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "alice@example.com", "displayName": "Alice Example"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


class Vendor(object):
    """The vendor's API: answers with its events at or after the `since` of a request."""

    def __init__(self):
        self.events = []
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        since = (parse_qs(urlsplit(request.url).query).get("since") or [""])[0][:19]
        found = [event for event in self.events if event["published"][:19] >= since]
        return Response(200, {}, json.dumps(found).encode("utf-8"))


class Process(object):
    """What one server process has of a data directory: its own store connection, its
    own connections service and with it its own connection to `connections.db`."""

    def __init__(self, data, clock, engine, vendor):
        self.app = FakeApp(str(data), engine=engine, now=clock,
                           config={"public_url": "https://trailgrep.example.test"})
        clients = Clients(self.app.config, collector_transport=vendor, clock=clock,
                          sleep=lambda seconds: None)
        clients.feed_transport = no_feed_network
        rules = os.path.join(str(data), "no-rule-packs")    # reading them takes seconds
        os.makedirs(rules, exist_ok=True)
        self.svc = ConnectionsService(self.app, clients=clients, rules_dir=rules)
        self.app.services["connections"] = self.svc
        self.router = Router()
        connection_routes.register(self.router)
        collect_routes.register(self.router)

    def api(self, method, url, body=None):
        return call(self.app, self.router, method, url, body)


def _uuids(engine):
    return sorted(event["uuid"] for event in engine.events(INDEX))


def _rotate(api, connection_id):
    return api.api("POST", "/v1/connections/%s/rotate" % connection_id,
                   {"config": {"api_token": "test-token-2-not-real"}})


def _resume(api, connection_id):
    return api.api("POST", "/v1/connections/%s/resume" % connection_id)


#: The request, the field its last write of the state names, and what comes before it.
REQUESTS = {"rotate": (_rotate, "auth_failures", None),
            "resume": (_resume, "next_list_at", "pause")}


@pytest.mark.parametrize("request_name", sorted(REQUESTS))
def test_a_request_in_one_process_does_not_undo_the_cursor_of_the_other(
        tmp_path, request_name):
    send, marks, before = REQUESTS[request_name]
    data = tmp_path / "data"
    data.mkdir()
    clock, engine, vendor = Clock(), FakeEngine(), Vendor()
    api = Process(data, clock, engine, vendor)        # serves requests, never ticks
    worker = Process(data, clock, engine, vendor)     # holds the lease: it ticks

    made = api.api("POST", "/v1/connections", dict(DRAFT, skip_checks=True))
    assert made.status == 201, made.json_body()
    connection_id = made.json_body()["id"]
    vendor.events = [okta_event(1, 50), okta_event(2, 55)]
    worker.svc.tick(clock.advance(10))
    assert _uuids(engine) == ["uuid-1", "uuid-2"]
    if before:
        assert api.api("POST", "/v1/connections/%s/%s" % (connection_id, before)
                       ).status == 200

    # Two more events at the vendor. The worker's next poll is due.
    vendor.events += [okta_event(3, 60, 30), okta_event(4, 60, 40)]
    clock.advance(70)

    # The request's last step sets fields of the state: a read and a write. The
    # worker's tick is started between the two.
    gap = Gap(api.svc.state, "SELECT body FROM connection_state",
              lambda: worker.svc.tick(clock.now), worker.svc.state)
    gap.armed = False
    real_update = api.svc.state.update

    def update(ident, **changes):
        gap.armed = ident == connection_id and marks in changes and gap.thread is None
        try:
            return real_update(ident, **changes)
        finally:
            gap.armed = False
            if gap.thread is not None:      # the rest of the request runs alone
                gap.thread.join(WAIT)
    api.svc.state.update = update
    try:
        answer = send(api, connection_id)
    finally:
        api.svc.state.update = real_update
    assert answer.status == 200, answer.json_body()
    gap.finish()
    assert _uuids(engine) == ["uuid-1", "uuid-2", "uuid-3", "uuid-4"]

    for _ in range(3):
        worker.svc.tick(clock.advance(70))
    stored = _uuids(engine)
    assert stored == ["uuid-1", "uuid-2", "uuid-3", "uuid-4"], (
        "the vendor has four events and the index holds %d: %r. The request answered by "
        "the other process wrote the connection's state back as it had read it, and the "
        "next poll read events from the vendor a second time." % (len(stored), stored))


def test_the_same_steps_one_after_the_other_store_each_event_once(tmp_path):
    """The control: the same requests and ticks without the overlap."""
    data = tmp_path / "data"
    data.mkdir()
    clock, engine, vendor = Clock(), FakeEngine(), Vendor()
    api = Process(data, clock, engine, vendor)
    worker = Process(data, clock, engine, vendor)
    made = api.api("POST", "/v1/connections", dict(DRAFT, skip_checks=True))
    connection_id = made.json_body()["id"]
    vendor.events = [okta_event(1, 50), okta_event(2, 55)]
    worker.svc.tick(clock.advance(10))
    vendor.events += [okta_event(3, 60, 30), okta_event(4, 60, 40)]
    clock.advance(70)
    worker.svc.tick(clock.now)
    assert _rotate(api, connection_id).status == 200
    for _ in range(3):
        worker.svc.tick(clock.advance(70))
    assert _uuids(engine) == ["uuid-1", "uuid-2", "uuid-3", "uuid-4"]
