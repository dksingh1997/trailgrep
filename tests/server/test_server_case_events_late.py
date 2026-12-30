"""When a waiting case event is late: it has waited longer than the bound, and whoever
sends has had the chance to send it.

Health warns when case messages are late, so that messages that are not going out are
seen. It must not warn about a server that works:

- between two runs of the job that sends them, every five seconds, a message waits for
  less than that, and the bound is never under thirty seconds;
- a server that starts with messages left from before it stopped sends them in its
  first run. Until that run has ended they are old, and nothing is wrong.

Once the first run has ended, or, in a process that sends nothing itself, once the
period of the job and one whole run have gone by, an old message is one that is not
being sent, and health says so.

Every request goes through `App.handle`; the transport is a stand-in. The clock is the
test's own: nothing is timed.
"""

import sqlite3

import pytest
from server_testlib import ADMIN, Client, Clock, make_app

from trailgrep.server import casenotify, scheduler
from trailgrep.sinks.model import Response

SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service", "trailgrep.health.service")
ROUTES = ("core", "auth", "admin", "health")
HOURS = 3600.0
#: How long a process that sends nothing itself allows before an old event is late.
ALLOWED = scheduler.DRAIN_SECONDS + casenotify.RUN_SECONDS


class Recorder(object):
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(200, {}, b"ok")


class Server(object):
    """One server process on the data directory of the test."""

    def __init__(self, tmp_path, clock, first=True):
        self.clock = clock
        self.app = make_app(tmp_path, clock=clock, config={"scheduler": False},
                            service_modules=SERVICES, route_modules=ROUTES)
        for name in ("detect", "cases", "health"):
            if name not in self.app.services:
                pytest.skip("the app runs without the %s service here" % name)
        if self.app.store.get_by_unique("sinks", "secops-hook") is None:
            self.app.store.create("sinks", {
                "name": "secops-hook", "type": "webhook",
                "config": {"url": "https://hooks.example.com/secops-hook"}}, actor="usr_test")
        self.sent = Recorder()
        deliverer = self.app.services["detect"].deliverer
        deliverer.transport = self.sent
        deliverer.sleep = lambda seconds: None
        self.client = Client(self.app)
        answer = self.client.setup() if first else self.client.login(ADMIN)
        assert answer.status in (200, 201), answer.data()

    def open_cases(self, count):
        for number in range(count):
            self.app.services["cases"].create({"title": "Case %d" % number, "severity": "high"},
                                              actor="usr_root")

    def figures(self):
        answer = self.client.get("/v1/status")
        assert answer.status == 200, answer.data()
        return answer.json_body()["case_events"]

    def sinks(self):
        """The part of health about the destinations, read anew."""
        answer = self.client.get("/v1/health?refresh=true")
        assert answer.status == 200, answer.data()
        return [part for part in answer.json_body()["components"] if part["id"] == "sinks"][0]


def stopped_and_started(tmp_path, events, hours):
    """A server that got `events` case events, stopped before it sent them, and is
    started again `hours` later."""
    clock = Clock()
    before = Server(tmp_path, clock)
    before.open_cases(events)
    before.app.close()
    later = Clock()
    later.advance(hours * HOURS)
    return Server(tmp_path, later, first=False)


@pytest.fixture
def started(tmp_path):
    server = stopped_and_started(tmp_path, 3, 2)
    yield server
    server.app.close()


def test_between_two_runs_of_a_server_that_works_nothing_is_late(tmp_path, monkeypatch):
    """The bound at its least, and the job at its pace: a message waits for one period
    and is sent. Health never warns."""
    monkeypatch.setattr(casenotify, "LATE_SECONDS", casenotify.LATE_LEAST)
    assert casenotify.LATE_LEAST > scheduler.DRAIN_SECONDS
    server = Server(tmp_path, Clock())
    try:
        for _ in range(4):
            server.open_cases(2)
            server.clock.advance(scheduler.DRAIN_SECONDS)
            found = server.figures()
            assert (found["waiting"], found["late"]) == (2, False)
            assert found["oldest_seconds"] == scheduler.DRAIN_SECONDS
            assert server.sinks()["level"] == "ok"
            assert casenotify.drain(server.app) == 2
        assert server.figures()["waiting"] == 0 and len(server.sent.requests) == 8
    finally:
        server.app.close()


def test_a_server_that_starts_with_old_events_does_not_warn_before_its_first_run(started):
    found = started.figures()
    assert (found["waiting"], found["oldest_seconds"]) == (3, 2 * HOURS)
    assert found["late"] is False, (
        "the server has just started and has not had a run yet; it says that %d case "
        "events are late" % found["waiting"])
    part = started.sinks()
    assert part["level"] == "ok" and "case message" not in part["summary"], part["summary"]
    assert casenotify.drain(started.app) == 3            # the first run sends them
    assert started.figures()["waiting"] == 0 and started.sinks()["level"] == "ok"


def test_what_the_first_run_did_not_send_is_late_after_it(started):
    assert started.figures()["late"] is False
    assert casenotify.drain(started.app, batch=1, rounds=1) == 1     # a run that sends one
    found = started.figures()
    assert (found["waiting"], found["late"], found["sent"]) == (2, True, 1)
    part = started.sinks()
    assert part["level"] == "warn"
    assert part["summary"].endswith("2 case messages wait to be sent, the oldest for 2 hours")


def test_a_run_that_failed_was_the_chance(started):
    """The store refuses to take the event out, as a full disk does. The run ends with
    the error; the events are still there and they are old: that is a warning."""
    box = casenotify.outbox(started.app)

    def refused(seqs):
        raise sqlite3.OperationalError("database or disk is full")

    real, box.ack = box.ack, refused
    try:
        with pytest.raises(sqlite3.OperationalError):
            casenotify.drain(started.app)
    finally:
        box.ack = real
    found = started.figures()
    assert (found["waiting"], found["late"]) == (3, True)
    assert started.sinks()["level"] == "warn"


def test_a_process_that_sends_nothing_allows_for_the_period_and_one_run(started):
    """A process that does no background work never has a run of its own. It gives the
    one that does the time of the job's period and one whole run, counted from its own
    start, and then says what it sees."""
    started.clock.advance(ALLOWED - 1)
    assert started.figures()["late"] is False and started.sinks()["level"] == "ok"
    started.clock.advance(1)
    found = started.figures()
    assert (found["waiting"], found["late"]) == (3, True)
    assert found["oldest_seconds"] == 2 * HOURS + ALLOWED
    assert started.sinks()["level"] == "warn"


def test_an_event_that_grows_old_in_front_of_a_process_is_late_as_before(tmp_path):
    """Nothing changes for a process that has been there all along: an event that it
    saw arrive is late when the bound has gone by, with no run at all."""
    server = Server(tmp_path, Clock())
    try:
        server.open_cases(1)
        server.clock.advance(casenotify.LATE_SECONDS)
        assert server.figures()["late"] is False
        server.clock.advance(1)
        assert server.figures()["late"] is True and server.sinks()["level"] == "warn"
    finally:
        server.app.close()


def test_a_start_with_nothing_left_says_nothing(tmp_path):
    server = stopped_and_started(tmp_path, 0, 2)
    try:
        found = server.figures()
        assert (found["waiting"], found["oldest_seconds"], found["late"]) == (0, 0.0, False)
        assert server.sinks()["level"] == "ok"
    finally:
        server.app.close()
