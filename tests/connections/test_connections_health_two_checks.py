"""Two checks of one connection's health at the same moment hand one detection over.

The health of a connection is looked at by the tick of the process that runs the
connections, by the tick of a process that is losing or taking over that part, and by
every request that pauses, resumes or rotates the connection, in any process. A check
read the open episodes, handed a detection over for a condition that had none, and
wrote the episodes back afterwards. Two checks at the same moment both found no
episode: both handed a detection over, each with its own id, so two alerts were opened
and every sink was told twice. The end of a condition was handed over twice in the
same way, and whoever wrote last wrote over what the other had written.

Now every step of an episode is taken inside one transaction of the runtime state,
which one check gets (`trailgrep.connections.monitor`).

The first tests use two real processes. Each stops inside the detect service, at the
moment it hands something over, until the test has seen what both of them do. The
others put the second check exactly where it hurts: while the first one is handing
its detection over.
"""

import fcntl
import os
import sqlite3
import subprocess
import sys
import threading

import pytest
from connections_conftest import Detect, no_feed_network

import trailgrep
from trailgrep.connections import Clients, ConnectionsService, health, monitor
from trailgrep.connections import service as service_module

HOUR = 3600
QUIET, AUTH, EXPIRING = (health.QUIET, health.AUTH_FAILED, health.CREDENTIAL_EXPIRING)
PUSH = {"source_type": "custom:json", "method": "push", "name": "App logs",
        "expected_cadence": "30m"}
# Quiet after half an hour, and its credential expires in five days.
PULL = {"source_type": "okta:system", "method": "pull", "name": "Okta", "skip_checks": True,
        "expected_cadence": "30m", "credential_expires_at": "2026-12-25T12:00:00Z",
        "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}
SRC = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
ENV = dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1")
WAIT = 60

#: A process with its own connections service on the data directory it is told. For
#: every time it reads on its input it checks the health of the connections at that
#: time and says how many changes the check made. Its detect service says what it is
#: handed, and then waits at the gate: a file the test holds a lock on.
CHECKER = r"""
import fcntl, sys
from trailgrep.api.testing import FakeApp
from trailgrep.connections import Clients, ConnectionsService

data_dir, rules_dir, gate_path = sys.argv[1:4]
gate = open(gate_path, "rb")
clock = {"now": 0.0}


def at_the_gate(said):
    print(said, flush=True)
    fcntl.flock(gate, fcntl.LOCK_SH)
    fcntl.flock(gate, fcntl.LOCK_UN)


class Detect(object):
    def raise_system(self, detection):
        at_the_gate("hands over %s" % (detection["detection_id"],))

    def clear_system(self, rule_id, group):
        at_the_gate("hands over the end of %s" % (rule_id,))


app = FakeApp(data_dir, now=lambda: clock["now"])
app.services["detect"] = Detect()
service = ConnectionsService(app, clients=Clients(app.config, clock=app.now),
                             rules_dir=rules_dir)
print("ready", flush=True)
for line in sys.stdin:
    clock["now"] = float(line)
    print("checked: %d" % (len(service.check_health(clock["now"])),), flush=True)
"""


class Checkers(object):
    """Two real processes that check the health of the connections of one data
    directory. `check` lets both begin, sees what each does first, lets them go on
    and returns everything each of them said."""

    def __init__(self, data_dir, rules_dir, folder):
        gate_path = os.path.join(str(folder), "gate")
        open(gate_path, "wb").close()
        self.gate = open(gate_path, "rb")
        self.children = [subprocess.Popen(
            [sys.executable, "-B", "-c", CHECKER, str(data_dir), rules_dir, gate_path],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV, universal_newlines=True)
            for _ in range(2)]
        # A process that hangs must not hold the test: after WAIT seconds they are
        # killed, and the test fails on the answer that did not come.
        self.watch = threading.Timer(WAIT, self.kill)
        self.watch.daemon = True
        self.watch.start()
        up = [child.stdout.readline().strip() for child in self.children]
        assert up == ["ready", "ready"], up

    def check(self, times):
        fcntl.flock(self.gate, fcntl.LOCK_EX)
        try:
            for child, when in zip(self.children, times):
                child.stdin.write("%r\n" % (when,))
                child.stdin.flush()
            # Each of them says one thing and then stands: at the gate with what it
            # hands over, or at the end of its check.
            said = [[child.stdout.readline().strip()] for child in self.children]
        finally:
            fcntl.flock(self.gate, fcntl.LOCK_UN)
        for child, lines in zip(self.children, said):
            while not lines[-1].startswith("checked"):
                line = child.stdout.readline()
                assert line, "a checker ended after %r" % (lines,)
                lines.append(line.strip())
        return said

    def kill(self):
        for child in self.children:
            child.kill()

    def close(self):
        self.watch.cancel()
        for child in self.children:
            if child.poll() is None:
                child.stdin.close()            # the end of its input ends the process
                try:
                    child.wait(WAIT)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(WAIT)
            child.stdout.close()
        self.gate.close()


def _service(app, clock, transport, rules):
    clients = Clients(app.config, collector_transport=transport, clock=clock,
                      sleep=lambda seconds: None)
    clients.feed_transport = no_feed_network
    return ConnectionsService(app, clients=clients, rules_dir=rules)


@pytest.fixture
def rules(tmp_path):
    """A folder without rule packs: nothing here is about them."""
    folder = tmp_path / "rules"
    folder.mkdir()
    return str(folder)


@pytest.fixture
def svc(app, clock, transport, rules):
    service = _service(app, clock, transport, rules)
    app.services["connections"] = service
    return service


@pytest.fixture
def other(app, clock, transport, rules):
    """The connections service of a second process on the same data directory: its
    own handle on the runtime state. The detect service is the one of the test, so
    what either of them hands over is counted in one place."""
    return _service(app, clock, transport, rules)


@pytest.fixture
def checkers(app, svc, rules, tmp_path):
    started = []

    def start():
        started.append(Checkers(app.config["data_dir"], rules, tmp_path))
        return started[-1]
    yield start
    for group in started:
        group.close()


def arrive(svc, connection_id, when):
    """What the runner records when a run brought an event at `when`."""
    svc.state.add_hour(connection_id, when, events=1, bytes=400, arrivals=1)

    def change(state):
        state.setdefault("first_arrival_at", when)
        state["last_arrival_at"] = when
        state["last_event_time"] = when - 20
        state["events_total"] = state.get("events_total", 0) + 1
    svc.state.mutate(connection_id, change)


def quiet(api, svc, clock, draft=PUSH):
    """A connection that sent an event an hour ago and was expected every half hour."""
    made = api("POST", "/v1/connections", draft)
    assert made.status == 201, made.json_body()
    arrive(svc, made.json_body()["id"], clock.now)
    clock.advance(HOUR)
    return made.json_body()["id"]


def episodes(svc, connection_id):
    return svc.state.get(connection_id).get("episodes") or {}


class Meanwhile(Detect):
    """The detect service of the other tests. While it is handed its first detection
    (`at="raise"`) or the first end of one (`at="clear"`), it calls `then`: what
    another check does at that moment."""

    def __init__(self, then=None, at="raise"):
        Detect.__init__(self)
        self.then, self.at = then, at

    def _meanwhile(self, step):
        if step == self.at and self.then is not None:
            then, self.then = self.then, None
            then()

    def raise_system(self, detection):
        self._meanwhile("raise")
        Detect.raise_system(self, detection)

    def clear_system(self, rule_id, group):
        self._meanwhile("clear")
        Detect.clear_system(self, rule_id, group)


class Stopped(BaseException):
    """The process stopped here. Not an `Exception`: nothing in the check catches it."""


# --- two real processes -------------------------------------------------------------------


def test_two_processes_that_check_at_the_same_moment_hand_one_detection_over(
        app, api, svc, clock, checkers):
    connection_id = quiet(api, svc, clock)
    both = checkers()
    said = both.check([clock.now, clock.now + 1])
    handed = [line for lines in said for line in lines if line.startswith("hands over")]
    assert len(handed) == 1, (
        "one source went quiet once, and two processes said:\n%s"
        % "\n".join("  " + ", ".join(lines) for lines in said))
    assert sorted(lines[-1] for lines in said) == ["checked: 0", "checked: 1"]
    episode = episodes(svc, connection_id)[QUIET]
    assert handed == ["hands over %s" % (episode["detection_id"],)]
    assert episode["delivered_to"] == "detect" and episode["detection"] is None
    # And nothing more at the checks after that, by either of them.
    for later in (60, 120):
        said = both.check([clock.now + later, clock.now + later + 1])
        assert said == [["checked: 0"], ["checked: 0"]], said


def test_two_processes_hand_the_end_of_a_condition_over_once(app, api, svc, clock, checkers):
    connection_id = quiet(api, svc, clock)
    both = checkers()
    both.check([clock.now, clock.now + 1])
    arrive(svc, connection_id, clock.advance(60))            # the source sends again
    said = both.check([clock.now + 1, clock.now + 2])
    ended = [line for lines in said for line in lines if line.startswith("hands over")]
    assert ended == ["hands over the end of %s" % (QUIET,)], said
    assert sorted(lines[-1] for lines in said) == ["checked: 0", "checked: 1"]
    assert episodes(svc, connection_id) == {}


# --- a second check while the first hands its detection over -----------------------------

#: Every check has its own time. The one that comes second, while the first hands
#: its detection over, can have the later time of the two or the earlier one.
SECOND_CHECK = pytest.mark.parametrize("apart", [1, -1], ids=["a second later",
                                                              "a second earlier"])


@SECOND_CHECK
def test_a_check_beside_the_one_that_hands_a_detection_over_hands_none_over(
        app, api, svc, other, clock, apart):
    connection_id = quiet(api, svc, clock)
    beside = []
    detect = app.services["detect"] = Meanwhile(
        lambda: beside.append(other.check_health(clock.now + apart)))
    first = svc.check_health(clock.now)
    assert len(detect.raised) == 1, (
        "one source went quiet once and %d detections were handed over: %s"
        % (len(detect.raised), [item["detection_id"] for item in detect.raised]))
    assert [(item["rule_id"], item["change"], item["delivered_to"]) for item in first] == [
        (QUIET, "raised", "detect")]
    assert beside == [[]]
    episode = episodes(svc, connection_id)[QUIET]
    assert episode["detection_id"] == detect.raised[0]["detection_id"]
    assert episode["delivered_to"] == "detect" and episode["detection"] is None
    for _ in range(3):
        clock.advance(60)
        assert svc.check_health() == [] and other.check_health() == []
    assert len(detect.raised) == 1 and detect.cleared == []


@SECOND_CHECK
def test_two_conditions_and_two_checks_give_each_detection_once(
        app, api, svc, other, clock, apart):
    """Whoever wrote last wrote the episodes it had read back over the other's."""
    connection_id = quiet(api, svc, clock, PULL)
    detect = app.services["detect"] = Meanwhile(
        lambda: other.check_health(clock.now + apart))
    svc.check_health(clock.now)
    assert sorted(item["rule_id"] for item in detect.raised) == sorted([QUIET, EXPIRING])
    assert sorted(episodes(svc, connection_id)) == sorted([QUIET, EXPIRING])
    for _ in range(3):
        clock.advance(60)
        assert svc.check_health() == [] and other.check_health() == []
    assert len(detect.raised) == 2


@SECOND_CHECK
def test_the_end_of_a_condition_is_handed_over_once(app, api, svc, other, clock, apart):
    connection_id = quiet(api, svc, clock)
    detect = app.services["detect"] = Meanwhile(at="clear")
    svc.check_health(clock.now)
    assert len(detect.raised) == 1
    arrive(svc, connection_id, clock.advance(60))            # the source sends again
    clock.advance(10)
    beside = []
    detect.then = lambda: beside.append(other.check_health(clock.now + apart))
    ended = svc.check_health(clock.now)
    assert detect.cleared == [(QUIET, {"connection_id": connection_id})]
    assert [(item["rule_id"], item["change"]) for item in ended] == [(QUIET, "cleared")]
    assert beside == [[]] and episodes(svc, connection_id) == {}


@SECOND_CHECK
def test_a_detection_nobody_took_is_offered_again_by_one_check(
        app, api, svc, other, clock, apart):
    connection_id = quiet(api, svc, clock)
    first = svc.check_health(clock.now)             # no detect service, no sysindex
    assert [(item["change"], item["delivered_to"]) for item in first] == [("raised", None)]
    waiting = episodes(svc, connection_id)[QUIET]["detection_id"]
    detect = app.services["detect"] = Meanwhile()
    # A check by a request or another process within the minute leaves it to the
    # check of the tick, which comes a minute after the one that offered it.
    assert other.check_health(clock.now + 30) == [] and detect.raised == []
    clock.advance(60)
    detect.then = lambda: other.check_health(clock.now + apart)
    assert svc.check_health(clock.now) == []
    assert [item["detection_id"] for item in detect.raised] == [waiting]
    assert episodes(svc, connection_id)[QUIET]["delivered_to"] == "detect"


def test_a_check_that_stopped_before_its_detection_was_taken_is_taken_up_by_the_next(
        app, api, svc, other, clock):
    """What the process that stopped was handing over may have arrived or not. The
    next check offers that detection, under the id it has, so that it counts once."""
    connection_id = quiet(api, svc, clock)

    class Dies(Detect):
        def raise_system(self, detection):
            Detect.raise_system(self, detection)
            raise Stopped()
    dies = app.services["detect"] = Dies()
    with pytest.raises(Stopped):
        svc.check_health(clock.now)
    left_behind = episodes(svc, connection_id)[QUIET]
    assert left_behind["delivered_to"] is None
    assert left_behind["detection"]["detection_id"] == dies.raised[0]["detection_id"]

    detect = app.services["detect"] = Detect()
    assert other.check_health(clock.now + 30) == [] and detect.raised == []
    assert other.check_health(clock.now + 60) == []
    assert [item["detection_id"] for item in detect.raised] == [
        dies.raised[0]["detection_id"]]
    assert episodes(svc, connection_id)[QUIET]["delivered_to"] == "detect"
    assert other.check_health(clock.now + 120) == [] and len(detect.raised) == 1


def test_a_check_that_stopped_while_it_closed_an_episode_is_taken_up_by_the_next(
        app, api, svc, other, clock):
    connection_id = quiet(api, svc, clock)
    app.services["detect"] = Detect()
    svc.check_health(clock.now)
    arrive(svc, connection_id, clock.advance(60))

    class Dies(Detect):
        def clear_system(self, rule_id, group):
            raise Stopped()
    app.services["detect"] = Dies()
    with pytest.raises(Stopped):
        svc.check_health(clock.now)
    assert QUIET in episodes(svc, connection_id)     # not forgotten before it was said

    detect = app.services["detect"] = Detect()
    assert other.check_health(clock.now + 30) == [] and detect.cleared == []
    ended = other.check_health(clock.now + 60)
    assert [(item["rule_id"], item["change"]) for item in ended] == [(QUIET, "cleared")]
    assert detect.cleared == [(QUIET, {"connection_id": connection_id})]
    assert episodes(svc, connection_id) == {}


def test_an_episode_that_ends_while_its_detection_is_handed_over_is_closed(
        app, api, svc, other, clock):
    """The source sends again and another check sees it, at the moment the first one
    hands the detection over. No alert stays open for an episode that is over."""
    connection_id = quiet(api, svc, clock)

    def sends_again():
        arrive(svc, connection_id, clock.now + 1)
        other.check_health(clock.now + 2)
    detect = app.services["detect"] = Meanwhile(sends_again)
    svc.check_health(clock.now)
    assert len(detect.raised) == 1
    assert detect.cleared == [(QUIET, {"connection_id": connection_id})]
    assert episodes(svc, connection_id) == {}


def test_a_connection_deleted_while_its_detection_is_handed_over_keeps_no_alert_open(
        app, api, svc, other, clock):
    connection_id = quiet(api, svc, clock)
    detect = app.services["detect"] = Meanwhile(
        lambda: other.delete_connection(connection_id, {"name": "App logs"}))
    svc.check_health(clock.now)
    assert len(detect.raised) == 1
    assert detect.cleared == [(QUIET, {"connection_id": connection_id})], (
        "the alert of the deleted connection stays open: nothing closes it any more")
    db = sqlite3.connect(os.path.join(app.config["data_dir"], "connections.db"))
    try:
        rows = db.execute("SELECT body FROM connection_state WHERE id = ?",
                          (connection_id,)).fetchall()
    finally:
        db.close()
    assert rows == [], "the check wrote the state of the deleted connection again"


def test_episodes_that_an_earlier_release_wrote_are_taken_up(app, api, svc, clock):
    """An episode of before has no note of when it was offered: a detection nobody
    took is offered at the next check, and an episode that was taken ends as ever."""
    connection_id = quiet(api, svc, clock)
    waiting = health.detection(QUIET, connection_id, {"name": "App logs"}, clock.now - 600)
    svc.state.update(connection_id, episodes={QUIET: {
        "since": clock.now - 600, "detection_id": waiting["detection_id"],
        "delivered_to": None, "detection": waiting}})
    detect = app.services["detect"] = Detect()
    assert svc.check_health(clock.now) == []
    assert [item["detection_id"] for item in detect.raised] == [waiting["detection_id"]]
    assert episodes(svc, connection_id)[QUIET] == {
        "since": clock.now - 600, "detection_id": waiting["detection_id"],
        "delivered_to": "detect", "detection": None}
    arrive(svc, connection_id, clock.advance(60))
    ended = svc.check_health(clock.now)
    assert [(item["rule_id"], item["change"]) for item in ended] == [(QUIET, "cleared")]
    assert detect.cleared == [(QUIET, {"connection_id": connection_id})]
    assert episodes(svc, connection_id) == {}


def test_a_step_that_a_wrong_clock_took_far_ahead_is_not_waited_for(app, api, svc, clock):
    connection_id = quiet(api, svc, clock)
    first = svc.check_health(clock.now + 86400)     # a clock a day ahead; nobody took it
    assert [(item["change"], item["delivered_to"]) for item in first] == [("raised", None)]
    detect = app.services["detect"] = Detect()
    assert svc.check_health(clock.now) == []        # the clock is right again
    assert len(detect.raised) == 1
    assert episodes(svc, connection_id)[QUIET]["delivered_to"] == "detect"


def test_the_tick_offers_what_nobody_took_at_every_check():
    """The time a step is left to the check that took it is the time between two
    checks of the tick, and not longer."""
    assert monitor.OFFER_AGAIN_SECONDS == service_module.MONITOR_SECONDS
