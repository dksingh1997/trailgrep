"""A process begins the delivery of a case event only while the store says that it holds
the worker lease.

Several processes can share one data directory. The one that holds the worker lease
sends the case messages. What a process believes about the lease is what it found when
it last renewed it, some seconds ago:

- a process that was suspended for longer than the lease's timeout wakes up believing
  that it holds the lease, while another process took it and is sending;
- a process that stops gives the lease up, and a run of the job that is inside a slow
  send at that moment goes on after it. A process that has stopped takes no part in the
  lease any more, and to take no part used to mean "may send".

Two processes that both believe they hold the lease sent the same event. So the belief
does not decide. The note that the delivery of an event begins is written in one
transaction with a look at the lease in the store, and a run that started under the
lease stays under it: a process that the store does not name begins no event, and its
run ends.

One event stays open, and no process can close it: the event whose send was under way
when the lease moved. The old holder cannot take the request back and the new one
cannot know whether it arrived, so the new one sends it. The destination gets that one
message twice, with the same idempotency key.

The coordinators are the real ones, stepped by the test: no thread renews a lease, so
the test decides what each process knows. The clock is the test's own; nothing is timed.
"""

import sqlite3

import pytest
from server_testlib import Clock, make_app

from trailgrep.server import casenotify
from trailgrep.server.role import Coordinator
from trailgrep.sinks.model import Response
from trailgrep.store import BusyError

SERVICES = ("trailgrep.detect.service", "trailgrep.cases.service")
HOOK = "https://hooks.example.com/"
TIMEOUT = 30.0
FULL = "database or disk is full"


class Recorder(object):
    def __init__(self):
        self.requests = []
        self.before = None                  # called with each request before it is taken

    def __call__(self, request):
        if self.before is not None:
            self.before(request)
        self.requests.append(request)
        return Response(200, {}, b"ok")


class Process(object):
    """One server process on the data directory of the test."""

    def __init__(self, tmp_path, clock, name, sinks=("secops-hook",)):
        self.app = make_app(tmp_path, clock=clock, config={"scheduler": False},
                            service_modules=SERVICES)
        for service in ("detect", "cases"):
            if service not in self.app.services:
                pytest.skip("the app runs without the %s service here" % service)
        for sink in sinks:
            if self.app.store.get_by_unique("sinks", sink) is None:
                self.app.store.create("sinks", {
                    "name": sink, "type": "webhook",
                    "config": {"url": HOOK + sink}}, actor="usr_test")
        self.sent = Recorder()
        deliverer = self.app.services["detect"].deliverer
        deliverer.transport = self.sent
        deliverer.sleep = lambda seconds: None
        # The lease as a server takes it, without the thread and without the services'
        # own threads: the test says when a process looks at the lease.
        self.role = self.app.coordinator = Coordinator(
            self.app, timeout=TIMEOUT, holder=name, on_gain=lambda: None,
            on_loss=lambda: None, gone=False)

    def drain(self):
        return casenotify.drain(self.app)

    def names(self):
        return [request.json()["name"] for request in self.sent.requests]

    def told(self):
        """Which sink got which event from this process, in the order of the sends."""
        return [(request.url[len(HOOK):], request.json()["name"])
                for request in self.sent.requests]


class Pair(object):
    """Two processes on one data directory. The first holds the worker lease."""

    def __init__(self, tmp_path, sinks=("secops-hook",)):
        self.clock = Clock()
        self.first = Process(tmp_path, self.clock, "h_first", sinks)
        self.second = Process(tmp_path, self.clock, "h_second", sinks)
        assert self.first.role.start(threaded=False) is True
        assert self.second.role.start(threaded=False) is False

    def open_cases(self, count):
        for number in range(count):
            self.second.app.services["cases"].create(
                {"title": "Case %d" % number, "severity": "high"}, actor="usr_root")

    def hand_over(self):
        """The first process gives no sign for longer than the timeout (it is suspended,
        or its renewals do not reach the store), and the second takes the lease. The
        first has not looked since: it still believes that it holds the lease."""
        self.clock.advance(TIMEOUT + 1)
        assert self.second.role.step() is True
        assert self.first.role.may_run() is True
        assert self.first.role.lease.read()["holder"] == "h_second"

    def figures(self):
        return casenotify.outbox(self.first.app).figures("case_event")

    def statuses(self):
        found = self.second.app.services["detect"].detections.list_deliveries()
        return sorted((record["detection_id"], record["status"]) for record in found)

    def close(self):
        self.second.app.close()
        self.first.app.close()


@pytest.fixture
def pair(tmp_path):
    made = Pair(tmp_path)
    yield made
    made.close()


def once(action):
    """A transport hook that acts during the first request only."""
    done = []

    def before(request):
        if not done:
            done.append(True)
            action()
    return before


# ------------------------------------------------------- a belief that is no longer true


def test_a_process_that_lost_the_lease_without_knowing_it_begins_no_event(pair):
    pair.open_cases(2)
    pair.hand_over()
    assert pair.first.drain() == 0, "the store names the other process as the holder"
    assert pair.first.sent.requests == []
    found = pair.figures()
    assert (found["waiting"], found["begun"]) == (2, 0)     # and it noted nothing
    assert pair.second.drain() == 2
    assert pair.second.names() == ["Case 0", "Case 1"]
    assert [status for _, status in pair.statuses()] == ["delivered", "delivered"]


def test_two_processes_that_both_believe_they_hold_the_lease_send_an_event_once(pair):
    """The holder is in the middle of a send when the process that held the lease before
    wakes up and runs its job."""
    pair.open_cases(2)
    pair.hand_over()
    woke = []
    pair.second.sent.before = lambda request: woke.append(pair.first.drain())
    pair.second.drain()
    assert pair.first.names() + pair.second.names() == ["Case 0", "Case 1"], \
        "an event went out twice"
    assert woke == [0, 0] and len(pair.second.sent.requests) == 2
    assert [status for _, status in pair.statuses()] == ["delivered", "delivered"]
    assert pair.figures()["waiting"] == 0


def test_a_run_of_the_old_holder_ends_at_the_event_it_may_not_begin(pair):
    """The lease moves while the old holder sends an event. That event is its last."""
    pair.open_cases(3)
    pair.first.sent.before = once(pair.hand_over)
    assert pair.first.drain() == 1, "it went on sending after the lease had moved"
    assert pair.first.names() == ["Case 0"]
    found = pair.figures()
    assert (found["waiting"], found["begun"]) == (2, 0)
    assert pair.second.drain() == 2
    assert pair.second.names() == ["Case 1", "Case 2"]
    assert pair.first.drain() == 0 and len(pair.first.sent.requests) == 1


@pytest.mark.parametrize("taken", [False, True], ids=["nobody took it yet", "another took it"])
def test_a_process_that_gave_the_lease_up_begins_nothing_more(pair, taken):
    """A process stops while a run of its job is inside a send. It gives the lease up,
    takes no part in it any more, and its run must not go on with the next event."""
    pair.open_cases(3)

    def stop():
        pair.first.role.stop()
        if taken:
            assert pair.second.role.step() is True

    pair.first.sent.before = once(stop)
    assert pair.first.drain() == 1, "it went on sending after it gave the lease up"
    assert pair.first.role.may_run() is True       # as a process that takes no part does
    assert pair.figures()["waiting"] == 2
    assert pair.second.role.step() is True
    assert pair.second.drain() == 2
    assert pair.first.names() + pair.second.names() == [
        "Case 0", "Case 1", "Case 2"]


# ------------------------------------------------------------- how the look is made


def test_no_process_can_take_the_lease_between_the_look_and_the_note(pair):
    """The look at the lease and the note that the delivery begins are one transaction:
    while the first process looks, the store takes no write of the second."""
    pair.open_cases(1)
    real, looked = pair.first.role.lease.read, []

    def read():
        try:
            with pair.second.app.store.transaction(wait=False):
                looked.append("the other process could write")
        except BusyError:
            looked.append("the other process had to wait")
        return real()

    pair.first.role.lease.read = read
    assert pair.first.drain() == 1
    assert looked == ["the other process had to wait"]


def test_a_store_that_cannot_say_who_holds_the_lease_sends_nothing(pair):
    pair.open_cases(1)
    real = pair.first.role.lease.read

    def refused():
        raise sqlite3.OperationalError("disk I/O error")

    pair.first.role.lease.read = refused
    with pytest.raises(sqlite3.OperationalError):
        pair.first.drain()
    assert pair.first.sent.requests == [] and pair.figures()["begun"] == 0
    pair.first.role.lease.read = real
    assert pair.first.drain() == 1 and len(pair.first.sent.requests) == 1


# ------------------------------------------------------------------------ what stays


def test_the_holder_sends_as_before_also_when_its_lease_ran_out_and_nobody_took_it(pair):
    pair.open_cases(1)
    assert pair.first.drain() == 1
    pair.clock.advance(TIMEOUT + 1)                 # not renewed, and still the holder
    pair.open_cases(1)
    assert pair.first.drain() == 1
    assert pair.first.role.step() is True
    pair.open_cases(1)
    assert pair.first.drain() == 1
    assert len(pair.first.sent.requests) == 3 and pair.second.drain() == 0


def test_a_process_that_takes_no_part_in_the_lease_sends_as_before(tmp_path):
    """A tool or a test that works on a data directory without starting a server."""
    alone = Process(tmp_path, Clock(), "h_alone")
    try:
        alone.app.services["cases"].create({"title": "Case 0", "severity": "high"},
                                           actor="usr_root")
        assert alone.role.active is False
        assert alone.drain() == 1 and alone.names() == ["Case 0"]
    finally:
        alone.app.close()


def test_a_process_that_gets_the_lease_again_sends_again(pair):
    pair.open_cases(1)
    pair.hand_over()
    assert pair.first.role.step() is False          # it looked: a standby now
    assert pair.first.drain() == 0
    pair.second.role.stop()
    assert pair.first.role.step() is True
    assert pair.first.drain() == 1 and pair.first.names() == ["Case 0"]
    pair.open_cases(1)
    assert pair.first.drain() == 1 and pair.second.sent.requests == []


def test_an_app_whose_coordinator_has_no_lease_to_look_at_goes_by_what_it_says(tmp_path):
    """A stand-in for the coordinator, as tests of other parts use: it says whether
    the process may run, and that is all there is to ask."""

    class Standin(object):
        active = True
        holding = False

        def may_run(self):
            return self.holding

    alone = Process(tmp_path, Clock(), "h_alone")
    try:
        alone.app.coordinator = Standin()
        alone.app.services["cases"].create({"title": "Case 0", "severity": "high"},
                                           actor="usr_root")
        assert alone.drain() == 0 and alone.sent.requests == []
        alone.app.coordinator.holding = True
        assert alone.drain() == 1 and alone.names() == ["Case 0"]
    finally:
        alone.app.close()


def test_what_the_old_holder_sent_and_could_not_acknowledge_is_not_sent_again(pair):
    """The store refuses the acknowledgement after the send, and then the lease moves.
    The delivery record is there: the new holder sends that event to nobody."""
    pair.open_cases(2)
    box = casenotify.outbox(pair.first.app)
    real = box.ack

    def refused(seqs):
        raise sqlite3.OperationalError(FULL)

    box.ack = refused
    with pytest.raises(sqlite3.OperationalError):
        pair.first.drain()
    box.ack = real
    assert pair.first.names() == ["Case 0"] and pair.figures()["begun"] == 1
    pair.hand_over()
    assert pair.second.drain() == 2
    assert pair.second.names() == ["Case 1"]
    assert pair.first.drain() == 0 and pair.first.names() == ["Case 0"]
    assert [status for _, status in pair.statuses()] == ["delivered", "delivered"]


def test_at_a_hand_over_the_new_holder_leaves_out_the_sinks_that_have_a_record(tmp_path):
    """Two sinks. The old holder has sent an event to one of them and is sending it to
    the other when the lease moves: only that other one can get the event twice."""
    pair = Pair(tmp_path, sinks=("first-hook", "second-hook"))
    try:
        pair.open_cases(2)

        def moved(request):
            if len(pair.first.sent.requests) == 1 and not pair.second.sent.requests:
                pair.hand_over()
                assert pair.second.drain() == 2

        pair.first.sent.before = moved
        assert pair.first.drain() == 1
        earlier, later = [sink for sink, _ in pair.first.told()]
        assert pair.first.told() == [(earlier, "Case 0"), (later, "Case 0")]
        assert pair.second.told() == [(later, "Case 0"), (earlier, "Case 1"),
                                      (later, "Case 1")]
    finally:
        pair.close()


def test_the_event_under_way_at_the_hand_over_can_repeat_with_the_same_key(pair):
    """What no process can close: the lease moves while the old holder sends an event,
    and the new holder cannot know whether that request arrived. It sends the event.
    The destination gets it twice at most, with one idempotency key, and every other
    event once."""
    pair.open_cases(3)

    def moved():
        pair.hand_over()
        assert pair.second.drain() == 3

    pair.first.sent.before = once(moved)
    assert pair.first.drain() == 1                  # the one it had begun
    assert pair.first.names() == ["Case 0"]
    assert pair.second.names() == ["Case 0", "Case 1",
                                   "Case 2"]
    keys = [request.headers["Idempotency-Key"]
            for request in pair.first.sent.requests + pair.second.sent.requests]
    assert keys[0] == keys[1] and len(set(keys)) == 3
    assert pair.figures()["waiting"] == 0
