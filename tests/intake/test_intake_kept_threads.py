"""Kept lines and the threads of the intake: the flusher, the tick, a stop, and the
thread of a TCP connection.

`test_intake_kept_at_stop.py` drives everything by hand. Here the real threads run,
and each test holds one of them at the moment that matters and waits for it on an
event, never for a length of time that "should be enough".
"""

import socket
import threading
import time

import pytest

from intake_testlib import FakeLayer, FakeSocket, no_threads
from test_intake_kept_at_stop import (files, made, of, pause, read, resume, running, spool_of,
                                      stopped_with, take_in)
from test_intake_kept_at_stop import taken  # noqa: F401 - a fixture
from trailgrep.intake import listener as listener_module
from trailgrep.intake import service as service_module
from trailgrep.intake.buffer import LineBuffer
from trailgrep.intake.listener import SocketLayer
from trailgrep.intake.service import IntakeService

#: How long a test waits for what must happen. Far more than it takes: it is the
#: bound of a test that fails, not a time anything is expected to take.
LIMIT = 60.0
#: How long a test looks on to see that a thread which must wait does wait.
LOOK = 0.3
FLUSHER = "trailgrep-intake-flush"


def wait_for(condition, seconds=LIMIT):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


class Gate(object):
    """Holds the thread that `who` says, inside the receiver, until `open` is called.
    `inside` is set when it got there."""

    def __init__(self, svc, monkeypatch, who, fails=False):
        self.inside, self.release = threading.Event(), threading.Event()
        self.held = []
        real = svc.receivers._keep

        def keep(*args, **options):
            if who() and not self.held:
                self.held.append(threading.current_thread().name)
                self.inside.set()
                assert self.release.wait(LIMIT)
                if fails:
                    raise OSError("storage went away in the middle")
            return real(*args, **options)
        monkeypatch.setattr(svc.receivers, "_keep", keep)

    def open(self):
        self.release.set()


def in_thread(target):
    """Run `target` in a thread. Returns the thread and an event set when it is done."""
    done, raised = threading.Event(), []

    def run():
        try:
            target()
        except BaseException as err:  # noqa: BLE001 - shown by the test
            raised.append(err)
        finally:
            done.set()
    thread = threading.Thread(target=run, daemon=True)
    thread.raised = raised
    thread.start()
    return thread, done


# -- the flusher and the tick ------------------------------------------------------------


def test_the_flusher_and_a_tick_at_the_same_moment_store_each_kept_line_once(
        app, api, svc, push, intake, clock, taken, monkeypatch):  # noqa: F811
    monkeypatch.setattr(service_module, "FLUSH_SECONDS", 0.01)
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver, 7)
    resume(api, connection)
    gate = Gate(svc, monkeypatch, lambda: threading.current_thread().name == FLUSHER)
    service = IntakeService(app, layer=FakeLayer(), spawn=no_threads)
    app.services["intake"] = service
    service.start()
    try:
        assert gate.inside.wait(LIMIT)                   # the flusher hands the lines over
        # A tick of this process and one of a process that does not run the listeners,
        # and a flush asked for by hand, all while the flusher is in the middle.
        standby = IntakeService(app, layer=FakeLayer(), spawn=no_threads, flusher=False)
        ticks = [in_thread(lambda: service.tick(clock.now)),
                 in_thread(lambda: standby.tick(clock.now)),
                 in_thread(service.listeners.flush)]
        assert not ticks[2][1].wait(LOOK)                # it waits its turn
        assert taken == [] and spool_of(app).count(listener["id"]) == 7
        gate.open()
        for thread, done in ticks:
            assert done.wait(LIMIT) and thread.raised == []
        assert wait_for(lambda: len(taken) >= 7)
        assert wait_for(lambda: files(app) == [])
        assert read(api, listener["id"])["counters"]["stored"] == 7
    finally:
        gate.open()
        service.stop()
    assert taken == of(connection, expected)


@pytest.mark.parametrize("outcome", ["the receiver takes them", "the receiver fails"])
def test_a_stop_while_a_flush_is_under_way_stores_or_keeps_each_line_and_not_both(
        app, api, svc, push, intake, clock, taken, monkeypatch, outcome):  # noqa: F811
    connection, _, receiver = push
    intake.start()
    listener = made(api, receiver)
    expected = take_in(intake, listener, clock, 4)
    live = running(intake, listener["id"])
    gate = Gate(svc, monkeypatch, lambda: True, fails=outcome == "the receiver fails")
    flush, flushed = in_thread(intake.listeners.flush)
    assert gate.inside.wait(LIMIT)                       # the lines are on their way
    stop, stopped = in_thread(intake.stop)
    assert not stopped.wait(LOOK)                        # the stop waits for the flush
    if outcome == "the receiver fails":
        pause(api, connection)                           # and the stop cannot store either
    gate.open()
    assert flushed.wait(LIMIT) and stopped.wait(LIMIT)
    assert flush.raised == [] and stop.raised == []
    view = live.counters.view()
    assert view["dropped_total"] == 0 and len(live.buffer) == 0
    if outcome == "the receiver takes them":
        assert taken == of(connection, expected) and view["stored"] == 4
        assert files(app) == []
        return
    assert taken == [] and view["stored"] == 0
    assert [line[0] for line in spool_of(app).read(listener["id"])] == [
        item[0] for item in expected]
    resume(api, connection)
    intake.start()
    try:
        assert intake.tick()["stored"] == 4
    finally:
        intake.stop()
    assert taken == of(connection, expected) and files(app) == []


def test_a_listener_changed_while_the_flusher_hands_its_kept_lines_over_keeps_the_rest(
        app, api, svc, push, intake, clock, taken, monkeypatch):  # noqa: F811
    """Five kept lines to a batch, twelve of them. The flusher is held with the first
    batch; the listener's port is changed meanwhile, which stops it and starts another.
    The one that starts takes what is left, and no line twice."""
    monkeypatch.setattr(service_module, "FLUSH_SECONDS", 0.01)
    monkeypatch.setattr(listener_module, "FLUSH_LINES", 5)
    connection, _, receiver = push
    listener, expected = stopped_with(api, intake, clock, connection, receiver, 12)
    resume(api, connection)
    gate = Gate(svc, monkeypatch, lambda: threading.current_thread().name == FLUSHER)
    service = IntakeService(app, layer=FakeLayer(), spawn=no_threads)
    app.services["intake"] = service
    service.start()
    try:
        assert gate.inside.wait(LIMIT)
        first = running(service, listener["id"])
        change, changed = in_thread(lambda: api(
            "PUT", "/v1/intake/listeners/%s" % listener["id"], dict(listener, port=5515)))
        assert not changed.wait(LOOK)                    # it waits for the batch
        gate.open()
        assert changed.wait(LIMIT) and change.raised == []
        assert wait_for(lambda: len(taken) >= 12)
        assert wait_for(lambda: files(app) == [])
        assert running(service, listener["id"]) is not first
    finally:
        gate.open()
        service.stop()
    assert taken == of(connection, expected)


# -- the thread of a connection ----------------------------------------------------------


class PairLayer(SocketLayer):
    """Real sockets without a port, as in `test_intake_listeners.py`: `tcp()` hands
    out a listening stand-in whose `accept` returns one end of a socket pair."""

    def __init__(self):
        self.clients = []
        self.server = FakeSocket()
        original = self.server._next

        def patient():                                   # a blocking accept, in miniature
            try:
                return original()
            except socket.timeout:
                time.sleep(0.01)
                raise
        self.server._next = patient

    def tcp(self, host, port):
        return self.server

    def probe(self, protocol, host, port):
        pass                                             # there is no port to try

    def connect(self):
        ours, theirs = socket.socketpair()
        self.clients.append(ours)
        self.server.incoming.append((theirs, ("192.0.2.7", 40000)))
        return ours


def test_a_stop_takes_the_whole_lines_a_connection_had_read_and_not_the_half_one(
        app, api, svc, push, clock, taken, monkeypatch):  # noqa: F811
    """The real threads. The buffer holds two lines and the connection is paused, so
    the connection's thread has read five whole lines and the start of a sixth, put two
    into the buffer and waits for room with three. The server stops."""
    monkeypatch.setattr(listener_module, "POLL_SECONDS", 0.05)
    connection, _, receiver = push
    layer = PairLayer()
    service = IntakeService(app, layer=layer, flusher=False)
    app.services["intake"] = service
    service.start()
    sender = None
    try:
        listener = made(api, receiver, protocol="tcp")
        pause(api, connection)
        live = running(service, listener["id"])
        live.buffer = LineBuffer(max_lines=2)
        sender = layer.connect()
        sender.sendall(b"".join(b"<13>line %d\n" % number for number in range(5))
                       + b"<13>half a li")
        assert wait_for(lambda: len(live.buffer) == 2 and any(
            len(session.pending) == 3 for session in live.sessions)), live.counters.view()
        threads = [session.thread for session in live.sessions]
    finally:
        service.stop()
        if sender is not None:
            sender.close()
    for thread in threads:
        thread.join(LIMIT)
        assert not thread.is_alive()
    view = live.counters.view()
    assert (view["received"], view["accepted"]) == (5, 5), view
    assert view["dropped_total"] == 0 and len(live.buffer) == 0
    kept = spool_of(app).read(listener["id"])
    assert [line[0] for line in kept] == ["<13>line %d" % number for number in range(5)]
    assert {line[1] for line in kept} == {"192.0.2.7"} and {line[4] for line in kept} == {"tcp"}

    resume(api, connection)
    after = IntakeService(app, layer=FakeLayer(), spawn=no_threads, flusher=False)
    app.services["intake"] = after
    after.start()
    try:
        assert after.tick()["stored"] == 5
    finally:
        after.stop()
    assert [item[1][0] for item in taken] == ["<13>line %d" % number for number in range(5)]
    assert files(app) == []


def test_a_stop_does_not_make_a_line_of_what_a_connection_had_begun(
        app, api, svc, push, clock, monkeypatch):
    """The connection's thread is reading when the stop closes its socket. It must not
    take that for the sender ending its last line: the start of a line is no line,
    and nothing of it is stored, kept or counted."""
    monkeypatch.setattr(listener_module, "POLL_SECONDS", 0.05)
    connection, _, receiver = push
    layer = PairLayer()
    service = IntakeService(app, layer=layer, flusher=False)
    app.services["intake"] = service
    service.start()
    senders = []
    try:
        listener = made(api, receiver, protocol="tcp")
        pause(api, connection)
        live = running(service, listener["id"])
        for number in range(8):                          # eight, to meet the moment
            senders.append(layer.connect())
            senders[-1].sendall(b"<13>whole %d\n<13>begun by %d" % (number, number))
        assert wait_for(lambda: live.counters.view()["accepted"] == 8)
        threads = [session.thread for session in live.sessions]
    finally:
        service.stop()
        for sender in senders:
            sender.close()
    for thread in threads:
        thread.join(LIMIT)
        assert not thread.is_alive()
    view = live.counters.view()
    assert (view["received"], view["accepted"], view["dropped_total"]) == (8, 8, 0), view
    assert len(live.buffer) == 0
    assert sorted(line[0] for line in spool_of(app).read(listener["id"])) == [
        "<13>whole %d" % number for number in range(8)]
