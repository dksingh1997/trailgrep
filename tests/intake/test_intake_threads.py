"""The threads of the syslog intake: the one that reads a listener's port, the one of
each connection, and the flusher that stores what was buffered.

A thread that cannot be started ("can't start new thread": the process is short of
threads for a moment) and a thread that ended must not leave a port open that nobody
reads, lines buffered that nobody stores, or a listener that says `listening` when it
is not. Scripted sockets and a `spawn` that starts nothing: a test runs what the thread
would run. The flusher tests start the real thread and wait for it on an event.
"""

import socket
import threading
from collections import deque

import pytest

from intake_testlib import FakeLayer, FakeSocket, indexed, make_push, no_threads
from trailgrep.intake import listener as listener_module
from trailgrep.intake import listeners as listeners_module
from trailgrep.intake import service as service_module
from trailgrep.intake.listener import Listener
from trailgrep.intake.service import IntakeService

URL = "/v1/intake/listeners"
LINE = b"<165>1 2026-12-20T11:59:50.003Z web-1 app 4242 ID47 - An application event"
NO_THREAD = "can't start new thread"


class Stub(object):
    """What `Spawn` returns in place of a thread. The test says whether it lives."""

    def __init__(self, target, name):
        self.target, self.name, self.alive = target, name, True

    def is_alive(self):
        return self.alive

    def join(self, timeout=None):
        pass


class Spawn(object):
    """A `spawn` that starts nothing and keeps what it was asked to run. While `short`
    says so for a thread's name, it fails as `Thread.start` fails when the system has
    no thread to give."""

    def __init__(self):
        self.made = []
        self.refused = []
        self.short = None

    def __call__(self, target, name):
        if self.short is not None and self.short(name):
            self.refused.append(name)
            raise RuntimeError(NO_THREAD)
        self.made.append(Stub(target, name))
        return self.made[-1]


def connection(name):
    return name.endswith("-conn")


def started(app, layer, spawn, flusher=False):
    service = IntakeService(app, layer=layer, spawn=spawn, flusher=flusher)
    app.services["intake"] = service
    service.start()
    return service


def made(api, receiver, **fields):
    body = dict({"name": "edge", "protocol": "udp", "port": 5514, "receiver_id": receiver},
                **fields)
    response = api("POST", URL, body)
    assert response.status == 201, response.json_body()
    return response.json_body()


def read(api, listener_id):
    return api("GET", "%s/%s" % (URL, listener_id)).json_body()


def running(service, listener_id):
    (found,) = [item for item in service.listeners.running() if item.id == listener_id]
    return found


def tls_fields(tmp_path, protocol):
    if protocol != "tls":
        return {}
    cert, key = tmp_path / "server.crt", tmp_path / "server.keyfile"
    cert.write_text("certificate")
    key.write_text("private")
    return {"tls": {"cert": str(cert), "key": str(key)}}


def script(live, sock, method, *items):
    """Have `sock.<method>` give the items in order, raising the ones that are errors.
    When none is left the listener is told to stop, so that its loop, run by the test,
    ends there."""
    left = deque(items)

    def scripted(*args):
        if not left:
            live._stop.set()
            raise socket.timeout("timed out")
        item = left.popleft()
        if isinstance(item, BaseException):
            raise item
        return item
    setattr(sock, method, scripted)


def drain(session):
    for _ in range(1000):
        if not session.step():
            session.close()
            return
    raise AssertionError("the session did not finish")


# -- a connection's thread ---------------------------------------------------------------


@pytest.mark.parametrize("protocol", ["tcp", "tls"])
def test_a_connection_no_thread_can_be_started_for_is_closed_and_the_next_one_is_taken(
        app, api, push, layer, monkeypatch, tmp_path, protocol):
    monkeypatch.setattr(listener_module, "POLL_SECONDS", 0.0)
    _, _, receiver = push
    spawn = Spawn()
    service = started(app, layer, spawn)
    try:
        listener = made(api, receiver, protocol=protocol, port=6514,
                        **tls_fields(tmp_path, protocol))
        live = running(service, listener["id"])
        (loop,) = spawn.made                             # the thread that takes connections
        first, second = FakeSocket(LINE + b"\n", b""), FakeSocket(LINE + b"\n", b"")
        script(live, layer.bound[("tcp", 6514)], "accept",
               (first, ("10.0.0.1", 50000)), (second, ("10.0.0.2", 50000)))
        spawn.short = lambda name: connection(name) and not spawn.refused
        loop.target()                                    # what that thread runs

        assert spawn.refused == ["trailgrep-intake-%s-conn" % listener["id"]]
        assert first.closed and first.reads == 0         # refused, and nothing read from it
        shown = read(api, listener["id"])
        assert shown["status"] == "listening"            # and it is: the loop went on
        assert shown["counters"]["dropped"]["connection_limit"] == 1
        assert shown["counters"]["connections"] == 1     # the refused one holds no place
        assert "could not start a thread" in shown["last_error"]["message"]
        assert "10.0.0.1" in shown["last_error"]["message"]
        (session,) = live.sessions
        assert session.conn is second and session.thread is spawn.made[-1]
        drain(session)
        assert read(api, listener["id"])["counters"]["accepted"] == 1
        assert service.tick()["stored"] == 1
    finally:
        service.stop()


def test_every_connection_is_refused_while_no_thread_can_be_had_and_taken_after(
        app, api, push, layer, monkeypatch):
    monkeypatch.setattr(listener_module, "POLL_SECONDS", 0.0)
    _, _, receiver = push
    spawn = Spawn()
    service = started(app, layer, spawn)
    try:
        listener = made(api, receiver, protocol="tcp")
        live = running(service, listener["id"])
        live.max_connections = 2
        (loop,) = spawn.made
        refused = [FakeSocket(LINE + b"\n") for _ in range(5)]
        script(live, layer.bound[("tcp", 5514)], "accept",
               *[(conn, ("10.0.0.%d" % number, 50000)) for number, conn in enumerate(refused)])
        spawn.short = connection
        loop.target()
        assert all(conn.closed and conn.reads == 0 for conn in refused)
        shown = read(api, listener["id"])
        # Five were refused although the listener holds two at most: none kept a place.
        assert shown["counters"]["dropped"]["connection_limit"] == 5
        assert shown["counters"]["connections"] == 0 and live.sessions == []

        spawn.short = None
        live._stop.clear()
        taken = [FakeSocket(LINE + b"\n", b"") for _ in range(2)]
        script(live, layer.bound[("tcp", 5514)], "accept",
               *[(conn, ("10.0.1.%d" % number, 50000)) for number, conn in enumerate(taken)])
        loop.target()
        assert len(live.sessions) == 2 and not any(conn.closed for conn in taken)
    finally:
        service.stop()


# -- the listener's own thread -----------------------------------------------------------


@pytest.mark.parametrize("protocol", ["udp", "tcp", "tls"])
def test_a_listener_whose_thread_cannot_be_started_is_failed_and_tried_again(
        app, api, push, intake, clock, tmp_path, protocol):
    _, _, receiver = push
    listener = made(api, receiver, protocol=protocol, **tls_fields(tmp_path, protocol))
    key = ("udp" if protocol == "udp" else "tcp", 5514)
    layer, spawn = FakeLayer(), Spawn()
    spawn.short = lambda name: True
    service = started(app, layer, spawn)                 # does not raise
    try:
        shown = read(api, listener["id"])
        assert shown["status"] == "failed"               # not `listening`: nothing reads it
        assert "could not start the thread" in shown["status_reason"]
        assert NO_THREAD in shown["status_reason"]
        assert layer.bound[key].closed                   # so the port is not left open
        assert running(service, listener["id"])._socket is None
        assert any("could not start" in line for line in app.logs)
        # What a process that does not listen itself shows of it is the same.
        other = IntakeService(app, layer=FakeLayer(), spawn=no_threads, flusher=False)
        assert other.listeners.get(listener["id"])["status"] == "failed"

        service.tick(clock.advance(5))                   # too early to try again
        assert layer.attempts == [key]
        spawn.short = None                               # threads can be had again
        service.tick(clock.advance(listeners_module.RETRY_SECONDS))
        assert layer.attempts == [key, key] and not layer.bound[key].closed
        shown = read(api, listener["id"])
        assert shown["status"] == "listening" and shown["status_reason"] is None
        assert [thread.name for thread in spawn.made] == ["trailgrep-intake-%s"
                                                          % listener["id"]]
    finally:
        service.stop()


def test_one_listener_without_a_thread_does_not_keep_the_others_from_starting(
        app, api, push, intake):
    _, _, receiver = push
    first = made(api, receiver)
    second = made(api, receiver, name="second", port=5515)
    layer, spawn = FakeLayer(), Spawn()
    spawn.short = lambda name: name == "trailgrep-intake-%s" % first["id"]
    service = started(app, layer, spawn)
    try:
        assert read(api, first["id"])["status"] == "failed"
        assert read(api, second["id"])["status"] == "listening"
    finally:
        service.stop()


def test_a_listener_whose_thread_ended_gets_another_one_at_the_next_tick(
        app, api, svc, push, layer, clock):
    connection_made, _, receiver = push
    spawn = Spawn()
    service = started(app, layer, spawn)
    try:
        listener = made(api, receiver)
        live = running(service, listener["id"])
        live.datagram(b"<13>taken in before", "10.0.0.1")
        spawn.made[0].alive = False                      # the thread ended; nobody stopped it
        assert service.tick(clock.advance(5))["stored"] == 1
        assert [thread.name for thread in spawn.made] == [
            "trailgrep-intake-%s" % listener["id"]] * 2
        assert running(service, listener["id"]) is live  # the same listener and socket
        assert layer.attempts == [("udp", 5514)] and not layer.bound[("udp", 5514)].closed
        shown = read(api, listener["id"])
        assert shown["status"] == "listening"
        assert "had ended" in shown["last_error"]["message"]
        assert any("had ended and was started again" in line for line in app.logs)
        service.tick(clock.advance(5))                   # nothing more to do
        assert len(spawn.made) == 2

        # It ends again, at a moment when no thread can be had.
        live.datagram(b"<13>taken in between", "10.0.0.1")
        spawn.made[1].alive = False
        spawn.short = lambda name: True
        assert service.tick(clock.advance(5))["stored"] == 1    # what it took in is stored
        shown = read(api, listener["id"])
        assert shown["status"] == "failed" and NO_THREAD in shown["status_reason"]
        assert layer.bound[("udp", 5514)].closed
        assert any("stopped listening" in line for line in app.logs)
        spawn.short = None
        service.tick(clock.advance(5))                   # too early to try again
        assert read(api, listener["id"])["status"] == "failed"
        service.tick(clock.advance(listeners_module.RETRY_SECONDS))
        assert read(api, listener["id"])["status"] == "listening"
        assert not layer.bound[("udp", 5514)].closed
        assert sorted(event["message"] for event in indexed(
            app, svc, clock, connection_made["index"])) == ["<13>taken in before",
                                                            "<13>taken in between"]
    finally:
        service.stop()


@pytest.mark.parametrize("protocol, method", [("udp", "recvfrom"), ("tcp", "accept")])
def test_the_thread_of_a_listener_goes_on_after_an_error_nobody_foresaw(
        app, api, push, layer, monkeypatch, protocol, method):
    monkeypatch.setattr(listener_module, "POLL_SECONDS", 0.0)
    after = (b"<13>after the error", ("10.0.0.1", 1)) if protocol == "udp" else (
        FakeSocket(LINE + b"\n", b""), ("10.0.0.1", 50000))
    _, _, receiver = push
    spawn = Spawn()
    service = started(app, layer, spawn)
    try:
        listener = made(api, receiver, protocol=protocol)
        live = running(service, listener["id"])
        (loop,) = spawn.made
        # Not an `Exception`: the guards inside the loop let it through.
        script(live, layer.bound[(protocol, 5514)], method, SystemExit("unforeseen"), after)
        loop.target()
        shown = read(api, listener["id"])
        assert shown["status"] == "listening"
        assert "met an error and goes on" in shown["last_error"]["message"]
        if protocol == "udp":
            assert shown["counters"]["accepted"] == 1    # the datagram after the error
        else:
            assert shown["counters"]["connections"] == 1  # the connection after it
    finally:
        service.stop()


# -- storing -----------------------------------------------------------------------------


def test_two_flushes_of_one_listener_at_the_same_moment_store_each_line_once(clock):
    live = Listener("lsn_one", "udp", "0.0.0.0", 5514, 8192, "cr_one", layer=FakeLayer(),
                    clock=clock, spawn=no_threads)
    for number in range(3):
        live.datagram(b"<13>line %d" % number, "10.0.0.1")
    inside, release, second_done = threading.Event(), threading.Event(), threading.Event()
    stored, counts = [], []

    def slow(records, size):
        stored.append([record["message"] for record in records])
        inside.set()
        assert release.wait(30)

    def quick(records, size):
        stored.append([record["message"] for record in records])

    def second():
        counts.append(live.flush(quick))
        second_done.set()

    first = threading.Thread(target=lambda: counts.append(live.flush(slow)), daemon=True)
    other = threading.Thread(target=second, daemon=True)
    first.start()
    assert inside.wait(30)                               # the first is storing its lines
    other.start()
    # The second waits its turn. It must not store the same lines meanwhile.
    assert not second_done.wait(0.3) and len(stored) == 1
    release.set()
    first.join(30)
    other.join(30)
    assert stored == [["<13>line 0", "<13>line 1", "<13>line 2"]]
    assert sorted(counts) == [0, 3] and len(live.buffer) == 0
    assert live.counters.view()["stored"] == 3


def test_lines_thrown_away_while_a_flush_is_under_way_are_counted_once(clock):
    live = Listener("lsn_one", "udp", "0.0.0.0", 5514, 8192, "cr_one", layer=FakeLayer(),
                    clock=clock, spawn=no_threads)
    live.datagram(b"<13>stored", "10.0.0.1")
    inside, release, thrown = threading.Event(), threading.Event(), threading.Event()
    lost = []

    def slow(records, size):
        inside.set()
        assert release.wait(30)

    def discard():
        lost.append(live.discard("not_stored"))
        thrown.set()

    flusher = threading.Thread(target=lambda: live.flush(slow), daemon=True)
    stopper = threading.Thread(target=discard, daemon=True)
    flusher.start()
    assert inside.wait(30)
    stopper.start()
    assert not thrown.wait(0.3)                          # it waits for the flush
    release.set()
    flusher.join(30)
    stopper.join(30)
    view = live.counters.view()
    assert lost == [0] and view["stored"] == 1 and view["dropped"]["not_stored"] == 0


# -- the flusher -------------------------------------------------------------------------


class Shortage(object):
    """While `on`, the flusher thread cannot be started: `Thread.start` raises for it
    as it does when the system has no thread to give."""

    def __init__(self, monkeypatch):
        self.on = True
        self.refused = 0
        real = threading.Thread.start

        def start(thread):
            if self.on and thread.name == "trailgrep-intake-flush":
                self.refused += 1
                raise RuntimeError(NO_THREAD)
            return real(thread)
        monkeypatch.setattr(threading.Thread, "start", start)


def flushed_by_the_thread(service, monkeypatch):
    """An event that is set once the flusher thread itself has stored a line.

    Put it in before the service starts. The thread asks for `flush` anew each time
    it stores, so a flush it has begun is not watched by a watcher that comes later:
    put in between the start of such a flush and the moment it reads the buffer, the
    watcher never sees the line that flush stores, and waits for a line that is no
    longer there."""
    seen = threading.Event()
    real = service.listeners.flush

    def flush():
        count = real()
        if count and threading.current_thread().name == "trailgrep-intake-flush":
            seen.set()
        return count
    monkeypatch.setattr(service.listeners, "flush", flush)
    return seen


def with_flusher(app, api, layer, monkeypatch):
    """A service with a flusher, not started yet, and a UDP listener stored for it."""
    monkeypatch.setattr(service_module, "FLUSH_SECONDS", 0.01)
    service = IntakeService(app, layer=layer, spawn=no_threads)
    app.services["intake"] = service
    _, _, receiver = make_push(api, "Network devices", "syslog:rfc5424")
    listener = made(api, receiver)
    return service, listener


def test_the_tick_stores_while_the_flusher_cannot_be_started_and_starts_it_again(
        app, api, layer, clock, monkeypatch):
    service, listener = with_flusher(app, api, layer, monkeypatch)
    seen = flushed_by_the_thread(service, monkeypatch)
    short = Shortage(monkeypatch)
    try:
        service.start()                                  # does not raise
        assert not service.flushing and service._flusher is None
        assert (short.refused, service.flusher_not_started) == (1, 1)
        assert any("could not be started" in line and NO_THREAD in line for line in app.logs)
        live = running(service, listener["id"])
        assert live.status == "listening"

        live.datagram(LINE, "192.0.2.10")
        assert service.tick(clock.advance(1))["stored"] == 1    # the tick, in its place
        assert short.refused == 1                               # too early to ask again
        live.datagram(LINE, "192.0.2.10")
        assert service.tick(clock.advance(service_module.FLUSHER_RETRY_SECONDS))["stored"] == 1
        assert short.refused == 2 and not service.flushing      # asked again: still none
        assert read(api, listener["id"])["counters"]["stored"] == 2

        short.on = False                                 # threads can be had again
        live.datagram(LINE, "192.0.2.10")
        assert service.tick(clock.advance(service_module.FLUSHER_RETRY_SECONDS))["stored"] == 1
        assert service.flushing and service.flusher_not_started == 2
        assert any(line.endswith("syslog lines was started") for line in app.logs)

        assert not seen.is_set()                         # every line so far: the tick
        live.datagram(LINE, "192.0.2.10")
        assert seen.wait(30)                             # now the thread stores
        assert service.tick(clock.advance(5))["stored"] == 0
        counters = read(api, listener["id"])["counters"]
        assert (counters["accepted"], counters["stored"], counters["buffered"]) == (4, 4, 0)
    finally:
        service.stop()
    assert not service.flushing


def test_a_stop_after_the_flusher_could_not_be_started_stores_what_was_buffered(
        app, api, svc, layer, clock, monkeypatch):
    service, listener = with_flusher(app, api, layer, monkeypatch)
    short = Shortage(monkeypatch)
    service.start()
    live = running(service, listener["id"])
    live.datagram(LINE, "192.0.2.10")
    service.stop()                                       # does not raise either
    assert live.counters.view()["stored"] == 1 and len(live.buffer) == 0
    index = svc.store.list_all("connections")[0].body["index"]
    assert len(indexed(app, svc, clock, index)) == 1
    # A stopped service is not given a flusher by a tick that comes late, also when
    # threads can be had again by then.
    short.on = False
    service.tick(clock.advance(60))
    assert short.refused == 1 and not service.flushing and service._flusher is None


def test_a_flusher_that_ended_is_replaced_at_the_next_tick(app, api, layer, clock,
                                                           monkeypatch):
    service, listener = with_flusher(app, api, layer, monkeypatch)
    seen = flushed_by_the_thread(service, monkeypatch)
    try:
        service.start()
        first = service._flusher
        assert service.flushing and first.name == "trailgrep-intake-flush"
        live = running(service, listener["id"])
        service._stop.set()                              # the thread ends; nobody called stop
        first.join(30)
        assert not first.is_alive() and not service.flushing

        live.datagram(LINE, "192.0.2.10")
        assert service.tick(clock.advance(5))["stored"] == 1    # stored by the tick
        assert service.flushing and service._flusher is not first
        assert service.flusher_restarts == 1
        assert any("had ended; another one was started" in line for line in app.logs)

        assert not seen.is_set()                         # the line so far: the tick
        live.datagram(LINE, "192.0.2.10")
        assert seen.wait(30)                             # and by the new thread from then on
        assert live.counters.view()["stored"] == 2
    finally:
        service.stop()


def test_a_line_that_a_flush_under_way_stores_is_seen_by_the_watcher(
        app, api, layer, clock, monkeypatch):
    """The interleaving that made the two tests above fail now and then, forced: the
    thread is inside a flush and has not read the buffer when the line arrives. A
    watcher that was put in at that moment waited for that line for ever."""
    service, listener = with_flusher(app, api, layer, monkeypatch)
    seen = flushed_by_the_thread(service, monkeypatch)
    entered, go = threading.Event(), threading.Event()
    real = service.listeners.running

    def held():
        if threading.current_thread().name == "trailgrep-intake-flush" and not go.is_set():
            entered.set()
            go.wait(30)
        return real()

    try:
        service.start()
        live = running(service, listener["id"])
        monkeypatch.setattr(service.listeners, "running", held)
        assert entered.wait(30)                          # inside `flush`, before it reads
        live.datagram(LINE, "192.0.2.10")
        go.set()
        assert seen.wait(30) and live.counters.view()["stored"] == 1
    finally:
        go.set()
        service.stop()


def test_the_flusher_outlives_a_flush_that_raises_what_is_not_an_exception(
        app, api, layer, clock, monkeypatch):
    service, listener = with_flusher(app, api, layer, monkeypatch)
    real = service.listeners.flush
    met, stored = threading.Event(), threading.Event()

    def flush():
        if not met.is_set():
            met.set()
            raise SystemExit("unforeseen")
        count = real()
        if count:
            stored.set()
        return count
    monkeypatch.setattr(service.listeners, "flush", flush)
    try:
        service.start()
        assert met.wait(30)
        live = running(service, listener["id"])
        live.datagram(LINE, "192.0.2.10")
        assert stored.wait(30)                           # the same thread, after the error
        assert service.flushing and service.flusher_restarts == 0
        assert any("were not stored: SystemExit" in line for line in app.logs)
    finally:
        service.stop()


def test_a_service_that_is_started_again_has_one_flusher(app, api, layer, monkeypatch):
    service, _ = with_flusher(app, api, layer, monkeypatch)

    def flushers():
        return [thread for thread in threading.enumerate()
                if thread.name == "trailgrep-intake-flush" and thread.is_alive()]
    before = set(flushers())
    try:
        service.start()
        first = service._flusher
        service.start()                                  # a second start changes nothing
        assert service._flusher is first
        service.stop()
        assert not first.is_alive()
        service.start()
        assert service.flushing and service._flusher is not first
        assert set(flushers()) - before == {service._flusher}
    finally:
        service.stop()
    assert set(flushers()) - before == set()


# -- the settings ------------------------------------------------------------------------


@pytest.mark.parametrize("text, listener, flusher", [
    (None, 30.0, 5.0), ("", 30.0, 5.0), ("soon", 30.0, 5.0), ("nan", 30.0, 5.0),
    ("12.5", 12.5, 12.5), ("0", 1.0, 0.1), ("-3", 1.0, 0.1), ("0.5", 1.0, 0.5),
    ("86400", 3600.0, 3600.0), ("inf", 3600.0, 3600.0),
])
def test_the_retry_times_are_settings_with_a_default_and_a_range(monkeypatch, text, listener,
                                                                 flusher):
    for name in (listeners_module.RETRY_VARIABLE, service_module.FLUSHER_RETRY_VARIABLE):
        if text is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, text)
    assert listeners_module.RETRY_VARIABLE == "TRAILGREP_INTAKE_LISTENER_RETRY_SECONDS"
    assert service_module.FLUSHER_RETRY_VARIABLE == "TRAILGREP_INTAKE_FLUSHER_RETRY_SECONDS"
    assert listeners_module._retry_seconds() == listener
    assert service_module._flusher_retry_seconds() == flusher
