"""A syslog service that is stopped while something is bringing its listeners in line.

`Listeners.reconcile` reads the stored listeners and then stops and starts sockets. The
tick of the scheduler runs it (a stopping server waits for a tick only so long and then
leaves it to end by itself), and so does the end of a create, update or delete request
(which no stop waits for). A reconcile that was under way when the stop came must end
without starting anything. A listener started in a stopped service says `listening`,
holds its port and takes lines that nothing stores, and the process that took the
background work over cannot open the port.

The order is forced, not timed: the stop runs, on a thread of its own and to its end,
at the moment the reconcile has read the stored listeners.
"""

import threading

import pytest

from intake_testlib import make_push, no_threads
from trailgrep.api.testing import FakeApp
from trailgrep.intake.service import IntakeService

URL = "/v1/intake/listeners"
LINE = b"<165>1 2026-12-20T11:59:50.003Z web-1 app 4242 ID47 - An application event"
PORT = 5514


def started(app, layer):
    service = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    app.services["intake"] = service
    service.start()
    return service


def listener(api, protocol="udp", name="edge", port=PORT):
    _, _, receiver = make_push(api, "Network devices " + name, "syslog:rfc5424")
    made = api("POST", URL, {"name": name, "protocol": protocol, "port": port,
                             "receiver_id": receiver})
    assert made.status == 201, made.json_body()
    return made.json_body()


def in_the_gap(service, run, skip=0):
    """Have `run` run, on a thread of its own and to its end, right after a `reconcile`
    has read the stored listeners: after its look at `started`, before it stops and
    starts sockets. `skip` reads are let through first."""
    real = service.listeners.records
    seen, done = [], []

    def records():
        found = real()
        seen.append(True)
        if len(seen) > skip and not done:
            done.append(True)
            other = threading.Thread(target=run)
            other.start()
            other.join(30)
            assert not other.is_alive(), "what was placed in the reconcile did not end"
        return found
    service.listeners.records = records
    return done


def successor(app, layer, clock):
    """The process that takes the background work over on the same machine."""
    other = FakeApp(app.data_dir, engine=app.engine, now=clock,
                    config={"public_url": "https://trailgrep.example.com"})
    return IntakeService(other, layer=layer, spawn=no_threads, flusher=False)


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
@pytest.mark.parametrize("stop_in_the_gap", [True, False],
                         ids=["stop during the tick", "tick, then stop"])
def test_a_stopped_service_holds_no_port_and_takes_no_lines(app, api, layer, clock,
                                                           protocol, stop_in_the_gap):
    service = started(app, layer)
    assert listener(api, protocol)["status"] == "listening"
    first_socket = layer.bound[(protocol, PORT)]

    if stop_in_the_gap:
        done = in_the_gap(service, service.stop)
        service.tick(clock.advance(5))          # the tick that was under way
        assert done, "the stop was never placed in the tick"
    else:
        service.tick(clock.advance(5))
        service.stop()

    assert first_socket.closed and not service.listeners.started
    left = service.listeners.running()
    held = layer.bound[(protocol, PORT)]
    taken = 0
    if protocol == "udp":
        for one in left:
            one.datagram(LINE, "192.0.2.7")     # a sender's next line
            taken += len(one.buffer)
    after = successor(app, layer, clock)
    after.start()
    try:
        (theirs,) = after.listeners.running()
        assert not left and held.closed and theirs.status == "listening", (
            "after stop() returned, the stopped service runs %d listener(s) with status "
            "%s; the port is %s; it took %d line(s) that nothing stores. The process "
            "that takes the work over gets: %s (%s)"
            % (len(left), [item.status for item in left],
               "closed" if held.closed else "open", taken, theirs.status, theirs.reason))
    finally:
        after.stop()
        for one in left:
            one.stop()


def test_a_request_that_was_ending_when_the_service_stopped_starts_nothing(
        app, api, layer, clock):
    """The reconcile at the end of the request that creates a listener: the service
    stops while it runs. The listener is stored and is not started here."""
    service = started(app, layer)
    done = in_the_gap(service, service.stop, skip=1)   # the first read is the request's own
    made = listener(api)
    assert done, "the stop was never placed in the request"

    assert service.listeners.running() == []
    assert (("udp", PORT) not in layer.bound) or layer.bound[("udp", PORT)].closed
    assert made["status"] != "listening", made
    after = successor(app, layer, clock)
    after.start()
    try:
        (theirs,) = after.listeners.running()
        assert theirs.status == "listening", theirs.reason
    finally:
        after.stop()


def test_a_reconcile_from_before_a_stop_starts_nothing_after_the_next_start(
        app, api, layer, clock):
    """Stopped and started again while a tick had read the stored listeners, and the
    listener was deleted in between: what the tick read is of before the stop, so it
    must not open the port of a listener that is no longer stored."""
    service = started(app, layer)
    ident = listener(api)["id"]

    def stop_delete_start():
        service.stop()
        service.listeners.delete(ident)
        service.start()
    done = in_the_gap(service, stop_delete_start)
    service.tick(clock.advance(5))
    assert done

    assert service.listeners.started
    assert service.listeners.running() == [], (
        "a listener that was deleted listens: %s"
        % ([(one.id, one.status) for one in service.listeners.running()],))
    assert layer.bound[("udp", PORT)].closed
    service.stop()


def test_a_service_started_again_after_a_stop_listens_again(app, api, layer, clock):
    """The guard: stop is not for ever. The same service, started again, listens, and
    its ticks go on bringing the listeners in line."""
    service = started(app, layer)
    listener(api)
    service.stop()
    service.tick(clock.advance(5))              # a tick after the stop: nothing
    assert service.listeners.running() == []

    service.start()
    (again,) = service.listeners.running()
    assert again.status == "listening" and not layer.bound[("udp", PORT)].closed
    listener(api, name="core", port=PORT + 1)
    service.tick(clock.advance(5))
    assert sorted(one.status for one in service.listeners.running()) == ["listening"] * 2
    service.stop()
    assert service.listeners.running() == []


def test_what_is_published_is_decided_under_the_lock_the_stop_takes(app, api, layer,
                                                                   clock):
    """A tick that had seen the service started must not write "listening" for the
    other processes after the stop wrote that nothing runs: while the state is written
    the stop cannot run. Asked from another thread, the lock is not to be had."""
    service = started(app, layer)
    listener(api)
    real = service.listeners._write_state
    free = []

    def write_state(listeners, flusher=None):
        def ask():
            got = service.listeners._lock.acquire(False)
            if got:
                service.listeners._lock.release()
            free.append(got)
        if listeners:
            other = threading.Thread(target=ask)
            other.start()
            other.join(30)
        return real(listeners, flusher)
    service.listeners._write_state = write_state
    service.tick(clock.advance(5))
    assert free == [False], "a stop can run between the look at `started` and the write"

    service.stop()
    service.listeners.publish({"wanted": True})     # the end of a tick that was late
    viewer = successor(app, layer, clock)           # not started: reads what was written
    shown = viewer.listeners.list()["items"]
    assert [item["status"] for item in shown] == ["stopped"], shown
