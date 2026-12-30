"""A listener's allow list is a permission: it also ends the connections that are open.

`allow` is checked when a datagram arrives and when a connection is taken. rsyslog and
syslog-ng keep one connection open for days, so a list that was only checked at the
door would let a sender an administrator has just shut out go on delivering until it
happens to reconnect. When the list changes, the connections from addresses it does
not admit any more are closed, and nothing they deliver from then on is stored.
"""

from intake_testlib import Clock, FakeLayer, FakeSocket, indexed, make_push, no_threads
from trailgrep.intake import syslog
from trailgrep.intake.buffer import LineBuffer
from trailgrep.intake.listener import Listener
from trailgrep.intake.service import IntakeService

URL = "/v1/intake/listeners"
PORT = 5514
SENDER = "192.0.2.7"
OTHER = "198.51.100.9"
BEFORE = b"<165>1 2026-12-20T11:59:50.003Z web-1 app 4242 ID47 - sent while allowed"
AFTER = b"<165>1 2026-12-20T11:59:55.003Z web-1 app 4242 ID47 - sent after the change"


def test_a_sender_taken_off_the_allow_list_is_not_stored_any_more(app, api, layer, clock,
                                                                  svc):
    _, _, receiver = make_push(api, "Network devices", "syslog:rfc5424")
    service = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    app.services["intake"] = service
    service.start()
    try:
        body = {"name": "edge", "protocol": "tcp", "port": PORT, "receiver_id": receiver,
                "allow": ["192.0.2.0/24"]}
        created = api("POST", URL, body)
        assert created.status == 201, created.json_body()
        ident = created.json_body()["id"]
        (live,) = service.listeners.running()
        listening = layer.bound[("tcp", PORT)]

        # The sender connects while it is allowed and sends a line.
        conn = FakeSocket(BEFORE + b"\n")
        listening.incoming.append((conn, (SENDER, 40000)))
        session = live.accept_step()
        assert session is not None
        assert session.step() is True
        service.tick(clock.advance(5))
        assert [event["message"] for event in indexed(app, svc, clock, "syslog-rfc5424")] \
            == ["sent while allowed"]

        # An administrator shuts the sender out.
        changed = api("PUT", "%s/%s" % (URL, ident), dict(body, allow=["198.51.100.0/24"]))
        assert changed.status == 200, changed.json_body()
        assert changed.json_body()["allow"] == ["198.51.100.0/24"]
        service.tick(clock.advance(5))

        # The connection it had is closed, counted, and holds no place any more.
        assert conn.closed
        counters = live.counters.view()
        assert counters["dropped"]["not_allowed"] == 1 and counters["connections"] == 0
        assert SENDER in live.last_error["message"]

        # A connection the sender opens now is refused, as before.
        listening.incoming.append((FakeSocket(AFTER + b"\n"), (SENDER, 40001)))
        assert live.accept_step() is None
        assert live.counters.view()["dropped"]["not_allowed"] == 2

        # What its thread does with a line that was on its way: nothing is stored.
        conn.incoming.append(AFTER + b"\n")
        assert session.step() is False
        service.tick(clock.advance(5))
        assert [event["message"] for event in indexed(app, svc, clock, "syslog-rfc5424")] \
            == ["sent while allowed"]
        assert live.counters.view()["accepted"] == 1
    finally:
        service.stop()


def listener_with(buffer=None, protocol="tcp", allow=("192.0.2.0/24", "198.51.100.0/24")):
    made = Listener("lsn_1", protocol, "0.0.0.0", PORT, 262144, "cr_1", layer=FakeLayer(),
                    clock=Clock(), spawn=no_threads, allow=syslog.parse_allow(list(allow)))
    if buffer is not None:
        made.buffer = buffer
    assert made.start()
    return made


def connect(listener, peer, *reads):
    conn = FakeSocket(*reads)
    listener._socket.incoming.append((conn, (peer, 40000)))
    session = listener.accept_step()
    assert session is not None
    return conn, session


def test_a_line_read_while_the_list_changed_is_not_stored():
    """The connection's thread is inside a read when the list changes, and the read
    comes back with a line: it arrived from an address that may not send any more."""
    listener = listener_with()
    conn, session = connect(listener, SENDER)

    class ReadDuringTheChange(FakeSocket):
        def recv(self, size):
            listener.networks = syslog.parse_allow(["198.51.100.0/24"])
            return AFTER + b"\n" + b"<13>a line the sender had begun"

    session.conn = ReadDuringTheChange()
    assert session.step() is False
    assert session.step() is False              # and it stays finished
    counters = listener.counters.view()
    assert (counters["accepted"], len(listener.buffer)) == (0, 0)
    assert counters["dropped"]["not_allowed"] == 1      # the connection, once


def test_lines_that_waited_for_room_are_dropped_and_counted_when_the_list_changes():
    """A connection holds lines it has read and could not buffer yet (storage is slow).
    The list changes: those lines never reach the buffer, and they are counted."""
    listener = listener_with(LineBuffer(max_lines=1))
    assert listener.offer(b"<13>held", OTHER, 0.0)
    conn, session = connect(listener, SENDER, b"<13>one\n<13>two\n")
    assert session.step() is True
    assert len(session.pending) == 2

    listener.networks = syslog.parse_allow(["198.51.100.0/24"])
    stored = []
    assert listener.flush(lambda records, size: stored.extend(records)) == 1   # room now
    assert session.step() is False
    assert not session.pending and conn.closed
    assert listener.flush(lambda records, size: stored.extend(records)) == 0
    assert [record["message"] for record in stored] == ["<13>held"]
    counters = listener.counters.view()
    # One for the connection, two for its lines; every line received is accounted for.
    assert counters["dropped"]["not_allowed"] == 3
    assert (counters["received"], counters["accepted"]) == (3, 1)


def test_only_the_connections_the_new_list_shuts_out_are_closed():
    """Two senders are connected over TLS, one of them before its handshake. The list
    drops one network: the other sender's connection is not touched and is stored."""
    listener = listener_with(protocol="tls")
    out_conn, out = connect(listener, SENDER)                  # handshake still to do
    in_conn, kept = connect(listener, OTHER, BEFORE + b"\n")
    assert kept.step() is True and kept.ready                  # its handshake

    listener.networks = syslog.parse_allow(["198.51.100.0/24"])
    assert out_conn.closed and not in_conn.closed
    assert listener.sessions == [kept]
    assert out.step() is False and not out_conn.tls            # no handshake for it
    assert listener.counters.view()["dropped"]["malformed"] == 0
    assert kept.step() is True
    assert listener.counters.view()["accepted"] == 1

    # The same list again (every reconcile sets it), and a list that admits everyone:
    # nobody is closed and nothing is counted.
    before = listener.counters.view()
    listener.networks = syslog.parse_allow(["198.51.100.0/24"])
    listener.networks = []
    assert not in_conn.closed and listener.sessions == [kept]
    assert listener.counters.view() == before


def test_a_connection_taken_while_the_list_changes_is_refused_or_closed():
    """The list changes between the moment a connection arrives and the moment it is
    registered: it is asked under the lock the change takes, so the connection is
    refused. None is left open that the list in force does not admit."""
    listener = listener_with()

    class AcceptDuringTheChange(FakeSocket):
        def accept(self):
            listener.networks = syslog.parse_allow(["198.51.100.0/24"])
            return FakeSocket.accept(self)

    conn = FakeSocket(AFTER + b"\n")
    listener._socket = AcceptDuringTheChange((conn, (SENDER, 40000)))
    assert listener.accept_step() is None
    assert conn.closed and listener.sessions == []
    assert listener.counters.view()["dropped"]["not_allowed"] == 1
