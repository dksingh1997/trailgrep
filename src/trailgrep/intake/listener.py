"""One syslog listener: a socket, the threads that read it, its counters, its buffer.

The protocol work is in `trailgrep.intake.syslog` and has no socket in it. What is here
is the thin part around it, written as single steps so that it can be driven by hand:

    listener.udp_step()         read one datagram, if one is waiting
    session = listener.accept_step()   take one TCP connection, if one is waiting
    session.step()              read once from that connection

The threads only repeat those steps until the listener stops. Sockets come from a
`SocketLayer`; tests pass a layer of scripted sockets and call the steps themselves.

Backpressure. Lines wait in a bounded `LineBuffer` until the flusher has stored them.
When it is full a UDP datagram is dropped and counted, because UDP has no way to say
"wait". A TCP connection is simply not read until there is room, so the sender's own
queue fills and it slows down; nothing is lost.

Threads. A listener has one thread that reads its socket (datagrams, or new
connections) and one for each TCP or TLS connection. `status` is "listening" only
while the first of them is there to read the port:

- A listener whose thread cannot be started ("can't start new thread") is `failed`,
  its port is closed, and `start` returns False as for a port it cannot bind.
- A connection whose thread cannot be started is closed and counted under
  `connection_limit`; the listener goes on taking connections, and the sender
  connects again.
- Nothing a datagram or a connection raises ends the listener's thread: the loop is
  entered again (`_serve`). Should the thread end all the same, `serving` is False
  and `ensure` starts another one.

Who may send. `networks` is the listener's allow list, and it is a permission, not
only a check at the door: a datagram is checked when it arrives, a connection when it
is taken, and when the list is replaced (`listener.networks = ...`) every connection
that is open from an address the new list does not admit is closed. From that moment
nothing such a connection delivers goes into the buffer: the lines it had read and not
buffered yet, and what arrives before its socket is closed, are dropped and counted
under `not_allowed`.

Stopping. `stop` closes the sockets and waits for the threads. The whole lines a
connection had read and that waited for room in the buffer are taken into it then, past
its bound: the sender has them acknowledged, and nothing arrives behind them any more.
The start of a line that had not ended is no line; it goes with the connection. What
is buffered after that the caller stores, and what it cannot store it keeps on disk
for the listener's next start (`put_away`, `trailgrep.intake.spool`).

Kept lines. A listener that starts is given the lines that were kept for it
(`restore`). They are the oldest in its buffer and stay in their file until they are
stored: `kept` says how many of the oldest buffered lines are in the file, and each
time lines leave the buffer `keep` is called with the ones that are still there, to
bring the file in line. A line is taken off the disk only after the receiver took it.

Counters (since the listener was created in this process):

    received          datagrams and framed messages seen, refused connections included
                      (also a connection closed because the allow list changed)
    accepted          lines put in the buffer
    stored            lines written to object storage
    dropped           by reason: too_large, not_allowed, buffer_full, malformed,
                      connection_limit (also a connection no thread could be
                      started for), no_receiver (the receiver was deleted),
                      not_stored (storage refused them until the listener stopped,
                      and they could not be kept on disk for its next start),
                      not_writable (a line that can never be written to storage, such
                      as JSON with half a surrogate pair; it is in the connection's
                      rejected records, and the reason is listed once it happened)
    last_message_at   when the last message arrived
"""

from __future__ import annotations

import errno
import os
import socket
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple

from . import syslog
from .buffer import LineBuffer

POLL_SECONDS = 0.5         # how long a blocked read waits before it looks at the stop flag
HANDSHAKE_SECONDS = 10.0
READ_BYTES = 65536
MAX_DATAGRAM = 65535
MAX_CONNECTIONS = 256      # TCP connections one listener holds at a time
FLUSH_LINES = 5000         # lines written to storage as one object
FLUSH_BYTES = 8 * 1024 * 1024
LINE_OVERHEAD = 96         # what a buffered line costs beside its text
UDP_RECEIVE_BUFFER = 4 * 1024 * 1024

DROP_REASONS = ("too_large", "not_allowed", "buffer_full", "malformed", "connection_limit",
                "no_receiver", "not_stored")

LISTENING = "listening"
FAILED = "failed"
STOPPED = "stopped"


def stamp(epoch: float) -> str:
    """Epoch seconds as RFC 3339 with milliseconds."""
    moment = datetime.fromtimestamp(float(epoch), timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (moment.microsecond // 1000,)


def record(listener_id: str, line: str, peer: str, received_at: float,
           transport: str) -> Dict[str, Any]:
    """The record a line is handed to the receiver as: its text, and under `syslog`
    the peer it came from, when it was received, the protocol it arrived over and the
    listener that took it in."""
    return {"message": line,
            "syslog": {"peer": peer, "received_at": stamp(received_at),
                       "transport": transport, "listener_id": listener_id}}


def peer_host(peer: Any) -> str:
    """The address part of what `accept` or `recvfrom` says about the sender."""
    if isinstance(peer, (tuple, list)) and peer:
        return str(peer[0])
    return str(peer or "")


def explain_bind(err: BaseException, protocol: str, host: str, port: int) -> str:
    """Why a bind failed, as a sentence that says what to change."""
    where = "%s port %d on %s" % ("UDP" if protocol == "udp" else "TCP", port, host)
    code = getattr(err, "errno", None)
    if code == errno.EADDRINUSE:
        return ("%s is already in use by another program on this machine. Choose another "
                "port, or stop that program." % (where,))
    if code in (errno.EACCES, errno.EPERM):
        return ("The server is not allowed to listen on %s. Ports below 1024 need "
                "administrator rights; choose a port above 1024 (5514 is common) and, if "
                "senders must use 514, forward that port to it." % (where,))
    if code == errno.EADDRNOTAVAIL:
        return ("%s is not an address of this machine. Use 0.0.0.0 for every IPv4 "
                "address, :: for IPv6 as well, or one of the machine's own addresses."
                % (host,))
    return "The server could not listen on %s: %s." % (
        where, getattr(err, "strerror", None) or err)


class Counters(object):
    """A listener's counters. Safe to change from every thread of the listener."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.received = 0
        self.accepted = 0
        self.stored = 0
        self.dropped: Dict[str, int] = {reason: 0 for reason in DROP_REASONS}
        self.last_message_at: Optional[float] = None
        self.connections = 0

    def got(self, now: float) -> None:
        with self._lock:
            self.received += 1
            self.last_message_at = now

    def took(self) -> None:
        with self._lock:
            self.accepted += 1

    def kept(self, count: int) -> None:
        with self._lock:
            self.stored += count

    def drop(self, reason: str, count: int = 1) -> None:
        with self._lock:
            self.dropped[reason] = self.dropped.get(reason, 0) + count

    def view(self) -> Dict[str, Any]:
        with self._lock:
            dropped = dict(self.dropped)
            return {"received": self.received, "accepted": self.accepted,
                    "stored": self.stored, "dropped": dropped,
                    "dropped_total": sum(dropped.values()),
                    "last_message_at": None if self.last_message_at is None
                    else stamp(self.last_message_at),
                    "connections": self.connections}


def _thread(target: Callable[[], None], name: str) -> Any:
    made = threading.Thread(target=target, name=name, daemon=True)
    made.start()
    return made


def _close(sock: Any) -> None:
    try:
        sock.close()
    except Exception:  # noqa: BLE001 - a socket that will not close is already gone
        pass


class SocketLayer(object):
    """Where real sockets come from. Every socket gets a short timeout, so a thread
    blocked on it notices a stop within `POLL_SECONDS`."""

    @staticmethod
    def _family(host: str) -> int:
        return socket.AF_INET6 if ":" in host else socket.AF_INET

    def _bound(self, kind: int, host: str, port: int) -> Any:
        family = self._family(host)
        sock = socket.socket(family, kind)
        try:
            if family == socket.AF_INET6 and host == "::":
                try:  # :: then takes IPv4 senders too
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                except (OSError, AttributeError):
                    pass
            if kind == socket.SOCK_STREAM and os.name != "nt":
                # A restart may bind again while old connections are still closing.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if kind == socket.SOCK_DGRAM:
                # Room for a burst while the reader is busy. Some systems cap the size
                # silently and some refuse one above their limit, so ask for less then.
                for size in (UDP_RECEIVE_BUFFER, UDP_RECEIVE_BUFFER // 4,
                             UDP_RECEIVE_BUFFER // 16):
                    try:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
                        break
                    except OSError:
                        continue
            sock.bind((host, port))
            if kind == socket.SOCK_STREAM:
                sock.listen(128)
            sock.settimeout(POLL_SECONDS)
        except BaseException:
            sock.close()
            raise
        return sock

    def udp(self, host: str, port: int) -> Any:
        return self._bound(socket.SOCK_DGRAM, host, port)

    def tcp(self, host: str, port: int) -> Any:
        return self._bound(socket.SOCK_STREAM, host, port)

    def probe(self, protocol: str, host: str, port: int) -> None:
        """Bind and let go again: raises the `OSError` a real start would meet."""
        _close(self.udp(host, port) if protocol == "udp" else self.tcp(host, port))

    def accepted(self, conn: Any) -> None:
        """Prepare a connection that was just accepted."""
        conn.settimeout(POLL_SECONDS)
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass

    def tls_context(self, cert: Optional[str], key: Optional[str]) -> Any:
        """The server-side TLS context for a certificate and key file. Raises
        `ValueError` with what is wrong with the files."""
        from trailgrep.server.tls import make_context
        return make_context(cert or "", key or "")

    def handshake(self, context: Any, conn: Any, timeout: float) -> Any:
        """The connection wrapped in TLS, handshake done. Raises `OSError`."""
        wrapped = context.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        wrapped.settimeout(timeout)
        wrapped.do_handshake()
        wrapped.settimeout(POLL_SECONDS)
        return wrapped


class Session(object):
    """One TCP (or TLS) connection of a listener."""

    def __init__(self, listener: "Listener", conn: Any, peer: str):
        self.listener = listener
        self.conn = conn
        self.peer = peer
        self.framer = syslog.Framer(listener.max_bytes)
        self.pending: Deque[bytes] = deque()
        self.ready = listener.protocol != "tls"   # false until the TLS handshake is done
        self.ended = False                        # the sender closed; only draining is left
        #: Its address was taken off the allow list while it was connected. Set by the
        #: listener under its lock; nothing of this connection is buffered after it.
        self.refused = False
        self.thread: Any = None

    def run(self) -> None:
        try:
            while not self.listener.stopping and self.step():
                pass
        except Exception as err:  # noqa: BLE001 - one connection must not hurt the rest
            self.listener.note("A connection from %s ended on an error: %s: %s."
                               % (self.peer, type(err).__name__, err))
        finally:
            self.close()

    def step(self) -> bool:
        """Do one thing for this connection. False when it is finished."""
        listener = self.listener
        if self.refused:
            return self._turned_away()
        if not self.ready:
            try:
                self.conn = listener.layer.handshake(listener.context, self.conn,
                                                     HANDSHAKE_SECONDS)
            except (OSError, ValueError) as err:
                if self.refused:  # the handshake ended because the listener closed it
                    return self._turned_away()
                listener.counters.drop("malformed")
                listener.note("A sender at %s did not complete the TLS handshake (%s). "
                              "Check that it speaks TLS to this port and accepts the "
                              "listener's certificate."
                              % (self.peer, getattr(err, "reason", None)
                                 or type(err).__name__))
                return False
            self.ready = True
            return True
        if self.pending and not self._drain():
            if self.refused:
                return self._turned_away()
            # The buffer is full: leave the socket unread, so the sender has to wait.
            # Wait for room for the line that waits, not for any room at all: a buffer
            # full by its bytes has a byte to spare, and this thread would spin. The
            # wait ends after `POLL_SECONDS` at the latest, so a stop is noticed.
            listener.buffer.wait_room(POLL_SECONDS, len(self.pending[0]) + LINE_OVERHEAD)
            return True
        if self.ended:
            return False
        try:
            data = self.conn.recv(READ_BYTES)
        except socket.timeout:
            return True
        except OSError:
            if listener.stopping:
                # The listener closed the connection itself, to stop. That is not the
                # sender ending its last line: what it had begun is no line.
                return False
            data = b""
        if self.refused:
            # The allow list changed while this read was waiting. What the read brought
            # arrived from an address that may not send any more: it is not taken, and
            # neither is the line the sender had begun.
            return self._turned_away()
        if data:
            self._take(self.framer.feed(data))
        else:
            self._take(self.framer.finish())
            self.ended = True
        if self.framer.closed and not self.ended:
            self.ended = True  # the framing is broken: stop reading, keep what is whole
        if not self._drain():
            return True if not self.refused else self._turned_away()
        return not self.ended

    def _turned_away(self) -> bool:
        """The end of a connection whose address was taken off the allow list: the
        lines it had read and not buffered are dropped and counted. Always False."""
        if self.pending:
            self.listener.counters.drop("not_allowed", len(self.pending))
            self.pending.clear()
        self.ended = True
        return False

    def _take(self, results: Sequence[Tuple[str, Any]]) -> None:
        listener = self.listener
        for kind, payload in results:
            if kind == syslog.MALFORMED:
                listener.counters.drop("malformed")
                listener.note("From %s: %s" % (self.peer, payload))
                continue
            listener.counters.got(listener.clock())
            if kind == syslog.TOO_LARGE:
                listener.counters.drop("too_large")
            else:
                self.pending.append(payload)

    def _drain(self) -> bool:
        """Move waiting messages into the buffer. False when it has no room left, and
        when the connection may not send any more (`refused` is true then)."""
        listener = self.listener
        while self.pending:
            if not listener.offer_from(self, self.pending[0]):
                return False
            self.pending.popleft()
        return True

    def close(self) -> None:
        _close(self.conn)
        self.listener.forget(self)


class Listener(object):
    """See the module text. `start` never raises: a listener that cannot bind has
    `status == "failed"` and says why in `reason`."""

    def __init__(self, ident: str, protocol: str, host: str, port: int, max_bytes: int,
                 receiver_id: str, layer: Any = None, clock: Optional[Callable[[], float]] = None,
                 allow: Sequence[Any] = (), tls: Optional[Dict[str, Any]] = None,
                 counters: Optional[Counters] = None, buffer: Optional[LineBuffer] = None,
                 spawn: Optional[Callable[[Callable[[], None], str], Any]] = None,
                 max_connections: int = MAX_CONNECTIONS):
        self.id = ident
        self.protocol = protocol
        self.host = host
        self.port = int(port)
        self.max_bytes = int(max_bytes)
        self.receiver_id = receiver_id
        self.layer = layer or SocketLayer()
        self.clock = clock or time.time
        self._networks: List[Any] = list(allow)
        self.tls = dict(tls or {})
        self.counters = counters or Counters()
        self.buffer = buffer or LineBuffer()
        self.spawn = spawn or _thread
        self.max_connections = int(max_connections)
        self.status = STOPPED
        self.reason: Optional[str] = None
        self.last_error: Optional[Dict[str, str]] = None
        self.context: Any = None
        self._socket: Any = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._sessions: List[Session] = []
        self._threads: List[Any] = []
        #: Held from `peek` to `drop`: two callers that store at the same moment (the
        #: flusher, a tick, a stop) take turns, so no line is stored twice.
        self._flushing = threading.Lock()
        #: How many of the oldest buffered lines are also in the listener's file of
        #: kept lines, and what makes that file hold the lines it is given: it returns
        #: False when the file could not be written. None for a listener that has no
        #: such file. Both change under `_flushing`.
        self.kept = 0
        self.keep: Optional[Callable[[List[Any]], bool]] = None
        #: The file could not be brought in line when lines left the buffer: it holds
        #: lines that were stored since. It is written again with the next flush.
        self.behind = False

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    @property
    def networks(self) -> List[Any]:
        """The allow list: the networks that may send. Empty means everyone."""
        return self._networks

    @networks.setter
    def networks(self, allow: Sequence[Any]) -> None:
        """Replace the allow list. A connection that is open from an address the new
        list does not admit is closed and counted like one that was refused at the
        door. When this returns, nothing more of such a connection is buffered: its
        thread finds the socket closed, drops what it holds and ends."""
        allow = list(allow)
        with self._lock:
            if allow == self._networks:
                return
            self._networks = allow
            shut = [session for session in self._sessions
                    if not syslog.is_allowed(allow, session.peer)]
            for session in shut:
                session.refused = True
                self._sessions.remove(session)
            self.counters.connections = len(self._sessions)
        for session in shut:
            _close(session.conn)
            self.counters.got(self.clock())
            self.counters.drop("not_allowed")
        if shut:
            self._say("The allow list changed: %d open connection%s from %s %s closed, "
                      "because the list does not include %s any more."
                      % (len(shut), "" if len(shut) == 1 else "s",
                         ", ".join(sorted(set(session.peer for session in shut))[:5]),
                         "was" if len(shut) == 1 else "were",
                         "that address" if len(shut) == 1 else "those addresses"))

    @property
    def sessions(self) -> List[Session]:
        with self._lock:
            return list(self._sessions)

    @property
    def serving(self) -> bool:
        """Whether the thread that reads the socket is there. A thread a `spawn`
        started nothing for (tests run the steps themselves) counts as there."""
        for thread in self._threads:
            alive = getattr(thread, "is_alive", None)
            if callable(alive) and not alive():
                return False
        return True

    def note(self, message: str) -> None:
        """Remember the last thing that went wrong, for `GET /v1/intake/listeners`."""
        self.last_error = {"message": message, "at": stamp(self.clock())}

    def _say(self, message: str) -> None:
        """`note`, where an error was just caught: never raises, because a note that
        fails must not end the thread that wrote it."""
        try:
            self.note(message)
        except Exception:  # noqa: BLE001
            pass

    # -- start and stop --------------------------------------------------------------

    def start(self) -> bool:
        """Bind and start reading. False, with `status` "failed", when that fails."""
        self._stop.clear()
        try:
            if self.protocol == "tls":
                self.context = self.layer.tls_context(self.tls.get("cert"),
                                                      self.tls.get("key"))
            if self.protocol == "udp":
                self._socket = self.layer.udp(self.host, self.port)
            else:
                self._socket = self.layer.tcp(self.host, self.port)
        except OSError as err:
            return self._failed(explain_bind(err, self.protocol, self.host, self.port))
        except ValueError as err:
            return self._failed("The TLS certificate or key cannot be used: %s. Fix the "
                                "files, or point `tls.cert` and `tls.key` at the right "
                                "ones." % (err,))
        except Exception as err:  # noqa: BLE001 - it must not take the server along
            return self._failed("The listener could not start: %s: %s."
                                % (type(err).__name__, err))
        try:
            self._spawn()
        except Exception as err:  # noqa: BLE001 - "can't start new thread"
            return self._no_thread(err)
        # Only now: a listener is listening when a thread reads its port.
        self.status = LISTENING
        self.reason = None
        return True

    def _spawn(self) -> None:
        """Start the thread that reads the socket. Raises what `spawn` raises."""
        self._threads = [self.spawn(self._serve, "trailgrep-intake-%s" % (self.id,))]

    def ensure(self) -> bool:
        """Have the thread that reads the socket running: start another one when it
        ended although nobody stopped the listener. False, with `status` "failed" and
        the port closed, when none can be started. Never raises."""
        if self.status != LISTENING or self.stopping or self.serving:
            return self.status == LISTENING
        try:
            self._spawn()
        except Exception as err:  # noqa: BLE001 - "can't start new thread"
            return self._no_thread(err)
        self._say("The thread that reads this listener had ended. It was started again.")
        return True

    def _no_thread(self, err: BaseException) -> bool:
        """The thread that reads the socket could not be started. The port is closed,
        so that a sender is refused and not left with a connection nobody reads."""
        if self._socket is not None:
            _close(self._socket)
        self._threads = []
        return self._failed("The server could not start the thread that reads this "
                            "listener (%s: %s), so its port is closed. It is tried "
                            "again by itself." % (type(err).__name__, err))

    def _failed(self, reason: str) -> bool:
        self.status = FAILED
        self.reason = reason
        self._socket = None
        return False

    def stop(self) -> None:
        """Close the socket and every connection, and wait briefly for the threads."""
        self._stop.set()
        sessions = self.sessions
        if self._socket is not None:
            _close(self._socket)
        for session in sessions:
            _close(session.conn)
        current = threading.current_thread()
        threads = self._threads + [session.thread for session in sessions]
        for thread in threads:
            if thread is not None and thread is not current and hasattr(thread, "join"):
                thread.join(4 * POLL_SECONDS)
        self._threads = []
        self._socket = None
        if self.status == LISTENING:
            self.status = STOPPED
        self._take_waiting(sessions)

    def _take_waiting(self, sessions: Sequence[Session]) -> None:
        """The whole lines the connections had read and that waited for room in the
        buffer when the listener stopped. They were taken in, so they go into the
        buffer now, past its bound and in the order each connection read them: what
        the stop cannot store of them it keeps or counts, and none goes unsaid. Those
        of a connection that the allow list had shut out are dropped and counted, as
        its own thread would have done."""
        now = self.clock()
        for session in sessions:
            while True:
                try:
                    # One at a time: a thread that outlived the wait may take one too.
                    message = session.pending.popleft()
                except IndexError:
                    break
                if session.refused:
                    self.counters.drop("not_allowed")
                    continue
                self.buffer.force(self._item(message, session.peer, now),
                                  len(message) + LINE_OVERHEAD)
                self.counters.took()

    def _serve(self) -> None:
        """What the listener's thread runs: the loop of its protocol, and the loop
        again should it ever end although nobody stopped the listener. Nothing in the
        loops lets an error out; this is for the one nobody foresaw, so that a port is
        never left open with nobody reading it."""
        loop = self._serve_udp if self.protocol == "udp" else self._serve_tcp
        stop = self._stop
        while not stop.is_set():
            try:
                loop()
            except BaseException as err:  # noqa: BLE001
                self._say("The thread that reads this listener met an error and goes "
                          "on: %s: %s." % (type(err).__name__, err))
                stop.wait(POLL_SECONDS)

    # -- UDP -------------------------------------------------------------------------

    def _serve_udp(self) -> None:
        while not self.stopping:
            try:
                self.udp_step()
            except OSError as err:
                if self.stopping:
                    break
                self.note("Reading from the socket failed: %s." % (err,))
                self._stop.wait(POLL_SECONDS)
            except Exception as err:  # noqa: BLE001 - one bad datagram must not end the loop
                self.note("A datagram could not be handled: %s: %s."
                          % (type(err).__name__, err))

    def udp_step(self) -> bool:
        """Read one datagram. False when none arrived within the socket's timeout."""
        try:
            data, peer = self._socket.recvfrom(min(self.max_bytes, MAX_DATAGRAM) + 1)
        except socket.timeout:
            return False
        self.datagram(data, peer_host(peer))
        return True

    def datagram(self, data: bytes, peer: str) -> None:
        """Count one datagram and buffer its message, or drop it and count why."""
        now = self.clock()
        self.counters.got(now)
        if not syslog.is_allowed(self.networks, peer):
            self.counters.drop("not_allowed")
            return
        kind, payload = syslog.datagram(data, self.max_bytes)
        if kind == syslog.TOO_LARGE:
            self.counters.drop("too_large")
        elif kind == syslog.MALFORMED:
            self.counters.drop("malformed")
        elif not self.offer(payload, peer, now):
            self.counters.drop("buffer_full")

    # -- TCP and TLS -----------------------------------------------------------------

    def _serve_tcp(self) -> None:
        while not self.stopping:
            try:
                session = self.accept_step()
            except OSError as err:
                if self.stopping:
                    break
                self.note("Accepting a connection failed: %s." % (err,))
                self._stop.wait(POLL_SECONDS)
                continue
            except Exception as err:  # noqa: BLE001 - keep accepting
                self.note("A connection could not be taken: %s: %s."
                          % (type(err).__name__, err))
                continue
            if session is not None:
                self._hand_over(session)

    def _hand_over(self, session: Session) -> bool:
        """Start the thread that reads a connection that was just taken. When none can
        be started the connection is closed and counted, its place is free again, and
        the listener goes on taking connections: False then."""
        try:
            session.thread = self.spawn(session.run,
                                        "trailgrep-intake-%s-conn" % (self.id,))
            return True
        except BaseException as err:  # noqa: BLE001 - "can't start new thread"
            session.close()
            self.counters.drop("connection_limit")
            self._say("A connection from %s was closed: the server could not start a "
                      "thread to read it (%s: %s). Nothing was read from it; the sender "
                      "should connect again." % (session.peer, type(err).__name__, err))
            if not isinstance(err, Exception):
                raise
        # A system out of threads is not asked for one by every waiting connection at
        # once: they wait in the socket's queue meanwhile.
        self._stop.wait(POLL_SECONDS)
        return False

    def accept_step(self) -> Optional[Session]:
        """Take one connection. None when none is waiting, or when it was turned away
        (not in the allow list, or the listener holds as many as it may)."""
        try:
            conn, peer = self._socket.accept()
        except socket.timeout:
            return None
        host = peer_host(peer)
        session = None
        with self._lock:
            # Asked under the lock that a change of the list takes: a connection is
            # either refused by the new list here, or it is among those the change
            # closes. None slips in between the two.
            allowed = syslog.is_allowed(self._networks, host)
            if allowed and len(self._sessions) < self.max_connections:
                session = Session(self, conn, host)
                self._sessions.append(session)
                self.counters.connections = len(self._sessions)
        if not allowed:
            self.counters.got(self.clock())
            self.counters.drop("not_allowed")
            _close(conn)
            return None
        if session is None:
            self.counters.drop("connection_limit")
            self.note("A connection from %s was refused: the listener already holds %d. "
                      "Senders should keep one connection open and reuse it."
                      % (host, self.max_connections))
            _close(conn)
            return None
        try:
            self.layer.accepted(conn)
        except OSError:
            session.close()
            return None
        return session

    def forget(self, session: Session) -> None:
        with self._lock:
            if session in self._sessions:
                self._sessions.remove(session)
            self.counters.connections = len(self._sessions)

    # -- the buffer ------------------------------------------------------------------

    def offer_from(self, session: Session, message: bytes) -> bool:
        """Buffer one message of a connection. False when the buffer is full, and when
        the connection's address was taken off the allow list (`session.refused`). The
        lock is the one a change of the list holds, so no message of a connection goes
        in after the change that shut it out."""
        with self._lock:
            if session.refused:
                return False
            return self.offer(message, session.peer, self.clock())

    def _item(self, message: bytes, peer: str, now: float) -> Tuple[Any, ...]:
        """What the buffer holds of a line: its text, where it came from, when, its
        size in bytes, and the protocol it arrived over. The protocol is kept with the
        line because a line that waits on disk over a stop may be handed over by a
        listener whose protocol was changed since."""
        return (syslog.text(message), peer, now, len(message), self.protocol)

    def offer(self, message: bytes, peer: str, now: float) -> bool:
        """Buffer one message. False when the buffer is full."""
        if not self.buffer.offer(self._item(message, peer, now),
                                 len(message) + LINE_OVERHEAD):
            return False
        self.counters.took()
        return True

    def record(self, line: str, peer: str, received_at: float,
               transport: Optional[str] = None) -> Dict[str, Any]:
        """The record handed to the receiver: the line, as the HEC raw endpoint hands
        it over, with where it came from beside it. `transport` is the protocol the
        line arrived over; the listener's own when not given."""
        return record(self.id, line, peer, received_at, transport or self.protocol)

    def restore(self, lines: Sequence[Tuple[Any, ...]],
                keep: Callable[[List[Any]], bool]) -> None:
        """Take the lines that were kept on disk for this listener, before it starts:
        they are the oldest in its buffer from here on, and `keep` is what brings
        their file in line as they are stored (see the module text). `lines` are as
        the buffer holds them (`_item`)."""
        with self._flushing:
            self.buffer.restore([(line, int(line[3]) + LINE_OVERHEAD) for line in lines])
            self.kept += len(lines)
            self.keep = keep

    def _left(self, count: int) -> None:
        """`count` of the oldest lines left the buffer, stored or dropped: the ones
        among them that were in the file of kept lines are taken out of it. Called
        under `_flushing`. A file that cannot be written now is written with the next
        flush; until then it holds lines that are stored already."""
        if self.keep is None or not (self.kept or self.behind):
            return
        if count:
            self.kept = max(0, self.kept - count)
        still = self.buffer.peek(self.kept, float("inf")) if self.kept else []
        self.behind = not self.keep(still)

    def flush(self, store: Callable[[List[Dict[str, Any]], int], Any]) -> int:
        """Hand the oldest buffered lines to `store(records, size)`. They leave the
        buffer only when `store` returns; when it raises they stay for the next try.
        `store` may return how many of the lines can never be written: those leave
        the buffer too, counted as dropped (`not_writable`), so that one such line
        does not hold up every line behind it. Returns how many were stored."""
        with self._flushing:
            if self.behind:
                self._left(0)
            items = self.buffer.peek(FLUSH_LINES, FLUSH_BYTES)
            if not items:
                return 0
            records = [self.record(line, peer, at, transport)
                       for line, peer, at, _, transport in items]
            refused = store(records, sum(size for _, _, _, size, _ in items))
            if type(refused) is not int or not 0 < refused <= len(items):
                refused = 0
            self.buffer.drop(len(items))
            # Only now, when the receiver has them, do they leave the disk too.
            self._left(len(items))
            self.counters.kept(len(items) - refused)
            if refused:
                self.counters.drop("not_writable", refused)
            return len(items) - refused

    def discard(self, reason: str) -> int:
        """Throw away what is buffered and count it under `reason`. Waits for a
        `flush` that is under way, so its lines are counted as stored or as thrown
        away and not as both."""
        with self._flushing:
            count = self.buffer.clear()
            self._left(count)
        if count:
            self.counters.drop(reason, count)
        return count

    def put_away(self, keep: Callable[[List[Any]], int], reason: str) -> Tuple[int, int]:
        """For a listener that has stopped: hand everything that is still buffered to
        `keep(lines)`, which says how many of them, from the oldest, are kept on disk
        for the listener's next start; it never raises. The others are counted as
        dropped under `reason`. Returns `(kept, dropped)`. The buffer is empty then,
        and this listener has nothing to do with the file any more. Waits for a
        `flush` that is under way, so its lines are stored or kept and not both."""
        with self._flushing:
            lines = self.buffer.peek(len(self.buffer), float("inf"))
            kept = keep(lines)
            if type(kept) is not int or not 0 <= kept <= len(lines):
                kept = 0
            self.buffer.clear()
            self.kept, self.keep, self.behind = 0, None, False
        lost = len(lines) - kept
        if lost:
            self.counters.drop(reason, lost)
        return kept, lost


__all__ = ["Counters", "DROP_REASONS", "FAILED", "LINE_OVERHEAD", "LISTENING", "Listener",
           "STOPPED", "Session", "SocketLayer", "explain_bind", "peer_host", "record",
           "stamp"]
