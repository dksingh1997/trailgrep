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

Counters (since the listener was created in this process):

    received          datagrams and framed messages seen, refused connections included
    accepted          lines put in the buffer
    stored            lines written to object storage
    dropped           by reason: too_large, not_allowed, buffer_full, malformed,
                      connection_limit, no_receiver (the receiver was deleted),
                      not_stored (storage refused them until the listener stopped)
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
        if not self.ready:
            try:
                self.conn = listener.layer.handshake(listener.context, self.conn,
                                                     HANDSHAKE_SECONDS)
            except (OSError, ValueError) as err:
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
            # The buffer is full: leave the socket unread, so the sender has to wait.
            listener.buffer.wait_room(POLL_SECONDS)
            return True
        if self.ended:
            return False
        try:
            data = self.conn.recv(READ_BYTES)
        except socket.timeout:
            return True
        except OSError:
            data = b""
        if data:
            self._take(self.framer.feed(data))
        else:
            self._take(self.framer.finish())
            self.ended = True
        if self.framer.closed and not self.ended:
            self.ended = True  # the framing is broken: stop reading, keep what is whole
        if not self._drain():
            return True
        return not self.ended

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
        """Move waiting messages into the buffer. False when it has no room left."""
        listener = self.listener
        while self.pending:
            if not listener.offer(self.pending[0], self.peer, listener.clock()):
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
        self.networks = list(allow)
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

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    @property
    def sessions(self) -> List[Session]:
        with self._lock:
            return list(self._sessions)

    def note(self, message: str) -> None:
        """Remember the last thing that went wrong, for `GET /v1/intake/listeners`."""
        self.last_error = {"message": message, "at": stamp(self.clock())}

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
        self.status = LISTENING
        self.reason = None
        loop = self._serve_udp if self.protocol == "udp" else self._serve_tcp
        self._threads.append(self.spawn(loop, "trailgrep-intake-%s" % (self.id,)))
        return True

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
                session.thread = self.spawn(session.run, "trailgrep-intake-%s-conn" % (self.id,))

    def accept_step(self) -> Optional[Session]:
        """Take one connection. None when none is waiting, or when it was turned away
        (not in the allow list, or the listener holds as many as it may)."""
        try:
            conn, peer = self._socket.accept()
        except socket.timeout:
            return None
        host = peer_host(peer)
        if not syslog.is_allowed(self.networks, host):
            self.counters.got(self.clock())
            self.counters.drop("not_allowed")
            _close(conn)
            return None
        session = None
        with self._lock:
            if len(self._sessions) < self.max_connections:
                session = Session(self, conn, host)
                self._sessions.append(session)
                self.counters.connections = len(self._sessions)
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

    def offer(self, message: bytes, peer: str, now: float) -> bool:
        """Buffer one message. False when the buffer is full."""
        if not self.buffer.offer((syslog.text(message), peer, now, len(message)),
                                 len(message) + LINE_OVERHEAD):
            return False
        self.counters.took()
        return True

    def record(self, line: str, peer: str, received_at: float) -> Dict[str, Any]:
        """The record handed to the receiver: the line, as the HEC raw endpoint hands
        it over, with where it came from beside it."""
        return {"message": line,
                "syslog": {"peer": peer, "received_at": stamp(received_at),
                           "transport": self.protocol, "listener_id": self.id}}

    def flush(self, store: Callable[[List[Dict[str, Any]], int], Any]) -> int:
        """Hand the oldest buffered lines to `store(records, size)`. They leave the
        buffer only when `store` returns; when it raises they stay for the next try.
        Returns how many were stored."""
        items = self.buffer.peek(FLUSH_LINES, FLUSH_BYTES)
        if not items:
            return 0
        records = [self.record(line, peer, at) for line, peer, at, _ in items]
        store(records, sum(size for _, _, _, size in items))
        self.buffer.drop(len(items))
        self.counters.kept(len(items))
        return len(items)

    def discard(self, reason: str) -> int:
        """Throw away what is buffered and count it under `reason`."""
        count = self.buffer.clear()
        if count:
            self.counters.drop(reason, count)
        return count


__all__ = ["Counters", "DROP_REASONS", "FAILED", "LISTENING", "Listener", "STOPPED",
           "Session", "SocketLayer", "explain_bind", "peer_host", "stamp"]
