"""Connections to a bucket that are kept and used again.

`trailgrep.aws.http.urllib_transport` opens a connection for every request and closes it
after the answer. A search reads tens of parts of segments and an ingest writes several
objects a second, each over a connection of its own: a handshake for each (two with
TLS), and at some hundreds of requests a second a client runs out of local ports.

`pooled_transport` is a transport like that one, for the clients of a bucket (S3, Google
Cloud Storage through its S3 interface, Azure Blob Storage). After an answer whose body
was read to its end the connection is put aside, and the next request to the same host
takes it.

What is kept, and for how long:

    TRAILGREP_BUCKET_IDLE_CONNECTIONS   connections without a request that are kept for
                                        one host, in one process. 16; 0 keeps none, and
                                        every request then goes the old way
    TRAILGREP_BUCKET_IDLE_SECONDS       how long one is kept without a request. 4
    TRAILGREP_BUCKET_CONNECTION_SECONDS how old a connection may get. One that is older
                                        when its answer has been read is closed, so a
                                        process that never rests still asks for the
                                        address of the store again. 300

A store closes a connection that has been quiet for some time (Amazon S3 had closed one
after 6 seconds and not after 4, on 28 December 2026), and a request that is written to
such a connection is lost. So a connection is kept for less time than that, and before
it is used again it is looked at: one that the other side has closed, or that has
something to read where nothing was asked, is closed and not used.

When a request on a kept connection fails before a byte of its answer has arrived:

    GET, HEAD   it is sent once more, on a new connection. Reading twice changes nothing.
    any other   it fails as a request on a new connection would (`TransportError`), and
                the caller decides, as it always has: it cannot be told here whether
                the store took the request, and a write that is sent twice with a
                condition (`If-None-Match`, `If-Match`) is refused the second time.

A request that ran into its timeout is not sent again here either. Whenever a kept
connection fails, the others that are kept for that host are closed with it: a store
that went away took all of them, and the next attempt of the caller must not meet
another of them.

On Linux, when a request has been written to a kept connection, the system is asked to
acknowledge what arrives next at once (`TCP_QUICKACK`), as it does on a new connection.
A connection that has gone back and forth holds its acknowledgements back to send them
with the next request, and a store that writes the head of an answer and a short body
apart waits for one before the body leaves: reading an object of 200 bytes took 45 ms
that way where it takes 0.3 ms (`bench/results/bucket-connections.md`). It is asked a
second time when the head of the answer has arrived, on a new connection too: that
sends an acknowledgement that is held back all the same, as one Linux was seen to do.

A connection is given back only when the body of its answer was read to its end. One
that is closed before that, or whose body broke, is closed. A connection is used by one
request at a time, the shared transport caps active transfers across local worker processes,
and a process that was forked starts with none of its parent's.

Through a proxy from the environment connections are not kept: such a request goes the
old way, as does one that is neither `http` nor `https`. Redirects are not followed.
"""

from __future__ import annotations

import http.client
import io
import os
import select
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.request
import weakref
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .http import Request, Response, TransportError, strip_query, urllib_transport

__all__ = ["Pool", "pooled_transport", "counts", "limits", "IDLE_CONNECTIONS_VARIABLE",
           "IDLE_SECONDS_VARIABLE", "AGE_SECONDS_VARIABLE", "DEFAULT_IDLE_CONNECTIONS",
           "DEFAULT_IDLE_SECONDS", "DEFAULT_AGE_SECONDS", "MOST_IDLE_CONNECTIONS",
           "LEAST_IDLE_SECONDS", "MOST_IDLE_SECONDS", "LEAST_AGE_SECONDS", "MOST_AGE_SECONDS"]

#: How many connections without a request are kept for one host. 0: none are kept.
IDLE_CONNECTIONS_VARIABLE = "TRAILGREP_BUCKET_IDLE_CONNECTIONS"
DEFAULT_IDLE_CONNECTIONS = 16
MOST_IDLE_CONNECTIONS = 256
#: Seconds a connection is kept without a request.
IDLE_SECONDS_VARIABLE = "TRAILGREP_BUCKET_IDLE_SECONDS"
DEFAULT_IDLE_SECONDS = 4.0
LEAST_IDLE_SECONDS = 0.1
MOST_IDLE_SECONDS = 300.0
#: Seconds after which a connection is not kept any more, however busy it is.
AGE_SECONDS_VARIABLE = "TRAILGREP_BUCKET_CONNECTION_SECONDS"
DEFAULT_AGE_SECONDS = 300.0
LEAST_AGE_SECONDS = 1.0
MOST_AGE_SECONDS = 86400.0

#: What urllib says of itself and of a body without a type. The requests of this
#: transport say the same, so a store sees the requests it has always seen.
_AGENT = "Python-urllib/%s" % (urllib.request.__version__,)
_FORM = "application/x-www-form-urlencoded"
#: Requests that change nothing: sent once more when a kept connection turned out dead.
_READS = ("GET", "HEAD")

#: The socket option that asks for acknowledgements at once; None where there is none.
_QUICKACK = getattr(socket, "TCP_QUICKACK", None)

Key = Tuple[str, str, int]


def _seconds(environ: Mapping[str, str], name: str, default: float, least: float,
             most: float) -> float:
    text = str(environ.get(name, "")).strip()
    try:
        seconds = float(text) if text else default
    except ValueError:
        seconds = default
    if seconds != seconds:      # not a number
        seconds = default
    return max(least, min(most, seconds))


def limits(environ: Optional[Mapping[str, str]] = None) -> Tuple[int, float, float]:
    """`(connections, seconds, age)` from the environment. Not a number: the default;
    outside its range: the nearest end."""
    environ = os.environ if environ is None else environ
    text = str(environ.get(IDLE_CONNECTIONS_VARIABLE, "")).strip()
    try:
        connections = int(text) if text else DEFAULT_IDLE_CONNECTIONS
    except ValueError:
        connections = DEFAULT_IDLE_CONNECTIONS
    return (max(0, min(MOST_IDLE_CONNECTIONS, connections)),
            _seconds(environ, IDLE_SECONDS_VARIABLE, DEFAULT_IDLE_SECONDS,
                     LEAST_IDLE_SECONDS, MOST_IDLE_SECONDS),
            _seconds(environ, AGE_SECONDS_VARIABLE, DEFAULT_AGE_SECONDS,
                     LEAST_AGE_SECONDS, MOST_AGE_SECONDS))


def _gone(connection: Any) -> bool:
    """Whether a connection without a request is of no use: the other side closed it,
    or there is something to read on it where nothing was asked."""
    sock = getattr(connection, "sock", None)
    if sock is None:
        return True
    try:
        pending = getattr(sock, "pending", None)
        if pending is not None and pending():
            return True
        if hasattr(select, "poll"):
            watch = select.poll()
            watch.register(sock, select.POLLIN | select.POLLPRI | select.POLLERR
                           | select.POLLHUP)
            return bool(watch.poll(0))
        readable, _, failed = select.select([sock], [], [sock], 0)
        return bool(readable or failed)
    except (OSError, ValueError):
        return True


def _prompt(sock: Any) -> None:
    """Have what arrives next on a connection acknowledged at once, and what has arrived
    and is not acknowledged yet. It is asked for after the request was written, not
    before: writing puts the connection back into holding acknowledgements. Linux only;
    elsewhere, and for a connection that is closed already, nothing is done."""
    if _QUICKACK is not None and sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, _QUICKACK, 1)
        except OSError:
            pass


def _shut(connection: Any) -> None:
    try:
        connection.close()
    except Exception:  # noqa: BLE001 - a connection that is given up
        pass


class _Body(io.RawIOBase):
    """The body of an answer. When it has been read to its end its connection goes back
    to the pool; when it is closed before, or breaks, the connection is closed."""

    def __init__(self, pool: "Pool", key: Key, connection: Any, reply: Any) -> None:
        io.RawIOBase.__init__(self)
        self._pool = pool
        self._key = key
        self._connection = connection
        self._reply = reply
        self._settled = False

    def readable(self) -> bool:
        return True

    def _whole(self) -> bool:
        """Whether nothing of the body is left on the connection."""
        reply = self._reply
        if reply.will_close:
            return False
        if reply.chunked:
            # http.client closes a chunked answer by itself only after its last piece.
            return bool(reply.isclosed())
        return reply.length == 0

    def _settle(self, whole: bool) -> None:
        if self._settled:
            return
        self._settled = True
        try:
            self._reply.close()
        except Exception:  # noqa: BLE001
            whole = False
        if whole:
            self._pool._put(self._key, self._connection)
        else:
            self._pool._count("closed_unread")
            _shut(self._connection)

    def read(self, size: Optional[int] = -1) -> bytes:
        if self._settled:
            return b""
        try:
            data = self._reply.read(None if size is None or size < 0 else size)
        except BaseException:
            self._settle(False)
            raise
        if self._reply.isclosed():
            self._settle(self._whole())
        return data

    def readinto(self, buffer: Any) -> int:
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)

    def close(self) -> None:
        # An answer without a body (HEAD, 204, a length of 0) is whole before it is read.
        self._settle(not self._reply.chunked and self._whole())
        io.RawIOBase.close(self)

    def __del__(self) -> None:
        # Dropped without being closed. This can run wherever memory is collected, also
        # inside the pool while its lock is held: so the connection is closed and the
        # pool is not touched.
        try:
            if not self._settled:
                self._settled = True
                _shut(self._connection)
        except Exception:  # noqa: BLE001 - half made, or the interpreter is going down
            pass


class Pool(object):
    """The kept connections of one process, by host. `send` is a transport.

    connections, seconds, age: fixed limits, for tests; None reads the environment at
    each request. connect: makes a connection, for tests: `connect(scheme, host, port,
    timeout)`. clock: the time, for tests."""

    def __init__(self, connections: Optional[int] = None, seconds: Optional[float] = None,
                 connect: Any = None, clock: Any = time.monotonic,
                 fallback: Any = urllib_transport, age: Optional[float] = None) -> None:
        self._fixed = (connections, seconds, age)
        self._connect = connect or _connect
        self._clock = clock
        self._fallback = fallback
        self._lock = threading.Lock()
        self._idle: Dict[Key, List[Tuple[Any, float]]] = {}
        self._counts = dict((name, 0) for name in _COUNTS)
        _POOLS.add(self)

    # -- the limits -------------------------------------------------------------------

    def _limits(self) -> Tuple[int, float, float]:
        connections, seconds, age = limits()
        if self._fixed[0] is not None:
            connections = max(0, int(self._fixed[0]))
        if self._fixed[1] is not None:
            seconds = float(self._fixed[1])
        if self._fixed[2] is not None:
            age = float(self._fixed[2])
        return connections, seconds, age

    def _count(self, name: str) -> None:
        with self._lock:
            self._counts[name] += 1

    def counts(self) -> Dict[str, int]:
        """How often a connection was opened, used again, found dead, and so on, and
        how many are kept now (`idle`)."""
        with self._lock:
            found = dict(self._counts)
            found["idle"] = sum(len(kept) for kept in self._idle.values())
        return found

    # -- keeping ----------------------------------------------------------------------

    def _take(self, key: Key, seconds: float) -> Any:
        """A kept connection to the host that can be used, or None."""
        while True:
            with self._lock:
                kept = self._idle.get(key)
                if not kept:
                    return None
                connection, since = kept.pop()      # the one used last
                if not kept:
                    del self._idle[key]
            if self._clock() - since > seconds:
                self._count("expired")
            elif _gone(connection):
                self._count("found_closed")
            else:
                return connection
            _shut(connection)

    def _put(self, key: Key, connection: Any) -> None:
        connections, seconds, age = self._limits()
        now = self._clock()
        if now - getattr(connection, "_trailgrep_made", now) > age:
            self._count("too_old")
            _shut(connection)
            return
        over: List[Any] = []
        with self._lock:
            # Whatever has been kept for too long goes, for every host: nothing else
            # looks at the connections of a host that is asked nothing any more.
            for name in list(self._idle):
                kept = self._idle[name]
                while kept and now - kept[0][1] > seconds:
                    over.append(kept.pop(0)[0])
                    self._counts["expired"] += 1
                if not kept:
                    del self._idle[name]
            kept = self._idle.setdefault(key, [])
            if len(kept) < connections:
                kept.append((connection, now))
            else:
                over.append(connection)
                self._counts["over_the_limit"] += 1
            if not kept:
                del self._idle[key]
        for each in over:
            _shut(each)

    def _drop(self, key: Key) -> None:
        """Close what is kept for a host: one of its kept connections just failed."""
        with self._lock:
            kept = self._idle.pop(key, [])
            self._counts["closed_with_it"] += len(kept)
        for connection, _ in kept:
            _shut(connection)

    def close(self) -> None:
        """Close every kept connection."""
        with self._lock:
            kept = [connection for each in self._idle.values() for connection, _ in each]
            self._idle = {}
        for connection in kept:
            _shut(connection)

    def _forked(self) -> None:
        # In the child of a fork: the lock may be held by a thread that is not here,
        # and the connections are the parent's, which goes on using them.
        self._lock = threading.Lock()
        kept = [connection for each in self._idle.values() for connection, _ in each]
        self._idle = {}
        for connection in kept:
            sock = getattr(connection, "sock", None)
            try:
                if sock is not None:
                    sock.close()        # the descriptor only: nothing is sent
            except Exception:  # noqa: BLE001
                pass

    # -- a request --------------------------------------------------------------------

    def send(self, request: Request) -> Response:
        """Send a request. Error statuses come back as a `Response`; redirects are not
        followed. Raises TransportError when no response arrives."""
        try:
            parts = urllib.parse.urlsplit(request.url)
            scheme = (parts.scheme or "").lower()
            host = parts.hostname
            port = parts.port
        except ValueError:
            scheme, host, port = "", None, None
        connections, seconds, _ = self._limits()
        if connections <= 0 or scheme not in ("http", "https") or not host \
                or _proxied(scheme, host):
            return self._fallback(request)
        key = (scheme, host, port or (443 if scheme == "https" else 80))
        headers = dict(request.headers)
        body: Any = request.body
        if body is not None and not isinstance(body, (bytes, bytearray)):
            if request.content_length is None:
                raise TransportError("a stream body needs content_length")
            headers["Content-Length"] = str(request.content_length)
        named = set(name.lower() for name in headers)
        if "host" not in named:
            headers["Host"] = parts.netloc.rpartition("@")[2]
        if "user-agent" not in named:
            headers["User-Agent"] = _AGENT
        if body is not None and "content-type" not in named:
            headers["Content-Type"] = _FORM
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        method = request.method.upper()
        again = method in _READS and (body is None or isinstance(body, (bytes, bytearray)))
        turn = 0
        while True:
            # The second turn is on a new connection: never on another kept one.
            connection = self._take(key, seconds) if turn == 0 else None
            kept = connection is not None
            try:
                if kept:
                    self._count("used_again")
                    connection.timeout = request.timeout
                    connection.sock.settimeout(request.timeout)
                else:
                    self._count("opened")
                    connection = self._connect(scheme, host, key[2], request.timeout)
                    connection._trailgrep_made = self._clock()
                connection.request(method, target, body=body, headers=headers)
                sock = connection.sock
                if kept:
                    _prompt(sock)
                reply = connection.getresponse()
                # The head is here. Where its acknowledgement is held back, a body
                # that the store wrote apart waits for it: have it sent now.
                _prompt(sock)
            except (OSError, http.client.HTTPException) as err:
                if connection is not None:
                    _shut(connection)
                if kept:
                    self._drop(key)
                timed_out = isinstance(err, (socket.timeout, TimeoutError))
                if kept and again and turn == 0 and not timed_out:
                    # The store closed the connection while it was kept. Nothing of an
                    # answer has arrived, and asking once more changes nothing.
                    turn = 1
                    self._count("sent_again")
                    continue
                if kept:
                    self._count("failed_on_kept")
                raise TransportError("%s %s failed: %s" % (
                    request.method, strip_query(request.url),
                    str(err) or type(err).__name__))
            except BaseException:
                # Anything else (a header that cannot be sent, an interrupt): the
                # connection is in no state to be used again.
                if connection is not None:
                    _shut(connection)
                raise
            return Response(reply.status,
                            dict((str(name).lower(), str(value))
                                 for name, value in reply.headers.items()),
                            stream=_Body(self, key, connection, reply))


_COUNTS = ("opened", "used_again", "sent_again", "failed_on_kept", "found_closed",
           "closed_with_it", "expired", "too_old", "over_the_limit", "closed_unread")
_POOLS: Any = weakref.WeakSet()
_CONTEXT: List[Any] = []
_BYPASS: Dict[str, bool] = {}
# What the opener of `urllib_transport` took from the environment when it was made.
_PROXIES = urllib.request.getproxies()


def _proxied(scheme: str, host: str) -> bool:
    """Whether urllib would send a request to this host through a proxy."""
    if scheme not in _PROXIES:
        return False
    known = _BYPASS.get(host)
    if known is None:
        try:
            known = bool(urllib.request.proxy_bypass(host))
        except Exception:  # noqa: BLE001 - then as urllib decides, the old way
            known = False
        if len(_BYPASS) < 1024:
            _BYPASS[host] = known
    return not known


def _connect(scheme: str, host: str, port: int, timeout: float) -> Any:
    if scheme == "https":
        if not _CONTEXT:
            # One for the process: made once, where urllib made one for every request.
            context = ssl.create_default_context()
            try:
                context.set_alpn_protocols(["http/1.1"])
            except (NotImplementedError, ssl.SSLError):
                pass
            _CONTEXT.append(context)
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=_CONTEXT[0])
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _after_fork() -> None:
    for pool in list(_POOLS):
        pool._forked()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)

_POOL = Pool()


def pooled_transport(request: Request) -> Response:
    """Send a request over a kept connection to its host, or over a new one that is
    kept afterwards. Like `urllib_transport` in everything else."""
    from .capacity import send
    return send(request, _POOL.send)


def counts() -> Dict[str, int]:
    """The counts of the pool of this process (`Pool.counts`)."""
    return _POOL.counts()
