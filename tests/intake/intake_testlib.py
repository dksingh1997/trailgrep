"""Fixtures and fakes for the intake tests.

Nothing here opens a network connection: the engine is `FakeEngine`, object storage is
a folder under `tmp_path`, the clock is a number the test moves, and listeners get
their sockets from `FakeLayer`, which hands out scripted ones.
"""

import errno
import socket
from collections import deque

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import collect as collect_routes
from trailgrep.api.routes import connections as connection_routes
from trailgrep.api.routes import intake as intake_routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.connections import Clients, ConnectionsService
from trailgrep.core.timeutil import parse_time
from trailgrep.engine.fake import FakeEngine
from trailgrep.intake.service import IntakeService

# 2026-12-20T12:00:00Z
NOW = 1797768000.0
INDEX = "custom-json"


class Clock(object):
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
        return self.now


class FakeSocket(object):
    """A scripted socket. `incoming` holds what the next reads return, in order: bytes
    for `recv`, `(bytes, peer)` for `recvfrom`, `(FakeSocket, peer)` for `accept`, or
    an exception to raise. With nothing left a read times out, as a real socket with a
    timeout does."""

    def __init__(self, *incoming):
        self.incoming = deque(incoming)
        self.reads = 0
        self.closed = False
        self.prepared = False
        self.tls = False
        self.handshake_error = None

    def _next(self):
        self.reads += 1
        if self.closed:
            raise OSError(errno.EBADF, "Bad file descriptor")
        if not self.incoming:
            raise socket.timeout("timed out")
        item = self.incoming.popleft()
        if isinstance(item, BaseException):
            raise item
        return item

    def recv(self, size):
        data = self._next()
        if len(data) > size:
            self.incoming.appendleft(data[size:])
        return data[:size]

    def recvfrom(self, size):
        data, peer = self._next()
        return data[:size], peer

    def accept(self):
        return self._next()

    def close(self):
        self.closed = True

    def settimeout(self, seconds):
        pass

    def setsockopt(self, *args):
        pass


class FakeLayer(object):
    """Where the listeners under test get their sockets. `bound` maps
    `(udp|tcp, port)` to the socket a listener holds; `fail` maps the same key to the
    `OSError` a bind should meet."""

    def __init__(self):
        self.bound = {}
        self.fail = {}
        self.probed = []
        self.attempts = []
        self.contexts = []
        self.tls_error = None

    def _held(self, key):
        held = self.bound.get(key)
        return held is not None and not held.closed

    def _bind(self, kind, host, port):
        key = (kind, port)
        self.attempts.append(key)
        if key in self.fail:
            raise self.fail[key]
        if self._held(key):
            raise OSError(errno.EADDRINUSE, "Address already in use")
        self.bound[key] = FakeSocket()
        self.bound[key].host = host
        return self.bound[key]

    def udp(self, host, port):
        return self._bind("udp", host, port)

    def tcp(self, host, port):
        return self._bind("tcp", host, port)

    def probe(self, protocol, host, port):
        key = ("udp" if protocol == "udp" else "tcp", port)
        self.probed.append(key)
        if key in self.fail:
            raise self.fail[key]
        if self._held(key):
            raise OSError(errno.EADDRINUSE, "Address already in use")

    def accepted(self, conn):
        conn.prepared = True

    def tls_context(self, cert, key):
        if self.tls_error is not None:
            raise self.tls_error
        self.contexts.append((cert, key))
        return ("context", cert, key)

    def handshake(self, context, conn, timeout):
        if conn.handshake_error is not None:
            raise conn.handshake_error
        conn.tls = True
        return conn


def no_threads(target, name):
    """A `spawn` that starts nothing: the test runs the steps itself."""
    return None


def bearer(token):
    return {"Authorization": "Bearer %s" % token}


def offline(request):
    raise AssertionError("unexpected outbound request: %s" % (request,))


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def engine():
    return FakeEngine()


@pytest.fixture
def app(tmp_path, clock, engine):
    data = tmp_path / "data"
    data.mkdir()
    return FakeApp(str(data), engine=engine, now=clock,
                   config={"public_url": "https://trailgrep.example.com"})


@pytest.fixture
def svc(app, clock):
    """The connections service, which owns the receivers every door delivers to."""
    clients = Clients(app.config, collector_transport=offline, clock=clock,
                      sleep=lambda seconds: None)
    service = ConnectionsService(app, clients=clients)
    app.services["connections"] = service
    return service


@pytest.fixture
def layer():
    return FakeLayer()


@pytest.fixture
def intake(app, svc, layer):
    """The intake service with scripted sockets and no threads of its own."""
    service = IntakeService(app, layer=layer, spawn=no_threads, flusher=False)
    app.services["intake"] = service
    yield service
    service.stop()


@pytest.fixture
def router():
    made = Router()
    connection_routes.register(made)
    collect_routes.register(made)
    intake_routes.register(made)
    return made


@pytest.fixture
def api(app, router, svc, intake):
    def do(method, url, json_body=None, **options):
        """`json_body` is sent as JSON; pass `body=` for raw bytes and `headers=`."""
        return call(app, router, method, url, json_body, **options)
    return do


def make_push(api, name="App logs", source_type="custom:json"):
    """Create a push connection: `(connection, token, receiver id)`."""
    created = api("POST", "/v1/connections",
                  {"source_type": source_type, "method": "push", "name": name})
    assert created.status == 201, created.json_body()
    made = created.json_body()
    return made, made["receiver"]["token"], made["receiver"]["id"]


@pytest.fixture
def push(api):
    return make_push(api)


@pytest.fixture
def syslog_push(api):
    """A push connection whose source type parses RFC 5424 lines."""
    return make_push(api, "Network devices", "syslog:rfc5424")


def indexed(app, svc, clock, index=INDEX):
    """Run the connections tick and return what reached the engine, oldest first.

    The order is that of the instants, not of their text: a time is handed back
    without trailing zeros, and "…18.45Z" sorts after "…18.454Z" as text. Events of
    one instant stay in the order the engine holds them."""
    svc.tick(clock.advance(10))
    return sorted(app.engine.events(index), key=lambda event: parse_time(event["_time"]))


# -- building OTLP requests by hand ------------------------------------------------------
#
# The same writers the door answers with. A test that reads its own writing proves
# little, so the field numbers are also pinned against literal bytes in
# test_intake_otlp.py.

from trailgrep.intake import protobuf as pb  # noqa: E402 - beside what uses it


def any_value(value):
    """A Python value as an encoded AnyValue."""
    if isinstance(value, bool):
        return pb.field_varint(2, int(value))
    if isinstance(value, str):
        return pb.field_text(1, value)
    if isinstance(value, int):
        return pb.field_varint(3, value)
    if isinstance(value, float):
        return pb.field_double(4, value)
    if isinstance(value, bytes):
        return pb.field_bytes(7, value)
    if isinstance(value, list):
        return pb.field_bytes(5, b"".join(pb.field_bytes(1, any_value(item))
                                          for item in value))
    if isinstance(value, dict):
        return pb.field_bytes(6, b"".join(pb.field_bytes(1, key_value(key, item))
                                          for key, item in value.items()))
    return b""


def key_value(key, value):
    return pb.field_text(1, key) + pb.field_bytes(2, any_value(value))


def attributes(number, values):
    return b"".join(pb.field_bytes(number, key_value(key, value))
                    for key, value in (values or {}).items())


def log_record(time=0, observed=0, severity_number=0, severity_text="", body=None,
               attrs=None, trace_id=b"", span_id=b"", flags=0, dropped=0, event_name=""):
    """An encoded LogRecord; only what is set is written."""
    out = b""
    if time:
        out += pb.field_fixed64(1, time)
    if severity_number:
        out += pb.field_varint(2, severity_number)
    if severity_text:
        out += pb.field_text(3, severity_text)
    if body is not None:
        out += pb.field_bytes(5, any_value(body))
    out += attributes(6, attrs)
    if dropped:
        out += pb.field_varint(7, dropped)
    if flags:
        out += pb.field_fixed32(8, flags)
    if trace_id:
        out += pb.field_bytes(9, trace_id)
    if span_id:
        out += pb.field_bytes(10, span_id)
    if observed:
        out += pb.field_fixed64(11, observed)
    if event_name:
        out += pb.field_text(12, event_name)
    return out


def export_request(records, resource=None, scope=("", "")):
    """An encoded ExportLogsServiceRequest with one resource and one scope."""
    described = b""
    if scope[0]:
        described += pb.field_text(1, scope[0])
    if scope[1]:
        described += pb.field_text(2, scope[1])
    scope_logs = (pb.field_bytes(1, described) if described else b"") + b"".join(
        pb.field_bytes(2, record) for record in records)
    resource_logs = b""
    if resource:
        resource_logs += pb.field_bytes(1, attributes(1, resource))
    resource_logs += pb.field_bytes(2, scope_logs)
    return pb.field_bytes(1, resource_logs)
