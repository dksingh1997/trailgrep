"""The real transports, driven through injected fakes. No socket is opened here."""

import smtplib
import socket

import pytest

from trailgrep.sinks import DefaultTransport, deliver, sample_detection, sample_rule
from trailgrep.sinks.errors import PermanentTransportError, TransportError, UrlNotAllowed
from trailgrep.sinks.model import Request
from trailgrep.sinks.transport import (HttpTransport, ObjstoreTransport, SmtpTransport,
                                    SocketTransport)
from sinks_fakes import BASE_URL, NOW, FakeClock, build, sink
from trailgrep.sinks.delivery import DeliveryState

PUBLIC = "203.0.113.10"


def resolver(host, port):
    return [PUBLIC]


def private_resolver(host, port):
    return ["10.0.0.9"]


def deliver_with(transport, sink_record, **options):
    clock = FakeClock()
    log = []
    result = deliver(sample_detection(), sink_record, transport, clock.sleep, clock.now,
                     state=DeliveryState(), log=log, rng=lambda: 1.0, base_url=BASE_URL,
                     rule=sample_rule(), **options)
    return result, log


# ------------------------------------------------------------------------- HTTP


class FakeAnswer(object):
    def __init__(self, status, headers, body):
        self.status, self._headers, self._body = status, headers, body

    def getheaders(self):
        return list(self._headers.items())

    def read(self, amount=None):
        return self._body if amount is None else self._body[:amount]


class FakeConnection(object):
    made = []

    def __init__(self, scheme, host, port, address, timeout):
        self.where = (scheme, host, port, address, timeout)
        self.sent = None
        self.closed = False
        self.answer = FakeAnswer(202, {"Content-Type": "application/json"}, b'{"status":"ok"}')
        self.error = None
        FakeConnection.made.append(self)

    def request(self, method, target, body=None, headers=None):
        if self.error:
            raise self.error
        self.sent = (method, target, body, headers)

    def getresponse(self):
        return self.answer

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def reset_connections():
    FakeConnection.made = []


def test_http_transport_connects_to_the_checked_address_and_sends_the_request():
    transport = HttpTransport(resolver=resolver, connection_factory=FakeConnection)
    request = Request("POST", "https://hooks.example.com:8443/in/hook?env=prod",
                      {"Content-Type": "application/json"}, b'{"a":1}', timeout=7)
    response = transport(request)
    connection = FakeConnection.made[0]
    assert connection.where == ("https", "hooks.example.com", 8443, PUBLIC, 7)
    assert connection.sent == ("POST", "/in/hook?env=prod", b'{"a":1}',
                               {"Content-Type": "application/json"})
    assert connection.closed is True
    assert (response.status, response.body) == (202, b'{"status":"ok"}')
    assert response.header("content-type") == "application/json"


def test_http_transport_refuses_a_name_that_resolves_inside():
    transport = HttpTransport(resolver=private_resolver, connection_factory=FakeConnection)
    with pytest.raises(UrlNotAllowed):
        transport(Request("POST", "https://rebind.example.com/x"))
    assert FakeConnection.made == []                      # no connection was attempted
    allowed = Request("POST", "https://relay.example.com/x", meta={"allow_private": True})
    assert transport(allowed).status == 202
    assert FakeConnection.made[0].where[3] == "10.0.0.9"


def test_http_transport_turns_network_failures_into_transport_errors():
    for error, text in [(socket.timeout("timed out"), "timed out"),
                        (ConnectionRefusedError(61, "Connection refused"),
                         "ConnectionRefusedError: Connection refused")]:
        def factory(*where):
            connection = FakeConnection(*where)
            connection.error = error
            return connection

        with pytest.raises(TransportError) as caught:
            HttpTransport(resolver=resolver, connection_factory=factory)(
                Request("POST", "https://hooks.example.com/secret-path?token=abc"))
        assert str(caught.value) == text                   # no URL in the message
        assert FakeConnection.made[-1].closed is True


def test_http_transport_reads_a_bounded_response():
    def factory(*where):
        connection = FakeConnection(*where)
        connection.answer = FakeAnswer(200, {}, b"x" * 1000000)
        return connection

    response = HttpTransport(resolver=resolver, connection_factory=factory)(
        Request("POST", "https://hooks.example.com/"))
    assert len(response.body) == 64 * 1024


def test_deliver_end_to_end_through_the_default_transport_with_a_fake_connection():
    transport = DefaultTransport(http=HttpTransport(resolver=resolver,
                                                    connection_factory=FakeConnection))
    result, log = deliver_with(transport, sink("pagerduty"))
    assert result.ok and log[0]["http_status"] == 202
    method, target, body, headers = FakeConnection.made[0].sent
    assert (method, target) == ("POST", "/v2/enqueue")
    assert FakeConnection.made[0].where[:3] == ("https", "events.pagerduty.com", 443)
    blocked, _log = deliver_with(DefaultTransport(http=HttpTransport(
        resolver=private_resolver, connection_factory=FakeConnection)), sink("pagerduty"))
    assert (blocked.status, blocked.reason) == ("failed", "url_not_allowed")
    assert len(blocked.attempts) == 1                      # refused, so not retried


# ------------------------------------------------------------------------- SMTP


class FakeSmtp(object):
    def __init__(self, fail=None, refused=None):
        self.calls = []
        self.fail = fail
        self.refused = refused or {}

    def factory(self, host, port, address, security, timeout):
        self.calls.append(("connect", host, port, address, security, timeout))
        if isinstance(self.fail, OSError):
            raise self.fail
        return self

    def login(self, username, password):
        self.calls.append(("login", username, password))
        if isinstance(self.fail, smtplib.SMTPAuthenticationError):
            raise self.fail

    def sendmail(self, sender, recipients, message):
        self.calls.append(("sendmail", sender, list(recipients), message))
        if self.fail is not None and not isinstance(self.fail, smtplib.SMTPAuthenticationError):
            raise self.fail
        return self.refused

    def quit(self):
        self.calls.append(("quit",))


def test_smtp_transport_logs_in_and_sends_the_built_message():
    fake = FakeSmtp()
    request = build("email")
    response = SmtpTransport(smtp_factory=fake.factory, resolver=resolver)(request)
    assert fake.calls == [
        ("connect", "smtp.example.com", 587, PUBLIC, "starttls", 10.0),
        ("login", "alerts@example.com", "example-password"),
        ("sendmail", "alerts@example.com", ["secops@example.com"], request.body),
        ("quit",)]
    assert (response.status, response.body) == (250, b"accepted for 1 of 1 recipients")


def test_email_delivery_end_to_end_with_an_injected_smtp_client():
    fake = FakeSmtp()
    transport = DefaultTransport(smtp=SmtpTransport(smtp_factory=fake.factory, resolver=resolver))
    result, log = deliver_with(transport, sink("email"))
    assert result.ok and log[0]["request"] == {
        "method": "SMTP", "url": "smtp://smtp.example.com:587",
        "bytes": len(fake.calls[2][3])}
    message = fake.calls[2][3]
    assert message.startswith(b"Date: Sun, 20 Dec 2026 10:05:00 GMT\r\nSubject: [Trailgrep] [HIGH]")
    assert "example-password" not in str(log)


@pytest.mark.parametrize("error, attempts, reason", [
    (smtplib.SMTPResponseException(451, b"try again later"), 4, "http_451"),     # transient
    (smtplib.SMTPResponseException(421, b"service not available"), 4, "http_421"),
    (smtplib.SMTPResponseException(552, b"message too large"), 1, "http_552"),   # permanent
    (smtplib.SMTPRecipientsRefused({"secops@example.com": (550, b"no such user")}), 1,
     "http_550"),
    (smtplib.SMTPSenderRefused(553, b"sender rejected", "alerts@example.com"), 1, "http_553"),
    (smtplib.SMTPAuthenticationError(535, b"bad credentials"), 1, "http_535"),
    (smtplib.SMTPNotSupportedError("STARTTLS extension not supported"), 1, "transport_refused"),
    (smtplib.SMTPServerDisconnected("connection closed"), 4, "transport_error"),
    (ConnectionRefusedError(61, "Connection refused"), 4, "transport_error"),
])
def test_smtp_failures_are_classified(error, attempts, reason):
    fake = FakeSmtp(fail=error)
    transport = DefaultTransport(smtp=SmtpTransport(smtp_factory=fake.factory, resolver=resolver))
    result, _log = deliver_with(transport, sink("email"))
    assert result.status == "failed" and result.reason == reason
    assert len(result.attempts) == attempts
    assert "example-password" not in str(result.to_dict())


def test_smtp_host_resolving_to_a_private_address_is_refused():
    fake = FakeSmtp()
    transport = SmtpTransport(smtp_factory=fake.factory, resolver=private_resolver)
    with pytest.raises(UrlNotAllowed):
        transport(build("email"))
    assert fake.calls == []


# ------------------------------------------------------------------------- sockets (syslog)


class FakeSocket(object):
    made = []

    def __init__(self, family, kind):
        self.family, self.kind = family, kind
        self.calls = []
        self.fail = None
        FakeSocket.made.append(self)

    def settimeout(self, seconds):
        self.calls.append(("settimeout", seconds))

    def sendto(self, data, address):
        self.calls.append(("sendto", data, address))

    def connect(self, address):
        if self.fail:
            raise self.fail
        self.calls.append(("connect", address))

    def sendall(self, data):
        self.calls.append(("sendall", data))

    def close(self):
        self.calls.append(("close",))


@pytest.fixture(autouse=True)
def reset_sockets():
    FakeSocket.made = []


def test_syslog_udp_sends_one_datagram():
    request = build("syslog", {"host": "syslog.example.com"})
    response = SocketTransport(socket_factory=FakeSocket, resolver=resolver)(request)
    sock = FakeSocket.made[0]
    assert (sock.family, sock.kind) == (socket.AF_INET, socket.SOCK_DGRAM)
    assert sock.calls == [("settimeout", 10.0), ("sendto", request.body, (PUBLIC, 514)),
                          ("close",)]
    assert response.status == 200 and response.body == b"sent %d bytes" % len(request.body)


def test_syslog_tcp_and_tls_connect_then_send():
    request = build("syslog", {"host": "syslog.example.com", "protocol": "tcp"})
    SocketTransport(socket_factory=FakeSocket, resolver=resolver)(request)
    assert FakeSocket.made[0].kind == socket.SOCK_STREAM
    assert FakeSocket.made[0].calls == [("settimeout", 10.0), ("connect", (PUBLIC, 514)),
                                        ("sendall", request.body), ("close",)]
    wrapped = []

    def tls_wrap(sock, host):
        wrapped.append(host)
        return sock

    secure = build("syslog", {"host": "syslog.example.com", "protocol": "tls", "port": 6514})
    SocketTransport(socket_factory=FakeSocket, tls_wrap=tls_wrap, resolver=resolver)(secure)
    assert wrapped == ["syslog.example.com"]              # the certificate is checked by name
    assert ("connect", (PUBLIC, 6514)) in FakeSocket.made[1].calls


def test_syslog_ipv6_and_failures():
    request = build("syslog", {"host": "syslog.example.com", "protocol": "tcp"})
    SocketTransport(socket_factory=FakeSocket, resolver=lambda host, port: ["2001:db8::5"])(
        request)
    assert FakeSocket.made[0].family == socket.AF_INET6

    def refusing(family, kind):
        sock = FakeSocket(family, kind)
        sock.fail = ConnectionRefusedError(61, "Connection refused")
        return sock

    with pytest.raises(TransportError):
        SocketTransport(socket_factory=refusing, resolver=resolver)(request)
    assert FakeSocket.made[-1].calls[-1] == ("close",)
    with pytest.raises(UrlNotAllowed):
        SocketTransport(socket_factory=FakeSocket, resolver=private_resolver)(request)


def test_syslog_delivery_end_to_end_with_an_injected_socket():
    transport = DefaultTransport(sock=SocketTransport(socket_factory=FakeSocket,
                                                      resolver=resolver))
    result, log = deliver_with(transport, sink("syslog", {"host": "syslog.example.com"}))
    assert result.ok and log[0]["request"]["url"] == "udp://syslog.example.com:514"
    assert FakeSocket.made[0].calls[1][1].startswith(b"<35>1 2026-12-20T10:05:00.000Z trailgrep")


# ------------------------------------------------------------------------- object storage


def test_objstore_writes_json_lines_through_trailgrep_objstore(tmp_path):
    objstore = pytest.importorskip("trailgrep.objstore")
    store = objstore.LocalStore(str(tmp_path))
    transport = DefaultTransport(objstore=ObjstoreTransport(store=store))
    result, log = deliver_with(transport, sink("objstore", {"prefix": "alerts"}))
    assert result.ok
    key = "alerts/2026/12/20/10/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C-trigger.ndjson"
    assert [info.key for info in store.list("alerts/")] == [key]
    with store.open(key) as handle:
        assert handle.read() == build("objstore", {"prefix": "alerts"}).body
    assert log[0]["request"] == {"method": "PUT", "url": "objstore://" + key,
                                 "bytes": len(build("objstore", {}).body)}


def test_objstore_hourly_layout_appends(tmp_path):
    objstore = pytest.importorskip("trailgrep.objstore")
    store = objstore.LocalStore(str(tmp_path))
    transport = ObjstoreTransport(store=store)
    config = {"layout": "hourly"}
    first = build("objstore", config)
    second = build("objstore", config, dict(sample_detection(), detection_id="d_second"))
    transport(first)
    response = transport(second)
    with store.open("alerts/2026/12/20/10.ndjson") as handle:
        assert handle.read() == first.body + second.body
    assert response.body == b"stored %d bytes" % (len(first.body) + len(second.body))


def test_objstore_uses_the_server_store_from_the_environment(tmp_path, monkeypatch):
    pytest.importorskip("trailgrep.objstore")
    request = build("objstore", {})
    monkeypatch.delenv("TRAILGREP_OBJSTORE_URL", raising=False)
    with pytest.raises(PermanentTransportError) as caught:
        ObjstoreTransport()(request)
    assert "TRAILGREP_OBJSTORE_URL" in str(caught.value)
    monkeypatch.setenv("TRAILGREP_OBJSTORE_URL", "file://" + str(tmp_path))
    assert ObjstoreTransport()(request).status == 200
    assert (tmp_path / "alerts" / "2026" / "12" / "20" / "10").is_dir()


def test_objstore_failures():
    class Broken(object):
        def put(self, key, data):
            raise IOError("disk full")

    with pytest.raises(TransportError):
        ObjstoreTransport(store=Broken())(build("objstore", {}))


def test_default_transport_rejects_an_unknown_kind():
    with pytest.raises(PermanentTransportError):
        DefaultTransport()(Request("POST", "carrier://pigeon", kind="pigeon"))
    assert NOW  # the shared clock constant is importable for other tests
