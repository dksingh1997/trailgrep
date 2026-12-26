"""The doors with real traffic: real ports on 127.0.0.1, real UDP, TCP, TLS and HTTP.

    /usr/bin/python3 -m pytest tests/intake/test_intake_live.py -p no:cacheprovider \\
        -o addopts="" -q

Marked `integration`, and skipped where a port cannot be bound (a sandbox). The app is
the real `trailgrep.server.App` behind its real HTTP server, started the way
`trailgrep serve` starts it; the listeners use the real `SocketLayer`, their own threads
and the flusher thread. Only the search engine is the fake one, so no Quickwit node is
needed. No forwarder is involved either: the senders are plain sockets and
`http.client`.
"""

import base64
import gzip
import http.client
import json
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest

from intake_testlib import export_request, log_record
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import App
from trailgrep.server.httpd import make_server

pytestmark = pytest.mark.integration

HOST = "127.0.0.1"
USERNAME = "root@example.com"
PASSWORD = "walnut-tram-Signal-88"
SECRET_KEY = "test-only-secret-key-0123456789abcdef"
ROUTES = ("core", "auth", "admin", "connections", "collect", "intake")
SERVICES = ("trailgrep.connections.service", "trailgrep.intake.service")
LISTENERS = "/v1/intake/listeners"
UDP_LIMIT = 512
TCP_LIMIT = 2048
OPENSSL = shutil.which("openssl")


def no_ports(err):
    pytest.skip("a port on 127.0.0.1 cannot be bound here (%s); run this file outside "
                "the sandbox" % (err,))


def free_port(kind=socket.SOCK_STREAM):
    """A port on 127.0.0.1 that nothing holds right now."""
    sock = socket.socket(socket.AF_INET, kind)
    try:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]
    except PermissionError as err:
        no_ports(err)
    finally:
        sock.close()


def wait_for(condition, seconds=20.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return bool(condition())


def recent(seconds_ago=5):
    """A moment just before now, as syslog and OTLP write it."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - seconds_ago))


def line(host, text):
    """An RFC 5424 line from `host`."""
    return ("<165>1 %s %s app 4242 ID47 - %s" % (recent(), host, text)).encode("utf-8")


class Reply(object):
    def __init__(self, status, headers, data):
        self.status = status
        self.headers = headers
        self.data = data

    def header(self, name):
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None

    def json(self):
        return json.loads(self.data.decode("utf-8"))


def request(port, method, path, raw=None, headers=None):
    """One HTTP request over a new connection."""
    connection = http.client.HTTPConnection(HOST, port, timeout=30)
    try:
        connection.request(method, path, body=raw, headers=headers or {})
        response = connection.getresponse()
        return Reply(response.status, response.getheaders(), response.read())
    finally:
        connection.close()


class Admin(object):
    """The administrator's browser: the session cookie and the CSRF token."""

    def __init__(self, port):
        self.port = port
        self.cookies = {}
        self.csrf = None
        answer = self.send("POST", "/v1/auth/setup",
                           {"username": USERNAME, "password": PASSWORD})
        if answer.status not in (200, 201):          # set up before a restart: sign in
            answer = self.send("POST", "/v1/auth/login",
                               {"username": USERNAME, "password": PASSWORD})
        assert answer.status in (200, 201), answer.data
        self.csrf = answer.json().get("csrf_token")

    def send(self, method, path, body=None):
        headers = {}
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookies:
            headers["Cookie"] = "; ".join("%s=%s" % pair
                                          for pair in sorted(self.cookies.items()))
        if self.csrf and method not in ("GET", "HEAD"):
            headers["X-CSRF-Token"] = self.csrf
        answer = request(self.port, method, path, raw, headers)
        for name, value in answer.headers:
            if name.lower() == "set-cookie":
                cookie, _, content = value.split(";", 1)[0].partition("=")
                self.cookies[cookie.strip()] = content
        return answer


class Live(object):
    """The server on a data directory. `close()` then `open()` is a restart: a new app
    on what the old one stored. The engine outlives it, as a real one does."""

    def __init__(self, folder):
        self.folder = folder
        self.engine = FakeEngine()
        self.logs = []
        self.app = None
        self.server = None
        self.thread = None
        self.port = None
        self.open()

    def open(self):
        app = App({"data_dir": str(self.folder), "scheduler": False,
                   "intake_udp_max_bytes": UDP_LIMIT, "intake_tcp_max_bytes": TCP_LIMIT},
                  engine=self.engine, log=self.logs.append, route_modules=ROUTES,
                  service_modules=SERVICES, auth_overrides={"password_iterations": 1000},
                  env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
        try:
            self.server = make_server(app, HOST, 0)
        except PermissionError as err:
            no_ports(err)
        self.app = app
        self.port = self.server.server_address[1]
        app.start()                    # takes the worker lease and starts the services
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        assert self.intake.listeners.started, "\n".join(self.logs)

    def close(self):
        server, thread, app = self.server, self.thread, self.app
        self.server = self.thread = self.app = None
        if server is not None:
            if thread is not None and thread.is_alive():
                server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(5.0)
        if app is not None:
            app.stop()

    @property
    def intake(self):
        return self.app.services["intake"]

    def admin(self):
        return Admin(self.port)

    def counters(self, listener_id):
        """A listener's counters, read in process: a loop of these must not run into
        the API's request rate limit."""
        return self.intake.listeners.get(listener_id)["counters"]

    def stored(self, listener_id, count, seconds=20.0):
        return wait_for(lambda: self.counters(listener_id)["stored"] >= count, seconds)

    def events(self, index, count, seconds=30.0):
        """Run the connections' work until `count` events of the index are in the
        engine, and return what is there."""
        deadline = time.monotonic() + seconds
        while True:
            self.app.services["connections"].tick()
            found = self.engine.events(index)
            if len(found) >= count or time.monotonic() >= deadline:
                return found
            time.sleep(0.2)


@pytest.fixture
def live(tmp_path):
    free_port()                        # skips here where no port can be bound
    made = Live(tmp_path / "data")
    try:
        yield made
    finally:
        made.close()


def push_connection(admin, source_type, name):
    """Create a push connection: `(receiver id, token, index)`."""
    answer = admin.send("POST", "/v1/connections",
                        {"source_type": source_type, "method": "push", "name": name})
    assert answer.status == 201, answer.data
    made = answer.json()
    return made["receiver"]["id"], made["receiver"]["token"], made["index"]


def add_listener(admin, receiver, protocol, **more):
    kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    body = {"name": protocol, "protocol": protocol, "host": HOST, "port": free_port(kind),
            "receiver_id": receiver}
    body.update(more)
    answer = admin.send("POST", LISTENERS, body)
    assert answer.status == 201, answer.data
    made = answer.json()
    assert made["status"] == "listening", made
    return made


def refuses(port):
    """True when nothing accepts a TCP connection on the port."""
    try:
        socket.create_connection((HOST, port), timeout=3).close()
    except OSError:
        return True
    return False


# -- syslog ------------------------------------------------------------------------------


def test_udp_datagrams_are_parsed_and_carry_the_senders_address(live):
    admin = live.admin()
    receiver, _, index = push_connection(admin, "syslog:rfc5424", "Devices")
    listener = add_listener(admin, receiver, "udp")
    assert listener["max_message_bytes"] == UDP_LIMIT
    target = (HOST, listener["port"])
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for number in range(3):
            sender.sendto(line("web-%d" % number, "event %d" % number)
                          + (b"\n" if number else b""), target)
        sender.sendto(b"<13>" + b"x" * (UDP_LIMIT + 50), target)     # over the limit
        sender.sendto(b"\n", target)                                 # nothing in it
    finally:
        sender.close()
    assert wait_for(lambda: live.counters(listener["id"])["received"] == 5)
    assert live.stored(listener["id"], 3)
    shown = admin.send("GET", "%s/%s" % (LISTENERS, listener["id"])).json()
    assert shown["status"] == "listening" and shown["counters"]["accepted"] == 3
    assert shown["counters"]["dropped"]["too_large"] == 1
    assert shown["counters"]["dropped"]["malformed"] == 1
    assert shown["counters"]["last_message_at"]

    events = live.events(index, 3)
    assert sorted(event["hostname"] for event in events) == ["web-0", "web-1", "web-2"]
    assert sorted(event["message"] for event in events) == ["event 0", "event 1", "event 2"]
    for event in events:
        assert event["appname"] == "app" and event["_type"] == "syslog:rfc5424"
        assert event["syslog"]["peer"] == HOST and event["syslog"]["transport"] == "udp"
        assert event["syslog"]["listener_id"] == listener["id"]
        assert event["syslog"]["received_at"]


def test_tcp_takes_newline_and_octet_counted_framing(live):
    admin = live.admin()
    receiver, _, index = push_connection(admin, "syslog:rfc5424", "Devices")
    listener = add_listener(admin, receiver, "tcp")
    assert listener["max_message_bytes"] == TCP_LIMIT
    target = (HOST, listener["port"])

    lines = [line("fw-1", "by line %d" % number) for number in range(3)]
    with socket.create_connection(target, timeout=10) as by_line:
        by_line.sendall(lines[0] + b"\n" + lines[1] + b"\n" + lines[2][:20])
        time.sleep(0.2)                               # a message that arrives in two parts
        by_line.sendall(lines[2][20:] + b"\n")
        by_line.sendall(b"<13>" + b"y" * (TCP_LIMIT + 100) + b"\n")   # too long: dropped
        by_line.sendall(line("fw-1", "by line 3") + b"\n")            # the next one is kept

    counted = [line("fw-2", "counted %d" % number) for number in range(2)]
    big = b"<13>" + b"z" * (TCP_LIMIT + 100)
    with socket.create_connection(target, timeout=10) as by_count:
        frame = b"%d %s" % (len(counted[0]), counted[0])
        by_count.sendall(frame[:7])
        time.sleep(0.2)
        by_count.sendall(frame[7:])
        by_count.sendall(b"%d %s" % (len(big), big))          # skipped by its count
        by_count.sendall(b"%d %s" % (len(counted[1]), counted[1]))

    assert live.stored(listener["id"], 6)
    shown = live.counters(listener["id"])
    assert shown["accepted"] == 6 and shown["received"] == 8
    assert shown["dropped"]["too_large"] == 2 and shown["dropped_total"] == 2
    assert wait_for(lambda: live.counters(listener["id"])["connections"] == 0)

    events = live.events(index, 6)
    assert sorted(event["message"] for event in events) == [
        "by line 0", "by line 1", "by line 2", "by line 3", "counted 0", "counted 1"]
    assert sorted({event["hostname"] for event in events}) == ["fw-1", "fw-2"]
    assert {event["syslog"]["transport"] for event in events} == {"tcp"}
    assert {event["syslog"]["peer"] for event in events} == {HOST}


def make_pair(folder):
    """A throwaway self-signed certificate and its key, made by the openssl program.
    The files are not named .pem or .key, so nothing mistakes them for real ones."""
    cert, key = str(folder / "listener.crt"), str(folder / "listener-key.txt")
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", cert, "-days", "2", "-subj", "/CN=trailgrep.example.com"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=60)
    return cert, key


@pytest.mark.skipif(OPENSSL is None, reason="the openssl program is not installed")
def test_tls_syslog_with_a_real_handshake(live, tmp_path):
    cert, key = make_pair(tmp_path)
    admin = live.admin()
    receiver, _, index = push_connection(admin, "syslog:rfc5424", "Devices")
    listener = add_listener(admin, receiver, "tls", tls={"cert": cert, "key": key})
    target = (HOST, listener["port"])

    trusting = ssl.create_default_context(cafile=cert)
    trusting.check_hostname = False            # the certificate is not for 127.0.0.1
    raw = socket.create_connection(target, timeout=10)
    secure = trusting.wrap_socket(raw)
    try:
        assert secure.version() in ("TLSv1.2", "TLSv1.3")
        secure.sendall(line("vpn-1", "over tls 0") + b"\n" + line("vpn-1", "over tls 1")
                       + b"\n")
        assert live.stored(listener["id"], 2)
    finally:
        secure.close()

    # A sender that speaks plain syslog to the TLS port is turned away and counted.
    with socket.create_connection(target, timeout=10) as plain:
        plain.sendall(line("vpn-2", "in the clear") + b"\n")
        assert wait_for(lambda: live.counters(listener["id"])["dropped"]["malformed"] == 1)
    shown = admin.send("GET", "%s/%s" % (LISTENERS, listener["id"])).json()
    assert "TLS handshake" in shown["last_error"]["message"]
    assert shown["counters"]["accepted"] == 2

    events = live.events(index, 2)
    assert sorted(event["message"] for event in events) == ["over tls 0", "over tls 1"]
    assert {event["syslog"]["transport"] for event in events} == {"tls"}


def test_a_taken_port_is_a_409_and_a_low_port_is_refused(live):
    admin = live.admin()
    receiver, _, _ = push_connection(admin, "syslog:rfc5424", "Devices")
    for protocol, kind in (("udp", socket.SOCK_DGRAM), ("tcp", socket.SOCK_STREAM)):
        other = socket.socket(socket.AF_INET, kind)
        try:
            other.bind((HOST, 0))
            if kind == socket.SOCK_STREAM:
                other.listen(1)
            answer = admin.send("POST", LISTENERS, {
                "name": "taken " + protocol, "protocol": protocol, "host": HOST,
                "port": other.getsockname()[1], "receiver_id": receiver})
            assert answer.status == 409, answer.data
            error = answer.json()["error"]
            assert error["code"] == "port_in_use" and error["field"] == "port"
            assert "already in use" in error["message"]
        finally:
            other.close()
    low = admin.send("POST", LISTENERS, {"name": "low", "protocol": "udp", "host": HOST,
                                         "port": 514, "receiver_id": receiver})
    assert low.status == 400 and "TRAILGREP_INTAKE_ALLOW_LOW_PORTS" in low.json()["error"]["message"]
    assert admin.send("GET", LISTENERS).json()["total"] == 0

    # Two listeners of this install on one port: the second is refused by name.
    first = add_listener(admin, receiver, "udp", name="first")
    again = admin.send("POST", LISTENERS, {"name": "second", "protocol": "udp", "host": HOST,
                                           "port": first["port"], "receiver_id": receiver})
    assert again.status == 409 and again.json()["error"]["listener_id"] == first["id"]


def test_a_listener_that_cannot_bind_at_start_is_failed_and_recovers(live):
    admin = live.admin()
    receiver, _, index = push_connection(admin, "syslog:rfc5424", "Devices")
    listener = add_listener(admin, receiver, "udp")
    port = listener["port"]

    live.close()                                  # the server stops and lets the port go
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        other.bind((HOST, port))                  # another program takes it meanwhile
        live.open()                               # the server starts all the same
        admin = live.admin()
        shown = admin.send("GET", "%s/%s" % (LISTENERS, listener["id"])).json()
        assert shown["status"] == "failed", shown
        assert "already in use" in shown["status_reason"] and str(port) in shown[
            "status_reason"]
        assert admin.send("GET", "/v1/connections").status == 200     # the API is up
    finally:
        other.close()

    # It is tried again every 30 seconds; a tick with that time brings the next try on.
    live.intake.tick(time.time() + 31)
    shown = admin.send("GET", "%s/%s" % (LISTENERS, listener["id"])).json()
    assert shown["status"] == "listening" and shown["status_reason"] is None
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sender.sendto(line("web-9", "after the port came free"), (HOST, port))
    finally:
        sender.close()
    assert live.stored(listener["id"], 1)
    (event,) = live.events(index, 1)
    assert event["message"] == "after the port came free"


def test_disabling_and_deleting_close_the_port_and_a_restart_restores_listeners(live):
    admin = live.admin()
    receiver, _, index = push_connection(admin, "syslog:rfc5424", "Devices")
    listener = add_listener(admin, receiver, "tcp")
    port = listener["port"]
    url = "%s/%s" % (LISTENERS, listener["id"])
    with socket.create_connection((HOST, port), timeout=10) as sender:
        sender.sendall(line("web-1", "before") + b"\n")
    assert live.stored(listener["id"], 1)

    off = admin.send("PUT", url, dict(listener, enabled=False))
    assert off.status == 200 and off.json()["status"] == "disabled"
    assert refuses(port)
    on = admin.send("PUT", url, dict(listener, enabled=True))
    assert on.status == 200 and on.json()["status"] == "listening"
    assert not refuses(port)

    live.close()
    assert refuses(port)                          # a stopped server holds no port
    live.open()
    admin = live.admin()
    shown = admin.send("GET", url).json()
    assert shown["status"] == "listening" and shown["port"] == port
    assert shown["counters"]["stored"] == 0       # counters are since the start
    with socket.create_connection((HOST, port), timeout=10) as sender:
        sender.sendall(line("web-1", "after the restart") + b"\n")
    assert live.stored(listener["id"], 1)

    assert admin.send("DELETE", url).status == 204
    assert refuses(port)
    assert admin.send("GET", url).status == 404
    events = live.events(index, 2)
    assert sorted(event["message"] for event in events) == ["after the restart", "before"]


def test_an_allow_list_turns_other_senders_away(live):
    admin = live.admin()
    receiver, _, _ = push_connection(admin, "syslog:rfc5424", "Devices")
    udp = add_listener(admin, receiver, "udp", name="udp", allow=["10.0.0.0/8"])
    tcp = add_listener(admin, receiver, "tcp", name="tcp", allow=["10.0.0.0/8"])
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sender.sendto(line("web-1", "not from 10/8"), (HOST, udp["port"]))
        assert wait_for(lambda: live.counters(udp["id"])["dropped"]["not_allowed"] == 1)
        try:
            with socket.create_connection((HOST, tcp["port"]), timeout=10) as turned_away:
                turned_away.sendall(line("web-1", "not from 10/8") + b"\n")
        except OSError:
            pass                                   # closed on us, as it should be
        assert wait_for(lambda: live.counters(tcp["id"])["dropped"]["not_allowed"] == 1)
        assert live.counters(tcp["id"])["accepted"] == 0

        changed = admin.send("PUT", "%s/%s" % (LISTENERS, udp["id"]),
                             dict(udp, allow=["127.0.0.0/8"]))
        assert changed.status == 200 and changed.json()["status"] == "listening"
        sender.sendto(line("web-1", "from loopback"), (HOST, udp["port"]))
        assert live.stored(udp["id"], 1)
        assert live.counters(udp["id"])["dropped"]["not_allowed"] == 1
    finally:
        sender.close()


def test_a_burst_over_tcp_arrives_whole(live):
    """More lines than the buffer holds: the listener stops reading while it is full,
    so the sender waits and nothing is dropped."""
    count = 30000
    admin = live.admin()
    receiver, _, _ = push_connection(admin, "syslog:rfc5424", "Devices")
    listener = add_listener(admin, receiver, "tcp")
    payload = b"".join(b"<13>burst line %06d\n" % (number,) for number in range(count))
    with socket.create_connection((HOST, listener["port"]), timeout=60) as sender:
        sender.sendall(payload)
    assert live.stored(listener["id"], count, 90.0), live.counters(listener["id"])
    shown = live.counters(listener["id"])
    assert shown["received"] == count and shown["accepted"] == count
    assert shown["stored"] == count and shown["dropped_total"] == 0 and shown["buffered"] == 0


# -- OTLP --------------------------------------------------------------------------------


def test_otlp_over_http_in_protobuf_and_json(live):
    admin = live.admin()
    receiver, token, index = push_connection(admin, "custom:json", "Apps")
    path = "/v1/collect/otlp/%s/v1/logs" % (receiver,)
    nanos = int(time.time() - 5) * 1000000000 + 123456789
    bearer = {"Authorization": "Bearer " + token}

    body = export_request([log_record(time=nanos, body="protobuf and gzip",
                                      severity_text="INFO", severity_number=9,
                                      attrs={"http.method": "GET"})],
                          {"service.name": "checkout"}, ("app", "1.0"))
    answer = request(live.port, "POST", path, gzip.compress(body), dict(bearer, **{
        "Content-Type": "application/x-protobuf", "Content-Encoding": "gzip"}))
    assert (answer.status, answer.data) == (200, b""), answer.data
    assert answer.header("Content-Type") == "application/x-protobuf"

    as_json = json.dumps({"resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name",
                                     "value": {"stringValue": "checkout"}}]},
        "scopeLogs": [{"logRecords": [
            {"timeUnixNano": str(nanos), "body": {"stringValue": "json"}}]}]}]})
    answer = request(live.port, "POST", path, as_json.encode("utf-8"),
                     dict(bearer, **{"Content-Type": "application/json"}))
    assert (answer.status, answer.json()) == (200, {})

    # One record that can be stored and one that cannot: a partial success.
    mixed = json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [
        {"timeUnixNano": str(nanos), "body": {"stringValue": "kept"}},
        {"body": "not an AnyValue"}]}]}]})
    answer = request(live.port, "POST", "/v1/collect/otlp/v1/logs", mixed.encode("utf-8"),
                     dict(bearer, **{"Content-Type": "application/json"}))
    assert answer.status == 200
    assert answer.json()["partialSuccess"]["rejectedLogRecords"] == "1"

    missing = request(live.port, "POST", path, body,
                      {"Content-Type": "application/x-protobuf"})
    assert missing.status == 401 and missing.header("Content-Type") == "application/x-protobuf"
    wrong = request(live.port, "POST", path, b"hello",
                    dict(bearer, **{"Content-Type": "text/plain"}))
    assert wrong.status == 415
    broken = request(live.port, "POST", path, b"\xff\xff\xff",
                     dict(bearer, **{"Content-Type": "application/x-protobuf"}))
    assert broken.status == 400

    events = live.events(index, 3)
    assert sorted(event["body"] for event in events) == ["json", "kept", "protobuf and gzip"]
    (first,) = [event for event in events if event["body"] == "protobuf and gzip"]
    assert first["severity_text"] == "INFO" and first["severity_number"] == 9
    assert first["attributes"] == {"http.method": "GET"}
    assert first["resource"] == {"service.name": "checkout"}
    assert first["scope_name"] == "app" and first["time"].endswith(".123456789Z")
    assert token not in "\n".join(live.logs)


# -- Elasticsearch-compatible ------------------------------------------------------------


def test_the_elastic_endpoint_over_http(live):
    admin = live.admin()
    receiver, token, index = push_connection(admin, "custom:json", "Beats")
    base = "/v1/collect/elastic/%s" % (receiver,)
    api_key = base64.b64encode(("anything:" + token).encode("utf-8")).decode("ascii")
    auth = {"Authorization": "ApiKey " + api_key}

    info = request(live.port, "GET", base, None, auth)
    assert info.status == 200 and info.header("X-Elastic-Product") == "Elasticsearch"
    assert int(info.json()["version"]["number"].split(".")[0]) >= 7
    head = request(live.port, "HEAD", base + "/", None, auth)
    assert (head.status, head.data) == (200, b"")
    assert head.header("X-Elastic-Product") == "Elasticsearch"
    assert request(live.port, "GET", base + "/_license", None, auth).json()[
        "license"]["status"] == "active"
    assert request(live.port, "GET", base + "/_cluster/health", None, auth).status == 200
    template = request(live.port, "PUT", base + "/_index_template/filebeat",
                       b'{"index_patterns": ["filebeat-*"]}',
                       dict(auth, **{"Content-Type": "application/json"}))
    assert (template.status, template.json()) == (200, {"acknowledged": True})
    assert request(live.port, "GET", base, None, {}).status == 401

    actions = [{"index": {"_index": "logs-app"}}, {"message": "one", "n": 1},
               {"create": {}}, {"message": "two", "n": 2},
               {"delete": {"_index": "logs-app", "_id": "7"}}]
    body = "".join(json.dumps(action) + "\n" for action in actions).encode("utf-8")
    bulk = request(live.port, "POST", base + "/logs-default/_bulk", gzip.compress(body),
                   dict(auth, **{"Content-Type": "application/x-ndjson",
                                 "Content-Encoding": "gzip"}))
    assert bulk.status == 200, bulk.data
    assert bulk.header("X-Elastic-Product") == "Elasticsearch"
    answer = bulk.json()
    assert answer["errors"] is True
    assert [list(item.values())[0]["status"] for item in answer["items"]] == [201, 201, 400]
    assert b'"errors":true,"items":[' in bulk.data     # the text Fluent Bit and Vector read

    basic = base64.b64encode(("trailgrep:" + token).encode("utf-8")).decode("ascii")
    plain = request(live.port, "POST", base + "/_bulk",
                    b'{"index":{}}\n{"message":"three"}\n',
                    {"Authorization": "Basic " + basic, "Content-Type": "application/x-ndjson"})
    assert plain.status == 200 and b'"errors":false,"items":[' in plain.data

    events = live.events(index, 3)
    assert sorted(event["message"] for event in events) == ["one", "three", "two"]
    by_message = {event["message"]: event for event in events}
    assert by_message["one"]["elastic"]["index"] == "logs-app"
    assert by_message["two"]["elastic"]["index"] == "logs-default"     # from the URL
    assert "elastic" not in by_message["three"]
    assert token not in "\n".join(live.logs) and api_key not in "\n".join(live.logs)
