"""The doors behind the real server.

`trailgrep.server.App` with its own sign-in, CSRF check, body limit and service loading,
driven through `Gateway.respond` and `wire`: everything the HTTP server does short of
the socket. The engine is the fake one and the syslog sockets are scripted.
"""

import gzip
import io
import json
import time

import pytest

from intake_testlib import Clock, FakeLayer, export_request, log_record, no_threads
from trailgrep.api.services import SERVICE_MODULES
from trailgrep.engine.fake import FakeEngine
from trailgrep.intake import protobuf as pb
from trailgrep.server import App
from trailgrep.server import config as server_config
from trailgrep.server.httpd import Gateway, wire

SECRET_KEY = "test-only-secret-key-0123456789abcdef"
PASSWORD = "walnut-tram-Signal-88"
T1 = 1797767990123456789   # 2026-12-20T11:59:50.123456789Z
ROUTES = ("core", "auth", "admin", "connections", "collect", "intake")
SERVICES = ("trailgrep.connections.service", "trailgrep.intake.service")


class Browser(object):
    """A caller that keeps cookies and the CSRF token, as the web app does."""

    def __init__(self, gateway):
        self.gateway = gateway
        self.cookies = {}
        self.csrf = None

    def send(self, method, target, body=None, headers=None, raw=None, peer="198.51.100.7"):
        sent = {name.lower(): value for name, value in (headers or {}).items()}
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            sent.setdefault("content-type", "application/json")
        if raw is not None:
            sent["content-length"] = str(len(raw))
        if self.cookies:
            sent["cookie"] = "; ".join("%s=%s" % pair for pair in sorted(self.cookies.items()))
        if self.csrf and method not in ("GET", "HEAD"):
            sent["x-csrf-token"] = self.csrf
        response = self.gateway.respond(method, target, sent, io.BytesIO(raw or b""), peer)
        for name, value in response.headers:
            if name.lower() == "set-cookie":
                pair = value.split(";", 1)[0]
                cookie, _, content = pair.partition("=")
                self.cookies[cookie.strip()] = content
        return response

    def sign_up(self, username="root@example.com"):
        response = self.send("POST", "/v1/auth/setup",
                             {"username": username, "password": PASSWORD})
        assert response.status in (200, 201), response.json_body()
        self.csrf = response.json_body().get("csrf_token")
        return response


def header(response, name):
    for key, value in response.headers:
        if key.lower() == name.lower():
            return value
    return None


@pytest.fixture
def logs():
    return []


@pytest.fixture
def server(tmp_path, logs):
    clock = Clock()
    made = App({"data_dir": str(tmp_path / "data"),
                "public_url": "https://trailgrep.example.com", "scheduler": False},
               engine=FakeEngine(), clock=clock, log=logs.append, route_modules=ROUTES,
               service_modules=SERVICES, auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    made.clock = clock
    intake = made.services["intake"]
    intake.listeners.layer = FakeLayer()      # no real ports
    intake.listeners.spawn = no_threads
    intake._with_flusher = False
    yield made
    made.stop_background()
    made.stop()


@pytest.fixture
def gateway(server):
    return Gateway(server)


@pytest.fixture
def admin(gateway):
    browser = Browser(gateway)
    browser.sign_up()
    return browser


@pytest.fixture
def receiver(admin):
    created = admin.send("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "push", "name": "App logs"})
    assert created.status == 201, created.json_body()
    made = created.json_body()
    return made["receiver"]["id"], made["receiver"]["token"], made["index"]


def stored(server, index):
    server.services["connections"].tick(server.clock.advance(10))
    return sorted(server.engine.events(index), key=lambda event: event["_time"])


def push(gateway, method, target, raw=b"", **headers):
    """A forwarder: no cookies, no CSRF token, only what it was configured with."""
    sent = {name.replace("_", "-"): value for name, value in headers.items()}
    if raw:
        sent["content-length"] = str(len(raw))
    return gateway.respond(method, target, sent, io.BytesIO(raw), "203.0.113.50")


# -- what the server loads ---------------------------------------------------------------


def test_the_intake_service_is_in_the_servers_list_after_connections():
    at = SERVICE_MODULES.index("trailgrep.intake.service")
    assert SERVICE_MODULES[at - 1] == "trailgrep.connections.service"
    assert SERVICE_MODULES.count("trailgrep.intake.service") == 1


def test_the_server_creates_the_service_and_registers_the_routes(server):
    assert [entry.name for entry in server.service_entries] == ["connections", "intake"]
    assert server.route_report["intake"] == "ok"
    (entry,) = [entry for entry in server.service_entries if entry.name == "intake"]
    assert entry.tick_seconds == 5
    assert server.service("intake") is entry.service


def test_the_route_module_is_found_by_the_loader_that_takes_every_module():
    from trailgrep.api import Router
    from trailgrep.api.routes import load_all
    router = Router()
    report = load_all(router)
    assert report.get("intake") == "ok", report.get("intake")
    route, params = router.match("POST", "/v1/collect/otlp/cr_1/v1/logs")
    assert (route.auth, route.csrf, params) == (False, False, {"receiver_id": "cr_1"})
    route, params = router.match("POST", "/v1/collect/elastic/cr_1/logs-app/_bulk")
    assert params == {"receiver_id": "cr_1", "index": "logs-app"} and route.auth is False
    route, params = router.match("GET", "/v1/collect/elastic/cr_1/_cluster/health")
    assert params == {"receiver_id": "cr_1"}
    route, params = router.match("PUT", "/v1/collect/elastic/cr_1/_index_template/logs")
    assert params == {"receiver_id": "cr_1", "rest": "_index_template/logs"}
    # The doors that were there before still get their own requests.
    route, params = router.match("POST", "/v1/collect/http/cr_1")
    assert route.handler.__module__.endswith("routes.collect")
    route, _ = router.match("GET", "/v1/intake/listeners")
    assert tuple(route.permission) == ("connections:read",) and route.auth is True
    route, _ = router.match("POST", "/v1/intake/listeners")
    assert tuple(route.permission) == ("connections:write",) and route.csrf is True
    assert route.audit == "intake_listener.create"


def test_the_settings_are_declared_with_their_defaults(tmp_path):
    declared = server_config.SETTINGS
    assert declared["intake_allow_low_ports"][:2] == ("bool", False)
    assert declared["intake_udp_max_bytes"][:2] == ("int", 65536)
    assert declared["intake_tcp_max_bytes"][:2] == ("int", 262144)
    for name in ("intake_allow_low_ports", "intake_udp_max_bytes", "intake_tcp_max_bytes"):
        assert declared[name][2].strip(), name
    config = server_config.from_mapping({"data_dir": str(tmp_path)})
    assert config["intake_allow_low_ports"] is False
    assert config["intake_udp_max_bytes"] == 65536 and config["intake_tcp_max_bytes"] == 262144
    env = {"TRAILGREP_DATA_DIR": str(tmp_path), "TRAILGREP_INTAKE_ALLOW_LOW_PORTS": "true",
           "TRAILGREP_INTAKE_UDP_MAX_BYTES": "9000", "TRAILGREP_INTAKE_TCP_MAX_BYTES": "100000"}
    config = server_config.load_config(env)
    assert config["intake_allow_low_ports"] is True
    assert config["intake_udp_max_bytes"] == 9000 and config["intake_tcp_max_bytes"] == 100000


# -- OTLP through the gateway ------------------------------------------------------------


def test_gzipped_protobuf_from_a_forwarder_is_stored(server, gateway, receiver):
    """The server inflates the body and leaves `Content-Encoding` in place; the door
    must not inflate it again."""
    ident, token, index = receiver
    body = export_request([log_record(time=T1, body="over the wire", severity_text="WARN")],
                          {"service.name": "checkout"})
    answer = push(gateway, "POST", "/v1/collect/otlp/%s/v1/logs" % (ident,), gzip.compress(body),
                  content_type="application/x-protobuf", content_encoding="gzip",
                  authorization="Bearer " + token)
    assert (answer.status, answer.data(), answer.content_type) == (
        200, b"", "application/x-protobuf")
    (event,) = stored(server, index)
    assert event["body"] == "over the wire" and event["severity_text"] == "WARN"
    assert event["resource"] == {"service.name": "checkout"}
    assert event["time"] == "2026-12-20T11:59:50.123456789Z"


def test_json_without_a_receiver_in_the_url_is_stored(server, gateway, receiver):
    ident, token, index = receiver
    body = json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [
        {"timeUnixNano": str(T1), "body": {"stringValue": "by token alone"}}]}]}]})
    answer = push(gateway, "POST", "/v1/collect/otlp/v1/logs", body.encode("utf-8"),
                  content_type="application/json", authorization="Bearer " + token)
    assert (answer.status, answer.json_body()) == (200, {})
    (event,) = stored(server, index)
    assert event["body"] == "by token alone"


def test_a_forwarder_needs_no_session_and_no_csrf_token_but_does_need_its_token(
        server, gateway, receiver, logs):
    ident, token, index = receiver
    body = export_request([log_record(time=T1, body="x")])
    target = "/v1/collect/otlp/%s/v1/logs" % (ident,)
    missing = push(gateway, "POST", target, body, content_type="application/x-protobuf")
    assert missing.status == 401 and missing.content_type == "application/x-protobuf"
    data = missing.data()
    found = {number: value for number, _, value in pb.fields(data)}
    assert found[1] == 16                                   # UNAUTHENTICATED
    assert "token" in pb.text(data, found[2], "message")
    wrong = push(gateway, "POST", target, body, content_type="application/x-protobuf",
                 authorization="Bearer trailgrep_push_not-the-token-000000000000000000000000")
    assert wrong.status == 401
    assert stored(server, index) == []
    # Neither the real token nor the wrong one is in a log line or an answer.
    in_url = push(gateway, "POST", target + "?token=" + token, body,
                  content_type="application/x-protobuf")
    assert in_url.status == 401                # a token in the URL is not a token
    assert stored(server, index) == []
    text = "\n".join(logs) + "".join(answer.data().decode("latin-1")
                                     for answer in (missing, wrong, in_url))
    assert token not in text and "not-the-token" not in text


def test_a_body_over_the_servers_limit_is_a_413(tmp_path, logs):
    made = App({"data_dir": str(tmp_path / "small"), "max_body_bytes": 4096,
                "scheduler": False}, engine=FakeEngine(), clock=Clock(), log=logs.append,
               route_modules=ROUTES, service_modules=SERVICES,
               auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    try:
        gateway = Gateway(made)
        body = export_request([log_record(time=T1, body="x" * 6000)])
        for target in ("/v1/collect/otlp/cr_1/v1/logs", "/v1/collect/elastic/cr_1/_bulk"):
            answer = push(gateway, "POST", target, body,
                          content_type="application/x-protobuf")
            assert answer.status == 413, target
            # A gzip body that is small on the wire and large when inflated, too.
            answer = push(gateway, "POST", target, gzip.compress(b"\0" * 100000),
                          content_type="application/x-protobuf", content_encoding="gzip")
            assert answer.status == 413, target
    finally:
        made.stop()


def test_a_sender_over_the_ingest_rate_gets_429_with_retry_after(tmp_path, logs):
    """The doors are under /v1/collect/, so they count against the `ingest` bucket and
    not against the much smaller one for callers without a sign-in."""
    made = App({"data_dir": str(tmp_path / "limited"), "scheduler": False,
                "rate_limit": {"ingest": 3, "anonymous": 1}},
               engine=FakeEngine(), clock=Clock(), log=logs.append, route_modules=ROUTES,
               service_modules=SERVICES, auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    try:
        gateway = Gateway(made)
        for target, method in (("/v1/collect/otlp/cr_1/v1/logs", "POST"),
                               ("/v1/collect/elastic/cr_2/_bulk", "POST")):
            peer = "203.0.113.%d" % (len(target),)
            answers = [gateway.respond(method, target, {"content-length": "2",
                                                        "content-type": "application/json"},
                                       io.BytesIO(b"{}"), peer) for _ in range(4)]
            assert [answer.status for answer in answers] == [401, 401, 401, 429], target
            assert int(header(answers[-1], "Retry-After")) >= 1
    finally:
        made.stop()


# -- the Elasticsearch-compatible door through the gateway -------------------------------


def test_a_bulk_request_gzipped_with_basic_credentials_is_stored(server, gateway, receiver):
    import base64
    ident, token, index = receiver
    lines = [{"index": {"_index": "logs-app"}}, {"message": "one", "n": 1},
             {"create": {}}, {"message": "two", "n": 2}]
    body = "".join(json.dumps(line) + "\n" for line in lines).encode("utf-8")
    basic = base64.b64encode(("trailgrep:" + token).encode("utf-8")).decode("ascii")
    answer = push(gateway, "POST", "/v1/collect/elastic/%s/_bulk" % (ident,),
                  gzip.compress(body), content_type="application/x-ndjson",
                  content_encoding="gzip", authorization="Basic " + basic)
    assert answer.status == 200
    assert header(answer, "X-Elastic-Product") == "Elasticsearch"
    reply = answer.json_body()
    assert reply["errors"] is False and [list(item) for item in reply["items"]] == [
        ["index"], ["create"]]
    events = stored(server, index)
    assert sorted(event["message"] for event in events) == ["one", "two"]
    # The index name is kept on the event; an action that names none adds nothing.
    assert {event["message"]: event.get("elastic") for event in events} == {
        "one": {"index": "logs-app"}, "two": None}


def test_head_on_the_root_has_the_headers_and_no_body(gateway, receiver):
    """Logstash asks `HEAD /` to see whether a host is alive."""
    ident, token, _ = receiver
    target = "/v1/collect/elastic/%s" % (ident,)
    got = push(gateway, "GET", target, authorization="Bearer " + token)
    assert got.status == 200 and got.json_body()["version"]["number"]
    for path in (target, target + "/"):
        answer = push(gateway, "HEAD", path, authorization="Bearer " + token)
        assert answer.status == 200, path
        assert header(answer, "X-Elastic-Product") == "Elasticsearch"
        head, body, _ = wire(answer, "HEAD")
        assert list(body) == []
        assert b"X-Elastic-Product: Elasticsearch\r\n" in head
        assert b"Content-Type: application/json" in head
    refused = push(gateway, "HEAD", target)
    assert refused.status == 401


def test_setup_calls_are_answered_without_a_session_or_csrf(gateway, receiver):
    ident, token, _ = receiver
    base = "/v1/collect/elastic/%s" % (ident,)
    auth = {"authorization": "Bearer " + token}
    assert push(gateway, "GET", base + "/_license", **auth).json_body()[
        "license"]["status"] == "active"
    assert push(gateway, "GET", base + "/_cluster/health", **auth).json_body()[
        "status"] == "green"
    put = push(gateway, "PUT", base + "/_index_template/filebeat", b'{"index_patterns":["x"]}',
               content_type="application/json", **auth)
    assert (put.status, put.json_body()) == (200, {"acknowledged": True})
    assert push(gateway, "DELETE", base + "/logs-app", **auth).status == 400
    assert push(gateway, "GET", base + "/_license").status == 401


# -- the listeners API with real sign-in -------------------------------------------------


def test_listeners_need_a_signed_in_caller_with_the_permission(server, gateway, admin,
                                                               receiver):
    ident, token, _ = receiver
    body = {"name": "edge", "protocol": "udp", "port": 5514, "receiver_id": ident}
    stranger = Browser(gateway)
    assert stranger.send("GET", "/v1/intake/listeners").status == 401
    assert stranger.send("POST", "/v1/intake/listeners", body).status in (401, 403)
    assert stranger.send("GET", "/v1/intake/endpoints").status == 401
    # A receiver's token is for sending logs, not for the API.
    assert push(gateway, "GET", "/v1/intake/listeners",
                authorization="Bearer " + token).status == 401

    forged = Browser(gateway)
    forged.cookies = dict(admin.cookies)          # the session without the CSRF token
    assert forged.send("POST", "/v1/intake/listeners", body).status == 403

    created = admin.send("POST", "/v1/intake/listeners", body)
    assert created.status == 201, created.json_body()
    listener = created.json_body()
    assert header(created, "Location") == "/v1/intake/listeners/" + listener["id"]
    assert admin.send("GET", "/v1/intake/listeners").json_body()["total"] == 1
    catalog = admin.send("GET", "/v1/intake/endpoints?receiver_id=%s&listener_id=%s"
                         % (ident, listener["id"])).json_body()
    assert token not in json.dumps(catalog)
    assert [door["id"] for door in catalog["items"]][-1] == "syslog"
    assert catalog["items"][-1]["address"] == "trailgrep.example.com:5514"

    changed = admin.send("PUT", "/v1/intake/listeners/" + listener["id"],
                         dict(body, enabled=False))
    assert changed.status == 200 and changed.json_body()["status"] == "disabled"
    assert admin.send("DELETE", "/v1/intake/listeners/" + listener["id"]).status == 204
    actions = [event["action"] for event in server.store.drain_audit(5000)]
    for action in ("intake_listener.create", "intake_listener.update",
                   "intake_listener.delete"):
        assert action in actions, action


def test_the_server_starts_and_stops_the_listeners_with_its_background_work(
        server, gateway, admin, receiver):
    ident, _, index = receiver
    created = admin.send("POST", "/v1/intake/listeners", {
        "name": "edge", "protocol": "udp", "port": 5514, "receiver_id": ident})
    listener = created.json_body()
    assert listener["status"] == "stopped"            # nothing listens before the start
    layer = server.services["intake"].listeners.layer
    assert layer.bound == {}

    server.start_background()
    assert admin.send("GET", "/v1/intake/listeners/" + listener["id"]).json_body()[
        "status"] == "listening"
    sock = layer.bound[("udp", 5514)]
    (running,) = server.services["intake"].listeners.running()
    running.datagram(b"<13>from a device\n", "192.0.2.9")
    assert server.services["intake"].tick(server.clock.now) == {"listeners": 1, "stored": 1}
    # A started connections service works on threads. A stop ends a run at its next
    # page and leaves the rest in the buffer for the next start, so the run is given
    # the time to store the event before the stop.
    server.services["connections"].tick(server.clock.advance(10))
    until = time.time() + 30
    while not server.engine.events(index) and time.time() < until:
        time.sleep(0.02)

    server.stop_background()
    assert sock.closed
    (event,) = server.engine.events(index)
    assert event["message"] == "<13>from a device" and event["syslog"]["peer"] == "192.0.2.9"
    assert admin.send("GET", "/v1/intake/listeners/" + listener["id"]).json_body()[
        "status"] == "stopped"
