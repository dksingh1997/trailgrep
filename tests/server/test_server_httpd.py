"""The HTTP adapter without a socket: reading bodies, writing responses, gzip, the access
log line, the gateway, and the connection handler driven over an in-memory socket."""

import gzip
import io
import json

import pytest
from server_testlib import PASSWORD, Client, FakeSocket, header, make_app

from trailgrep.api import ApiError, Response
from trailgrep.server import httpd
from trailgrep.server.static import StaticFiles


def _error(call, *args):
    with pytest.raises(ApiError) as caught:
        call(*args)
    return caught.value


# --------------------------------------------------------------------------- reading


def test_split_target():
    assert httpd.split_target("/v1/users?limit=2&x=a&x=b") == (
        "/v1/users", {"limit": ["2"], "x": ["a", "b"]})
    assert httpd.split_target("http://siem.example.com/v1/me?a=1") == ("/v1/me", {"a": ["1"]})
    assert httpd.split_target("/a%2Fb")[0] == "/a%2Fb"  # the path stays encoded
    for bad in ("", "v1/users", "/x\x00y", "/" + "a" * 9000):
        assert _error(httpd.split_target, bad).status == 400


def test_client_ip_trusts_forwarded_for_only_behind_a_proxy():
    headers = {"x-forwarded-for": "203.0.113.5, 198.51.100.20"}
    assert httpd.client_ip("198.51.100.1", headers, False) == "198.51.100.1"
    assert httpd.client_ip("198.51.100.1", headers, True) == "198.51.100.20"
    assert httpd.client_ip("198.51.100.1", {}, True) == "198.51.100.1"


def test_read_body_by_content_length():
    data = io.BytesIO(b'{"a": 1}trailing')
    assert httpd.read_body(data, {"content-length": "8"}, 100) == b'{"a": 1}'
    assert data.read() == b"trailing"
    assert httpd.read_body(io.BytesIO(b"x"), {}, 100) == b""
    assert httpd.read_body(None, {"content-length": "5"}, 100) == b""


def test_read_body_refuses_what_is_too_large_or_malformed():
    too_large = _error(httpd.read_body, io.BytesIO(b"x" * 50), {"content-length": "50"}, 10)
    assert too_large.status == 413 and too_large.code == "body_too_large"
    assert "10 bytes" in too_large.message
    assert _error(httpd.read_body, io.BytesIO(b""), {"content-length": "-5"}, 10).status == 400
    assert _error(httpd.read_body, io.BytesIO(b""), {"content-length": "ten"}, 10).status == 400
    short = _error(httpd.read_body, io.BytesIO(b"abc"), {"content-length": "9"}, 100)
    assert short.status == 400 and "ended before" in short.message
    other = _error(httpd.read_body, io.BytesIO(b""), {"transfer-encoding": "gzip"}, 100)
    assert other.status == 400


def test_read_body_chunked():
    wire = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\nNEXT"
    data = io.BytesIO(wire)
    assert httpd.read_body(data, {"transfer-encoding": "chunked"}, 100) == b"Wikipedia"
    assert data.read() == b"NEXT"
    big = _error(httpd.read_body, io.BytesIO(b"ff\r\n" + b"x" * 255 + b"\r\n0\r\n\r\n"),
                 {"transfer-encoding": "chunked"}, 100)
    assert big.status == 413
    for bad in (b"zz\r\nabc\r\n0\r\n\r\n", b"", b"5\r\nab"):
        assert _error(httpd.read_body, io.BytesIO(bad), {"transfer-encoding": "chunked"},
                      100).status == 400


def test_read_body_gzip_is_inflated_within_the_limit():
    plain = json.dumps({"events": ["x" * 50] * 20}).encode("utf-8")
    packed = gzip.compress(plain)
    headers = {"content-length": str(len(packed)), "content-encoding": "gzip"}
    assert httpd.read_body(io.BytesIO(packed), headers, 10000) == plain
    bomb = gzip.compress(b"0" * 200000)
    assert len(bomb) < 1000
    refused = _error(httpd.read_body, io.BytesIO(bomb),
                     {"content-length": str(len(bomb)), "content-encoding": "gzip"}, 1000)
    assert refused.status == 413
    broken = _error(httpd.read_body, io.BytesIO(b"not gzip"),
                    {"content-length": "8", "content-encoding": "gzip"}, 1000)
    assert broken.status == 400
    unknown = _error(httpd.read_body, io.BytesIO(b"abcd"),
                     {"content-length": "4", "content-encoding": "br"}, 1000)
    assert unknown.status == 415


# --------------------------------------------------------------------------- writing


def _big_json():
    return Response.json({"items": [{"name": "event %d" % number} for number in range(200)]})


def test_gzip_for_large_json_when_accepted():
    response = httpd.maybe_gzip(_big_json(), "br, gzip;q=0.8", 1024)
    assert header(response, "content-encoding") == "gzip"
    assert header(response, "vary") == "Accept-Encoding"
    assert len(json.loads(gzip.decompress(response.body))["items"]) == 200


@pytest.mark.parametrize("accept", [None, "", "identity", "gzip;q=0", "br"])
def test_no_gzip_when_not_accepted(accept):
    response = httpd.maybe_gzip(_big_json(), accept, 1024)
    assert header(response, "content-encoding") is None
    assert header(response, "vary") == "Accept-Encoding"  # caches must still key on it
    assert json.loads(response.body)["items"]


def test_no_gzip_for_small_streamed_binary_or_already_encoded_bodies():
    small = httpd.maybe_gzip(Response.json({"ok": True}), "gzip", 1024)
    assert header(small, "content-encoding") is None and header(small, "vary") is None
    streamed = httpd.maybe_gzip(Response.stream(iter([b"x" * 5000]), "application/json"),
                                "gzip", 1024)
    assert header(streamed, "content-encoding") is None
    image = httpd.maybe_gzip(Response(200, b"\x89PNG" * 2000, "image/png"), "gzip", 1024)
    assert header(image, "content-encoding") is None
    encoded = Response(200, b"x" * 5000, "application/json", [("Content-Encoding", "br")])
    assert httpd.maybe_gzip(encoded, "gzip", 1024).body == b"x" * 5000
    empty = httpd.maybe_gzip(Response(304, b"", "application/json"), "gzip", 0)
    assert header(empty, "content-encoding") is None


def _head(raw):
    lines = raw.decode("latin-1").split("\r\n")
    return lines[0], dict(line.split(": ", 1) for line in lines[1:] if line)


def test_wire_a_plain_response():
    head, body, close = httpd.wire(Response.json({"ok": True}), "GET", True, now=0)
    status, headers = _head(head)
    assert status == "HTTP/1.1 200 OK"
    assert headers["Content-Type"] == "application/json"
    assert headers["Content-Length"] == "11" and b"".join(body) == b'{"ok":true}'
    assert headers["Connection"] == "keep-alive" and close is False
    assert headers["Server"] == "Trailgrep"
    assert headers["Date"] == "Thu, 01 Jan 1970 00:00:00 GMT"
    assert head.endswith(b"\r\n\r\n")


def test_wire_head_has_the_headers_of_get_and_no_body():
    head, body, _ = httpd.wire(Response.json({"ok": True}), "HEAD")
    assert _head(head)[1]["Content-Length"] == "11"
    assert list(body) == []
    head, body, _ = httpd.wire(Response.stream(iter([b"abc"]), "text/csv"), "HEAD")
    assert list(body) == [] and _head(head)[1]["Transfer-Encoding"] == "chunked"


def test_wire_streams_chunked_on_http_11_and_closes_on_http_10():
    response = Response.stream(iter([b"alpha", b"", b"beta"]), "application/x-ndjson")
    head, body, close = httpd.wire(response, "GET", True)
    headers = _head(head)[1]
    assert headers["Transfer-Encoding"] == "chunked" and "Content-Length" not in headers
    assert b"".join(body) == b"5\r\nalpha\r\n4\r\nbeta\r\n0\r\n\r\n" and close is False

    head, body, close = httpd.wire(Response.stream(iter([b"alpha", b"beta"]), "text/csv"),
                                   "GET", False)
    status, headers = _head(head)
    assert status.startswith("HTTP/1.0 200") and "Transfer-Encoding" not in headers
    assert b"".join(body) == b"alphabeta" and close is True
    assert headers["Connection"] == "close"


def test_wire_no_body_statuses_and_connection_close():
    head, body, _ = httpd.wire(Response.empty(204))
    assert "Content-Length" not in _head(head)[1] and list(body) == []
    head, body, close = httpd.wire(Response(413, b"{}", "application/json",
                                            [("Connection", "close")]))
    assert close is True and _head(head)[1]["Connection"] == "close"
    assert _head(httpd.wire(Response(799, b"", None))[0])[0] == "HTTP/1.1 799 Status"


def test_wire_cannot_be_made_to_add_a_header():
    response = Response.json({}, headers=[("X-Request-Id", "abc\r\nSet-Cookie: evil=1")])
    head, _, _ = httpd.wire(response)
    lines = head.decode("latin-1").split("\r\n")
    assert not any(line.startswith("Set-Cookie") for line in lines)
    assert "X-Request-Id: abc  Set-Cookie: evil=1" in lines


def test_access_line_leaves_the_query_string_out():
    line = httpd.access_line("198.51.100.7", "GET", "/v1/users?token=tgk_secret", 200, 512,
                             0.0124, "root@example.com", "req_1")
    assert line == "198.51.100.7 GET /v1/users 200 512B 12ms user=root@example.com id=req_1"
    assert httpd.access_line(None, "GET", "/", 404, 0, 0) == "- GET / 404 0B 0ms user=- id=-"


# --------------------------------------------------------------------------- gateway


@pytest.fixture
def web(tmp_path):
    folder = tmp_path / "web"
    folder.mkdir()
    (folder / "index.html").write_text("<!doctype html><title>Trailgrep</title>")
    (folder / "app.js").write_text("console.log('hi');")
    return folder


@pytest.fixture
def gateway(tmp_path, web, logs):
    app = make_app(tmp_path, logs, config={"web_dir": str(web), "max_body_bytes": 2000})
    yield httpd.Gateway(app)
    app.close()


def _post(gateway, path, value, **headers):
    raw = json.dumps(value).encode("utf-8")
    sent = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
    sent.update(headers)
    return gateway.respond("POST", path, sent, io.BytesIO(raw), "198.51.100.9")


def test_the_gateway_sends_api_paths_to_the_app_and_the_rest_to_static_files(gateway):
    alive = gateway.respond("GET", "/healthz", {}, None, "198.51.100.9")
    assert alive.status == 200 and alive.json_body()["status"] == "ok"
    assert header(alive, "x-request-id") and alive.log_id == header(alive, "x-request-id")

    page = gateway.respond("GET", "/", {}, None, "198.51.100.9")
    assert page.status == 200 and page.content_type.startswith("text/html")
    assert b"<title>Trailgrep</title>" in page.data()
    deep = gateway.respond("GET", "/alerts/alr_1?tab=timeline", {}, None, "198.51.100.9")
    assert deep.status == 200 and b"<title>Trailgrep</title>" in deep.data()
    unknown_api = gateway.respond("GET", "/v1/nope", {}, None, "198.51.100.9")
    assert unknown_api.status == 404 and unknown_api.content_type == "application/json"


def test_the_gateway_runs_a_whole_sign_in(gateway):
    made = _post(gateway, "/v1/auth/setup", {"username": "root@example.com",
                                             "password": PASSWORD})
    assert made.status == 201 and made.log_user == "root@example.com"
    cookie = [value.split(";")[0] for name, value in made.headers
              if name == "Set-Cookie" and value.startswith("trailgrep_session=")][0]
    me = gateway.respond("GET", "/v1/me?x=1", {"Cookie": cookie}, None, "198.51.100.9")
    assert me.status == 200 and me.json_body()["user"]["username"] == "root@example.com"
    sessions = gateway.respond("GET", "/v1/sessions", {"Cookie": cookie}, None, "203.0.113.4")
    assert sessions.json_body()["items"][0]["ip"] == "198.51.100.9"


def test_the_gateway_enforces_the_body_limit_before_the_app(gateway):
    huge = gateway.respond("POST", "/v1/auth/login", {"Content-Length": "5000"},
                           io.BytesIO(b"x" * 5000), "198.51.100.9")
    assert huge.status == 413 and huge.json_body()["error"]["code"] == "body_too_large"
    assert header(huge, "connection") == "close"
    assert header(huge, "x-content-type-options") == "nosniff"
    bad = gateway.respond("GET", "no-slash", {}, None, "198.51.100.9")
    assert bad.status == 400 and header(bad, "connection") == "close"


def test_the_gateway_compresses_large_json_when_asked(gateway):
    _post(gateway, "/v1/auth/setup", {"username": "root@example.com", "password": PASSWORD})
    key = Client(gateway.app)
    key.login("root@example.com")
    token = key.post("/v1/api-keys", {"name": "ci"}).json_body()["key"]
    headers = {"Authorization": "Bearer " + token, "Accept-Encoding": "gzip"}
    packed = gateway.respond("GET", "/v1/roles", headers, None, "198.51.100.9")
    assert header(packed, "content-encoding") == "gzip"
    assert json.loads(gzip.decompress(packed.body))["total"] >= 6
    plain = gateway.respond("GET", "/v1/roles", {"Authorization": "Bearer " + token}, None,
                            "198.51.100.9")
    assert header(plain, "content-encoding") is None and plain.json_body()["total"] >= 6


def test_static_requests_with_a_body_close_the_connection(gateway):
    refused = gateway.respond("POST", "/", {"Content-Length": "3"}, io.BytesIO(b"abc"),
                              "198.51.100.9")
    assert refused.status == 405 and header(refused, "connection") == "close"


def test_forwarded_for_is_used_only_when_the_proxy_is_trusted(tmp_path, web):
    # Setup from an address that is not this machine needs `setup_from_anywhere` (or
    # the admin API key); this test is about which address is recorded.
    app = make_app(tmp_path, config={"web_dir": str(web), "trust_proxy": True},
                   auth_overrides={"password_iterations": 1000,
                                   "setup_from_anywhere": True})
    try:
        gateway = httpd.Gateway(app)
        made = _post(gateway, "/v1/auth/setup", {"username": "root@example.com",
                                                 "password": PASSWORD},
                     **{"X-Forwarded-For": "203.0.113.77"})
        assert made.status == 201
        assert app.store.list_all("sessions")[0].body["ip"] == "203.0.113.77"
    finally:
        app.close()


# --------------------------------------------------------------------------- handler


def _talk(gateway, raw):
    """Run the connection handler over an in-memory socket; returns (socket, text sent)."""
    handler = type("TestHandler", (httpd.Handler,), {"gateway": gateway})
    sock = FakeSocket(raw)
    handler(sock, ("198.51.100.9", 54321), None)
    return sock, sock.sent.decode("latin-1")


def test_the_handler_answers_over_http_11_and_keeps_the_connection(gateway, logs):
    sock, sent = _talk(gateway, b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"
                                b"HEAD /healthz HTTP/1.1\r\nHost: x\r\n\r\n"
                                b"GET /app.js HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    first, second, third = [part for part in sent.split("HTTP/1.1 ") if part]
    assert first.startswith("200 OK\r\n") and '"status":"ok"' in first
    assert "Connection: keep-alive" in first and "X-Request-Id: req_" in first
    assert second.startswith("200 OK\r\n") and second.endswith("\r\n\r\n")  # HEAD: no body
    assert "Content-Length: " in second
    assert third.startswith("200 OK\r\n") and third.endswith("console.log('hi');")
    assert "Content-Type: text/javascript; charset=utf-8" in third
    assert "Connection: close" in third and "keep-alive" not in third
    assert sock.timeout == 30.0
    lines = [line for line in logs if " /healthz " in line or " /app.js " in line]
    assert len(lines) == 3 and lines[0].startswith("198.51.100.9 GET /healthz 200 ")


def test_the_handler_reads_a_body_and_sets_cookies(gateway):
    body = json.dumps({"username": "root@example.com", "password": PASSWORD}).encode()
    # The host is one of this server's names: first-run setup from the machine itself is
    # refused under any other.
    request = (b"POST /v1/auth/setup HTTP/1.1\r\nHost: localhost\r\n"
               b"Content-Type: application/json\r\n"
               b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    _, sent = _talk(gateway, request)
    assert sent.startswith("HTTP/1.1 201 Created\r\n")
    assert "Set-Cookie: trailgrep_session=pls_" in sent and "Set-Cookie: trailgrep_csrf=" in sent
    assert sent.count("HTTP/1.1 ") == 1


def test_the_handler_answers_bad_requests_in_the_api_format(gateway):
    _, sent = _talk(gateway, b"BREW /coffee HTTP/1.1\r\nHost: x\r\n\r\n")
    assert sent.startswith("HTTP/1.1 405 ") and '"code":"method_not_allowed"' in sent
    _, sent = _talk(gateway, b"GET /healthz HTTP/9.9\r\n\r\n")
    assert sent.startswith("HTTP/1.1 400 ") or sent.startswith("HTTP/1.1 505 ")
    assert '"error"' in sent and "Traceback" not in sent
    _, sent = _talk(gateway, b"POST /v1/auth/login HTTP/1.1\r\nHost: x\r\n"
                             b"Content-Length: 99999\r\n\r\n")
    assert sent.startswith("HTTP/1.1 413 ") and "Connection: close" in sent


def test_the_handler_streams_a_download_in_chunks(gateway):
    def download(app, request):
        return Response.stream(iter([b"a,b\n", b"1,2\n"]), "text/csv", "rows.csv")
    gateway.app.router.get("/v1/export.csv", download, auth=False)
    _, sent = _talk(gateway, b"GET /v1/export.csv HTTP/1.1\r\nHost: x\r\n\r\n")
    assert "Transfer-Encoding: chunked" in sent
    assert 'Content-Disposition: attachment; filename="rows.csv"' in sent
    assert sent.endswith("4\r\na,b\n\r\n4\r\n1,2\n\r\n0\r\n\r\n")


def test_a_stream_that_fails_part_way_ends_the_connection_and_is_logged(gateway, logs):
    def broken():
        yield b"first\n"
        raise RuntimeError("source went away")

    def download(app, request):
        return Response.stream(broken(), "text/csv")
    gateway.app.router.get("/v1/broken.csv", download, auth=False)
    _, sent = _talk(gateway, b"GET /v1/broken.csv HTTP/1.1\r\nHost: x\r\n\r\n"
                             b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
    assert sent.count("HTTP/1.1 ") == 1 and "first" in sent  # the second request is dropped
    assert any("failed while sending" in line and "source went away" in line for line in logs)


def test_gateway_uses_the_given_static_files(tmp_path):
    app = make_app(tmp_path)
    try:
        gateway = httpd.Gateway(app, StaticFiles(None))
        missing = gateway.respond("GET", "/", {}, None, None)
        assert missing.status == 404 and b"not installed" in missing.data()
    finally:
        app.close()
