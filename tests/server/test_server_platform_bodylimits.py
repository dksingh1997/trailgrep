"""Per-route body limits: a route may declare how large a body it accepts, the lookup
uploads declare 200 MB, and a body over the limit is answered 413 with the limit in the
message. Bodies are read from `io.BytesIO`; nothing opens a socket."""

import io
import json

import pytest
from server_testlib import Client, error_code, error_message, header, make_app

from trailgrep.api import ApiError, Request, docgen
from trailgrep.api.http import human_size
from trailgrep.api.router import Route, Router, dispatch
from trailgrep.server import httpd

MB = 1024 * 1024
#: The routes that take the content of a lookup table.
UPLOADS = (("POST", "/v1/lookup-tables"), ("PUT", "/v1/lookup-tables/{name}"),
           ("POST", "/v1/lookup-tables/{name}/rows"))


def echo(app, request):
    return {"bytes": len(request.body)}


# -- the route -----------------------------------------------------------------------------

def test_a_route_declares_its_limit():
    router = Router()
    router.post("/v1/small", echo, max_body=100)
    router.post("/v1/plain", echo)
    small, plain = router.routes()
    assert small.max_body == 100 and plain.max_body is None

    @router.put("/v1/decorated", max_body=7)
    def decorated(app, request):
        return None
    assert router.routes()[-1].max_body == 7


@pytest.mark.parametrize("bad", [0, -1, 1.5, "100", True])
def test_a_limit_must_be_a_positive_whole_number(bad):
    with pytest.raises(ValueError) as caught:
        Route("POST", "/v1/x", echo, max_body=bad)
    assert "max_body of POST /v1/x" in str(caught.value)


def test_dispatch_refuses_a_body_over_the_declared_limit():
    router = Router()
    router.post("/v1/small", echo, auth=False, max_body=100)
    ok = dispatch(None, router, Request.build("POST", "/v1/small", body=b"x" * 100))
    assert ok.status == 200 and ok.json_body() == {"bytes": 100}
    refused = dispatch(None, router, Request.build("POST", "/v1/small", body=b"x" * 101))
    assert refused.status == 413
    error = refused.json_body()["error"]
    assert error["code"] == "body_too_large" and error["limit_bytes"] == 100
    assert "100 bytes" in error["message"]


def test_the_error_names_the_limit_in_words_a_person_reads():
    assert human_size(100) == "100 bytes" and human_size(4096) == "4 KB"
    assert human_size(32 * MB) == "32 MB" and human_size(200 * MB) == "200 MB"
    err = ApiError.too_large(200 * MB)
    assert err.status == 413 and err.code == "body_too_large"
    assert "larger than the 200 MB this endpoint accepts" in err.message
    assert err.to_dict()["error"]["limit_bytes"] == 200 * MB


# -- the app -------------------------------------------------------------------------------

@pytest.fixture
def small(tmp_path):
    """An app whose general limit is 1000 bytes, with routes around it."""
    app = make_app(tmp_path, config={"max_body_bytes": 1000})
    app.router.post("/v1/plain", echo, auth=False)
    app.router.post("/v1/big", echo, auth=False, max_body=5000)
    app.router.post("/v1/tiny", echo, auth=False, max_body=100)
    app.router.post("/v1/lookup-tables", echo, auth=False, max_body=200 * MB)
    app.router.put("/v1/lookup-tables/{name}", echo, auth=False, max_body=200 * MB)
    yield app
    app.close()


def route_of(app, method, path):
    return app.router.match(method, path)[0]


def test_the_limit_of_a_route_is_what_it_declares_else_the_general_one(small):
    assert small.body_limit(None) == 1000
    assert small.body_limit(route_of(small, "POST", "/v1/plain")) == 1000
    assert small.body_limit(route_of(small, "POST", "/v1/big")) == 5000
    assert small.body_limit(route_of(small, "POST", "/v1/tiny")) == 100
    assert small.body_limit(route_of(small, "POST", "/v1/lookup-tables")) == 200 * MB
    assert small.body_limit(route_of(small, "PUT", "/v1/lookup-tables/assets")) == 200 * MB


def test_app_handle_applies_the_limit_of_the_route(small):
    client = Client(small)
    assert client.post("/v1/plain", raw=b"x" * 1000).status == 200
    over = client.post("/v1/plain", raw=b"x" * 1001)
    assert over.status == 413 and error_code(over) == "body_too_large"
    assert "1000 bytes" in error_message(over)

    assert client.post("/v1/big", raw=b"x" * 5000).json_body() == {"bytes": 5000}
    assert "4 KB" in error_message(client.post("/v1/big", raw=b"x" * 5001))
    lower = client.post("/v1/tiny", raw=b"x" * 101)
    assert lower.status == 413 and "100 bytes" in error_message(lower)
    assert lower.json_body()["error"]["limit_bytes"] == 100
    assert client.post("/v1/lookup-tables", raw=b"x" * 50000).json_body() == {"bytes": 50000}
    assert client.post("/v1/nowhere", raw=b"x" * 1001).status == 413    # unknown: general


def respond(app, method, path, body, chunked=False):
    gateway = httpd.Gateway(app)
    if chunked:
        wire = b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n"
        headers = {"Transfer-Encoding": "chunked", "Content-Type": "application/json"}
    else:
        wire = body
        headers = {"Content-Length": str(len(body)), "Content-Type": "application/json"}
    stream = io.BytesIO(wire)
    return gateway.respond(method, path, headers, stream, "198.51.100.9"), stream


def test_the_gateway_reads_up_to_the_limit_of_the_matched_route(small):
    gateway = httpd.Gateway(small)
    assert gateway.body_limit("POST", "/v1/plain") == 1000
    assert gateway.body_limit("POST", "/v1/big") == 5000
    assert gateway.body_limit("POST", "/v1/lookup-tables") == 200 * MB
    assert gateway.body_limit("PUT", "/v1/lookup-tables/assets") == 200 * MB
    assert gateway.body_limit("POST", "/v1/nowhere") == 1000
    assert gateway.body_limit("GET", "/v1/big") == 1000            # 405: no such route

    answer, _ = respond(small, "POST", "/v1/big", b"x" * 3000)
    assert answer.status == 200 and json.loads(answer.data()) == {"bytes": 3000}
    answer, _ = respond(small, "POST", "/v1/lookup-tables", b"x" * 40000)
    assert answer.status == 200 and json.loads(answer.data()) == {"bytes": 40000}
    answer, _ = respond(small, "POST", "/v1/big", b"x" * 3000, chunked=True)
    assert answer.status == 200 and json.loads(answer.data()) == {"bytes": 3000}


def test_the_gateway_refuses_an_over_limit_body_before_reading_it(small):
    answer, stream = respond(small, "POST", "/v1/plain", b"x" * 3000)
    assert answer.status == 413
    error = json.loads(answer.data())["error"]
    assert error["code"] == "body_too_large" and error["limit_bytes"] == 1000
    assert "1000 bytes" in error["message"]
    assert stream.tell() == 0                                       # nothing was read
    assert header(answer, "connection") == "close"

    answer, _ = respond(small, "POST", "/v1/tiny", b"x" * 500)
    assert answer.status == 413 and "100 bytes" in json.loads(answer.data())["error"]["message"]
    answer, _ = respond(small, "POST", "/v1/big", b"x" * 6000, chunked=True)
    assert answer.status == 413 and "4 KB" in json.loads(answer.data())["error"]["message"]
    assert small.metrics.value("trailgrep_http_requests_total", {
        "method": "POST", "route": "unread", "status": "413"}) == 3


def test_the_default_general_limit_is_32_mb_and_lookups_get_200(tmp_path):
    app = make_app(tmp_path, route_modules=("core", "auth", "admin", "lookups"))
    try:
        gateway = httpd.Gateway(app)
        assert gateway.body_limit("PUT", "/v1/lookup-tables/assets") == 200 * MB
        assert gateway.body_limit("POST", "/v1/lookup-tables/assets/rows") == 200 * MB
        assert gateway.body_limit("PATCH", "/v1/lookup-tables/assets") == 32 * MB
        assert gateway.body_limit("POST", "/v1/lookup-tables/assets/rollback") == 32 * MB
        assert gateway.body_limit("POST", "/v1/auth/login") == 32 * MB
        assert gateway.body_limit("POST", "/v1/lookup-tables") == 200 * MB
        refused = gateway.respond("POST", "/v1/auth/login",
                                  {"content-length": str(32 * MB + 1)}, io.BytesIO(b""))
        assert refused.status == 413
        assert "32 MB" in json.loads(refused.data())["error"]["message"]
        too_big = gateway.respond("POST", "/v1/lookup-tables",
                                  {"content-length": str(200 * MB + 1)}, io.BytesIO(b""))
        assert too_big.status == 413
        assert "200 MB" in json.loads(too_big.data())["error"]["message"]
    finally:
        app.close()


def test_the_lookup_upload_routes_declare_the_size_a_table_may_have():
    """The three routes that take a table's content accept `formats.MAX_BYTES`; the other
    lookup routes keep the general limit."""
    from trailgrep.lookups import formats
    assert formats.MAX_BYTES == 200 * MB
    registered = {(route.method, route.pattern): route
                  for route in docgen.load_router().routes()}
    for key in UPLOADS:
        assert key in registered, "%s %s is not a route" % key
        assert registered[key].max_body == formats.MAX_BYTES, key
    others = [key for key, route in registered.items()
              if key[1].startswith("/v1/lookup-tables") and key not in UPLOADS
              and route.max_body is not None]
    assert others == []


def test_the_app_keeps_no_second_list_of_limits():
    from trailgrep.server import app as app_module
    assert not hasattr(app_module, "ROUTE_BODY_LIMITS")
