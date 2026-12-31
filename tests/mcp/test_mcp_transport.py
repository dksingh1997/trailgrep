"""The two transports without sockets: streamable HTTP through the route module and the
router, and stdio through in-memory streams, including stdio bridged onto the HTTP route."""

import io
import json
import threading

import pytest

from trailgrep.api import Router
from trailgrep.api.routes import mcp as mcp_routes
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.mcp import http as mcp_http
from trailgrep.mcp import jsonrpc, stdio
from trailgrep.mcp.server import META_VERSION, PROTOCOL_VERSION, McpServer
from trailgrep.mcp.testing import agent_request, make_app, modern_meta

JSON = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}


@pytest.fixture()
def app():
    return make_app()


@pytest.fixture()
def router():
    router = Router()
    mcp_routes.register(router)
    return router


def message(method, params=None, request_id=1, modern=True):
    body = dict(params or {})
    if modern:
        body["_meta"] = modern_meta()
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": body}


def headers_for(body, **extra):
    headers = dict(JSON)
    if META_VERSION in body.get("params", {}).get("_meta", {}):
        headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        headers["Mcp-Method"] = body["method"]
        source = mcp_http.NAME_SOURCES.get(body["method"])
        if source:
            headers["Mcp-Name"] = mcp_http.encode_header_value(body["params"][source])
    headers.update(extra)
    return {name: value for name, value in headers.items() if value is not None}


def post(app, router, body, caller=None, **extra):
    caller = caller or agent_request(app)
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    headers = headers_for(body, **extra) if isinstance(body, dict) else dict(JSON, **extra)
    return call(app, router, "POST", "/mcp", headers=headers, body=raw,
                principal=caller.principal, access=caller.access)


# -- streamable HTTP ---------------------------------------------------------------------


def test_http_request_and_tool_call(app, router):
    caller = agent_request(app)
    listed = post(app, router, message("tools/list"), caller)
    assert listed.status == 200
    assert listed.content_type == "application/json"
    result = listed.json_body()["result"]
    assert result["resultType"] == "complete" and len(result["tools"]) >= 10
    called = post(app, router, message("tools/call", {
        "name": "count_by", "arguments": {"field": "ecs.user.name"}}), caller)
    assert called.status == 200
    payload = called.json_body()["result"]["structuredContent"]
    assert payload["values"][0] == ["alice", 21]
    assert app.queries and all(entry["source"] == "mcp" for entry in app.queries)
    audit = [entry for entry in app.audit_log if entry["action"] == "mcp.tool.count_by"]
    assert audit and audit[-1]["detail"]["source"] == "mcp"


def test_http_legacy_handshake(app, router):
    caller = agent_request(app)
    started = post(app, router, message("initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "old-client", "version": "1"}}, modern=False), caller)
    assert started.status == 200
    assert started.json_body()["result"]["protocolVersion"] == "2025-06-18"
    assert "Mcp-Session-Id" not in dict(started.headers), "there are no sessions"
    done = post(app, router, {"jsonrpc": "2.0", "method": "notifications/initialized"}, caller)
    assert done.status == 202 and done.data() in (b"", None)
    listed = post(app, router, message("tools/list", modern=False), caller,
                  **{"MCP-Protocol-Version": "2025-06-18", "Mcp-Session-Id": "ignored"})
    assert listed.status == 200 and "resultType" not in listed.json_body()["result"]
    assert post(app, router, message("ping", modern=False), caller).json_body()["result"] == {}
    unknown = post(app, router, message("tools/list", modern=False), caller,
                   **{"MCP-Protocol-Version": "1999-01-01"})
    assert unknown.status == 400
    assert unknown.json_body()["error"]["code"] == jsonrpc.UNSUPPORTED_VERSION


def test_http_header_checks(app, router):
    caller = agent_request(app)
    body = message("tools/call", {"name": "list_indexes", "arguments": {}})
    for change, expect in [
            ({"MCP-Protocol-Version": None}, "MCP-Protocol-Version header is required"),
            ({"MCP-Protocol-Version": "2025-06-18"}, "does not match body value"),
            ({"Mcp-Method": None}, "Mcp-Method header is required"),
            ({"Mcp-Method": "tools/list"}, "does not match body value"),
            ({"Mcp-Name": None}, "Mcp-Name header is required"),
            ({"Mcp-Name": "run_query"}, "does not match body value"),
            ({"Mcp-Name": "=?base64?!!!?="}, "not valid Base64")]:
        reply = post(app, router, body, caller, **change)
        assert reply.status == 400, change
        error = reply.json_body()["error"]
        assert error["code"] == jsonrpc.HEADER_MISMATCH and expect in error["message"], change
        assert reply.json_body()["id"] == 1
    encoded = post(app, router, body, caller,
                   **{"Mcp-Name": "=?base64?bGlzdF9pbmRleGVz?="})
    assert encoded.status == 200 and encoded.json_body()["result"]["isError"] is False
    assert not [entry for entry in app.audit_log
                if entry["action"] == "mcp.tool.list_indexes"][1:], "refused calls did not run"


def test_header_value_encoding_round_trip():
    for value in ("run_query", "trailgrep://skills/triage-alert", "caf\u00e9", " padded ",
                  "=?base64?abc?=", "two words"):
        sent = mcp_http.encode_header_value(value)
        assert all(0x20 <= ord(char) <= 0x7E for char in sent)
        assert mcp_http.decode_header_value(sent) == value
    assert mcp_http.encode_header_value("run_query") == "run_query"
    assert mcp_http.encode_header_value("caf\u00e9").startswith("=?base64?")


def test_http_status_codes(app, router):
    caller = agent_request(app)
    assert post(app, router, b"{not json", caller).status == 400
    assert post(app, router, b"{not json", caller).json_body()["error"]["code"] \
        == jsonrpc.PARSE_ERROR
    batch = post(app, router, json.dumps([message("ping")]).encode(), caller)
    assert batch.status == 400 and batch.json_body()["error"]["code"] == jsonrpc.INVALID_REQUEST
    missing = post(app, router, message("no/such"), caller)
    assert missing.status == 404 and missing.json_body()["error"]["code"] \
        == jsonrpc.METHOD_NOT_FOUND
    unknown_tool = post(app, router, message("tools/call", {"name": "nope"}), caller)
    assert unknown_tool.status == 400
    assert unknown_tool.json_body()["error"]["code"] == jsonrpc.INVALID_PARAMS
    wrong = message("tools/list")
    wrong["params"]["_meta"][META_VERSION] = "2030-01-01"
    version = post(app, router, wrong, caller, **{"MCP-Protocol-Version": "2030-01-01"})
    assert version.status == 400
    assert version.json_body()["error"]["code"] == jsonrpc.UNSUPPORTED_VERSION
    assert PROTOCOL_VERSION in version.json_body()["error"]["data"]["supported"]
    tool_error = post(app, router, message("tools/call", {
        "name": "run_query", "arguments": {"query": "a=("}}), caller)
    assert tool_error.status == 200 and tool_error.json_body()["result"]["isError"] is True
    plain = post(app, router, message("tools/list"), caller, **{"Content-Type": "text/plain"})
    assert plain.status == 415
    html = post(app, router, message("tools/list"), caller, **{"Accept": "text/html"})
    assert html.status == 406


def test_http_get_and_delete_are_not_allowed(app, router):
    caller = agent_request(app)
    for method in ("GET", "DELETE"):
        reply = call(app, router, method, "/mcp", principal=caller.principal,
                     access=caller.access)
        assert reply.status == 405 and ("Allow", "POST") in list(reply.headers)


def test_http_origin_is_checked(app, router):
    caller = agent_request(app)
    body = message("tools/list")
    evil = post(app, router, body, caller, Origin="https://evil.example.com",
                Host="trailgrep.example.com")
    assert evil.status == 403 and "Origin" in evil.json_body()["error"]["message"]
    assert post(app, router, body, caller, Origin="null").status == 403
    same = post(app, router, body, caller, Origin="https://trailgrep.example.com",
                Host="trailgrep.example.com")
    assert same.status == 200
    assert post(app, router, body, caller).status == 200, "no Origin: not a browser"


def test_http_refuses_sessions_and_roles_without_agents_use(app, router):
    user = app.auth.create_user("dana", password="correct horse battery", roles=["admin"],
                                type="human")
    session = Principal("user", user_id=user.id, username="dana")
    body = message("tools/list")
    reply = call(app, router, "POST", "/mcp", headers=headers_for(body),
                 body=json.dumps(body).encode(), principal=session)
    assert reply.status == 403 and "API key" in reply.json_body()["error"]["message"]
    reader = agent_request(app, role={"name": "no-agents", "permissions": ["query:run"],
                                      "indexes": ["*"]}, username="plain-bot")
    refused = post(app, router, body, reader)
    assert refused.status == 403
    assert "agents:use" in refused.json_body()["error"]["message"]
    unauthenticated = Router()
    mcp_routes.register(unauthenticated)
    from trailgrep.api import Request, dispatch
    anonymous = dispatch(app, unauthenticated, Request.build(
        "POST", "/mcp", headers=headers_for(body), body=json.dumps(body).encode()))
    assert anonymous.status == 401


def test_route_sets_the_request_source(app, router):
    seen = []
    server = McpServer(app)
    original = server.handle

    def spy(message_, request, connection=None):
        seen.append((request.source, connection))
        return original(message_, request, connection)

    server.handle = spy
    app.services["mcp"] = server
    caller = agent_request(app)
    assert post(app, router, message("ping"), caller).status == 200
    assert seen == [("mcp", "http:%s" % caller.principal.id)]


# -- stdio -------------------------------------------------------------------------------


def run_stdio(handler, lines, workers=0):
    reader = io.StringIO("".join(line + "\n" for line in lines))
    writer = io.StringIO()
    stdio.StdioServer(handler, reader, writer, workers=workers).run()
    out = writer.getvalue()
    assert out == "" or out.endswith("\n")
    return [json.loads(line) for line in out.splitlines()]


def in_process(app):
    server = McpServer(app)
    return stdio.InProcess(server, lambda: agent_request_once(app))


_CALLERS = {}


def agent_request_once(app):
    if id(app) not in _CALLERS:
        _CALLERS[id(app)] = agent_request(app, username="stdio-bot")
    return _CALLERS[id(app)]


def test_stdio_framing_one_json_object_per_line(app):
    handler = in_process(app).handle
    replies = run_stdio(handler, [
        json.dumps(message("server/discover", request_id="a")),
        "",
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps(message("tools/call", {"name": "run_query", "arguments": {
            "query": "eventName=ConsoleLogin | head 3"}}, request_id=2)),
        "{broken",
        json.dumps(message("ping", request_id=3)),
    ])
    assert [reply.get("id") for reply in replies] == ["a", 2, None, 3]
    assert replies[0]["result"]["supportedVersions"][0] == PROTOCOL_VERSION
    assert replies[1]["result"]["isError"] is False
    assert replies[2]["error"]["code"] == jsonrpc.PARSE_ERROR
    assert replies[3]["result"]["resultType"] == "complete"
    text = replies[1]["result"]["content"][0]["text"]
    assert "\n" not in json.dumps(replies[1]), "a reply never spans lines"
    assert json.loads(text)["rows_total"] == 3


def test_stdio_survives_a_handler_fault():
    def handler(line):
        if "boom" in line:
            raise RuntimeError("secret detail")
        return jsonrpc.result(json.loads(line)["id"], {})

    logged = []
    reader = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"boom"}\n'
                         '{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
    writer = io.StringIO()
    stdio.StdioServer(handler, reader, writer, workers=0, log=logged.append).run()
    replies = [json.loads(line) for line in writer.getvalue().splitlines()]
    assert replies[0]["error"]["code"] == jsonrpc.INTERNAL_ERROR
    assert "secret detail" not in json.dumps(replies[0]) and "secret detail" in logged[0]
    assert replies[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_stdio_drops_the_reply_of_a_cancelled_request():
    started = threading.Event()
    release = threading.Event()

    def handler(line):
        body = json.loads(line)
        if body.get("method") == "slow":
            started.set()
            assert release.wait(5)
            return jsonrpc.result(body["id"], {"late": True})
        if body.get("method") == "notifications/cancelled":
            release.set()
            return None
        return jsonrpc.result(body["id"], {})

    class Reader(object):
        """Feeds the cancellation only after the slow request is running."""

        def __iter__(self):
            yield '{"jsonrpc":"2.0","id":7,"method":"slow"}\n'
            assert started.wait(5)
            yield ('{"jsonrpc":"2.0","method":"notifications/cancelled",'
                   '"params":{"requestId":7,"reason":"user"}}\n')
            yield '{"jsonrpc":"2.0","id":8,"method":"ping"}\n'

    writer = io.StringIO()
    stdio.StdioServer(handler, Reader(), writer, workers=2).run()
    replies = [json.loads(line) for line in writer.getvalue().splitlines()]
    assert [reply["id"] for reply in replies] == [8], "the cancelled request got no reply"


def test_stdio_bridge_reaches_the_http_route(app, router):
    """`trailgrep mcp` end to end: stdio lines become HTTP posts to /mcp with the right
    headers, and the route answers them."""
    caller = agent_request(app, username="bridge-bot")
    posts = []

    def fake_post(url, body, headers, timeout):
        posts.append((url, json.loads(body)["method"], dict(headers)))
        assert headers["Authorization"] == "Bearer tgk_test_key"
        reply = call(app, router, "POST", "/mcp", headers=headers, body=body,
                     principal=caller.principal, access=caller.access)
        return reply.status, dict(reply.headers), reply.data() or b""

    out = io.StringIO()
    lines = [
        json.dumps(message("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                          "clientInfo": {"name": "c", "version": "1"}},
                           modern=False)),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps(message("tools/list", request_id=2, modern=False)),
        json.dumps(message("tools/call", {"name": "list_indexes", "arguments": {}},
                           request_id=3)),
        json.dumps(message("resources/read", {"uri": "trailgrep://docs/language"}, request_id=4)),
    ]
    status = stdio.main(["--api-url", "https://trailgrep.example.com/", "--api-key",
                         "tgk_test_key"], stdin=io.StringIO("\n".join(lines) + "\n"),
                        stdout=out, stderr=io.StringIO(), environ={}, post=fake_post)
    assert status == 0
    replies = sorted((json.loads(line) for line in out.getvalue().splitlines()),
                     key=lambda reply: reply["id"])
    assert [reply["id"] for reply in replies] == [1, 2, 3, 4]
    assert all("error" not in reply for reply in replies), replies
    assert replies[0]["result"]["protocolVersion"] == "2025-11-25"
    assert [item["index"] for item in replies[2]["result"]["structuredContent"]["indexes"]] \
        == ["cloudtrail", "hr", "okta"]
    assert replies[3]["result"]["contents"][0]["text"].startswith("TRAILGREP QUERY LANGUAGE")
    assert {url for url, _, _ in posts} == {"https://trailgrep.example.com/mcp"}
    # Keyed by what each post carried, not by its place: the requests after the
    # handshake run on threads and reach the server in any order.
    by_method = {method: headers for _, method, headers in posts}
    assert sorted(method for _, method, _ in posts) == sorted(
        json.loads(line)["method"] for line in lines)
    assert "MCP-Protocol-Version" not in by_method["initialize"]
    assert by_method["tools/list"]["MCP-Protocol-Version"] == "2025-11-25"
    assert by_method["tools/call"]["Mcp-Name"] == "list_indexes"
    assert by_method["resources/read"]["Mcp-Name"] == "trailgrep://docs/language"


def old_style(method, request_id, params=None):
    """A request of a revision that starts with `initialize`: no version in `_meta`."""
    return json.dumps(message(method, params, request_id=request_id, modern=False))


HANDSHAKE = old_style("initialize", 1, {"protocolVersion": "2025-11-25", "capabilities": {},
                                        "clientInfo": {"name": "c", "version": "1"}})


@pytest.mark.parametrize("workers", [1, 2, 4, 16])
def test_the_handshake_is_answered_before_the_next_line_is_read(workers):
    """A client may write its first lines in one go. The requests after `initialize`
    run on threads; the handshake itself does not, or they could overtake it."""
    done = threading.Event()
    early = []

    def handler(line):
        body = json.loads(line)
        if body["method"] == "initialize":
            assert not done.wait(0.2), "nothing else may run meanwhile"
            done.set()
        elif not done.is_set():
            early.append(body["method"])
        return jsonrpc.result(body["id"], {})

    lines = [HANDSHAKE] + [old_style("tools/list", number) for number in range(2, 12)]
    replies = run_stdio(handler, lines, workers=workers)
    assert early == [], "requests ran before the handshake was answered: %r" % (early,)
    assert replies[0]["id"] == 1, "and its reply is the first one written"
    assert sorted(reply["id"] for reply in replies) == list(range(1, 12))


@pytest.mark.parametrize("round_number", range(5))
def test_every_request_after_a_slow_handshake_carries_the_agreed_revision(round_number):
    """The bridge learns the revision from the reply to `initialize` and sends it as a
    header from then on. With the handshake on a thread like any request, the requests
    written together with it went out without the header."""
    posts = []
    lock = threading.Lock()

    def post(url, body, headers, timeout):
        body = json.loads(body)
        if body["method"] == "initialize":
            threading.Event().wait(0.05)          # a server that takes its time
            result = {"protocolVersion": "2025-06-18", "capabilities": {},
                      "serverInfo": {"name": "s", "version": "1"}}
        else:
            result = {}
        with lock:
            posts.append((body["method"], dict(headers)))
        if "id" not in body:
            return 202, {}, b""
        return 200, {}, json.dumps(jsonrpc.result(body["id"], result)).encode("utf-8")

    lines = [HANDSHAKE, json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})]
    lines += [old_style("tools/list", number) for number in range(2, 10)]
    out = io.StringIO()
    status = stdio.main(["--api-url", "http://127.0.0.1:8280", "--api-key", "k"],
                        stdin=io.StringIO("\n".join(lines) + "\n"), stdout=out,
                        stderr=io.StringIO(), environ={}, post=post)
    assert status == 0
    assert len(posts) == len(lines)
    assert posts[0][0] == "initialize" and "MCP-Protocol-Version" not in posts[0][1]
    for method, headers in posts[1:]:
        assert headers.get("MCP-Protocol-Version") == "2025-06-18", method
    assert sorted(json.loads(line)["id"] for line in out.getvalue().splitlines()) \
        == list(range(1, 10))


def test_a_failed_handshake_does_not_stop_the_lines_after_it():
    def handler(line):
        body = json.loads(line)
        if body["method"] == "initialize":
            raise RuntimeError("no server")
        return jsonrpc.result(body["id"], {})

    replies = run_stdio(handler, [HANDSHAKE, old_style("ping", 2)], workers=4)
    assert replies[0]["id"] == 1 and replies[0]["error"]["code"] == jsonrpc.INTERNAL_ERROR
    assert replies[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_a_second_handshake_later_is_in_order_too():
    """A client that starts over (a new `initialize` on the same pipe) changes what the
    later requests carry, and only the later ones."""
    seen = []
    lock = threading.Lock()

    def handler(line):
        body = json.loads(line)
        with lock:
            seen.append(body["id"])
        return jsonrpc.result(body["id"], {})

    again = json.loads(HANDSHAKE)
    again["id"] = 50
    lines = [HANDSHAKE] + [old_style("ping", number) for number in range(2, 6)]
    lines += [json.dumps(again)] + [old_style("ping", number) for number in range(51, 55)]
    replies = run_stdio(handler, lines, workers=4)
    assert sorted(reply["id"] for reply in replies) == sorted(
        [1, 2, 3, 4, 5, 50, 51, 52, 53, 54])
    assert seen[0] == 1
    assert set(seen[seen.index(50) + 1:]) <= {2, 3, 4, 5, 51, 52, 53, 54}
    assert all(number in seen[seen.index(50):] for number in (51, 52, 53, 54))


def test_bridge_turns_http_failures_into_json_rpc_errors():
    def answer(status, body):
        return lambda url, data, headers, timeout: (status, {}, body)

    line = json.dumps(message("tools/list", request_id=5))
    unauth = stdio.HttpBridge("http://127.0.0.1:8280", "bad", post=answer(
        401, b'{"error":{"code":"unauthenticated","message":"The API key is not valid."}}'))
    reply = unauth.handle(line)
    assert reply["id"] == 5 and reply["error"]["code"] == 401
    assert "TRAILGREP_API_KEY" in reply["error"]["message"]
    page = stdio.HttpBridge("http://127.0.0.1:8280", "k", post=answer(502, b"<html>bad</html>"))
    assert page.handle(line)["error"]["code"] == jsonrpc.INTERNAL_ERROR

    def down(url, data, headers, timeout):
        raise OSError("connection refused")

    unreachable = stdio.HttpBridge("http://127.0.0.1:8280", "k", post=down).handle(line)
    assert "Could not reach the Trailgrep server" in unreachable["error"]["message"]
    assert stdio.HttpBridge("http://127.0.0.1:8280", "k", post=down).handle(
        '{"jsonrpc":"2.0","method":"notifications/initialized"}') is None
    assert stdio.HttpBridge("http://127.0.0.1:8280", "k", post=down).handle(
        "{nope")["error"]["code"] == jsonrpc.PARSE_ERROR


def test_main_needs_a_key_and_a_valid_url():
    err = io.StringIO()
    assert stdio.main([], stdin=io.StringIO(""), stdout=io.StringIO(), stderr=err,
                      environ={}) == 2
    assert "TRAILGREP_API_KEY" in err.getvalue()
    err = io.StringIO()
    assert stdio.main(["--api-url", "ftp://x", "--api-key", "k"], stdin=io.StringIO(""),
                      stdout=io.StringIO(), stderr=err, environ={}) == 2
    assert "http://" in err.getvalue()
    out = io.StringIO()
    assert stdio.main([], stdin=io.StringIO(""), stdout=out, stderr=io.StringIO(),
                      environ={"TRAILGREP_API_KEY": "k", "TRAILGREP_API_URL": "http://127.0.0.1:1"},
                      post=lambda *args: (200, {}, b"")) == 0
    assert out.getvalue() == "", "nothing but protocol messages goes to stdout"


def test_http_proxy_forwards_and_guards(app, router):
    caller = agent_request(app, username="proxy-bot")
    seen = []

    def fake_post(url, body, headers, timeout):
        seen.append(dict(headers))
        title = {name.title(): value for name, value in headers.items()}
        reply = call(app, router, "POST", "/mcp", headers=title, body=body,
                     principal=caller.principal, access=caller.access)
        return reply.status, dict(reply.headers), reply.data() or b""

    proxy = stdio.HttpProxy("http://127.0.0.1:8280", "tgk_default", post=fake_post,
                            listen_port=8281)
    body = message("tools/list")
    headers = {name.lower(): value for name, value in headers_for(body).items()}
    headers["host"] = "127.0.0.1:8281"
    status, out_headers, reply = proxy.respond("POST", dict(headers, cookie="x=1"),
                                               json.dumps(body).encode())
    assert status == 200 and json.loads(reply)["result"]["tools"]
    assert seen[-1]["authorization"] == "Bearer tgk_default" and "cookie" not in seen[-1]
    proxy.respond("POST", dict(headers, authorization="Bearer tgk_own"),
                  json.dumps(body).encode())
    assert seen[-1]["authorization"] == "Bearer tgk_own"
    assert proxy.respond("GET", headers, b"")[0] == 405
    assert proxy.respond("POST", dict(headers, origin="https://evil.example.com",
                                      host="127.0.0.1:8281"), b"{}")[0] == 403

    def down(*args):
        raise OSError("refused")

    assert stdio.HttpProxy("http://127.0.0.1:8280", post=down, listen_port=8281).respond(
        "POST", headers, b"{}")[0] == 502
