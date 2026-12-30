"""`trailgrep mcp --http` answers only a request that was sent to the bridge itself.

The bridge adds the API key it was started with to every request that brings no
`Authorization` header. A page in a browser on the same machine can reach its port: by
calling it from another site, or as a page whose own name was pointed at 127.0.0.1 (DNS
rebinding), which then sends that name as `Host` and as `Origin`. So `Host` must name
the bridge, `Origin` must name it too, and the listener starts on a loopback address
unless the operator says otherwise. The listener is started here, on a free port of
127.0.0.1.
"""

import io
import json
import socket
import threading

import pytest

from trailgrep.mcp import stdio

KEY = "tgk_the_operators_own_key"
LISTED = b'{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search_logs"}]}}'
MESSAGE = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8")
JSON = {"content-type": "application/json", "accept": "application/json"}


@pytest.fixture()
def forwarded():
    return []


def make_proxy(forwarded, **options):
    def post(url, body, headers, timeout):
        forwarded.append(dict(headers))
        return 200, {"Content-Type": "application/json"}, LISTED

    return stdio.HttpProxy("https://trailgrep.example.com", KEY, post=post, **options)


@pytest.fixture()
def proxy(forwarded):
    return make_proxy(forwarded, listen_host="127.0.0.1", listen_port=8281)


@pytest.fixture()
def listener(forwarded):
    """The listener of `--http`, serving on a free port of 127.0.0.1: its port."""
    server = stdio.http_listener("127.0.0.1:0", make_proxy(forwarded))
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.daemon = True
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(30)


def ask(port, lines, target="/"):
    """One POST over a real connection, with these header lines: `(status line, body)`."""
    head = ["POST %s HTTP/1.1" % (target,)] + list(lines) + [
        "Content-Type: application/json", "Accept: application/json",
        "Content-Length: %d" % (len(MESSAGE),)]
    with socket.create_connection(("127.0.0.1", port), timeout=30) as conn:
        conn.sendall(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + MESSAGE)
        data = b""
        while True:
            piece = conn.recv(65536)
            if not piece:
                break
            data += piece
    top, _, body = data.partition(b"\r\n\r\n")
    return top.split(b"\r\n", 1)[0].decode("ascii"), body


def test_a_page_whose_name_was_rebound_to_the_bridge_does_not_get_the_operators_key(
        proxy, forwarded):
    """What a browser sends for a same-origin `fetch` of a page from
    `http://attacker.example:8281` once that name resolves to 127.0.0.1."""
    status, _, reply = proxy.respond("POST", dict(
        JSON, host="attacker.example:8281", origin="http://attacker.example:8281"), MESSAGE)
    assert forwarded == [] and status == 403
    assert "TRAILGREP_MCP_ALLOWED_HOSTS" in json.loads(reply)["error"]["message"]


def test_the_listener_itself_refuses_the_rebound_page(listener, forwarded):
    name = "attacker.example:%d" % (listener,)
    status, body = ask(listener, ["Host: " + name, "Origin: http://" + name])
    assert " 403 " in status and forwarded == [], body


def test_a_local_client_is_served_with_the_key_through_the_listener(listener, forwarded):
    for name in ("127.0.0.1", "localhost", "LocalHost"):
        status, body = ask(listener, ["Host: %s:%d" % (name, listener)])
        assert " 200 " in status and body == LISTED, name
    assert [sent.get("authorization") for sent in forwarded] == ["Bearer %s" % (KEY,)] * 3


@pytest.mark.parametrize("lines, target", [
    ([], "/"),                                                      # no Host at all
    (["Host: 127.0.0.1:{port}", "Host: attacker.example:{port}"], "/"),
    (["Host: attacker.example:{port}", "Host: 127.0.0.1:{port}"], "/"),
    (["Host: 127.0.0.1:1"], "/"),                                   # another port
    (["Host: 127.0.0.1"], "/"),                                     # port 80
    (["Host: 127.0.0.1:{port}@attacker.example"], "/"),
    (["Host: 127.0.0.1:{port}"], "http://attacker.example:{port}/"),
    (["Host: 127.0.0.1:{port}"], "https://127.0.0.1:{port}/"),
    (["Host: 127.0.0.1:{port}"], "http://127.0.0.1:{port}@attacker.example/"),
    (["Host: 127.0.0.1:{port}", "Origin: https://attacker.example"], "/"),
    (["Host: 127.0.0.1:{port}", "Origin: http://127.0.0.1:3000"], "/"),
    (["Host: 127.0.0.1:{port}", "Origin: null"], "/"),
    (["Host: 127.0.0.1:{port}", "Origin: http://127.0.0.1:{port}",
      "Origin: https://attacker.example"], "/"),
])
def test_the_listener_refuses_a_request_that_does_not_name_it(listener, forwarded, lines,
                                                              target):
    status, body = ask(listener, [line.format(port=listener) for line in lines],
                       target.format(port=listener))
    assert " 403 " in status and forwarded == [], (status, body)


def test_the_listener_takes_its_own_name_as_an_absolute_target_and_as_origin(listener,
                                                                             forwarded):
    own = "127.0.0.1:%d" % (listener,)
    assert " 200 " in ask(listener, ["Host: " + own], "http://%s/" % (own,))[0]
    assert " 200 " in ask(listener, ["Host: " + own, "Origin: http://localhost:%d"
                                     % (listener,)])[0]
    assert len(forwarded) == 2


def test_the_host_is_checked_before_the_origin_and_before_the_method(proxy, forwarded):
    refused = proxy.respond("GET", dict(JSON, host="attacker.example:8281",
                                        origin="https://attacker.example"), b"")
    assert refused[0] == 403 and "Host" in json.loads(refused[2])["error"]["message"]
    origin = proxy.respond("GET", dict(JSON, host="127.0.0.1:8281",
                                       origin="https://attacker.example"), b"")
    assert origin[0] == 403 and "Origin" in json.loads(origin[2])["error"]["message"]
    assert proxy.respond("GET", dict(JSON, host="127.0.0.1:8281"), b"")[0] == 405
    assert forwarded == []


def test_a_bridge_that_was_not_told_its_port_answers_nobody(forwarded):
    proxy = make_proxy(forwarded)
    assert proxy.names() == []
    assert proxy.respond("POST", dict(JSON, host="127.0.0.1:8281"), MESSAGE)[0] == 403
    assert forwarded == []


def test_the_names_are_the_loopback_ones_the_listen_host_and_the_listed_ones(forwarded):
    proxy = make_proxy(forwarded, listen_host="::1", listen_port=80,
                       allowed_hosts=[" Devbox.Example.com ", "127.0.0.1:9000", ""])
    assert proxy.names() == ["127.0.0.1:80", "localhost:80", "[::1]:80", "[::1]:80",
                             "devbox.example.com:80", "127.0.0.1:9000"]
    for host in ("localhost", "[::1]", "devbox.example.com", "127.0.0.1:9000"):
        assert proxy.respond("POST", dict(JSON, host=host), MESSAGE)[0] == 200, host
    assert proxy.respond("POST", dict(JSON, host="devbox.example.com",
                                      origin="http://devbox.example.com"), MESSAGE)[0] == 200
    assert proxy.respond("POST", dict(JSON, host="devbox.example.com:9000"), MESSAGE)[0] == 403


def test_an_address_other_machines_reach_is_refused_at_start(forwarded):
    assert [stdio._is_loopback(address) for address in (
        "127.0.0.1", "127.8.9.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "192.0.2.10",
        "localhost")] == [True, True, True, True, False, False, False, False]
    with pytest.raises(ValueError) as refused:
        stdio.http_listener("0.0.0.0:0", make_proxy(forwarded))
    text = str(refused.value)
    assert "not a loopback address" in text and "adds the API key" in text
    assert "TRAILGREP_MCP_HTTP_FROM_ANYWHERE=true" in text


def test_the_setting_lets_the_operator_listen_beyond_this_machine(forwarded):
    proxy = make_proxy(forwarded, allowed_hosts=["devbox.example.com"])
    server = stdio.http_listener("0.0.0.0:0", proxy, from_anywhere=True)
    try:
        port = server.server_address[1]
        assert proxy.names() == ["127.0.0.1:%d" % port, "localhost:%d" % port,
                                 "[::1]:%d" % port, "0.0.0.0:%d" % port,
                                 "devbox.example.com:%d" % port]
    finally:
        server.server_close()


@pytest.mark.parametrize("listen", ["localhost", "127.0.0.1:port", "127.0.0.1:99999", "[::1]"])
def test_an_address_that_is_not_host_and_port_is_a_usage_error(listen):
    err = io.StringIO()
    assert stdio.main(["--http", listen, "--api-key", KEY], stderr=err, environ={}) == 2
    assert err.getvalue().startswith("trailgrep mcp: --http takes HOST:PORT")


def test_the_command_refuses_to_listen_beyond_this_machine_and_says_why():
    err = io.StringIO()
    assert stdio.main(["--http", "0.0.0.0:0", "--api-key", KEY], stderr=err, environ={}) == 2
    assert "trailgrep mcp: --http 0.0.0.0:0 is not a loopback address" in err.getvalue()
    assert KEY not in err.getvalue()


def test_the_command_serves_on_a_port_of_this_machine_with_the_names_of_its_setting(
        monkeypatch, forwarded):
    """`trailgrep mcp --http 127.0.0.1:0` as the command runs it, until it is stopped."""
    made, ready = [], threading.Event()
    real = stdio.http_listener

    def recording(*args, **kwargs):
        made.append(real(*args, **kwargs))
        ready.set()
        return made[0]

    def post(url, body, headers, timeout):
        forwarded.append(dict(headers))
        return 200, {}, LISTED

    monkeypatch.setattr(stdio, "http_listener", recording)
    status = []
    thread = threading.Thread(target=lambda: status.append(stdio.main(
        ["--http", "127.0.0.1:0", "--api-key", KEY], stderr=io.StringIO(), post=post,
        environ={"TRAILGREP_MCP_ALLOWED_HOSTS": "devbox.example.com, other.example.com:1"})))
    thread.daemon = True
    thread.start()
    assert ready.wait(30), "the listener did not start"
    try:
        port = made[0].server_address[1]
        assert " 200 " in ask(port, ["Host: devbox.example.com:%d" % (port,)])[0]
        assert " 200 " in ask(port, ["Host: other.example.com:1"])[0]
        assert " 403 " in ask(port, ["Host: attacker.example:%d" % (port,)])[0]
    finally:
        made[0].shutdown()
        thread.join(30)
    assert status == [0] and len(forwarded) == 2
    assert forwarded[0]["authorization"] == "Bearer %s" % (KEY,)
