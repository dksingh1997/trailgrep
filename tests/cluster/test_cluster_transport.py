"""Node TLS policy, actual handshakes, and rejection of insecure reader addresses."""

import contextlib
import http.client
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from trailgrep import measurements
from trailgrep.cluster import remotefan, telemetry, transport, wire
from trailgrep.cluster.searchnode import SearchNode, make_server
from trailgrep.engine import open_engine


@pytest.mark.parametrize("enabled", ["1", "yes", "on", "true"])
def test_strict_planner_rejects_plaintext_and_credentials(monkeypatch, enabled):
    monkeypatch.setenv(transport.REQUIRE, enabled)
    assert remotefan.parse_nodes("https://one") == ["https://one"]
    for url in ["http://one", "https://one http://two", "https://user:secret@one",
                "https://one?token=secret", "https://one#secret"]:
        with pytest.raises(ValueError) as error:
            remotefan.parse_nodes(url)
        assert "secret" not in str(error.value)
    monkeypatch.setenv(transport.REQUIRE, "sometimes")
    with pytest.raises(ValueError, match=transport.REQUIRE):
        remotefan.parse_nodes("https://one")


@pytest.mark.parametrize("key", [transport.REQUIRE, transport.CERT, transport.KEY])
def test_incomplete_configuration_fails_before_bind(monkeypatch, key):
    monkeypatch.setenv(key, "1")
    with pytest.raises(ValueError, match=transport.CERT):
        transport.NodeServer(("127.0.0.1", 0), object)


@pytest.mark.skipif(not shutil.which("openssl"), reason="requires openssl")
def test_node_ports_with_a_private_ca(tmp_path, monkeypatch):
    cert, key, settings = (tmp_path / name for name in ("temp.crt", "temp-private", "tls.cnf"))
    settings.write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
                        "[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-config",
                    str(settings)], check=True, capture_output=True, timeout=30)
    monkeypatch.setenv(transport.CERT, str(cert))
    monkeypatch.setenv(transport.KEY, str(key))
    monkeypatch.setenv(transport.REQUIRE, "1")
    monkeypatch.setenv(telemetry.TOKEN, "local-token-for-tests")
    trust = ssl.create_default_context(cafile=str(cert))

    def failures():
        return next(rows[()] for name, _, rows in measurements.snapshot("reader")
                    if name == "node_tls_handshake_failures_total")

    before = failures()
    with contextlib.ExitStack() as stack:
        engine = open_engine("chunk", str(tmp_path / "data"), scan_workers=0, search_nodes=())
        stack.callback(engine.close)
        node = SearchNode(engine, b"key-only-for-this-test", workers=0)
        stack.callback(node.close)
        try:
            reader = stack.enter_context(make_server(node, "127.0.0.1", 0))
        except PermissionError:
            pytest.skip("requires a loopback socket")
        thread = threading.Thread(target=reader.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        stack.callback(thread.join, 2)
        stack.callback(reader.shutdown)
        with socket.socket() as pick:
            pick.bind(("127.0.0.1", 0))
            monkeypatch.setenv(telemetry.LISTEN, "127.0.0.1:%d" % pick.getsockname()[1])
        metrics = telemetry.NodeMetrics("writer", lambda: {}, lambda: True)
        writer = stack.enter_context(metrics.serve())
        for server in (reader, writer):
            assert server.scheme == "https"
            host, port = server.server_address
            # A client that withholds the TLS handshake must not block accept().
            with socket.create_connection((host, port), timeout=2):
                for auth, status in [("", 401), ("Bearer local-token-for-tests", 200)]:
                    conn = http.client.HTTPSConnection(host, port, context=trust, timeout=2)
                    with contextlib.closing(conn):
                        conn.request("GET", "/metrics", headers={"Authorization": auth})
                        response = conn.getresponse()
                        assert response.status == status
                        assert (b"trailgrep_node_ready" in response.read()) == (status == 200)
            with contextlib.closing(http.client.HTTPSConnection(host, port, timeout=2)) as conn:
                with pytest.raises(ssl.SSLCertVerificationError):
                    conn.request("GET", "/healthz")
        # A listener at its connection cap has two slots for short TLS refusals.
        # Hold both to prove that exhaustion closes further connections promptly.
        with monkeypatch.context() as patch:
            patch.setattr(writer, "_max_connections", 0)
            with writer._tls_refusals, writer._tls_refusals:
                with contextlib.closing(http.client.HTTPSConnection(
                        *writer.server_address, timeout=2, context=trust)) as refused:
                    with pytest.raises((ConnectionError, ssl.SSLError)):
                        refused.request("GET", "/healthz")
            with contextlib.closing(http.client.HTTPSConnection(
                    *writer.server_address, timeout=2, context=trust)) as retry:
                retry.request("GET", "/healthz")
                response = retry.getresponse()
                assert response.status == 503 and response.getheader("Retry-After") == "1"
                response.read()

        # Repeat signed work on the trusted TLS listener with the real client.
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        monkeypatch.setattr(node, "encoded_answer", lambda *_: wire.dumps({"results": [1]}))
        fan = remotefan.RemoteFan(["https://127.0.0.1:%s" % reader.server_port], node.key)
        stack.callback(fan.close)
        target = fan.nodes()[0]
        for _ in range(2):
            assert fan._ask(target, "POST", "/v1/scan", {}, 3, remotefan._Call()) == [1]
        assert len(fan._idle) == 1
        fan.close()
        assert not fan._idle

        # Exercise the actual wrapped socket and handler cancellation path.
        import time
        from trailgrep import searchguard
        from trailgrep.cluster import signing
        entered, stopped = threading.Event(), threading.Event()
        def slow(*args):
            entered.set()
            try:
                while True:
                    time.sleep(0.01)
                    searchguard.check()
            finally:
                stopped.set()
        monkeypatch.setattr(node, "encoded_answer", slow)
        client = http.client.HTTPSConnection("127.0.0.1", reader.server_port,
                                             timeout=3, context=trust)
        client.request("POST", "/v1/scan", body=b"{}",
                       headers=dict(signing.sign(node.key, "POST", "/v1/scan", b"{}", budget="4000")))
        assert entered.wait(2)
        client.close()
        assert stopped.wait(2)
        until = time.monotonic() + 1
        while not node.stats()["hung_up"] and time.monotonic() < until:
            time.sleep(0.01)
        assert node.stats()["hung_up"] == 1
    assert failures() >= before + 2


@pytest.mark.parametrize("when", ["before", "during", "after"])
def test_interrupted_thread_start_returns_exactly_one_slot(monkeypatch, when):
    """Model SIGTERM on either side of a handler taking ownership of the slot."""
    from http.server import ThreadingHTTPServer

    entered, finish = threading.Event(), threading.Event()
    received, refused, errors, workers = [], [], [], []

    def handle(server, request, address):
        received.append(request)
        entered.set()
        assert finish.wait(5)

    def launch(server, request, address):
        def run():
            try:
                server.process_request_thread(request, address)
            except BaseException as exc:
                errors.append(exc)

        if when != "before":
            workers.append(threading.Thread(target=run))
            workers[-1].start()
            assert entered.wait(5)
            if when == "after":
                workers[-1].join(5)
        raise KeyboardInterrupt

    monkeypatch.setattr(ThreadingHTTPServer, "__init__", lambda *args: None)
    monkeypatch.setattr(ThreadingHTTPServer, "process_request", launch)
    monkeypatch.setattr(ThreadingHTTPServer, "process_request_thread", handle)
    server = transport.NodeServer(("127.0.0.1", 0), object, max_connections=1)
    monkeypatch.setattr(server, "shutdown_request", refused.append)
    if when == "after":
        finish.set()
    with socket.socket() as first, socket.socket() as second:
        try:
            with pytest.raises(KeyboardInterrupt):
                server.process_request(first, ())
            if when == "during":
                server.process_request(second, ())
                assert refused == [second]
            if when == "before":
                server.process_request_thread(first, ())
                assert not received
        finally:
            finish.set()
            for worker in workers:
                worker.join(5)
        assert not errors and not server._claimed
        monkeypatch.setattr(ThreadingHTTPServer, "process_request",
                            lambda s, r, a: s.process_request_thread(r, a))
        server.process_request(second, ())
        assert received[-1] is second and not server._claimed


def test_connection_cap_returns_retryable_response():
    server = object.__new__(transport.NodeServer)
    server._tls = None
    a, b = socket.socketpair()
    with a, b:
        server.refuse(a)
        reply = b.recv(1000)
        assert b"503 Service Unavailable" in reply and b"Retry-After: 1" in reply
