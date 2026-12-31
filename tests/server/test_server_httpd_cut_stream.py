"""A streamed download that fails part way never looks whole to the caller.

An export sends its headers before the first row, so a page that cannot be read later
can only be reported by the way the transfer ends. Over real sockets on 127.0.0.1:

- HTTP/1.1: the body is chunked and lacks its last chunk;
- HTTP/1.0: the body ends where the connection ends, so the connection is reset. An
  orderly close would read as the whole file, also to a proxy that speaks HTTP/1.0 to
  the server and then finishes its own response properly.
"""

import http.client
import socket
import threading

import pytest
from server_testlib import make_app

from trailgrep.api import Response
from trailgrep.server import httpd

ROWS = b"a,b\n" + b"1,2\n" * 4000


@pytest.fixture
def served(tmp_path):
    """(port, log lines) of a server with one download that fails after its first
    piece and one that is whole."""
    logs = []
    app = make_app(tmp_path, logs)

    def broken():
        yield ROWS
        raise RuntimeError("the next page could not be read")

    app.router.get("/v1/broken.csv",
                   lambda app, request: Response.stream(broken(), "text/csv"), auth=False)
    app.router.get("/v1/whole.csv",
                   lambda app, request: Response.stream(iter([ROWS, ROWS]), "text/csv"),
                   auth=False)
    server = httpd.make_server(app, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.daemon = True
    thread.start()
    try:
        yield server.server_address[1], logs
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
        app.close()


def talk(port, request):
    """Send raw bytes and read to the end: (what came back, the error that ended it)."""
    received, ended = b"", None
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(request)
        try:
            while True:
                piece = sock.recv(65536)
                if not piece:
                    break
                received += piece
        except OSError as error:
            ended = error
    return received, ended


def test_a_failed_download_is_an_incomplete_transfer_on_http_11(served):
    port, logs = served
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("GET", "/v1/whole.csv")
        whole = connection.getresponse()
        assert whole.status == 200 and whole.read() == ROWS + ROWS
        connection.request("GET", "/v1/broken.csv")
        broken = connection.getresponse()
        assert broken.status == 200 and broken.getheader("Transfer-Encoding") == "chunked"
        with pytest.raises(http.client.IncompleteRead):
            broken.read()
    finally:
        connection.close()
    assert any("failed while sending" in line and "could not be read" in line for line in logs)


def test_a_failed_download_resets_the_connection_on_http_10(served):
    port, logs = served
    received, ended = talk(port, b"GET /v1/whole.csv HTTP/1.0\r\n\r\n")
    assert ended is None and received.startswith(b"HTTP/1.0 200 ")
    assert received.endswith(ROWS + ROWS) and b"Transfer-Encoding" not in received
    received, ended = talk(port, b"GET /v1/broken.csv HTTP/1.0\r\n\r\n")
    # Not an orderly end after half a file: the caller's read fails.
    assert isinstance(ended, ConnectionError), (ended, len(received))
    assert any("failed while sending" in line for line in logs)
