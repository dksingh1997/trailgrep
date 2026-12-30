"""A streamed download that breaks off with an operating system error never looks whole.

A body that reads its next page can fail with an `OSError`: too many open files, an
input/output error, a refused connection to a bucket or a search node. The write to a
caller that went away fails with an `OSError` too, and the server took the first for the
second: on HTTP/1.0 it closed the connection in good order after the rows it had sent,
which is a whole file to the client, or to a proxy that speaks HTTP/1.0 to the server.
Over real sockets on 127.0.0.1.
"""

import errno
import http.client
import socket
import struct
import threading

import pytest
from server_testlib import make_app

from trailgrep.api import Response
from trailgrep.server import httpd

ROWS = b"a,b\n" + b"1,2\n" * 4000


class Lines(list):
    """The log lines; `ended` is set when one says how a transfer ended."""

    def __init__(self):
        list.__init__(self)
        self.ended = threading.Event()

    def append(self, line):
        list.append(self, line)
        if "ended early" in line or "failed while sending" in line:
            self.ended.set()


@pytest.fixture
def served(tmp_path):
    """(port, log lines) of a server with downloads that fail after the first piece
    (with an error of the query layer, and with one of the operating system), one that
    fails before its first piece, one that is whole and one that never ends."""
    logs = Lines()
    app = make_app(tmp_path, logs)

    def refused():
        yield ROWS
        raise RuntimeError("the next page could not be read")

    def no_more_files():
        yield ROWS
        raise OSError(errno.EMFILE, "Too many open files")

    def timed_out():
        yield ROWS
        raise socket.timeout("the search node did not answer")

    def nothing_read():
        raise OSError(errno.EIO, "Input/output error")
        yield ROWS  # pragma: no cover - makes this a generator

    def endless():
        while True:
            yield ROWS

    for name, body in (("refused", refused), ("no-more-files", no_more_files),
                       ("timed-out", timed_out), ("nothing-read", nothing_read),
                       ("endless", endless), ("whole", lambda: iter([ROWS, ROWS]))):
        app.router.get("/v1/%s.csv" % name,
                       lambda app, request, body=body: Response.stream(body(), "text/csv"),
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


def said(logs, words):
    return [line for line in logs if words in line]


def test_a_download_that_fails_in_the_query_layer_resets_the_connection(served):
    port, logs = served
    received, ended = talk(port, b"GET /v1/refused.csv HTTP/1.0\r\n\r\n")
    assert received.startswith(b"HTTP/1.0 200 ")
    assert isinstance(ended, ConnectionError), (ended, len(received))
    assert said(logs, "failed while sending")


@pytest.mark.parametrize("name,error", [("no-more-files", "Too many open files"),
                                        ("timed-out", "did not answer")])
def test_a_download_that_fails_with_an_os_error_does_not_end_in_good_order(served, name, error):
    """Half a file followed by an orderly close is a whole file to an HTTP/1.0 client."""
    port, logs = served
    received, ended = talk(port, ("GET /v1/%s.csv HTTP/1.0\r\n\r\n" % name).encode("ascii"))
    assert received.startswith(b"HTTP/1.0 200 ")
    assert isinstance(ended, ConnectionError), (
        "the body failed after its first piece and the client read %d bytes, then a clean "
        "end of the connection (error: %r)" % (len(received), ended))
    # The log names the failure, not a caller that left.
    assert logs.ended.wait(10)
    assert any(error in line for line in said(logs, "failed while sending")), list(logs)
    assert not said(logs, "ended early")


def test_a_download_that_fails_before_its_first_row_is_not_an_empty_file(served):
    """The fault one step earlier: the headers are out, no row is. An orderly close
    would be a whole file with no rows."""
    port, logs = served
    received, ended = talk(port, b"GET /v1/nothing-read.csv HTTP/1.0\r\n\r\n")
    assert isinstance(ended, ConnectionError), (ended, received[:80])
    assert logs.ended.wait(10) and said(logs, "failed while sending")


def test_on_http_1_1_the_download_lacks_its_last_chunk_and_the_log_names_the_failure(served):
    port, logs = served
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("GET", "/v1/no-more-files.csv")
        response = connection.getresponse()
        assert response.status == 200 and response.getheader("Transfer-Encoding") == "chunked"
        with pytest.raises((http.client.IncompleteRead, ConnectionError)):
            response.read()
    finally:
        connection.close()
    assert logs.ended.wait(10)
    assert any("Too many open files" in line for line in said(logs, "failed while sending"))
    assert not said(logs, "ended early")


def test_a_whole_download_ends_in_good_order(served):
    """The fault one step later: there is none, and the transfer is whole."""
    port, logs = served
    received, ended = talk(port, b"GET /v1/whole.csv HTTP/1.0\r\n\r\n")
    assert ended is None and received.split(b"\r\n\r\n", 1)[1] == ROWS + ROWS
    assert not said(logs, "failed while sending") and not said(logs, "ended early")


def test_a_caller_that_goes_away_is_still_a_caller_that_went_away(served):
    """The write to a caller that left fails with an `OSError` too: that one is logged
    as an early end, not as a failed download."""
    port, logs = served
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(b"GET /v1/endless.csv HTTP/1.0\r\n\r\n")
        assert sock.recv(16).startswith(b"HTTP/1.0 200 ")
        # Leave with rows unread: the server's next writes are answered with a reset.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    assert logs.ended.wait(10)
    assert said(logs, "ended early") and not said(logs, "failed while sending")
