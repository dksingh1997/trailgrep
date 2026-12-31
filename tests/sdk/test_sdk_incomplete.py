"""A response that ends before it is whole is an error, never half a file.

The server says what an export holds before its first byte. When it then cannot read a
page, it ends the transfer part way. Both transports raise `ApiError` with the code
`incomplete_response`, so `client.query.export` never returns a short file as the file.
"""

import http.client
import socket
import threading

import pytest
from sdk_testlib import SECRET_KEY, Clock, stamp

from trailgrep.api import Response
from trailgrep.engine.fake import FakeEngine
from trailgrep.sdk import ApiError, Client, LocalTransport, UrllibTransport
from trailgrep.server import App

HALF = b"a,b\n1,2\n"


class CutShort(object):
    """A stand-in for urlopen's response whose body breaks off."""
    status = 200
    headers = {"Content-Type": "text/csv", "X-Trailgrep-More": "false"}

    def read(self):
        raise http.client.IncompleteRead(HALF)

    def __enter__(self):
        return self

    def __exit__(self, *error):
        return False


def test_a_body_that_breaks_off_over_http_is_an_error():
    client = Client(transport=UrllibTransport("http://127.0.0.1:8280",
                                              opener=lambda request, timeout: CutShort()))
    with pytest.raises(ApiError) as caught:
        client.query.export("team=a")
    error = caught.value
    assert (error.status, error.code) == (0, "incomplete_response")
    assert "ended before it was whole (8 bytes arrived)" in error.message
    assert "Run the request again" in error.message
    assert (error.method, error.path) == ("POST", "/v1/query/export")


def test_a_chunked_download_without_its_last_chunk_is_an_error():
    """The real thing: a server on 127.0.0.1 that stops in the middle of a chunked body,
    as the Trailgrep server does when a streamed download fails."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def answer():
        connection, _ = listener.accept()
        with connection:
            asked = b""
            while b"\r\n\r\n" not in asked or not asked.rstrip().endswith(b"}"):
                piece = connection.recv(65536)
                if not piece:
                    break
                asked += piece
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\n"
                               b"Transfer-Encoding: chunked\r\nX-Trailgrep-More: false\r\n\r\n"
                               b"8\r\n" + HALF + b"\r\n")      # and no `0` chunk after it

    thread = threading.Thread(target=answer)
    thread.daemon = True
    thread.start()
    try:
        client = Client("http://127.0.0.1:%d" % listener.getsockname()[1], timeout=10)
        with pytest.raises(ApiError) as caught:
            client.query.export("team=a")
    finally:
        thread.join(10)
        listener.close()
    assert caught.value.code == "incomplete_response"
    assert "8 bytes arrived" in caught.value.message


def make_app(tmp_path, events, **config):
    engine = FakeEngine()
    engine.add("main", events)
    return App(dict({"data_dir": str(tmp_path / "data")}, **config), engine=engine,
               env={"TRAILGREP_SECRET_KEY": SECRET_KEY}, clock=Clock(), log=lambda *_, **__: None,
               auth_overrides={"password_iterations": 1000})


def test_a_streamed_body_that_fails_in_process_is_an_error_that_says_why(tmp_path):
    app = make_app(tmp_path, [])

    def broken():
        yield HALF
        raise RuntimeError("the next page could not be read.")

    app.router.get("/v1/broken.csv",
                   lambda app, request: Response.stream(broken(), "text/csv"), auth=False)
    try:
        client = Client(transport=LocalTransport(app))
        with pytest.raises(ApiError) as caught:
            client.request("GET", "/v1/broken.csv", raw=True)
        assert caught.value.code == "incomplete_response"
        assert caught.value.message == ("The response ended before it was whole, so none of it "
                                        "is kept. the next page could not be read.")
        # A handler that fails before it answers is still an error of its own.
        assert client.healthz()["status"] == "ok"
    finally:
        app.close()


def test_an_export_the_server_cannot_finish_is_an_error_not_a_short_file(tmp_path):
    """Thirty matching events, two hundred the row check drops, five more that match:
    the page that reaches the two hundred stops at the scan limit of forty."""
    events = [{"_time": stamp(10 + 10 * number), "who": "alice", "key": "new-%d" % number}
              for number in range(30)]
    events += [{"_time": stamp(400 + 10 * number), "who": "bob", "seen": "alice"}
               for number in range(200)]
    events += [{"_time": stamp(3000 + 10 * number), "who": "alice", "key": "old-%d" % number}
               for number in range(5)]
    app = make_app(tmp_path, events, query_max_limit=10, query_max_scan=40)
    try:
        client = Client(transport=LocalTransport(app))
        with pytest.raises(ApiError) as caught:
            client.query.export("wh*:alice", start="-3h", format="jsonl", index="main")
        assert caught.value.code == "incomplete_response"
        assert "scan limit" in caught.value.message and "after 30 rows" in caught.value.message
        # A range the scan limit does not stop in is exported whole.
        whole = client.query.export("wh*:alice", start="-5m", format="jsonl", index="main")
        assert whole.count(b"\n") == 30 and whole.more is None
    finally:
        app.close()
