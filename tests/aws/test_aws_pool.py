"""Connections to a bucket that are kept and used again (`trailgrep.aws.pool`).

The store here is a small server on 127.0.0.1 that does what its script says with each
request: answer, answer and close, close without an answer, reset, break a body off, be
silent. A fault of a connection cannot be played with a fake transport.
"""

from __future__ import annotations

import gc
import http.client
import io
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))

from trailgrep.aws import pool as pooling  # noqa: E402
from trailgrep.aws.http import Request, Response, TransportError  # noqa: E402
from trailgrep.aws.pool import Pool, limits, pooled_transport  # noqa: E402

CLOSE, RESET, GOODBYE = "close", "reset", "goodbye"


def answer(body=b"ok", status="200 OK", headers=(), length=True, version="HTTP/1.1"):
    lines = ["%s %s" % (version, status)]
    if length:
        lines.append("Content-Length: %d" % (len(body),))
    lines.extend(headers)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


class Store(object):
    """`script(connection, number, request)` gives what is done with a request: bytes
    are written, a number is a pause in seconds, CLOSE and RESET end the connection.
    `connection` and `number` count from 1; `request` is `(method, target, headers,
    body)`. `seen` has every request that arrived, `accepted` the connections."""

    def __init__(self, script=None, tls=None):
        self.script = script or (lambda connection, number, request: [answer()])
        self.tls = tls
        self.seen = []
        self.accepted = 0
        self.open = []
        self._lock = threading.Lock()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(64)
        self.port = self._listener.getsockname()[1]
        self.url = "%s://127.0.0.1:%d" % ("https" if tls else "http", self.port)
        self._done = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self._done:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            with self._lock:
                self.accepted += 1
                number = self.accepted
            threading.Thread(target=self._serve, args=(connection, number), daemon=True).start()

    def _request(self, reader):
        line = reader.readline()
        if not line:
            return None
        method, target, _ = line.decode("ascii").split(" ", 2)
        headers = {}
        while True:
            line = reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            name, _, value = line.decode("latin-1").partition(":")
            headers[name.strip().lower()] = value.strip()
        body = reader.read(int(headers.get("content-length") or 0))
        return method, target, headers, body

    def _serve(self, connection, number):
        if self.tls is not None:
            try:
                connection = self.tls.wrap_socket(connection, server_side=True)
            except (OSError, ssl.SSLError):
                connection.close()
                return
        with self._lock:
            self.open.append(connection)
        reader = connection.makefile("rb")
        count = 0
        try:
            while True:
                request = self._request(reader)
                if request is None:
                    return
                count += 1
                with self._lock:
                    self.seen.append((number,) + request)
                for step in self.script(number, count, request):
                    if step == CLOSE:
                        return
                    if step == GOODBYE:
                        connection.unwrap()         # the goodbye of TLS; the socket stays
                        time.sleep(1.0)
                        return
                    if step == RESET:
                        connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                              struct.pack("ii", 1, 0))
                        return
                    if isinstance(step, (int, float)):
                        time.sleep(step)
                    else:
                        connection.sendall(step)
        except OSError:
            pass
        finally:
            try:
                reader.close()
                connection.close()
            except OSError:
                pass

    def drop(self):
        """Close every connection from this side, as a store does that restarts."""
        with self._lock:
            connections, self.open = self.open, []
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()

    def close(self):
        self._done = True
        self._listener.close()
        self.drop()

    def methods(self):
        return [request[1] for request in self.seen]


@pytest.fixture
def store():
    made = []

    def make(script=None, tls=None):
        made.append(Store(script, tls))
        return made[-1]

    yield make
    for each in made:
        each.close()


@pytest.fixture
def pool():
    made = Pool(connections=16, seconds=30.0)
    yield made
    made.close()


def get(pool, store, path="/bucket/key", **more):
    return pool.send(Request("GET", store.url + path, timeout=more.pop("timeout", 5.0), **more))


def settle(condition, seconds=3.0):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


# -- reuse -------------------------------------------------------------------------------


def test_requests_one_after_the_other_go_over_one_connection(store, pool):
    served = store(lambda connection, number, request: [answer(request[1].encode("ascii"))])
    for number in range(5):
        response = get(pool, served, "/bucket/key-%d" % (number,))
        assert (response.status, response.read()) == (200, b"/bucket/key-%d" % (number,))
    assert served.accepted == 1
    assert [request[0] for request in served.seen] == [1] * 5
    found = pool.counts()
    assert (found["opened"], found["used_again"], found["idle"]) == (1, 4, 1)


def test_the_requests_say_what_urllib_said_and_do_not_ask_to_close(store, pool):
    served = store()
    get(pool, served, "/bucket/key?list-type=2&prefix=a%2Fb").read()
    pool.send(Request("PUT", served.url + "/bucket/key", body=b"abc", timeout=5.0)).read()
    first, second = served.seen
    assert first[2] == "/bucket/key?list-type=2&prefix=a%2Fb"
    assert first[3]["host"] == "127.0.0.1:%d" % (served.port,)
    assert first[3]["user-agent"].startswith("Python-urllib/")
    assert first[3]["accept-encoding"] == "identity"
    assert "connection" not in first[3]
    assert second[3]["content-type"] == "application/x-www-form-urlencoded"
    assert (second[3]["content-length"], second[4]) == ("3", b"abc")


def test_the_headers_of_the_caller_are_sent_as_given(store, pool):
    served = store()
    pool.send(Request("PUT", served.url + "/k", {"Host": "signed.example:9000",
                                                 "Content-Type": "application/octet-stream",
                                                 "User-Agent": "mine", "x-amz-date": "now"},
                      b"body", 5.0)).read()
    headers = served.seen[0][3]
    assert headers["host"] == "signed.example:9000"
    assert headers["content-type"] == "application/octet-stream"
    assert headers["user-agent"] == "mine"
    assert headers["x-amz-date"] == "now"


def test_a_body_from_a_stream_is_sent_with_its_length_over_a_kept_connection(store, pool):
    served = store()
    get(pool, served).read()
    response = pool.send(Request("PUT", served.url + "/k", body=io.BytesIO(b"x" * 70000),
                                 timeout=5.0, content_length=70000))
    assert response.read() == b"ok"
    assert served.accepted == 1
    assert served.seen[1][4] == b"x" * 70000
    with pytest.raises(TransportError, match="content_length"):
        pool.send(Request("PUT", served.url + "/k", body=io.BytesIO(b"x")))


def test_an_error_status_and_a_redirect_are_answers(store, pool):
    def script(connection, number, request):
        if request[1] == "/moved":
            return [answer(b"", "301 Moved Permanently", ["Location: http://elsewhere.example/"])]
        return [answer(b"<Error><Code>NoSuchKey</Code></Error>", "404 Not Found")]

    served = store(script)
    missing = get(pool, served, "/gone")
    assert (missing.status, missing.read()) == (404, b"<Error><Code>NoSuchKey</Code></Error>")
    moved = get(pool, served, "/moved")
    assert (moved.status, moved.header("location")) == (301, "http://elsewhere.example/")
    moved.close()
    assert served.accepted == 1 and len(served.seen) == 2    # not followed, connection kept


# -- when a connection is given back ---------------------------------------------------


def test_a_body_that_is_not_read_to_its_end_closes_the_connection(store, pool):
    served = store(lambda connection, number, request: [answer(b"x" * 100000)])
    response = get(pool, served)
    assert response.stream.read(10) == b"x" * 10
    response.close()
    assert pool.counts()["idle"] == 0 and pool.counts()["closed_unread"] == 1
    assert get(pool, served).read() == b"x" * 100000
    assert served.accepted == 2


def test_an_answer_without_a_body_gives_its_connection_back_when_it_is_closed(store, pool):
    def script(connection, number, request):
        if request[0] == "HEAD":
            return [answer(b"", headers=["Content-Length: 1234"], length=False)]
        if request[0] == "DELETE":
            return [answer(b"", "204 No Content", length=False)]
        return [answer(b"")]

    served = store(script)
    for method in ("HEAD", "DELETE", "PUT", "HEAD"):
        pool.send(Request(method, served.url + "/k", timeout=5.0)).close()
    assert served.accepted == 1 and served.methods() == ["HEAD", "DELETE", "PUT", "HEAD"]


@pytest.mark.parametrize("reply", [
    answer(b"bye", headers=["Connection: close"]),
    answer(b"bye", version="HTTP/1.0"),
    answer(b"bye", length=False),               # no length: the end is the close
])
def test_an_answer_that_ends_the_connection_is_not_kept(store, pool, reply):
    served = store(lambda connection, number, request: [reply, CLOSE])
    assert get(pool, served).read() == b"bye"
    assert pool.counts()["idle"] == 0
    assert get(pool, served).read() == b"bye"
    assert served.accepted == 2


def test_an_answer_in_pieces_is_kept_when_it_was_read_to_its_end(store, pool):
    pieces = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    served = store(lambda connection, number, request: [
        answer(pieces, headers=["Transfer-Encoding: chunked"], length=False)])
    assert get(pool, served).read() == b"hello world"
    assert get(pool, served).read() == b"hello world"
    assert served.accepted == 1
    early = get(pool, served)
    assert early.stream.read(3) == b"hel"
    early.close()
    assert pool.counts()["idle"] == 0
    assert get(pool, served).read() == b"hello world"
    assert served.accepted == 2


def test_an_answer_in_pieces_that_breaks_off_is_an_error_and_is_not_kept(store, pool):
    served = store(lambda connection, number, request: [
        answer(b"5\r\nhello\r\n6\r\n wo", headers=["Transfer-Encoding: chunked"],
               length=False), CLOSE])
    with pytest.raises(Exception):
        get(pool, served).read()
    assert pool.counts()["idle"] == 0


def test_a_body_that_breaks_off_is_not_taken_for_whole(store, pool):
    def script(connection, number, request):
        if number == 1 and connection == 1:
            return [answer(b"x" * 1000)[:-600], CLOSE]         # 400 of 1,000 bytes
        return [answer(b"y" * 1000)]

    served = store(script)
    response = get(pool, served)
    data = response.stream.read(1000) + response.stream.read(1000)
    assert data == b"x" * 400                                  # short, and the caller sees it
    assert pool.counts()["idle"] == 0
    assert get(pool, served).read() == b"y" * 1000
    assert served.accepted == 2


# -- a kept connection that is dead ----------------------------------------------------


def test_a_connection_the_store_closed_while_it_was_kept_is_not_used(store, pool):
    served = store()
    assert get(pool, served).read() == b"ok"
    served.drop()
    assert settle(lambda: pooling._gone(pool._idle[("http", "127.0.0.1", served.port)][0][0]))
    for method in ("GET", "PUT", "DELETE"):
        body = b"abc" if method == "PUT" else None
        assert pool.send(Request(method, served.url + "/k", body=body, timeout=5.0)).read() == b"ok"
        served.drop()
        settle(lambda: pool.counts()["idle"] == 0
               or pooling._gone(pool._idle[("http", "127.0.0.1", served.port)][0][0]))
    found = pool.counts()
    assert found["found_closed"] == 3 and found["sent_again"] == 0
    assert found["failed_on_kept"] == 0
    assert served.methods() == ["GET", "GET", "PUT", "DELETE"]      # each arrived once


def test_a_connection_with_something_to_read_where_nothing_was_asked_is_not_used(store, pool):
    # Bytes that come after the answer was read. (Bytes that come with it, in one piece,
    # are thrown away with it by http.client, as they always were.)
    served = store(lambda connection, number, request: [answer(), 0.2, b"stray bytes"])
    assert get(pool, served).read() == b"ok"
    kept = pool._idle[("http", "127.0.0.1", served.port)][0][0]
    assert settle(lambda: pooling._gone(kept))
    assert get(pool, served).read() == b"ok"
    assert served.accepted == 2 and pool.counts()["found_closed"] == 1


def closes_on_the_second(reset=False):
    """The store answers the first request of a connection and ends the connection when
    the second has arrived, without an answer: what a request meets that is written just
    as the store closes a connection it has kept for too long."""
    def script(connection, number, request):
        if connection == 1 and number == 2:
            return [RESET if reset else CLOSE]
        return [answer(request[0].encode("ascii"))]
    return script


@pytest.mark.parametrize("reset", [False, True])
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_a_read_that_met_a_dead_kept_connection_is_sent_once_more(store, pool, method, reset):
    served = store(closes_on_the_second(reset))
    assert get(pool, served).read() == b"GET"
    response = pool.send(Request(method, served.url + "/k", timeout=5.0))
    assert response.status == 200
    assert response.read() == (b"" if method == "HEAD" else b"GET")
    assert served.methods() == ["GET", method, method]
    assert [request[0] for request in served.seen] == [1, 1, 2]
    found = pool.counts()
    assert (found["sent_again"], found["failed_on_kept"]) == (1, 0)


@pytest.mark.parametrize("reset", [False, True])
@pytest.mark.parametrize("method", ["PUT", "DELETE", "POST"])
def test_a_write_that_met_a_dead_kept_connection_fails_and_is_not_sent_twice(
        store, pool, method, reset):
    served = store(closes_on_the_second(reset))
    assert get(pool, served).read() == b"GET"
    with pytest.raises(TransportError) as failure:
        pool.send(Request(method, served.url + "/k?X-Amz-Signature=secret",
                          body=b"abc" if method != "DELETE" else None, timeout=5.0))
    assert "secret" not in str(failure.value) and "/k" in str(failure.value)
    time.sleep(0.1)
    assert served.methods() == ["GET", method]          # the store saw it once
    found = pool.counts()
    assert (found["sent_again"], found["failed_on_kept"], found["idle"]) == (0, 1, 0)
    # The caller sends it again, as after any failure of a connection: a new one.
    assert pool.send(Request(method, served.url + "/k", body=b"abc" if method != "DELETE"
                             else None, timeout=5.0)).read() == method.encode("ascii")
    assert served.accepted == 2


def several_kept(pool, served, count=3):
    """`count` connections to the store, each used once and kept."""
    responses = [get(pool, served) for _ in range(count)]
    for response in responses:
        response.read()
    assert pool.counts()["idle"] == count and served.accepted == count


def closes_every_second():
    def script(connection, number, request):
        return [CLOSE] if number == 2 else [answer(request[0].encode("ascii"))]
    return script


def test_the_second_turn_of_a_read_is_on_a_new_connection_not_on_another_kept_one(store, pool):
    # A store that went away took every kept connection with it, and none of them shows it.
    served = store(closes_every_second())
    several_kept(pool, served)
    assert get(pool, served).read() == b"GET"
    assert served.accepted == 4 and served.seen[-1][0] == 4
    found = pool.counts()
    assert (found["sent_again"], found["closed_with_it"], found["idle"]) == (1, 2, 1)


def test_a_write_that_failed_on_a_kept_connection_does_not_meet_another_dead_one(store, pool):
    served = store(closes_every_second())
    several_kept(pool, served)
    with pytest.raises(TransportError):
        pool.send(Request("PUT", served.url + "/k", body=b"abc", timeout=5.0))
    found = pool.counts()
    assert (found["failed_on_kept"], found["closed_with_it"], found["idle"]) == (1, 2, 0)
    assert pool.send(Request("PUT", served.url + "/k", body=b"abc", timeout=5.0)).read() == b"PUT"
    assert served.accepted == 4


def test_the_client_writes_through_a_store_that_took_every_kept_connection(store, pool):
    served = store(closes_every_second())
    several_kept(pool, served, 6)
    s3 = client(served, pool.send, attempts=2)
    s3.put_object(Bucket="b", Key="k", Body=b"abc", IfNoneMatch="*")
    puts = [request for request in served.seen if request[1] == "PUT"]
    assert [request[0] for request in puts] == [6, 7]        # lost once, then a new one


def test_a_request_that_ran_out_of_time_closes_what_else_is_kept_for_the_host(store, pool):
    served = store(lambda connection, number, request:
                   [3.0] if number == 2 else [answer()])
    several_kept(pool, served)
    with pytest.raises(TransportError):
        get(pool, served, timeout=0.3)
    found = pool.counts()
    assert (found["sent_again"], found["closed_with_it"], found["idle"]) == (0, 2, 0)


def test_a_request_that_cannot_be_written_closes_the_kept_connection_it_took(store, pool):
    served = store()
    assert get(pool, served).read() == b"ok"
    with pytest.raises(ValueError):
        pool.send(Request("GET", served.url + "/k", {"X-Bad": "one\r\ntwo"}, timeout=5.0))
    assert pool.counts()["idle"] == 0
    assert get(pool, served).read() == b"ok"
    assert served.accepted == 2


def test_a_read_is_sent_once_more_and_no_more_than_once(store, pool):
    def script(connection, number, request):
        if connection == 1 and number == 1:
            return [answer()]
        return [CLOSE]

    served = store(script)
    assert get(pool, served).read() == b"ok"
    with pytest.raises(TransportError):
        get(pool, served)
    assert len(served.seen) == 3                # the first, the one that was lost, one more


def test_a_request_on_a_new_connection_that_fails_is_not_sent_again(store, pool):
    served = store(lambda connection, number, request: [CLOSE])
    with pytest.raises(TransportError):
        get(pool, served)
    time.sleep(0.05)
    assert len(served.seen) == 1 and pool.counts()["sent_again"] == 0


def test_a_request_that_ran_out_of_time_on_a_kept_connection_is_not_sent_again(store, pool):
    def script(connection, number, request):
        return [answer()] if number == 1 else [2.0, answer()]

    served = store(script)
    assert get(pool, served).read() == b"ok"
    started = time.monotonic()
    with pytest.raises(TransportError, match="timed out"):
        get(pool, served, timeout=0.3)
    assert time.monotonic() - started < 1.5
    assert len(served.seen) == 2 and pool.counts()["sent_again"] == 0
    assert pool.counts()["idle"] == 0


def test_each_request_has_its_own_time_on_a_kept_connection(store, pool):
    def script(connection, number, request):
        return [0.5, answer()] if number == 2 else [answer()]

    served = store(script)
    assert get(pool, served, timeout=0.2).read() == b"ok"
    assert get(pool, served, timeout=3.0).read() == b"ok"       # waits longer than 0.2 s
    assert served.accepted == 1


def test_a_store_that_is_not_there_is_a_transport_error_without_the_query(pool):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    with pytest.raises(TransportError) as failure:
        pool.send(Request("GET", "http://127.0.0.1:%d/b/k?X-Amz-Signature=secret" % (port,),
                          timeout=2.0))
    assert "secret" not in str(failure.value)
    assert "GET http://127.0.0.1:%d/b/k failed" % (port,) in str(failure.value)


def test_a_store_that_restarts_costs_no_request_that_came_after(store, pool):
    served = store(lambda connection, number, request: [answer(request[1].encode("ascii"))])
    for round_ in range(4):
        for number in range(5):
            path = "/b/%d-%d" % (round_, number)
            assert get(pool, served, path).read() == path.encode("ascii")
        served.drop()
        settle(lambda: pooling._gone(pool._idle[("http", "127.0.0.1", served.port)][0][0]))
    assert served.accepted == 4 and len(served.seen) == 20
    assert pool.counts()["failed_on_kept"] == 0


# -- acknowledgements --------------------------------------------------------------------


class Watched(object):
    """A socket that writes down when something is sent and when the option is set."""

    def __init__(self, sock, events, option):
        self._sock, self._events, self._option = sock, events, option

    def __getattr__(self, name):
        return getattr(self._sock, name)

    def sendall(self, data):
        self._events.append("sent")
        return self._sock.sendall(data)

    def setsockopt(self, level, name, value):
        if name == self._option:
            self._events.append("at once")
            return None
        return self._sock.setsockopt(level, name, value)


def watched_pool(events, option):
    class Connection(http.client.HTTPConnection):
        def connect(self):
            http.client.HTTPConnection.connect(self)
            self.sock = Watched(self.sock, events, option)

    return Pool(connections=16, seconds=30.0,
                connect=lambda scheme, host, port, timeout: Connection(host, port,
                                                                       timeout=timeout))


def test_acknowledgements_at_once_are_asked_for_after_a_request_on_a_kept_connection(
        store, monkeypatch):
    # After, not before: writing the request is what makes the system hold them back.
    # And once more when the head of the answer is here, on a new connection too.
    monkeypatch.setattr(pooling, "_QUICKACK", 4711)
    events = []
    pool = watched_pool(events, 4711)
    served = store()
    for _ in range(3):
        assert get(pool, served).read() == b"ok"
    assert events == ["sent", "at once",
                      "sent", "at once", "at once",
                      "sent", "at once", "at once"]
    assert served.accepted == 1
    pool.close()


def test_an_answer_that_closes_its_connection_is_asked_for_as_any_other(store, monkeypatch):
    # http.client has let go of the socket by then; the answer still reads from it.
    monkeypatch.setattr(pooling, "_QUICKACK", 4711)
    events = []
    pool = watched_pool(events, 4711)
    served = store(lambda connection, number, request:
                   [answer(b"last", headers=("Connection: close",)), CLOSE])
    for _ in range(2):
        assert get(pool, served).read() == b"last"
    assert events == ["sent", "at once", "sent", "at once"]
    assert served.accepted == 2
    pool.close()


def test_where_the_system_has_no_such_option_nothing_is_asked_for(store, monkeypatch):
    monkeypatch.setattr(pooling, "_QUICKACK", None)
    events = []
    pool = watched_pool(events, 4711)
    served = store()
    for _ in range(3):
        assert get(pool, served).read() == b"ok"
    assert events == ["sent", "sent", "sent"]
    pool.close()


def middle_of_forty(pool, served):
    times = []
    for _ in range(40):
        began = time.monotonic()
        assert get(pool, served).read() == b"x" * 200
        times.append(time.monotonic() - began)
    return sorted(times)[len(times) // 2]


@pytest.mark.skipif(not hasattr(socket, "TCP_QUICKACK"), reason="Linux only")
def test_a_short_answer_whose_head_and_body_come_apart_does_not_wait_on_a_kept_connection(
        store, pool):
    # A store that writes the head and then the body, with the two sends that
    # http.server makes. Without the acknowledgement at once, each answer after the
    # first few waits about 40 ms for one that is held back. The measure is a new
    # connection for each request, on this machine: 0.3 ms where a new connection is
    # acknowledged at once, and what it is where the system holds that one back too.
    served = store(lambda connection, number, request:
                   [answer(b"x" * 200)[:-200], b"x" * 200])
    apart = Pool(connections=0, seconds=30.0)
    new = middle_of_forty(apart, served)
    apart.close()
    assert served.accepted == 40
    kept = middle_of_forty(pool, served)
    assert served.accepted == 41
    assert kept < max(0.02, 2 * new), (kept, new)


# -- answers that are dropped --------------------------------------------------------------


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_an_answer_that_is_dropped_closes_its_connection_and_leaves_the_pool_alone(
        store, pool, method):
    served = store()
    done = []

    def drop():
        response = pool.send(Request(method, served.url + "/k", timeout=5.0))
        # Memory can be collected anywhere, also while the pool holds its lock.
        with pool._lock:
            del response
            gc.collect()
        done.append(True)

    worker = threading.Thread(target=drop, daemon=True)
    worker.start()
    worker.join(5.0)
    assert done == [True]                           # it did not wait for the lock
    assert pool.counts()["idle"] == 0
    assert get(pool, served).read() == b"ok"
    assert served.accepted == 2


# -- how many, and for how long --------------------------------------------------------


def test_a_connection_is_not_kept_for_longer_than_its_time(store):
    now = [100.0]
    pool = Pool(connections=4, seconds=4.0, clock=lambda: now[0])
    served = store()
    try:
        assert get(pool, served).read() == b"ok"
        now[0] += 3.9
        assert get(pool, served).read() == b"ok"
        assert served.accepted == 1
        now[0] += 4.1
        assert get(pool, served).read() == b"ok"
        assert served.accepted == 2
        assert pool.counts()["expired"] == 1
    finally:
        pool.close()


def test_a_connection_that_is_never_quiet_is_closed_when_it_is_too_old(store):
    # A process that asks all the time would use one connection for ever, to the
    # address the name of the store had when it was opened.
    now = [0.0]
    pool = Pool(connections=4, seconds=4.0, age=50.0, clock=lambda: now[0])
    served = store()
    try:
        while not pool.counts()["too_old"]:
            now[0] += 2.0                           # never quiet for 4 seconds
            assert get(pool, served).read() == b"ok"
        # Opened at 2 seconds; the answer at 54 was the first on a connection older
        # than 50, and that one was answered before the connection was closed.
        assert now[0] == 54.0 and served.accepted == 1
        found = pool.counts()
        assert (found["too_old"], found["idle"], found["expired"]) == (1, 0, 0)
        now[0] += 2.0
        assert get(pool, served).read() == b"ok"
        assert served.accepted == 2 and pool.counts()["idle"] == 1
    finally:
        pool.close()


def test_the_age_of_a_connection_comes_from_the_environment(store, monkeypatch):
    now = [0.0]
    pool = Pool(connections=4, seconds=4.0, clock=lambda: now[0])
    served = store()
    monkeypatch.setenv("TRAILGREP_BUCKET_CONNECTION_SECONDS", "10")
    try:
        for expected in (0, 0, 0, 0, 1):            # at 0, 3, 6, 9 and 12 seconds
            assert get(pool, served).read() == b"ok"
            assert pool.counts()["too_old"] == expected
            now[0] += 3.0
        assert served.accepted == 1
        assert get(pool, served).read() == b"ok"
        assert served.accepted == 2
    finally:
        pool.close()


def test_connections_of_a_host_that_is_asked_no_more_are_closed_in_time(store):
    now = [0.0]
    pool = Pool(connections=4, seconds=4.0, clock=lambda: now[0])
    first, second = store(), store()
    try:
        assert get(pool, first).read() == b"ok"
        now[0] += 10.0
        assert get(pool, second).read() == b"ok"
        assert list(pool._idle) == [("http", "127.0.0.1", second.port)]
        assert pool.counts()["expired"] == 1
    finally:
        pool.close()


def test_no_more_connections_are_kept_for_a_host_than_the_limit(store):
    pool = Pool(connections=2, seconds=30.0)
    served = store(lambda connection, number, request: [0.2, answer()])
    try:
        replies = []
        threads = [threading.Thread(target=lambda: replies.append(get(pool, served).read()))
                   for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert replies == [b"ok"] * 5 and served.accepted == 5      # none waits for another
        found = pool.counts()
        assert (found["idle"], found["over_the_limit"]) == (2, 3)
    finally:
        pool.close()


def test_with_a_limit_of_none_every_request_goes_the_old_way(store):
    sent = []

    def old(request):
        sent.append(request.url)
        return Response(200, {}, b"old")

    pool = Pool(connections=0, seconds=30.0, fallback=old)
    assert pool.send(Request("GET", "http://127.0.0.1:1/k")).read() == b"old"
    assert sent == ["http://127.0.0.1:1/k"] and pool.counts()["opened"] == 0


def test_with_a_limit_of_none_the_store_is_told_to_close(store, monkeypatch):
    monkeypatch.setenv(pooling.IDLE_CONNECTIONS_VARIABLE, "0")
    served = store()
    for _ in range(2):
        assert pooled_transport(Request("GET", served.url + "/k", timeout=5.0)).read() == b"ok"
    assert served.accepted == 2
    assert [request[3].get("connection") for request in served.seen] == ["close", "close"]


def test_through_a_proxy_and_for_other_schemes_requests_go_the_old_way(monkeypatch):
    sent = []

    def old(request):
        sent.append(request.url)
        return Response(200, {}, b"old")

    pool = Pool(connections=4, seconds=30.0, fallback=old)
    monkeypatch.setattr(pooling, "_PROXIES", {"https": "http://proxy.example:3128"})
    monkeypatch.setattr(pooling, "_BYPASS", {"direct.example": True})
    monkeypatch.setattr(pooling.urllib.request, "proxy_bypass", lambda host: False)
    assert pool.send(Request("GET", "https://bucket.example/k")).read() == b"old"
    assert pool.send(Request("GET", "ftp://bucket.example/k")).read() == b"old"
    assert pool.send(Request("GET", "no address")).read() == b"old"
    assert len(sent) == 3 and pool.counts()["opened"] == 0
    assert pooling._proxied("https", "direct.example") is False
    assert pooling._proxied("http", "bucket.example") is False


@pytest.mark.parametrize("environ,expected", [
    ({}, (16, 4.0, 300.0)),
    ({"TRAILGREP_BUCKET_IDLE_CONNECTIONS": "0"}, (0, 4.0, 300.0)),
    ({"TRAILGREP_BUCKET_IDLE_CONNECTIONS": "40", "TRAILGREP_BUCKET_IDLE_SECONDS": "1.5",
      "TRAILGREP_BUCKET_CONNECTION_SECONDS": "45"}, (40, 1.5, 45.0)),
    ({"TRAILGREP_BUCKET_IDLE_CONNECTIONS": "-3", "TRAILGREP_BUCKET_IDLE_SECONDS": "0",
      "TRAILGREP_BUCKET_CONNECTION_SECONDS": "0"}, (0, 0.1, 1.0)),
    ({"TRAILGREP_BUCKET_IDLE_CONNECTIONS": "100000", "TRAILGREP_BUCKET_IDLE_SECONDS": "1e9",
      "TRAILGREP_BUCKET_CONNECTION_SECONDS": "1e9"}, (256, 300.0, 86400.0)),
    ({"TRAILGREP_BUCKET_IDLE_CONNECTIONS": "many", "TRAILGREP_BUCKET_IDLE_SECONDS": "nan",
      "TRAILGREP_BUCKET_CONNECTION_SECONDS": "nan"}, (16, 4.0, 300.0)),
    ({"TRAILGREP_BUCKET_IDLE_CONNECTIONS": " 8 ", "TRAILGREP_BUCKET_IDLE_SECONDS": "long",
      "TRAILGREP_BUCKET_CONNECTION_SECONDS": "ever"}, (8, 4.0, 300.0)),
])
def test_the_limits_come_from_the_environment(environ, expected):
    assert limits(environ) == expected


# -- threads and processes -------------------------------------------------------------


def test_threads_get_their_own_answers_over_few_connections(store, pool):
    served = store(lambda connection, number, request: [answer(request[1].encode("ascii") * 50)])
    wrong = []

    def work(thread):
        for number in range(60):
            path = "/b/%d/%d" % (thread, number)
            try:
                if get(pool, served, path).read() != path.encode("ascii") * 50:
                    wrong.append(path)
            except Exception as err:  # noqa: BLE001
                wrong.append("%s: %r" % (path, err))

    threads = [threading.Thread(target=work, args=(thread,)) for thread in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert wrong == []
    assert len(served.seen) == 480 and served.accepted <= 8
    found = pool.counts()
    assert found["opened"] == served.accepted and found["used_again"] == 480 - served.accepted


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork here")
@pytest.mark.filterwarnings("ignore:.*fork.*:DeprecationWarning")
def test_a_forked_process_starts_without_the_connections_of_its_parent(store, pool):
    served = store(lambda connection, number, request: [answer(b"%d" % (connection,))])
    assert get(pool, served).read() == b"1"
    read, write = os.pipe()
    child = os.fork()
    if child == 0:
        code = 1
        try:
            found = get(pool, served).read()
            os.write(write, found + b" " + str(pool.counts()["idle"]).encode("ascii"))
            code = 0
        finally:
            os._exit(code)
    os.close(write)
    _, status = os.waitpid(child, 0)
    said = os.read(read, 100)
    os.close(read)
    assert status == 0 and said == b"2 1"           # a connection of its own
    assert get(pool, served).read() == b"1"         # and the parent's still works
    assert served.accepted == 2


# -- the clients -----------------------------------------------------------------------


def test_the_clients_of_a_bucket_keep_their_connections():
    from trailgrep.aws.s3 import S3Client
    from trailgrep.objstore.azure import AzureBlobClient

    assert S3Client(region="us-east-1", credentials=keys())._transport is pooled_transport
    assert AzureBlobClient("account", key="a2V5")._transport is pooled_transport


def keys():
    from trailgrep.aws.credentials import Credentials

    return Credentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")


def client(served, transport, attempts=4):
    from trailgrep.aws.s3 import S3Client

    return S3Client(region="us-east-1", credentials=keys(), endpoint=served.url,
                    transport=transport, max_attempts=attempts, sleep=lambda seconds: None,
                    timeout=5.0)


def test_a_conditional_write_that_met_a_dead_kept_connection_is_sent_again_by_the_client(
        store, pool):
    served = store(closes_on_the_second())
    s3 = client(served, pool.send)
    assert s3.get_object(Bucket="b", Key="k")["Body"].read() == b"GET"
    s3.put_object(Bucket="b", Key="k", Body=b"abc", IfNoneMatch="*")
    puts = [request for request in served.seen if request[1] == "PUT"]
    # Twice, as after any failure of a connection: once lost with the connection, once
    # by the client, signed anew, on a new connection. The pool sent nothing itself.
    assert [request[0] for request in puts] == [1, 2]
    assert all(request[3]["if-none-match"] == "*" for request in puts)
    assert pool.counts()["sent_again"] == 0


def test_an_object_whose_body_breaks_off_is_read_on_over_another_connection(store, pool):
    whole = bytes(bytearray(range(256))) * 40

    def script(connection, number, request):
        headers = ['ETag: "v1"']
        wanted = request[2].get("range")
        if wanted is None:
            return [answer(whole, headers=headers)[:-6000], CLOSE]
        first = int(wanted.split("=")[1].split("-")[0])
        return [answer(whole[first:], "206 Partial Content", headers + [
            "Content-Range: bytes %d-%d/%d" % (first, len(whole) - 1, len(whole))])]

    served = store(script)
    s3 = client(served, pool.send)
    assert s3.get_object(Bucket="b", Key="k")["Body"].read() == whole
    assert served.accepted == 2
    assert served.seen[1][3]["if-match"] == '"v1"'
    # The connection that broke was not kept; the one of the rest is.
    assert pool.counts()["idle"] == 1
    assert s3.head_object(Bucket="b", Key="k")["ETag"] == '"v1"'
    assert served.accepted == 2


# -- TLS -------------------------------------------------------------------------------

OPENSSL = shutil.which("openssl")
needs_openssl = pytest.mark.skipif(OPENSSL is None, reason="the openssl program is not installed")
VERSIONS = [ssl.TLSVersion.TLSv1_2] + ([ssl.TLSVersion.TLSv1_3] if ssl.HAS_TLSv1_3 else [])


@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    """A throwaway self-signed certificate for 127.0.0.1 and its key, made by the openssl
    program. The files are not named .pem or .key, so nothing mistakes them for real."""
    folder = tmp_path_factory.mktemp("store-tls")
    cert, key, settings = (str(folder / "store.crt"), str(folder / "store-key.txt"),
                           str(folder / "openssl.cnf"))
    with open(settings, "w") as out:
        out.write("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
                  "[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\n")
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", cert, "-days", "2", "-config", settings],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=60)
    return cert, key


def tls_store(store, pair, version, script=None):
    """A store that speaks TLS of one version, and a pool that trusts its certificate."""
    served_by = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    served_by.load_cert_chain(pair[0], pair[1])
    served_by.minimum_version = served_by.maximum_version = version
    trusted = ssl.create_default_context(cafile=pair[0])

    def connect(scheme, host, port, timeout):
        assert scheme == "https"
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=trusted)

    return store(script, served_by), Pool(connections=16, seconds=30.0, connect=connect)


@needs_openssl
@pytest.mark.parametrize("version", VERSIONS)
def test_requests_over_tls_go_over_one_connection(store, pair, version):
    served, pool = tls_store(store, pair, version, lambda connection, number, request:
                             [answer(request[1].encode("ascii"))])
    for number in range(5):
        time.sleep(0.05)        # whatever the store says after the handshake has arrived
        assert get(pool, served, "/b/%d" % (number,)).read() == b"/b/%d" % (number,)
    kept = pool._idle[("https", "127.0.0.1", served.port)][0][0]
    assert kept.sock.version() == {ssl.TLSVersion.TLSv1_2: "TLSv1.2",
                                   ssl.TLSVersion.TLSv1_3: "TLSv1.3"}[version]
    assert served.accepted == 1
    found = pool.counts()
    assert (found["opened"], found["used_again"], found["found_closed"]) == (1, 4, 0)
    pool.close()


@needs_openssl
@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("how", ["close", "goodbye"])
def test_a_tls_connection_the_store_ended_while_it_was_kept_is_not_used(store, pair, version,
                                                                         how):
    served, pool = tls_store(store, pair, version, lambda connection, number, request:
                             [answer(), GOODBYE] if how == "goodbye" else [answer()])
    assert get(pool, served).read() == b"ok"
    kept = pool._idle[("https", "127.0.0.1", served.port)][0][0]
    if how == "close":
        served.drop()
    assert settle(lambda: pooling._gone(kept))
    for method in ("GET", "PUT"):
        assert pool.send(Request(method, served.url + "/k", body=None if method == "GET"
                                 else b"abc", timeout=5.0)).status == 200
        if how == "close":
            served.drop()
            time.sleep(0.2)
    found = pool.counts()
    assert found["failed_on_kept"] == 0 and found["sent_again"] == 0
    assert served.methods() == ["GET", "GET", "PUT"]
    pool.close()


@needs_openssl
@pytest.mark.parametrize("version", VERSIONS)
def test_over_tls_a_read_on_a_dead_kept_connection_is_sent_once_more_and_a_write_is_not(
        store, pair, version):
    served, pool = tls_store(store, pair, version, closes_every_second())
    assert get(pool, served).read() == b"GET"
    assert get(pool, served).read() == b"GET"               # lost once, sent once more
    assert [request[0] for request in served.seen] == [1, 1, 2]
    with pytest.raises(TransportError):
        pool.send(Request("PUT", served.url + "/k", body=b"abc", timeout=5.0))
    assert pool.send(Request("PUT", served.url + "/k", body=b"abc", timeout=5.0)).read() == b"PUT"
    found = pool.counts()
    assert (found["sent_again"], found["failed_on_kept"]) == (1, 1)
    pool.close()


@needs_openssl
def test_a_certificate_that_is_not_trusted_is_a_transport_error(store, pair):
    served, _ = tls_store(store, pair, VERSIONS[-1])
    pool = Pool(connections=16, seconds=30.0)       # trusts what the machine trusts
    with pytest.raises(TransportError) as failure:
        get(pool, served, "/b/k?X-Amz-Signature=secret")
    assert "secret" not in str(failure.value)
    assert pool.counts()["idle"] == 0
