"""The look at the search nodes that `trailgrep engine show` prints ends, whatever a
node does.

The timeout of a request to a node is for each step of it: the connection, each read. A
node that takes the connection and then sends its answer a byte at a time never runs
into it. `RemoteFan.survey` waited for every node with no limit of its own, so it
waited for as long as such a node went on, and the thread that asked the node was held
for as long: the command printed nothing, and a process whose threads are not done does
not end.

Two kinds of node here. `Silent` stands in for the request: it is connected and waits
for an answer until the request is given up, the way a real one ends when its socket
is shut under it; nothing sleeps. `Dripping` is a real socket on the loopback address
that sends a byte at a time, asked by `trailgrep engine show` as a process of its own.
"""

import http.client
import itertools
import json
import os
import re
import socket
import subprocess
import sys
import threading

import pytest

from trailgrep.cluster import remotefan
from trailgrep.cluster.remotefan import RemoteFan

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = b"a-key-for-these-tests-only"
LONG = 30.0                                 # what a test waits before it fails
FIRST, SECOND, THIRD = ("http://10.0.0.5:8291", "http://10.0.0.6:8291",
                        "http://10.0.0.7:8291")
SAID = {"ok": True, "role": "search", "ready": True, "workers": 3}


def within(call, seconds=LONG):
    """What `call` returns, asked on a thread of its own: a call that does not come
    back fails the test and does not hang it."""
    box = []

    def run():
        try:
            box.append((call(), None))
        except Exception as err:  # noqa: BLE001 - what it raised is said below
            box.append((None, err))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    assert box, "it has not come back after %d seconds" % seconds
    value, error = box[0]
    if error is not None:
        raise error
    return value


class Connection(object):
    def __init__(self, sock):
        self.sock = sock


class Silent(object):
    """In the place of `RemoteFan._request`. A node in `answers` says what is there. Any
    other takes the connection and says nothing: the request waits until it is given
    up, or until the test is over."""

    def __init__(self, answers=()):
        self.answers = dict(answers)
        self.asked = []                         # the place of every request, in order
        self.ended = threading.Semaphore(0)     # one for every request that came back
        self._ends = []
        self._over = False
        self._lock = threading.Lock()

    def __call__(self, host, port, secure, method, path, body, headers, timeout,
                 call=None, **_):
        with self._lock:
            self.asked.append("%s:%d" % (host, port))
        said = self.answers.get("%s:%d" % (host, port))
        if said is not None:
            return 200, None, json.dumps(said).encode("utf-8")
        ours, theirs = socket.socketpair()
        with self._lock:
            if self._over:                      # asked after the test: nobody is there
                theirs.close()
            else:
                self._ends.append(theirs)
        try:
            if call is not None:
                call.attach(Connection(ours))
            ours.recv(1)                        # nothing comes: the socket is shut
            raise http.client.RemoteDisconnected("the node said nothing")
        finally:
            ours.close()
            self.ended.release()

    def came_back(self, requests):
        """Whether that many requests have ended."""
        return all(self.ended.acquire(timeout=LONG) for _ in range(requests))

    def stop(self):
        """End every request that waits, and whatever is asked from now on."""
        with self._lock:
            self._over = True
            ends, self._ends = self._ends, []
        for end in ends:
            end.close()


@pytest.fixture
def silent(monkeypatch):
    """A look takes 0.03 seconds here: the request is not a real one, so the two numbers
    are only the time the nodes have together."""
    monkeypatch.setattr(remotefan, "_HEALTH_TIMEOUT", 0.01)
    monkeypatch.setattr(remotefan, "_TICK", 0.01)
    node = Silent()
    yield node
    node.stop()


def fan_of(silent, *addresses):
    fan = RemoteFan(list(addresses), KEY)
    fan._request = silent
    return fan


def row(address, **said):
    found = {"address": address, "node": address[len("http://"):], "answers": False,
             "ready": False, "workers": 0}
    found.update(said)
    return found


def test_the_look_ends_and_lists_a_node_that_never_answers_as_not_answering(silent):
    silent.answers[FIRST[len("http://"):]] = SAID
    fan = fan_of(silent, FIRST, SECOND, THIRD)
    try:
        found = within(fan.survey)
    finally:
        fan.close()
    assert found == [row(FIRST, answers=True, ready=True, workers=3), row(SECOND),
                     row(THIRD)]


def test_the_request_to_a_node_that_never_answers_is_given_up(silent):
    """Its thread is free again: it is not held for as long as the node goes on."""
    fan = fan_of(silent, FIRST, SECOND)
    try:
        within(fan.survey)
        assert silent.came_back(2), "a request is still waiting for its node"
        workers = list(fan._pool()._threads)
    finally:
        fan.close()
    for worker in workers:
        worker.join(LONG)
    assert workers and not any(worker.is_alive() for worker in workers)


def test_a_look_after_one_that_gave_a_node_up_asks_every_node_again(silent):
    fan = fan_of(silent, FIRST, SECOND)
    try:
        assert within(fan.survey) == [row(FIRST), row(SECOND)]
        assert silent.came_back(2)
        silent.answers[SECOND[len("http://"):]] = SAID
        assert within(fan.survey) == [row(FIRST),
                                      row(SECOND, answers=True, ready=True, workers=3)]
        assert len(silent.asked) == 4
    finally:
        fan.close()


def test_a_node_that_no_thread_was_free_to_ask_is_listed_as_not_asked(silent, monkeypatch):
    """One thread, and the first node holds it for the whole look. Nothing is known of
    the second: it is not said to be down, and it is not asked once the look is over."""
    monkeypatch.setattr(remotefan, "_MAX_THREADS", 1)
    fan = fan_of(silent, FIRST, SECOND)
    try:
        found = within(fan.survey)
        assert found == [row(FIRST), row(SECOND, asked=False)]
        assert silent.came_back(1)
        workers = list(fan._pool()._threads)
    finally:
        fan.close()
    for worker in workers:
        worker.join(LONG)
    assert not any(worker.is_alive() for worker in workers)
    assert silent.asked == [FIRST[len("http://"):]]


def test_nodes_that_answer_are_listed_as_before_and_nothing_is_given_up(silent):
    silent.answers.update({FIRST[len("http://"):]: SAID,
                           SECOND[len("http://"):]: dict(SAID, ready=False, workers=1),
                           THIRD[len("http://"):]: {"ok": True, "role": "ingest"}})
    fan = fan_of(silent, FIRST, SECOND, THIRD)
    try:
        found = within(fan.survey)
    finally:
        fan.close()
    assert found == [row(FIRST, answers=True, ready=True, workers=3),
                     row(SECOND, answers=True, ready=False, workers=1), row(THIRD)]
    assert all("asked" not in node for node in found)


# ----------------------------------------------------------------- a real socket


class Dripping(object):
    """A socket on the loopback address that takes one connection, reads the request and
    answers a byte at a time, far more often than the timeout of a step, for as long as
    it is listened to."""

    PAUSE = 0.02

    def __init__(self):
        try:
            self.listener = socket.create_server(("127.0.0.1", 0))
        except PermissionError as err:
            pytest.skip("a port on 127.0.0.1 cannot be bound here (%s); run this file "
                        "outside the sandbox" % (err,))
        self.url = "http://127.0.0.1:%d" % self.listener.getsockname()[1]
        self.place = self.url[len("http://"):]
        self.sent = 0
        self.over, self.hung_up = threading.Event(), threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            taken, _ = self.listener.accept()
        except OSError:
            return
        with taken:
            try:
                asked = b""
                while b"\r\n\r\n" not in asked:
                    more = taken.recv(4096)
                    if not more:
                        return
                    asked += more
                answer = itertools.chain(b"HTTP/1.1 200 OK\r\nX-Slow: ",
                                         itertools.repeat(ord("a")))
                for byte in answer:
                    if self.over.wait(self.PAUSE):
                        return
                    taken.sendall(bytes([byte]))
                    self.sent += 1
            except OSError:                     # the other end is gone
                self.hung_up.set()

    def stop(self):
        self.over.set()
        self.listener.close()


def test_engine_show_as_a_process_ends_while_a_node_sends_a_byte_at_a_time(tmp_path):
    """The whole path, as a shell runs it: the command prints what it found and the
    process ends, with the settings as they are when nothing is set."""
    node = Dripping()
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.path.join(REPO, "src"),
           "PYTHONDONTWRITEBYTECODE": "1",
           "TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef",
           "TRAILGREP_CLUSTER_KEY": KEY.decode("ascii"),
           "TRAILGREP_CHUNK_SEARCH_NODES": node.url}
    process = subprocess.Popen([sys.executable, "-m", "trailgrep", "engine", "show",
                                "--data-dir", str(tmp_path / "data")], env=env,
                               cwd=str(tmp_path), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    try:
        out, err = process.communicate(timeout=60.0)
    except subprocess.TimeoutExpired:
        process.kill()
        out, err = process.communicate()
        pytest.fail("the command had not ended after a minute; it printed %r and %r"
                    % (out, err))
    finally:
        hung_up = node.hung_up.wait(LONG)
        node.stop()
    rows = [re.split(r"\s{2,}", line, 1) for line in out.decode("utf-8").splitlines()]
    assert process.returncode == 0, err
    assert ["answers", "yes"] in rows
    assert ["search nodes", "0 of 1 answer"] in rows
    assert ["search node", "%s (%s): does not answer" % (node.url, node.place)] in rows
    # It was a node that went on answering, and the request to it was ended.
    assert node.sent > 20 and hung_up
