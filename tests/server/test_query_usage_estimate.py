"""The bytes a query read are an estimate made from the engine's index statistics.

Reading those statistics is a call to the engine, and on a slow store it can take
longer than the query itself. It is made away from the query: an answer never waits for
it past the search deadline, a size that is remembered answers at once while it is read
again, and a query whose statistics are not there in time is recorded without bytes.
"""

import threading
import time

import pytest
from server_testlib import Client, audit_events, header, make_app, make_engine

from trailgrep.auth import Principal
from trailgrep.server.app import EVENT_SIZE_SECONDS


class Sized(object):
    """The fake engine plus index statistics that can be slow, change or fail."""

    def __init__(self, bytes_per_event=250):
        self.inner = make_engine()
        self.described = []
        self.size = bytes_per_event
        self.fail = False
        self.open = threading.Event()       # cleared: the store does not answer
        self.open.set()
        self.asked = threading.Event()

    def describe(self, name):
        self.described.append(name)
        self.asked.set()
        if not self.open.wait(20):
            raise OSError("the store never answered")
        if self.fail:
            raise OSError("the store is away")
        return {"num_published_docs": 1000,
                "size_published_docs_uncompressed": 1000 * self.size}

    def __getattr__(self, name):
        return getattr(self.inner, name)


def run_query(app, request):
    body = request.json_object()
    result = app.query(request, body.get("query"), body.get("start"), body.get("end"))
    return {"events": result.events, "meta": result.meta}


def in_time(engine, call, seconds):
    """What `call` returns, when it returns within `seconds`. A call that hangs fails
    the test, and the store is opened so that its thread ends."""
    box = {}

    def work():
        try:
            box["value"] = call()
        except BaseException as err:  # noqa: BLE001 - handed to the test below
            box["error"] = err

    thread = threading.Thread(target=work, daemon=True)
    began = time.monotonic()
    thread.start()
    thread.join(seconds)
    took = time.monotonic() - began
    if thread.is_alive():
        engine.open.set()
        thread.join(5)
        pytest.fail("the answer waited for the index statistics (more than %.1f s)" % seconds)
    if "error" in box:
        raise box["error"]
    return box["value"], took


def usage_of(app):
    """What one query recorded: `{metric: amount}`."""
    found = {}
    for event in app.drain_usage(1000):
        found[event["metric"]] = found.get(event["metric"], 0) + event["amount"]
    return found


def ask(app):
    """Run one query as the server itself and say what it recorded."""
    app.drain_usage(1000)
    app.query(Principal.system(), "team=a")
    return usage_of(app)


def ask_until(app, wanted, seconds=3.0):
    """Ask until a query records `wanted` bytes for each event it read."""
    until = time.monotonic() + seconds
    while True:
        found = ask(app)
        if found.get("bytes_scanned") == wanted * found["events_scanned"]:
            return found
        if time.monotonic() > until:
            pytest.fail("no query recorded %d bytes an event: %r" % (wanted, found))
        time.sleep(0.02)


def test_an_answer_does_not_wait_for_index_statistics_past_the_search_deadline(tmp_path):
    """The store is slow after the search is done: the statistics of the two indexes
    the query read do not come. The answer is there when the search deadline is."""
    engine = Sized()
    engine.open.clear()
    app = make_app(tmp_path, engine=engine, config={"search_timeout_seconds": 0.5})
    try:
        app.router.post("/v1/query", run_query, permission="query:run")
        admin = Client(app)
        admin.setup()
        app.drain_usage(1000)
        answer, took = in_time(engine, lambda: admin.post("/v1/query", {"query": "team=a"}), 6.0)
        assert answer.status == 200 and len(answer.json_body()["events"]) == 4
        assert took < 3.0, "the answer came %.1f s after a deadline of 0.5 s" % took
        # Both indexes are asked about side by side: the second is not left for later.
        assert sorted(engine.described) == ["main", "other"]
        # What could not be had in time is left out, not invented.
        detail, = [event["detail"] for event in audit_events(app)
                   if event["action"] == "query.run"
                   and event["detail"].get("request_id") == header(answer, "x-request-id")]
        assert detail["events_scanned"] > 0
        assert "bytes_scanned" not in detail and "bytes_scanned_estimated" not in detail
        found = usage_of(app)
        assert found["queries_run"] == 1 and found["events_scanned"] == detail["events_scanned"]
        assert "bytes_scanned" not in found

        # The statistics arrive behind the query's back, and the next one has them.
        engine.open.set()
        ask_until(app, 250)
        assert sorted(engine.described) == ["main", "other"], "an index was read twice"
    finally:
        engine.open.set()
        app.close()


def test_statistics_that_come_in_time_are_in_the_answer_that_asked(tmp_path):
    """A store that answers as usual: the first query of an index has its bytes."""
    engine = Sized()
    app = make_app(tmp_path, engine=engine, config={"search_timeout_seconds": 5})
    try:
        found = ask(app)
        assert found["bytes_scanned"] == 250 * found["events_scanned"] > 0
        assert sorted(engine.described) == ["main", "other"]
        ask(app)
        assert len(engine.described) == 2                   # the sizes are remembered
    finally:
        app.close()


def test_an_old_size_answers_at_once_while_the_statistics_are_read_again(tmp_path, clock):
    engine = Sized(250)
    app = make_app(tmp_path, clock=clock, engine=engine, config={"search_timeout_seconds": 5})
    try:
        assert ask(app)["bytes_scanned"] > 0
        clock.advance(EVENT_SIZE_SECONDS + 1)
        engine.size = 400
        engine.open.clear()
        engine.asked.clear()
        # The deadline is 5 s away and the store is silent: the size the server has is
        # used and nobody waits (a query that did would not be back within 3 s).
        for _ in range(3):
            found, _ = in_time(engine, lambda: ask(app), 3.0)
            assert found["bytes_scanned"] == 250 * found["events_scanned"]
        assert engine.asked.wait(2), "the statistics were not read again"
        engine.open.set()
        ask_until(app, 400)
        # One more read for each index, however many queries asked meanwhile.
        assert sorted(engine.described) == ["main", "main", "other", "other"]
    finally:
        engine.open.set()
        app.close()


def test_a_read_that_fails_keeps_the_size_it_had(tmp_path, clock):
    engine = Sized(250)
    app = make_app(tmp_path, clock=clock, engine=engine, config={"search_timeout_seconds": 5})
    try:
        assert ask(app)["bytes_scanned"] > 0
        clock.advance(EVENT_SIZE_SECONDS + 1)
        engine.fail = True
        # Queries for half a second, and for as long as the two reads take to begin.
        until = time.monotonic() + 0.5
        while time.monotonic() < until or len(engine.described) < 4:
            assert time.monotonic() < until + 10, "the statistics were not read again"
            found = ask(app)
            assert found["bytes_scanned"] == 250 * found["events_scanned"], \
                "a store that did not answer once took the estimate away"
            time.sleep(0.02)
        assert len(engine.described) == 4, "a failed read is not repeated for every query"
        # It is read again when it is old again, and a store that is back is believed.
        engine.fail = False
        engine.size = 400
        clock.advance(EVENT_SIZE_SECONDS + 1)
        ask_until(app, 400)
        assert len(engine.described) == 6
    finally:
        app.close()


def test_queries_at_once_read_the_statistics_of_an_index_once(tmp_path):
    engine = Sized()
    engine.open.clear()
    app = make_app(tmp_path, engine=engine, config={"search_timeout_seconds": 0.5,
                                                    "search_max_concurrent": 8})
    try:
        done = []

        def one():
            app.query(Principal.system(), "team=a")
            done.append(1)

        threads = [threading.Thread(target=one, daemon=True) for _ in range(6)]
        began = time.monotonic()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(6)
        took = time.monotonic() - began
        if len(done) != 6:
            engine.open.set()
            pytest.fail("%d of 6 queries waited for the index statistics" % (6 - len(done)))
        assert took < 3.0
        assert sorted(engine.described) == ["main", "other"]
    finally:
        engine.open.set()
        app.close()
