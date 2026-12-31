"""What is buffered for the built-in indexes when the server stops is not lost with it.

The buffer of the writer is memory. `stop` made one more round, and when the engine
was away at that moment (a deploy during an outage) everything buffered for `_usage`
and `_detections` went with the process, and so did the count of what had been
dropped before. The only line in the log said that the writes "will be retried".

Now the service hands what is not written to the store when it stops, and the tick of
the server that runs next writes it to its index from there: a request the engine
could not tell of with what `resolve` takes, so it is asked about and not sent again
on a guess. What cannot be kept is said in the log, and a loss that is counted reaches
`_audit` after the restart through the audit outbox of the store.

What a kill does to a message on its way from the store to the index is in
`test_sysindex_kept_restart.py`.
"""

import json
import threading

import pytest

pytest.importorskip("trailgrep.server")

from trailgrep.engine import EngineError                  # noqa: E402
from trailgrep.server import App                          # noqa: E402
from trailgrep.store import Store                         # noqa: E402
from trailgrep.store import outbox as outbox_module       # noqa: E402
from trailgrep.sysindex import service as service_module  # noqa: E402
from trailgrep.sysindex.events import finish, usage_event  # noqa: E402
from trailgrep.sysindex.service import SysIndexService    # noqa: E402

from sysindex_testlib import T0, Clock, FlakyEngine, usage  # noqa: E402

SECRET = "test-secret-key-not-real-000005"


class Unsure(FlakyEngine):
    """The first write to `usage` ends with "I cannot tell whether this is stored"
    (it is, when `stores`). `resolve` answers `verdict`."""

    def __init__(self, stores=True):
        FlakyEngine.__init__(self)
        self.stores = stores
        self.unsure = True
        self.verdict = None
        self.asked = 0

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        if name == "usage" and self.unsure and not self.down:
            self.unsure = False
            if self.stores:
                FlakyEngine.ingest(self, name, events, commit, retries)
            err = EngineError("the index could not be looked at after the write", status=503)
            err.unknown = True
            err.pending = {"kind": "index", "segments": ["s1"], "accepted": len(events),
                           "rejected": 0}
            raise err
        return FlakyEngine.ingest(self, name, events, commit, retries)

    def resolve(self, name, pending):
        self.asked += 1
        return self.verdict


class Server(object):
    """One server process on a data directory: a handle of the store and a service.
    `engine` stands for the index folder, which outlives the process."""

    def __init__(self, path, engine, clock, logs, **options):
        self.store = Store(path, secret_key=SECRET, clock=clock)
        self.service = SysIndexService(self.store, engine, now=clock, log=logs.append,
                                       **options)
        self.service.start()

    def stop(self):
        self.service.stop()
        self.store.close()


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def path(tmp_path):
    return str(tmp_path / "trailgrep.db")


def _amounts(engine, index="usage"):
    return [event["amount"] for event in engine.events(index)]


def _reported(engine):
    return [event["detail"].get("dropped", 0) for event in engine.events("audit")
            if event["action"] == "sysindex.drop"]


def _restart(path, engine, clock, logs, ticks=3, **options):
    server = Server(path, engine, clock, logs, **options)
    for _ in range(ticks):
        server.service.tick(clock.advance(5))
    return server


def test_events_buffered_at_a_stop_with_the_engine_away_are_stored_after_the_restart(
        path, clock):
    engine, logs = FlakyEngine(), []
    first = Server(path, engine, clock, logs)
    engine.down = True
    for n in range(4):
        first.service.record_usage("bytes_ingested", 1000 + n, index="main")
        first.service.write_detection({"detection_id": "det-%d" % n, "rule_id": "rule-1",
                                       "title": "test detection %d" % n})
    assert first.service.writer.buffered() == 8
    first.stop()                        # the last round fails: the engine is away
    assert any("kept in the store" in line for line in logs), logs

    engine.down = False
    second = _restart(path, engine, clock, logs)
    stored = len(engine.events("usage")) + len(engine.events("detections"))
    assert stored == 8, (
        "8 events were buffered when the server stopped; after the restart the indexes "
        "hold %d of them and the log says: %r" % (stored, logs))
    assert sorted(_amounts(engine)) == [1000, 1001, 1002, 1003]
    assert len({event["_id"] for event in engine.events("detections")}) == 4
    assert second.service.kept.backlog() == 0 and second.service.writer.buffered() == 0
    second.stop()
    # A third server finds nothing to take, and writes nothing twice.
    third = _restart(path, engine, clock, logs)
    assert len(engine.events("usage")) + len(engine.events("detections")) == 8
    third.stop()


@pytest.mark.parametrize("stored", [True, False])
def test_a_request_the_engine_could_not_tell_of_at_the_stop_is_asked_about_after_the_restart(
        path, clock, stored):
    engine, logs = Unsure(stores=stored), []
    first = Server(path, engine, clock, logs)
    for n in range(3):
        first.service.write_usage(usage(n))
    assert first.service.tick(clock.advance(5))["flushed"] is False
    assert first.service.stats()["held"] == 3
    first.stop()                        # the engine still cannot say
    assert first.service.stats()["held"] == 0

    engine.verdict, asked = stored, engine.asked
    second = _restart(path, engine, clock, logs)
    assert engine.asked > asked, "the request was not asked about after the restart"
    assert sorted(_amounts(engine)) == [1000, 1001, 1002], (
        "stored %s before the stop: the index holds %r" % (stored, _amounts(engine)))
    assert second.service.stats()["held"] == 0 and second.service.kept.backlog() == 0
    second.stop()


def test_what_the_store_does_not_take_stays_with_the_server_and_the_log_says_so(
        path, clock, monkeypatch):
    engine, logs = FlakyEngine(), []
    server = Server(path, engine, clock, logs)
    engine.down = True
    for n in range(3):
        server.service.write_usage(usage(n))

    def away(topic, body, now=None):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(server.service.kept, "add", away)
    server.service.stop()
    assert any("3 events of the usage index could not be kept" in line and "lost" in line
               for line in logs), logs
    # A server that goes on (it lost the worker lease, not its life) still has them.
    assert server.service.writer.buffered() == 3
    engine.down = False
    assert server.service.flush() is True
    assert _amounts(engine) == [1000, 1001, 1002]
    server.store.close()


def test_losses_counted_before_the_stop_are_reported_after_the_restart(path, clock):
    engine, logs = FlakyEngine(), []
    first = Server(path, engine, clock, logs, max_events=2, flush_events=100)
    engine.down = True
    for n in range(5):
        first.service.write_usage(usage(n))         # 3 dropped, 2 wait
    assert first.service.stats()["indexes"]["usage"]["unreported_dropped"] == 3
    first.stop()
    assert first.service.stats()["indexes"]["usage"]["unreported_dropped"] == 0

    engine.down = False
    second = _restart(path, engine, clock, logs, max_events=2, flush_events=100)
    assert _reported(engine) == [3], "the loss before the stop is in no audit event"
    assert sorted(_amounts(engine)) == [1003, 1004]
    second.stop()
    third = _restart(path, engine, clock, logs)
    assert _reported(engine) == [3]
    third.stop()


def test_an_event_too_large_to_keep_is_counted_and_reported_after_the_restart(
        path, clock, monkeypatch):
    engine, logs = FlakyEngine(), []
    first = Server(path, engine, clock, logs)
    engine.down = True
    for n in range(2):
        first.service.write_usage(usage(n))
    monkeypatch.setattr(outbox_module, "MAX_BODY_BYTES", 64)    # no message fits
    first.stop()
    monkeypatch.undo()
    assert first.service.stats()["dropped"] == 2

    engine.down = False
    second = _restart(path, engine, clock, logs)
    assert (_amounts(engine), _reported(engine)) == ([], [2])
    second.stop()


def test_a_large_buffer_is_kept_in_several_messages_and_is_written_in_order(
        path, clock, monkeypatch):
    monkeypatch.setattr(service_module, "KEPT_EVENTS", 2)       # two events a message
    monkeypatch.setattr(service_module, "KEPT_MESSAGES", 2)     # two messages a tick
    engine, logs = FlakyEngine(), []
    first = Server(path, engine, clock, logs)
    engine.down = True
    for n in range(11):
        first.service.write_usage(usage(n))
    first.stop()

    engine.down = False
    second = Server(path, engine, clock, logs)
    assert second.service.kept.backlog() == 6
    written = [second.service.tick(clock.advance(5))["restored"] for _ in range(4)]
    assert written == [4, 4, 3, 0]
    assert _amounts(engine) == [1000 + n for n in range(11)]
    assert second.service.kept.backlog() == 0
    second.stop()


def test_a_message_the_store_finds_too_large_is_split_and_nothing_is_lost(
        path, clock, monkeypatch):
    engine, logs = FlakyEngine(), []
    first = Server(path, engine, clock, logs)
    engine.down = True
    for n in range(5):
        first.service.write_usage(usage(n))
    # One event fits a message, two do not.
    one = json.dumps({"events": [finish(usage_event(usage(0), T0, "key"), T0)]},
                     separators=(",", ":"), sort_keys=True)
    monkeypatch.setattr(outbox_module, "MAX_BODY_BYTES", len(one) + 80)
    first.stop()
    monkeypatch.undo()
    assert first.service.stats()["dropped"] == 0

    engine.down = False
    second = Server(path, engine, clock, logs)
    assert second.service.kept.backlog() == 5
    assert second.service.tick(clock.advance(5))["restored"] == 5
    assert _amounts(engine) == [1000 + n for n in range(5)]
    second.stop()


def test_a_second_server_finds_nothing_left_of_what_the_first_wrote(path, clock, monkeypatch):
    monkeypatch.setattr(service_module, "KEPT_EVENTS", 2)
    engine, logs = FlakyEngine(), []
    first = Server(path, engine, clock, logs)
    engine.down = True
    for n in range(8):
        first.service.write_usage(usage(n))
    first.stop()

    engine.down = False
    servers = [Server(path, engine, clock, logs) for _ in range(2)]
    assert [server.service.tick(clock.advance(5))["restored"] for server in servers] == [8, 0]
    assert _amounts(engine) == [1000 + n for n in range(8)], "stored twice, or lost"
    for server in servers:
        server.stop()


def test_an_event_that_is_written_from_the_store_is_not_written_again_from_the_buffer(
        path, clock):
    detection = {"detection_id": "det-1", "rule_id": "rule-1", "title": "test detection"}
    engine, logs = FlakyEngine(), []
    first = Server(path, engine, clock, logs)
    engine.down = True
    first.service.write_detection(detection)
    first.stop()

    engine.down = False
    second = Server(path, engine, clock, logs)
    second.service.write_detection(detection)       # the rule fires again after the restart
    assert second.service.tick(clock.advance(5))["restored"] == 1
    assert len(engine.events("detections")) == 1, "the detection is in the index twice"
    assert second.service.writer.buffered() == 0
    second.stop()


def test_a_stop_with_nothing_buffered_keeps_nothing_and_says_nothing(path, clock):
    engine, logs = FlakyEngine(), []
    server = Server(path, engine, clock, logs)
    assert server.service.keep() == 0               # nothing was ever buffered
    server.service.write_usage(usage(0))
    server.service.stop()                           # the round of `stop` writes it
    assert server.service.kept.backlog() == 0 and logs == []
    assert _amounts(engine) == [1000]
    server.store.close()
    again = _restart(path, engine, clock, logs)
    assert _amounts(engine) == [1000] and logs == []
    again.stop()


def test_a_request_that_is_with_the_engine_at_the_stop_is_not_kept_and_not_written_twice(
        path, clock, monkeypatch):
    monkeypatch.setattr(service_module, "STOP_SECONDS", 0.2)
    engine, logs = FlakyEngine(), []
    release, begun = threading.Event(), threading.Event()
    plain = engine.ingest

    def slow(name, events, commit="auto", retries=60):
        if name == "usage":
            begun.set()
            release.wait(60)
        return plain(name, events, commit, retries)

    engine.ingest = slow
    first = Server(path, engine, clock, logs)
    try:
        for n in range(3):
            first.service.write_usage(usage(n))
        first.service.stop()            # the engine has the request and does not answer
        assert begun.is_set() and first.service.kept.backlog() == 0
        assert any("with the engine in a request that has not ended" in line
                   for line in logs), logs
    finally:
        release.set()
    assert first.service.flush() is True            # the request ends: stored once
    first.store.close()
    second = _restart(path, engine, clock, logs)
    assert sorted(_amounts(engine)) == [1000, 1001, 1002]
    second.stop()


# -- a server that does not hold the worker lease ---------------------------------------

def _app(tmp_path, engine, clock, logs):
    return App({"data_dir": str(tmp_path / "data"), "scheduler": False}, engine=engine,
               clock=clock, log=logs.append, route_modules=("core",),
               service_modules=("trailgrep.sysindex.service",),
               auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})


def test_a_server_without_the_worker_lease_keeps_what_it_buffered_when_it_stops(
        tmp_path, clock):
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs)
    app.start()
    app.stop_background()               # the background work is another process's now
    engine.down = True
    for n in range(3):
        app.record_usage("bytes_ingested", 1000 + n, index="main")
    service = app.service("sysindex")
    assert service.writer.buffered() == 3
    app.close()                         # its last flush fails: the engine is away
    assert service.writer.buffered() == 0

    engine.down = False
    app = _app(tmp_path, engine, clock, logs)
    try:
        app.start()
        assert app.service("sysindex").tick(clock.advance(5))["restored"] == 3
        assert sorted(_amounts(engine)) == [1000, 1001, 1002]
    finally:
        app.close()
