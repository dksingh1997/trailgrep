"""The usage events a server holds in memory itself when it stops.

`App.record_usage` hands an event to the `sysindex` service, which buffers it and
keeps it at a stop (`test_sysindex_stop_keeps.py`). A process that has no such service
(its module did not load, or the app was built without it) keeps the event in a list
of its own, in memory, until a service takes it. A stop ended that list with the
process: the daily counters of the store had the usage, the `_usage` index never got
the events.

Now the stop writes what is in that list to the store, the way the service leaves its
own buffer, and the service of the server that runs next writes it to `_usage`. What
cannot be kept is counted and said in the log.
"""

import pytest

pytest.importorskip("trailgrep.server")

from trailgrep.server import App                          # noqa: E402
from trailgrep.store import outbox as outbox_module       # noqa: E402
from trailgrep.store.outbox import Outbox                 # noqa: E402
from trailgrep.sysindex import service as service_module  # noqa: E402
from trailgrep.sysindex.service import KEPT_TOPIC      # noqa: E402

from sysindex_testlib import Clock, FlakyEngine           # noqa: E402

LOST = "trailgrep_usage_events_lost_total"
SERVICE = ("trailgrep.sysindex.service",)


@pytest.fixture
def clock():
    return Clock()


def _app(tmp_path, engine, clock, logs, services=()):
    return App({"data_dir": str(tmp_path / "data"), "scheduler": False}, engine=engine,
               clock=clock, log=logs.append, route_modules=("core",),
               service_modules=services, auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})


def _amounts(engine):
    return sorted(event["amount"] for event in engine.events("usage"))


def _waiting(app):
    return Outbox(app.store).backlog(KEPT_TOPIC + "usage")


def _lost(app):
    return app.metrics.value(LOST) or 0


def _next_server(tmp_path, engine, clock, logs):
    """The server that runs next on the same data directory, with the service."""
    app = _app(tmp_path, engine, clock, logs, SERVICE)
    app.start()
    return app


def test_usage_that_waits_in_memory_at_a_stop_is_written_by_the_next_server(
        tmp_path, clock):
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs)
    app.start()
    for n in range(3):
        app.record_usage("queries", n + 1, actor="usr_%d" % n, source="api")
    app.close()
    assert app.drain_usage() == [] and _lost(app) == 0

    later = _next_server(tmp_path, engine, clock, logs)
    try:
        assert _waiting(later) == 1
        service = later.service("sysindex")
        assert service.tick(clock.advance(5))["restored"] == 3
        assert _amounts(engine) == [1, 2, 3]
        assert sorted(event["actor"]["id"] for event in engine.events("usage")) == [
            "usr_0", "usr_1", "usr_2"]
        assert {event["metric"] for event in engine.events("usage")} == {"queries_run"}
        assert service.tick(clock.advance(5))["restored"] == 0 and _waiting(later) == 0
        assert _amounts(engine) == [1, 2, 3]
    finally:
        later.close()


def test_a_second_stop_keeps_nothing_again(tmp_path, clock):
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs)
    app.start()
    app.record_usage("queries", 1, source="api")
    app.stop()
    assert _waiting(app) == 1
    app.stop()
    app.start()
    app.stop()                          # nothing waits in memory this time
    assert _waiting(app) == 1
    app.close()


def test_a_stop_that_cannot_keep_the_usage_counts_it_and_says_so(
        tmp_path, clock, monkeypatch):
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs)
    app.start()
    for n in range(3):
        app.record_usage("queries", n + 1, source="api")

    def broken(self, topic, body, now=None):
        raise RuntimeError("the disk is full 4711")
    monkeypatch.setattr(outbox_module.Outbox, "add", broken)
    app.stop()                          # it does not raise
    monkeypatch.undo()
    assert _lost(app) == 3 and _waiting(app) == 0
    assert any("were not kept" in line and "4711" in line for line in logs), logs
    assert any("3 usage events that waited in memory were lost" in line for line in logs)
    app.close()


def test_a_failure_in_the_middle_keeps_nothing_and_counts_all(
        tmp_path, clock, monkeypatch):
    """All or nothing: a count of what was lost that is true needs no half result."""
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs)
    app.start()
    for n in range(5):
        app.record_usage("queries", n + 1, source="api")
    monkeypatch.setattr(service_module, "KEPT_EVENTS", 2)        # three messages
    real, calls = outbox_module.Outbox.add, []

    def second_fails(self, topic, body, now=None):
        calls.append(topic)
        if len(calls) == 2:
            raise RuntimeError("the disk is full 4711")
        return real(self, topic, body, now)
    monkeypatch.setattr(outbox_module.Outbox, "add", second_fails)
    app.stop()
    monkeypatch.undo()
    assert len(calls) == 2 and _waiting(app) == 0 and _lost(app) == 5
    app.close()


def test_an_event_that_has_no_place_in_the_index_is_counted_and_the_rest_is_kept(
        tmp_path, clock):
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs)
    app.start()
    app.record_usage("queries", 1, source="api")
    app.record_usage("queries", -5, source="api")       # no amount of the index
    app.record_usage("queries", 2, source="api")
    app.close()
    assert _lost(app) == 1
    assert any("1 usage events that waited in memory were lost" in line for line in logs)

    later = _next_server(tmp_path, engine, clock, logs)
    try:
        assert later.service("sysindex").tick(clock.advance(5))["restored"] == 2
        assert _amounts(engine) == [1, 2]
    finally:
        later.close()


def test_many_events_are_kept_in_several_messages_and_all_of_them_are_written(
        tmp_path, clock, monkeypatch):
    monkeypatch.setattr(service_module, "KEPT_EVENTS", 4)
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs)
    app.start()
    for n in range(10):
        app.record_usage("queries", n + 1, source="api")
    app.close()

    later = _next_server(tmp_path, engine, clock, logs)
    try:
        assert _waiting(later) == 3
        assert later.service("sysindex").tick(clock.advance(5))["restored"] == 10
        assert _amounts(engine) == list(range(1, 11)) and _waiting(later) == 0
    finally:
        later.close()


def test_with_the_service_nothing_waits_in_memory_and_a_stop_adds_no_message(
        tmp_path, clock):
    """The guard: the service takes every event itself and keeps its own buffer."""
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs, SERVICE)
    app.start()
    for n in range(3):
        app.record_usage("queries", n + 1, source="api")
    assert app.drain_usage() == []
    app.stop()
    assert _amounts(engine) == [1, 2, 3] and _waiting(app) == 0 and _lost(app) == 0
    app.close()


def test_keep_usage_gives_each_event_an_id_of_its_own(tmp_path, clock):
    engine, logs = FlakyEngine(), []
    app = _app(tmp_path, engine, clock, logs)
    keep_usage = service_module.keep_usage
    same = {"metric": "queries_run", "amount": 1, "source": "api"}
    assert keep_usage(app.store, [dict(same), dict(same)], clock()) == 2
    assert keep_usage(app.store, [dict(same)], clock()) == 1
    found = [event["_id"] for row in Outbox(app.store).take(KEPT_TOPIC + "usage", 10)
             for event in row["body"]["events"]]
    assert len(found) == 3 and len(set(found)) == 3
    app.close()
