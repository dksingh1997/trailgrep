"""The sysindex service does not wait for the engine without a limit: stopping, the
creation of the indexes, a tick. And what the writer waits for is on the metrics page."""

import threading
import time

import pytest

from trailgrep.server import selfmetrics
from trailgrep.store import Store
from trailgrep.sysindex import service as service_module
from trailgrep.sysindex import writer as writer_module
from trailgrep.sysindex.service import SysIndexService

from sysindex_testlib import Clock, FlakyEngine, usage

REQUEST, STOP = 0.5, 0.4
PATIENCE = 10.0


@pytest.fixture(autouse=True)
def limits(monkeypatch):
    monkeypatch.setattr(writer_module, "REQUEST_SECONDS", REQUEST, raising=False)
    monkeypatch.setattr(writer_module, "INLINE_SECONDS", 0.1, raising=False)
    monkeypatch.setattr(service_module, "STOP_SECONDS", STOP, raising=False)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(clock):
    with Store(":memory:", secret_key="test-secret-key-for-sysindex-002", clock=clock) as made:
        yield made


class Hung(FlakyEngine):
    """An engine whose writes, or whose index creations, do not come back until
    `release` is set."""

    def __init__(self, creating=False):
        FlakyEngine.__init__(self)
        self.release = threading.Event()
        self.creating = creating
        self.creations = 0

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        if not self.creating:
            self.release.wait(60)
        return FlakyEngine.ingest(self, name, events, commit, retries)

    def create_index(self, name, commit_timeout_secs=10, retention_days=None, exist_ok=True):
        self.creations += 1
        if self.creating:
            self.release.wait(60)
        return FlakyEngine.create_index(self, name, commit_timeout_secs, retention_days,
                                        exist_ok)


def timed(call):
    """`(seconds, result)` of `call`, run on a thread; a call that is still waiting
    after `PATIENCE` seconds fails the test instead of hanging it."""
    box = {}

    def run():
        start = time.monotonic()
        box["value"] = call()
        box["seconds"] = time.monotonic() - start

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(PATIENCE)
    if thread.is_alive():
        pytest.fail("the call was still waiting for the engine after %d seconds" % PATIENCE)
    return box["seconds"], box["value"]


def test_stop_returns_within_its_limit_when_the_engine_does_not_answer(store, clock):
    engine, lines = Hung(), []
    try:
        service = SysIndexService(store, engine, now=clock, log=lines.append)
        service.start()
        for n in range(3):
            service.write_usage(usage(n))
        took, _ = timed(service.stop)
        assert took < STOP + 2, "stop waited for the engine"
        assert service.writer.buffered() == 3, "what was not written is still counted"
        assert any("did not end within" in line and "3 events" in line for line in lines)
    finally:
        engine.release.set()


def test_a_stop_during_a_wait_returns_within_its_limit(store, clock):
    """A tick is waiting for the engine when the server stops."""
    engine = Hung()
    try:
        service = SysIndexService(store, engine, now=clock)
        service.start()
        service.write_usage(usage(0))
        tick = threading.Thread(target=service.tick, daemon=True)
        tick.start()
        time.sleep(0.05)                    # the tick's request is with the engine
        took, _ = timed(service.stop)
        assert took < STOP + 2
        tick.join(PATIENCE)
        assert not tick.is_alive(), "the tick itself waits no longer than its limit"
        engine.release.set()
        deadline = time.monotonic() + PATIENCE
        while time.monotonic() < deadline and not service.flush():
            time.sleep(0.02)
        assert [event["amount"] for event in engine.events("usage")] == [1000]
    finally:
        engine.release.set()


def test_a_stop_with_a_working_engine_writes_what_is_buffered(store, clock):
    engine = FlakyEngine()
    service = SysIndexService(store, engine, now=clock)
    service.start()
    for n in range(3):
        service.write_usage(usage(n))
    took, _ = timed(service.stop)
    assert len(engine.events("usage")) == 3 and service.writer.buffered() == 0


def test_the_creation_of_an_index_is_waited_for_a_limited_time_and_made_once(store, clock):
    engine, lines = Hung(creating=True), []
    try:
        service = SysIndexService(store, engine, now=clock, log=lines.append)
        took, ready = timed(service.ensure_indexes)
        assert ready is False and took < REQUEST + 2
        for _ in range(3):                              # later ticks start no second one
            assert timed(service.ensure_indexes)[1] is False
        assert engine.creations == 1
        assert len([line for line in lines if "has not answered the creation" in line]) == 1
        took, done = timed(service.tick)
        assert done["indexes_ready"] is False and took < 4 * REQUEST + 2
        engine.release.set()
        deadline = time.monotonic() + PATIENCE
        while time.monotonic() < deadline and not service.ensure_indexes():
            time.sleep(0.02)
        assert engine.list_indexes() == ["audit", "detections", "usage"]
        assert engine.creations == 3
    finally:
        engine.release.set()


def test_the_stop_limit_comes_from_the_environment():
    assert service_module.STOP_VARIABLE == "TRAILGREP_SYSINDEX_STOP_SECONDS"
    assert service_module.DEFAULT_STOP_SECONDS == 10.0
    assert service_module.STOP_SECONDS_MOST == 600.0


def test_what_the_writer_waits_for_is_on_the_metrics_page(store, clock):
    engine = Hung()
    try:
        service = SysIndexService(store, engine, now=clock)
        service.start()

        class App(object):
            services = {"sysindex": service}

        assert selfmetrics.sysindex_samples(App()) == []       # nothing was written yet
        for n in range(3):
            service.write_usage(usage(n))
        assert timed(service.flush)[1] is False
        found = {sample.name: (sample.kind, dict((labels["index"], value)
                                                 for labels, value in sample.values))
                 for sample in selfmetrics.sysindex_samples(App())}
        assert found["trailgrep_sysindex_buffered_events"] == ("gauge", {"usage": 3})
        assert found["trailgrep_sysindex_stalls_total"] == ("counter", {"usage": 1})
        assert found["trailgrep_sysindex_held_events"] == ("gauge", {"usage": 0})
        assert found["trailgrep_sysindex_dropped_events_total"] == ("counter", {"usage": 0})
        kind, seconds = found["trailgrep_sysindex_request_seconds"]
        assert kind == "gauge" and seconds["usage"] >= REQUEST

        class Without(object):
            services = {}

        assert selfmetrics.sysindex_samples(Without()) == []
    finally:
        engine.release.set()
