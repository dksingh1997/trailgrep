"""One flush, one direct write and one drain of the audit outbox end within a total time.

The writer waited for one engine request a limited time. A sending is many requests,
one after the other: a full buffer is a hundred batches, and an engine that answered
each of them just within its limit held one `flush` for the sum of them, and with it
the tick of the scheduler and the thread that stops the server.

`flush` and `send` now wait `FLUSH_SECONDS` in all. A sending whose caller's time is
up goes on: its events are neither lost nor written twice.

The clock the writer measures its waits by is the test's here, and so is every answer
of the engine: nothing in this file depends on how fast it runs.
"""

import queue
import threading

import pytest

from trailgrep.store import Store
from trailgrep.sysindex import Writer
from trailgrep.sysindex import service as service_module
from trailgrep.sysindex import writer as writer_module
from trailgrep.sysindex.events import finish, usage_event
from trailgrep.sysindex.service import SysIndexService

from sysindex_testlib import T0, Clock, FlakyEngine, usage

#: The limits of these tests, in seconds of the test's clock.
REQUEST, TOTAL = 10.0, 25.0
#: Real seconds a test waits for something that must not wait at all.
PATIENCE = 10.0


class Time(object):
    """What the writer and the service know as the `time` module. It stands still
    until the test moves it."""

    def __init__(self):
        self._now = 5000.0
        self._lock = threading.Lock()

    def monotonic(self):
        with self._lock:
            return self._now

    def time(self):
        return T0 + self.monotonic()

    def advance(self, seconds):
        with self._lock:
            self._now += seconds


class Stepped(FlakyEngine):
    """An engine whose requests wait for the test. `begun.get()` says that one has
    reached it and for which index, `step()` lets one end, `open()` all of them."""

    def __init__(self):
        FlakyEngine.__init__(self)
        self.begun = queue.Queue()
        self.go = threading.Semaphore(0)
        self.opened = False

    def ingest(self, name, events, commit="auto", retries=60):
        events = list(events)
        self.begun.put(name)
        if not self.opened:
            self.go.acquire(timeout=60)
        return FlakyEngine.ingest(self, name, events, commit, retries)

    def step(self):
        self.go.release()

    def open(self):
        self.opened = True
        for _ in range(1000):
            self.go.release()

    def next(self):
        return self.begun.get(timeout=PATIENCE)


class Call(object):
    """A call made on a thread of its own. `result()` is what it returned; a call that
    is still waiting after `PATIENCE` real seconds is the failure this file is about."""

    def __init__(self, call):
        self.box = {}
        self.thread = threading.Thread(target=self._run, args=(call,), daemon=True)
        self.thread.start()

    def _run(self, call):
        try:
            self.box["value"] = call()
        except BaseException as err:  # noqa: BLE001 - handed to the test
            self.box["error"] = err

    def result(self):
        self.thread.join(PATIENCE)
        if self.thread.is_alive():
            pytest.fail("the call was still waiting for the engine when its time was up")
        if "error" in self.box:
            raise self.box["error"]
        return self.box["value"]


@pytest.fixture
def clock(monkeypatch):
    """The limits, set the way the environment sets them when the program starts,
    and the clock they are measured by."""
    made = Time()
    monkeypatch.setattr(writer_module, "time", made)
    monkeypatch.setattr(service_module, "time", made, raising=False)
    monkeypatch.setattr(writer_module, "REQUEST_SECONDS", REQUEST, raising=False)
    monkeypatch.setattr(writer_module, "FLUSH_SECONDS", TOTAL, raising=False)
    return made


@pytest.fixture
def engine():
    made = Stepped()
    yield made
    made.open()                 # whatever the test left waiting ends with it


def _doc(n, **extra):
    return finish(usage_event(usage(n, **extra), T0, "key-%d" % n), T0)


def _amounts(engine, index="usage"):
    return sorted(event["amount"] for event in engine.events(index))


def _counters(writer, index="usage"):
    return writer.stats()["indexes"][index]


def test_a_flush_of_many_batches_ends_when_its_time_is_up(clock, engine):
    lines = []
    writer = Writer(engine, now=Clock(), log=lines.append, flush_events=100, batch_events=1)
    for n in range(6):
        writer.add("usage", _doc(n))
    flush = Call(writer.flush)
    for _ in range(3):                  # every request is answered within its limit
        assert engine.next() == "usage"
        clock.advance(REQUEST - 1)
        engine.step()
    assert flush.result() is False, "three requests of 9 seconds are more than 25"
    counters = _counters(writer)
    assert (counters["timeouts"], counters["stalls"], counters["failing"]) == (1, 0, False)
    assert writer.stats()["timeouts"] == 1
    assert len(lines) == 1 and "was not written within 25 seconds" in lines[0]
    # The sending goes on. Nothing is lost, nothing is written twice.
    engine.open()
    assert writer.flush() is True
    assert _amounts(engine) == [1000 + n for n in range(6)]
    assert (writer.buffered(), _counters(writer)["written"]) == (0, 6)
    assert len(lines) == 1


def test_a_flush_whose_time_is_up_is_counted_on_the_metrics_page(clock, engine):
    from trailgrep.server import selfmetrics
    writer = Writer(engine, now=Clock(), flush_events=100, batch_events=1)

    class Service(object):
        stats = staticmethod(writer.stats)

    class App(object):
        services = {"sysindex": Service()}

    def found(name):
        for sample in selfmetrics.sysindex_samples(App()):
            if sample.name == name:
                return sample.kind, dict((labels["index"], value)
                                         for labels, value in sample.values)
        return None

    for n in range(6):
        writer.add("usage", _doc(n))
    assert found("trailgrep_sysindex_timeouts_total") == ("counter", {"usage": 0})
    flush = Call(writer.flush)
    for _ in range(3):                  # every request is answered within its limit
        assert engine.next() == "usage"
        clock.advance(REQUEST - 1)
        engine.step()
    assert flush.result() is False
    assert found("trailgrep_sysindex_timeouts_total") == ("counter", {"usage": 1})
    assert found("trailgrep_sysindex_stalls_total") == ("counter", {"usage": 0})
    engine.open()
    assert writer.flush() is True       # a pass that ends in time counts nothing
    assert found("trailgrep_sysindex_timeouts_total") == ("counter", {"usage": 1})


def test_a_write_whose_time_is_up_goes_on_and_is_not_written_again(clock, engine, monkeypatch):
    monkeypatch.setattr(writer_module, "REQUEST_SECONDS", 100.0, raising=False)
    writer = Writer(engine, now=Clock(), batch_events=1, recent_ids=4)
    first = [_doc(n) for n in range(2)]
    send = Call(lambda: writer.send("usage", first))
    assert engine.next() == "usage"
    clock.advance(TOTAL + 1)
    assert send.result() is False
    assert (_counters(writer)["timeouts"], _counters(writer)["stalls"]) == (1, 0)
    engine.open()
    assert writer.flush("usage") is True        # waits for the sending that went on
    assert _amounts(engine) == [1000, 1001]
    # More other events are written than the writer remembers ids of ...
    assert writer.send("usage", [_doc(n) for n in range(10, 16)]) is True
    # ... and the caller, who was told False, sends its events again.
    assert writer.send("usage", first) is True
    assert _amounts(engine) == [1000, 1001] + [1010 + n for n in range(6)], "written twice"


def test_the_indexes_of_one_flush_share_its_time_and_every_sending_starts(clock, engine,
                                                                          monkeypatch):
    monkeypatch.setattr(writer_module, "REQUEST_SECONDS", 100.0, raising=False)
    writer = Writer(engine, now=Clock(), flush_events=100)
    for index in ("usage", "detections", "audit"):
        for n in range(2):
            writer.add(index, _doc(n))
    flush = Call(writer.flush)
    assert engine.next() == "usage"
    clock.advance(TOTAL + 1)
    assert flush.result() is False
    # The two other indexes were not waited for at all, and are sent even so.
    assert sorted([engine.next(), engine.next()]) == ["audit", "detections"]
    assert [_counters(writer, index)["timeouts"]
            for index in ("usage", "detections", "audit")] == [1, 1, 1]
    engine.open()
    assert writer.flush() is True
    for index in ("usage", "detections", "audit"):
        assert _amounts(engine, index) == [1000, 1001], index
    assert writer.stats()["written"] == 6 and engine.ingest_calls == 3


def test_a_flush_that_waits_for_another_one_leaves_when_its_time_is_up(clock, engine,
                                                                       monkeypatch):
    monkeypatch.setattr(writer_module, "REQUEST_SECONDS", 100.0, raising=False)
    writer = Writer(engine, now=Clock(), flush_events=100)
    for n in range(3):
        writer.add("usage", _doc(n))
    first = Call(writer.flush)
    assert engine.next() == "usage"
    second = Call(writer.flush)         # finds the sending of the first one
    clock.advance(TOTAL + 1)
    assert (first.result(), second.result()) == (False, False)
    assert engine.begun.empty(), "a second request was made for the same batch"
    engine.open()
    assert writer.flush() is True
    assert _amounts(engine) == [1000, 1001, 1002] and engine.ingest_calls == 1


def test_a_flush_that_ends_in_time_counts_nothing(clock, engine):
    lines = []
    writer = Writer(engine, now=Clock(), log=lines.append, flush_events=100, batch_events=1)
    for n in range(2):
        writer.add("usage", _doc(n))
    flush = Call(writer.flush)
    for _ in range(2):
        assert engine.next() == "usage"
        clock.advance(REQUEST - 1)
        engine.step()
    assert flush.result() is True
    assert (_counters(writer)["timeouts"], lines) == (0, [])
    assert Writer(engine).flush() is True       # nothing buffered: nothing to wait for


def test_a_request_that_is_not_answered_is_still_a_stall_and_no_timeout(clock, engine):
    writer = Writer(engine, now=Clock(), flush_events=100)
    writer.add("usage", _doc(0))
    flush = Call(writer.flush)
    assert engine.next() == "usage"
    clock.advance(REQUEST + 1)
    assert flush.result() is False
    counters = _counters(writer)
    assert (counters["stalls"], counters["timeouts"], counters["failing"]) == (1, 0, True)


# -- the drain of the audit outbox -------------------------------------------------------

@pytest.fixture
def store():
    with Store(":memory:", secret_key="test-secret-key-not-real-000004") as made:
        yield made


def _service(store, engine, monkeypatch, events=6):
    monkeypatch.setattr(service_module, "OUTBOX_BATCH", 2)
    service = SysIndexService(store, engine, now=Clock())
    assert service.ensure_indexes()
    for n in range(events):
        store.record_audit("usr_1", "query.run", detail={"n": n})
    return service


def _stored(engine):
    return sorted(event["detail"]["n"] for event in engine.events("audit")
                  if event["action"] == "query.run")


def test_a_drain_of_many_batches_ends_when_its_time_is_up(clock, engine, store, monkeypatch):
    service = _service(store, engine, monkeypatch)
    drain = Call(service.drain_outbox)
    for _ in range(2):
        assert engine.next() == "audit"
        clock.advance(REQUEST - 1)
        engine.step()
    assert engine.next() == "audit"
    clock.advance(REQUEST - 1)          # 27 seconds in all, and the third is not answered
    assert drain.result() == 4
    assert store.audit_backlog() == 2
    engine.open()
    assert service.drain_outbox() == 2
    assert _stored(engine) == [0, 1, 2, 3, 4, 5], "an audit event is lost or stored twice"
    assert store.audit_backlog() == 0 and service.journal.open("audit") == 0


def test_a_drain_whose_time_is_up_starts_no_further_batch(clock, engine, store, monkeypatch):
    engine.open()
    service = _service(store, engine, monkeypatch)
    acknowledge = store.ack_audit

    def slow(ids):
        clock.advance(TOTAL + 1)        # the store, not the engine, took the time
        return acknowledge(ids)

    monkeypatch.setattr(store, "ack_audit", slow)
    calls = engine.ingest_calls
    assert service.drain_outbox() == 2
    assert engine.ingest_calls == calls + 1 and store.audit_backlog() == 4
    assert service.drain_outbox() == 2
    assert service.drain_outbox() == 2
    assert _stored(engine) == [0, 1, 2, 3, 4, 5]


# -- the setting ---------------------------------------------------------------------------

def test_the_total_time_comes_from_the_environment_within_its_range(monkeypatch):
    read = writer_module.seconds_setting
    assert writer_module.FLUSH_VARIABLE == "TRAILGREP_SYSINDEX_FLUSH_SECONDS"
    assert (writer_module.DEFAULT_FLUSH_SECONDS, writer_module.FLUSH_SECONDS_LEAST,
            writer_module.FLUSH_SECONDS_MOST) == (60.0, 1.0, 86400.0)
    for text, expected in (("120", 120.0), ("0", 1.0), ("-3", 1.0), ("1e9", 86400.0),
                           ("soon", 60.0), ("nan", 60.0), ("", 60.0), (" 7.5 ", 7.5)):
        monkeypatch.setenv(writer_module.FLUSH_VARIABLE, text)
        assert read(writer_module.FLUSH_VARIABLE, 60.0, 1.0, 86400.0) == expected, text
    monkeypatch.delenv(writer_module.FLUSH_VARIABLE)
    assert read(writer_module.FLUSH_VARIABLE, 60.0, 1.0, 86400.0) == 60.0


def test_a_writer_takes_the_total_time_it_is_given(monkeypatch):
    monkeypatch.setattr(writer_module, "FLUSH_SECONDS", TOTAL, raising=False)
    assert Writer(FlakyEngine()).flush_seconds == TOTAL
    assert Writer(FlakyEngine(), flush_seconds=3).flush_seconds == 3
    assert Writer(FlakyEngine(), flush_seconds=-1).flush_seconds == writer_module.LOOK_SECONDS
