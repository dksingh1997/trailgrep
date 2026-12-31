"""The price meter and the answer of an ingest request are two things.

The engine has the events once it has answered. What counts them afterwards (usage,
the hourly figures of a connection, its totals) can fail for reasons of its own: a
state file that cannot be written, a store that is away. Never: that failure handed
on as a failure of the request. Whoever sent the events would send them again, and
the engine would store them a second time.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "ingest"))

from trailgrep.connections import metering  # noqa: E402
from trailgrep.connections.metering import MeteredEngine  # noqa: E402
from trailgrep.engine import EngineError  # noqa: E402
from trailgrep.ingest.pipeline import IndexRule  # noqa: E402
from trailgrep.ingest.runner import DONE, IngestRunner, MemoryFileState, RunAborted  # noqa: E402
from trailgrep.objstore import LocalStore  # noqa: E402
from test_ingest_support import RecordingEngine, cloudtrail_file, sample_event  # noqa: E402

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]
EVENTS = [{"_time": "2026-12-24T10:00:0%dZ" % n, "msg": "m%d" % n} for n in range(3)]


def rule():
    return IndexRule(id="r1", name="Trail", index="trail", source_type="test:meter",
                     prefix="trail/", format="cloudtrail", compression="gzip", steps=STEPS)


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "store"))


def put(store, name, numbers):
    store.put("trail/%s.json.gz" % name,
              cloudtrail_file([sample_event(number) for number in numbers]))


def sequences(engine):
    return [event["sequence"] for event in engine.events()]


class Failing(object):
    """A meter that fails the first `times` it is told of a request, as a state store
    that is away does, and counts after that."""

    def __init__(self, times=1):
        self.left = times
        self.told = []

    def __call__(self, batch):
        if self.left:
            self.left -= 1
            raise OSError("the state of the connection cannot be written")
        self.told.append((batch.events, batch.rejected))


def test_a_meter_that_fails_leaves_the_answer_of_the_engine_as_it_is():
    inner, meter, said = RecordingEngine(), Failing(), []
    engine = MeteredEngine(inner, meter,
                           on_failure=lambda err, index, batch: said.append((err, index, batch)))
    assert engine.ingest("trail", list(EVENTS)) == {"ingested": 3, "rejected": 0}
    assert inner.count() == 3
    # It is counted and said, with what was not counted, so that it can be made up.
    assert engine.failures == 1 and len(said) == 1
    err, index, batch = said[0]
    assert isinstance(err, OSError) and index == "trail"
    assert (batch.events, batch.bytes) == (3, sum(metering.source_bytes(e) for e in EVENTS))
    # The meter works again: the next request is counted as usual.
    assert engine.ingest("trail", list(EVENTS[:1])) == {"ingested": 1, "rejected": 0}
    assert meter.told == [(1, 0)] and engine.failures == 1


def test_events_are_stored_once_when_the_meter_fails(store):
    """What the review reproduced: the callback failed, the request looked failed, and
    the events went in a second time."""
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = MemoryFileState()
    inner, meter = RecordingEngine(), Failing()
    engine = MeteredEngine(inner, meter)
    try:
        totals = IngestRunner(store, engine, [rule()], state).run_once()
    except RunAborted:
        # What a schedule does with a run that failed: it runs it again.
        totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert sorted(sequences(inner)) == list(range(8)), "no event is stored twice"
    assert totals.events == 8
    assert all(state.get("r1", info.key, info.etag).status == DONE
               for info in store.list("trail/"))


def test_a_meter_that_fails_when_the_engine_says_stored_keeps_the_verdict():
    """`resolve` says what became of a request. A caller that does not get the answer
    "stored" sends the events again."""

    class Unsure(object):
        def ingest(self, name, events):
            error = EngineError("the answer was lost")
            error.unknown = True
            error.pending = {"accepted": len(events), "rejected": 0}
            raise error

        def resolve(self, name, pending):
            return True

    meter = Failing()
    engine = MeteredEngine(Unsure(), meter)
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    assert engine.resolve("trail", raised.value.pending) is True
    assert engine.failures == 1 and meter.told == []


def test_a_failure_while_a_request_is_measured_is_not_a_failed_request():
    """The lag sample reads the publish time of an event with a reader of the source's
    own. One that fails on an odd event fails the measurement, not the request."""
    inner, told = RecordingEngine(), []

    def published(event):
        raise ValueError("no publish time in %r" % (sorted(event),))

    engine = MeteredEngine(inner, told.append, clock=lambda: 1798106400.0, published=published)
    assert engine.ingest("trail", list(EVENTS)) == {"ingested": 3, "rejected": 0}
    assert inner.count() == 3 and told == [] and engine.failures == 1


def test_an_answer_the_meter_cannot_read_is_still_the_answer():
    class Odd(RecordingEngine):
        def ingest(self, index, events):
            RecordingEngine.ingest(self, index, events)
            return {"ingested": 3, "rejected": "none"}

    inner, told = Odd(), []
    engine = MeteredEngine(inner, told.append)
    assert engine.ingest("trail", list(EVENTS)) == {"ingested": 3, "rejected": "none"}
    # The ingest runner takes such an answer for a failed request and sends the events
    # again; they are counted then. So this is nothing the meter failed to count.
    assert inner.count() == 3 and told == [] and engine.failures == 0


def test_the_error_of_the_engine_is_the_one_raised_when_the_meter_cannot_keep_it():
    """An engine that does not know whether a request is stored says so in its error
    (`unknown`, `pending`). The caller needs that error, and not one of the meter's,
    to ask before it sends the events again."""

    class Unsure(object):
        def ingest(self, name, events):
            error = EngineError("the answer was lost")
            error.unknown = True
            error.pending = {"accepted": len(events), "rejected": 0}
            raise error

    def published(event):
        raise ValueError("no publish time")

    engine = MeteredEngine(Unsure(), lambda batch: None, clock=lambda: 1798106400.0,
                           published=published)
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    assert raised.value.unknown is True and raised.value.pending["accepted"] == 3
    assert engine.failures == 1


def test_a_failure_that_cannot_be_said_does_not_fail_the_request_either():
    def on_failure(err, index, batch):
        raise RuntimeError("the log cannot be written")

    inner = RecordingEngine()
    engine = MeteredEngine(inner, Failing(), on_failure=on_failure)
    assert engine.ingest("trail", list(EVENTS)) == {"ingested": 3, "rejected": 0}
    assert inner.count() == 3 and engine.failures == 1


def test_an_engine_that_refuses_a_request_is_still_a_failed_request():
    """Only what comes after the engine's answer is kept from the caller."""
    inner, meter = RecordingEngine(fail_after=0), Failing(times=0)
    engine = MeteredEngine(inner, meter)
    with pytest.raises(ConnectionError):
        engine.ingest("trail", list(EVENTS))
    assert engine.failures == 0 and meter.told == []


# ------------------------------------------------------------- through a connection

from connections_conftest import trail_records, write_trail  # noqa: E402

INDEX = "aws-cloudtrail"


def test_a_connection_whose_state_cannot_be_written_stores_its_events_once(
        app, api, svc, bucket, trail_draft, clock, monkeypatch):
    """The meter of a connection keeps hourly figures and totals in the connection's
    state. With that state away for one request, the engine has the events, the next
    tick finds nothing left to read, and the log says what was not counted."""
    created = api("POST", "/v1/connections", dict(trail_draft, name="Production CloudTrail"))
    assert created.status == 201, created.json_body()
    connection_id = created.json_body()["id"]
    records = trail_records(4, start_minute=30)
    write_trail(bucket, "20261220T1200Z_new", records)

    real, failed = svc.state.add_hour, []

    def away(*args, **kwargs):
        if not failed:
            failed.append(True)
            raise OSError("the state of the connection cannot be written")
        return real(*args, **kwargs)

    monkeypatch.setattr(svc.state, "add_hour", away)
    for _ in range(3):
        clock.advance(10)
        svc.tick(clock.now)
    assert failed, "the state was away for the first request"
    stored = [event["eventID"] for event in app.engine.events(INDEX)]
    assert sorted(stored) == sorted(record["eventID"] for record in records), \
        "every event once"
    said = [line for line in app.logs if "not counted" in line]
    assert len(said) == 1 and connection_id in said[0] and "4 events" in said[0]
    assert "OSError" in said[0] and INDEX in said[0]
