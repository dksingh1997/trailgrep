"""Events the engine has are counted, also when the request around them failed.

Usage (`bytes_ingested`, `events_ingested`) and the figures of a connection count every
event that is stored, once, and none that is not. Two ways a request ends without an
answer that says "accepted", and the engine has events of it all the same:

1. the engine stored a part of the request and then failed, saying how much is settled
   (`EngineError.accepted`, which the chunk engine and the Quickwit client both set);
2. the engine could not tell what became of the request (`EngineError.unknown` with
   `pending`), and said "stored" when it was asked later (`resolve`): in the same run,
   in a later run, or in the process that was started after a restart.

The third is an answer that does not account for every event of the request. The ingest
runner takes it for a failed request and sends the events again, so the meter does not
count it.

Everything is the product's own code except the vendor transport and the engine, which
follows `engine/contract.py`.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "ingest"))

from connections_conftest import FlakyEngine, trail_records, write_trail  # noqa: E402

from trailgrep.connections import ConnectionsService, metering, source_bytes  # noqa: E402
from trailgrep.connections.metering import MeteredEngine  # noqa: E402
from trailgrep.engine import EngineError  # noqa: E402
from trailgrep.ingest.pipeline import IndexRule  # noqa: E402
from trailgrep.ingest.runner import (DONE, IngestRunner, MemoryFileState,  # noqa: E402
                                     RunAborted, SqliteFileState)
from trailgrep.objstore import LocalStore  # noqa: E402
from test_ingest_support import RecordingEngine, cloudtrail_file, sample_event  # noqa: E402

INDEX = "okta-system"
DRAFT = {"source_type": "okta:system", "method": "pull", "name": "Okta",
         "config": {"domain": "example.okta.com", "api_token": "test-token-not-real"}}


def okta_event(number, minute):
    return {"uuid": "uuid-%d" % number, "published": "2026-12-20T11:%02d:00.000Z" % minute,
            "eventType": "user.session.start", "severity": "INFO",
            "displayMessage": "User login to Okta",
            "actor": {"id": "00u%d" % number, "type": "User",
                      "alternateId": "user-%d" % number, "displayName": "Example User"},
            "client": {"ipAddress": "198.51.100.24"},
            "outcome": {"result": "SUCCESS"}}


def _amount(app, metric):
    return sum(row["amount"] for row in app.usage_log if row["metric"] == metric)


class ContractEngine(FlakyEngine):
    """A FakeEngine that can fail one request the ways `engine/contract.py` allows.

    part: store this many events of the next request, then fail with a 503 that says
        so (`accepted`), as `chunk/engine.py` does when a later segment of the call
        cannot be written and `quickwit.py` when a later request of the call fails.
    lose: store all events of the next request and fail without knowing it
        (`unknown`, with `pending` for `resolve`); `resolve` says None until `knows`,
        and then `verdict`. With `part` as well, the first `part` events are settled
        and only the others are in question.
    drop: with `lose`: the events in question are not stored, and `verdict` is False.
    """

    def __init__(self):
        FlakyEngine.__init__(self)
        self.part = None
        self.lose = False
        self.drop = False
        self.knows = False
        self.verdict = True
        self.asked = 0
        self.answers = None               # how many questions are answered; None: all
        self.tokens = []
        self.requests = 0

    def ingest(self, name, events, *args, **kwargs):
        events = list(events)
        self.requests += 1
        if self.lose:
            self.lose = False
            part, self.part = self.part or 0, None
            FlakyEngine.ingest(self, name, events[:part] if self.drop else events,
                               *args, **kwargs)
            error = EngineError("no answer for the receipt of the segment")
            error.unknown = True
            error.pending = {"kind": "receipt", "segment": "seg-%d" % self.requests,
                             "index": name, "accepted": len(events), "rejected": 0}
            if part:
                error.accepted, error.rejected = part, 0
            raise error
        if self.part is not None and len(events) > self.part:
            part, self.part = self.part, None
            FlakyEngine.ingest(self, name, events[:part], *args, **kwargs)
            error = EngineError("the store answered 503 for the next segment", status=503)
            error.accepted, error.rejected = part, 0
            raise error
        return FlakyEngine.ingest(self, name, events, *args, **kwargs)

    def resolve(self, name, pending):
        self.asked += 1
        self.tokens.append(pending)
        if self.answers is not None:
            if not self.answers:
                raise EngineError("the store does not answer", status=503)
            self.answers -= 1
        return self.verdict if self.knows else None


@pytest.fixture
def engine():
    return ContractEngine()


def _connection(api):
    made = api("POST", "/v1/connections", dict(DRAFT, skip_checks=True))
    assert made.status == 201, made.json_body()
    return made.json_body()["id"]


def _stored(app):
    return sorted(event["uuid"] for event in app.engine.events(INDEX))


def _metered(app, events):
    """Every one of `events` is counted once: in usage, by number and by bytes."""
    assert _amount(app, "events_ingested") == len(events), (
        "%d events are in the index and %d were metered"
        % (len(events), _amount(app, "events_ingested")))
    assert _amount(app, "bytes_ingested") == sum(source_bytes(event) for event in events)


# ------------------------------------------------------- a request that failed half way

def test_events_settled_before_the_engine_failed_are_metered(
        app, api, svc, transport, clock, engine):
    connection_id = _connection(api)
    events = [okta_event(number, 50 + number) for number in range(5)]
    wanted = sorted(event["uuid"] for event in events)

    transport.add(200, events)
    engine.part = 2                       # 2 of the 5 are stored, then a 503
    svc.tick(clock.advance(10))
    assert _stored(app) == wanted[:2]
    assert svc.state.get(connection_id)["last_error"]["kind"] == "engine"
    # The two are counted at once: they are stored whatever comes of the others.
    assert _amount(app, "events_ingested") == 2
    assert svc.state.get(connection_id)["events_total"] == 2

    transport.add(200, [])                # the poll after the recovery: nothing new
    svc.tick(clock.advance(1000))
    state = svc.state.get(connection_id)
    assert "pending" not in state and "last_error" not in state
    # The data is right: every event once. The runner resumed after the settled two.
    assert _stored(app) == wanted

    # The meter: all five are in the index, so five are billed and counted.
    _metered(app, events)
    assert state["events_total"] == 5
    assert state["bytes_total"] == sum(source_bytes(event) for event in events)
    assert state["last_arrival_at"] and state["last_event_time"]


def test_a_request_that_stays_failed_is_metered_for_what_is_stored_only(
        app, api, svc, transport, clock, engine):
    """The engine does not come back: what it has is counted, the rest is not."""
    _connection(api)
    events = [okta_event(number, 50 + number) for number in range(5)]
    transport.add(200, events)
    engine.part = 2
    svc.tick(clock.advance(10))
    engine.down = True
    for _ in range(3):
        svc.tick(clock.advance(1000))
    assert len(_stored(app)) == 2
    _metered(app, events[:2])


# ------------------------------------------- a request the engine could not tell of

def test_a_request_found_stored_after_a_restart_is_metered(
        app, api, svc, transport, clock, engine, monkeypatch):
    # TRAILGREP_INGEST_RESOLVE_SECONDS=0: ask the engine once, then stop the run.
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    connection_id = _connection(api)
    events = [okta_event(number, 50 + number) for number in range(5)]
    wanted = sorted(event["uuid"] for event in events)

    transport.add(200, events)
    engine.lose = True                    # stored, and the engine cannot tell
    svc.tick(clock.advance(10))
    assert _stored(app) == wanted and engine.asked == 1
    assert svc.state.get(connection_id)["pending"]["keys"]
    assert _amount(app, "events_ingested") == 0   # right so far: nobody knows yet

    # The process stops and starts again: a new service over the same data directory.
    svc.stop()
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again

    engine.knows = True                   # now the engine can tell: they are stored
    transport.add(200, [])
    again.tick(clock.advance(1000))
    state = again.state.get(connection_id)
    assert "pending" not in state and "last_error" not in state, state
    assert engine.asked == 2
    # The data is right: the events were not sent again.
    assert _stored(app) == wanted

    # "is reported then": the request the engine says is stored is metered now.
    _metered(app, events)
    assert again.state.get(connection_id).get("events_total") == 5
    # The engine is asked with what its error carried, and with nothing more.
    assert engine.tokens[0] == engine.tokens[1] == {
        "kind": "receipt", "segment": "seg-1", "index": INDEX, "accepted": 5, "rejected": 0}


def test_a_request_found_stored_on_the_next_run_is_metered(
        app, api, svc, transport, clock, engine, monkeypatch):
    """The same without a restart: the next run of the same process asks `resolve`."""
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    connection_id = _connection(api)
    events = [okta_event(number, 50 + number) for number in range(5)]
    wanted = sorted(event["uuid"] for event in events)

    transport.add(200, events)
    engine.lose = True
    svc.tick(clock.advance(10))
    assert _stored(app) == wanted

    svc.tick(clock.advance(1000))         # a second interruption: still cannot tell
    assert "pending" in svc.state.get(connection_id)
    assert _stored(app) == wanted
    assert _amount(app, "events_ingested") == 0

    engine.knows = True
    transport.add(200, [])
    svc.tick(clock.advance(2000))
    state = svc.state.get(connection_id)
    assert "pending" not in state and "last_error" not in state, state
    assert _stored(app) == wanted
    _metered(app, events)

    # Later runs find nothing left to ask and nothing left to count.
    transport.quiet()
    for _ in range(3):
        svc.tick(clock.advance(1000))
    _metered(app, events)


def test_a_request_the_engine_says_is_not_stored_is_metered_when_it_is_sent_again(
        app, api, svc, transport, clock, engine, monkeypatch):
    """`resolve` answers False: nothing is counted for the request that was lost, and
    the events are counted once, when they are sent again and accepted."""
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    _connection(api)
    events = [okta_event(number, 50 + number) for number in range(5)]

    transport.add(200, events)
    engine.lose = engine.drop = True      # nothing is stored, and the engine cannot tell
    svc.tick(clock.advance(10))
    assert _stored(app) == [] and _amount(app, "events_ingested") == 0

    engine.knows, engine.verdict = True, False
    transport.add(200, [])
    svc.tick(clock.advance(1000))
    assert len(_stored(app)) == 5
    _metered(app, events)


def test_a_request_settled_in_part_and_unknown_for_the_rest_is_metered_once(
        app, api, svc, transport, clock, engine, monkeypatch):
    """Two events are settled when the engine fails, three are in question. The two
    are counted with the failure, the three when the engine says they are stored."""
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    connection_id = _connection(api)
    events = [okta_event(number, 50 + number) for number in range(5)]

    transport.add(200, events)
    engine.lose, engine.part = True, 2
    svc.tick(clock.advance(10))
    assert len(_stored(app)) == 5
    assert _amount(app, "events_ingested") == 2

    svc.stop()
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again
    engine.knows = True
    transport.add(200, [])
    again.tick(clock.advance(1000))
    assert "pending" not in again.state.get(connection_id)
    assert len(_stored(app)) == 5
    _metered(app, events)


def test_the_rest_of_a_request_that_was_not_stored_is_metered_when_sent_again(
        app, api, svc, transport, clock, engine, monkeypatch):
    """Settled in part, the rest in question and then found not stored: the rest is
    sent again and counted with the request that carries it."""
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    _connection(api)
    events = [okta_event(number, 50 + number) for number in range(5)]

    transport.add(200, events)
    engine.lose, engine.part, engine.drop = True, 2, True
    svc.tick(clock.advance(10))
    assert len(_stored(app)) == 2 and _amount(app, "events_ingested") == 2

    engine.knows, engine.verdict = True, False
    transport.add(200, [])
    svc.tick(clock.advance(1000))
    assert len(_stored(app)) == 5
    _metered(app, events)


def test_a_request_answered_stored_in_the_run_that_sent_it_is_metered_once(
        app, api, svc, transport, clock, engine):
    """The run that sent the request asks, is told "stored" and goes on. A restart
    after it has nothing left to ask, and counts nothing a second time."""
    connection_id = _connection(api)
    events = [okta_event(number, 50 + number) for number in range(5)]

    transport.add(200, events)
    engine.lose = engine.knows = True
    svc.tick(clock.advance(10))
    assert "pending" not in svc.state.get(connection_id)
    _metered(app, events)

    svc.stop()
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again
    transport.quiet()
    for _ in range(3):
        again.tick(clock.advance(1000))
    assert len(_stored(app)) == 5
    _metered(app, events)


# ------------------------------------------------ one request, the files of two objects

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]


def rule():
    return IndexRule(id="r1", name="Trail", index="trail", source_type="test:meter",
                     prefix="trail/", format="cloudtrail", compression="gzip", steps=STEPS)


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "store"))


def put(store, name, numbers):
    store.put("trail/%s.json.gz" % name,
              cloudtrail_file([sample_event(number) for number in numbers]))


class Unsure(RecordingEngine):
    """Stores the first request and fails it without knowing (`unknown`, `pending`);
    `resolve` says None until `knows`."""

    def __init__(self):
        RecordingEngine.__init__(self)
        self.lose = True
        self.knows = False
        self.asked = []

    def ingest(self, index, events):
        events = list(events)
        reply = RecordingEngine.ingest(self, index, events)
        if not self.lose:
            return reply
        self.lose = False
        error = EngineError("the answer was lost")
        error.unknown = True
        error.pending = {"kind": "index", "segments": ["s1"], "index": index,
                         "accepted": len(events), "rejected": 0}
        raise error

    def resolve(self, name, pending):
        self.asked.append(pending)
        return True if self.knows else None


class Meter(object):
    """What `on_batch` was told, counted as the product counts it. With `named`, a
    batch that has a name is counted only while the name is written down, and the
    name goes with the count (`intend` writes it down, as `metering.write_down`
    does); several meters over one `Meter` are several processes over one usage
    record. Without it every batch that is told is counted, as by a caller that
    keeps nothing."""

    def __init__(self, named=False):
        self.told = []
        self.owed = {} if named else None
        self.gone = 0           # named batches whose name was not there any more

    def intend(self, key, entry):
        self.owed.setdefault(key, entry)
        return ()

    def __call__(self, batch):
        if self.owed is not None and batch.key is not None:
            if self.owed.pop(batch.key, None) is None:
                self.gone += 1
                return
        if not batch.void:
            self.told.append((batch.events, batch.bytes, batch.rejected))

    @property
    def events(self):
        return sum(item[0] for item in self.told)


def sequences(engine):
    return sorted(event["sequence"] for event in engine.events())


def test_a_request_of_two_files_is_metered_once_when_each_file_asks(store, tmp_path,
                                                                    monkeypatch):
    """A request that holds the events of two files is written down on both, and a
    later run asks about it for each. It is one request, and it is counted once: by
    the same meter, and by the meter of a process that was started in between."""
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = SqliteFileState(str(tmp_path / "files.db"))
    inner, meter = Unsure(), Meter(named=True)
    with pytest.raises(RunAborted):
        IngestRunner(store, MeteredEngine(inner, meter, intend=meter.intend),
                     [rule()], state).run_once()
    assert sequences(inner) == list(range(8)) and meter.told == []
    assert len(meter.owed) == 1, "what is in question is written down, once"
    records = [state.get("r1", info.key, info.etag) for info in store.list("trail/")]
    assert all(record.pending is not None for record in records)

    # The next process: a new meter over the same state. The first file asks and is
    # told "stored"; then the process ends, before the second file has asked.
    inner.knows = True
    second = MeteredEngine(inner, meter, intend=meter.intend)
    runner = IngestRunner(store, second, [rule()], state)
    assert runner._resume(runner.plans[0], records[0]) == 4
    assert meter.events == 8, "the request is counted when its first file is told"
    assert meter.owed == {}

    # The third process asks for the second file, with what was written down for it.
    third = MeteredEngine(inner, meter, intend=meter.intend)
    totals = IngestRunner(store, third, [rule()], state).run_once()
    assert totals.events == 0 and sequences(inner) == list(range(8))
    assert all(state.get("r1", info.key, info.etag).status == DONE
               for info in store.list("trail/"))
    assert meter.events == 8, "%r" % (meter.told,)
    assert meter.gone == 1, "the second file was told of a name that was counted"
    # The engine was asked with its own words every time.
    assert all(asked == {"kind": "index", "segments": ["s1"], "index": "trail",
                         "accepted": 8, "rejected": 0} for asked in inner.asked)


def test_a_request_of_two_files_is_metered_once_by_one_meter_without_a_ledger(store,
                                                                              monkeypatch):
    """Without anything that writes names down (a meter by itself) the meter
    remembers which names it has told, and tells each once."""
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    put(store, "a", range(0, 4))
    put(store, "b", range(4, 8))
    state = MemoryFileState()
    inner, meter = Unsure(), Meter()
    engine = MeteredEngine(inner, meter)
    with pytest.raises(RunAborted):
        IngestRunner(store, engine, [rule()], state).run_once()
    inner.knows = True
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert totals.events == 0 and sequences(inner) == list(range(8))
    assert meter.events == 8 and len(inner.asked) == 3


# ------------------------------------------------------------------ the meter by itself

EVENTS = [{"_time": "2026-12-24T10:00:0%dZ" % n, "msg": "m%d" % n} for n in range(5)]


class Failing(object):
    """An engine whose `ingest` raises `error`, or returns `reply`."""

    def __init__(self, error=None, reply=None, verdict=True):
        self.error, self.reply, self.verdict = error, reply, verdict

    def ingest(self, name, events):
        if self.error is not None:
            raise self.error
        return self.reply

    def resolve(self, name, pending):
        return self.verdict


def failed(accepted=None, rejected=None, pending=None):
    error = EngineError("the store answered 503", status=503)
    error.accepted, error.rejected = accepted, rejected
    if pending is not None:
        error.unknown, error.pending = True, pending
    return error


def size(events):
    return sum(metering.source_bytes(event) for event in events)


def test_the_settled_part_of_a_failed_request_is_counted_with_what_it_rejected():
    meter = Meter()
    engine = MeteredEngine(Failing(failed(accepted=4, rejected=1)), meter)
    with pytest.raises(EngineError):
        engine.ingest("trail", list(EVENTS))
    # Four are settled, one of them rejected for good: three are billed, in
    # proportion, as an accepted request with a rejected event is.
    assert meter.told == [(3, size(EVENTS[:4]) * 3 // 4, 1)]
    assert engine.failures == 0


@pytest.mark.parametrize("accepted", [None, 0, -1, 6, True, "2", 2.0])
def test_what_an_error_cannot_say_is_settled_is_not_counted(accepted):
    """The ingest runner takes such an error to say nothing and sends every event
    again. Counting a part of it here would count that part twice."""
    meter = Meter()
    engine = MeteredEngine(Failing(failed(accepted=accepted)), meter)
    with pytest.raises(EngineError):
        engine.ingest("trail", list(EVENTS))
    assert meter.told == [] and engine.failures == 0


def test_a_request_without_events_that_fails_counts_nothing():
    meter = Meter()
    engine = MeteredEngine(Failing(failed(accepted=0)), meter)
    with pytest.raises(EngineError):
        engine.ingest("trail", [])
    assert meter.told == [] and engine.failures == 0


def test_a_meter_that_fails_for_the_settled_part_leaves_the_error_of_the_engine():
    """The caller needs the engine's error: it says where to go on. What the meter
    could not count is said, as for an accepted request."""
    said = []

    def away(batch):
        raise OSError("the state of the connection cannot be written")

    engine = MeteredEngine(Failing(failed(accepted=2)), away,
                           on_failure=lambda err, index, batch: said.append((err, batch)))
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    assert raised.value.accepted == 2
    assert engine.failures == 1 and len(said) == 1
    assert isinstance(said[0][0], OSError) and said[0][1].events == 2


@pytest.mark.parametrize("reply", [
    {"ingested": 2, "rejected": 0},      # short: three events are not accounted for
    {"ingested": 5, "rejected": 1},      # more than was sent
    {"ingested": 0, "rejected": 0},      # empty
    {},
    {"ingested": 5, "rejected": -1},
])
def test_an_answer_that_does_not_account_for_every_event_is_not_counted(reply):
    """The ingest runner takes such an answer for a failed request and sends the
    events again. They are counted with the request that is accepted."""
    meter = Meter()
    engine = MeteredEngine(Failing(reply=reply), meter)
    assert engine.ingest("trail", list(EVENTS)) == reply
    assert meter.told == [] and engine.failures == 0


def test_an_answer_that_is_no_table_is_taken_at_its_word():
    meter = Meter()
    engine = MeteredEngine(Failing(reply=None), meter)
    assert engine.ingest("trail", list(EVENTS)) is None
    assert meter.told == [(5, size(EVENTS), 0)]


def test_events_are_metered_once_when_an_answer_does_not_add_up(store):
    """Through the runner: the short answer is a failed request, the events are sent
    again, and the meter counts what the index holds."""

    class Short(RecordingEngine):
        def __init__(self):
            RecordingEngine.__init__(self)
            self.short = True

        def ingest(self, index, events):
            events = list(events)
            if self.short:
                self.short = False
                return {"ingested": len(events) - 1, "rejected": 0}
            return RecordingEngine.ingest(self, index, events)

    put(store, "a", range(0, 4))
    state = MemoryFileState()
    inner, meter = Short(), Meter()
    engine = MeteredEngine(inner, meter)
    with pytest.raises(RunAborted):
        IngestRunner(store, engine, [rule()], state).run_once()
    assert meter.told == []
    IngestRunner(store, engine, [rule()], state).run_once()
    assert sequences(inner) == [0, 1, 2, 3] and meter.events == 4


@pytest.mark.parametrize("pending", [
    {"accepted": 6, "rejected": 0},      # more than was sent
    {"accepted": 1, "rejected": 0},      # less than the error says is settled
    {"accepted": 5, "rejected": 4},      # more rejected than are in question
    {"accepted": "5", "rejected": 0},
    {"rejected": 0},
])
def test_what_an_error_cannot_say_is_in_question_is_not_counted_later(pending):
    """The ingest runner does not ask about such a request: it sends the events after
    the settled ones again."""
    meter = Meter()
    engine = MeteredEngine(Failing(failed(accepted=2, pending=dict(pending))), meter)
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    assert meter.told == [(2, size(EVENTS[:2]), 0)]
    assert raised.value.pending == pending, "nothing is added to what cannot be read"
    assert engine.resolve("trail", raised.value.pending) is True
    assert len(meter.told) == 1


def test_the_part_in_question_is_counted_once_however_often_it_is_asked():
    meter = Meter()
    inner = Failing(failed(accepted=2, rejected=1,
                           pending={"accepted": 5, "rejected": 2, "segment": "s9"}))
    engine = MeteredEngine(inner, meter)
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    token = raised.value.pending
    # Settled: two events, one rejected. In question: three more, one more rejected.
    assert meter.told == [(1, size(EVENTS[:2]) // 2, 1)]
    for _ in range(3):
        assert engine.resolve("trail", token) is True
    assert meter.told[1:] == [(2, size(EVENTS[2:]) * 2 // 3, 1)]
    # As it comes back from a state file: other objects that say the same.
    import json
    for _ in range(2):
        assert engine.resolve("trail", json.loads(json.dumps(token))) is True
    assert len(meter.told) == 2


def test_a_request_that_is_not_stored_after_all_is_not_counted():
    meter = Meter()
    engine = MeteredEngine(Failing(failed(pending={"accepted": 5, "rejected": 0}),
                                   verdict=False), meter)
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    assert engine.resolve("trail", raised.value.pending) is False
    assert meter.told == []


def test_a_request_the_engine_still_cannot_tell_of_is_counted_when_it_can():
    meter = Meter()
    inner = Failing(failed(pending={"accepted": 5, "rejected": 0}), verdict=None)
    engine = MeteredEngine(inner, meter)
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    for _ in range(3):
        assert engine.resolve("trail", raised.value.pending) is None
    assert meter.told == []
    inner.verdict = True
    assert engine.resolve("trail", raised.value.pending) is True
    assert meter.told == [(5, size(EVENTS), 0)]


def test_a_count_that_fails_keeps_the_verdict_and_says_what_was_not_counted():
    said = []

    def away(batch):
        raise OSError("the state of the connection cannot be written")

    engine = MeteredEngine(Failing(failed(pending={"accepted": 5, "rejected": 0})), away,
                           on_failure=lambda err, index, batch: said.append((err, batch)))
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    assert engine.resolve("trail", raised.value.pending) is True
    assert engine.failures == 1
    assert isinstance(said[0][0], OSError) and said[0][1].events == 5
    # The name stays written down, and the next question about it is told again.
    assert said[0][1].key == raised.value.pending[metering.TOKEN_KEY]["id"]
    assert engine.resolve("trail", raised.value.pending) is True
    assert engine.failures == 2


def test_a_part_that_cannot_be_written_down_is_counted_by_the_meter_that_sent_it():
    """Nothing can be written down when the engine fails without knowing: the part
    in question gets no name. The meter that sent the request counts it when the
    engine says "stored", once; a meter that finds it later leaves it out, because
    it cannot know whether the first one counted."""
    def away(key, entry):
        raise OSError("the store is away")

    meter = Meter(named=True)
    inner = Failing(failed(pending={"accepted": 5, "rejected": 0}))
    engine = MeteredEngine(inner, meter, intend=away)
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    token = raised.value.pending
    assert token[metering.TOKEN_KEY]["loose"] is True and engine.unnamed == 1
    for _ in range(2):
        assert engine.resolve("trail", token) is True
    assert meter.told == [(5, size(EVENTS), 0)] and meter.owed == {}
    later = Meter(named=True)
    import json
    other = MeteredEngine(inner, later, intend=later.intend)
    assert other.resolve("trail", json.loads(json.dumps(token))) is True
    assert later.told == [] and engine.failures == 0 and other.failures == 0


def test_what_the_meter_writes_down_holds_no_event_data():
    engine = MeteredEngine(Failing(failed(pending={"accepted": 5, "rejected": 0})), Meter())
    with pytest.raises(EngineError) as raised:
        engine.ingest("trail", list(EVENTS))
    noted = raised.value.pending[metering.TOKEN_KEY]
    assert sorted(noted) == ["bytes", "events", "id", "newest", "rejected"]
    assert all(isinstance(noted[name], (int, float)) for name in noted if name != "id")
    assert "m0" not in repr(raised.value.pending)


def test_the_chunk_engine_is_asked_with_its_own_words_and_metered_when_it_can_tell(
        tmp_path, monkeypatch):
    """The engine that ships: after it wrote the events it cannot look at the index,
    and says that it does not know. What the meter wrote down goes through a state
    file and back, and the engine is asked without it."""
    import json
    from trailgrep.engine.chunk.engine import ChunkEngine
    inner = ChunkEngine(str(tmp_path / "chunks"), scan_workers=0, check_seconds=0)
    inner.create_index("t")
    folder = inner._folder("t")
    real, away = folder.uid, [True]

    def look():
        if away[0]:
            raise EngineError("the store did not answer")
        return real()

    monkeypatch.setattr(folder, "uid", look)
    events = [{"_time": "2026-12-20T10:00:0%dZ" % n, "_type": "custom:json", "_id": str(n),
               "n": n} for n in range(3)]
    meter = Meter()
    engine = MeteredEngine(inner, meter)
    with pytest.raises(EngineError) as unknown:
        engine.ingest("t", events)
    assert unknown.value.unknown is True and meter.told == []
    token = json.loads(json.dumps(unknown.value.pending))
    assert token["kind"] == "index" and metering.TOKEN_KEY in token
    assert engine.resolve("t", token) is None and meter.told == []
    away[0] = False
    assert engine.resolve("t", token) is True
    assert meter.told == [(3, size(events), 0)]
    assert engine.resolve("t", json.loads(json.dumps(token))) is True
    assert len(meter.told) == 1
    found = inner.search(["t"], {"size": 10, "query": {"match_all": {}}})
    assert sorted(hit["_source"]["n"] for hit in found["hits"]["hits"]) == [0, 1, 2]


def test_a_name_is_taken_once_from_the_store_and_from_the_state_of_a_connection(tmp_path):
    """What is written down for a named part (`metering.write_down`) is taken by the
    first that counts it, in the usage record and in the state of the connection
    each, also by another process over the same files."""
    from trailgrep.connections.metering import Batch
    from trailgrep.connections.state import RuntimeState
    from trailgrep.store import Store
    store = Store(str(tmp_path / "trailgrep.db"))
    state = RuntimeState(str(tmp_path / "connections.db"))
    entry = {"index": "trail", "events": 3, "bytes": 30, "rejected": 0, "newest": None,
             "words": {"kind": "receipt", "segment": "s1"}}
    assert metering.write_down(store, state, "con_1", "a1", entry, 100.0) == ()
    assert metering.write_down(store, state, "con_1", "a1", entry, 101.0) == ()
    assert state.get("con_1")[metering.OWED_KEY] == ["a1"]
    waiting = metering.owed(store)
    assert metering.owed(store) is waiting
    assert [(key, found["events"]) for key, found in waiting.waiting()] == [("a1", 3)]
    assert waiting.waiting(99.0) == [], "written down after that moment"

    batch = Batch("trail", 3, 30, 0, None, [], key="a1")
    counted = []
    state.mutate("con_1", lambda body: counted.append(metering.taken(body, batch)))
    state.mutate("con_2", lambda body: counted.append(metering.taken(body, batch)))
    # Another process over the same files.
    again = RuntimeState(str(tmp_path / "connections.db"))
    again.mutate("con_1", lambda body: counted.append(metering.taken(body, batch)))
    assert counted == [True, False, False]
    assert metering.OWED_KEY not in again.get("con_1")

    seen = []
    assert waiting.take("a1", seen.append)["events"] == 3
    assert seen[0]["words"] == {"kind": "receipt", "segment": "s1"}
    other = metering.Owed(Store(str(tmp_path / "trailgrep.db")))
    assert other.take("a1", seen.append) is None and len(seen) == 1
    assert waiting.waiting() == []
    # A batch without a name is counted as it comes, and one whose name could not be
    # written into the state is counted there by the meter that knows it.
    assert metering.taken({}, Batch("trail", 1, 1, 0, None, [])) is True
    assert metering.taken({}, Batch("trail", 1, 1, 0, None, [], key="b2",
                                    loose=(metering.STATE,))) is True


def test_a_count_that_fails_leaves_the_name_written_down(tmp_path):
    """The name is taken out in the transaction that counts: a count that raises
    leaves it, for the next one that asks."""
    from trailgrep.store import Store
    waiting = metering.Owed(Store(str(tmp_path / "trailgrep.db")))
    waiting.add("a1", {"index": "trail", "events": 3, "bytes": 30, "rejected": 0,
                       "newest": None, "words": {}}, 100.0)

    def fails(entry):
        raise OSError("the counters cannot be written")

    with pytest.raises(OSError):
        waiting.take("a1", fails)
    assert [key for key, _entry in waiting.waiting()] == ["a1"]
    assert waiting.take("a1")["bytes"] == 30 and waiting.waiting() == []


def test_a_state_that_cannot_be_written_leaves_the_name_in_the_store_alone(tmp_path):
    from trailgrep.store import Store

    class Away(object):
        def mutate(self, connection_id, change):
            raise OSError("the state of the connection cannot be written")

    store = Store(str(tmp_path / "trailgrep.db"))
    entry = {"index": "trail", "events": 3, "bytes": 30, "rejected": 0, "newest": None,
             "words": {}}
    assert metering.write_down(store, Away(), "con_1", "a1", entry, 100.0) == (metering.STATE,)
    assert [key for key, _entry in metering.owed(store).waiting()] == ["a1"]
    # A part of an index rule that no connection uses has no state to write to.
    assert metering.write_down(store, Away(), None, "b2", entry, 100.0) == ()


# ------------------------------------------------------- a bucket connection, two files

TRAIL_INDEX = "aws-cloudtrail"


def test_a_bucket_connection_meters_what_was_settled_before_the_engine_failed(
        app, api, svc, bucket, trail_draft, clock, engine):
    """The same through a storage connection: two files in one request, the engine
    takes three of the six events and fails."""
    created = api("POST", "/v1/connections", dict(trail_draft, name="Production CloudTrail"))
    assert created.status == 201, created.json_body()
    connection_id = created.json_body()["id"]
    first, second = trail_records(3, start_minute=30), trail_records(3, start_minute=40)
    write_trail(bucket, "20261220T1200Z_a", first)
    write_trail(bucket, "20261220T1205Z_b", second)
    engine.part = 3
    svc.tick(clock.advance(10))
    assert len(app.engine.events(TRAIL_INDEX)) == 3
    assert _amount(app, "events_ingested") == 3
    for _ in range(3):
        svc.tick(clock.advance(1000))
    stored = sorted(event["eventID"] for event in app.engine.events(TRAIL_INDEX))
    assert stored == sorted(record["eventID"] for record in first + second)
    assert _amount(app, "events_ingested") == 6
    assert svc.state.get(connection_id)["events_total"] == 6


def test_a_request_of_two_files_is_metered_once_across_a_restart(
        app, api, svc, bucket, trail_draft, clock, engine, monkeypatch):
    """One request holds the events of two files, and the engine cannot tell what
    became of it. The next run asks for the first file and is told "stored"; for the
    second the store does not answer, and the run fails. Then the server is started
    again and asks for the second file. The request is counted once."""
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    created = api("POST", "/v1/connections", dict(trail_draft, name="Production CloudTrail"))
    assert created.status == 201, created.json_body()
    connection_id = created.json_body()["id"]
    first, second = trail_records(3, start_minute=30), trail_records(3, start_minute=40)
    write_trail(bucket, "20261220T1200Z_a", first)
    write_trail(bucket, "20261220T1205Z_b", second)

    engine.lose = True
    svc.tick(clock.advance(10))
    assert len(app.engine.events(TRAIL_INDEX)) == 6 and engine.asked == 1
    assert _amount(app, "events_ingested") == 0

    engine.knows, engine.answers = True, 1
    svc.tick(clock.advance(1000))
    assert engine.asked == 3, "asked for the first file, and for the second in vain"
    assert svc.state.get(connection_id)["last_error"]
    assert _amount(app, "events_ingested") == 6

    svc.stop()
    again = ConnectionsService(app, clients=svc.clients)
    app.services["connections"] = again
    engine.answers = None
    for _ in range(3):
        again.tick(clock.advance(1000))
    state = again.state.get(connection_id)
    assert "last_error" not in state, state
    assert engine.asked == 4 and engine.requests == 1, "nothing was sent again"
    assert len(app.engine.events(TRAIL_INDEX)) == 6
    assert _amount(app, "events_ingested") == 6
    assert _amount(app, "bytes_ingested") == state["bytes_total"]
    assert state["events_total"] == 6


# ------------------------------------------------------------------------- a backfill

def _old_files(bucket, files=4, per_file=2):
    """Files that were under the prefix long before the connection: only a backfill
    reads them. Returns the ids of their events."""
    ids = []
    for number in range(files):
        records = trail_records(per_file, start_minute=number)
        key = write_trail(bucket, "20261218T11%02dZ_%02d" % (number, number), records)
        long_ago = os.path.getmtime(os.path.join(str(bucket), key)) - 3 * 86400
        os.utime(os.path.join(str(bucket), key), (long_ago, long_ago))
        ids.extend(record["eventID"] for record in records)
    return sorted(ids)


def _backfill(api, svc, clock, connection_id):
    made = api("POST", "/v1/backfills", {"connection_id": connection_id})
    assert made.status == 201, made.json_body()
    svc.tick(clock.advance(10))
    return api("GET", "/v1/backfills/%s" % made.json_body()["id"]).json_body()


def _trail_ids(app):
    return sorted(event["eventID"] for event in app.engine.events(TRAIL_INDEX))


def test_a_backfill_meters_what_was_settled_before_the_engine_failed(
        app, api, svc, bucket, trail_draft, clock, engine):
    ids = _old_files(bucket)
    created = api("POST", "/v1/connections", dict(trail_draft, name="Trail", skip_checks=True))
    connection_id = created.json_body()["id"]
    engine.part = 3
    failed = _backfill(api, svc, clock, connection_id)
    assert failed["status"] == "failed", failed
    assert len(_trail_ids(app)) == 3
    assert _amount(app, "events_ingested") == 3
    assert failed["progress"]["events"] == 3

    done = _backfill(api, svc, clock, connection_id)
    assert done["status"] == "done", done
    assert _trail_ids(app) == ids
    assert _amount(app, "events_ingested") == len(ids)
    assert svc.state.get(connection_id)["events_total"] == len(ids)


def test_a_backfill_meters_a_request_that_a_later_backfill_finds_stored(
        app, api, svc, bucket, trail_draft, clock, engine, monkeypatch):
    monkeypatch.setattr("trailgrep.ingest.runner.RESOLVE_SECONDS", 0.0)
    ids = _old_files(bucket)
    created = api("POST", "/v1/connections", dict(trail_draft, name="Trail", skip_checks=True))
    connection_id = created.json_body()["id"]
    engine.lose = True
    failed = _backfill(api, svc, clock, connection_id)
    assert failed["status"] == "failed", failed
    lost = _trail_ids(app)
    assert len(lost) > 2 and engine.requests == 1, "one request, of more than one file"
    assert _amount(app, "events_ingested") == 0

    engine.knows = True
    done = _backfill(api, svc, clock, connection_id)
    assert done["status"] == "done", done
    assert _trail_ids(app) == ids, "every event once: nothing was sent again"
    assert engine.asked > 2, "the request was asked about for more than one file"
    assert _amount(app, "events_ingested") == len(ids)
    assert svc.state.get(connection_id)["events_total"] == len(ids)
    assert failed["progress"]["events"] + done["progress"]["events"] == len(ids)
    # A third backfill finds nothing to read and nothing to count.
    assert _backfill(api, svc, clock, connection_id)["status"] == "done"
    assert _amount(app, "events_ingested") == len(ids)
