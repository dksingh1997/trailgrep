"""A runner that claims keeps its claims for as long as it works, and stops before
its next write when one of them was taken all the same.

A claim that was not renewed for `TRAILGREP_INGEST_CLAIM_SECONDS` is taken over by
the next run. A run that works renews its claims all the time, however long it waits
for the engine or reads one object. A run that could not (its process was stopped as
a whole) finds out before it sends or writes anything more: it looks at its claims
before each request, and writes a record or a checkpoint only while the object is its
own.

Two runners share one state here, and the second one runs at a point of the first
one's work that a hook marks. The clock of the state is the test's.
"""

import contextlib
import os
import threading

import pytest

from trailgrep.ingest import runner as runner_module
from trailgrep.ingest import state as state_module
from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.runner import DONE, IngestRunner, RunAborted
from trailgrep.ingest.state import MemoryFileState, SqliteFileState
from trailgrep.objstore import LocalStore
from test_ingest_support import FileEngine, RecordingEngine, cloudtrail_file, sample_event

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]
BOUND = 300.0


def rule(**fields):
    values = dict(id="r1", name="Trail", index="trail", source_type="test:claims",
                  prefix="trail/", format="cloudtrail", compression="gzip", steps=STEPS)
    values.update(fields)
    return IndexRule(**values)


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "store"))


@pytest.fixture(params=["memory", "sqlite"])
def states(request, tmp_path):
    """Two views of one state: one object twice in memory, two connections to one
    database file otherwise."""
    if request.param == "memory":
        one = MemoryFileState()
        yield one, one
        return
    one = SqliteFileState(str(tmp_path / "ingest.db"))
    two = SqliteFileState(str(tmp_path / "ingest.db"))
    yield one, two
    one.close()
    two.close()


class Clock(object):
    """Stands in for the `time` module of the state: the time is what a test says."""

    def __init__(self, now=1000.0):
        self.now = now

    def time(self):
        return self.now


@pytest.fixture
def clock(monkeypatch):
    made = Clock()
    monkeypatch.setattr(state_module, "time", made)
    monkeypatch.setattr(state_module, "CLAIM_SECONDS", BOUND)
    return made


class Engine(RecordingEngine):
    """Keeps what it is sent. `before` holds steps to take inside the next requests,
    one each, before the events are stored."""

    def __init__(self):
        RecordingEngine.__init__(self)
        self.before = []

    def ingest(self, index, events):
        events = list(events)
        if self.before:
            self.before.pop(0)()
        return RecordingEngine.ingest(self, index, events)


class ReceiptEngine(Engine):
    """An engine that asks its caller to save the position before it stores, as one
    with receipts does (`checkpoint_publication`). What is not saved is not stored."""

    saver = None

    @contextlib.contextmanager
    def checkpoint_publication(self, save):
        self.saver = save
        try:
            yield
        finally:
            self.saver = None

    def ingest(self, index, events):
        events = list(events)
        if self.before:
            self.before.pop(0)()
        if self.saver is not None:
            self.saver({"kind": "test", "index": index, "accepted": len(events),
                        "rejected": 0}, 0, 0)
        return RecordingEngine.ingest(self, index, events)

    def resolve(self, index, pending):
        return False


def fill(store, objects=3, per_object=4):
    """Objects of a few events each; returns the `sequence` numbers they hold."""
    for number in range(objects):
        records = [sample_event(number * per_object + offset) for offset in range(per_object)]
        store.put("trail/object-%02d.json.gz" % number, cloudtrail_file(records))
    return list(range(objects * per_object))


def claiming(store, engine, state, **options):
    runner = IngestRunner(store, engine, [rule()], state, **options)
    runner.claim_files = True
    return runner


def sequences(*engines):
    return sorted(event["sequence"] for engine in engines for event in engine.events())


def beats(state):
    """A semaphore that is released after each renewal of the state's claims."""
    real, done = state.renew, threading.Semaphore(0)

    def renew(owner, now=None):
        try:
            return real(owner, now)
        finally:
            done.release()

    state.renew = renew
    return done


def renewed_after(beat, seconds=10.0):
    """Wait for two renewals that ended after this was called; the second of them
    began after it, too. False when there were none in `seconds`."""
    while beat.acquire(blocking=False):
        pass
    return beat.acquire(timeout=seconds) and beat.acquire(timeout=seconds)


def start(kind, runner, store):
    """One run of the kind a test is about."""
    if kind == "run_once":
        return runner.run_once()
    if kind == "backfill":
        return runner.backfill(rule(), workers=1)
    return runner.watch([(info.key, info.size, info.etag) for info in store.list("trail/")])


def stopped(run):
    """Run it; the RunAborted it ended with, or None."""
    try:
        run()
    except RunAborted as err:
        return err
    return None


def done_once(store, state, per_object=4):
    """Every object is recorded as done with all its events."""
    return [(state.get("r1", info.key, info.etag).status,
             state.get("r1", info.key, info.etag).events)
            for info in store.list("trail/")] == [(DONE, per_object)] * len(
                list(store.list("trail/")))


@pytest.mark.parametrize("kind", ["run_once", "backfill", "watch"])
def test_a_run_keeps_its_claims_while_it_waits_for_the_engine(store, states, clock,
                                                             monkeypatch, kind):
    """The engine takes longer over one request than a claim may get old."""
    expected = fill(store)
    one, two = states
    monkeypatch.setattr(state_module, "_beat_seconds", lambda: 0.005, raising=False)
    beat = beats(one)
    engine, other, held, seen = Engine(), Engine(), [], []

    def meanwhile():
        clock.now += 20 * BOUND                  # the request has taken that long
        seen.append(renewed_after(beat))
        second = claiming(store, other, two)
        second.on_held = lambda key, holder: held.append(key)
        second.run_once()

    engine.before.append(meanwhile)
    totals = start(kind, claiming(store, engine, one), store)
    assert sequences(engine, other) == expected, (
        "3 objects of 4 events each. The first run was inside its request when its "
        "claims were %d seconds old, a second run started then, and the engines got "
        "%d events: the second run sent %d of them"
        % (20 * BOUND, len(sequences(engine, other)), len(sequences(other))))
    assert seen == [True], "the first run did not renew its claims during the request"
    assert held == [info.key for info in store.list("trail/")]
    assert (totals.objects, totals.events) == (3, 12) and done_once(store, one)
    assert claiming(store, other, two).run_once().objects == 0      # and none is held


@pytest.mark.parametrize("kind", ["run_once", "backfill", "watch"])
def test_a_run_whose_claim_was_taken_while_it_read_sends_nothing(store, states, clock, kind):
    """The process was stopped as a whole while it read its first object, for longer
    than a claim may get old: nothing renewed its claim. Another run took the object
    over and ingested it."""
    expected = fill(store)
    one, two = states
    engine, other, events = Engine(), Engine(), []

    def on_event(event):
        events.append(event)
        if len(events) == 1:
            clock.now += BOUND                   # stopped for that long, then:
            assert claiming(store, other, two).run_once().objects == 3

    first = claiming(store, engine, one, on_event=on_event)
    failure = stopped(lambda: start(kind, first, store))
    assert sequences(engine, other) == expected, (
        "another run took the objects over and stored their 12 events; the run that "
        "had lost its claim went on and sent %d more" % len(sequences(engine)))
    assert engine.calls == []
    assert failure is not None and "lost its claim on trail/object-00.json.gz" in str(failure)
    assert failure.totals.events == 0 and failure.totals.objects == 0
    assert done_once(store, two)                 # what the other run wrote down stands
    assert claiming(store, other, two).run_once().objects == 0


def test_a_run_whose_claim_was_taken_during_a_request_sends_no_further_request(
        store, states, clock):
    """An engine without receipts cannot take back a request that was on its way
    when the claim was lost. The run stops before the next one, and it does not put
    back what the run that took the object over wrote down."""
    store.put("trail/large.json.gz", cloudtrail_file([sample_event(n) for n in range(20)]))
    one, two = states
    engine, other = Engine(), Engine()

    def meanwhile():
        clock.now += BOUND
        assert claiming(store, other, two).run_once().events == 20

    engine.before.append(meanwhile)
    failure = stopped(claiming(store, engine, one, batch_events=5).run_once)
    assert [len(batch) for _index, batch in engine.calls] == [5], (
        "the object is sent in requests of 5 events. Its claim was lost during the "
        "first of them, and the run sent %d requests" % len(engine.calls))
    assert failure is not None and "lost its claim on trail/large.json.gz" in str(failure)
    info = next(iter(store.list("trail/")))
    kept = two.get("r1", info.key, info.etag)
    assert (kept.status, kept.events) == (DONE, 20)
    assert claiming(store, other, two).run_once().objects == 0


def test_a_position_is_saved_only_while_the_object_is_the_runs_own(store, states, clock):
    """An engine with receipts asks for the position to be saved before it stores a
    request. The claim was lost between the look before the request and that
    moment: the position is not saved, so the engine stores nothing."""
    expected = fill(store, objects=1)
    one, two = states
    engine, other = ReceiptEngine(), ReceiptEngine()

    def meanwhile():
        clock.now += BOUND
        assert claiming(store, other, two).run_once().events == 4

    engine.before.append(meanwhile)
    failure = stopped(claiming(store, engine, one).run_once)
    assert sequences(engine, other) == expected and engine.calls == [], (
        "the run that had lost its claim stored %d events" % len(sequences(engine)))
    assert failure is not None and "lost its claim" in str(failure)
    assert done_once(store, two)


def test_with_worker_processes_nothing_is_sent_for_a_claim_that_was_taken(
        store, states, clock, tmp_path):
    """The workers send, and this process holds the claims: a worker asks before
    each request. Here the claims were taken before the first worker asked."""
    expected = fill(store, objects=6)
    one, two = states
    os.mkdir(str(tmp_path / "engine"))
    engine, other = FileEngine(tmp_path / "engine"), Engine()
    first = claiming(store, engine, one)
    look, asked = first._hold, []

    def hold(plan, slots):
        if not asked:
            clock.now += BOUND
            assert claiming(store, other, two).run_once().objects == 6
        asked.append(list(slots))
        return look(plan, slots)

    first._hold = hold
    failure = stopped(lambda: first.backfill(rule(), workers=2))
    assert asked, "no worker asked before it sent"
    assert engine.events() == [] and sequences(other) == expected, (
        "the claims were taken before the workers sent anything, and they sent %d "
        "events" % len(engine.events()))
    assert failure is not None and "lost its claim on trail/object-" in str(failure)
    assert done_once(store, two)


def test_with_worker_processes_every_request_is_asked_for_and_sent(store, tmp_path):
    """The control of the test above: with the claims in place the workers send."""
    expected = fill(store, objects=6)
    os.mkdir(str(tmp_path / "engine"))
    engine, state = FileEngine(tmp_path / "engine"), SqliteFileState(str(tmp_path / "s.db"))
    first = claiming(store, engine, state, batch_events=8)
    look, asked = first._hold, []

    def hold(plan, slots):
        asked.append(list(slots))
        return look(plan, slots)

    first._hold = hold
    totals = first.backfill(rule(), workers=2)
    assert (totals.objects, totals.events) == (6, 24)
    assert sorted(event["sequence"] for event in engine.events()) == expected
    assert len(asked) == len(engine.batches())   # one look for each request
    assert os.getpid() not in {pid for _index, pid, _batch in engine.batches()}
    for info in store.list("trail/"):            # every claim was given back
        assert state.claim("r1", info.key, info.etag, owner="b") is None
    state.close()


class Plain(MemoryFileState):
    """A state whose claim operations must not be used."""

    def refuse(self, *args, **options):
        raise AssertionError("a runner that does not claim used a claim operation")

    claim = hold = save_claimed = keeper = renew = release = release_all = refuse


@pytest.mark.parametrize("kind", ["run_once", "backfill", "watch"])
def test_a_runner_that_does_not_claim_uses_no_claim_and_starts_no_thread(store, kind):
    expected = fill(store)
    engine, state = Engine(), Plain()
    threads = []
    engine.before.append(lambda: threads.extend(
        thread.name for thread in threading.enumerate()))
    totals = start(kind, IngestRunner(store, engine, [rule()], state), store)
    assert (totals.objects, totals.events) == (3, 12) and sequences(engine) == expected
    assert "trailgrep-ingest-claims" not in threads


def test_a_run_that_is_interrupted_gives_its_claims_back(store, states, clock):
    fill(store)
    one, two = states
    engine = Engine()

    def interrupt():
        raise KeyboardInterrupt()

    engine.before.append(interrupt)
    with pytest.raises(KeyboardInterrupt):
        claiming(store, engine, one).run_once()
    assert claiming(store, engine, two).run_once().objects == 3     # at once


def test_the_runner_says_who_took_the_object_when_it_is_still_held(store, states, clock):
    fill(store, objects=1)
    one, two = states
    info = next(iter(store.list("trail/")))

    def on_event(event):
        clock.now += BOUND                       # and somebody else claims it, and keeps it
        assert two.claim("r1", info.key, info.etag, owner="elsewhere:4711:abc") is None

    first = claiming(store, Engine(), one, on_event=on_event)
    failure = stopped(first.run_once)
    assert failure is not None and "another run (process 4711 on elsewhere)" in str(failure)
    assert runner_module.claimer_text("no such form") == "no such form"
