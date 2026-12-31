"""`IngestRunner.watch` with `claim_files`: two watchers, or a watcher beside a one-off
run, that are told of the same objects.

An object is claimed before it is read, by `watch` as by `run_once` and `backfill`.
The run that comes second leaves the object to the first: it reads and sends nothing
of it, and does not acknowledge its notification, because the object is not done
there. A source that delivers the notification again then finds the object done.

Two runners share one state here, and the second one works while the first is inside
a request to the engine.
"""

import pytest

from trailgrep.ingest import state as state_module
from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.runner import DONE, IngestRunner, RunAborted
from trailgrep.ingest.state import MemoryFileState, SqliteFileState
from trailgrep.objstore import LocalStore
from test_ingest_support import RecordingEngine, cloudtrail_file, sample_event

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]
FOREVER = 3600.0  # a flush_seconds that never comes due in a test


def rule(**fields):
    values = dict(id="r1", name="Trail", index="trail", source_type="test:watch-claims",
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


def fill(store, objects=4, per_object=3):
    """Small objects; returns their notifications as `(key, size, etag)` tuples."""
    for number in range(objects):
        records = [sample_event(number * per_object + offset) for offset in range(per_object)]
        store.put("trail/object-%02d.json.gz" % number, cloudtrail_file(records))
    return [(info.key, info.size, info.etag) for info in store.list("trail/")]


def claiming(store, engine, state, **options):
    runner = IngestRunner(store, engine, [rule()], state, **options)
    runner.claim_files = True
    return runner


def sequences(*engines):
    return sorted(event["sequence"] for engine in engines for event in engine.events())


def test_two_watchers_told_of_the_same_objects_store_each_of_them_once(store, states):
    """The first watcher is inside the request that holds its first two objects when
    the second one is told of all four."""
    notes = fill(store)
    one, two = states
    engine, other = Engine(), Engine()
    first_acks, second_acks, did = [], [], []
    second = claiming(store, other, two)
    engine.before.append(lambda: did.append(
        second.watch(iter(notes), ack=second_acks.append, flush_seconds=FOREVER)))
    first = claiming(store, engine, one, batch_events=6)
    totals = first.watch(iter(notes), ack=first_acks.append, flush_seconds=FOREVER)
    assert sequences(engine, other) == list(range(12)), (
        "4 objects of 3 events each, told to two watchers: the engines got %d events, "
        "%d of them from the watcher that came second"
        % (len(sequences(engine, other)), len(sequences(other))))
    # The second watcher read the two that were free, and left the two that were held:
    # it sent nothing of them and did not acknowledge them.
    assert sequences(other) == list(range(6, 12)) and second_acks == notes[2:]
    assert (did[0].objects, did[0].events) == (2, 6)
    assert (totals.objects, totals.events) == (2, 6) and first_acks == notes
    # The notifications that were not acknowledged come again: the objects are done.
    again = []
    assert second.watch(iter(notes[:2]), ack=again.append).objects == 0
    assert again == notes[:2] and sequences(engine, other) == list(range(12))
    for key, _size, etag in notes:
        assert one.get("r1", key, etag).status == DONE


@pytest.mark.parametrize("order", ["the run first", "the watcher first"])
def test_a_watcher_beside_a_one_off_run_stores_each_object_once(store, states, order):
    notes = fill(store)
    one, two = states
    engine, other = Engine(), Engine()
    acks, held = [], []

    def watch(runner):
        return runner.watch(iter(notes), ack=acks.append, flush_seconds=FOREVER)

    def run(runner):
        runner.on_held = lambda key, holder: held.append((key, holder[0]))
        return runner.run_once()

    first, second = (run, watch) if order == "the run first" else (watch, run)
    starter = claiming(store, engine, one, batch_events=6)
    engine.before.append(lambda: second(claiming(store, other, two)))
    first(starter)
    assert sequences(engine, other) == list(range(12)), (
        "a watcher and a one-off run for the same 4 objects of 3 events: the engines "
        "got %d events" % len(sequences(engine, other)))
    assert sequences(engine) == list(range(6)) and sequences(other) == list(range(6, 12))
    if order == "the run first":
        assert acks == notes[2:] and held == []  # the watcher left two, unacknowledged
    else:
        assert acks == notes                     # the run left two, and said to whom
        assert held == [(key, starter.claimer) for key, _size, _etag in notes[:2]]


@pytest.mark.parametrize("ending", ["its source ended", "the engine failed"])
def test_a_watcher_holds_its_objects_while_it_works_and_gives_them_back_at_its_end(
        store, states, ending):
    notes = fill(store, objects=2)
    one, two = states
    engine = Engine()
    during = []

    def meanwhile():
        during.extend(two.claim("r1", key, etag, owner="another") for key, _size, etag in notes)
        if ending == "the engine failed":
            raise ConnectionError("engine is down")

    engine.before.append(meanwhile)
    first = claiming(store, engine, one)
    if ending == "the engine failed":
        with pytest.raises(RunAborted, match="engine is down"):
            first.watch(iter(notes))
    else:
        assert first.watch(iter(notes)).objects == 2
    assert [holder and holder[0] for holder in during] == [first.claimer, first.claimer]
    for key, _size, etag in notes:               # free at once
        assert two.claim("r1", key, etag, owner="another") is None


def test_a_watcher_whose_claim_was_taken_stops_and_acknowledges_nothing(store, states,
                                                                         monkeypatch):
    """The process of the watcher was stopped while it read, for longer than a claim
    may get old. Another run took the object over and ingested it."""
    notes = fill(store, objects=2)
    one, two = states
    clock = type("Clock", (), {"now": 1000.0, "time": lambda self: self.now})()
    monkeypatch.setattr(state_module, "time", clock)
    engine, other, events, acks = Engine(), Engine(), [], []

    def on_event(event):
        events.append(event)
        if len(events) == 1:
            clock.now += state_module.CLAIM_SECONDS
            assert claiming(store, other, two).run_once().objects == 2

    first = claiming(store, engine, one, on_event=on_event)
    failure = None
    try:
        first.watch(iter(notes), ack=acks.append, flush_seconds=FOREVER)
    except RunAborted as err:
        failure = err
    assert engine.calls == [] and sequences(other) == list(range(6)), (
        "another run took the object over and stored it; the watcher that had lost "
        "its claim went on and sent %d events" % len(sequences(engine)))
    assert failure is not None
    assert "lost its claim on trail/object-00.json.gz" in str(failure)
    # The one it had lost is not acknowledged. The other one was done when it came.
    assert acks == notes[1:]
    for key, _size, etag in notes:
        assert (two.get("r1", key, etag).status, two.get("r1", key, etag).events) == (DONE, 3)
