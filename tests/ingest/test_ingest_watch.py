from collections import namedtuple
from datetime import datetime, timezone

import pytest

from trailgrep.ingest import runner as runner_module
from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.runner import (
    DONE,
    FAILED,
    PARTIAL,
    IngestRunner,
    MemoryFileState,
    RunAborted,
    _object_info,
)
from trailgrep.objstore import LocalStore, ObjectInfo
from test_ingest_support import RecordingEngine, cloudtrail_file, sample_event

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]
FOREVER = 3600.0  # a flush_seconds that never comes due in a test


def rule(**fields):
    values = dict(id="r1", name="Trail", index="trail", source_type="test:watch",
                  prefix="trail/", format="cloudtrail", compression="gzip", steps=STEPS)
    values.update(fields)
    return IndexRule(**values)


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "store"))


def fill(store, objects, per_object=3, prefix="trail/"):
    """Write small objects; return their notifications as `(key, size, etag)` tuples."""
    for number in range(objects):
        records = [sample_event(number * per_object + offset) for offset in range(per_object)]
        store.put("%sobject-%04d.json.gz" % (prefix, number), cloudtrail_file(records))
    return [(info.key, info.size, info.etag) for info in store.list(prefix)]


def statuses(store, state, rule_id="r1"):
    out = []
    for info in store.list("trail/"):
        record = state.get(rule_id, info.key, info.etag)
        out.append(record.status if record else None)
    return out


def test_watch_ingests_announced_objects_in_shared_requests(store):
    notes = fill(store, objects=200)
    log = []
    engine, state = RecordingEngine(log=log), MemoryFileState()
    runner = IngestRunner(store, engine, [rule()], state, batch_events=90)
    totals = runner.watch(iter(notes), ack=lambda note: log.append(("ack", note)),
                          flush_seconds=FOREVER)
    assert (totals.objects, totals.events, totals.failed) == (200, 600, 0)
    assert totals.raw_bytes > 0 and totals.seconds > 0
    # 600 events at 90 a request, not one request per object.
    assert [len(batch) for _, batch in engine.calls] == [90] * 6 + [60]
    assert [event["sequence"] for event in engine.events()] == list(range(600))
    assert statuses(store, state) == [DONE] * 200
    # Every notification is acknowledged once, in order, after its events were accepted.
    assert [entry[1] for entry in log if entry[0] == "ack"] == notes
    accepted = set()
    files = {event["_id"]: event["_file"] for event in engine.events()}
    for kind, value in log:
        if kind == "ingest":
            accepted.add(value)
        else:
            mine = {ident for ident, key in files.items() if key == value[0]}
            assert len(mine) == 3 and mine <= accepted
    # Announcing the same objects again reads nothing and acknowledges at once.
    again = []
    totals = runner.watch(iter(notes), ack=again.append)
    assert (totals.objects, totals.events, totals.raw_bytes) == (0, 0, 0) and again == notes


def test_watch_takes_the_next_notification_only_when_the_engine_has_caught_up(store):
    notes = fill(store, objects=40)
    pulled = []

    def source():
        for note in notes:
            pulled.append(note)
            yield note

    class Slow(RecordingEngine):
        def ingest(self, index, events):
            # The request is sent before any further notification is asked for.
            taken.append(len(pulled))
            return RecordingEngine.ingest(self, index, events)

    taken = []
    runner = IngestRunner(store, Slow(), [rule()], MemoryFileState(), batch_events=30)
    assert runner.watch(source(), flush_seconds=FOREVER).events == 120
    assert taken == [10, 20, 30, 40]


def test_watch_sends_what_is_waiting_when_the_source_says_it_is_idle(store):
    notes = fill(store, objects=7)
    engine, acked = RecordingEngine(), []

    def source():
        for note in notes[:5]:
            yield note
        assert engine.count() == 0 and acked == []  # still collecting
        yield None
        assert engine.count() == 15 and acked == notes[:5]
        yield None  # nothing waiting: nothing happens
        for note in notes[5:]:
            yield note

    runner = IngestRunner(store, engine, [rule()], MemoryFileState())
    totals = runner.watch(source(), ack=acked.append, flush_seconds=FOREVER)
    assert (totals.objects, totals.events) == (7, 21)
    assert [len(batch) for _, batch in engine.calls] == [15, 6] and acked == notes


class Clock(object):
    """Stands in for the `time` module inside the runner."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now


def test_watch_does_not_let_events_wait_longer_than_flush_seconds(store, monkeypatch):
    notes = fill(store, objects=5)
    clock = Clock()
    monkeypatch.setattr(runner_module, "time", clock)
    engine = RecordingEngine()

    def source():
        yield notes[0]          # starts to wait
        clock.now += 4
        yield notes[1]          # 4 seconds: keeps waiting
        clock.now += 7
        yield notes[2]          # 11 seconds: all three are sent
        assert engine.count() == 9
        clock.now += 9
        yield notes[3]          # a new wait starts here
        clock.now += 9
        yield notes[4]          # 9 seconds: keeps waiting, sent when the source ends

    runner = IngestRunner(store, engine, [rule()], MemoryFileState())
    totals = runner.watch(source(), flush_seconds=10)
    assert totals.events == 15 and totals.seconds == 29
    assert [len(batch) for _, batch in engine.calls] == [9, 6]


def test_watch_with_no_waiting_time_sends_after_every_notification(store):
    notes = fill(store, objects=4)
    engine = RecordingEngine()
    runner = IngestRunner(store, engine, [rule()], MemoryFileState())
    assert runner.watch(iter(notes), flush_seconds=0).events == 12
    assert [len(batch) for _, batch in engine.calls] == [3, 3, 3, 3]


def test_watch_reads_an_object_once_however_often_it_is_announced(store):
    notes = fill(store, objects=3)
    engine, state, acked = RecordingEngine(), MemoryFileState(), []
    runner = IngestRunner(store, engine, [rule()], state)
    repeated = [notes[0], notes[0], notes[1], notes[0], None, notes[1], notes[2], notes[1]]
    totals = runner.watch(iter(repeated), ack=acked.append, flush_seconds=FOREVER)
    assert (totals.objects, totals.events, engine.count()) == (3, 9, 9)
    assert sorted(acked) == sorted(note for note in repeated if note)
    assert len({event["_id"] for event in engine.events()}) == 9


def test_watch_acknowledges_what_needs_no_work(store):
    notes = fill(store, objects=2)
    other = fill(store, objects=1, prefix="elsewhere/")
    engine, state, acked = RecordingEngine(), MemoryFileState(), []
    runner = IngestRunner(store, engine, [rule(key_regex=r"0000\.json\.gz$")], state)
    totals = runner.watch(iter(other + notes[1:] + notes[:1]), ack=acked.append)
    # Only one object matches the rule; the others are acknowledged without being read.
    assert (totals.objects, totals.events) == (1, 3)
    assert acked == other + notes[1:] + notes[:1]
    assert runner.watch(iter([]), ack=acked.append).objects == 0


def test_watch_acknowledges_only_when_every_matching_rule_is_done(store):
    notes = fill(store, objects=2)
    log, state = [], MemoryFileState()
    rules = [rule(), rule(id="r2", index="copy")]

    class Logging(RecordingEngine):
        def ingest(self, index, events):
            log.append(index)
            return RecordingEngine.ingest(self, index, events)

    engine = Logging()
    totals = IngestRunner(store, engine, rules, state).watch(
        iter(notes), ack=lambda note: log.append(note[0]), flush_seconds=FOREVER)
    assert (totals.objects, totals.events) == (4, 12)
    assert log == ["trail", "copy", notes[0][0], notes[1][0]]
    assert statuses(store, state, "r2") == [DONE, DONE]


def test_watch_stops_on_an_engine_failure_and_resumes_with_what_was_not_acknowledged(store):
    notes = fill(store, objects=20)
    engine, state, acked = RecordingEngine(fail_after=30), MemoryFileState(), []
    runner = IngestRunner(store, engine, [rule()], state, batch_events=12)
    with pytest.raises(RunAborted, match="engine is down") as stopped:
        runner.watch(iter(notes), ack=acked.append, flush_seconds=FOREVER)
    # Two requests of 12 were accepted: objects 1 to 8.
    assert engine.count() == 24 and acked == notes[:8]
    assert (stopped.value.totals.objects, stopped.value.totals.events) == (8, 24)
    assert statuses(store, state) == [DONE] * 8 + [PARTIAL] * 4 + [None] * 8

    engine.fail_after = None
    redelivered = [note for note in notes if note not in acked]
    totals = runner.watch(iter(redelivered), ack=acked.append, flush_seconds=FOREVER)
    assert (totals.objects, totals.events) == (12, 36)
    assert [event["sequence"] for event in engine.events()] == list(range(60))
    assert acked == notes and statuses(store, state) == [DONE] * 20


def test_watch_leaves_a_damaged_object_to_be_redelivered_until_it_gives_up(store):
    notes = fill(store, objects=2)
    whole = cloudtrail_file([sample_event(1000 + number) for number in range(300)])
    store.put("trail/object-0001b.json.gz", whole[:len(whole) // 2])
    info = next(i for i in store.list("trail/") if i.key.endswith("0001b.json.gz"))
    damaged = (info.key, info.size, info.etag)
    engine, state, acked = RecordingEngine(), MemoryFileState(), []
    runner = IngestRunner(store, engine, [rule()], state, max_attempts=3)

    totals = runner.watch(iter([notes[0], damaged, notes[1]]), ack=acked.append)
    assert (totals.objects, totals.failed) == (2, 1) and acked == notes
    sent = engine.count()
    assert 6 < sent < 306
    record = state.get("r1", info.key, info.etag)
    assert (record.status, record.attempts, record.events) == (FAILED, 1, sent - 6)
    # Redelivered: read again without sending anything twice; acknowledged the third time.
    assert runner.watch(iter([damaged]), ack=acked.append).failed == 1 and acked == notes
    assert runner.watch(iter([damaged]), ack=acked.append).failed == 1
    assert acked == notes + [damaged] and engine.count() == sent
    totals = runner.watch(iter([damaged]), ack=acked.append)
    assert (totals.failed, totals.raw_bytes) == (0, 0) and acked == notes + [damaged] * 2


def test_watch_accepts_several_shapes_of_notification(store):
    store.put("trail/a.json.gz", cloudtrail_file([{"n": 1}]))
    info = next(store.list("trail/"))
    Message = namedtuple("Message", "key size etag receipt")
    message = Message(info.key, info.size, info.etag, "receipt-1")
    when = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)

    assert _object_info(info) is info
    made = _object_info(message)
    assert isinstance(made, ObjectInfo)
    assert (made.key, made.size, made.etag) == (info.key, info.size, info.etag)
    assert _object_info((info.key, str(info.size), info.etag, when)) == ObjectInfo(
        info.key, info.size, info.etag, when)
    before = datetime.now(timezone.utc)
    assert before <= _object_info([info.key, None, info.etag]).last_modified

    for note in (info, message, (info.key, info.size, info.etag, when)):
        engine, acked = RecordingEngine(), []
        runner = IngestRunner(store, engine, [rule()], MemoryFileState())
        assert runner.watch(iter([note]), ack=acked.append).events == 1
        assert acked == [note]
        # Events without a time of their own get the object's last-modified time.
        if note is not message:
            expected = info.last_modified if note is info else when
            assert engine.events()[0]["_time"][:19] == expected.strftime("%Y-%m-%dT%H:%M:%S")


def test_watch_without_an_ack_callback_and_with_nothing_to_do(store):
    notes = fill(store, objects=3)
    engine = RecordingEngine()
    runner = IngestRunner(store, engine, [rule()], MemoryFileState())
    assert runner.watch(iter([None, None])).events == 0
    assert runner.watch(iter(notes)).events == 9


# -- live engine -----------------------------------------------------------------------


@pytest.mark.integration
def test_watch_against_live_quickwit(tmp_path):
    import time

    from trailgrep.engine import open_engine

    engine = open_engine()      # the provider TRAILGREP_ENGINE names, the built-in one when unset
    assert engine.health()
    name = "itest-ingest-watch"
    engine.delete_index(name)
    engine.create_index(name, commit_timeout_secs=5)
    store = LocalStore(str(tmp_path / "store"))
    notes = fill(store, objects=300)
    state, acked = MemoryFileState(), []
    runner = IngestRunner(store, engine, [rule(index=name)], state)

    # 900 events from 300 objects in two requests: one when the source is idle, one at the end.
    totals = runner.watch(iter(notes[:200] + [None] + notes[200:]), ack=acked.append,
                          flush_seconds=FOREVER)
    assert (totals.objects, totals.events, totals.rejected) == (300, 900, 0)
    assert acked == notes and statuses(store, state) == [DONE] * 300
    assert runner.watch(iter(notes)).events == 0

    def hits():
        body = {"query": {"match_all": {}}, "size": 1000}
        return [hit["_source"] for hit in engine.search([name], body)["hits"]["hits"]]

    deadline = time.time() + 40
    while time.time() < deadline and len(hits()) < 900:
        time.sleep(0.5)
    found = hits()
    assert sorted(event["sequence"] for event in found) == list(range(900))
    assert len({event["_id"] for event in found}) == 900
    engine.delete_index(name)
