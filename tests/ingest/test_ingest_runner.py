import multiprocessing
import os
import time
from collections import Counter

import pytest

from trailgrep.core import event_id
from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.runner import (
    DONE,
    FAILED,
    PARTIAL,
    FileRecord,
    IngestRunner,
    MemoryFileState,
    RunAborted,
    SqliteFileState,
    Totals,
    _chunks,
    ingest_object,
)
from trailgrep.objstore import LocalStore, ObjectInfo
from test_ingest_support import (
    CrashingEngine,
    DiesResolvingEngine,
    DyingFileEngine,
    FileEngine,
    FileHook,
    KillSwitch,
    PoisonedFileEngine,
    RecordingEngine,
    run_once_in_child,
    cloudtrail_file,
    jsonl,
    sample_event,
    use_source,
)

# These rules name everything themselves, so they behave the same in worker processes,
# where the throwaway source types of this test session are not registered.
STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]


def rule(**fields):
    values = dict(id="r1", name="Trail", index="trail", source_type="test:runner",
                  prefix="trail/", format="cloudtrail", compression="gzip", steps=STEPS)
    values.update(fields)
    return IndexRule(**values)


def fill(store, files=3, per_file=40, prefix="trail/", start=0):
    """Write CloudTrail-shaped files; return the `sequence` numbers they hold."""
    number = start
    for index in range(files):
        records = [sample_event(number + offset) for offset in range(per_file)]
        store.put("%s2026/12/20/file-%03d.json.gz" % (prefix, index), cloudtrail_file(records))
        number += per_file
    return list(range(start, number))


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "store"))


def sequences(events):
    return sorted(event["sequence"] for event in events)


def fill_small(store, objects, per_object=3):
    """Write many small CloudTrail-shaped objects; return the `sequence` numbers they hold."""
    for number in range(objects):
        records = [sample_event(number * per_object + offset) for offset in range(per_object)]
        store.put("trail/%02d/small-%05d.json.gz" % (number % 50, number),
                  cloudtrail_file(records))
    return list(range(objects * per_object))


def records_of(store, state, rule_id="r1"):
    """The state record of every object under `trail/`, by key (None when there is none)."""
    return {info.key: state.get(rule_id, info.key, info.etag) for info in store.list("trail/")}


# -- run_once --------------------------------------------------------------------------


def test_run_once_ingests_new_objects_and_is_idempotent(store):
    expected = fill(store)
    engine, state = RecordingEngine(), MemoryFileState()
    runner = IngestRunner(store, engine, [rule()], state)

    totals = runner.run_once()
    assert isinstance(totals, Totals)
    assert (totals.objects, totals.events, totals.failed, totals.bad_records) == (3, 120, 0, 0)
    assert totals.raw_bytes > 120 * 200 and totals.seconds > 0
    assert sequences(engine.events("trail")) == expected
    assert {index for index, _ in engine.calls} == {"trail"}
    for event in engine.events():
        assert {"_time", "_type", "_id", "_file", "_ingest_time", "_all"} <= set(event)
        assert event["_type"] == "test:runner" and event["_file"].startswith("trail/2026/12/20/")
    assert len({event["_id"] for event in engine.events()}) == 120

    # Nothing new: nothing is read and nothing is sent.
    again = runner.run_once()
    assert (again.objects, again.events, again.raw_bytes) == (0, 0, 0)
    assert engine.count() == 120

    # A new object is picked up on its own.
    store.put("trail/2026/12/21/new.json.gz", cloudtrail_file([sample_event(500)]))
    third = runner.run_once()
    assert (third.objects, third.events) == (1, 1)
    assert sequences(engine.events()) == expected + [500]


def test_a_changed_object_is_ingested_again(store):
    store.put("trail/a.json.gz", cloudtrail_file([sample_event(1)]))
    engine = RecordingEngine()
    runner = IngestRunner(store, engine, [rule()], MemoryFileState())
    runner.run_once()
    store.put("trail/a.json.gz", cloudtrail_file([sample_event(n) for n in (1, 2, 3)]))
    assert runner.run_once().events == 3
    assert sequences(engine.events()) == [1, 1, 2, 3]


def test_state_is_kept_per_rule_key_and_etag(store):
    fill(store, files=2, per_file=5)
    state = MemoryFileState()
    IngestRunner(store, RecordingEngine(), [rule()], state).run_once()
    infos = list(store.list("trail/"))
    assert len(state) == 2
    for info in infos:
        record = state.get("r1", info.key, info.etag)
        assert (record.status, record.events) == (DONE, 5)
        assert (record.bad_records, record.attempts) == (0, 0)
        assert record.raw_bytes > 0 and record.error is None and record.updated_at > 0
        assert state.get("r1", info.key, "another-etag") is None
        assert state.get("r2", info.key, info.etag) is None


def test_on_event_sees_every_event_before_it_is_indexed(store):
    expected = fill(store, files=2, per_file=25)
    log = []
    engine = RecordingEngine(log=log)
    runner = IngestRunner(store, engine, [rule()], MemoryFileState(),
                          on_event=lambda event: log.append(("hook", event["_id"])),
                          batch_events=10)
    runner.run_once()
    hooked = [event_id for kind, event_id in log if kind == "hook"]
    indexed = [event_id for kind, event_id in log if kind == "ingest"]
    assert len(hooked) == len(expected) and hooked == indexed
    for position, (kind, ident) in enumerate(log):
        if kind == "ingest":
            assert ("hook", ident) in log[:position]
    # The hook gets the finished event, the very object that is sent to the engine.
    assert all("_all" in event and "_time" in event for event in engine.events())


def test_the_ingest_time_can_be_given_to_the_runner(store):
    """Without `now` the clock is read; a caller that replays or seeds data sets it."""
    from datetime import datetime, timezone
    fill(store, files=2, per_file=5)
    engine = RecordingEngine()
    IngestRunner(store, engine, [rule()], MemoryFileState(),
                 now="2026-12-20T10:05:00Z").run_once()
    assert {event["_ingest_time"] for event in engine.events()} == {"2026-12-20T10:05:00.000Z"}
    # A datetime, and epoch seconds.
    for given in (datetime(2026, 12, 20, 10, 5, tzinfo=timezone.utc), 1797761100):
        engine = RecordingEngine()
        IngestRunner(store, engine, [rule()], MemoryFileState(), now=given).run_once()
        assert {event["_ingest_time"] for event in engine.events()} == \
            {"2026-12-20T10:05:00.000Z"}
    # A callable is asked once for each object, just before it is read.
    asked = []

    def clock():
        asked.append(len(asked))
        return 1797761100 + 60 * len(asked)

    engine = RecordingEngine()
    IngestRunner(store, engine, [rule()], MemoryFileState(), now=clock).run_once()
    assert len(asked) == 2
    by_file = {}
    for event in engine.events():
        by_file.setdefault(event["_file"], set()).add(event["_ingest_time"])
    assert sorted(times for times in by_file.values()) == [
        {"2026-12-20T10:06:00.000Z"}, {"2026-12-20T10:07:00.000Z"}]
    # `watch` and a backfill in this process take it too; the default is the clock.
    engine = RecordingEngine()
    IngestRunner(store, engine, [], MemoryFileState(),
                 now="2026-12-20T10:05:00Z").backfill(rule(), workers=1)
    assert {event["_ingest_time"] for event in engine.events()} == {"2026-12-20T10:05:00.000Z"}
    engine = RecordingEngine()
    IngestRunner(store, engine, [rule()], MemoryFileState()).run_once()
    assert all(event["_ingest_time"] > "2026-12-20T10:07" for event in engine.events())


def test_events_are_sent_in_batches(store):
    fill(store, files=1, per_file=45)
    engine = RecordingEngine()
    IngestRunner(store, engine, [rule()], MemoryFileState(), batch_events=10).run_once()
    assert [len(batch) for _, batch in engine.calls] == [10, 10, 10, 10, 5]
    assert [event["sequence"] for event in engine.events()] == list(range(45))


def test_large_events_are_sent_in_batches_bounded_by_bytes(store):
    records = [dict(sample_event(number), blob="b" * 100000) for number in range(60)]
    store.put("trail/large.json.gz", cloudtrail_file(records))
    engine = RecordingEngine()
    runner = IngestRunner(store, engine, [rule()], MemoryFileState(), batch_bytes=2 * 1024 * 1024)
    assert runner.run_once().events == 60
    sizes = [len(batch) for _, batch in engine.calls]
    # 6 MB of input in 2 MB batches: several requests, none holding the whole object.
    assert len(sizes) >= 3 and max(sizes) <= 40 and sum(sizes) == 60
    assert [event["sequence"] for event in engine.events()] == list(range(60))


def test_each_rule_reads_only_its_objects_into_its_index(store, monkeypatch):
    use_source(monkeypatch, id="test:with-defaults", default_format="jsonl",
               default_compression="none", key_regex=r"\.jsonl$", timestamp_paths=("eventTime",),
               normalize=lambda event: {"event": {"action": event["eventName"]}})
    fill(store, files=2, per_file=3, prefix="trail/")
    store.put("app/a.jsonl", jsonl([sample_event(100), sample_event(101)]))
    store.put("app/readme.txt", b"not a log file")
    store.put("elsewhere/b.jsonl", jsonl([sample_event(200)]))
    engine = RecordingEngine()
    rules = [rule(),
             IndexRule(id="r2", name="App", index="app", source_type="test:with-defaults",
                       prefix="app/")]
    totals = IngestRunner(store, engine, rules, MemoryFileState()).run_once()
    assert (totals.objects, totals.events) == (3, 8)
    assert sequences(engine.events("trail")) == [0, 1, 2, 3, 4, 5]
    assert sequences(engine.events("app")) == [100, 101]
    app = engine.events("app")[0]
    assert app["_type"] == "test:with-defaults" and app["ecs"]["event"]["action"]
    assert app["_time"].startswith("2026-12-20T10:00:")


def test_two_rules_over_the_same_objects_keep_separate_state(store):
    fill(store, files=1, per_file=4)
    engine, state = RecordingEngine(), MemoryFileState()
    rules = [rule(), rule(id="r2", index="copy")]
    assert IngestRunner(store, engine, rules, state).run_once().events == 8
    assert sequences(engine.events("trail")) == sequences(engine.events("copy")) == [0, 1, 2, 3]
    assert IngestRunner(store, engine, rules, state).run_once().events == 0


def test_engine_reply_counts_rejected_events(store):
    fill(store, files=1, per_file=6)

    class Picky(RecordingEngine):
        def ingest(self, index, events):
            RecordingEngine.ingest(self, index, events)
            return {"ingested": len(events) - 2, "rejected": 2}

    state = MemoryFileState()
    totals = IngestRunner(store, Picky(), [rule()], state).run_once()
    info = next(store.list("trail/"))
    assert totals.rejected == 2 and state.get("r1", info.key, info.etag).rejected == 2


def test_an_engine_that_returns_nothing_is_fine(store):
    fill(store, files=1, per_file=6)

    class Quiet(RecordingEngine):
        def ingest(self, index, events):
            RecordingEngine.ingest(self, index, events)

    assert IngestRunner(store, Quiet(), [rule()], MemoryFileState()).run_once().events == 6


# -- requests shared between objects ---------------------------------------------------


def test_many_small_objects_share_a_handful_of_requests(store):
    expected = fill_small(store, objects=5000)
    engine, state = RecordingEngine(), MemoryFileState()
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert (totals.objects, totals.events, totals.failed) == (5000, 15000, 0)
    # 15,000 events at 2,000 a request, not one request per object.
    assert len(engine.calls) == 8
    assert all(len(batch) <= 2000 for _, batch in engine.calls)
    assert sequences(engine.events()) == expected
    assert len({event["_id"] for event in engine.events()}) == 15000
    records = records_of(store, state)
    assert len(records) == 5000
    assert all((record.status, record.events) == (DONE, 3) for record in records.values())
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 0
    assert len(engine.calls) == 8


def test_an_object_is_recorded_only_after_its_last_event_was_accepted(store):
    fill(store, files=12, per_file=7)
    state = MemoryFileState()
    etags = {info.key: info.etag for info in store.list("trail/")}
    seen = []

    class Checking(RecordingEngine):
        def ingest(self, index, events):
            events = list(events)
            # Nothing in this request may be on record yet ...
            waiting = {event["_file"] for event in events}
            seen.append([key for key in waiting if state.get("r1", key, etags[key])])
            # ... and everything recorded so far was accepted in full.
            accepted = Counter(event["_file"] for event in self.events())
            for key, etag in etags.items():
                record = state.get("r1", key, etag)
                assert record is None or (record.status == DONE and accepted[key] == 7)
            return RecordingEngine.ingest(self, index, events)

    engine = Checking()
    totals = IngestRunner(store, engine, [rule()], state, batch_events=20).run_once()
    assert (totals.objects, totals.events) == (12, 84)
    assert [len(batch) for _, batch in engine.calls] == [20, 20, 20, 20, 4]
    assert seen == [[]] * 5
    assert all(record.status == DONE for record in records_of(store, state).values())


def test_an_engine_failure_in_a_shared_request_resumes_without_gaps_or_duplicates(store):
    expected = fill(store, files=20, per_file=7)
    engine, state = RecordingEngine(fail_after=60), MemoryFileState()
    runner = IngestRunner(store, engine, [rule()], state, batch_events=25)
    with pytest.raises(RunAborted, match="engine is down") as stopped:
        runner.run_once()
    # Two requests of 25 were accepted; the third, holding events 50 to 74, was not.
    assert engine.count() == 50
    assert (stopped.value.totals.objects, stopped.value.totals.events) == (7, 50)
    records = list(records_of(store, state).values())
    assert [(record.status, record.events) for record in records[:7]] == [(DONE, 7)] * 7
    # Object 8 had one event accepted; objects 9 to 11 had events only in the lost request.
    assert [(record.status, record.events) for record in records[7:11]] == [
        (PARTIAL, 1), (PARTIAL, 0), (PARTIAL, 0), (PARTIAL, 0)]
    assert all("engine is down" in record.error for record in records[7:11])
    assert records[11:] == [None] * 9

    engine.fail_after = None
    totals = runner.run_once()
    assert (totals.objects, totals.events) == (13, 90)
    assert [event["sequence"] for event in engine.events()] == expected
    assert all((record.status, record.events) == (DONE, 7)
               for record in records_of(store, state).values())


def test_a_large_object_between_small_ones_is_still_sent_as_a_stream(store):
    small = [sample_event(number) for number in range(6)]
    store.put("trail/a-small.json.gz", cloudtrail_file(small[:3]))
    large = [dict(sample_event(100 + number), blob="b" * 100000) for number in range(60)]
    store.put("trail/b-large.json.gz", cloudtrail_file(large))
    store.put("trail/c-small.json.gz", cloudtrail_file(small[3:]))
    engine, state = RecordingEngine(), MemoryFileState()
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert (totals.objects, totals.events) == (3, 66)
    sizes = [len(batch) for _, batch in engine.calls]
    # 6 MB of input in 2 MB requests; the small objects ride along with the large one.
    assert 3 <= len(sizes) <= 5 and max(sizes) <= 45
    assert [event["sequence"] for event in engine.events()] == (
        [0, 1, 2] + list(range(100, 160)) + [3, 4, 5])
    first, last = engine.calls[0][1], engine.calls[-1][1]
    assert {event["_file"] for event in first} == {"trail/a-small.json.gz",
                                                   "trail/b-large.json.gz"}
    assert last[-1]["_file"] == "trail/c-small.json.gz"


def test_a_damaged_object_in_a_shared_request_does_not_hurt_its_neighbours(store):
    fill(store, files=4, per_file=5)
    whole = cloudtrail_file([sample_event(1000 + number) for number in range(300)])
    store.put("trail/2026/12/20/file-001b.json.gz", whole[:len(whole) // 2])
    store.put("trail/2026/12/20/file-001c.json.gz", b"")
    engine, state = RecordingEngine(), MemoryFileState()
    totals = IngestRunner(store, engine, [rule()], state).run_once()
    assert (totals.objects, totals.failed) == (5, 1) and len(engine.calls) == 1
    records = records_of(store, state)
    damaged = records.pop("trail/2026/12/20/file-001b.json.gz")
    empty = records.pop("trail/2026/12/20/file-001c.json.gz")
    assert damaged.status == FAILED and 0 < damaged.events < 300 and damaged.attempts == 1
    assert (empty.status, empty.events) == (DONE, 0)
    assert all((record.status, record.events) == (DONE, 5) for record in records.values())
    assert totals.events == 20 + damaged.events == engine.count()


def test_rejected_events_of_a_shared_request_are_counted_once(store):
    store.put("trail/a.json.gz", cloudtrail_file([sample_event(n) for n in range(2)]))
    store.put("trail/b.json.gz", cloudtrail_file([sample_event(n) for n in range(2, 8)]))

    class Picky(RecordingEngine):
        def ingest(self, index, events):
            RecordingEngine.ingest(self, index, events)
            return {"ingested": len(events) - 2, "rejected": 2}

    state = MemoryFileState()
    totals = IngestRunner(store, Picky(), [rule()], state).run_once()
    records = records_of(store, state)
    # The engine does not say which events it rejected: the larger object carries them.
    assert totals.rejected == 2
    assert [records[key].rejected for key in sorted(records)] == [0, 2]


@pytest.mark.parametrize("moment", ["between requests", "after a request"])
def test_a_killed_run_never_records_an_object_the_engine_did_not_accept(store, tmp_path, moment):
    expected = fill_small(store, objects=50)
    os.mkdir(str(tmp_path / "engine"))
    state_path = str(tmp_path / "state.db")
    if moment == "between requests":
        # Dies while the fourth request (events 90 to 119) is being collected.
        engine, hook = FileEngine(tmp_path / "engine"), KillSwitch(100)
    else:
        # Dies when the engine has accepted the second request but nothing recorded it.
        engine, hook = DyingFileEngine(tmp_path / "engine", die_after=2), None
    child = multiprocessing.get_context("spawn").Process(
        target=run_once_in_child, args=(store.root, engine, state_path, rule(), hook, 30))
    child.start()
    child.join(120)
    assert child.exitcode == 13

    survivor = FileEngine(tmp_path / "engine")
    accepted = Counter(event["_file"] for event in survivor.events())
    state = SqliteFileState(state_path)
    records = records_of(store, state)
    done = [key for key in sorted(records) if records[key] is not None]
    assert all(records[key].status == DONE and accepted[key] == 3 for key in done)
    if moment == "between requests":
        assert sequences(survivor.events()) == expected[:90]
        assert len(done) == 30 and set(done) == set(accepted)
    else:
        assert sequences(survivor.events()) == expected[:60]
        assert len(done) == 10 and len(accepted) == 20

    # The next run delivers the rest. Only the request nobody recorded is sent again.
    totals = IngestRunner(store, survivor, [rule()], state, batch_events=30).run_once()
    assert totals.objects == 50 - len(done)
    counts = Counter(event["sequence"] for event in survivor.events())
    assert sorted(counts) == expected
    repeated = sorted(number for number, count in counts.items() if count > 1)
    assert repeated == ([] if moment == "between requests" else expected[30:60])
    assert all(record.status == DONE for record in records_of(store, state).values())
    state.close()


# -- failures --------------------------------------------------------------------------


def test_a_damaged_object_is_recorded_and_retried_a_few_times_without_duplicates(store):
    good = fill(store, files=2, per_file=10)
    whole = cloudtrail_file([sample_event(1000 + number) for number in range(300)])
    store.put("trail/damaged.json.gz", whole[:len(whole) // 2])
    engine, state = RecordingEngine(), MemoryFileState()
    runner = IngestRunner(store, engine, [rule()], state, max_attempts=3)

    totals = runner.run_once()
    assert (totals.objects, totals.failed) == (2, 1)
    salvaged = [event["sequence"] for event in engine.events() if event["sequence"] >= 1000]
    assert 0 < len(salvaged) < 300 and salvaged == list(range(1000, 1000 + len(salvaged)))
    assert sequences(engine.events())[:20] == good

    info = next(i for i in store.list("trail/") if i.key.endswith("damaged.json.gz"))
    record = state.get("r1", info.key, info.etag)
    assert (record.status, record.attempts, record.events) == (FAILED, 1, len(salvaged))
    assert "EOFError" in record.error

    # Retried twice more, sending nothing twice, then left alone.
    sent = engine.count()
    for attempt in (2, 3):
        totals = runner.run_once()
        assert (totals.objects, totals.failed, totals.events) == (0, 1, 0)
        assert state.get("r1", info.key, info.etag).attempts == attempt
    totals = runner.run_once()
    assert (totals.failed, totals.raw_bytes) == (0, 0)
    assert state.get("r1", info.key, info.etag).attempts == 3
    assert engine.count() == sent


def test_an_engine_failure_stops_the_run_and_the_next_run_resumes(store):
    expected = fill(store, files=3, per_file=35)
    engine, state = RecordingEngine(fail_after=60), MemoryFileState()
    runner = IngestRunner(store, engine, [rule()], state, batch_events=10)

    with pytest.raises(RunAborted, match="engine is down") as stopped:
        runner.run_once()
    assert isinstance(stopped.value.__cause__, ConnectionError)
    # Six requests of ten went through: file 1 (35 events) and 25 events of file 2.
    assert engine.count() == 60
    assert (stopped.value.totals.objects, stopped.value.totals.events) == (1, 60)
    assert "file-001" in str(stopped.value)
    infos = list(store.list("trail/"))
    assert state.get("r1", infos[0].key, infos[0].etag).status == DONE
    partial = state.get("r1", infos[1].key, infos[1].etag)
    assert (partial.status, partial.events, partial.attempts) == (PARTIAL, 25, 0)
    assert state.get("r1", infos[2].key, infos[2].etag) is None

    # Still down: nothing changes, however often it is tried.
    for _ in range(4):
        with pytest.raises(RunAborted):
            runner.run_once()
    assert engine.count() == 60

    engine.fail_after = None
    totals = runner.run_once()
    assert (totals.objects, totals.events) == (2, 45)
    assert [event["sequence"] for event in engine.events()] == expected  # no gaps, no duplicates
    assert all(state.get("r1", info.key, info.etag).status == DONE for info in infos)
    assert state.get("r1", infos[1].key, infos[1].etag).events == 35
    assert runner.run_once().events == 0


def test_a_failing_on_event_hook_stops_the_run_and_loses_nothing(store):
    expected = fill(store, files=3, per_file=10)
    seen = []

    def hook(event):
        if event["sequence"] == 17 and not hook.repaired:
            raise ValueError("detection engine bug")
        seen.append(event["sequence"])

    hook.repaired = False
    engine, state = RecordingEngine(), MemoryFileState()
    runner = IngestRunner(store, engine, [rule()], state, on_event=hook, batch_events=12)
    with pytest.raises(RunAborted, match="on_event failed: ValueError: detection engine bug"):
        runner.run_once()
    # Everything the hook saw was delivered before stopping.
    assert [event["sequence"] for event in engine.events()] == list(range(17)) == seen
    infos = list(store.list("trail/"))
    records = [state.get("r1", info.key, info.etag) for info in infos]
    assert (records[0].status, records[0].events) == (DONE, 10)
    assert (records[1].status, records[1].events) == (PARTIAL, 7)
    assert records[2] is None
    hook.repaired = True
    assert runner.run_once().events == 13
    assert [event["sequence"] for event in engine.events()] == expected == seen


def test_ingest_object_reports_instead_of_raising(store):
    fill(store, files=1, per_file=5)
    info = next(store.list("trail/"))
    ok = ingest_object(store, RecordingEngine(), rule(), info)
    assert (ok.status, ok.events, ok.new_events, ok.error) == (DONE, 5, 5, None)
    resumed = ingest_object(store, RecordingEngine(), rule(), info, skip=3)
    assert (resumed.status, resumed.events, resumed.new_events) == (DONE, 5, 2)
    down = ingest_object(store, RecordingEngine(fail_after=0), rule(), info)
    assert (down.status, down.events, down.new_events) == (PARTIAL, 0, 0)
    assert "engine is down" in down.error
    store.delete(info.key)
    gone = ingest_object(store, RecordingEngine(), rule(), info)
    assert gone.status == FAILED and "cannot open" in gone.error


# -- FileState -------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_file_state_get_and_put(kind, tmp_path):
    state = MemoryFileState() if kind == "memory" else SqliteFileState(str(tmp_path / "state.db"))
    assert state.get("r1", "a/b.gz", "e1") is None
    state.put(FileRecord("r1", "a/b.gz", "e1", PARTIAL, events=7, raw_bytes=900))
    state.put(FileRecord("r1", "a/b.gz", "e2", DONE, events=9, raw_bytes=1200, bad_records=1,
                         rejected=2, error="note", attempts=1, updated_at=123.5))
    state.put(FileRecord("r2", "a/b.gz", "e1", FAILED, error="cannot read", attempts=2))
    first = state.get("r1", "a/b.gz", "e1")
    assert (first.status, first.events, first.raw_bytes, first.error) == (PARTIAL, 7, 900, None)
    assert first.updated_at > 0
    assert state.get("r1", "a/b.gz", "e2") == FileRecord(
        "r1", "a/b.gz", "e2", DONE, 9, 1200, 1, 2, "note", 1, 123.5)
    assert state.get("r2", "a/b.gz", "e1").attempts == 2
    assert state.get("r2", "a/b.gz", "e2") is None
    # Putting again replaces the row.
    state.put(FileRecord("r1", "a/b.gz", "e1", DONE, events=20))
    replaced = state.get("r1", "a/b.gz", "e1")
    assert (replaced.status, replaced.events) == (DONE, 20)


def test_sqlite_state_survives_a_restart_and_keeps_runs_idempotent(store, tmp_path):
    expected = fill(store)
    path = str(tmp_path / "trailgrep.db")
    engine = RecordingEngine()

    state = SqliteFileState(path)
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 120
    state.close()

    state = SqliteFileState(path)
    fresh = IngestRunner(store, engine, [rule()], state)
    assert fresh.run_once().events == 0
    store.put("trail/2026/12/21/late.json.gz", cloudtrail_file([sample_event(900)]))
    assert fresh.run_once().events == 1
    assert sequences(engine.events()) == expected + [900]
    state.close()


def test_sqlite_state_table_name(tmp_path):
    path = str(tmp_path / "shared.db")
    one, two = SqliteFileState(path, table="files"), SqliteFileState(path, table="ingest_files")
    one.put(FileRecord("r1", "k", "e", DONE))
    assert two.get("r1", "k", "e") is None and one.get("r1", "k", "e").status == DONE
    with pytest.raises(ValueError):
        SqliteFileState(path, table="files; drop table files")
    assert SqliteFileState(":memory:").get("r", "k", "e") is None


def test_sqlite_state_default_table_is_ingest_files(tmp_path):
    import sqlite3

    path = str(tmp_path / "trailgrep.db")
    state = SqliteFileState(path)
    state.put(FileRecord("r1", "k", "e", DONE))
    state.close()
    tables = [row[0] for row in sqlite3.connect(path).execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'")]
    assert tables == ["ingest_files"]


# -- backfill --------------------------------------------------------------------------


def test_backfill_in_this_process(store):
    expected = fill(store, files=4, per_file=20)
    fill(store, files=1, per_file=5, prefix="other/")
    engine, state = RecordingEngine(), MemoryFileState()
    hooked = []
    runner = IngestRunner(store, engine, [], state, on_event=hooked.append)
    totals = runner.backfill(rule(), workers=1)
    assert (totals.objects, totals.events, totals.failed) == (4, 80, 0)
    assert totals.raw_bytes > 0 and totals.seconds > 0
    assert sequences(engine.events("trail")) == expected and len(hooked) == 80
    assert runner.backfill(rule(), workers=1).objects == 0


def test_backfill_with_worker_processes(store, tmp_path):
    expected = fill(store, files=6, per_file=50)
    os.mkdir(str(tmp_path / "engine"))
    os.mkdir(str(tmp_path / "hook"))
    engine, hook = FileEngine(tmp_path / "engine"), FileHook(tmp_path / "hook")
    state = SqliteFileState(str(tmp_path / "state.db"))
    # A small byte limit, so that the six files are handed out as several chunks.
    runner = IngestRunner(store, engine, [], state, on_event=hook, batch_events=20,
                          batch_bytes=3000)

    totals = runner.backfill(rule(), workers=2)
    assert (totals.objects, totals.events, totals.failed, totals.bad_records) == (6, 300, 0, 0)
    assert totals.raw_bytes > 300 * 200 and totals.seconds > 0

    events = engine.events()
    assert sequences(events) == expected
    assert len({event["_id"] for event in events}) == 300
    assert sorted(hook.seen()) == sorted(event["_id"] for event in events)
    batches = engine.batches()
    assert {index for index, _, _ in batches} == {"trail"}
    assert all(len(batch) <= 20 for _, _, batch in batches)
    # The workers, not this process, parsed the files and posted to the engine.
    pids = {pid for _, pid, _ in batches}
    assert os.getpid() not in pids and 1 <= len(pids) <= 2

    for info in store.list("trail/"):
        record = state.get("r1", info.key, info.etag)
        assert (record.status, record.events) == (DONE, 50)

    # Done objects are skipped by a second backfill and by run_once.
    assert runner.backfill(rule(), workers=2).objects == 0
    assert IngestRunner(store, engine, [rule()], state).run_once().events == 0
    assert len(engine.events()) == 300
    state.close()


def test_backfill_ids_match_single_process_ids(store, tmp_path):
    fill(store, files=3, per_file=10)
    os.mkdir(str(tmp_path / "engine"))
    parallel = FileEngine(tmp_path / "engine")
    IngestRunner(store, parallel, [], MemoryFileState()).backfill(rule(), workers=3)
    single = RecordingEngine()
    IngestRunner(store, single, [rule()], MemoryFileState()).run_once()
    assert sorted(e["_id"] for e in parallel.events()) == sorted(e["_id"] for e in single.events())
    key = next(store.list("trail/")).key
    assert event_id(key, 0) in {e["_id"] for e in single.events()}


def test_backfill_stops_when_a_worker_cannot_reach_the_engine(store, tmp_path):
    fill(store, files=4, per_file=10)
    engine = FileEngine(tmp_path / "no-such-folder")  # every write fails
    state = MemoryFileState()
    with pytest.raises(RunAborted, match="FileNotFoundError"):
        IngestRunner(store, engine, [], state).backfill(rule(), workers=2)
    records = [state.get("r1", info.key, info.etag) for info in store.list("trail/")]
    assert all(record is None or (record.status, record.events) == (PARTIAL, 0)
               for record in records)
    assert any(record is not None for record in records)


def test_backfill_does_not_hang_when_a_worker_process_dies(store):
    fill(store, files=4, per_file=10)
    state = MemoryFileState()
    with pytest.raises(RunAborted, match="worker process died"):
        IngestRunner(store, CrashingEngine(), [], state).backfill(rule(), workers=2)
    assert len(state) == 0  # nothing was recorded as done, so nothing is skipped later
    engine = RecordingEngine()
    assert IngestRunner(store, engine, [], state).backfill(rule(), workers=1).events == 40


def test_backfill_workers_share_requests_between_small_objects(store, tmp_path):
    expected = fill_small(store, objects=2500)
    os.mkdir(str(tmp_path / "engine"))
    engine, state = FileEngine(tmp_path / "engine"), MemoryFileState()
    totals = IngestRunner(store, engine, [], state).backfill(rule(), workers=2)
    assert (totals.objects, totals.events, totals.failed) == (2500, 7500, 0)
    batches = engine.batches()
    # Three chunks of up to 1,000 objects; each takes one or two requests.
    assert 3 <= len(batches) <= 6
    assert os.getpid() not in {pid for _, pid, _ in batches}
    assert sequences(engine.events()) == expected
    assert all((record.status, record.events) == (DONE, 3)
               for record in records_of(store, state).values())


def test_backfill_records_what_the_other_workers_got_accepted_before_it_stops(store, tmp_path):
    expected = fill(store, files=12, per_file=10)
    os.mkdir(str(tmp_path / "engine"))
    engine = PoisonedFileEngine(tmp_path / "engine", poison="file-005")
    state = MemoryFileState()
    # A byte limit below the size of one file: every object is a chunk of its own.
    runner = IngestRunner(store, engine, [], state, batch_events=4, batch_bytes=100)
    with pytest.raises(RunAborted, match="file-005.*engine is down"):
        runner.backfill(rule(), workers=3)
    accepted = Counter(event["_file"] for event in engine.events())
    records = records_of(store, state)
    poisoned = next(key for key in records if "file-005" in key)
    assert (records[poisoned].status, records[poisoned].events) == (PARTIAL, 0)
    # Whatever the engine accepted is on record, so nothing is sent twice later.
    for key, record in records.items():
        assert accepted[key] == (record.events if record else 0)
        assert record is None or record.status == (DONE if key != poisoned else PARTIAL)

    engine.poison = None
    totals = runner.backfill(rule(), workers=3)
    assert totals.objects == 12 - sum(1 for key in accepted)
    assert sorted(event["sequence"] for event in engine.events()) == expected


def test_chunks_group_small_objects_and_leave_large_ones_alone():
    def task(key, size):
        return ObjectInfo(key, size, "etag", None), 0

    tasks = [task("a", 10), task("b", 10), task("big", 500), task("c", 60), task("d", 60),
             task("e", 5), task("f", 5), task("g", 5), task("h", 5)]
    chunks = list(_chunks(iter(tasks), max_objects=3, max_bytes=100))
    assert [[info.key for info, _ in chunk] for chunk in chunks] == [
        ["a", "b"], ["big"], ["c", "d"], ["e", "f", "g"], ["h"]]
    assert list(_chunks(iter([]), 3, 100)) == []


def test_backfill_with_one_object_or_none_stays_in_this_process(store):
    engine = RecordingEngine()  # in memory: would see nothing if a worker did the work
    runner = IngestRunner(store, engine, [], MemoryFileState())
    assert runner.backfill(rule(), workers=4).objects == 0
    fill(store, files=1, per_file=7)
    totals = runner.backfill(rule(), workers=4)
    assert (totals.objects, totals.events, engine.count()) == (1, 7, 7)


# -- live engine -----------------------------------------------------------------------


@pytest.mark.integration
def test_run_once_and_backfill_against_live_quickwit(tmp_path):
    from trailgrep.engine import open_engine

    engine = open_engine()      # the provider TRAILGREP_ENGINE names, the built-in one when unset
    assert engine.health()
    name = "itest-ingest"
    engine.delete_index(name)
    engine.create_index(name, commit_timeout_secs=5)
    store = LocalStore(str(tmp_path / "store"))
    expected = fill(store, files=3, per_file=40, prefix="trail/")
    expected += fill(store, files=4, per_file=25, prefix="old/", start=1000)

    state = SqliteFileState(str(tmp_path / "state.db"))
    live = rule(index=name)
    runner = IngestRunner(store, engine, [live], state)
    assert runner.run_once().events == 120
    totals = runner.backfill(rule(id="r-old", index=name, prefix="old/"), workers=2)
    assert (totals.objects, totals.events) == (4, 100)
    assert runner.run_once().events == 0

    def hits(body):
        body = dict(body, size=1000)
        return [hit["_source"] for hit in engine.search([name], body)["hits"]["hits"]]

    deadline = time.time() + 40
    while time.time() < deadline and len(hits({"query": {"match_all": {}}})) < 220:
        time.sleep(0.5)
    found = hits({"query": {"match_all": {}}})
    assert sorted(event["sequence"] for event in found) == sorted(expected)
    assert len({event["_id"] for event in found}) == 220
    assert all("_all" not in event for event in found)  # indexed, not stored
    by_ip = hits({"query": {"match_phrase": {"_all": "198.51.100.8"}}})
    assert by_ip and all(event["sourceIPAddress"] == "198.51.100.8" for event in by_ip)
    assert hits({"query": {"term": {"_type": "test:runner"}}}) and not hits(
        {"query": {"match_phrase": {"_all": found[0]["_id"]}}})
    engine.delete_index(name)
    state.close()


def test_parent_saves_pending_receipt_before_backfill_worker_resolves(store, tmp_path):
    expected = fill(store, files=2, per_file=5)
    (tmp_path / "engine").mkdir()
    engine = DiesResolvingEngine(tmp_path / "engine")
    path = str(tmp_path / "state.db")
    first = SqliteFileState(path)
    with pytest.raises(RunAborted, match="worker process died"):
        IngestRunner(store, engine, [], first).backfill(rule(), workers=2)
    first.close()
    second = SqliteFileState(path)
    assert all(record.pending for record in records_of(store, second).values())
    assert IngestRunner(store, engine, [rule()], second).run_once().events == 0
    assert sequences(engine.events()) == expected
    second.close()


def test_pending_upgrade_keeps_preexisting_file_offsets(tmp_path):
    import sqlite3

    path = str(tmp_path / "state.db")
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE ingest_files (rule_id TEXT, key TEXT, etag TEXT, status TEXT, "
        "events INTEGER, raw_bytes INTEGER, bad_records INTEGER, rejected INTEGER, "
        "error TEXT, attempts INTEGER, updated_at REAL, PRIMARY KEY(rule_id,key,etag))")
    connection.execute(
        "INSERT INTO ingest_files VALUES('r','a','e','partial',3,0,0,0,NULL,0,0)")
    connection.commit()
    connection.close()
    state = SqliteFileState(path)
    record = state.get("r", "a", "e")
    assert record.events == 3 and record.pending is None
    record.pending = {"request": {"index": "trail"}, "end": 7, "rejected": 0}
    state.checkpoint([record])
    assert state.get("r", "a", "e").pending == record.pending
    state.close()
