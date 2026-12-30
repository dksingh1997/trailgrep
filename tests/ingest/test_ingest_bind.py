"""`IngestRunner.bind`: what is recorded about a rule's objects is true of one index.

An object recorded `done` is never read again. That is right for as long as the index
is the one the object went into. After the index was deleted and created again the
record is of an index that is gone, and the runner that trusts it leaves the object
out of the new one for good. A caller that knows what the engine says the index is
tells the runner, and the runner starts the rule over for another index.
"""

import pytest

from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.runner import BINDING_KEY, IngestRunner, MemoryFileState
from trailgrep.ingest.state import SqliteFileState
from trailgrep.objstore import LocalStore
from test_ingest_support import RecordingEngine, cloudtrail_file, sample_event

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]


def rule(**fields):
    values = dict(id="r1", name="Trail", index="trail", source_type="test:bind",
                  prefix="trail/", format="cloudtrail", compression="gzip", steps=STEPS)
    values.update(fields)
    return IndexRule(**values)


@pytest.fixture
def store(tmp_path):
    made = LocalStore(str(tmp_path / "store"))
    for number in range(3):
        made.put("trail/object-%04d.json.gz" % number,
                 cloudtrail_file([sample_event(number * 2 + offset) for offset in range(2)]))
    return made


def runner_for(store, engine, state):
    return IngestRunner(store, engine, [rule()], state, batch_events=4)


def test_a_rule_that_is_never_bound_keeps_its_records_as_before(store):
    engine, state = RecordingEngine(), MemoryFileState()
    assert runner_for(store, engine, state).run_once().events == 6
    assert runner_for(store, engine, state).run_once().events == 0
    assert state.get("r1", "trail/object-0000.json.gz",
                     next(iter(store.list("trail/"))).etag).status == "done"
    assert state.get("r1", BINDING_KEY, "") is None


def test_the_same_index_reads_nothing_again_and_another_one_reads_everything(store):
    engine, state = RecordingEngine(), MemoryFileState()
    first = runner_for(store, engine, state)
    assert first.bind("r1", "uid-1") is False            # nothing was on file
    assert first.run_once().events == 6

    again = runner_for(store, engine, state)             # a later run, the same index
    assert again.bind("r1", "uid-1") is False
    assert again.run_once().events == 0

    other = runner_for(store, engine, state)             # deleted and created again
    assert other.bind("r1", "uid-2") is True
    assert other.run_once().events == 6
    assert runner_for(store, engine, state).bind("r1", "uid-2") is False
    assert engine.count() == 12                          # six for each of the two indexes


def test_records_written_before_there_was_a_binding_are_kept_for_an_index_that_exists(
        store):
    engine, state = RecordingEngine(), MemoryFileState()
    assert runner_for(store, engine, state).run_once().events == 6    # never bound
    later = runner_for(store, engine, state)
    assert later.bind("r1", "uid-1") is False
    assert later.run_once().events == 0                  # nothing is read twice
    gone = runner_for(store, engine, state)
    assert gone.bind("r1", "uid-2") is True and gone.run_once().events == 6


def test_an_index_that_is_about_to_be_created_never_inherits_records(store):
    engine, state = RecordingEngine(), MemoryFileState()
    assert runner_for(store, engine, state).run_once().events == 6    # never bound
    # The index is gone. The caller says so before it creates it ...
    first = runner_for(store, engine, state)
    assert first.bind("r1", None, created=True) is False  # no binding was on file
    # ... and stops there. The next run finds the index (created, and empty) and no
    # record of the files that counts for it.
    second = runner_for(store, engine, state)
    assert second.bind("r1", "uid-2") is False
    assert second.run_once().events == 6
    assert runner_for(store, engine, state).bind("r1", "uid-2") is False
    third = runner_for(store, engine, state)
    third.bind("r1", "uid-2")
    assert third.run_once().events == 0


def test_an_engine_that_cannot_tell_is_trusted_while_the_index_exists(store):
    engine, state = RecordingEngine(), MemoryFileState()
    first = runner_for(store, engine, state)
    assert first.bind("r1", None) is False and first.run_once().events == 6
    again = runner_for(store, engine, state)
    assert again.bind("r1", None) is False and again.run_once().events == 0
    made = runner_for(store, engine, state)              # it was missing: created anew
    assert made.bind("r1", None, created=True) is True
    assert made.bind("r1", None) is False and made.run_once().events == 6


def test_watch_and_backfill_go_by_the_binding_too(store):
    engine, state = RecordingEngine(), MemoryFileState()
    first = runner_for(store, engine, state)
    first.bind("r1", "uid-1")
    assert first.backfill(rule()).events == 6
    notices = [(info.key, info.size, info.etag) for info in store.list("trail/")]
    acked = []
    same = runner_for(store, engine, state)
    same.bind("r1", "uid-1")
    assert same.watch(iter(notices), ack=acked.append).events == 0 and len(acked) == 3
    other = runner_for(store, engine, state)
    other.bind("r1", "uid-2")
    assert other.watch(iter(notices), ack=acked.append).events == 6 and len(acked) == 6
    last = runner_for(store, engine, state)
    last.bind("r1", "uid-2")
    assert last.backfill(rule()).events == 0


def test_the_binding_survives_in_the_database_and_two_processes_agree(store, tmp_path):
    engine = RecordingEngine()
    path = str(tmp_path / "ingest.db")
    one, two = SqliteFileState(path), SqliteFileState(path)
    try:
        first, second = runner_for(store, engine, one), runner_for(store, engine, two)
        # Both find the index missing at the same moment and say so, one after the
        # other. Then each learns what the index is.
        assert first.bind("r1", None, created=True) is False
        assert second.bind("r1", None, created=True) is True
        assert first.bind("r1", "uid-1") is False and second.bind("r1", "uid-1") is False
        assert first.run_once().events == 6
        # They keep their records in the same place: what one did, the other skips.
        assert second.run_once().events == 0
        third = runner_for(store, engine, SqliteFileState(path))
        try:
            assert third.bind("r1", "uid-1") is False and third.run_once().events == 0
        finally:
            third.state.close()
    finally:
        one.close()
        two.close()


def test_a_rule_that_goes_back_to_an_index_finds_what_it_wrote_down_for_it(store):
    """One folder, two engines in turn: each index has its own records, and going
    back to the first one reads nothing a second time."""
    first, second, state = RecordingEngine(), RecordingEngine(), MemoryFileState()
    one = runner_for(store, first, state)
    assert one.bind("r1", "uid-a") is False and one.run_once().events == 6
    two = runner_for(store, second, state)
    assert two.bind("r1", "uid-b") is True and two.run_once().events == 6

    back = runner_for(store, first, state)
    assert back.bind("r1", "uid-a") is False             # known: nothing is set aside
    assert back.run_once().events == 0
    again = runner_for(store, second, state)
    assert again.bind("r1", "uid-b") is False and again.run_once().events == 0
    assert (first.count(), second.count()) == (6, 6)


def test_each_index_gets_what_is_new_to_it_and_a_third_one_gets_everything(store):
    engines = {uid: RecordingEngine() for uid in ("uid-a", "uid-b", "uid-c")}
    state = MemoryFileState()

    def run(uid):
        runner = runner_for(store, engines[uid], state)
        return runner.bind("r1", uid), runner.run_once().events

    assert run("uid-a") == (False, 6) and run("uid-b") == (True, 6)
    store.put("trail/object-0003.json.gz", cloudtrail_file([sample_event(90)]))
    assert run("uid-a") == (False, 1)                    # only the new object
    assert run("uid-c") == (True, 7)                     # new to the rule: all of them
    assert run("uid-b") == (False, 1)
    assert run("uid-a") == (False, 0) and run("uid-c") == (False, 0)
    assert [engines[uid].count() for uid in sorted(engines)] == [7, 7, 7]


def test_an_index_created_anew_never_gets_the_records_of_one_it_was_bound_to(store):
    """Created now: its records start empty, whatever number the sets on file have."""
    engine, state = RecordingEngine(), MemoryFileState()
    for uid in ("uid-a", "uid-b"):
        runner = runner_for(store, engine, state)
        runner.bind("r1", uid)
        assert runner.run_once().events == 6
    back = runner_for(store, engine, state)
    assert back.bind("r1", "uid-a") is False and back.run_once().events == 0

    made = runner_for(store, engine, state)              # the index is gone: made anew
    assert made.bind("r1", None, created=True) is True
    assert made.bind("r1", "uid-c") is False
    assert made.run_once().events == 6
    assert state.get("r1", BINDING_KEY, "").pending["indexes"] == {
        "uid-a": 0, "uid-b": 1, "uid-c": 2}
    for uid in ("uid-b", "uid-a", "uid-c"):              # each still finds its own
        runner = runner_for(store, engine, state)
        assert runner.bind("r1", uid) is False and runner.run_once().events == 0


@pytest.mark.parametrize("indexes", [None, "junk", ["uid-a"], {"uid-a": "x"}, {}],
                         ids=["a binding of before", "a text", "a list", "no number",
                              "empty"])
def test_a_binding_written_before_the_sets_were_kept_apart_is_read(store, indexes):
    """What an earlier release wrote, and what is damaged: the index written down is
    known under its number, and anything else is taken as not there."""
    from trailgrep.ingest.runner import DONE, FileRecord
    engine, state = RecordingEngine(), MemoryFileState()
    first = runner_for(store, engine, state)
    first.bind("r1", "uid-a")
    assert first.run_once().events == 6
    pending = {"index_uid": "uid-a", "generation": 0}
    if indexes is not None:
        pending["indexes"] = indexes
    state.put(FileRecord(rule_id="r1", key=BINDING_KEY, etag="", status=DONE,
                         pending=pending))

    away = runner_for(store, engine, state)
    assert away.bind("r1", "uid-b") is True and away.run_once().events == 6
    back = runner_for(store, engine, state)
    assert back.bind("r1", "uid-a") is False and back.run_once().events == 0


def test_an_engine_that_cannot_tell_keeps_the_set_in_use(store):
    engine, state = RecordingEngine(), MemoryFileState()
    for uid, events in (("uid-a", 6), ("uid-b", 6), (None, 0), ("uid-b", 0), ("uid-a", 0)):
        runner = runner_for(store, engine, state)
        runner.bind("r1", uid)
        assert runner.run_once().events == events, uid
