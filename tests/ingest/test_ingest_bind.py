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


# ------------------------------------------------ an index that is a copy of another


class Ticks(object):
    """A clock for the state: every record is written one second after the one before,
    so "written before the copy" and "written after it" are never the same moment."""

    def __init__(self, start=1000.0):
        self.now = start

    def time(self):
        self.now += 1.0
        return self.now


@pytest.fixture
def ticks(monkeypatch):
    import trailgrep.ingest.state as state_module
    clock = Ticks()
    monkeypatch.setattr(state_module, "time", clock)
    return clock


def new_object(store, number):
    store.put("trail/object-%04d.json.gz" % number, cloudtrail_file([sample_event(50 + number)]))


def run(store, state, uid, origins=None, engine=None, **more):
    """One run of the rule for the index `uid`: `(what bind answered, events sent)`."""
    runner = runner_for(store, engine or RecordingEngine(), state)
    return runner.bind("r1", uid, origins=origins, **more), runner.run_once().events


def copy_of(uid, at):
    return [{"uid": uid, "at": at}]


@pytest.fixture(params=["memory", "sqlite"])
def state(request, tmp_path):
    if request.param == "memory":
        yield MemoryFileState()
    else:
        made = SqliteFileState(str(tmp_path / "ingest.db"))
        yield made
        made.close()


def test_a_copy_of_the_index_starts_with_what_was_written_down_for_its_origin(
        store, state, ticks):
    """`engine move`, then the first run for the new engine: nothing is new to the
    copy, and nothing is said to have been set aside. Each of the two indexes then
    finds its own records, however often the rule goes from one to the other."""
    assert run(store, state, "uid-a") == (False, 6)
    copied = ticks.time()
    assert run(store, state, "uid-b", copy_of("uid-a", copied)) == (False, 0)
    for uid in ("uid-a", "uid-b", "uid-a", "uid-b"):
        assert run(store, state, uid, copy_of("uid-a", copied) if uid == "uid-b" else None) \
            == (False, 0), uid
    marker = state.get("r1", BINDING_KEY, "").pending
    assert marker["indexes"] == {"uid-a": 0, "uid-b": 1}
    assert marker["copies"] == {"uid-b": {"of": "uid-a", "at": copied}}


def test_what_was_written_down_after_the_copy_was_made_is_not_true_of_it(
        store, state, ticks):
    assert run(store, state, "uid-a") == (False, 6)
    copied = ticks.time()
    new_object(store, 3)
    assert run(store, state, "uid-a") == (False, 1)      # only the index in use has it
    assert run(store, state, "uid-b", copy_of("uid-a", copied)) == (False, 1)
    assert run(store, state, "uid-b", copy_of("uid-a", copied)) == (False, 0)


def test_from_the_copy_on_each_index_has_records_of_its_own(store, state, ticks):
    assert run(store, state, "uid-a") == (False, 6)
    origins = copy_of("uid-a", ticks.time())
    assert run(store, state, "uid-b", origins) == (False, 0)
    new_object(store, 3)
    assert run(store, state, "uid-b", origins) == (False, 1)    # after the switch
    assert run(store, state, "uid-a") == (False, 1)             # going back: once
    new_object(store, 4)
    assert run(store, state, "uid-a") == (False, 1)
    assert run(store, state, "uid-b", origins) == (False, 1)
    assert run(store, state, "uid-a") == (False, 0)
    assert run(store, state, "uid-b", origins) == (False, 0)


def test_a_chain_of_copies_is_followed_to_an_index_the_rule_was_bound_to(
        store, state, ticks):
    """The rule never ran for the index in the middle. What the last index holds of
    the first one is what the earliest copy on the way took."""
    assert run(store, state, "uid-a") == (False, 6)
    first = ticks.time()
    new_object(store, 3)
    assert run(store, state, "uid-a") == (False, 1)      # after the first copy was made
    later = ticks.time()
    chain = [{"uid": "uid-m", "at": later}, {"uid": "uid-a", "at": first}]
    assert run(store, state, "uid-c", chain) == (False, 1)
    assert state.get("r1", BINDING_KEY, "").pending["copies"]["uid-c"] == {
        "of": "uid-a", "at": first}
    # The other way round, a later time behind an earlier one, is bounded the same.
    odd = [{"uid": "uid-m", "at": first}, {"uid": "uid-a", "at": later}]
    assert run(store, state, "uid-d", odd) == (False, 1)


def test_a_copy_that_is_said_to_hold_more_later_gets_the_records_it_lacks(
        store, state, ticks):
    """The move was run again after the index in use got more: the copy is told a
    later moment, and is not sent what it was given by the move."""
    assert run(store, state, "uid-a") == (False, 6)
    first = ticks.time()
    assert run(store, state, "uid-b", copy_of("uid-a", first)) == (False, 0)
    new_object(store, 3)
    assert run(store, state, "uid-b", copy_of("uid-a", first)) == (False, 1)   # its own
    new_object(store, 4)
    assert run(store, state, "uid-a") == (False, 2)
    second = ticks.time()

    assert run(store, state, "uid-b", copy_of("uid-a", second)) == (False, 0)
    assert state.get("r1", BINDING_KEY, "").pending["copies"]["uid-b"]["at"] == second
    assert run(store, state, "uid-b", copy_of("uid-a", first)) == (False, 0)   # an old answer
    assert state.get("r1", BINDING_KEY, "").pending["copies"]["uid-b"]["at"] == second


def test_the_records_are_handed_on_once(store, ticks):
    class Counting(MemoryFileState):
        calls = 0

        def inherit(self, rule_id, parent_id, until):
            Counting.calls += 1
            return MemoryFileState.inherit(self, rule_id, parent_id, until)

    state = Counting()
    assert run(store, state, "uid-a") == (False, 6)
    origins = copy_of("uid-a", ticks.time())
    for _ in range(3):
        assert run(store, state, "uid-b", origins) == (False, 0)
    assert Counting.calls == 1


def test_a_copy_of_an_index_the_rule_was_never_bound_to_is_a_new_index(store, state, ticks):
    assert run(store, state, "uid-a") == (False, 6)
    assert run(store, state, "uid-b", copy_of("uid-x", ticks.time())) == (True, 6)
    assert "copies" not in state.get("r1", BINDING_KEY, "").pending


def test_a_copy_with_nothing_written_down_for_its_origin_by_then_starts_over(
        store, state, ticks):
    """Everything the rule wrote down is from after the copy was made: none of it is
    in the copy, and the rule says that it reads every object again."""
    before = ticks.time()
    assert run(store, state, "uid-a") == (False, 6)
    assert run(store, state, "uid-b", copy_of("uid-a", before)) == (True, 6)
    assert run(store, state, "uid-b", copy_of("uid-a", before)) == (False, 0)


def test_an_index_that_is_created_now_is_no_copy(store, state, ticks):
    assert run(store, state, "uid-a") == (False, 6)
    assert run(store, state, "uid-b", copy_of("uid-a", ticks.time()), created=True) == (True, 6)


@pytest.mark.parametrize("origins", [
    "uid-a", [None], ["uid-a"], [{"uid": "uid-a"}], [{"uid": "uid-a", "at": "now"}],
    [{"uid": "uid-a", "at": True}], [{"at": 5000.0}],
    [{"uid": 5, "at": 5000.0}, {"uid": "uid-a", "at": 5000.0}]],
    ids=["a text", "nothing", "a list of texts", "no time", "a text for the time",
         "a truth for the time", "no index", "one that cannot be read before a good one"])
def test_origins_that_cannot_be_read_name_no_origin(store, origins):
    state = MemoryFileState()
    assert run(store, state, "uid-a") == (False, 6)
    assert run(store, state, "uid-b", origins) == (True, 6)


def test_a_state_that_cannot_hand_records_on_lets_the_copy_start_over(store, ticks):
    class GetAndPut(object):
        def __init__(self):
            self.rows = MemoryFileState()

        def get(self, rule_id, key, etag):
            return self.rows.get(rule_id, key, etag)

        def put(self, record):
            self.rows.put(record)

    state = GetAndPut()
    assert run(store, state, "uid-a") == (False, 6)
    assert run(store, state, "uid-b", copy_of("uid-a", ticks.time())) == (True, 6)
    assert run(store, state, "uid-a") == (False, 0)


def test_inherit_gives_a_rule_the_records_of_another_up_to_a_moment(state, ticks):
    from trailgrep.ingest.runner import DONE, FAILED, PARTIAL, FileRecord

    def record(rule_id, key, status=DONE, **fields):
        state.put(FileRecord(rule_id=rule_id, key=key, etag="e1", status=status, **fields))
        return state.get(rule_id, key, "e1")

    done = record("r1", "a", events=5, raw_bytes=70, bad_records=1, rejected=2)
    failed = record("r1", "b", FAILED, events=3, error="cut short", attempts=2)
    waiting = record("r1", "c", events=4, pending={"request": {"index": "trail"}, "end": 9,
                                                   "rejected": 0})
    record("r1", BINDING_KEY, pending={"index_uid": "uid-a", "generation": 0})
    until = ticks.time()
    record("r1", "d", events=1)                          # written after that moment
    own = record("r1@1", "b", events=8)                  # the heir has one of its own
    record("other", "e", events=1)                       # another rule's

    assert state.inherit("r1@1", "r1", until) == 2
    got = state.get("r1@1", "a", "e1")
    assert (got.status, got.events, got.raw_bytes, got.bad_records, got.rejected,
            got.updated_at) == (DONE, 5, 70, 1, 2, done.updated_at)
    assert state.get("r1@1", "b", "e1") == own           # kept as it was
    held = state.get("r1@1", "c", "e1")
    assert (held.status, held.events, held.pending, held.updated_at) == (
        PARTIAL, 4, None, waiting.updated_at)            # the receipt is of the other index
    assert state.get("r1@1", "d", "e1") is None and state.get("r1@1", "e", "e1") is None
    assert state.get("r1@1", BINDING_KEY, "") is None    # what the rule is bound to stays
    assert state.get("r1", "b", "e1") == failed and state.get("r1", "c", "e1") == waiting

    assert state.inherit("r1@1", "r1", until) == 0       # again: nothing is missing
    assert state.inherit("r1@1", "r1", ticks.time()) == 1    # later: the one from after
    assert state.inherit("r1@2", "nobody", until) == 0


def test_what_an_engine_could_not_be_told_is_kept_beside_the_records(state):
    from trailgrep.ingest.runner import note_origins, noted_origins
    assert noted_origins(state, "uid-b") == [] and noted_origins(state, None) == []
    note_origins(state, "uid-b", copy_of("uid-a", 5000.0))
    assert noted_origins(state, "uid-b") == copy_of("uid-a", 5000.0)
    assert noted_origins(state, "uid-a") == []
    note_origins(state, "uid-b", copy_of("uid-c", 6000.0))   # told again: in its place
    assert noted_origins(state, "uid-b") == copy_of("uid-c", 6000.0)
    assert state.get("r1", "uid-b", "") is None          # it is no record of a rule
