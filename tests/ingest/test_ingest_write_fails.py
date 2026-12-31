"""A run whose state cannot be written ends with that error, and does not hang.

A runner writes to its file state in several places: the outcome of an object
(`put`, or with claims `save_claimed`), the position of a request that is on its way
(`checkpoint`), the look at its claims before a request (`hold`), the claim itself,
and the renewals of its claims, which a thread of its own makes. Whichever of them
fails, the run ends with what the state raised, in a time that has a limit, and
every worker process is ended: also one that is deaf to the signal that asks it to.

The outcome of an object is written with `put`, with claims and without. A state of
the caller's own that keeps the outcomes it is given that way (the backfill of a
connection has one), or that cannot write, is heard there. A version of the claims
work wrote outcomes through `checkpoint`: such a state was not asked, a full disk
was not noticed, and the run waited for a worker that never answered.

The workers here are real processes (see test_ingest_workers_stop.py for the hook
that takes one of them out of the run for good). A run that is expected to end is
given `LIMIT` seconds in a thread of its own: where the fault is, the test fails
and ends its workers by itself. The SQLite states are full for real: their database
is left no page to grow by, as on a disk that is full.
"""

import contextlib
import errno
import logging
import multiprocessing
import os
import sqlite3
import threading

import pytest

from trailgrep.ingest import runner as runner_module
from trailgrep.ingest import state as state_module
from trailgrep.ingest.runner import DONE, IngestRunner, RunAborted
from trailgrep.ingest.state import FileRecord, MemoryFileState, SqliteFileState
from trailgrep.objstore import LocalStore
from test_ingest_runner import fill, rule
from test_ingest_support import FileEngine, RecordingEngine
from test_ingest_workers_stop import Stuck, end_children, gone, said_killed

LOGGER = "trailgrep.ingest.runner"
#: Seconds a run that must end gets for it. One that works ends in a few.
LIMIT = 120.0
#: A rule id so long that every row with it needs pages of its own in the database:
#: a database that cannot grow takes no such row, whatever room its pages have left.
LONG = "r" * 6000
#: The size of a row of the table that uses the database up.
FILLER = 4300
FULL = "database or disk is full"
NO_SPACE = "No space left on device"


def no_space():
    return OSError(errno.ENOSPC, NO_SPACE)


class Failing(MemoryFileState):
    """A state in memory of which one operation fails, as on a disk that is full.
    `fails` names it; None fails nothing."""

    fails = None

    def refuse(self, name):
        if self.fails == name:
            raise no_space()

    def put(self, record):
        self.refuse("put")
        MemoryFileState.put(self, record)

    def checkpoint(self, records):
        self.refuse("checkpoint")
        MemoryFileState.checkpoint(self, records)

    def hold(self, owner, slots, now=None):
        self.refuse("hold")
        return MemoryFileState.hold(self, owner, slots, now)

    def claim(self, *args, **options):
        self.refuse("claim")
        return MemoryFileState.claim(self, *args, **options)


class ReceiptFileEngine(FileEngine):
    """An engine for worker processes that asks its caller to save the position
    before it stores a request, as one with receipts does (`checkpoint_publication`).
    What is not saved is not stored."""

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
        if self.saver is not None:
            self.saver({"kind": "test", "index": index, "accepted": len(events),
                        "rejected": 0}, 0, 0)
        return FileEngine.ingest(self, index, events)

    def resolve(self, index, pending):
        return False


class ReceiptEngine(RecordingEngine):
    """The same in one process."""

    saver = None
    checkpoint_publication = ReceiptFileEngine.checkpoint_publication

    def ingest(self, index, events):
        events = list(events)
        if self.saver is not None:
            self.saver({"kind": "test", "index": index, "accepted": len(events),
                        "rejected": 0}, 0, 0)
        return RecordingEngine.ingest(self, index, events)

    def resolve(self, index, pending):
        return False


def fill_up(state):
    """Leave the database of a state no page to grow by. A row that needs a page of
    its own (`LONG`) is refused from then on, as every write is on a full disk; a
    row that is changed in place, or deleted, is not."""
    db = state._db
    db.execute("CREATE TABLE IF NOT EXISTS filler (x BLOB)")
    db.execute("PRAGMA max_page_count = %d" % db.execute("PRAGMA page_count").fetchone()[0])
    try:
        for _ in range(100000):                  # the pages that were given back before
            db.execute("INSERT INTO filler VALUES (?)", (b"x" * FILLER,))
    except sqlite3.OperationalError as err:
        assert FULL in str(err)
        return
    raise AssertionError("the database did not fill up")


def full_at_the_first_look(state):
    """Fill the database up when the run looks at its claims for the first time: the
    claims are made by then, and what it writes next does not fit."""
    look, looked = state.hold, []

    def hold(owner, slots, now=None):
        if not looked:
            looked.append(None)
            fill_up(state)
        return look(owner, slots, now)

    state.hold = hold


@pytest.fixture(autouse=True)
def quick_to_notice(monkeypatch):
    """The backfill looks at its workers often, and a worker that is asked to stop
    gets no time to finish its object: the stuck one never would."""
    monkeypatch.setattr(runner_module, "WORKER_POLL_SECONDS", 0.05)
    monkeypatch.setattr(runner_module, "WORKER_EXIT_SECONDS", 0.0)
    monkeypatch.setattr(runner_module, "WORKER_KILL_SECONDS", 1.0, raising=False)


@pytest.fixture
def states(tmp_path):
    """Makes the state of a test, and closes what it made."""
    made = []

    def make(kind, fails=None):
        if kind == "memory":
            state = Failing()
            state.fails = fails
        else:
            state = SqliteFileState(str(tmp_path / "ingest.db"))
        made.append(state)
        return state

    yield make
    for state in made:
        if hasattr(state, "close"):
            state.close()


def the_rule(kind):
    return rule(id=LONG) if kind == "sqlite" else rule()


def scene(tmp_path, state, kind, claims, engine=FileEngine, hook=True):
    """Four objects of ten events, each a chunk of its own, for two workers: one of
    them is taken out of the run for good by the hook, deaf to `terminate`, and the
    other one works."""
    store = LocalStore(str(tmp_path / "store"))
    fill(store, files=4, per_file=10)
    os.mkdir(str(tmp_path / "engine"))
    made = engine(tmp_path / "engine")
    stuck = Stuck(tmp_path, deaf=True, then="work") if hook else None
    runner = IngestRunner(store, made, [], state, on_event=stuck, batch_events=4,
                          batch_bytes=100)
    runner.claim_files = claims
    return runner, made, stuck, the_rule(kind)


def ended(run):
    """Run it in a thread of its own and return what it raised, or None. A run that
    has not ended after `LIMIT` seconds fails the test, which then ends the workers
    so that nothing is left behind."""
    outcome = []

    def body():
        try:
            run()
            outcome.append(None)
        except BaseException as err:  # noqa: BLE001 - handed to the test
            outcome.append(err)

    thread = threading.Thread(target=body, daemon=True)
    thread.start()
    thread.join(LIMIT)
    if thread.is_alive():
        end_children()
        thread.join(LIMIT)
        pytest.fail("the run had not ended after %g seconds: it waits for a worker that "
                    "never answers" % LIMIT)
    if isinstance(outcome[0], PermissionError):     # a sandbox that forbids processes
        pytest.skip("worker processes cannot start here: %s" % (outcome[0],))
    return outcome[0]


def every_worker_ended(stuck, caplog):
    """The deaf worker was killed and said so, and no process is left."""
    pid = stuck.pid()
    assert gone(pid) and multiprocessing.active_children() == []
    (line,) = said_killed(caplog)
    assert "(process %d)" % pid in line and "was killed" in line


def free(state, runner, plan_rule, store):
    """Whether nobody holds any object of the store."""
    slots = [(plan_rule.id, info.key, info.etag) for info in store.list("trail/")]
    return [holder for _slot, holder in state.hold("somebody-else", slots)] == [None] * 4


def expected(kind):
    return (sqlite3.OperationalError, FULL) if kind == "sqlite" else (OSError, NO_SPACE)


# -- with worker processes, one of them deaf and one at work ------------------------------


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
@pytest.mark.parametrize("claims", [False, True], ids=["without claims", "with claims"])
def test_an_outcome_that_cannot_be_written_ends_the_run_with_that_error(
        tmp_path, states, caplog, kind, claims):
    """`put` without claims; with claims the record and the release in one step."""
    state = states(kind, fails="put")
    runner, engine, stuck, what = scene(tmp_path, state, kind, claims)
    if kind == "sqlite":
        full_at_the_first_look(state) if claims else fill_up(state)
    kind_of, text = expected(kind)
    try:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            failure = ended(lambda: runner.backfill(what, workers=2))
        assert isinstance(failure, kind_of) and text in str(failure), (
            "the state cannot take the record of a finished object; the run ended "
            "with %r" % (failure,))
        every_worker_ended(stuck, caplog)
    finally:
        end_children()
    # Nothing was written down, and with claims every object is free again.
    for info in runner.store.list("trail/"):
        assert state.get(what.id, info.key, info.etag) is None
    if claims:
        assert free(state, runner, what, runner.store)


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
@pytest.mark.parametrize("claims", [False, True], ids=["without claims", "with claims"])
def test_a_position_that_cannot_be_saved_ends_the_run_with_that_error(
        tmp_path, states, caplog, kind, claims):
    """The engine asks for the position before it stores a request (`checkpoint`,
    with claims `save_claimed`). It is not saved, so nothing is stored."""
    state = states(kind, fails="checkpoint")
    runner, engine, stuck, what = scene(tmp_path, state, kind, claims, ReceiptFileEngine)
    if kind == "sqlite":
        full_at_the_first_look(state) if claims else fill_up(state)
    kind_of, text = expected(kind)
    try:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            failure = ended(lambda: runner.backfill(what, workers=2))
        assert isinstance(failure, kind_of) and text in str(failure), (
            "the state cannot take the position of a request; the run ended with %r"
            % (failure,))
        every_worker_ended(stuck, caplog)
    finally:
        end_children()
    assert engine.events() == [], (
        "the position of the request was not saved, and the engine stored %d events"
        % len(engine.events()))
    if claims:
        assert free(state, runner, what, runner.store)


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_a_look_at_the_claims_that_fails_ends_the_run_with_that_error(
        tmp_path, states, caplog, kind):
    """A worker asks before it sends. The look cannot be taken, so it sends nothing."""
    state = states(kind, fails="hold")
    runner, engine, stuck, what = scene(tmp_path, state, kind, True)
    if kind == "sqlite":
        def hold(owner, slots, now=None):
            raise sqlite3.OperationalError("database is locked")
        state.hold = hold
    try:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            failure = ended(lambda: runner.backfill(what, workers=2))
        assert isinstance(failure, sqlite3.OperationalError if kind == "sqlite" else OSError)
        assert ("database is locked" if kind == "sqlite" else NO_SPACE) in str(failure)
        every_worker_ended(stuck, caplog)
    finally:
        end_children()
    assert engine.events() == []


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_renewals_that_fail_for_as_long_as_a_claim_may_get_old_end_the_run(
        tmp_path, states, caplog, monkeypatch, kind):
    """The thread that renews the claims cannot write any more, from the moment the
    worker that works has finished its three objects. The run waits for the worker
    that never answers; its claims grow as old as a claim may get, and it ends."""
    monkeypatch.setattr(state_module, "CLAIM_SECONDS", 0.5)
    monkeypatch.setattr(state_module, "_beat_seconds", lambda: 0.02)
    state = states(kind)
    runner, engine, stuck, what = scene(tmp_path, state, kind, True)
    done, real = [], state.renew
    runner.on_object = done.append

    def renew(owner, now=None):
        if len(done) >= 3:
            raise sqlite3.OperationalError(FULL) if kind == "sqlite" else no_space()
        return real(owner, now)

    state.renew = renew
    kind_of, text = expected(kind)
    try:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            failure = ended(lambda: runner.backfill(what, workers=2))
        assert isinstance(failure, RunAborted), failure
        assert "the claims of this run could not be renewed" in str(failure)
        assert text in str(failure) and "Nothing more is sent" in str(failure)
        assert isinstance(failure.__cause__, kind_of)       # the error itself
        assert (failure.totals.objects, failure.totals.events) == (3, 30)
        every_worker_ended(stuck, caplog)
    finally:
        end_children()
    # What was done is written down once, and every object is free for the next run.
    assert sorted(result.status for result in done) == [DONE] * 3
    assert len(engine.events()) == 30
    assert free(state, runner, what, runner.store)
    state.renew = real
    runner.on_event = None
    assert runner.backfill(what, workers=1).events == 10    # the stuck worker's object
    assert len(engine.events()) == 40
    assert len(set(event["_id"] for event in engine.events())) == 40


def test_renewals_that_fail_a_few_times_do_not_end_a_run(tmp_path, states, monkeypatch):
    """The control: a state that is busy for a moment. The claims are young all the
    time, and the run goes on to its end."""
    monkeypatch.setattr(state_module, "_beat_seconds", lambda: 0.005)
    state = states("sqlite")
    runner, engine, _stuck, what = scene(tmp_path, state, "sqlite", True, hook=False)
    real, failed, beat = state.renew, [], threading.Semaphore(0)

    def renew(owner, now=None):
        try:
            if len(failed) < 3:
                failed.append(None)
                raise sqlite3.OperationalError("database is locked")
            return real(owner, now)
        finally:
            beat.release()

    state.renew = renew
    runner.on_event = Renewed(beat)                          # in this process: one worker
    totals = runner.backfill(what, workers=1)
    assert (totals.objects, totals.events) == (4, 40) and len(failed) == 3
    assert len(engine.events()) == 40


class Renewed(object):
    """An `on_event` hook that lets the run go on only after four more renewals, so
    that the ones that fail fall into the run. It waits with a limit."""

    def __init__(self, beat):
        self.beat, self.waited = beat, False

    def __call__(self, event):
        if not self.waited:
            self.waited = True
            for _ in range(4):
                assert self.beat.acquire(timeout=LIMIT), "no renewal in %g seconds" % LIMIT


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
@pytest.mark.parametrize("workers", [1, 2])
def test_a_claim_that_cannot_be_made_ends_the_run_before_anything_is_read(
        tmp_path, states, kind, workers):
    state = states(kind, fails="claim")
    runner, engine, _stuck, what = scene(tmp_path, state, kind, True, hook=False)
    if kind == "sqlite":
        fill_up(state)
    kind_of, text = expected(kind)
    failure = ended(lambda: runner.backfill(what, workers=workers))
    assert isinstance(failure, kind_of) and text in str(failure), failure
    assert engine.events() == [] and multiprocessing.active_children() == []


# -- in one process ------------------------------------------------------------------------


def start(mode, runner, what):
    if mode == "run_once":
        return runner.run_once()
    if mode == "backfill":
        return runner.backfill(what, workers=1)
    return runner.watch([(info.key, info.size, info.etag)
                         for info in runner.store.list("trail/")])


def here(tmp_path, state, kind, claims, engine):
    """The same four objects for a runner that works in this process."""
    store = LocalStore(str(tmp_path / "store"))
    fill(store, files=4, per_file=10)
    runner = IngestRunner(store, engine, [the_rule(kind)], state, batch_events=4)
    runner.claim_files = claims
    return runner, the_rule(kind)


@pytest.mark.parametrize("mode", ["run_once", "backfill", "watch"])
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
@pytest.mark.parametrize("claims", [False, True], ids=["without claims", "with claims"])
def test_in_one_process_an_outcome_that_cannot_be_written_ends_the_run(
        tmp_path, states, mode, kind, claims):
    state = states(kind, fails="put")
    engine = RecordingEngine()
    runner, what = here(tmp_path, state, kind, claims, engine)
    if kind == "sqlite":
        full_at_the_first_look(state) if claims else fill_up(state)
    kind_of, text = expected(kind)
    with pytest.raises(kind_of, match=text):
        start(mode, runner, what)
    # It stopped at the first object, whose 10 events are in three requests of 4,
    # the last of them with the first two events of the next object: at its record,
    # or before that at the claim on the next object, which cannot be written either.
    assert [len(batch) for _index, batch in engine.calls] in ([4, 4], [4, 4, 4])
    for info in runner.store.list("trail/"):
        assert state.get(what.id, info.key, info.etag) is None
    if claims:
        assert free(state, runner, what, runner.store)
        assert not [thread for thread in threading.enumerate()
                    if thread.name == "trailgrep-ingest-claims"]


@pytest.mark.parametrize("mode", ["run_once", "backfill", "watch"])
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
@pytest.mark.parametrize("claims", [False, True], ids=["without claims", "with claims"])
def test_in_one_process_a_position_that_cannot_be_saved_ends_the_run(
        tmp_path, states, mode, kind, claims):
    state = states(kind, fails="checkpoint")
    engine = ReceiptEngine()
    runner, what = here(tmp_path, state, kind, claims, engine)
    if kind == "sqlite":
        full_at_the_first_look(state) if claims else fill_up(state)
    kind_of, text = expected(kind)
    with pytest.raises((RunAborted, kind_of), match=text) as caught:
        start(mode, runner, what)
    # The engine asked for the position inside its request and was told that it
    # cannot be saved: the request failed and nothing of it is stored. The run ends
    # with what the state said: as it is, when the state cannot take what the run
    # writes down about that request either, and else as the cause of the stop.
    failure = caught.value
    assert isinstance(failure.__cause__ if isinstance(failure, RunAborted) else failure,
                      kind_of)
    assert isinstance(failure, RunAborted) == (kind == "memory") and engine.calls == []
    if claims:
        assert free(state, runner, what, runner.store)


@pytest.mark.parametrize("mode", ["run_once", "backfill", "watch"])
def test_in_one_process_renewals_that_fail_for_too_long_stop_the_next_request(
        tmp_path, states, monkeypatch, mode):
    """The run is inside its first request when its claims cannot be renewed any
    more, and stays there until they are as old as a claim may get. It sends no
    second request."""
    monkeypatch.setattr(state_module, "CLAIM_SECONDS", 0.3)
    monkeypatch.setattr(state_module, "_beat_seconds", lambda: 0.01)
    state = states("sqlite")
    engine, gave_up = RecordingEngine(), []
    runner, what = here(tmp_path, state, "sqlite", True, engine)
    real, sent = engine.ingest, []

    def renew(owner, now=None):
        raise sqlite3.OperationalError(FULL)

    def ingest(index, events):
        if not sent:
            sent.append(None)
            state.renew = renew
            until = threading.Event()
            for _ in range(int(LIMIT / 0.01)):
                if getattr(runner._keeper, "failed", None) is not None:
                    gave_up.append(True)
                    break
                until.wait(0.01)
        return real(index, events)

    engine.ingest = ingest
    with pytest.raises(RunAborted, match="could not be renewed") as caught:
        start(mode, runner, what)
    assert gave_up == [True]
    assert [len(batch) for _index, batch in engine.calls] == [4], (
        "the claims could not be renewed for as long as a claim may get old, and the "
        "run sent %d requests" % len(engine.calls))
    assert FULL in str(caught.value) and isinstance(caught.value.__cause__,
                                                    sqlite3.OperationalError)
    assert free(state, runner, what, runner.store)


@pytest.mark.parametrize("mode", ["run_once", "backfill", "watch"])
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_a_state_that_takes_no_write_at_all_ends_the_run_with_what_the_renewals_said(
        tmp_path, states, monkeypatch, mode, kind):
    """Another program holds the state: no renewal works, and when the run stops
    for that, what it has to write down about the request that was not sent is
    refused as well. The run names the renewals: they are why it stopped."""
    monkeypatch.setattr(state_module, "CLAIM_SECONDS", 0.3)
    monkeypatch.setattr(state_module, "_beat_seconds", lambda: 0.01)
    state = states(kind)
    engine, gave_up, refused = RecordingEngine(), [], []
    runner, what = here(tmp_path, state, kind, True, engine)
    real, sent = engine.ingest, []

    def renew(owner, now=None):
        raise sqlite3.OperationalError("database is locked")

    def save_claimed(records, owner, release=False):
        refused.append(release)
        raise sqlite3.OperationalError("database is locked: a later write")

    def ingest(index, events):
        if not sent:
            sent.append(None)
            state.renew = renew
            until = threading.Event()
            for _ in range(int(LIMIT / 0.01)):
                if getattr(runner._keeper, "failed", None) is not None:
                    gave_up.append(True)
                    break
                until.wait(0.01)
            state.save_claimed = save_claimed
        return real(index, events)

    engine.ingest = ingest
    with pytest.raises(RunAborted) as caught:
        start(mode, runner, what)
    assert gave_up == [True] and refused, "the run wrote nothing after it had stopped"
    assert "the claims of this run could not be renewed" in str(caught.value)
    assert "a later write" not in str(caught.value)
    assert str(caught.value.__cause__) == "database is locked"
    assert [len(batch) for _index, batch in engine.calls] == [4]
    del state.renew, state.save_claimed
    assert free(state, runner, what, runner.store)


# -- which write an outcome and a position take -------------------------------------------


class Counting(MemoryFileState):
    """Keeps the outcomes it is given with `put` apart from the positions it is
    given with `checkpoint`, as the state of a connection's backfill does."""

    def __init__(self):
        MemoryFileState.__init__(self)
        self.outcomes, self.positions = [], []

    def put(self, record):
        MemoryFileState.put(self, record)
        self.outcomes.append((record.key, record.status, record.events))

    def checkpoint(self, records):
        MemoryFileState.checkpoint(self, records)
        self.positions.extend((record.key, record.events) for record in records)


@pytest.mark.parametrize("mode", ["run_once", "backfill", "watch"])
@pytest.mark.parametrize("claims", [False, True], ids=["without claims", "with claims"])
@pytest.mark.parametrize("engine", [RecordingEngine, ReceiptEngine])
def test_an_outcome_is_written_with_put_and_a_position_with_checkpoint(
        tmp_path, mode, claims, engine):
    state = Counting()
    made = engine()
    runner, what = here(tmp_path, state, "memory", claims, made)
    totals = start(mode, runner, what)
    assert (totals.objects, totals.events) == (4, 40)
    keys = [info.key for info in runner.store.list("trail/")]
    assert state.outcomes == [(key, DONE, 10) for key in keys], (
        "4 objects were read to their end; the state was given %d outcomes with put"
        % len(state.outcomes))
    if engine is ReceiptEngine:
        # Ten requests of 4 events, two of which hold events of two objects: one
        # position for each object of each request.
        assert len(state.positions) == 12
    else:
        assert state.positions == []


def test_with_worker_processes_an_outcome_is_written_with_put(tmp_path):
    state = Counting()
    runner, _engine, _stuck, what = scene(tmp_path, state, "memory", False, hook=False)
    totals = ended_well(lambda: runner.backfill(what, workers=2))
    assert (totals.objects, totals.events) == (4, 40)
    assert sorted(state.outcomes) == [(info.key, DONE, 10)
                                      for info in runner.store.list("trail/")]
    assert state.positions == []


def ended_well(run):
    """What a run returned that must end without an error."""
    answer = []
    failure = ended(lambda: answer.append(run()))
    assert failure is None, failure
    return answer[0]


# -- the state itself, on a database that cannot grow -------------------------------------


def record(key, status=DONE, events=3):
    return FileRecord(rule_id=LONG, key=key, etag="1-1", status=status, events=events)


def test_a_full_database_says_that_it_is_full_and_keeps_what_it_has(tmp_path):
    """SQLite ends a transaction by itself when the disk is full. The ROLLBACK that
    followed then failed with "no transaction is active", and that was the error
    the run ended with."""
    state = SqliteFileState(str(tmp_path / "ingest.db"))
    other = SqliteFileState(str(tmp_path / "ingest.db"))
    for key in ("one", "two"):
        assert state.claim(LONG, key, "1-1", owner="a", now=1000.0) is None
    fill_up(state)
    for write in (lambda: state.save_claimed([record("one")], "a", release=True, now=1001.0),
                  lambda: state.save_claimed([record("one", events=1)], "a", now=1001.0),
                  lambda: state.claim(LONG, "three", "1-1", owner="a", now=1001.0),
                  lambda: state.put(record("one")),
                  lambda: state.checkpoint([record("one"), record("two")])):
        with pytest.raises(sqlite3.OperationalError, match=FULL):
            write()
        assert not state._db.in_transaction
    # Nothing of it was written, and the claims are where they were.
    assert other.get(LONG, "one", "1-1") is None and other.get(LONG, "three", "1-1") is None
    assert other.hold("b", [(LONG, "one", "1-1"), (LONG, "three", "1-1")], now=1002.0) == [
        ((LONG, "one", "1-1"), ("a", 1000.0)), ((LONG, "three", "1-1"), None)]
    # What changes a row in place still works: the look, a renewal, and giving back.
    assert state.hold("a", [(LONG, "one", "1-1")], now=1003.0) == []
    assert state.renew("a", now=1004.0) == 2
    state.release_all("a")
    assert other.hold("b", [(LONG, "one", "1-1")], now=1005.0) == [
        ((LONG, "one", "1-1"), None)]
    state.close()
    other.close()


def test_a_failure_inside_a_transaction_is_the_one_that_is_raised(tmp_path, monkeypatch):
    """Whatever a statement of `claim`, `hold` or `save_claimed` fails with, that is
    raised, and the transaction is taken back: the next call starts a new one."""
    state = SqliteFileState(str(tmp_path / "ingest.db"))
    assert state.claim("rule", "one", "1-1", owner="a", now=1000.0) is None
    real = state._kept

    def kept(table, owner, slots, now):
        real(table, owner, slots, now)           # it has written, and then:
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(state, "_kept", kept)
    for write in (lambda: state.hold("a", [("rule", "one", "1-1")], now=2000.0),
                  lambda: state.save_claimed([FileRecord("rule", "one", "1-1", DONE)], "a",
                                             release=True, now=2000.0)):
        with pytest.raises(OSError, match="Input/output error"):
            write()
        assert not state._db.in_transaction
    monkeypatch.undo()
    assert state.get("rule", "one", "1-1") is None
    assert state.claim("rule", "one", "1-1", owner="b", stale_seconds=3600.0,
                       now=2001.0) == ("a", 1000.0)          # not renewed either
    state.close()


def test_a_state_in_memory_writes_what_it_holds_with_put_and_checkpoint():
    """With claims as without: a state made from the one in memory that cannot write
    is heard, and no claim is given back for a record that was not written."""
    state = Failing()
    slot = ("rule", "one", "1-1")
    assert state.claim(*slot, owner="a", now=1000.0) is None
    for fails, release in (("put", True), ("checkpoint", False)):
        state.fails = fails
        with pytest.raises(OSError, match=NO_SPACE):
            state.save_claimed([FileRecord("rule", "one", "1-1", DONE)], "a",
                               release=release, now=1001.0)
        assert state.get(*slot) is None
        assert state.hold("b", [slot], now=1002.0) == [(slot, ("a", 1001.0))]
    state.fails = None
    assert state.save_claimed([FileRecord("rule", "one", "1-1", DONE)], "a",
                              release=True, now=1003.0) == []
    assert state.get(*slot).status == DONE and state.claim(*slot, owner="b") is None
