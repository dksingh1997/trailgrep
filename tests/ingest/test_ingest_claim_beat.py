"""The renewals that keep a run's claims, from the side of the runs that depend on them.

A run that claims renews its claims from a thread of its own for as long as it goes
on, so a claim grows old only when its run is dead, stopped as a whole, or unable to
write. What follows from that is tested here for one run, two and three, in one
process, in threads and with worker processes:

- a claim is kept however long one object takes, and given back when the run ends,
  however it ends;
- a run that was stopped at any step of its work for longer than a claim may get
  old stores nothing that the run which took its objects over stored;
- a claim that a dead run left is taken over once, by one run;
- a state file that the version before wrote is used as it is;
- how old a claim may get and how often it is renewed are settings with a range.

Runs share one state. A second run works at a point of the first one's work that a
hook marks, and the clock of the state is the test's, so no test waits for time to
go by. Where threads or processes run beside each other, the outcome that is checked
is the same whichever of them is first.
"""

import os
import sqlite3
import threading

import pytest

from trailgrep.ingest import runner as runner_module
from trailgrep.ingest import state as state_module
from trailgrep.ingest.pipeline import IndexRule
from trailgrep.ingest.runner import DONE, PARTIAL, IngestRunner, RunAborted
from trailgrep.ingest.state import FileRecord, MemoryFileState, SqliteFileState
from trailgrep.objstore import LocalStore
from test_ingest_support import (CrashingEngine, FileEngine, RecordingEngine,
                                 cloudtrail_file, sample_event)

STEPS = [{"type": "extract_timestamp", "fields": ["eventTime"]}]
BOUND = 300.0
#: Seconds a wait for another thread gets. What is waited for comes in a moment.
LIMIT = 120.0
KEEPER = "trailgrep-ingest-claims"

# The two tables as the version before this one made them, word for word.
OLD_FILES = (
    "CREATE TABLE IF NOT EXISTS ingest_files ("
    "rule_id TEXT NOT NULL, key TEXT NOT NULL, etag TEXT NOT NULL, "
    "status TEXT NOT NULL, events INTEGER NOT NULL DEFAULT 0, "
    "raw_bytes INTEGER NOT NULL DEFAULT 0, bad_records INTEGER NOT NULL DEFAULT 0, "
    "rejected INTEGER NOT NULL DEFAULT 0, error TEXT, "
    "attempts INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL DEFAULT 0, "
    "pending TEXT, "
    "PRIMARY KEY (rule_id, key, etag))")
OLD_CLAIMS = (
    "CREATE TABLE IF NOT EXISTS ingest_files_claims ("
    "rule_id TEXT NOT NULL, key TEXT NOT NULL, etag TEXT NOT NULL, "
    "owner TEXT NOT NULL, claimed_at REAL NOT NULL, "
    "PRIMARY KEY (rule_id, key, etag))")


def rule(**fields):
    values = dict(id="r1", name="Trail", index="trail", source_type="test:beat",
                  prefix="trail/", format="cloudtrail", compression="gzip", steps=STEPS)
    values.update(fields)
    return IndexRule(**values)


@pytest.fixture
def store(tmp_path):
    return LocalStore(str(tmp_path / "store"))


@pytest.fixture(params=["memory", "sqlite"])
def states(request, tmp_path):
    """Makes views of one state: one object in memory, a connection each to one
    database file otherwise."""
    made, shared = [], MemoryFileState()

    def view():
        if request.param == "memory":
            return shared
        made.append(SqliteFileState(str(tmp_path / "ingest.db")))
        return made[-1]

    yield view
    for state in made:
        state.close()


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


def notes(store):
    return [(info.key, info.size, info.etag) for info in store.list("trail/")]


def start(kind, runner, store):
    """One run of the kind a test is about."""
    if kind == "run_once":
        return runner.run_once()
    if kind == "backfill":
        return runner.backfill(rule(), workers=1)
    return runner.watch(notes(store))


def stopped(run):
    """Run it; the RunAborted it ended with, or None."""
    try:
        run()
    except RunAborted as err:
        return err
    return None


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


def renewed_after(beat):
    """Wait for two renewals that ended after this was called; the second of them
    began after it, too. False when there were none in `LIMIT` seconds."""
    while beat.acquire(blocking=False):
        pass
    return beat.acquire(timeout=LIMIT) and beat.acquire(timeout=LIMIT)


def all_free(store, state):
    """Whether no object of the store is claimed: asked as somebody who holds none."""
    slots = [("r1", info.key, info.etag) for info in store.list("trail/")]
    return [holder for _slot, holder in state.hold("nobody", slots)] == [None] * len(slots)


def all_done(store, state, per_object=4):
    return all(state.get("r1", info.key, info.etag) is not None
               and (state.get("r1", info.key, info.etag).status,
                    state.get("r1", info.key, info.etag).events) == (DONE, per_object)
               for info in store.list("trail/"))


def no_keeper():
    return not [thread for thread in threading.enumerate() if thread.name == KEEPER]


# -- a claim is kept while its run works ---------------------------------------------------


@pytest.mark.parametrize("kind", ["run_once", "backfill", "watch"])
def test_a_claim_is_kept_however_long_one_object_takes_to_read(store, states, clock,
                                                              monkeypatch, kind):
    """The run reads one object for many times as long as a claim may get old. Three
    times in that a second run starts, and is told that the object is held."""
    store.put("trail/large.json.gz", cloudtrail_file([sample_event(n) for n in range(20)]))
    one, two = states(), states()
    monkeypatch.setattr(state_module, "_beat_seconds", lambda: 0.005, raising=False)
    beat = beats(one)
    engine, other, held, renewed, events = Engine(), Engine(), [], [], []

    def on_event(event):
        events.append(event)
        if len(events) in (3, 9, 15):
            clock.now += 20 * BOUND              # reading has taken that long again
            renewed.append(renewed_after(beat))
            second = claiming(store, other, two)
            second.on_held = lambda key, holder: held.append(key)
            assert second.run_once().objects == 0

    totals = start(kind, claiming(store, engine, one, on_event=on_event), store)
    assert sequences(engine, other) == list(range(20)), (
        "one object of 20 events, read for %d seconds with a claim that may get %d "
        "old; a second run started three times meanwhile and sent %d events"
        % (60 * BOUND, BOUND, len(sequences(other))))
    assert renewed == [True] * 3, "the run did not renew its claim while it read"
    assert held == ["trail/large.json.gz"] * 3
    assert (totals.objects, totals.events) == (1, 20)
    assert all_free(store, two) and no_keeper()


def test_with_worker_processes_the_claims_are_kept_while_the_workers_work(
        store, states, clock, monkeypatch, tmp_path):
    """The workers read and send; the process that holds the claims waits for them,
    and renews meanwhile. A worker asks before it sends: at its first question many
    times the bound has gone by, and a second run starts."""
    expected = fill(store, objects=6)
    one, two = states(), states()
    monkeypatch.setattr(state_module, "_beat_seconds", lambda: 0.005, raising=False)
    beat = beats(one)
    os.mkdir(str(tmp_path / "engine"))
    engine, other = FileEngine(tmp_path / "engine"), Engine()
    first = claiming(store, engine, one)
    look, asked, held, renewed = first._hold, [], [], []

    def hold(plan, slots):
        if not asked:
            clock.now += 20 * BOUND
            renewed.append(renewed_after(beat))
            second = claiming(store, other, two)
            second.on_held = lambda key, holder: held.append(key)
            assert second.run_once().objects == 0
        asked.append(list(slots))
        return look(plan, slots)

    first._hold = hold
    totals = first.backfill(rule(), workers=2)
    assert renewed == [True], "the claims were not renewed while the workers worked"
    assert sorted(event["sequence"] for event in engine.events()) == expected
    assert other.calls == [] and sorted(held) == [info.key for info in store.list("trail/")]
    assert (totals.objects, totals.events) == (6, 24)
    assert os.getpid() not in {pid for _index, pid, _batch in engine.batches()}
    assert all_free(store, two) and no_keeper()


# -- and given back when the run ends, however it ends ------------------------------------


def engine_fails():
    raise ConnectionError("engine is down")


def interrupted():
    raise KeyboardInterrupt()


def told_to_exit():
    raise SystemExit(3)


@pytest.mark.parametrize("kind", ["run_once", "backfill", "watch"])
@pytest.mark.parametrize("ending, raised", [
    ("the engine failed", RunAborted), ("it was interrupted", KeyboardInterrupt),
    ("the program was told to exit", SystemExit), ("the hook failed", RunAborted)])
def test_a_run_gives_its_claims_back_however_it_ends(store, states, clock, kind, ending,
                                                    raised):
    expected = fill(store)
    one, two = states(), states()
    engine, during = Engine(), []

    def hook(event):
        raise ValueError("the hook cannot take this event")

    def meanwhile(step):
        during.extend(two.claim("r1", info.key, info.etag, owner="another")
                      for info in store.list("trail/"))
        step()

    step = {"the engine failed": engine_fails, "it was interrupted": interrupted,
            "the program was told to exit": told_to_exit}.get(ending)
    if step is not None:
        engine.before.append(lambda: meanwhile(step))
    first = claiming(store, engine, one, on_event=hook if step is None else None)
    with pytest.raises(raised):
        start(kind, first, store)
    if step is not None:                         # it held what it worked on, until then
        assert during[0] is not None and during[0][0] == first.claimer
    assert all_free(store, two) and no_keeper(), (
        "the run ended because %s, and left claims behind: another run leaves those "
        "objects alone for %d seconds" % (ending, BOUND))
    # Another run reads them at once.
    other = Engine()
    assert claiming(store, other, two).run_once().objects == 3
    assert sequences(other) == expected


@pytest.mark.parametrize("ending", ["a worker died", "the engine failed in a worker"])
def test_with_worker_processes_a_run_that_fails_gives_its_claims_back(
        store, states, clock, tmp_path, ending):
    fill(store, objects=6)
    one, two = states(), states()
    os.mkdir(str(tmp_path / "engine"))
    engine = CrashingEngine() if ending == "a worker died" else Down()
    failure = stopped(lambda: claiming(store, engine, one).backfill(rule(), workers=2))
    assert failure is not None, "the run did not fail"
    assert all_free(store, two) and no_keeper()
    other = Engine()
    assert claiming(store, other, two).run_once().objects == 6
    assert sequences(other) == list(range(24))


class Down(object):
    """An engine for worker processes that takes nothing."""

    def ingest(self, index, events):
        raise ConnectionError("engine is down")


# -- a run that was stopped for longer than a claim may get old --------------------------


@pytest.mark.parametrize("kind", ["run_once", "backfill", "watch"])
@pytest.mark.parametrize("step", [
    "it had claimed the object", "it was reading it", "it was about to look at its claims",
    "it had written the record down"])
def test_a_run_stopped_at_any_step_stores_nothing_that_the_next_run_stored(
        store, states, clock, monkeypatch, kind, step):
    """The process is stopped as a whole at one step of its work on the first
    object, for as long as a claim may get old. A second run takes over what the
    first one held, and ingests everything that is not done. Then the first goes on."""
    expected = fill(store)
    one, two = states(), states()
    engine, other, went = Engine(), Engine(), []

    def meanwhile():
        if not went:
            went.append(None)
            clock.now += BOUND
            claiming(store, other, two).run_once()

    # Requests of one object each: what the engine has taken is written down before
    # the next object is read.
    first = claiming(store, engine, one, batch_events=4)
    if step == "it had claimed the object":
        read = runner_module.process_object

        def process_object(*args, **options):
            meanwhile()
            return read(*args, **options)

        monkeypatch.setattr(runner_module, "process_object", process_object)
    elif step == "it was reading it":
        first.on_event = lambda event: meanwhile()
    elif step == "it was about to look at its claims":
        look = first._hold

        def hold(plan, slots):
            meanwhile()
            return look(plan, slots)

        first._hold = hold
    else:
        first.on_object = lambda result: meanwhile()
    failure = stopped(lambda: start(kind, first, store))
    assert went, "the run never came to the step"
    assert sequences(engine, other) == expected, (
        "3 objects of 4 events. The first run was stopped for %d seconds when %s, a "
        "second run ingested what was not done, and the first went on: the engines "
        "hold %d events, %d of them from the first run and %d from the second"
        % (BOUND, step, len(sequences(engine, other)), len(sequences(engine)),
           len(sequences(other))))
    if step != "it had written the record down":
        # It held the first object, lost it, and sent nothing at all.
        assert engine.calls == [] and failure is not None
        assert "lost its claim on trail/object-00.json.gz" in str(failure)
    elif failure is not None:
        assert "lost its claim on trail/object-01.json.gz" in str(failure)
    assert all_done(store, two) and all_free(store, two) and no_keeper()
    assert claiming(store, Engine(), two).run_once().objects == 0


def test_three_runs_that_overlap_store_every_object_once(store, states, clock):
    """The second run starts inside the first request of the first, and the third
    inside the first request of the second. Each reads what nobody holds."""
    expected = fill(store, objects=6)
    engines, held, totals = [Engine(), Engine(), Engine()], [[], [], []], [None] * 3

    def run(number):
        runner = claiming(store, engines[number], states(), batch_events=4)
        runner.on_held = lambda key, holder: held[number].append(key)
        if number < 2:
            engines[number].before.append(lambda: run(number + 1))
        totals[number] = runner.run_once()

    run(0)
    keys = [info.key for info in store.list("trail/")]
    assert sequences(*engines) == expected, (
        "6 objects of 4 events and three runs that overlap: the engines hold %d events"
        % len(sequences(*engines)))
    # The first run was on its first object and the second on the next one when the
    # third started: that one read the four that were free.
    assert [total.objects for total in totals] == [1, 1, 4]
    assert held == [[], keys[:1], keys[:2]]
    assert all_done(store, states()) and all_free(store, states()) and no_keeper()


@pytest.mark.parametrize("runs", [2, 3])
def test_runs_in_threads_of_one_process_store_every_object_once(store, states, runs):
    """They start at the same moment and claim as they go. Which of them reads an
    object is not settled; that each object is read by one of them is."""
    expected = fill(store, objects=24, per_object=2)
    engines = [Engine() for _ in range(runs)]
    runners = [claiming(store, engine, states()) for engine in engines]
    go, results = threading.Barrier(runs, timeout=LIMIT), [None] * runs

    def body(number):
        try:
            go.wait()
            results[number] = runners[number].run_once()
        except BaseException as err:  # noqa: BLE001 - handed to the test
            results[number] = err

    threads = [threading.Thread(target=body, args=(number,), daemon=True)
               for number in range(runs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(LIMIT)
    assert not [thread for thread in threads if thread.is_alive()], "a run did not end"
    assert not [result for result in results if isinstance(result, BaseException)], results
    assert sequences(*engines) == expected, (
        "24 objects of 2 events and %d runs in threads: the engines hold %d events"
        % (runs, len(sequences(*engines))))
    assert sum(result.objects for result in results) == 24
    assert all_done(store, states(), per_object=2) and all_free(store, states())
    assert no_keeper()


# -- a claim that a dead run left ----------------------------------------------------------


def test_a_claim_of_a_dead_run_is_left_alone_while_it_is_young_and_taken_once_it_is_old(
        store, states, clock):
    """A run that was killed gave nothing back and renews nothing."""
    expected = fill(store)
    one, two = states(), states()
    dead = "elsewhere:4711:abcdef"
    for info in store.list("trail/"):
        assert one.claim("r1", info.key, info.etag, owner=dead) is None
    engine, held = Engine(), []
    runner = claiming(store, engine, two)
    runner.on_held = lambda key, holder: held.append(holder)
    for clock.now in (1000.0, 1000.0 + BOUND - 0.5):
        assert runner.run_once().objects == 0 and engine.calls == []
    assert held == [(dead, 1000.0)] * 6
    clock.now = 1000.0 + BOUND
    assert runner.run_once().objects == 3 and sequences(engine) == expected
    assert runner.run_once().objects == 0 and all_free(store, one)


@pytest.mark.parametrize("takers", [2, 5])
def test_of_several_runs_that_find_an_old_claim_one_takes_the_object(states, clock, takers):
    slot = ("r1", "trail/left.json.gz", "1-1")
    views = [states() for _ in range(takers)]
    assert views[0].claim(*slot, owner="dead") is None
    clock.now += BOUND
    go, answers = threading.Barrier(takers, timeout=LIMIT), [None] * takers

    def body(number):
        try:
            go.wait()
            answers[number] = views[number].claim(*slot, owner="taker-%d" % number)
        except BaseException as err:  # noqa: BLE001 - handed to the test
            answers[number] = err

    threads = [threading.Thread(target=body, args=(number,), daemon=True)
               for number in range(takers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(LIMIT)
    assert not [thread for thread in threads if thread.is_alive()]
    winners = [number for number, answer in enumerate(answers) if answer is None]
    assert len(winners) == 1, answers
    # Every other one was told who holds it now, since the moment it was taken.
    assert [answer for answer in answers if answer is not None] == [
        ("taker-%d" % winners[0], clock.now)] * (takers - 1)


def test_a_clock_that_is_set_back_takes_no_claim_from_a_run_and_gives_none_away(
        store, states, clock):
    """The claims are judged by the clock of the host. Set back, it makes a claim
    look younger: nobody takes it early, and its run goes on."""
    expected = fill(store)
    one, two = states(), states()
    engine, other, held = Engine(), Engine(), []

    def meanwhile():
        clock.now -= 10 * BOUND
        second = claiming(store, other, two)
        second.on_held = lambda key, holder: held.append(key)
        assert second.run_once().objects == 2    # the two that nobody holds

    engine.before.append(meanwhile)
    totals = claiming(store, engine, one, batch_events=4).run_once()
    assert sequences(engine, other) == expected and totals.objects == 1
    assert held == ["trail/object-00.json.gz"] and all_free(store, two)


# -- a state file of the version before ---------------------------------------------------


def old_file(path, store, rows=(), claims=None):
    """A state database as the version before this one left it: its two tables, the
    records of a run, and the claims of a run that was killed. `claims=None` is a
    file from before there were claims: it has no table for them."""
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute(OLD_FILES)
    infos = sorted(store.list("trail/"), key=lambda info: info.key)
    for number, status, events in rows:
        db.execute("INSERT INTO ingest_files (rule_id, key, etag, status, events, "
                   "updated_at) VALUES ('r1', ?, ?, ?, ?, 900.0)",
                   (infos[number].key, infos[number].etag, status, events))
    if claims is not None:
        db.execute(OLD_CLAIMS)
        for number, owner, since in claims:
            db.execute("INSERT INTO ingest_files_claims VALUES ('r1', ?, ?, ?, ?)",
                       (infos[number].key, infos[number].etag, owner, since))
    db.close()
    return infos


def columns(path, table):
    db = sqlite3.connect(path)
    try:
        return [tuple(row[1:]) for row in db.execute("PRAGMA table_info(%s)" % table)]
    finally:
        db.close()


def test_a_state_file_of_the_version_before_is_used_as_it_is(store, tmp_path, clock):
    """It holds a finished object, one that stopped half way, and the claims of a run
    that was killed: on an object it had not recorded, and on one it had."""
    fill(store, objects=5)
    path = str(tmp_path / "ingest.db")
    dead = "oldhost:4711:0a1b2c3d4e5f"
    infos = old_file(path, store, rows=[(0, DONE, 4), (1, PARTIAL, 2)],
                     claims=[(0, dead, 990.0), (2, dead, 990.0)])
    before = columns(path, "ingest_files"), columns(path, "ingest_files_claims")
    state = SqliteFileState(path)
    engine, held = Engine(), []
    runner = claiming(store, engine, state)
    runner.on_held = lambda key, holder: held.append((key, holder))
    totals = runner.run_once()
    # The finished one is not read, the half one is read on, the held one is left.
    assert sequences(engine) == [6, 7] + list(range(12, 20))
    assert (totals.objects, totals.events) == (3, 10)
    assert held == [(infos[2].key, (dead, 990.0))]
    assert runner_module.claimer_text(held[0][1][0]) == "process 4711 on oldhost"
    clock.now = 990.0 + BOUND                    # the dead run's claim is old now
    assert runner.run_once().objects == 1 and sequences(engine) == list(range(6, 20))
    assert runner.run_once().objects == 0
    for info in infos:
        assert (state.get("r1", info.key, info.etag).status,
                state.get("r1", info.key, info.etag).events) == (DONE, 4)
    state.close()
    # The tables are as they were: a run of the version before can use the file on.
    assert (columns(path, "ingest_files"), columns(path, "ingest_files_claims")) == before


def test_a_run_of_the_version_before_and_a_run_of_this_one_respect_each_other(
        store, tmp_path, clock):
    """The version before claims with its own statements, on the same table."""
    expected = fill(store, objects=2)
    path = str(tmp_path / "ingest.db")
    infos = old_file(path, store, claims=[])
    old = sqlite3.connect(path, isolation_level=None)

    def old_claim(info, owner, now):
        """`claim` as the version before made it: it renewed every claim of its owner,
        then looked, and wrote when the object was free."""
        old.execute("BEGIN IMMEDIATE")
        old.execute("UPDATE ingest_files_claims SET claimed_at = ? WHERE owner = ?",
                    (now, owner))
        found = old.execute("SELECT owner, claimed_at FROM ingest_files_claims WHERE "
                            "rule_id = 'r1' AND key = ? AND etag = ?",
                            (info.key, info.etag)).fetchone()
        if found is None:
            old.execute("INSERT INTO ingest_files_claims (rule_id, key, etag, owner, "
                        "claimed_at) VALUES ('r1', ?, ?, ?, ?)",
                        (info.key, info.etag, owner, now))
        old.execute("COMMIT")
        return found

    state = SqliteFileState(path)
    engine, held = Engine(), []
    runner = claiming(store, engine, state)
    runner.on_held = lambda key, holder: held.append(key)
    assert old_claim(infos[0], "oldhost:7:aa", clock.now) is None
    # This version leaves the object the old run holds, and the old run is refused
    # the one this version holds.
    engine.before.append(lambda: held.append(old_claim(infos[1], "oldhost:7:aa", clock.now)))
    assert runner.run_once().objects == 1
    assert held == [infos[0].key, (runner.claimer, clock.now)]
    assert sequences(engine) == expected[4:]
    old.execute("DELETE FROM ingest_files_claims WHERE owner = 'oldhost:7:aa'")
    old.close()
    assert runner.run_once().objects == 1 and sequences(engine) == expected
    state.close()


def test_a_state_file_from_before_there_were_claims_gets_its_table(store, tmp_path, clock):
    expected = fill(store)
    path = str(tmp_path / "ingest.db")
    infos = old_file(path, store, rows=[(0, DONE, 4)])
    assert columns(path, "ingest_files_claims") == []
    state, other = SqliteFileState(path), SqliteFileState(path)
    engine, during = Engine(), []
    engine.before.append(lambda: during.append(
        other.claim("r1", infos[1].key, infos[1].etag, owner="another")))
    runner = claiming(store, engine, state)
    assert runner.run_once().objects == 2 and sequences(engine) == expected[4:]
    assert during == [(runner.claimer, clock.now)] and all_free(store, other)
    assert columns(path, "ingest_files_claims") == [
        ("rule_id", "TEXT", 1, None, 1), ("key", "TEXT", 1, None, 2),
        ("etag", "TEXT", 1, None, 3), ("owner", "TEXT", 1, None, 0),
        ("claimed_at", "REAL", 1, None, 0)]
    state.close()
    other.close()


# -- the two times are settings ------------------------------------------------------------


@pytest.mark.parametrize("text, bound, seconds", [
    (None, 300.0, 60.0),                         # a fifth of the bound
    ("", 300.0, 60.0), ("  ", 300.0, 60.0), ("soon", 300.0, 60.0), ("nan", 300.0, 60.0),
    ("20", 300.0, 20.0), (" 45.5 ", 300.0, 45.5),
    ("1", 300.0, 1.0), ("0.2", 300.0, 1.0), ("0", 300.0, 1.0), ("-5", 300.0, 1.0),
    ("100", 300.0, 100.0), ("101", 300.0, 100.0), ("1e9", 300.0, 100.0), ("inf", 300.0, 100.0),
    (None, 60.0, 12.0), ("30", 60.0, 20.0),      # the least the bound can be
    (None, 604800.0, 120960.0), ("3600", 604800.0, 3600.0)])
def test_how_often_a_run_renews_its_claims_is_a_setting_with_a_range(
        monkeypatch, text, bound, seconds):
    name = state_module.BEAT_VARIABLE
    assert name == "TRAILGREP_INGEST_CLAIM_BEAT_SECONDS"
    if text is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, text)
    monkeypatch.setattr(state_module, "CLAIM_SECONDS", bound)
    monkeypatch.setattr(state_module, "BEAT_SECONDS", state_module._beat_setting())
    assert state_module._beat_seconds() == seconds
    assert MemoryFileState().keeper("a").seconds == seconds
    # Never less often than three times within the bound, so that one renewal that
    # fails or comes late does not cost a claim.
    assert seconds <= bound / state_module.CLAIM_BEATS_LEAST
    assert (state_module.BEAT_SECONDS_LEAST, state_module.CLAIM_BEATS_LEAST,
            state_module.CLAIM_BEATS) == (1.0, 3, 5)


def test_the_bound_of_a_claim_has_its_range_and_the_keeper_gives_up_at_the_bound(
        monkeypatch):
    assert state_module.CLAIM_VARIABLE == "TRAILGREP_INGEST_CLAIM_SECONDS"
    assert (state_module.DEFAULT_CLAIM_SECONDS, state_module.CLAIM_SECONDS_LEAST,
            state_module.CLAIM_SECONDS_MOST) == (300.0, 60.0, 604800.0)
    monkeypatch.setattr(state_module, "CLAIM_SECONDS", 120.0)
    monkeypatch.setattr(state_module, "BEAT_SECONDS", None)
    keeper = SqliteFileState(":memory:").keeper("a")
    assert (keeper.bound, keeper.seconds, keeper.failed) == (120.0, 24.0, None)
    assert state_module.KEEPER_END_SECONDS == 60.0


def test_the_keeper_gives_up_when_no_renewal_has_worked_for_the_bound(monkeypatch, caplog):
    """By the clock the claims are judged by: here the test's."""
    clock = Clock()
    monkeypatch.setattr(state_module, "time", clock)
    state, tried = MemoryFileState(), threading.Semaphore(0)
    assert state.claim("r1", "one", "1-1", owner="a") is None

    def renew(owner, now=None):
        try:
            raise sqlite3.OperationalError("database is locked")
        finally:
            tried.release()

    state.renew = renew
    with caplog.at_level("WARNING", logger="trailgrep.ingest.state"):
        with state_module.ClaimKeeper(state, "a", seconds=0.005, bound=BOUND) as keeper:
            assert tried.acquire(timeout=LIMIT) and tried.acquire(timeout=LIMIT)
            assert keeper.failed is None         # tried again: the claims are young
            clock.now += BOUND - 1.0
            while tried.acquire(blocking=False):
                pass
            assert tried.acquire(timeout=LIMIT) and tried.acquire(timeout=LIMIT)
            assert keeper.failed is None
            clock.now += 1.0                     # as old as a claim may get
            keeper._thread.join(LIMIT)           # it gives up, and renews no more
            assert not keeper._thread.is_alive()
            assert isinstance(keeper.failed, sqlite3.OperationalError)
            assert keeper.silent == BOUND
    assert "could not be renewed for 300 seconds (OperationalError: database is locked)" \
        in caplog.text
    assert state.claim("r1", "one", "1-1", owner="b") is None   # given back all the same


def test_the_end_of_a_run_does_not_wait_for_a_renewal_that_never_comes_back(
        monkeypatch, caplog):
    monkeypatch.setattr(state_module, "KEEPER_END_SECONDS", 0.2)
    state, inside, never = MemoryFileState(), threading.Event(), threading.Event()
    assert state.claim("r1", "one", "1-1", owner="a") is None

    def renew(owner, now=None):
        inside.set()
        never.wait(LIMIT)                        # far longer than the run waits

    state.renew = renew
    try:
        with caplog.at_level("WARNING", logger="trailgrep.ingest.state"):
            with state_module.ClaimKeeper(state, "a", seconds=0.005):
                assert inside.wait(LIMIT)
        assert "has not come back in 0.2 seconds" in caplog.text
        assert state.claim("r1", "one", "1-1", owner="b") is None
    finally:
        never.set()
