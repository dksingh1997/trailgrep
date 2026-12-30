"""Processes that start together open the same state databases at the same moment.

Each of them asks for WAL mode with its first statement. On a new file that request
changes the file, and SQLite answers whoever does not come first with "database is
locked" at once, without the wait that every other statement gets. A server that got
this answer for `connections.db` came up without its connections service, one that got
it for `detect.db` kept its rule versions, its tuning and its run state in memory only,
and `trailgrep collect` ended with the error. Now the request is made again until the
mode is there (`trailgrep.sqlitefile.wal_mode`).

Four files are opened this way and are tested alike: the runtime state of the
connections, the state of the detect service, the record of ingested objects and the
positions of the stream readers. The metadata store asks through the same function,
and the last test keeps it the one place that asks.

Two real processes are used in two ways. In the first, both stand at a barrier right
before their request for WAL mode and are let go together, on a new file each round.
Whether they meet inside the few microseconds that matter is up to the machine, so the
rounds are many. The second needs no luck: the other process holds the new file the way
the process that comes first holds it while it makes the change, and goes on when this
one has been refused once.
"""

import fcntl
import os
import re
import sqlite3
import subprocess
import sys
import threading

import pytest

import trailgrep
from trailgrep.connections.state import RuntimeState
from trailgrep.detect.state import DetectState
from trailgrep.ingest.state import SqliteFileState
from trailgrep.store import Store
from trailgrep.streams.state import SqliteStreamState

SRC = os.path.dirname(os.path.dirname(os.path.abspath(trailgrep.__file__)))
ENV = dict(os.environ, PYTHONPATH=SRC, PYTHONDONTWRITEBYTECODE="1")
WAIT = 120
#: New files that two processes open together in one test. Without the fix about one
#: round in five ends with a refusal, so forty of them end with none once in thousands
#: of runs.
ROUNDS = 40
#: Every one of the four opens its file with this `timeout`, in seconds.
WAITS = 30.0

#: The class that opens each file, and a name the file has where it is used.
STATES = {"connections": RuntimeState, "detect": DetectState, "ingest": SqliteFileState,
          "streams": SqliteStreamState}
FILES = {"connections": "connections.db", "detect": "detect.db", "ingest": "ingest.db",
         "streams": "streams.sqlite"}
KINDS = sorted(STATES)

#: A process that opens the file it is told, as often as it is told. It stops at the
#: gate with its first request for WAL mode: the lock on the gate file is held by the
#: test until every process stands there.
OPENER = r"""
import fcntl, importlib, sqlite3, sys
module, name, gate_path = sys.argv[1:4]
Open = getattr(importlib.import_module(module), name)
gate = open(gate_path, "rb")
before = {"the gate": False}
real = sqlite3.connect

class Connection(sqlite3.Connection):
    def execute(self, sql, *args):
        if before["the gate"] and sql.startswith("PRAGMA journal_mode"):
            before["the gate"] = False
            print("at the gate", flush=True)
            fcntl.flock(gate, fcntl.LOCK_SH)
            fcntl.flock(gate, fcntl.LOCK_UN)
        return super().execute(sql, *args)

sqlite3.connect = lambda *args, **options: real(*args, factory=Connection, **options)
print("ready", flush=True)
for line in sys.stdin:
    before["the gate"] = True
    try:
        state = Open(line.strip())
    except Exception as err:
        print("failed: %s: %s" % (type(err).__name__, err), flush=True)
    else:
        state.close()
        print("opened", flush=True)
"""

#: A process that holds the write lock of a database file, which is what the process
#: that comes first holds while it puts the file in WAL mode. Told to, it makes that
#: change and stays, as a process that goes on working with the file.
HOLDER = r"""
import sqlite3, sys
db = sqlite3.connect(sys.argv[1], timeout=30.0, isolation_level=None)
db.execute("BEGIN IMMEDIATE")
print("holds the file", flush=True)
if sys.stdin.readline().strip() == "make the change":
    db.execute("COMMIT")
    db.execute("PRAGMA journal_mode=WAL")
    print("made the change", flush=True)
    sys.stdin.readline()
"""


def _start(script, *args):
    return subprocess.Popen([sys.executable, "-B", "-c", script] + list(args),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV,
                            universal_newlines=True)


def _said(child):
    return child.stdout.readline().strip()


def _end(children):
    for child in children:
        if child.poll() is None:
            child.stdin.close()            # the end of its input ends the process
            try:
                child.wait(WAIT)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(WAIT)
        child.stdout.close()


class Openers(object):
    """Two real processes that open the same file, let go together."""

    def __init__(self, kind, folder):
        gate_path = os.path.join(str(folder), "gate")
        open(gate_path, "wb").close()
        self.gate = open(gate_path, "rb")
        state = STATES[kind]
        self.children = [_start(OPENER, state.__module__, state.__name__, gate_path)
                         for _ in range(2)]
        # A process that hangs must not hold the test: after WAIT seconds they are
        # killed, and the test fails on the answer that did not come.
        self.watch = threading.Timer(WAIT, self.kill)
        self.watch.daemon = True
        self.watch.start()
        up = [_said(child) for child in self.children]
        assert up == ["ready", "ready"], up

    def open_together(self, path):
        """What each process says of opening `path`: "opened", or how it failed."""
        fcntl.flock(self.gate, fcntl.LOCK_EX)
        try:
            for child in self.children:
                child.stdin.write(path + "\n")
                child.stdin.flush()
            there = [_said(child) for child in self.children]
            assert there == ["at the gate", "at the gate"], there
        finally:
            fcntl.flock(self.gate, fcntl.LOCK_UN)       # both go on at this moment
        return [_said(child) for child in self.children]

    def kill(self):
        for child in self.children:
            child.kill()

    def close(self):
        self.watch.cancel()
        _end(self.children)
        self.gate.close()


class Holder(object):
    """A real process that holds the write lock of the database at `path`."""

    def __init__(self, path):
        self.child = _start(HOLDER, path)
        said = _said(self.child)
        assert said == "holds the file", said

    def make_the_change(self):
        self.child.stdin.write("make the change\n")
        self.child.stdin.flush()
        said = _said(self.child)
        assert said == "made the change", said

    def die(self):
        self.child.kill()
        self.child.wait(WAIT)

    def close(self):
        _end([self.child])


@pytest.fixture
def openers(tmp_path):
    started = []

    def start(kind):
        started.append(Openers(kind, tmp_path))
        return started[-1]

    yield start
    for group in started:
        group.close()


@pytest.fixture
def holder():
    started = []

    def start(path):
        started.append(Holder(path))
        return started[-1]

    yield start
    for one in started:
        one.close()


@pytest.fixture
def helper():
    """The module that asks. It is imported here and not at the top, so that in a tree
    without it the tests that do not name it still say what goes wrong."""
    from trailgrep import sqlitefile
    return sqlitefile


def at_the_first_refusal(monkeypatch, act):
    """Call `act` when a request of this process for WAL mode has been refused for the
    first time. Returns the list of what the database answered to the refused ones."""
    refused = []
    real = sqlite3.connect

    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            if not sql.startswith("PRAGMA journal_mode"):
                return super().execute(sql, *args)
            try:
                return super().execute(sql, *args)
            except sqlite3.OperationalError as err:
                refused.append(str(err))
                if len(refused) == 1:
                    act()
                raise

    monkeypatch.setattr(sqlite3, "connect", lambda *args, **options: real(
        *args, factory=Connection, **options))
    return refused


class Clock(object):
    """Stands in for `time` in the module that asks: a pause is over at once, and the
    clock is that much later."""

    def __init__(self):
        self.now = 5000.0
        self.pauses = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.pauses.append(seconds)
        self.now += seconds


def journal_mode(path):
    db = sqlite3.connect(path)
    try:
        return db.execute("PRAGMA journal_mode").fetchone()[0]
    finally:
        db.close()


def schema(path):
    db = sqlite3.connect(path)
    try:
        return sorted(db.execute("SELECT type, name, tbl_name, sql FROM sqlite_master"))
    finally:
        db.close()


def opened_alone(kind, folder):
    """The schema of a file that one process opened with nobody beside it."""
    path = str(folder / "alone" / FILES[kind])
    os.makedirs(os.path.dirname(path))
    STATES[kind](path).close()
    return schema(path)


# --- two processes at the same moment ---------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_two_processes_open_a_new_database_at_the_same_moment(kind, tmp_path, openers):
    both = openers(kind)
    failed = []
    for number in range(ROUNDS):
        folder = tmp_path / ("round-%d" % number)
        folder.mkdir()
        path = str(folder / FILES[kind])
        failed.extend("round %d: %s" % (number, answer)
                      for answer in both.open_together(path) if answer != "opened")
    assert not failed, ("%d of %d opens of a new %s failed while another process opened "
                        "it:\n%s" % (len(failed), 2 * ROUNDS, FILES[kind], "\n".join(failed)))
    assert journal_mode(path) == "wal"
    assert schema(path) == opened_alone(kind, tmp_path)


# --- the other process is in the middle of the change -----------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_a_database_opens_while_another_process_puts_it_in_wal_mode(
        kind, tmp_path, monkeypatch, holder):
    path = str(tmp_path / FILES[kind])
    other = holder(path)
    refused = at_the_first_refusal(monkeypatch, other.make_the_change)
    STATES[kind](path).close()                  # must not fail
    assert refused == ["database is locked"]    # asked, refused at once, asked again
    assert journal_mode(path) == "wal"
    assert schema(path) == opened_alone(kind, tmp_path)


def test_a_database_opens_when_the_process_that_held_it_was_killed(
        tmp_path, monkeypatch, holder):
    """Nobody made the change: this process makes it, once the file is free."""
    path = str(tmp_path / "connections.db")
    other = holder(path)
    refused = at_the_first_refusal(monkeypatch, other.die)
    state = RuntimeState(path)
    state.update("con_1", cursor={"offset": 7})
    assert state.get("con_1") == {"cursor": {"offset": 7}}
    state.close()
    assert refused == ["database is locked"]
    assert journal_mode(path) == "wal"


def test_two_processes_start_together_on_a_database_that_a_restore_brought_back(
        tmp_path, monkeypatch, holder):
    """A backup holds every database in rollback mode, as one plain file. The first
    open after a restore therefore changes the file as the first open of a new one
    does, and two processes that start together meet in the same way. What the file
    held is still there."""
    path = str(tmp_path / "connections.db")
    before = RuntimeState(path)
    before.update("con_1", cursor={"offset": 41})
    before.close()
    copy = sqlite3.connect(path)
    copy.execute("PRAGMA journal_mode = DELETE")        # what a backup does to its copy
    copy.close()
    assert journal_mode(path) == "delete"
    other = holder(path)
    refused = at_the_first_refusal(monkeypatch, other.make_the_change)
    state = RuntimeState(path)
    assert state.get("con_1") == {"cursor": {"offset": 41}}
    state.close()
    assert refused == ["database is locked"]
    assert journal_mode(path) == "wal"


# --- how long it asks -------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_each_file_asks_for_as_long_as_its_connection_waits_and_then_fails(
        kind, tmp_path, monkeypatch, helper):
    """A file that stays locked is an error, as it is for every other statement, and
    after the same time. The other holder is a second connection of this process:
    SQLite keeps two connections apart in the same way as two processes."""
    clock = Clock()
    monkeypatch.setattr(helper, "time", clock)
    path = str(tmp_path / FILES[kind])
    held = sqlite3.connect(path, isolation_level=None)
    held.execute("BEGIN IMMEDIATE")                     # and never lets go
    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        STATES[kind](path)
    held.close()
    assert WAITS - 0.1 < sum(clock.pauses) < WAITS + 0.1
    # No pause is long: the start goes on within a twentieth of a second of the moment
    # the other process is done.
    assert len(clock.pauses) > 100 and max(clock.pauses) <= 0.05


def test_a_connection_that_does_not_wait_asks_once_and_is_closed(tmp_path, helper):
    path = str(tmp_path / "ingest.db")
    held = sqlite3.connect(path, isolation_level=None)
    held.execute("BEGIN IMMEDIATE")
    conn = sqlite3.connect(path, timeout=0, isolation_level=None)
    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        helper.wal_mode(conn)
    # A start that failed keeps no handle on the file.
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
    held.close()


def test_an_answer_other_than_locked_is_not_asked_again(tmp_path, monkeypatch, helper):
    """Only "locked" passes by itself. A file that cannot be written stays that way:
    the first answer is the answer."""
    clock = Clock()
    monkeypatch.setattr(helper, "time", clock)
    path = str(tmp_path / "ingest.db")
    made = sqlite3.connect(path)
    made.execute("CREATE TABLE ingest_files (key TEXT)")
    made.close()
    conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=WAITS,
                           isolation_level=None)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        helper.wal_mode(conn)
    assert clock.pauses == []


def test_a_database_in_memory_is_opened_as_before(helper):
    """The record of ingested objects asks for WAL mode in memory too, where there is
    no such mode and nobody to wait for."""
    conn = sqlite3.connect(":memory:")
    helper.wal_mode(conn)
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "memory"
    conn.close()
    SqliteFileState(":memory:").close()


# --- the metadata store, and whoever opens a database next ------------------------------


def test_the_metadata_store_opens_while_another_process_puts_its_database_in_wal_mode(
        tmp_path, monkeypatch, holder):
    path = str(tmp_path / "trailgrep.db")
    other = holder(path)
    refused = at_the_first_refusal(monkeypatch, other.make_the_change)
    with Store(path) as store:                  # must not fail
        assert store.create("roles", {"name": "night-shift", "permissions": []}).id \
            == "night-shift"
    assert refused == ["database is locked"]
    assert journal_mode(path) == "wal"


def test_the_metadata_store_asks_for_as_long_as_its_busy_timeout_and_then_fails(
        tmp_path, monkeypatch, helper):
    """The store waits for another writer as long as its `busy_timeout` says, and for
    WAL mode it asks for the same time, in the same short steps as the state files."""
    clock = Clock()
    monkeypatch.setattr(helper, "time", clock)
    path = str(tmp_path / "trailgrep.db")
    held = sqlite3.connect(path, isolation_level=None)
    held.execute("BEGIN IMMEDIATE")                     # and never lets go
    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        Store(path, busy_timeout=2.0)
    held.close()
    assert 1.9 < sum(clock.pauses) < 2.1
    assert len(clock.pauses) > 30 and max(clock.pauses) <= 0.05


def test_wal_mode_is_asked_for_in_one_place():
    """A module that asks SQLite itself is refused beside another process, the way the
    four state files were while only the metadata store asked again. So nothing in the
    package asks but the one function, and what is learnt about the request later is
    changed there for every file."""
    asks = re.compile(r"journal_mode\s*=\s*wal", re.IGNORECASE)
    package = os.path.dirname(os.path.abspath(trailgrep.__file__))
    asking = []
    for folder, _folders, names in os.walk(package):
        for name in names:
            if name.endswith(".py"):
                with open(os.path.join(folder, name), encoding="utf-8") as source:
                    if asks.search(source.read()):
                        asking.append(os.path.relpath(os.path.join(folder, name), package))
    assert sorted(asking) == ["sqlitefile.py"]
