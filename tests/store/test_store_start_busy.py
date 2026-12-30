"""A process that starts while another one keeps the write lock of the metadata database.

Opening a store begins with its schema: `migrate` takes the write lock, so that two
processes that start together do not both migrate. Another process can hold that lock at
that moment, in the middle of a long change. The start waits for it as long as every
writer waits, the busy timeout of the store. When that time ran out, the start ended
with what SQLite had said, `sqlite3.OperationalError: database is locked`: no word about
which database, how long was waited, whether anything was changed, or what to do.

The other writer here is a process of its own, as it is where this happens. It keeps
the lock until it is told to let go, so nothing depends on two processes meeting at the
right moment; only how long the start waited is measured.
"""

import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from trailgrep.store import BusyError, Store, StoreError
from trailgrep.store.schema import MIGRATIONS, migrate

#: A process that takes the write lock of the database it is given, says so, and keeps
#: it until a line arrives on its standard input.
WRITER = """
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1], timeout=30.0, isolation_level=None)
conn.execute("BEGIN IMMEDIATE")
conn.execute("CREATE TABLE IF NOT EXISTS held_by_a_long_change (n INTEGER)")
sys.stdout.write("held\\n")
sys.stdout.flush()
sys.stdin.readline()
conn.execute("ROLLBACK")
"""
LATEST = MIGRATIONS[-1].version
#: How long the starts of these tests wait for the other writer, in seconds.
SHORT = 0.4
#: Less than `SHORT` by what a clock may be off: a start that waited at least this long
#: did wait.
WAITED = 0.3


class Writer(object):
    """Another process in the middle of a change to the database at `path`."""

    def __init__(self, path):
        self.process = subprocess.Popen([sys.executable, "-B", "-c", WRITER, path],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert self.process.stdout.readline().strip() == b"held"

    def done(self):
        if self.process.poll() is None:
            self.process.communicate(b"\n", timeout=30)
        assert self.process.returncode == 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.done()


def test_a_start_beside_a_change_that_outlasts_the_wait_says_what_is_wrong(db_path):
    Store(db_path, env={}).close()
    with Writer(db_path):
        began = time.monotonic()
        with pytest.raises(StoreError) as caught:
            Store(db_path, env={}, busy_timeout=SHORT)
        took = time.monotonic() - began
    err = caught.value
    # It waited as long as the store was told to wait, and no longer than a start may.
    assert WAITED <= took < 30, took
    assert isinstance(err, BusyError) and not isinstance(err, sqlite3.Error)
    assert (err.code, err.status) == ("busy", 503)
    assert str(err) == (
        "The metadata database is locked: another process was writing to it for the 0.4 "
        "seconds this one waits (the busy timeout of the store) and was not done. The "
        "schema was not checked and nothing was changed. Start again once that process "
        "has finished its change.")
    # What SQLite said is kept for whoever asks for the traceback.
    assert isinstance(err.__cause__, sqlite3.OperationalError)
    assert "locked" in str(err.__cause__)
    # The other process is done: the same start goes through.
    with Store(db_path, env={}, busy_timeout=SHORT) as store:
        assert store.schema_version() == LATEST


def test_a_start_beside_a_change_that_ends_in_time_waits_for_it_and_opens(db_path):
    Store(db_path, env={}).close()
    writer = Writer(db_path)
    ends = threading.Timer(WAITED, writer.done)
    ends.start()
    try:
        began = time.monotonic()
        with Store(db_path, env={}, busy_timeout=30.0) as store:
            took = time.monotonic() - began
            assert store.schema_version() == LATEST
            assert store.create("roles", {"name": "night-shift", "permissions": []}).version == 1
    finally:
        ends.join(30)
        writer.done()
    assert WAITED - 0.05 <= took < 30, took


def test_a_start_that_gave_up_has_migrated_nothing(db_path):
    older = [step for step in MIGRATIONS if step.version < LATEST]
    Store(db_path, env={}, migrations=older).close()
    with Writer(db_path):
        with pytest.raises(BusyError):
            Store(db_path, env={}, busy_timeout=SHORT)
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] \
            == LATEST - 1
    finally:
        conn.close()
    with Store(db_path, env={}, busy_timeout=SHORT) as store:
        assert store.applied_migrations == [LATEST]


@pytest.mark.parametrize("said", ("disk I/O error", "unable to open database file"))
def test_another_answer_to_the_first_statement_is_given_on_as_it_is(said):
    class Refusing(object):
        """A connection whose database cannot be written for another reason."""

        def __init__(self):
            self.asked = []

        def execute(self, sql, *args):
            self.asked.append(sql)
            raise sqlite3.OperationalError(said)

    conn = Refusing()
    with pytest.raises(sqlite3.OperationalError) as caught:
        migrate(conn, "2026-12-20T12:00:00.000000Z")
    assert str(caught.value) == said and conn.asked == ["BEGIN IMMEDIATE"]
