"""Two processes that open `connections.db` at the same moment.

A server and a worker on one data directory, or a server and its standby, start
together: after an install, after an upgrade, after a restore. Opening the runtime state
brought the table `connection_hours` up to date by reading its columns and then adding
each one that was missing, with nothing between the look and the change. The process
that came second was refused by the database ("duplicate column name"), its connections
service was skipped with one log line, and it answered 503 for every connection, and
collected nothing when it was the one that ran them, until someone restarted it.

Now a new file has the columns from the start, and a column that another process added
in the meantime is not an error.

The second process is placed exactly in the gap: after the first has read the columns
(a real process), or just before the first adds a column.
"""

import os
import sqlite3
import subprocess
import sys

import pytest

import trailgrep.connections.state as state_module
from trailgrep.api.http import ApiError
from trailgrep.api.services import load_services
from trailgrep.api.testing import FakeApp

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "src")

_OTHER_PROCESS = """
import sys
sys.path.insert(0, sys.argv[1])
from trailgrep.connections.state import RuntimeState
RuntimeState(sys.argv[2]).close()
"""

#: `connection_hours` as a release before the quality counters made it.
OLD_TABLE = (
    "CREATE TABLE connection_hours ("
    "id TEXT NOT NULL, hour INTEGER NOT NULL, "
    "events INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, "
    "arrivals INTEGER NOT NULL DEFAULT 0, bad_records INTEGER NOT NULL DEFAULT 0, "
    "api_errors INTEGER NOT NULL DEFAULT 0, throttled INTEGER NOT NULL DEFAULT 0, "
    "files INTEGER NOT NULL DEFAULT 0, lags TEXT NOT NULL DEFAULT '[]', "
    "PRIMARY KEY (id, hour))")


def _old_database(path):
    old = sqlite3.connect(path)
    old.execute("PRAGMA journal_mode=WAL")
    old.execute(OLD_TABLE)
    old.execute("INSERT INTO connection_hours (id, hour, events, bytes) "
                "VALUES ('con_fake_1', 495000, 7, 4096)")
    old.commit()
    old.close()


def _table(path):
    conn = sqlite3.connect(path)
    try:
        return [tuple(row[1:5]) for row in conn.execute(
            "PRAGMA table_info(connection_hours)")]
    finally:
        conn.close()


def _columns(path):
    return [row[0] for row in _table(path)]


def _through(monkeypatch, connection_class):
    """Make `connections.state` open its databases with `connection_class`."""
    class Sqlite(object):
        def __getattr__(self, name):
            return getattr(sqlite3, name)

        @staticmethod
        def connect(database, **options):
            return sqlite3.connect(database, factory=connection_class, **options)

    monkeypatch.setattr(state_module, "sqlite3", Sqlite())


@pytest.fixture
def real_process_after_the_look(monkeypatch):
    """The next `RuntimeState(path)` of this process meets a real second process that
    opens the same file right after this one has read the columns of
    `connection_hours`. Gives the list the second process's result is put in."""
    ran = []

    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            found = sqlite3.Connection.execute(self, sql, *args)
            if sql.startswith("PRAGMA table_info(connection_hours)") and not ran:
                rows = found.fetchall()
                path = sqlite3.Connection.execute(
                    self, "PRAGMA database_list").fetchall()[0][2]
                ran.append(subprocess.run(
                    [sys.executable, "-B", "-c", _OTHER_PROCESS, SRC, path],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    universal_newlines=True, timeout=60))
                return iter(rows)
            return found

    _through(monkeypatch, Connection)
    return ran


@pytest.fixture
def second_opens_before_the_change(monkeypatch):
    """Just before this process adds its first column, a second one opens the same
    file and completes its own start. Gives the list that says it happened."""
    opened = []

    class OneStepBehind(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.startswith("ALTER TABLE connection_hours ADD COLUMN") and not opened:
                opened.append("second process")
                path = sqlite3.Connection.execute(
                    self, "PRAGMA database_list").fetchall()[0][2]
                state_module.RuntimeState(path).close()
            return sqlite3.Connection.execute(self, sql, *args)

    _through(monkeypatch, OneStepBehind)
    return opened


def test_two_processes_open_a_new_file_together(tmp_path, real_process_after_the_look):
    path = str(tmp_path / "connections.db")
    state = state_module.RuntimeState(path)     # must not fail
    state.add_hour("con_1", 495000 * 3600.0, events=2, checked=2)
    assert state.hours("con_1", 0)[0]["checked"] == 2
    state.close()
    ran = real_process_after_the_look
    assert ran and ran[0].returncode == 0, ran[0].stderr if ran else "no second process"
    assert set(state_module._QUALITY_COUNTERS) <= set(_columns(path))


def test_a_server_that_starts_beside_another_has_its_connections_service(
        tmp_path, real_process_after_the_look):
    data = tmp_path / "data"
    data.mkdir()
    app = FakeApp(str(data))
    logs = []
    load_services(app, ("trailgrep.connections.service",), logs.append)
    ran = real_process_after_the_look
    assert ran and ran[0].returncode == 0, ran[0].stderr if ran else "no second process"
    try:
        app.service("connections")
    except ApiError as err:
        pytest.fail("this process started while another one opened the same data "
                    "directory, and it runs without the connections service: %s (%s). "
                    "Its log: %r" % (err.status, err, logs))
    assert logs == []


def test_one_process_brings_an_old_file_up_to_date(tmp_path):
    """The control: the step is sound when nobody else is there, and the row is kept."""
    path = str(tmp_path / "connections.db")
    _old_database(path)
    state_module.RuntimeState(path).close()
    assert set(state_module._QUALITY_COUNTERS) <= set(_columns(path))
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT id, hour, events, bytes, checked FROM connection_hours"
                        ).fetchall() == [("con_fake_1", 495000, 7, 4096, 0)]
    conn.close()


def test_two_processes_start_together_on_an_old_file(
        tmp_path, second_opens_before_the_change):
    path = str(tmp_path / "connections.db")
    _old_database(path)
    first = state_module.RuntimeState(path)      # must not fail: the columns are there
    first.add_hour("con_fake_1", 495000 * 3600.0, events=1, checked=1)
    assert first.hours("con_fake_1", 0)[0]["events"] == 8
    first.close()
    assert second_opens_before_the_change == ["second process"]
    assert set(state_module._QUALITY_COUNTERS) <= set(_columns(path))


def test_two_real_processes_start_together_on_an_old_file(
        tmp_path, real_process_after_the_look):
    path = str(tmp_path / "connections.db")
    _old_database(path)
    state_module.RuntimeState(path).close()
    ran = real_process_after_the_look
    assert ran and ran[0].returncode == 0, ran[0].stderr if ran else "no second process"
    assert set(state_module._QUALITY_COUNTERS) <= set(_columns(path))


def test_the_server_that_comes_second_on_an_old_file_still_runs_its_connections(
        tmp_path, second_opens_before_the_change):
    data = tmp_path / "data"
    data.mkdir()
    _old_database(str(data / "connections.db"))
    app = FakeApp(str(data))
    logs = []
    load_services(app, ("trailgrep.connections.service",), logs.append)
    assert second_opens_before_the_change == ["second process"]
    assert "connections" in app.services, (
        "the server started without its connections service: %r" % (logs,))


def test_a_new_file_is_made_whole_and_like_one_that_was_brought_up_to_date(
        tmp_path, monkeypatch):
    """Nothing is added to a new file after it was made, so two processes that start
    on a new data directory have nothing to add twice. An old file ends with the same
    columns, in the same order."""
    added = []

    class Noting(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.startswith("ALTER TABLE"):
                added.append(sql)
            return sqlite3.Connection.execute(self, sql, *args)

    _through(monkeypatch, Noting)
    new, old = str(tmp_path / "new.db"), str(tmp_path / "old.db")
    state_module.RuntimeState(new).close()
    assert added == []
    _old_database(old)
    state_module.RuntimeState(old).close()
    assert len(added) == len(state_module._QUALITY_COUNTERS)
    assert _table(new) == _table(old)


def test_a_column_that_cannot_be_added_still_stops_the_start(tmp_path, monkeypatch):
    """Only the column another process added is passed over. A change the database
    refuses for another reason is not."""
    class Refusing(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.startswith("ALTER TABLE connection_hours ADD COLUMN"):
                raise sqlite3.OperationalError("disk I/O error")
            return sqlite3.Connection.execute(self, sql, *args)

    _through(monkeypatch, Refusing)
    path = str(tmp_path / "connections.db")
    _old_database(path)
    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        state_module.RuntimeState(path)
