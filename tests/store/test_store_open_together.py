"""Processes that start together on a new data directory all open the same new database,
and each asks for WAL mode. SQLite answers whoever does not come first with "database is
locked" at once, without the wait every other statement gets. The store asks again
instead of failing to start.

The answer "locked" is given here by the connection itself, as often as the test says,
so nothing depends on two openers meeting at the right moment."""

import sqlite3

import pytest

from trailgrep.store import Store


def answer_first(monkeypatch, times, message="database is locked"):
    """Make the first `times` requests for WAL mode fail with `message`, as they do
    while another process is making the same change. Returns the list of requests."""
    asked = []
    real = sqlite3.connect

    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql.startswith("PRAGMA journal_mode ="):
                asked.append(sql)
                if len(asked) <= times:
                    raise sqlite3.OperationalError(message)
            return super().execute(sql, *args)

    monkeypatch.setattr(sqlite3, "connect",
                        lambda *args, **kwargs: real(*args, factory=Connection, **kwargs))
    return asked


def test_a_store_opens_while_another_process_puts_the_new_database_in_wal_mode(
        tmp_path, monkeypatch):
    asked = answer_first(monkeypatch, 3)
    with Store(str(tmp_path / "data" / "trailgrep.db")) as store:
        assert len(asked) == 4                   # three times "locked", then the answer
        assert store._conn().execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert store.create("roles", {"name": "night-shift", "permissions": []}).id \
            == "night-shift"


def test_it_gives_up_when_the_busy_timeout_is_over(tmp_path, monkeypatch):
    asked = answer_first(monkeypatch, 10 ** 6)
    with pytest.raises(sqlite3.OperationalError) as caught:
        Store(str(tmp_path / "trailgrep.db"), busy_timeout=0)
    assert "locked" in str(caught.value) and len(asked) == 1


def test_any_other_error_is_not_asked_again(tmp_path, monkeypatch):
    asked = answer_first(monkeypatch, 10 ** 6, "disk I/O error")
    with pytest.raises(sqlite3.OperationalError) as caught:
        Store(str(tmp_path / "trailgrep.db"))
    assert "disk I/O error" in str(caught.value) and len(asked) == 1
