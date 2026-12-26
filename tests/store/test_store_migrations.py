"""Schema migrations: from an empty database, from an older one, and failure handling."""

import sqlite3

import pytest
from store_testlib import NOW

from trailgrep.store import MigrationError, Store, kind_names
from trailgrep.store.schema import MIGRATIONS, Migration, current_version, migrate

LATEST = MIGRATIONS[-1].version


def _tables(path):
    conn = sqlite3.connect(path)
    try:
        return {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()


def test_empty_database_is_migrated_to_the_latest_version(db_path):
    with Store(db_path, env={}, clock=lambda: NOW) as store:
        assert store.applied_migrations == [step.version for step in MIGRATIONS]
        assert store.schema_version() == LATEST
    tables = _tables(db_path)
    assert set(kind_names()) <= tables
    assert {"schema_version", "audit_outbox", "usage_counters"} <= tables
    conn = sqlite3.connect(db_path)
    rows = conn.execute("SELECT version, name, applied_at FROM schema_version "
                        "ORDER BY version").fetchall()
    conn.close()
    assert [row[0] for row in rows] == list(range(1, LATEST + 1))
    assert all(row[1] and row[2] == "2026-12-20T12:00:00.000000Z" for row in rows)


def test_reopening_applies_nothing_and_keeps_data(db_path):
    with Store(db_path, env={}) as store:
        record = store.create("saved_queries", {"name": "a", "query": "*"})
    with Store(db_path, env={}) as store:
        assert store.applied_migrations == []
        assert store.get("saved_queries", record.id).body["name"] == "a"


def test_database_uses_wal_and_a_busy_timeout(db_path):
    with Store(db_path, env={}, busy_timeout=7.0) as store:
        conn = store._conn()
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 7000


def test_older_database_is_upgraded_and_keeps_its_rows(db_path):
    # Build a database as version 1 of the code left it, with one row in it.
    conn = sqlite3.connect(db_path, isolation_level=None)
    assert migrate(conn, "2026-01-01T00:00:00.000000Z", MIGRATIONS[:1]) == [1]
    conn.execute("INSERT INTO saved_queries (id, body, version, created_at, updated_at, "
                 "created_by) VALUES ('sq_old', '{\"name\":\"old\",\"query\":\"*\"}', 3, "
                 "'2026-01-01T00:00:00.000000Z', '2026-01-02T00:00:00.000000Z', 'usr_old')")
    conn.close()
    assert "audit_outbox" not in _tables(db_path)
    with Store(db_path, env={}) as store:
        assert store.applied_migrations == list(range(2, LATEST + 1))
        old = store.get("saved_queries", "sq_old")
        assert (old.body["name"], old.version, old.created_by) == ("old", 3, "usr_old")
        # Tables added by later migrations work.
        store.create("cases", {"title": "after upgrade"})
        store.add_usage(index="main", events_ingested=1)
        assert len(store.drain_audit()) == 1


def test_a_future_migration_runs_once_and_can_change_data(db_path):
    def add_flag(conn):
        conn.execute("ALTER TABLE saved_queries ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0")

    future = list(MIGRATIONS) + [Migration(LATEST + 1, "pinned saved queries", add_flag)]
    with Store(db_path, env={}) as store:
        store.create("saved_queries", {"name": "a", "query": "*"})
    with Store(db_path, env={}, migrations=future) as store:
        assert store.applied_migrations == [LATEST + 1]
        assert store.schema_version() == LATEST + 1
        assert store._conn().execute("SELECT pinned FROM saved_queries").fetchone()[0] == 0
    with Store(db_path, env={}, migrations=future) as store:
        assert store.applied_migrations == []


def test_database_from_a_newer_build_is_refused(db_path):
    future = list(MIGRATIONS) + [Migration(LATEST + 1, "from the future", lambda conn: None)]
    Store(db_path, env={}, migrations=future).close()
    with pytest.raises(MigrationError, match="upgrade Trailgrep"):
        Store(db_path, env={})


def test_failed_migration_rolls_back_completely(db_path):
    def broken(conn):
        conn.execute("CREATE TABLE half_done (id INTEGER)")
        conn.execute("INSERT INTO no_such_table VALUES (1)")

    with Store(db_path, env={}) as store:
        store.create("saved_queries", {"name": "a", "query": "*"})
    bad = list(MIGRATIONS) + [Migration(LATEST + 1, "broken step", broken)]
    with pytest.raises(MigrationError, match=r"migration %d \(broken step\) failed" % (LATEST + 1)):
        Store(db_path, env={}, migrations=bad)
    assert "half_done" not in _tables(db_path)
    with Store(db_path, env={}) as store:  # still at the old version, still usable
        assert store.schema_version() == LATEST
        assert store.count("saved_queries") == 1


def test_migrate_is_safe_to_call_twice_on_one_connection(db_path):
    conn = sqlite3.connect(db_path, isolation_level=None)
    assert migrate(conn, "t") == [step.version for step in MIGRATIONS]
    assert migrate(conn, "t") == []
    assert current_version(conn) == LATEST
    conn.close()


def test_kind_registered_by_another_package_gets_its_table(db_path):
    from trailgrep.store import KindSpec, register
    from trailgrep.store.kinds import ALIASES, KINDS

    Store(db_path, env={}).close()
    register(KindSpec("test_widgets", "wid", "test_widget", unique="name"))
    try:
        with Store(db_path, env={}) as store:
            widget = store.create("test_widgets", {"name": "w"})
            assert store.get_by_name("test_widgets", "w").id == widget.id
    finally:
        KINDS.pop("test_widgets")
        ALIASES.pop("test_widget", None)


def test_closed_store_refuses_work(db_path):
    from trailgrep.store import StoreError
    store = Store(db_path, env={})
    store.close()
    with pytest.raises(StoreError, match="closed"):
        store.count("alerts")
