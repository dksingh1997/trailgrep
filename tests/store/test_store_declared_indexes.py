"""An index a kind declares is there for every database, also for one whose table was
made before the index was declared, and the time of an alert is one of them.

A list or a count of alerts by time (`GET /v1/alerts?start=`, the per-rule counts of the
last days, the suggestions of a case) asks the database for a range of `time`. Without
an index each of them reads every alert in the table.
"""

import sqlite3
import threading

from trailgrep.store import Store
from trailgrep.store.schema import body_expr

TIME_INDEX = "alerts_by_time"


def _indexes(db_path, table="alerts"):
    conn = sqlite3.connect(db_path)
    try:
        return {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=?", (table,))}
    finally:
        conn.close()


def _plan(db_path, sql, params):
    conn = sqlite3.connect(db_path)
    try:
        return " ".join(row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + sql, params))
    finally:
        conn.close()


def _as_written_before(db_path):
    """The database as an earlier build left it: the table of alerts without the index."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DROP INDEX IF EXISTS %s" % TIME_INDEX)
        conn.commit()
    finally:
        conn.close()
    assert TIME_INDEX not in _indexes(db_path)


def _fill(store, count=30):
    with store.transaction():
        for number in range(count):
            store.create("alerts", {"rule_id": "r%d" % (number % 3), "status": "open",
                                    "time": "2026-12-%02dT10:00:00.000Z" % (number % 28 + 1)})


def test_a_new_database_has_the_index_of_the_alert_time(store, db_path):
    assert TIME_INDEX in _indexes(db_path)
    _fill(store)
    time = body_expr("time")
    plan = _plan(db_path, "SELECT COUNT(*) FROM alerts WHERE %s >= ? AND %s < ?" % (time, time),
                 ("2026-12-10", "2026-12-12"))
    assert TIME_INDEX in plan, plan
    assert store.count("alerts", {"time": {"gte": "2026-12-10", "lt": "2026-12-12"}}) == 2


def test_a_database_written_before_the_index_was_declared_gets_it_at_its_next_start(
        db_path, env, clock):
    first = Store(db_path, env=env, clock=clock)
    _fill(first)
    first.close()
    _as_written_before(db_path)
    again = Store(db_path, env=env, clock=clock)
    try:
        assert TIME_INDEX in _indexes(db_path)
        assert again.count("alerts") == 30, "nothing else changed"
        assert again.count("alerts", {"time": {"gte": "2026-12-27"}}) == 2
        assert again.applied_migrations == [], "it is no step of the schema"
    finally:
        again.close()
    # The index a kind declared all along is made the same way when it is missing.
    conn = sqlite3.connect(db_path)
    conn.execute("DROP INDEX alerts_by_status")
    conn.commit()
    conn.close()
    Store(db_path, env=env, clock=clock).close()
    assert {"alerts_by_status", TIME_INDEX} <= _indexes(db_path)


def test_two_processes_that_start_together_on_an_old_database_make_the_index_once(
        db_path, env, clock):
    first = Store(db_path, env=env, clock=clock)
    _fill(first)
    first.close()
    _as_written_before(db_path)
    together = threading.Barrier(4)
    opened, failed = [], []

    def start():
        together.wait()
        try:
            opened.append(Store(db_path, env=env, clock=clock))
        except Exception as err:  # noqa: BLE001
            failed.append(err)

    threads = [threading.Thread(target=start) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    try:
        assert failed == [] and len(opened) == 4
        assert sorted(name for name in _indexes(db_path) if name == TIME_INDEX) == [TIME_INDEX]
        assert all(store.count("alerts", {"time": {"gte": "2026-12-27"}}) == 2
                   for store in opened)
    finally:
        for store in opened:
            store.close()


def test_opening_a_database_that_has_every_index_writes_nothing(db_path, env, clock):
    Store(db_path, env=env, clock=clock).close()
    conn = sqlite3.connect(db_path)
    before = conn.execute("PRAGMA schema_version").fetchone()[0]
    conn.close()
    Store(db_path, env=env, clock=clock).close()
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA schema_version").fetchone()[0] == before
    finally:
        conn.close()
