"""An alert that was stored without a `time` gets one when the database is next opened.

The lists and the counts of alerts that take a period (`GET /v1/alerts?start=&end=`,
`trailgrep alerts list`, the figures beside a rule) ask the database for a range of the
alert's `time`. An alert whose record has no `time` is in none of their answers, and
nothing in the answer says that one was left out. The server gives a `time` to every
alert it opens; a record that an earlier build or another program wrote without one is
repaired by a step of the schema, once: `time` becomes the alert's own `created_at`,
or, where the body has none, the moment the record was written.
"""

import json
import sqlite3

import pytest

from trailgrep.store import MigrationError, Store
from trailgrep.store.schema import MIGRATIONS, migrate

NAME = "time of every alert"
CHANGED = "2026-12-25T00:00:00.000000Z"


def step():
    """The step that gives every alert a time, whatever its number is."""
    found = [each for each in MIGRATIONS if each.name == NAME]
    assert len(found) == 1
    return found[0]


def old_database(path, alerts):
    """A database as the build before the step left it. `alerts` are the records as they
    were written then: `(id, body, created_at)`, the body as a dict or as its text."""
    before = [each for each in MIGRATIONS if each.version < step().version]
    conn = sqlite3.connect(path, isolation_level=None)
    assert migrate(conn, "2026-01-01T00:00:00.000000Z", before) == [
        each.version for each in before]
    conn.execute("BEGIN")
    for record_id, body, created in alerts:
        text = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
        conn.execute("INSERT INTO alerts (id, body, version, created_at, updated_at, "
                     "created_by) VALUES (?, ?, 3, ?, ?, 'system')",
                     (record_id, text, created, CHANGED))
    conn.execute("COMMIT")
    conn.close()


def rows(path, table="alerts"):
    conn = sqlite3.connect(path)
    try:
        return {row[0]: row[1:] for row in conn.execute(
            "SELECT id, body, version, created_at, updated_at FROM %s ORDER BY seq" % table)}
    finally:
        conn.close()


OLD = [
    ("alr_kept", {"rule_id": "r", "title": "kept", "time": "2026-12-19T08:00:00.000Z",
                  "created_at": "2026-12-01T00:00:00.000Z"}, "2026-12-19T08:00:01.250000Z"),
    ("alr_body", {"rule_id": "r", "title": "body", "created_at": "2026-12-20T10:05:00.000Z"},
     "2026-12-20T10:05:02.123456Z"),
    ("alr_record", {"rule_id": "r", "title": "record"}, "2026-12-20T11:00:00.000000Z"),
    ("alr_null", {"rule_id": "r", "title": "null", "time": None, "created_at": None},
     "2026-12-20T12:30:15.987654Z"),
    ("alr_empty", {"rule_id": "r", "title": "empty", "time": "", "created_at": ""},
     "2026-12-20T13:00:00.000999Z"),
    ("alr_number", {"rule_id": "r", "title": "number", "created_at": 1797760800},
     "2026-12-20T14:00:00.500000Z"),
    ("alr_both", {"rule_id": "r", "title": "both", "time": None,
                  "created_at": "2026-12-18T09:00:00.000Z"}, "2026-12-20T15:00:00.000000Z"),
]
#: The `time` each of them has after the repair.
TIMES = {
    "alr_kept": "2026-12-19T08:00:00.000Z",        # its own, as before
    "alr_body": "2026-12-20T10:05:00.000Z",        # the `created_at` of its body
    "alr_record": "2026-12-20T11:00:00.000Z",      # when its record was written
    "alr_null": "2026-12-20T12:30:15.987Z",
    "alr_empty": "2026-12-20T13:00:00.000Z",
    "alr_number": "2026-12-20T14:00:00.500Z",      # a number is no time as text
    "alr_both": "2026-12-18T09:00:00.000Z",
}


def test_an_alert_stored_without_a_time_has_one_after_the_next_start(db_path, env, clock):
    old_database(db_path, OLD)
    before = rows(db_path)
    with Store(db_path, env=env, clock=clock) as store:
        assert store.applied_migrations == [each.version for each in MIGRATIONS
                                            if each.version >= step().version]
        got = {record.id: record.body.get("time") for record in store.list_all("alerts")}
        assert got == TIMES, "an alert of %d has no time, or not the one it was created at" % (
            sum(1 for record_id in TIMES if not got.get(record_id)))
        assert store.count("alerts", {"time": None}) == 0
    after = rows(db_path)
    assert after["alr_kept"] == before["alr_kept"], "an alert that had a time is as it was"
    for record_id, (body, version, created, updated) in after.items():
        was = json.loads(before[record_id][0])
        assert json.loads(body) == dict(was, time=TIMES[record_id]), record_id
        # Nobody changed the alert: its version and its dates are the ones it had.
        assert (version, created, updated) == before[record_id][1:], record_id


def test_a_period_finds_the_alert_by_the_time_it_was_given(db_path, env, clock):
    """The time is written as every other `time` is, to the millisecond, so an alert
    stands at its own moment between the bounds of a period: the first bound holds it
    and the last one does not."""
    old_database(db_path, OLD)
    with Store(db_path, env=env, clock=clock) as store:
        def found(start, end):
            return sorted(record.id for record in store.list(
                "alerts", {"time": {"gte": start, "lt": end}}).items)

        assert found("2026-12-20T11:00:00.000Z", "2026-12-20T11:00:00.001Z") == ["alr_record"]
        assert found("2026-12-20T10:59:59.000Z", "2026-12-20T11:00:00.000Z") == []
        assert found("2026-12-20T00:00:00.000Z", "2026-12-21T00:00:00.000Z") == [
            "alr_body", "alr_empty", "alr_null", "alr_number", "alr_record"]
        assert found("2026-12-18T00:00:00.000Z", "2026-12-19T00:00:00.000Z") == ["alr_both"]
        assert store.count("alerts", {"time": {"gte": "2026-12-18T00:00:00.000Z"}}) == 7


def test_everything_else_in_the_alert_is_kept_as_it_was(db_path, env, clock):
    odd = {"rule_id": "r", "title": "Schl\u00fcssel \u2603 \"quoted\" \\ back\nline",
           "group": {"ecs.user.name": "al\u00efce", "n": 18446744073709551615, "f": 0.1,
                     "e": 1e-7, "none": None, "yes": True},
           "samples": [{"_time": "2026-12-20T09:00:00Z", "message": "x" * 300, "list": [1, [2]]}],
           "tags": [], "notes": [{"text": "a 'note'", "time": "2026-12-20T09:01:00.000Z"}]}
    spaced = json.dumps(odd, indent=2, ensure_ascii=True)       # not as the store writes
    old_database(db_path, [("alr_odd", odd, "2026-12-20T09:00:00.000000Z"),
                           ("alr_spaced", spaced, "2026-12-20T09:00:01.000000Z")])
    with Store(db_path, env=env, clock=clock) as store:
        for record_id, time in (("alr_odd", "2026-12-20T09:00:00.000Z"),
                                ("alr_spaced", "2026-12-20T09:00:01.000Z")):
            assert store.get("alerts", record_id).body == dict(odd, time=time)
        # The time inside a note is the note's: only the alert's own was given.
        assert store.get("alerts", "alr_odd").body["notes"][0]["time"] == \
            "2026-12-20T09:01:00.000Z"
        assert store._conn().execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_other_records_and_a_second_start_are_left_alone(db_path, env, clock):
    old_database(db_path, OLD)
    conn = sqlite3.connect(db_path, isolation_level=None)
    for table in ("detections", "cases"):
        conn.execute("INSERT INTO %s (id, body, version, created_at, updated_at) "
                     "VALUES ('one', '{\"title\":\"no time here\"}', 1, ?, ?)" % table,
                     (CHANGED, CHANGED))
    conn.close()
    others = {table: rows(db_path, table) for table in ("detections", "cases")}
    Store(db_path, env=env, clock=clock).close()
    first = rows(db_path)
    assert {table: rows(db_path, table) for table in others} == others
    with Store(db_path, env=env, clock=clock) as store:
        assert store.applied_migrations == [], "the repair runs once"
        assert store.schema_version() == MIGRATIONS[-1].version
    assert rows(db_path) == first


def test_many_alerts_are_repaired_in_the_one_step(db_path, env, clock):
    count = 3000
    old_database(db_path, [
        ("alr_%05d" % number, {"rule_id": "r%d" % (number % 7), "title": "a%d" % number},
         "2026-12-%02dT10:00:00.%06dZ" % (number % 28 + 1, number)) for number in range(count)])
    with Store(db_path, env=env, clock=clock) as store:
        assert store.count("alerts") == count
        assert store.count("alerts", {"time": None}) == 0
        assert store.count("alerts", {"time": {"gte": "2026-12-05T00:00:00.000Z",
                                               "lt": "2026-12-06T00:00:00.000Z"}}) == \
            len([number for number in range(count) if number % 28 + 1 == 5])
        last = store.get("alerts", "alr_%05d" % (count - 1))
        assert last.body["time"] == last.created_at[:23] + "Z"


def test_a_new_database_has_the_step_and_nothing_to_repair(store, db_path):
    assert step().version in store.applied_migrations
    assert store.schema_version() == MIGRATIONS[-1].version
    assert rows(db_path) == {}


def test_a_failure_of_the_step_leaves_the_database_as_it_was(db_path, env, clock):
    """As for every step: the repair and its version row are one transaction."""
    old_database(db_path, OLD)
    before = rows(db_path)
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.execute("CREATE TRIGGER stop BEFORE UPDATE ON alerts WHEN OLD.id = 'alr_null' "
                 "BEGIN SELECT RAISE(ABORT, 'no'); END")
    conn.close()
    with pytest.raises(MigrationError):
        Store(db_path, env=env, clock=clock)
    assert rows(db_path) == before
    conn = sqlite3.connect(db_path, isolation_level=None)
    assert conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] == \
        step().version - 1
    conn.execute("DROP TRIGGER stop")
    conn.close()
    with Store(db_path, env=env, clock=clock) as store:
        assert store.count("alerts", {"time": None}) == 0


def test_the_build_before_the_step_does_not_open_a_repaired_database(db_path, env, clock):
    Store(db_path, env=env, clock=clock).close()
    before = [each for each in MIGRATIONS if each.version < step().version]
    with pytest.raises(MigrationError, match="upgrade Trailgrep"):
        Store(db_path, env=env, clock=clock, migrations=before)
