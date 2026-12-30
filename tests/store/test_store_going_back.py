"""Going back a release: the build before does not open a database this one worked on.

The page on upgrading promises it: "An older build does not open a database that a newer
build has migrated", and tells an operator who goes back to restore the backup when
`store.schema_version` went up. What decides is the schema version: a build refuses a
database whose version it does not know.

This release keeps things in the metadata database that the build before knows nothing
of, in tables and columns that are made when they are first used and not by a numbered
migration: the events a stopping server could not write to a built-in index, the
requests to an index that are written down before the engine publishes them, the alerts
that wait to be sent with who holds each. With the schema version left at 5, the build
before opened such a database, ran as "the server that runs next" and wrote none of what
had been kept for that server, with no error and nothing in its log.

Version 6 came with this release, and a store applies every numbered migration when it
is opened, before anything else can use its database. So whatever this build makes at
first use is made in a database the build before refuses. These tests hold that for
each thing this release added, and keep count of what is made at first use, so that the
next such thing is not added without a thought for the build before it.

The build before is stood in for by a store that is opened with the migrations that
build knew: the refusal is made by `schema.migrate` from the version row alone, as it
is in a real older build.
"""

import os
import re
import sqlite3

import pytest

import trailgrep
from trailgrep.detect import held
from trailgrep.store import MigrationError, Store
from trailgrep.store.outbox import Outbox
from trailgrep.store.schema import MIGRATIONS
from trailgrep.sysindex import journal as sent

#: The schema version the build before this release knows.
BEFORE = 5
KNOWN_BEFORE = [step for step in MIGRATIONS if step.version <= BEFORE]
NOW = 1797768000.0
REFUSAL = ("database schema is version %d but this build of Trailgrep only knows version "
           "%d; upgrade Trailgrep instead of opening this database with an older build")
DETECTION = {"detection": {"detection_id": "det_probe_1", "rule_id": "probe.rule"}}


def left_by_the_build_before(path):
    """A database as the build before leaves it: its migrations, and its outbox in the
    first form (no `started` column) with one message that waits."""
    Store(path, env={}, migrations=KNOWN_BEFORE).close()
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE server_outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, "
                     "topic TEXT NOT NULL, body TEXT NOT NULL, at REAL NOT NULL)")
        conn.execute("CREATE INDEX server_outbox_topic ON server_outbox (topic, seq)")
        conn.execute("INSERT INTO server_outbox (topic, body, at) VALUES "
                     "('case_event', '{\"event\": \"case.created\"}', ?)", (NOW,))
        conn.commit()
    finally:
        conn.close()


def number(path, sql, *values):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql, values).fetchone()[0]
    finally:
        conn.close()


def keeps_events_at_a_stop(store):
    Outbox(store).add("sysindex.kept.usage", {"events": [{"metric": "bytes_ingested"}]})
    return "SELECT COUNT(*) FROM server_outbox WHERE topic = 'sysindex.kept.usage'", 1


def begins_the_work_on_a_message(store):
    outbox = Outbox(store)
    assert outbox.begin(outbox.take("case_event")[0]["seq"], NOW) is True
    return "SELECT COUNT(*) FROM server_outbox WHERE started IS NOT NULL", 1


def counts_dropped_messages(store):
    # The count of what a full topic dropped has a table of its own from the first
    # message this build adds.
    Outbox(store).add("probe_event", {"event": "probe.made"})
    return "SELECT COUNT(*) FROM sqlite_master WHERE name = 'server_outbox_removed'", 1


def writes_a_request_down(store):
    sent.Journal(store).claim("audit", ["aud_probe_1", "aud_probe_2"], {"request": "r1"})
    return "SELECT COUNT(*) FROM server_outbox WHERE topic = 'sysindex.sent.audit'", 1


def holds_alerts_of_every_kind(store):
    journal = held.Journal(store, clock=lambda: NOW)
    for kind in held.KINDS:
        journal.hold(kind, "" if kind == held.QUEUED else "snk_probe", NOW, DETECTION)
    return "SELECT COUNT(DISTINCT kind) FROM detect_held", len(held.KINDS)


def claims_the_alerts_that_wait(store):
    journal = held.Journal(store, clock=lambda: NOW)
    journal.hold(held.QUEUED, "", NOW, DETECTION)
    mine = journal.claimant()
    assert journal.claim(mine)
    return ("SELECT COUNT(DISTINCT detect_claimants.owner) FROM detect_held JOIN "
            "detect_claimants ON detect_held.owner = detect_claimants.owner"), 1


def indexes_alerts_by_their_time(store):
    return "SELECT COUNT(*) FROM sqlite_master WHERE name = 'alerts_by_time'", 1


def orders_the_audit_outbox(store):
    return "SELECT COUNT(*) FROM sqlite_master WHERE name = 'audit_outbox_place'", 1


ADDED = (keeps_events_at_a_stop, begins_the_work_on_a_message, counts_dropped_messages,
         writes_a_request_down, holds_alerts_of_every_kind, claims_the_alerts_that_wait,
         indexes_alerts_by_their_time, orders_the_audit_outbox)


@pytest.mark.parametrize("this_build", ADDED, ids=lambda made: made.__name__)
def test_the_build_before_does_not_open_a_database_that_holds_what_this_one_added(
        db_path, this_build):
    left_by_the_build_before(db_path)
    # The build before opens what it left, as often as it likes.
    with Store(db_path, env={}, migrations=KNOWN_BEFORE) as store:
        assert store.schema_version() == BEFORE
    with Store(db_path, env={}) as store:
        sql, expected = this_build(store)
    # What this build added is in the database now ...
    assert number(db_path, sql) == expected
    # ... and the build before is told so, not left to run beside it.
    with pytest.raises(MigrationError) as refused:
        Store(db_path, env={}, migrations=KNOWN_BEFORE)
    assert str(refused.value) == REFUSAL % (MIGRATIONS[-1].version, BEFORE)
    # Nothing is lost by the refusal: this build finds what it kept.
    with Store(db_path, env={}) as store:
        assert store.applied_migrations == []
    assert number(db_path, sql) == expected


def test_what_is_made_at_first_use_is_made_at_the_newest_schema_version(db_path):
    # A store has applied every numbered migration before anything can use it, so the
    # things below are never in a database with a version the build before knows.
    left_by_the_build_before(db_path)
    with Store(db_path, env={}) as store:
        assert store.schema_version() == MIGRATIONS[-1].version > BEFORE
        for this_build in ADDED:
            this_build(store)
    assert number(db_path, "SELECT MIN(version) FROM (SELECT MAX(version) AS version "
                           "FROM schema_version)") == MIGRATIONS[-1].version


# ------------------------------------------------- what is made outside the migrations

#: The tables and indexes of the metadata database that are made when they are first
#: used, by the module that makes them. A numbered migration made none of them.
FIRST_USE = {
    "store/outbox.py": {"server_outbox", "server_outbox_topic", "server_outbox_removed"},
    "store/lease.py": {"server_lease", "server_job_runs", "server_processes"},
    "detect/held.py": {"detect_held", "detect_claimants", "detect_held_sink",
                       "detect_held_batch", "detect_held_owner", "detect_held_alert"},
    # What the usage record is owed: parts that may be stored and are not counted yet.
    "connections/metering.py": {"usage_owed"},
    # What a restore did with access (`restore_access`; its name is put in when the
    # statement runs). `trailgrep restore` writes it into the store it puts back, after
    # that store was brought to the newest schema version.
    "server/restoreaccess.py": {"%s"},
}
#: Their columns where this release made or changed them.
COLUMNS = {
    "server_outbox": ["seq", "topic", "body", "at", "started"],
    "server_outbox_removed": ["topic", "removed"],
    "detect_held": ["seq", "kind", "sink_id", "opened_at", "batch", "body", "at", "owner",
                    "claims", "ident"],
    "detect_claimants": ["owner", "place", "pid", "seen"],
}
#: The modules that keep a database file of their own. Those files carry no schema
#: version, which the page on upgrading says: nothing here is promised for them.
OWN_FILE = {"connections/state.py", "detect/state.py", "ingest/state.py", "reports/runs.py",
            "streams/state.py"}
#: The numbered migrations and the tables of the resource kinds.
MIGRATED = "store/schema.py"
_STATEMENT = re.compile(r"\b(?:CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX)(?:\s+IF\s+NOT\s+EXISTS)?"
                        r"|ALTER\s+TABLE)\s+([A-Za-z_][A-Za-z0-9_]*|%s)")
WHAT_TO_DO = (
    "The schema statements outside the numbered migrations are not the ones this test "
    "knows. A build opens a database as long as it knows its schema version, so a "
    "release that keeps something new in the metadata database (a table, a column, or "
    "rows an older build would leave unhandled) also adds a numbered migration to "
    "store/schema.py: the build before then refuses the database, as "
    "docs/site/operations/upgrading.md promises. After that, name what is new here.")


def schema_statements():
    """`{module: names}` of every table and index a statement in the code makes or
    changes; `%s` stands for a name that is put in when the statement runs."""
    root = os.path.dirname(os.path.abspath(trailgrep.__file__))
    found = {}
    for folder, _, names in os.walk(root):
        for name in names:
            if not name.endswith(".py"):
                continue
            path = os.path.join(folder, name)
            with open(path, encoding="utf-8") as handle:
                made = set(_STATEMENT.findall(handle.read()))
            if made:
                found[os.path.relpath(path, root).replace(os.sep, "/")] = made
    return found


def test_every_schema_statement_outside_the_migrations_is_one_this_test_knows():
    found = schema_statements()
    assert MIGRATED in found
    outside = {module: made for module, made in found.items() if module != MIGRATED}
    assert sorted(outside) == sorted(set(FIRST_USE) | OWN_FILE), WHAT_TO_DO
    for module, made in FIRST_USE.items():
        assert outside[module] == made, "%s: %s" % (module, WHAT_TO_DO)


def test_the_tables_made_at_first_use_have_the_columns_this_test_knows(db_path):
    with Store(db_path, env={}) as store:
        for this_build in ADDED:
            if this_build is not begins_the_work_on_a_message:
                this_build(store)
    conn = sqlite3.connect(db_path)
    try:
        columns = {table: [row[1] for row in conn.execute("PRAGMA table_info(%s)" % table)]
                   for table in COLUMNS}
    finally:
        conn.close()
    assert columns == COLUMNS, WHAT_TO_DO
