"""Schema migrations.

The database records which migrations ran in `schema_version`. Opening a store applies
every migration newer than the recorded version, each in the same transaction as its
version row, so a failure leaves the database exactly as it was. Migrations are never
edited after release; a schema change is a new migration with the next number.
"""

import re
import sqlite3
from typing import Callable, List, Optional, Sequence, Tuple

from trailgrep.core.tenancy import TENANT_ID, tenant_id

from .errors import MigrationError

_SEGMENT = re.compile(r"^[A-Za-z0-9_\-]+\Z")
_TABLE = re.compile(r"^[a-z][a-z0-9_]*\Z")


def json_path(field: str) -> str:
    """`a.b` -> `$."a"."b"`, refusing anything that is not a plain dotted name."""
    parts = field.split(".")
    for part in parts:
        if not _SEGMENT.match(part):
            raise ValueError("not a plain field path: %r" % (field,))
    return "$" + "".join('."%s"' % part for part in parts)


def body_expr(field: str) -> str:
    """The SQL expression for a body field. Indexes and filters must spell it alike."""
    return "json_extract(body, '%s')" % json_path(field)


def create_kind_table(conn: sqlite3.Connection, table: str,
                      indexed: Sequence[str] = ()) -> None:
    """Create one resource table and its indexes, if they do not exist yet."""
    if not _TABLE.match(table):
        raise MigrationError("not a valid table name: %r" % (table,))
    conn.execute(
        "CREATE TABLE IF NOT EXISTS %s ("
        " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
        " id TEXT NOT NULL UNIQUE,"
        " ukey TEXT,"
        " body TEXT NOT NULL,"
        " version INTEGER NOT NULL DEFAULT 1,"
        " created_at TEXT NOT NULL,"
        " updated_at TEXT NOT NULL,"
        " created_by TEXT)" % table)
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS %s_ukey ON %s(ukey) "
                 "WHERE ukey IS NOT NULL" % (table, table))
    for field in indexed:
        name = "%s_by_%s" % (table, re.sub(r"[^a-z0-9]+", "_", field.lower()))
        conn.execute("CREATE INDEX IF NOT EXISTS %s ON %s(%s)"
                     % (name, table, body_expr(field)))


# The resource tables as of migration 1. Frozen: later kinds arrive in later migrations.
_V1_TABLES = (
    ("sources", ()), ("storage_accounts", ()), ("indexes", ()),
    ("index_rules", ("storage_account_id",)), ("collect_rules", ()),
    ("backfills", ("index_rule_id", "status")), ("rules", ("status",)),
    ("alerts", ("status", "rule_id", "severity")), ("sinks", ()),
    ("detections", ("rule_id",)), ("deliveries", ("alert_id",)),
    ("lookup_tables", ()), ("saved_queries", ()), ("dashboards", ()), ("query_jobs", ()),
    ("api_keys", ("user_id",)), ("roles", ()), ("users", ("external_id", "sso.subject")),
    ("groups", ("external_id",)), ("sessions", ("user_id",)), ("settings", ()),
    ("git_sync_configs", ()),
)  # type: Tuple[Tuple[str, Tuple[str, ...]], ...]


def _m1_resources(conn: sqlite3.Connection) -> None:
    for table, indexed in _V1_TABLES:
        create_kind_table(conn, table, indexed)


def _m2_audit_outbox(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE audit_outbox ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT,"
        " event_id TEXT NOT NULL UNIQUE,"
        " time TEXT NOT NULL,"
        " event TEXT NOT NULL)")


def _m3_usage(conn: sqlite3.Connection) -> None:
    conn.execute(
        "CREATE TABLE usage_counters ("
        " day TEXT NOT NULL,"
        " metric TEXT NOT NULL,"
        " idx TEXT NOT NULL DEFAULT '',"
        " actor TEXT NOT NULL DEFAULT '',"
        " source TEXT NOT NULL DEFAULT '',"
        " value INTEGER NOT NULL DEFAULT 0,"
        " PRIMARY KEY (day, metric, idx, actor, source)) WITHOUT ROWID")


def _m4_sso_scim(conn: sqlite3.Connection) -> None:
    create_kind_table(conn, "sso_connections")
    create_kind_table(conn, "sso_logins")
    create_kind_table(conn, "scim_tokens")


def _m5_product(conn: sqlite3.Connection) -> None:
    for table, indexed in (
            ("connections", ()), ("rule_exceptions", ("rule_id",)), ("rule_packs", ()),
            ("cases", ("status", "owner")), ("entities", ("kind",)), ("reports", ()),
            ("playbooks", ()), ("playbook_runs", ("playbook_id", "status"))):
        create_kind_table(conn, table, indexed)


def _m6_audit_outbox_place(conn: sqlite3.Connection) -> None:
    # The order the audit log is read in: by the millisecond of the time, which is its
    # first 23 characters, and inside a millisecond by the event id. `waiting_audit` of
    # `audit.py` asks in these very expressions, so a read of the newest events that wait
    # follows the index and costs what it returns, not what the outbox holds. On a table
    # that holds a million events this step takes a few seconds, once.
    conn.execute("CREATE INDEX audit_outbox_place ON audit_outbox "
                 "(substr(time, 1, 23), event_id)")


def _m7_alert_time(conn: sqlite3.Connection) -> None:
    # Every alert has a `time`: the lists and the counts that ask for a period ask for a
    # range of it, and an alert without it is in none of their answers. The server gives
    # one to each alert it opens (`trailgrep.detect.store.alert_from_detection`). An
    # alert that an earlier build, or another program, stored without one gets it here,
    # once: its own `created_at` where the body holds that text, which is what `time`
    # would have been, and otherwise the moment its record was written, to the
    # millisecond and in the form a time is written in (`2026-12-20T10:05:00.000Z`), so
    # that it compares with the bounds of a period as every other `time` does. Nothing
    # else of the alert changes, its version and `updated_at` included: nobody changed
    # it. An alert that has a `time` is not touched. On a table of 100,000 alerts
    # without one this step took two to three seconds; with nothing to repair it reads
    # the alerts once, a tenth of a second for as many.
    time, made = body_expr("time"), body_expr("created_at")
    conn.execute(
        "UPDATE alerts SET body = json_set(body, '%s', CASE"
        " WHEN json_type(body, '%s') = 'text' AND %s != '' THEN %s"
        " ELSE substr(created_at, 1, 23) || 'Z' END)"
        " WHERE %s IS NULL OR %s = ''"
        % (json_path("time"), json_path("created_at"), made, made, time, time))


class Migration:
    def __init__(self, version: int, name: str, apply: Callable[[sqlite3.Connection], None]):
        self.version = version
        self.name = name
        self.apply = apply


MIGRATIONS = [
    Migration(1, "resource tables", _m1_resources),
    Migration(2, "audit outbox", _m2_audit_outbox),
    Migration(3, "usage counters", _m3_usage),
    Migration(4, "single sign-on and SCIM tables", _m4_sso_scim),
    Migration(5, "connections, cases, entities, exceptions, reports, playbooks", _m5_product),
    Migration(6, "order of the audit outbox", _m6_audit_outbox_place),
    Migration(7, "time of every alert", _m7_alert_time),
]  # type: List[Migration]


def current_version(conn: sqlite3.Connection) -> int:
    """The newest applied migration, or 0 for a database with no schema yet."""
    row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' "
                       "AND name='schema_version'").fetchone()
    if row is None:
        return 0
    return conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()[0]


def database_tenant(conn: sqlite3.Connection) -> Optional[str]:
    """Read the installation binding, including from an offline backup."""
    table = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                         "AND name='tenant_binding'").fetchone()
    if not table:
        return None
    rows = conn.execute("SELECT tenant FROM tenant_binding LIMIT 2").fetchall()
    if len(rows) != 1:
        raise MigrationError("The database has an invalid tenant binding.")
    try:
        return tenant_id({TENANT_ID: rows[0][0]})
    except ValueError as err:
        raise MigrationError("The database has an invalid tenant binding.") from err


def _bind_tenant(conn: sqlite3.Connection, tenant: Optional[str]) -> None:
    """Run under the migration write lock before creating or changing any resources."""
    owner = database_tenant(conn)
    if owner == tenant:
        return
    if owner is not None:
        raise MigrationError("This database belongs to a different tenant. "
                             "Check TRAILGREP_TENANT_ID and the data directory.")
    if conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
        raise MigrationError("Cannot assign an existing standalone database to a tenant. "
                             "Use a new data directory.")
    tenant_id({TENANT_ID: tenant})
    conn.execute("CREATE TABLE tenant_binding (singleton INTEGER PRIMARY KEY "
                 "CHECK (singleton = 1), tenant TEXT NOT NULL)")
    conn.execute("INSERT INTO tenant_binding VALUES (1, ?)", (tenant,))


def migrate(conn: sqlite3.Connection, now_text: str,
            migrations: Optional[Sequence[Migration]] = None,
            tenant: Optional[str] = None) -> List[int]:
    """Bring the database to the newest version. Returns the versions applied now.

    Takes the write lock first, so two processes starting together do not both migrate.
    """
    steps = sorted(migrations if migrations is not None else MIGRATIONS,
                   key=lambda step: step.version)
    latest = steps[-1].version if steps else 0
    applied = []  # type: List[int]
    conn.execute("BEGIN IMMEDIATE")
    try:
        _bind_tenant(conn, tenant)
        conn.execute("CREATE TABLE IF NOT EXISTS schema_version ("
                     " version INTEGER PRIMARY KEY,"
                     " name TEXT NOT NULL,"
                     " applied_at TEXT NOT NULL)")
        current = current_version(conn)
        if current > latest:
            raise MigrationError(
                "database schema is version %d but this build of Trailgrep only knows "
                "version %d; upgrade Trailgrep instead of opening this database with an "
                "older build" % (current, latest))
        for step in steps:
            if step.version <= current:
                continue
            try:
                step.apply(conn)
            except MigrationError:
                raise
            except Exception as err:
                raise MigrationError("migration %d (%s) failed: %s"
                                     % (step.version, step.name, err))
            conn.execute("INSERT INTO schema_version (version, name, applied_at) "
                         "VALUES (?, ?, ?)", (step.version, step.name, now_text))
            applied.append(step.version)
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return applied
