"""Which objects have been ingested. This record is what makes re-runs idempotent.

One row per `(rule id, object key, etag)`. A changed object has a new etag, so it is a
new row and is ingested again.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.sqlitefile import wal_mode

try:  # typing.Protocol exists from Python 3.8
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

DONE = "done"        # read to the end and delivered; never read again
PARTIAL = "partial"  # the engine stopped accepting events part-way; resumed next run
FAILED = "failed"    # the object could not be read to its end; retried a few times

# The default table of SqliteFileState.
TABLE = "ingest_files"
_TABLE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_COLUMNS = ("rule_id", "key", "etag", "status", "events", "raw_bytes", "bad_records",
            "rejected", "error", "attempts", "updated_at", "pending")


@dataclass
class FileRecord:
    """The ingest outcome of one object under one rule.

    events: how many of the object's events the engine has been sent so far. A retry
        skips that many, so nothing is sent twice.
    attempts: how many times reading the object has failed.
    """

    rule_id: str
    key: str
    etag: str
    status: str
    events: int = 0
    raw_bytes: int = 0
    bad_records: int = 0
    rejected: int = 0
    error: Optional[str] = None
    attempts: int = 0
    updated_at: float = 0.0
    #: An outstanding engine receipt, the offset to use on confirmation and the
    #: number of additional rejections in that prefix. Never contains event data.
    pending: Optional[Dict[str, Any]] = None


class FileState(Protocol):
    """Storage for FileRecord rows."""

    def get(self, rule_id: str, key: str, etag: str) -> Optional[FileRecord]:
        """Return the record of an object, or None when it has not been seen."""

    def put(self, record: FileRecord) -> None:
        """Insert the record, replacing any earlier one with the same rule, key and etag."""


class MemoryFileState(object):
    """FileState kept in a dict. Lost when the process ends."""

    def __init__(self) -> None:
        self._rows: Dict[Tuple[str, str, str], FileRecord] = {}
        self._lock = threading.Lock()

    def get(self, rule_id: str, key: str, etag: str) -> Optional[FileRecord]:
        """Return the record of an object, or None when it has not been seen."""
        return self._rows.get((rule_id, key, etag))

    def put(self, record: FileRecord) -> None:
        """Insert the record, replacing any earlier one with the same rule, key and etag."""
        if not record.updated_at:
            record.updated_at = time.time()
        with self._lock:
            self._rows[(record.rule_id, record.key, record.etag)] = record

    def __len__(self) -> int:
        return len(self._rows)

    def checkpoint(self, records: List[FileRecord]) -> None:
        for record in records:
            MemoryFileState.put(self, record)


class SqliteFileState(object):
    """FileState in a SQLite file, safe to use from several threads.

    path: the database file, for example `<data_dir>/trailgrep.db`, or `:memory:`.
    table: the table to use; it is created when missing.
    """

    def __init__(self, path: str, table: str = TABLE):
        if not _TABLE_NAME.match(table):
            raise ValueError("invalid table name %r" % (table,))
        self._table = table
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, timeout=30.0, isolation_level=None,
                                   check_same_thread=False)
        wal_mode(self._db)
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS %s ("
            "rule_id TEXT NOT NULL, key TEXT NOT NULL, etag TEXT NOT NULL, "
            "status TEXT NOT NULL, events INTEGER NOT NULL DEFAULT 0, "
            "raw_bytes INTEGER NOT NULL DEFAULT 0, bad_records INTEGER NOT NULL DEFAULT 0, "
            "rejected INTEGER NOT NULL DEFAULT 0, error TEXT, "
            "attempts INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL DEFAULT 0, "
            "pending TEXT, "
            "PRIMARY KEY (rule_id, key, etag))" % (table,))
        # Only installations predating pending receipts need a schema change.
        # Another collector may be opening and upgrading the same database.
        def has_pending() -> bool:
            return any(row[1] == "pending" for row in self._db.execute(
                "PRAGMA table_info(%s)" % table))

        if not has_pending():
            try:
                self._db.execute("ALTER TABLE %s ADD COLUMN pending TEXT" % table)
            except sqlite3.OperationalError:
                if not has_pending():
                    raise
        self._select = "SELECT %s FROM %s WHERE rule_id = ? AND key = ? AND etag = ?" % (
            ", ".join(_COLUMNS), table)
        self._insert = "INSERT OR REPLACE INTO %s (%s) VALUES (%s)" % (
            table, ", ".join(_COLUMNS), ", ".join("?" * len(_COLUMNS)))

    def get(self, rule_id: str, key: str, etag: str) -> Optional[FileRecord]:
        """Return the record of an object, or None when it has not been seen."""
        with self._lock:
            row = self._db.execute(self._select, (rule_id, key, etag)).fetchone()
        if row is None:
            return None
        return FileRecord(*row[:-1], pending=json.loads(row[-1]) if row[-1] is not None else None)

    @staticmethod
    def _values(record: FileRecord) -> Tuple[Any, ...]:
        if not record.updated_at:
            record.updated_at = time.time()
        pending = json.dumps(record.pending, separators=(",", ":")) if record.pending else None
        return tuple(getattr(record, name) for name in _COLUMNS[:-1]) + (pending,)

    def put(self, record: FileRecord) -> None:
        """Insert the record, replacing any earlier one with the same rule, key and etag."""
        values = self._values(record)
        with self._lock:
            self._db.execute(self._insert, values)

    def checkpoint(self, records: List[FileRecord]) -> None:
        """Persist the outstanding request for all its objects in one transaction."""
        values = [self._values(record) for record in records]
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            with self._db:
                self._db.executemany(self._insert, values)

    def close(self) -> None:
        """Close the database."""
        with self._lock:
            self._db.close()
