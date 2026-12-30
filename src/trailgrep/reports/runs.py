"""The run log: the last runs of every report, with their status and their output.

    log = RunLog("/var/lib/trailgrep/reports.db", keep=20)
    log.claim(run, files)                  # a scheduled run: False when its due time is taken
    log.add(run, files)                    # run: a dict with id, report_id, started_at
    log.list("rep_...")                    # newest first
    log.files("rrun_...")                  # [{"name", "content_type", "data"}]

The metadata store has no kind for report runs, so they live in their own SQLite file
next to it (`<data_dir>/reports.db`), or in memory when the app has no data folder.
Only the newest `keep` runs of a report are kept; older ones go with their output.

A scheduled run takes its due time with `claim`, in the transaction that records the
run, and a due time that is taken is not given out again: a second process that reads
the same file gets False and makes no run of its own. A run that is to be sent is
claimed before the send, as a run whose outcome is not recorded yet, and `add` writes
what happened over it. So a report that went out is never sent again for the same due
time: not when the record cannot be completed, and not when the process ends in between.
"""

import json
import sqlite3
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence

__all__ = ["RunLog", "DEFAULT_KEEP"]

DEFAULT_KEEP = 20
_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    report_id TEXT NOT NULL,
    slot REAL,
    body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_by_report ON runs (report_id, seq);
CREATE TABLE IF NOT EXISTS files (
    run_id TEXT NOT NULL,
    position INTEGER NOT NULL,
    name TEXT NOT NULL,
    content_type TEXT NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (run_id, position)
);
CREATE TABLE IF NOT EXISTS slots (
    report_id TEXT PRIMARY KEY,
    slot REAL NOT NULL
);
"""


class RunLog(object):
    """Report runs in one SQLite file. Safe to call from several threads."""

    def __init__(self, path: Optional[str] = None, keep: int = DEFAULT_KEEP):
        self.path = path or ":memory:"
        self.keep = max(1, int(keep))
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False,
                                     isolation_level=None)
        with self._lock:
            self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- writing --------------------------------------------------------------------------

    def _rollback(self) -> None:
        """End a transaction that failed. SQLite has ended it already after some
        failures (a full disk): asking again would raise, and hide the reason."""
        if self._conn.in_transaction:
            self._conn.execute("ROLLBACK")

    def claim(self, run: Mapping[str, Any], files: Sequence[Mapping[str, Any]] = ()) -> bool:
        """Take the due time of a scheduled run and record the run with its output.
        False when the due time was taken already, by an earlier run or by another
        process: then nothing is recorded, and nothing may be sent for it. The check and
        the write are one transaction, so two processes cannot both get True."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                known = self._conn.execute("SELECT slot FROM slots WHERE report_id = ?",
                                           (run["report_id"],)).fetchone()
                if known is not None and known[0] >= float(run["slot"]):
                    self._conn.execute("COMMIT")
                    return False
                self._write(run, files)
                self._conn.execute("COMMIT")
                return True
            except Exception:
                self._rollback()
                raise

    def add(self, run: Mapping[str, Any], files: Sequence[Mapping[str, Any]] = ()) -> None:
        """Record a finished run and its output, then drop the report's oldest runs
        beyond `keep`. `run["slot"]` is the scheduled time in epoch seconds, or None for
        a run someone started by hand. A run that was recorded before it was sent
        (`claim`) is written over: its output is kept as it is."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                held = self._conn.execute("SELECT 1 FROM runs WHERE id = ?",
                                          (run["id"],)).fetchone()
                if held is None:
                    self._write(run, files)
                else:
                    self._conn.execute("UPDATE runs SET body = ? WHERE id = ?",
                                       (self._body(run), run["id"]))
                self._conn.execute("COMMIT")
            except Exception:
                self._rollback()
                raise

    @staticmethod
    def _body(run: Mapping[str, Any]) -> str:
        return json.dumps({key: value for key, value in run.items() if key != "slot"},
                          separators=(",", ":"), sort_keys=True)

    def _write(self, run: Mapping[str, Any], files: Sequence[Mapping[str, Any]]) -> None:
        """Insert a run, its output and its due time inside the caller's transaction,
        then drop the report's oldest runs beyond `keep`."""
        self._conn.execute(
            "INSERT INTO runs (id, report_id, slot, body) VALUES (?, ?, ?, ?)",
            (run["id"], run["report_id"], run.get("slot"), self._body(run)))
        for position, item in enumerate(files):
            self._conn.execute(
                "INSERT INTO files (run_id, position, name, content_type, data) "
                "VALUES (?, ?, ?, ?, ?)",
                (run["id"], position, item["name"], item["content_type"],
                 sqlite3.Binary(bytes(item["data"]))))
        if run.get("slot") is not None:
            # kept apart from the runs, so pruning never forgets a slot that ran
            known = self._conn.execute(
                "SELECT slot FROM slots WHERE report_id = ?",
                (run["report_id"],)).fetchone()
            if known is None or known[0] < float(run["slot"]):
                self._conn.execute(
                    "INSERT OR REPLACE INTO slots (report_id, slot) VALUES (?, ?)",
                    (run["report_id"], float(run["slot"])))
        old = self._conn.execute(
            "SELECT id FROM runs WHERE report_id = ? ORDER BY seq DESC LIMIT -1 "
            "OFFSET ?", (run["report_id"], self.keep)).fetchall()
        self._drop([row[0] for row in old])

    def _drop(self, run_ids: Sequence[str]) -> None:
        for run_id in run_ids:
            self._conn.execute("DELETE FROM files WHERE run_id = ?", (run_id,))
            self._conn.execute("DELETE FROM runs WHERE id = ?", (run_id,))

    def forget(self, report_id: str) -> int:
        """Remove every run of a report (the report was deleted)."""
        with self._lock:
            found = [row[0] for row in self._conn.execute(
                "SELECT id FROM runs WHERE report_id = ?", (report_id,)).fetchall()]
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._drop(found)
                self._conn.execute("DELETE FROM slots WHERE report_id = ?", (report_id,))
                self._conn.execute("COMMIT")
            except Exception:
                self._rollback()
                raise
            return len(found)

    # -- reading --------------------------------------------------------------------------

    @staticmethod
    def _run(row: Any) -> Dict[str, Any]:
        return json.loads(row[0])

    def list(self, report_id: str, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT body FROM runs WHERE report_id = ? ORDER BY seq DESC LIMIT ? "
                "OFFSET ?", (report_id, int(limit), int(offset))).fetchall()
        return [self._run(row) for row in rows]

    def count(self, report_id: str) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM runs WHERE report_id = ?",
                                      (report_id,)).fetchone()[0]

    def get(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT body FROM runs WHERE id = ?",
                                     (run_id,)).fetchone()
        return None if row is None else self._run(row)

    def last(self, report_id: str) -> Optional[Dict[str, Any]]:
        found = self.list(report_id, 1)
        return found[0] if found else None

    def last_slot(self, report_id: str) -> Optional[float]:
        """The latest scheduled time a run was recorded for, or None."""
        with self._lock:
            row = self._conn.execute("SELECT slot FROM slots WHERE report_id = ?",
                                     (report_id,)).fetchone()
        return None if row is None or row[0] is None else float(row[0])

    def files(self, run_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT name, content_type, data FROM files WHERE run_id = ? "
                "ORDER BY position", (run_id,)).fetchall()
        return [{"name": name, "content_type": content_type, "data": bytes(data)}
                for name, content_type, data in rows]
