"""Alerts that wait to be sent, written to the metadata store so that a kill loses none.

    journal = Journal(store)                                   # a `trailgrep.store.Store`
    seq = journal.hold("digest", sink_id, opened_at, alert)    # before it is held in memory
    batch = journal.take("digest", sink_id)                    # the open ones are sent now
    with journal.transaction():                                # with the delivery record,
        record_delivery(...)                                   # or not at all
        journal.settle(batch)
    journal.rows()                                             # what a start finds

What is delivered later lived in the memory of the process: the queue of the deliverer,
the open digest of every sink and the alerts a rate limit held back for its summary. A
process that was killed took them with it, and the alerts in them were never sent. Each
of them is a row here from the moment it is accepted until its outcome is recorded:

    queued    an alert `Deliverer.submit` accepted and the worker has not finished with
    digest    an alert held for the digest of one sink
    summary   an alert held back by the rate limit of one sink, for the summary

A row of a digest or a summary has no `batch` while its window is open. `take` gives
the open rows of one sink a batch when they are sent, and `settle` removes the batch
together with the delivery record, in one transaction: after a kill there is either the
record and nothing held, or no record and the alerts still here, to be sent again.

Rows are not store records: no version and no audit event. The table is made when it is
first used, in the database the alerts themselves are in, so a backup of that database
has it and no other file is needed.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Sequence

__all__ = ["Journal", "journal_of", "QUEUED", "DIGEST", "SUMMARY"]

QUEUED, DIGEST, SUMMARY = "queued", "digest", "summary"
KINDS = (QUEUED, DIGEST, SUMMARY)
#: Rows removed by one statement (SQLite limits the variables of a statement).
_PART = 500

_TABLE = ("CREATE TABLE IF NOT EXISTS detect_held ("
          "seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, sink_id TEXT NOT NULL, "
          "opened_at REAL NOT NULL, batch TEXT, body TEXT NOT NULL, at REAL NOT NULL)")
_INDEX = "CREATE INDEX IF NOT EXISTS detect_held_sink ON detect_held (kind, sink_id, seq)"
_BATCH = "CREATE INDEX IF NOT EXISTS detect_held_batch ON detect_held (batch)"


def journal_of(store: Any) -> Optional["Journal"]:
    """The journal of a detection store that keeps its records in the metadata store
    (`StoreDetectionStore`); None for a store in memory, which has nothing to outlive."""
    inner = getattr(store, "store", None)
    if inner is None or not callable(getattr(inner, "transaction", None)):
        return None
    return Journal(inner)


class Journal(object):
    """The held alerts of one metadata store. Safe to share between threads."""

    def __init__(self, store: Any):
        self.store = store

    def transaction(self) -> Any:
        """A transaction of the store: what is written in it is kept or undone together."""
        return self.store.transaction()

    @staticmethod
    def _tables(conn: Any) -> None:
        # Every time, not once: the first use may be inside a transaction that is undone,
        # and the table made there is undone with it.
        conn.execute(_TABLE)
        conn.execute(_INDEX)
        conn.execute(_BATCH)

    def hold(self, kind: str, sink_id: str, opened_at: float, body: Dict[str, Any],
             now: Optional[float] = None) -> int:
        """Write one held alert and return its number. `opened_at` is when the window it
        belongs to began (for `queued`: when it was accepted). Raises when it cannot be
        written, and for a body that is not a JSON object: the caller then knows that
        this alert is in memory only."""
        if kind not in KINDS:
            raise ValueError("a held alert is one of: %s" % ", ".join(KINDS))
        if not isinstance(body, dict):
            raise ValueError("a held alert is a JSON object")
        text = json.dumps(body, separators=(",", ":"))
        moment = float(self.store.now() if now is None else now)
        with self.store.transaction() as conn:
            self._tables(conn)
            return int(conn.execute(
                "INSERT INTO detect_held (kind, sink_id, opened_at, batch, body, at) "
                "VALUES (?, ?, ?, NULL, ?, ?)",
                (kind, str(sink_id), float(opened_at), text, moment)).lastrowid)

    def take(self, kind: str, sink_id: str) -> Optional[str]:
        """The open rows of one sink are being sent: give them a batch and return its
        name, or None when there is no open row."""
        batch = os.urandom(8).hex()
        with self.store.transaction() as conn:
            self._tables(conn)
            changed = conn.execute(
                "UPDATE detect_held SET batch = ? WHERE kind = ? AND sink_id = ? "
                "AND batch IS NULL", (batch, kind, str(sink_id))).rowcount
        return batch if changed else None

    def settle(self, batch: str) -> int:
        """Remove the rows of a batch whose outcome is recorded. Returns how many."""
        with self.store.transaction() as conn:
            self._tables(conn)
            return int(conn.execute("DELETE FROM detect_held WHERE batch = ?",
                                    (str(batch),)).rowcount)

    def drop(self, seqs: Sequence[int]) -> int:
        """Remove rows by number (a queued alert the worker has finished with)."""
        wanted = [int(seq) for seq in seqs]
        removed = 0
        if not wanted:
            return 0
        with self.store.transaction() as conn:
            self._tables(conn)
            for start in range(0, len(wanted), _PART):
                part = wanted[start:start + _PART]
                removed += conn.execute(
                    "DELETE FROM detect_held WHERE seq IN (%s)" % ",".join("?" * len(part)),
                    part).rowcount
        return int(removed)

    def forget(self, sink_id: Optional[str] = None) -> int:
        """Remove what is held for the digest and the summary of one sink (of every sink
        without a name): the sink is gone, or its state was reset."""
        with self.store.transaction() as conn:
            self._tables(conn)
            if sink_id is None:
                found = conn.execute("DELETE FROM detect_held WHERE kind != ?", (QUEUED,))
            else:
                found = conn.execute(
                    "DELETE FROM detect_held WHERE kind != ? AND sink_id = ?",
                    (QUEUED, str(sink_id)))
            return int(found.rowcount)

    def rows(self, kind: Optional[str] = None) -> List[Dict[str, Any]]:
        """Every row, oldest first: `seq`, `kind`, `sink_id`, `opened_at`, `batch` (None
        while the window is open), `body` and `at`. A body that cannot be read is `{}`."""
        with self.store.transaction() as conn:
            self._tables(conn)
            if kind is None:
                found = conn.execute(
                    "SELECT seq, kind, sink_id, opened_at, batch, body, at FROM detect_held "
                    "ORDER BY seq").fetchall()
            else:
                found = conn.execute(
                    "SELECT seq, kind, sink_id, opened_at, batch, body, at FROM detect_held "
                    "WHERE kind = ? ORDER BY seq", (kind,)).fetchall()
        out = []
        for seq, name, sink_id, opened_at, batch, text, at in found:
            try:
                body = json.loads(text)
            except ValueError:
                body = None
            out.append({"seq": int(seq), "kind": name, "sink_id": sink_id,
                        "opened_at": float(opened_at), "batch": batch,
                        "body": body if isinstance(body, dict) else {}, "at": float(at)})
        return out

    def count(self, kind: Optional[str] = None) -> int:
        """How many rows there are, of one kind or of all."""
        with self.store.transaction() as conn:
            self._tables(conn)
            if kind is None:
                found = conn.execute("SELECT COUNT(*) FROM detect_held").fetchone()
            else:
                found = conn.execute("SELECT COUNT(*) FROM detect_held WHERE kind = ?",
                                     (kind,)).fetchone()
        return int(found[0])
