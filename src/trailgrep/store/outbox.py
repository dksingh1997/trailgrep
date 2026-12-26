"""A small outbox: things to do after a change, written in the same transaction.

    outbox = Outbox(store)
    outbox.add("case_event", {"event": "case.created", ...})    # inside the change
    rows = outbox.take("case_event", 100)                       # [{"seq", "body", "at"}]
    outbox.ack([row["seq"] for row in rows])                    # after they were handled

A message added while a transaction is open is committed with it and undone with it, so
"the case changed" and "tell the destinations" cannot come apart. Any server process
may add; the process that does the background work takes and acknowledges. A message
is handled at least once: a process that stops between `take` and `ack` leaves it for
the next one.

Rows are not store records: no version, no audit event. A topic keeps at most
`MAX_ROWS` messages; `add` drops the oldest beyond that, so a topic nobody drains
cannot grow without end.
"""

import json
from typing import Any, Dict, List, Optional, Sequence

__all__ = ["Outbox", "MAX_ROWS", "MAX_BODY_BYTES"]

MAX_ROWS = 10000
MAX_BODY_BYTES = 256 * 1024

_TABLE = ("CREATE TABLE IF NOT EXISTS server_outbox ("
          "seq INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL, body TEXT NOT NULL, "
          "at REAL NOT NULL)")
_INDEX = "CREATE INDEX IF NOT EXISTS server_outbox_topic ON server_outbox (topic, seq)"


class Outbox(object):
    """The outbox of one store. Safe to share between threads."""

    def __init__(self, store: Any):
        self.store = store
        self._adds = 0

    @staticmethod
    def _tables(conn: Any) -> None:
        # Every time, not once: a message may be added inside a transaction that is
        # undone, and the table made there is undone with it.
        conn.execute(_TABLE)
        conn.execute(_INDEX)

    def add(self, topic: str, body: Dict[str, Any], now: Optional[float] = None) -> int:
        """Queue a message. Returns its sequence number. Raises ValueError for a body
        that is not a JSON object or is larger than `MAX_BODY_BYTES`."""
        if not isinstance(topic, str) or not topic:
            raise ValueError("an outbox message needs a topic")
        if not isinstance(body, dict):
            raise ValueError("an outbox message is a JSON object")
        text = json.dumps(body, separators=(",", ":"), sort_keys=True)
        if len(text.encode("utf-8")) > MAX_BODY_BYTES:
            raise ValueError("an outbox message is at most %d bytes" % MAX_BODY_BYTES)
        moment = float(self.store.now() if now is None else now)
        with self.store.transaction() as conn:
            self._tables(conn)
            seq = conn.execute("INSERT INTO server_outbox (topic, body, at) VALUES (?, ?, ?)",
                               (topic, text, moment)).lastrowid
            self._adds += 1
            if self._adds % 100 == 1:
                conn.execute(
                    "DELETE FROM server_outbox WHERE topic = ? AND seq <= ("
                    "SELECT seq FROM server_outbox WHERE topic = ? ORDER BY seq DESC "
                    "LIMIT 1 OFFSET ?)", (topic, topic, MAX_ROWS))
        return int(seq)

    def take(self, topic: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Up to `limit` waiting messages of a topic, oldest first. They stay in the
        outbox until `ack`."""
        with self.store.transaction() as conn:
            self._tables(conn)
            rows = conn.execute(
                "SELECT seq, body, at FROM server_outbox WHERE topic = ? ORDER BY seq LIMIT ?",
                (topic, max(1, int(limit)))).fetchall()
        out = []
        for seq, text, at in rows:
            try:
                body = json.loads(text)
            except ValueError:
                body = None
            out.append({"seq": int(seq), "body": body if isinstance(body, dict) else {},
                        "at": float(at)})
        return out

    def ack(self, seqs: Sequence[int]) -> int:
        """Remove handled messages. Returns how many were there."""
        wanted = [int(seq) for seq in seqs]
        if not wanted:
            return 0
        removed = 0
        with self.store.transaction() as conn:
            self._tables(conn)
            for start in range(0, len(wanted), 500):
                part = wanted[start:start + 500]
                removed += conn.execute(
                    "DELETE FROM server_outbox WHERE seq IN (%s)" % ",".join("?" * len(part)),
                    part).rowcount
        return removed

    def backlog(self, topic: Optional[str] = None) -> int:
        """How many messages wait, of one topic or of all."""
        with self.store.transaction() as conn:
            self._tables(conn)
            if topic is None:
                found = conn.execute("SELECT COUNT(*) FROM server_outbox").fetchone()
            else:
                found = conn.execute("SELECT COUNT(*) FROM server_outbox WHERE topic = ?",
                                     (topic,)).fetchone()
        return int(found[0])
