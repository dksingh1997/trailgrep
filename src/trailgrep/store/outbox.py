"""A small outbox: things to do after a change, written in the same transaction.

    outbox = Outbox(store)
    outbox.add("case_event", {"event": "case.created", ...})    # inside the change
    rows = outbox.take("case_event", 100)        # [{"seq", "body", "at", "started"}]
    outbox.begin(rows[0]["seq"])                 # before the first of them is handled
    outbox.ack([rows[0]["seq"]])                 # after it was handled

A message added while a transaction is open is committed with it and undone with it, so
"the case changed" and "tell the destinations" cannot come apart. Any server process
may add; the process that does the background work takes and acknowledges. A message
is handled at least once: a process that stops between `take` and `ack` leaves it for
the next one.

The message is the only thing that says the work is still to be done, so it is
acknowledged when the work is done and its outcome is written down, not when the work
is handed to something that lives in memory. `begin` writes down that the work on a
message has started. The one that takes the message next (after a kill, or after an
`ack` that failed) reads that as `started` and knows that a part of the work may be
done: it looks at what is recorded before it does anything a second time.

Rows are not store records: no version, no audit event. A topic keeps at most
`MAX_ROWS` messages; `add` drops the oldest beyond that, so a topic nobody drains
cannot grow without end. What was dropped that way is counted in `trimmed`, and in the
store itself, in the transaction that dropped it: nothing else is left of such a
message, so the count must outlive the process and be the same for every process.

    outbox.figures("case_event")    # {"waiting", "begun", "oldest", "removed"}

says how a topic stands, for a status page: how many messages wait, on how many of them
the work has started, when the oldest was added, how many were dropped.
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
#: Added after the first release of the outbox: when the work on a message began, NULL
#: until then. A table made before has no such column.
_STARTED = "ALTER TABLE server_outbox ADD COLUMN started REAL"
#: How many messages of a topic were dropped unhandled beyond `MAX_ROWS`, ever.
_REMOVED = ("CREATE TABLE IF NOT EXISTS server_outbox_removed ("
            "topic TEXT PRIMARY KEY, removed INTEGER NOT NULL)")


class Outbox(object):
    """The outbox of one store. Safe to share between threads."""

    def __init__(self, store: Any):
        self.store = store
        self._adds = 0
        #: Messages `add` removed unhandled because their topic held more than
        #: `MAX_ROWS`, since this object was made. A change that is undone after it
        #: gives them back and they stay counted here; the count in the store
        #: (`figures`) is undone with the change and is the one that holds.
        self.trimmed = 0

    @staticmethod
    def _tables(conn: Any) -> None:
        # Every time, not once: a message may be added inside a transaction that is
        # undone, and the table made there is undone with it.
        conn.execute(_TABLE)
        conn.execute(_INDEX)
        if "started" not in [row[1] for row in conn.execute(
                "PRAGMA table_info(server_outbox)")]:
            conn.execute(_STARTED)
        conn.execute(_REMOVED)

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
                removed = max(0, conn.execute(
                    "DELETE FROM server_outbox WHERE topic = ? AND seq <= ("
                    "SELECT seq FROM server_outbox WHERE topic = ? ORDER BY seq DESC "
                    "LIMIT 1 OFFSET ?)", (topic, topic, MAX_ROWS)).rowcount)
                if removed:
                    self.trimmed += removed
                    if not conn.execute(
                            "UPDATE server_outbox_removed SET removed = removed + ? "
                            "WHERE topic = ?", (removed, topic)).rowcount:
                        conn.execute("INSERT INTO server_outbox_removed (topic, removed) "
                                     "VALUES (?, ?)", (topic, removed))
        return int(seq)

    def take(self, topic: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Up to `limit` waiting messages of a topic, oldest first. They stay in the
        outbox until `ack`. `started` is None for a message nobody began to handle, and
        else when the first one did (`begin`)."""
        with self.store.transaction() as conn:
            self._tables(conn)
            rows = conn.execute(
                "SELECT seq, body, at, started FROM server_outbox WHERE topic = ? "
                "ORDER BY seq LIMIT ?", (topic, max(1, int(limit)))).fetchall()
        out = []
        for seq, text, at, started in rows:
            try:
                body = json.loads(text)
            except ValueError:
                body = None
            out.append({"seq": int(seq), "body": body if isinstance(body, dict) else {},
                        "at": float(at),
                        "started": None if started is None else float(started)})
        return out

    def begin(self, seq: int, now: Optional[float] = None) -> bool:
        """Write down that the work on a message starts now. False when the message is
        not in the outbox any more (it was acknowledged since it was taken): there is
        nothing to do for it. The time of the first `begin` is kept."""
        moment = float(self.store.now() if now is None else now)
        with self.store.transaction() as conn:
            self._tables(conn)
            return conn.execute(
                "UPDATE server_outbox SET started = COALESCE(started, ?) WHERE seq = ?",
                (moment, int(seq))).rowcount > 0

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

    def figures(self, topic: str) -> Dict[str, Any]:
        """How a topic stands: `waiting` messages in the outbox, `begun` of them whose
        work has started and is not acknowledged, `oldest`, when the oldest of them was
        added (None when none waits), and `removed`, how many were ever dropped beyond
        `MAX_ROWS`.

        It only reads, and does not take the store's write lock, so that a status page
        is not kept waiting by a writer and is answered by a store that takes no write.
        An outbox nobody wrote to yet has no tables, and one of an older release lacks a
        part of them: what is not there counts as nothing."""
        waiting, begun, oldest, removed = 0, 0, None, 0
        with self.store._reading() as conn:  # noqa: SLF001 - a part of the store
            columns = [row[1] for row in conn.execute("PRAGMA table_info(server_outbox)")]
            if columns:
                waiting, begun, oldest = conn.execute(
                    "SELECT COUNT(*), %s, MIN(at) FROM server_outbox WHERE topic = ?"
                    % ("COUNT(started)" if "started" in columns else "0"),
                    (topic,)).fetchone()
            if conn.execute("PRAGMA table_info(server_outbox_removed)").fetchone():
                row = conn.execute("SELECT removed FROM server_outbox_removed "
                                   "WHERE topic = ?", (topic,)).fetchone()
                removed = row[0] if row else 0
        return {"waiting": int(waiting), "begun": int(begun),
                "oldest": None if oldest is None else float(oldest),
                "removed": int(removed)}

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
