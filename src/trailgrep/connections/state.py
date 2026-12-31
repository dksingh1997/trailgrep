"""What a running connection remembers between ticks.

The metadata store holds what a person configured; every change there is audited and
versioned. The values here change every few seconds (cursors, counters, the time of the
last event), so they live in a few small tables of their own, in `connections.db` in the
data directory, or in memory when there is none:

    connection_state   one JSON object per connection: cursor, last event, error streaks
    connection_hours   per connection and hour: events, bytes, arrivals, errors
    connection_delays  per connection and 15 minutes: how long after data became
                       available it was indexed, for live-tailed data only
    pending_objects    collect buffers that were written and are not indexed yet
    arriving_objects   collect buffers that are being written, or were, and are not on
                       that list yet: what tells a buffer file nobody was told of from
                       one whose place on the list was lost (`unlisted.py`)
    backfill_progress  one JSON object per backfill
    connection_rejects the last records a connection could not use (`rejects.py`)
    landed_removed     per collect prefix: how many landed objects retention deleted
                       (`landed.py`), so a later backfill can say that they are gone

Nothing here holds a secret a person configured. A collector cursor is opaque JSON
that, by the collector contract, never contains credentials. `connection_rejects` is
the one table that holds customer data: the start of a record that was refused. It is
bounded (`REJECTS_KEPT` rows per connection, `KEEP_REJECT_SECONDS`), and what is
written to it has been through the connection's masks before it gets here.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional

from trailgrep.sqlitefile import wal_mode

HOUR = 3600
#: Hours of history kept per connection: four weeks, so weekly cycles can be learned.
KEEP_HOURS = 28 * 24
#: Lag values kept per connection and hour. Above twice this, every second one is dropped.
LAG_SAMPLES = 200
#: The length of one delay window, and how many values one window keeps.
DELAY_WINDOW = 900
DELAY_SAMPLES = 200
#: Delay windows kept per connection: two days.
KEEP_DELAY_WINDOWS = 2 * 24 * HOUR // DELAY_WINDOW
#: Rejected records kept per connection, and for how long.
REJECTS_KEPT = 500
KEEP_REJECT_SECONDS = 7 * 24 * HOUR
#: What a row of `arriving_objects` says beyond "on its way" (0): the object was given
#: up and may be in the store, or it was given up and is out of the store.
GIVEN_UP = 1
REMOVED = 2
#: How long it is kept that an object was given up and removed. No request is at work
#: for that long, so none can put the object on the list afterwards.
KEEP_REMOVED_SECONDS = 24 * HOUR
#: Connections asked about in one query of `reject_summaries`.
_SUMMARY_IDS = 400

_COUNTERS = ("events", "bytes", "arrivals", "bad_records", "api_errors", "throttled",
             "files")
#: Counters about the data itself, added later: an older `connections.db` gets the
#: columns when it is opened. `checked` is the events the live reader looked at; the
#: next three are how many of them had a fallback time, came out of a normalizing
#: source type without `ecs`, or still carried their JSON document as text.
#: `failed_objects` is objects that were given up on after the last attempt.
_QUALITY_COUNTERS = ("checked", "time_fallbacks", "empty_ecs", "wrapped_json",
                     "failed_objects")


def hour_of(when: float) -> int:
    """The index of the hour that holds an epoch time."""
    return int(when // HOUR)


def window_of(when: float) -> int:
    """The index of the delay window that holds an epoch time."""
    return int(when // DELAY_WINDOW)


class Withdrawn(Exception):
    """Buffer objects that were to be put on a connection's list are not on their way
    any more (`RuntimeState.withdraw`): their request took longer than an arriving
    object is waited for and they were given up, or it had been refused before. None of
    the objects of the call is on the list."""


class RuntimeState(object):
    """Runtime state of connections and backfills. Safe to share between threads, and
    between the processes that open the same file: a server that only answers requests
    beside the one that runs the connections, a standby. A change that reads before it
    writes is one transaction of the database (`_writing`), and opening the file while
    another process opens it is not an error (`_add_columns`).

    path: a SQLite file, or `:memory:`.
    """

    def __init__(self, path: str = ":memory:"):
        self.path = path
        self._lock = threading.RLock()
        self._depth = 0   # 1 and more while this object has a transaction open
        self._db = sqlite3.connect(path, timeout=30.0, isolation_level=None,
                                   check_same_thread=False)
        if path != ":memory:":
            wal_mode(self._db)
            self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("CREATE TABLE IF NOT EXISTS connection_state ("
                         "id TEXT PRIMARY KEY, body TEXT NOT NULL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS connection_hours ("
            "id TEXT NOT NULL, hour INTEGER NOT NULL, "
            "events INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, "
            "arrivals INTEGER NOT NULL DEFAULT 0, bad_records INTEGER NOT NULL DEFAULT 0, "
            "api_errors INTEGER NOT NULL DEFAULT 0, throttled INTEGER NOT NULL DEFAULT 0, "
            "files INTEGER NOT NULL DEFAULT 0, lags TEXT NOT NULL DEFAULT '[]', "
            + "".join("%s INTEGER NOT NULL DEFAULT 0, " % (name,)
                      for name in _QUALITY_COUNTERS)
            + "PRIMARY KEY (id, hour))")
        # A new file has the columns from the start. Only a file of an earlier release
        # is changed, and another process may be changing it at this very moment.
        self._add_columns("connection_hours", _QUALITY_COUNTERS,
                          "INTEGER NOT NULL DEFAULT 0")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS connection_delays ("
            "id TEXT NOT NULL, win INTEGER NOT NULL, events INTEGER NOT NULL DEFAULT 0, "
            "basis TEXT NOT NULL DEFAULT '', samples TEXT NOT NULL DEFAULT '[]', "
            "PRIMARY KEY (id, win))")
        self._db.execute("CREATE TABLE IF NOT EXISTS backfill_progress ("
                         "id TEXT PRIMARY KEY, body TEXT NOT NULL)")
        self._db.execute("CREATE TABLE IF NOT EXISTS pending_objects ("
                         "seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, "
                         "key TEXT NOT NULL, etag TEXT, UNIQUE (id, key))")
        # `etag` came later: what the store called the object when it was looked at
        # (`note_pending`). A table from before has no such column and gets it here;
        # its rows have none written down, like any object nobody has looked at yet.
        if "etag" not in set(row[1] for row in self._db.execute(
                "PRAGMA table_info(pending_objects)")):
            try:
                self._db.execute("ALTER TABLE pending_objects ADD COLUMN etag TEXT")
            except sqlite3.OperationalError:
                # Another process that opened the file at the same moment added it.
                if "etag" not in set(row[1] for row in self._db.execute(
                        "PRAGMA table_info(pending_objects)")):
                    raise
        # Written before the object is, and taken away in the transaction that puts
        # the object on the list (`arriving`, `add_pending`).
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS arriving_objects ("
            "id TEXT NOT NULL, key TEXT NOT NULL, at REAL NOT NULL, "
            "withdrawn INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (id, key))")
        # `dedupe` names what an entry is about, so that reading an object a second
        # time does not keep its bad records twice. The index covers the summary a list
        # of connections asks for: no row of the table is read for it.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS connection_rejects ("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, at REAL NOT NULL, "
            "reason TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 1, body TEXT NOT NULL, "
            "dedupe TEXT, UNIQUE (id, dedupe))")
        self._db.execute("CREATE INDEX IF NOT EXISTS connection_rejects_summary "
                         "ON connection_rejects (id, reason, at, count)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS landed_removed ("
            "prefix TEXT PRIMARY KEY, objects INTEGER NOT NULL DEFAULT 0, "
            "bytes INTEGER NOT NULL DEFAULT 0, newest REAL, at REAL, "
            "retention_days INTEGER)")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _columns(self, table: str) -> List[str]:
        return [row[1] for row in self._db.execute("PRAGMA table_info(%s)" % (table,))]

    def _add_columns(self, table: str, names: Any, kind: str) -> None:
        """Add the columns a table of an earlier release does not have yet.

        Two processes that start together on one data directory both find a column
        missing and both add it. The one that comes second is refused ("duplicate
        column name"), and that is not a failure: it looks again, and only a column
        that is still not there stops the start."""
        have = set(self._columns(table))
        for name in names:
            if name in have:
                continue
            try:
                self._db.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, kind))
            except sqlite3.OperationalError:
                if name not in self._columns(table):
                    raise

    @contextlib.contextmanager
    def _writing(self) -> Iterator[None]:
        """One change that reads before it writes, as one transaction.

        The lock of this object keeps the threads of one process apart, and no more
        than that. `BEGIN IMMEDIATE` takes the write lock of the database before
        anything is read, so a second process that changes the same row waits (for as
        long as the connection's timeout) and then reads what this one wrote, instead
        of writing back what it read before. A change made inside a change joins the
        transaction that is open."""
        with self._lock:
            if self._depth:
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                return
            self._db.execute("BEGIN IMMEDIATE")
            self._depth = 1
            try:
                yield
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            finally:
                self._depth = 0

    # -- one JSON object per connection ------------------------------------------------

    def _read(self, table: str, ident: str) -> Dict[str, Any]:
        row = self._db.execute("SELECT body FROM %s WHERE id = ?" % table,
                               (ident,)).fetchone()
        return json.loads(row[0]) if row else {}

    def _write(self, table: str, ident: str, body: Dict[str, Any]) -> None:
        self._db.execute("INSERT OR REPLACE INTO %s (id, body) VALUES (?, ?)" % table,
                         (ident, json.dumps(body, separators=(",", ":"))))

    def get(self, connection_id: str) -> Dict[str, Any]:
        """The state of a connection; an empty dict when it has none yet."""
        with self._lock:
            return self._read("connection_state", connection_id)

    def update(self, connection_id: str, **changes: Any) -> Dict[str, Any]:
        """Set fields (None removes one) and return the new state. Only the fields
        that are named change: what another thread or process wrote to the others in
        the meantime stays."""
        with self._writing():
            body = self._read("connection_state", connection_id)
            for name, value in changes.items():
                if value is None:
                    body.pop(name, None)
                else:
                    body[name] = value
            self._write("connection_state", connection_id, body)
            return body

    def mutate(self, connection_id: str,
               change: Callable[[Dict[str, Any]], Any]) -> Dict[str, Any]:
        """Read, change in place and write one connection's state atomically, also
        against the other processes that have the file open. `change` is called once."""
        with self._writing():
            body = self._read("connection_state", connection_id)
            change(body)
            self._write("connection_state", connection_id, body)
            return body

    def delete(self, connection_id: str) -> None:
        """Forget a connection: its state, its hourly history and its rejected records."""
        with self._lock:
            self._db.execute("DELETE FROM connection_state WHERE id = ?", (connection_id,))
            self._db.execute("DELETE FROM connection_hours WHERE id = ?", (connection_id,))
            self._db.execute("DELETE FROM connection_delays WHERE id = ?", (connection_id,))
            self._db.execute("DELETE FROM pending_objects WHERE id = ?", (connection_id,))
            self._db.execute("DELETE FROM arriving_objects WHERE id = ?", (connection_id,))
            self._db.execute("DELETE FROM connection_rejects WHERE id = ?", (connection_id,))

    # -- rejected records --------------------------------------------------------------

    def add_rejects(self, connection_id: str, rows: Any, keep: int = REJECTS_KEPT) -> None:
        """Keep entries about records a connection could not use, then drop all but
        its newest `keep`.

        rows: `(at, reason, count, body, dedupe, merge)` each. `body` is a JSON object.
        An entry whose `dedupe` the connection already has is not added again; with
        `merge` its count is added to the one that is there instead, and that one gets
        the new time. `dedupe` None is always a new entry.
        """
        rows = list(rows)
        if not rows:
            return
        insert = ("INSERT %sINTO connection_rejects (id, at, reason, count, body, dedupe) "
                  "VALUES (?, ?, ?, ?, ?, ?)")
        with self._lock:
            self._db.execute("BEGIN")
            try:
                for at, reason, count, body, dedupe, merge in rows:
                    values = (connection_id, float(at), str(reason), max(1, int(count)),
                              json.dumps(body, separators=(",", ":")), dedupe)
                    if merge and dedupe is not None:
                        self._db.execute(
                            insert % ("",) + " ON CONFLICT (id, dedupe) DO UPDATE SET "
                            "count = count + excluded.count, at = excluded.at", values)
                    else:
                        self._db.execute(insert % ("OR IGNORE ",), values)
                self._db.execute(
                    "DELETE FROM connection_rejects WHERE id = ? AND seq <= COALESCE(("
                    "SELECT seq FROM connection_rejects WHERE id = ? "
                    "ORDER BY seq DESC LIMIT 1 OFFSET ?), 0)",
                    (connection_id, connection_id, max(0, int(keep))))
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def rejects(self, connection_id: str, since: float, limit: int = 50,
                before: Optional[int] = None,
                reason: Optional[str] = None) -> List[Dict[str, Any]]:
        """Entries of a connection that are not older than `since`, the newest first:
        `{"seq", "at", "reason", "count", "body"}`. before: only entries with a smaller
        `seq`, which is how the next page is asked for."""
        query = ("SELECT seq, at, reason, count, body FROM connection_rejects "
                 "WHERE id = ? AND at >= ?")
        params: List[Any] = [connection_id, float(since)]
        if reason is not None:
            query += " AND reason = ?"
            params.append(reason)
        if before is not None:
            query += " AND seq < ?"
            params.append(int(before))
        params.append(int(limit))
        with self._lock:
            rows = self._db.execute(query + " ORDER BY seq DESC LIMIT ?", params).fetchall()
        return [{"seq": row[0], "at": row[1], "reason": row[2], "count": row[3],
                 "body": json.loads(row[4])} for row in rows]

    def count_rejects(self, connection_id: str, since: float,
                      reason: Optional[str] = None) -> int:
        """How many entries `rejects` would give without a limit."""
        query = "SELECT COUNT(*) FROM connection_rejects WHERE id = ? AND at >= ?"
        params: List[Any] = [connection_id, float(since)]
        if reason is not None:
            query += " AND reason = ?"
            params.append(reason)
        with self._lock:
            return self._db.execute(query, params).fetchone()[0]

    def reject_summaries(self, connection_ids: Any, since: float,
                         day: float) -> Dict[str, List[Any]]:
        """For each of the connections that has entries not older than `since`:
        `[(reason, records since `day`, time of the newest entry), ...]`.

        One query for all of them (one per `_SUMMARY_IDS` connections), answered from
        the index alone, so a list of connections can show it for every row.
        """
        wanted = [str(ident) for ident in connection_ids]
        found: Dict[str, List[Any]] = {}
        with self._lock:
            for start in range(0, len(wanted), _SUMMARY_IDS):
                part = wanted[start:start + _SUMMARY_IDS]
                rows = self._db.execute(
                    "SELECT id, reason, SUM(CASE WHEN at >= ? THEN count ELSE 0 END), "
                    "MAX(at) FROM connection_rejects WHERE id IN (%s) AND at >= ? "
                    "GROUP BY id, reason" % (",".join("?" * len(part)),),
                    [float(day)] + part + [float(since)]).fetchall()
                for ident, reason, count, newest in rows:
                    found.setdefault(ident, []).append((reason, int(count or 0), newest))
        return found

    def clear_rejects(self, connection_id: str) -> int:
        """Drop every entry of a connection. Returns how many there were."""
        with self._lock:
            return self._db.execute("DELETE FROM connection_rejects WHERE id = ?",
                                    (connection_id,)).rowcount

    def rewrite_rejects(self, connection_id: str,
                        change: Callable[[Dict[str, Any]], Any]) -> int:
        """Call `change(body)` for every entry of a connection and save the bodies it
        changed: it returns True for those. Returns how many were saved."""
        saved = 0
        with self._lock:
            rows = self._db.execute("SELECT seq, body FROM connection_rejects WHERE id = ?",
                                    (connection_id,)).fetchall()
            for seq, text in rows:
                body = json.loads(text)
                if change(body):
                    self._db.execute("UPDATE connection_rejects SET body = ? WHERE seq = ?",
                                     (json.dumps(body, separators=(",", ":")), seq))
                    saved += 1
        return saved

    # -- collect buffers waiting to be indexed -----------------------------------------

    def add_pending(self, connection_id: str, keys: Any) -> None:
        """Remember buffer objects that were written and still have to be indexed: all
        of them or, when one cannot be written down, none.

        The objects of one pushed request are remembered with one call. A request that
        is refused because of what this raises must leave nothing on its way to the
        index: its sender sends it again, and what stayed here would be indexed twice.

        An object that was announced before it was written (`arriving`) is no longer
        on its way from here on, in the same transaction. When one of the objects was
        given up in the meantime (`withdraw`) none is put on the list and `Withdrawn`
        is raised: such an object may be gone from the store already."""
        rows = [(connection_id, str(key)) for key in keys if key]
        if not rows:
            return
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                for row in rows:
                    announced = self._db.execute(
                        "SELECT withdrawn FROM arriving_objects WHERE id = ? AND key = ?",
                        row).fetchone()
                    if announced is None:
                        continue
                    if announced[0]:
                        raise Withdrawn("%s was given up before it could be put on the "
                                        "list of %s" % (row[1], connection_id))
                    self._db.execute(
                        "DELETE FROM arriving_objects WHERE id = ? AND key = ?", row)
                self._db.executemany(
                    "INSERT OR IGNORE INTO pending_objects (id, key) VALUES (?, ?)", rows)
                self._db.execute("COMMIT")
            except BaseException:
                # SQLite has already ended the transaction after some failures.
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    # -- collect buffers on their way to the list --------------------------------------
    #
    # `withdrawn` of a row: 0 while the object is on its way; `GIVEN_UP` once it was
    # given up and may still be in the store; `REMOVED` once it is out of the store.
    # The last is kept for a day (`prune`), so that a request that is still at work
    # after all that time cannot put the object on the list.

    def arriving(self, connection_id: str, key: str, at: float) -> None:
        """Write down, before a buffer object is written, that it is on its way to the
        list. The row goes when the object is put on the list (`add_pending`) or was
        never written (`forget_arriving`). While it is there the object is not one
        whose place on the list was lost: nobody was told that it is stored."""
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO arriving_objects (id, key, at, withdrawn) "
                "VALUES (?, ?, ?, 0)", (connection_id, str(key), float(at)))

    def arrivals(self, connection_id: str, keys: Any = None,
                 before: Optional[float] = None) -> Dict[str, int]:
        """The buffer objects of a connection that are written down as on their way, or
        as given up: key to 0, `GIVEN_UP` or `REMOVED`. keys: only these objects.
        before: only what is left to do, which is the objects that were announced
        before that moment and are still on their way, and those that were given up
        and may be in the store."""
        query = "SELECT key, withdrawn FROM arriving_objects WHERE id = ?"
        values: List[Any] = [connection_id]
        if before is not None:
            query += " AND (withdrawn = %d OR (withdrawn = 0 AND at < ?))" % (GIVEN_UP,)
            values.append(float(before))
        with self._lock:
            if keys is None:
                rows = self._db.execute(query, values).fetchall()
            else:
                names = [str(key) for key in keys if key]
                rows = []
                for start in range(0, len(names), 500):
                    part = names[start:start + 500]
                    rows.extend(self._db.execute(
                        query + " AND key IN (%s)" % (",".join("?" * len(part)),),
                        values + part).fetchall())
        return {row[0]: int(row[1]) for row in rows}

    def withdraw(self, connection_id: str, keys: Any) -> List[str]:
        """Give up buffer objects that are on their way: from now on none of them can
        be put on the list (`add_pending` raises `Withdrawn`). Returns the keys that
        are given up and may be in the store. A key that is not on its way any more,
        because its object was put on the list in the meantime, is not among them:
        that object stays."""
        names = [str(key) for key in keys if key]
        if not names:
            return []
        with self._writing():
            self._db.executemany(
                "UPDATE arriving_objects SET withdrawn = %d WHERE id = ? AND key = ? "
                "AND withdrawn = 0" % (GIVEN_UP,),
                [(connection_id, name) for name in names])
            found = self.arrivals(connection_id, names)
        return [name for name in names if found.get(name) == GIVEN_UP]

    def removed_arriving(self, connection_id: str, keys: Any, at: float) -> None:
        """The objects of these keys, which were given up, are out of the store. That
        they were given up is kept until `prune` drops it."""
        with self._lock:
            self._db.executemany(
                "UPDATE arriving_objects SET withdrawn = %d, at = ? WHERE id = ? AND key = ? "
                "AND withdrawn != 0" % (REMOVED,),
                [(float(at), connection_id, str(key)) for key in keys if key])

    def forget_arriving(self, connection_id: str, keys: Any) -> None:
        """Take away what was written down about objects on their way, when whoever
        announced them says that nothing of them is in the store and that it will not
        put them on the list."""
        with self._lock:
            self._db.executemany(
                "DELETE FROM arriving_objects WHERE id = ? AND key = ?",
                [(connection_id, str(key)) for key in keys if key])

    def listed(self, connection_id: str, keys: Any) -> Any:
        """Which of these buffer objects are on the list of what waits: a set."""
        names = [str(key) for key in keys if key]
        found = set()
        with self._lock:
            for start in range(0, len(names), 500):
                part = names[start:start + 500]
                found.update(row[0] for row in self._db.execute(
                    "SELECT key FROM pending_objects WHERE id = ? AND key IN (%s)"
                    % (",".join("?" * len(part)),), [connection_id] + part))
        return found

    def first_pending(self, connection_id: str) -> Optional[str]:
        """The key that sorts first among the buffer objects on the list: of a push
        connection the one that was received first, because the hour of arrival is
        part of the key. None when nothing waits."""
        with self._lock:
            row = self._db.execute("SELECT MIN(key) FROM pending_objects WHERE id = ?",
                                   (connection_id,)).fetchone()
        return row[0] if row and row[0] else None

    def pending(self, connection_id: str, limit: int = 500) -> List[str]:
        """The oldest buffer objects still to index, in the order they were written."""
        with self._lock:
            rows = self._db.execute(
                "SELECT key FROM pending_objects WHERE id = ? ORDER BY seq LIMIT ?",
                (connection_id, int(limit))).fetchall()
        return [row[0] for row in rows]

    def pending_etags(self, connection_id: str, limit: int = 500,
                      keys: Any = None) -> Dict[str, str]:
        """What the store called each of the oldest `limit` buffer objects still to
        index when it was last looked at: key to etag, for those that were looked at
        (`note_pending`). With `keys`, the same for exactly those objects. The file
        state is kept by etag, so this is what tells of an object that is not in the
        store any more whether it was indexed."""
        with self._lock:
            if keys is None:
                rows = self._db.execute(
                    "SELECT key, etag FROM pending_objects WHERE id = ? ORDER BY seq LIMIT ?",
                    (connection_id, int(limit))).fetchall()
            else:
                names = [str(key) for key in keys if key]
                rows = []
                for start in range(0, len(names), 500):
                    part = names[start:start + 500]
                    rows.extend(self._db.execute(
                        "SELECT key, etag FROM pending_objects WHERE id = ? AND key IN (%s)"
                        % (",".join("?" * len(part)),), [connection_id] + part).fetchall())
        return {row[0]: row[1] for row in rows if row[1]}

    def note_pending(self, connection_id: str, etags: Mapping[str, str]) -> None:
        """Write down what the store calls buffer objects that are still to index.
        Nothing is done for a key that is not remembered."""
        with self._lock:
            self._db.executemany(
                "UPDATE pending_objects SET etag = ? WHERE id = ? AND key = ?",
                [(str(etag), connection_id, str(key)) for key, etag in etags.items()
                 if key and etag])

    def pending_count(self, connection_id: str) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM pending_objects WHERE id = ?",
                                    (connection_id,)).fetchone()[0]

    def remove_pending(self, connection_id: str, keys: Any) -> None:
        with self._lock:
            self._db.executemany("DELETE FROM pending_objects WHERE id = ? AND key = ?",
                                 [(connection_id, str(key)) for key in keys])

    def all_pending(self) -> List[str]:
        """Every buffer object that is still to index, of every connection."""
        with self._lock:
            rows = self._db.execute("SELECT key FROM pending_objects").fetchall()
        return [row[0] for row in rows]

    # -- landed objects that retention deleted -----------------------------------------

    def add_landed_removed(self, prefix: str, objects: int, size: int, newest: float,
                           at: float, retention_days: int) -> None:
        """Add to what retention deleted under one collect prefix.

        newest: the end of the newest hour an object was deleted from, epoch seconds.
        at: when this was done. Both keep the largest value seen.
        """
        with self._lock:
            self._db.execute(
                "INSERT INTO landed_removed (prefix, objects, bytes, newest, at, "
                "retention_days) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (prefix) DO UPDATE "
                "SET objects = objects + excluded.objects, bytes = bytes + excluded.bytes, "
                "newest = MAX(COALESCE(newest, 0), excluded.newest), "
                "at = MAX(COALESCE(at, 0), excluded.at), "
                "retention_days = excluded.retention_days",
                (str(prefix), int(objects), int(size), float(newest), float(at),
                 int(retention_days)))

    def landed_removed(self, prefix: str) -> Optional[Dict[str, Any]]:
        """What retention deleted under a collect prefix so far, or None for nothing:
        `{"prefix", "objects", "bytes", "newest", "at", "retention_days"}`."""
        with self._lock:
            row = self._db.execute(
                "SELECT objects, bytes, newest, at, retention_days FROM landed_removed "
                "WHERE prefix = ?", (str(prefix),)).fetchone()
        if row is None or not row[0]:
            return None
        return {"prefix": str(prefix), "objects": row[0], "bytes": row[1], "newest": row[2],
                "at": row[3], "retention_days": row[4]}

    # -- hourly history ----------------------------------------------------------------

    def add_hour(self, connection_id: str, when: float, lags: Any = (),
                 **counters: int) -> None:
        """Add to the counters of the hour that holds `when`.

        counters: any of events, bytes, arrivals, bad_records, api_errors, throttled,
        files, checked, time_fallbacks, empty_ecs, wrapped_json, failed_objects. lags:
        seconds between event time and arrival, for a sample of events; kept for
        callers that still send them and read by nothing (the delay of a connection is
        `add_delay`).
        """
        for name in counters:
            if name not in _COUNTERS and name not in _QUALITY_COUNTERS:
                raise ValueError("unknown hourly counter %r" % (name,))
        hour = hour_of(when)
        with self._writing():
            row = self._db.execute(
                "SELECT lags FROM connection_hours WHERE id = ? AND hour = ?",
                (connection_id, hour)).fetchone()
            kept: List[float] = json.loads(row[0]) if row else []
            if lags:
                kept.extend(round(float(value), 3) for value in lags)
                if len(kept) > 2 * LAG_SAMPLES:
                    kept = sorted(kept)[::2]
            if row is None:
                self._db.execute("INSERT INTO connection_hours (id, hour) VALUES (?, ?)",
                                 (connection_id, hour))
            sets = ", ".join("%s = %s + ?" % (name, name) for name in counters)
            values = [int(counters[name]) for name in counters]
            self._db.execute(
                "UPDATE connection_hours SET %s lags = ? WHERE id = ? AND hour = ?"
                % ((sets + ",") if sets else "",),
                values + [json.dumps(kept), connection_id, hour])

    def hours(self, connection_id: str, since: float,
              until: Optional[float] = None) -> List[Dict[str, Any]]:
        """The hourly rows from the hour of `since` on, oldest first. Empty hours have
        no row."""
        query = ("SELECT hour, events, bytes, arrivals, bad_records, api_errors, throttled, "
                 "files, lags, %s FROM connection_hours WHERE id = ? AND hour >= ?"
                 % (", ".join(_QUALITY_COUNTERS),))
        params: List[Any] = [connection_id, hour_of(since)]
        if until is not None:
            query += " AND hour <= ?"
            params.append(hour_of(until))
        with self._lock:
            rows = self._db.execute(query + " ORDER BY hour", params).fetchall()
        found = []
        for row in rows:
            item = {"hour": row[0], "events": row[1], "bytes": row[2], "arrivals": row[3],
                    "bad_records": row[4], "api_errors": row[5], "throttled": row[6],
                    "files": row[7], "lags": json.loads(row[8])}
            item.update(zip(_QUALITY_COUNTERS, row[9:]))
            found.append(item)
        return found

    def prune(self, now: float, keep_hours: int = KEEP_HOURS) -> None:
        """Drop hourly rows older than `keep_hours`, old delay windows, rejected
        records older than `KEEP_REJECT_SECONDS`, and what is kept of buffer objects
        that were given up and removed longer than `KEEP_REMOVED_SECONDS` ago."""
        with self._lock:
            self._db.execute("DELETE FROM connection_hours WHERE hour < ?",
                             (hour_of(now) - keep_hours,))
            self._db.execute("DELETE FROM connection_delays WHERE win < ?",
                             (window_of(now) - KEEP_DELAY_WINDOWS,))
            self._db.execute("DELETE FROM connection_rejects WHERE at < ?",
                             (float(now) - KEEP_REJECT_SECONDS,))
            self._db.execute("DELETE FROM arriving_objects WHERE withdrawn = ? AND at < ?",
                             (REMOVED, float(now) - KEEP_REMOVED_SECONDS))

    # -- delay of live-tailed data -----------------------------------------------------

    def add_delay(self, connection_id: str, when: float, samples: Any, events: int,
                  basis: str) -> None:
        """Add measurements to the delay window that holds `when`.

        samples: seconds between the moment data became available and the moment it
        was indexed. events: how many events those samples stand for. basis: what
        "available" was measured from (`object_modified`, `notification`,
        `vendor_publish`, `event_time`, `received`).
        """
        values = [round(max(0.0, float(value)), 3) for value in samples]
        if not values:
            return
        window = window_of(when)
        with self._writing():
            row = self._db.execute(
                "SELECT events, samples FROM connection_delays WHERE id = ? AND win = ?",
                (connection_id, window)).fetchone()
            kept: List[float] = json.loads(row[1]) if row else []
            kept.extend(values)
            if len(kept) > 2 * DELAY_SAMPLES:
                kept = sorted(kept)[::2]
            self._db.execute(
                "INSERT OR REPLACE INTO connection_delays (id, win, events, basis, samples) "
                "VALUES (?, ?, ?, ?, ?)",
                (connection_id, window, (row[0] if row else 0) + max(0, int(events)),
                 str(basis), json.dumps(kept)))

    def delay_windows(self, connection_id: str, since: float) -> List[Dict[str, Any]]:
        """The delay windows from the one that holds `since` on, oldest first. A window
        in which nothing was measured has no row."""
        with self._lock:
            rows = self._db.execute(
                "SELECT win, events, basis, samples FROM connection_delays "
                "WHERE id = ? AND win >= ? ORDER BY win",
                (connection_id, window_of(since))).fetchall()
        return [{"window": row[0], "events": row[1], "basis": row[2],
                 "samples": json.loads(row[3])} for row in rows]

    # -- backfills ---------------------------------------------------------------------

    def backfill(self, backfill_id: str) -> Dict[str, Any]:
        with self._lock:
            return self._read("backfill_progress", backfill_id)

    def update_backfill(self, backfill_id: str, **changes: Any) -> Dict[str, Any]:
        """Set fields of a backfill's progress and return it. One transaction, like
        `update`: a cancel that a request writes is not undone by the progress the
        backfill writes at the same moment in another process."""
        with self._writing():
            body = self._read("backfill_progress", backfill_id)
            body.update(changes)
            self._write("backfill_progress", backfill_id, body)
            return body

    def delete_backfill(self, backfill_id: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM backfill_progress WHERE id = ?", (backfill_id,))


def percentile(values: List[float], fraction: float) -> Optional[float]:
    """The nearest-rank percentile of `values` (`fraction` 0.5 is the median), or None."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, int(-(-fraction * len(ordered) // 1)))  # ceil without importing math
    return ordered[min(rank, len(ordered)) - 1]


__all__ = ["DELAY_SAMPLES", "DELAY_WINDOW", "GIVEN_UP", "HOUR", "KEEP_HOURS",
           "KEEP_REJECT_SECONDS", "KEEP_REMOVED_SECONDS", "LAG_SAMPLES", "REJECTS_KEPT",
           "REMOVED", "RuntimeState", "Withdrawn", "hour_of", "percentile", "window_of"]
