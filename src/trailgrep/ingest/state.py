"""Which objects have been ingested. This record is what makes re-runs idempotent.

One row per `(rule id, object key, etag)`. A changed object has a new etag, so it is a
new row and is ingested again.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, replace
from typing import Any, Dict, Iterable, List, Optional, Tuple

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

log = logging.getLogger("trailgrep.ingest.state")

#: A runner claims an object before it reads it, so that two runs that overlap do not
#: both send it. A claim that was not renewed for this many seconds is taken to be
#: left by a run that died, and the next run takes the object over. A run that works
#: renews its claims all the time (`ClaimKeeper`), however long it takes over one
#: object: the number says how long a dead run is waited for, not how long a run
#: may take.
CLAIM_VARIABLE = "TRAILGREP_INGEST_CLAIM_SECONDS"
DEFAULT_CLAIM_SECONDS = 300.0
CLAIM_SECONDS_LEAST = 60.0
CLAIM_SECONDS_MOST = 7 * 86400.0
#: How many times a run renews its claims within `CLAIM_SECONDS` when nothing else
#: is set.
CLAIM_BEATS = 5
#: How often a run renews its claims: seconds, from one second to a third of
#: `CLAIM_SECONDS`, so that one renewal that fails or comes late does not cost a
#: claim. A larger value is cut to that. Not set: `CLAIM_SECONDS / CLAIM_BEATS`.
BEAT_VARIABLE = "TRAILGREP_INGEST_CLAIM_BEAT_SECONDS"
BEAT_SECONDS_LEAST = 1.0
CLAIM_BEATS_LEAST = 3
#: How long the end of a run waits for a renewal that is under way before it gives
#: the claims back all the same: longer than the database waits for a lock.
KEEPER_END_SECONDS = 60.0


def _claim_seconds() -> float:
    """`TRAILGREP_INGEST_CLAIM_SECONDS`, read once when the program starts: from one
    minute to seven days; the default when it is not set or is no number."""
    text = os.environ.get(CLAIM_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_CLAIM_SECONDS
    except ValueError:
        found = DEFAULT_CLAIM_SECONDS
    if found != found:
        found = DEFAULT_CLAIM_SECONDS
    return max(CLAIM_SECONDS_LEAST, min(found, CLAIM_SECONDS_MOST))


CLAIM_SECONDS: float = _claim_seconds()

#: What `hold` and `save_claimed` answer: for each object that is not the owner's,
#: `((rule id, key, etag), (who holds it, since when))`, or None for the holder when
#: nobody holds it.
Lost = List[Tuple[Tuple[str, str, str], Optional[Tuple[str, float]]]]


def _beat_setting() -> Optional[float]:
    """`TRAILGREP_INGEST_CLAIM_BEAT_SECONDS`, read once when the program starts; None
    when it is not set or is no number."""
    text = os.environ.get(BEAT_VARIABLE, "").strip()
    try:
        found = float(text) if text else None
    except ValueError:
        found = None
    return None if found is None or found != found else found


BEAT_SECONDS: Optional[float] = _beat_setting()


def _beat_seconds() -> float:
    """Seconds from one renewal of a run's claims to the next: what the setting says,
    never less than a second and never more than a third of `CLAIM_SECONDS`."""
    wanted = CLAIM_SECONDS / CLAIM_BEATS if BEAT_SECONDS is None else BEAT_SECONDS
    return min(max(wanted, BEAT_SECONDS_LEAST), CLAIM_SECONDS / CLAIM_BEATS_LEAST)


class ClaimKeeper(object):
    """Keeps the claims of one owner for as long as its run goes on.

    A context manager around one run. While the run is inside it, a thread renews
    every claim of the owner each `seconds` (`_beat_seconds()` when not given),
    whatever the run itself is doing: reading one large object, waiting for the
    engine, waiting for a worker process. So a claim grows old only when the
    process is dead, is stopped as a whole, or cannot write to the state. A renewal
    that fails is said in the log and tried again at the next beat. The thread only
    renews: whether a claim was lost meanwhile is for the run to look at, before
    each of its writes (`hold`, `save_claimed`).

    When no renewal has worked for `bound` seconds (`CLAIM_SECONDS` when not given)
    the claims are as old as a claim may get, and another run may take the objects
    over. The thread gives up then and says so in `failed`: the run that asks
    (`IngestRunner._beating`) sends nothing more and ends with that error.

    On the way out the thread is ended and every claim of the owner is given back.
    """

    def __init__(self, state: Any, owner: str, seconds: Optional[float] = None,
                 bound: Optional[float] = None):
        self.state = state
        self.owner = owner
        self.seconds = _beat_seconds() if seconds is None else seconds
        self.bound = CLAIM_SECONDS if bound is None else bound
        #: What the last renewal failed with, once none has worked for `bound`
        #: seconds, and for how long none had.
        self.failed: Optional[BaseException] = None
        self.silent = 0.0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def __enter__(self) -> "ClaimKeeper":
        self._thread = threading.Thread(target=self._beat, name="trailgrep-ingest-claims",
                                        daemon=True)
        self._thread.start()
        return self

    def _beat(self) -> None:
        # By the clock the claims are judged by: when they were last known to count.
        last = time.time()
        while not self._stop.wait(self.seconds):
            try:
                self.state.renew(self.owner)
                last = time.time()
            except Exception as err:  # noqa: BLE001 - the next beat tries again
                silent = time.time() - last
                if silent >= self.bound:
                    self.silent, self.failed = silent, err
                    log.warning("the claims of %s could not be renewed for %g seconds "
                                "(%s: %s). They are as old as a claim may get, so its "
                                "run ends.", self.owner, silent, type(err).__name__, err)
                    return
                log.warning("the claims of %s could not be renewed (%s: %s). It is tried "
                            "again in %g seconds.", self.owner, type(err).__name__, err,
                            self.seconds)

    def __exit__(self, *error: Any) -> None:
        self._stop.set()
        try:
            if self._thread is not None:
                self._thread.join(KEEPER_END_SECONDS)
                if self._thread.is_alive():
                    # A renewal that does not come back. The thread ends with the
                    # process; the run does not wait for it any longer.
                    log.warning("a renewal of the claims of %s has not come back in %g "
                                "seconds. The run ends without it.", self.owner,
                                KEEPER_END_SECONDS)
                self._thread = None
        finally:
            # Also when the wait for the thread was broken off (an interrupt).
            self._give_back(not error or error[0] is None)

    def _give_back(self, alone: bool) -> None:
        try:
            self.state.release_all(self.owner)
        except Exception as err:  # noqa: BLE001 - said, or raised: see below
            if alone:
                raise
            # The run is ending with an error of its own, and that one is the one to
            # tell. The claims stay until they are old.
            log.warning("the claims of %s could not be given back (%s: %s). Another run "
                        "reads its objects once the claims are %g seconds old.",
                        self.owner, type(err).__name__, err, CLAIM_SECONDS)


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
        # One that its holder may take again: `save_claimed` writes with `put` and
        # `checkpoint` while it holds it.
        self._lock = threading.RLock()

    def get(self, rule_id: str, key: str, etag: str) -> Optional[FileRecord]:
        """Return the record of an object, or None when it has not been seen."""
        return self._rows.get((rule_id, key, etag))

    def put(self, record: FileRecord) -> None:
        """Insert the record, replacing any earlier one with the same rule, key and etag."""
        if not record.updated_at:
            record.updated_at = time.time()
        with self._lock:
            self._rows[(record.rule_id, record.key, record.etag)] = record

    def versions(self, rule_id: str, key: str) -> List[FileRecord]:
        """The records of one object under every etag it was seen with."""
        with self._lock:
            return [record for (rule, name, _etag), record in self._rows.items()
                    if rule == rule_id and name == key]

    def versions_of(self, rule_id: str, keys: Iterable[str]) -> Dict[str, List[FileRecord]]:
        """The records of several objects, each under every etag it was seen with: key
        to records. An object without a record is not in the answer."""
        wanted = set(keys)
        found: Dict[str, List[FileRecord]] = {}
        with self._lock:
            for (rule, name, _etag), record in self._rows.items():
                if rule == rule_id and name in wanted:
                    found.setdefault(name, []).append(record)
        return found

    def __len__(self) -> int:
        return len(self._rows)

    def checkpoint(self, records: List[FileRecord]) -> None:
        for record in records:
            MemoryFileState.put(self, record)

    def inherit(self, rule_id: str, parent_id: str, until: float) -> int:
        """Give `rule_id` the records of `parent_id`: see `SqliteFileState.inherit`."""
        with self._lock:
            mine = [replace(record, rule_id=rule_id, pending=None,
                            status=record.status if record.pending is None else PARTIAL)
                    for (rule, key, etag), record in self._rows.items()
                    if rule == parent_id and key and record.updated_at <= until
                    and (rule_id, key, etag) not in self._rows]
            for record in mine:
                self._rows[(rule_id, record.key, record.etag)] = record
        return len(mine)

    def claim(self, rule_id: str, key: str, etag: str, owner: str,
              stale_seconds: Optional[float] = None,
              now: Optional[float] = None) -> Optional[Tuple[str, float]]:
        """Claim an object for `owner`: see `SqliteFileState.claim`."""
        now = time.time() if now is None else now
        stale = CLAIM_SECONDS if stale_seconds is None else stale_seconds
        with self._lock:
            claims = self.__dict__.setdefault("_claims", {})
            held = claims.get((rule_id, key, etag))
            if held is not None and held[0] != owner and now - held[1] < stale:
                return held
            claims[(rule_id, key, etag)] = (owner, now)
        return None

    def release(self, rule_id: str, key: str, etag: str, owner: str) -> None:
        """Give up the claim of `owner` on an object. Another owner's claim stays."""
        with self._lock:
            claims = self.__dict__.setdefault("_claims", {})
            if claims.get((rule_id, key, etag), ("", 0.0))[0] == owner:
                del claims[(rule_id, key, etag)]

    def release_all(self, owner: str) -> None:
        """Give up every claim of `owner`."""
        with self._lock:
            claims = self.__dict__.setdefault("_claims", {})
            for slot in [slot for slot, held in claims.items() if held[0] == owner]:
                del claims[slot]

    def renew(self, owner: str, now: Optional[float] = None) -> int:
        """Say that `owner` is alive: its claims count from now. Returns how many
        it holds."""
        now = time.time() if now is None else now
        with self._lock:
            return self._renewed(owner, now)

    def _renewed(self, owner: str, now: float) -> int:
        claims = self.__dict__.setdefault("_claims", {})
        mine = [slot for slot, held in claims.items() if held[0] == owner]
        for slot in mine:
            claims[slot] = (owner, now)
        return len(mine)

    def _kept(self, owner: str, slots: List[Tuple[str, str, str]], now: float) -> Lost:
        """With the lock held: renew the claims of `owner` on these objects, and
        return the ones that are not its own."""
        claims = self.__dict__.setdefault("_claims", {})
        lost: Lost = []
        for slot in slots:
            if claims.get(slot, ("", 0.0))[0] == owner:
                claims[slot] = (owner, now)
            else:
                lost.append((slot, claims.get(slot)))
        return lost

    def hold(self, owner: str, slots: List[Tuple[str, str, str]],
             now: Optional[float] = None) -> Lost:
        """Renew the claims of `owner` on these objects and say which of them are
        not its own: see `SqliteFileState.hold`."""
        now = time.time() if now is None else now
        with self._lock:
            return self._kept(owner, list(slots), now)

    def save_claimed(self, records: List[FileRecord], owner: str, release: bool = False,
                     now: Optional[float] = None) -> Lost:
        """Write records of objects `owner` holds: see `SqliteFileState.save_claimed`.

        They are written the way they are without claims: with `release` they are
        the outcomes of their objects and go through `put`, else they are positions
        of a request and go through `checkpoint`. So a state made from this one that
        writes elsewhere, or cannot write, is heard with claims as well: what it
        raises is raised here, and no claim is given back then."""
        now = time.time() if now is None else now
        slots = [(record.rule_id, record.key, record.etag) for record in records]
        with self._lock:
            lost = self._kept(owner, slots, now)
            if lost:
                return lost
            if release:
                for record in records:
                    self.put(record)
            else:
                self.checkpoint(records)
            claims = self.__dict__.setdefault("_claims", {})
            for slot in slots if release else ():
                claims.pop(slot, None)
        return []

    def keeper(self, owner: str) -> ClaimKeeper:
        """What keeps the claims of `owner` while its run goes on (`ClaimKeeper`)."""
        return ClaimKeeper(self, owner)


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

    def versions(self, rule_id: str, key: str) -> List[FileRecord]:
        """The records of one object under every etag it was seen with."""
        query = "SELECT %s FROM %s WHERE rule_id = ? AND key = ?" % (
            ", ".join(_COLUMNS), self._table)
        with self._lock:
            rows = self._db.execute(query, (rule_id, key)).fetchall()
        return [FileRecord(*row[:-1],
                           pending=json.loads(row[-1]) if row[-1] is not None else None)
                for row in rows]

    def versions_of(self, rule_id: str, keys: Iterable[str]) -> Dict[str, List[FileRecord]]:
        """The records of several objects, each under every etag it was seen with: key
        to records. An object without a record is not in the answer."""
        names = list(keys)
        found: Dict[str, List[FileRecord]] = {}
        for start in range(0, len(names), 500):
            part = names[start:start + 500]
            query = "SELECT %s FROM %s WHERE rule_id = ? AND key IN (%s)" % (
                ", ".join(_COLUMNS), self._table, ",".join("?" * len(part)))
            with self._lock:
                rows = self._db.execute(query, [rule_id] + part).fetchall()
            for row in rows:
                found.setdefault(row[1], []).append(FileRecord(
                    *row[:-1], pending=json.loads(row[-1]) if row[-1] is not None else None))
        return found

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

    def inherit(self, rule_id: str, parent_id: str, until: float) -> int:
        """Give `rule_id` a copy of each record of `parent_id` that was written no
        later than `until` (epoch seconds) and that it has no record of its own for,
        and return how many it got.

        For an index that is a copy of another one: what was written down for that
        one up to the moment of the copy is true of the copy as well, and from then
        on each of the two has records of its own. A copy keeps the time it was
        written at, so it can be handed on again. A record with a receipt that was
        not confirmed (`pending`) is copied as `partial` without it: the receipt is
        one of the other index, and the events up to `events` are in both. A record
        with an empty key is not one of an object, and is left where it is. Calling
        it again gives only what is missing, in one statement: a caller that was
        interrupted calls it again."""
        with self._lock:
            done = self._db.execute(
                "INSERT OR IGNORE INTO %s (%s) SELECT ?, key, etag, "
                "CASE WHEN pending IS NULL THEN status ELSE ? END, events, raw_bytes, "
                "bad_records, rejected, error, attempts, updated_at, NULL FROM %s "
                "WHERE rule_id = ? AND key != '' AND updated_at <= ?"
                % (self._table, ", ".join(_COLUMNS), self._table),
                (rule_id, PARTIAL, parent_id, until))
            return int(done.rowcount)

    # -- claims ------------------------------------------------------------------------

    def _undo(self) -> None:
        """Take back the transaction a statement of which has just failed. SQLite has
        ended it by itself after some failures (a disk that is full), and a ROLLBACK
        can fail for what the statement failed for: neither may take the place of
        the failure the caller is about to raise."""
        try:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def _claims(self) -> str:
        """The name of the table of claims, created when it is first needed. Call it
        with the lock held."""
        name = self._table + "_claims"
        if not self.__dict__.get("_claims_ready"):
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS %s ("
                "rule_id TEXT NOT NULL, key TEXT NOT NULL, etag TEXT NOT NULL, "
                "owner TEXT NOT NULL, claimed_at REAL NOT NULL, "
                "PRIMARY KEY (rule_id, key, etag))" % (name,))
            self._claims_ready = True
        return name

    def claim(self, rule_id: str, key: str, etag: str, owner: str,
              stale_seconds: Optional[float] = None,
              now: Optional[float] = None) -> Optional[Tuple[str, float]]:
        """Claim an object for `owner`, before it is read.

        owner: who claims: a text that no other run has (host, process and a random
            part), so that two runs in one process are two owners.
        stale_seconds: a claim of another owner that was not renewed for this long was
            left by a run that died, and is taken over. None is `CLAIM_SECONDS`.
        now: epoch seconds; None is the clock.

        Returns None when the object is the owner's to read, or `(holder, since)` when
        another owner holds it. It is one transaction that takes the write lock of
        the database first: of two owners that claim at the same moment, in two
        threads or two processes, the second one sees the row of the first.

        Only the claim on this object is written, so a claim costs the same however
        many the owner holds. What it holds already is renewed by its keeper
        (`ClaimKeeper`) and by the look before a write (`hold`).
        """
        now = time.time() if now is None else now
        stale = CLAIM_SECONDS if stale_seconds is None else stale_seconds
        where = (rule_id, key, etag)
        with self._lock:
            table = self._claims()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                held = self._db.execute(
                    "SELECT owner, claimed_at FROM %s WHERE rule_id = ? AND key = ? "
                    "AND etag = ?" % table, where).fetchone()
                if held is None:
                    # A plain INSERT: the primary key refuses a second row.
                    self._db.execute(
                        "INSERT INTO %s (rule_id, key, etag, owner, claimed_at) "
                        "VALUES (?, ?, ?, ?, ?)" % table, where + (owner, now))
                elif held[0] == owner or now - float(held[1]) >= stale:
                    # Its own, which counts from now; or one that was left behind.
                    self._db.execute(
                        "UPDATE %s SET owner = ?, claimed_at = ? WHERE rule_id = ? "
                        "AND key = ? AND etag = ?" % table, (owner, now) + where)
                    held = None
                self._db.execute("COMMIT")
            except BaseException:
                self._undo()
                raise
        return None if held is None else (str(held[0]), float(held[1]))

    def release(self, rule_id: str, key: str, etag: str, owner: str) -> None:
        """Give up the claim of `owner` on an object. Another owner's claim stays."""
        with self._lock:
            self._db.execute(
                "DELETE FROM %s WHERE rule_id = ? AND key = ? AND etag = ? AND owner = ?"
                % self._claims(), (rule_id, key, etag, owner))

    def release_all(self, owner: str) -> None:
        """Give up every claim of `owner`."""
        with self._lock:
            self._db.execute("DELETE FROM %s WHERE owner = ?" % self._claims(), (owner,))

    def renew(self, owner: str, now: Optional[float] = None) -> int:
        """Say that `owner` is alive: its claims count from now. Returns how many
        it holds."""
        now = time.time() if now is None else now
        with self._lock:
            return self._db.execute("UPDATE %s SET claimed_at = ? WHERE owner = ?"
                                    % self._claims(), (now, owner)).rowcount

    def _kept(self, table: str, owner: str, slots: List[Tuple[str, str, str]],
              now: float) -> Lost:
        """Inside a transaction: renew the claims of `owner` on these objects, and
        return the ones that are not its own. When all of them are, which is nearly
        always, that is one statement and nothing is read."""
        renewed = self._db.executemany(
            "UPDATE %s SET claimed_at = ? WHERE rule_id = ? AND key = ? AND etag = ? "
            "AND owner = ?" % table, [(now,) + slot + (owner,) for slot in slots]).rowcount
        lost: Lost = []
        if renewed == len(slots):
            return lost
        for slot in slots:
            held = self._db.execute(
                "SELECT owner, claimed_at FROM %s WHERE rule_id = ? AND key = ? "
                "AND etag = ?" % table, slot).fetchone()
            if held is None or held[0] != owner:
                lost.append((slot, None if held is None else (str(held[0]), float(held[1]))))
        return lost

    def hold(self, owner: str, slots: List[Tuple[str, str, str]],
             now: Optional[float] = None) -> Lost:
        """The look a run takes before it sends: renew the claims of `owner` on these
        objects, and say which of them are not its own any more.

        A claim is lost when it grew old (the run was stopped as a whole, or could
        not write here) and another run took the object over; that run may have
        finished and given it back since, so an object nobody holds is lost as well.
        One transaction: what is its own when this returns stays its own for
        `CLAIM_SECONDS` from now.
        """
        now = time.time() if now is None else now
        with self._lock:
            table = self._claims()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                lost = self._kept(table, owner, list(slots), now)
                self._db.execute("COMMIT")
            except BaseException:
                self._undo()
                raise
        return lost

    def save_claimed(self, records: List[FileRecord], owner: str, release: bool = False,
                     now: Optional[float] = None) -> Lost:
        """Write the records of objects `owner` holds, and only while it holds them.

        One transaction looks at the claims and writes: when one of the objects is
        not the owner's any more, nothing is written and those objects are returned.
        The run that took an object over writes down what becomes of it, and a
        record of the run that lost it would put its progress back. With `release`
        the claims are given back in the same transaction, so there is no moment in
        which an object is neither recorded nor held.
        """
        now = time.time() if now is None else now
        values = [self._values(record) for record in records]
        slots = [(record.rule_id, record.key, record.etag) for record in records]
        with self._lock:
            table = self._claims()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                lost = self._kept(table, owner, slots, now)
                if not lost:
                    self._db.executemany(self._insert, values)
                    if release:
                        self._db.executemany(
                            "DELETE FROM %s WHERE rule_id = ? AND key = ? AND etag = ? "
                            "AND owner = ?" % table, [slot + (owner,) for slot in slots])
                self._db.execute("COMMIT")
            except BaseException:
                self._undo()
                raise
        return lost

    def keeper(self, owner: str) -> ClaimKeeper:
        """What keeps the claims of `owner` while its run goes on (`ClaimKeeper`)."""
        return ClaimKeeper(self, owner)

    def close(self) -> None:
        """Close the database."""
        with self._lock:
            self._db.close()
