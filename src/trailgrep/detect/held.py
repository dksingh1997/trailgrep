"""Alerts that wait to be sent, written to the metadata store so that a kill loses none.

    journal = Journal(store)                                   # a `trailgrep.store.Store`
    me = Claimant()                                            # one per deliverer
    journal.hold("queued", "", now, {"detection": ...})        # accepted: it waits here
    rows = journal.claim(me, period)                           # what nobody holds is mine now
    journal.owns(me, seq)                                      # still mine? then send it
    journal.hold_once("digest", sink_id, opened_at, alert, owner=me)  # held for my digest
    batch, alerts, total = journal.take("digest", sink_id, me)    # the open ones are sent now
    with journal.transaction():                                # with the delivery record,
        record_delivery(...)                                   # or not at all
        journal.settle(batch)
    journal.release(me)                                        # a clean stop gives all back

What is delivered later lived in the memory of the process: the queue of the deliverer,
the open digest of every sink and the alerts a rate limit held back for its summary. A
process that was killed took them with it, and the alerts in them were never sent. Each
of them is a row here from the moment it is accepted until its outcome is recorded:

    queued        an alert `Deliverer.submit` accepted and no worker has finished with
    resolve       the same for an alert that was closed: the message that says so
    digest        an alert held for the digest of one sink
    summary       an alert held back by the rate limit of one sink, for the summary
    resolve_held  a resolve one sink could not take when a worker offered it (its
                  rate limit was used up, its circuit was open), until it can

A closed alert has a kind of its own, so that nothing takes it for an alert that was
opened: a process that knows only the other kinds does not send it as one. It waits for
a worker like a queued alert, and wherever this text says so of a queued alert (`claim`,
the limit of `hold`) it holds for both. A resolve that waits for one sink is held once
for it (`hold_once`), has a holder like an alert in a digest, and is removed by number
(`drop`) with the delivery record that says what became of it.

A row of a digest or a summary has no `batch` while its window is open. `take` gives
the open rows of one sink a batch when they are sent, and `settle` removes the batch
together with the delivery record, in one transaction: after a kill there is either the
record and nothing held, or no record and the alerts still here, to be sent again.

An alert is held once for a sink (`hold_once`). A process can be killed after it held
an alert and before it wrote down that it did; the alert is then delivered again by
the next process, which holds it again. The row that is there already is the alert:
a second one would put it into the digest twice. `holds` says whether a sink has an
alert, for a caller that knows nothing of the sink yet.

**One holder for every row.** Several processes can share a metadata store, and at a
hand-over of the worker lease two of them deliver for a while. A row is sent by the one
that holds it and by no other: `owner` names a claimant, and every claim is one
`BEGIN IMMEDIATE` transaction, so two that ask at the same moment get different rows.
A claimant says "still here" in `detect_claimants` whenever it works. Its rows are free
for another when it gives them back (`release`, a clean stop), when it has not been
seen for the asker's `period`, and at once when it is certain that it no longer runs:
it was in a process on this machine that does not exist any more (`trailgrep.store.
lease.place_of` says where a process id can be looked up), or it was a claimant of this
very process that is no longer in use. A claimant that comes back after its rows were
taken finds that out before it sends: `owns`, `take` and `batch` answer for what is
its own now, not for what it remembers.

Rows are not store records: no version and no audit event. The tables are made when
they are first used, in the database the alerts themselves are in, so a backup of that
database has them and no other file is needed.
"""

from __future__ import annotations

import json
import os
import socket
import time
import weakref
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from trailgrep.store.lease import pid_gone, place_of

__all__ = ["Journal", "Claimant", "Full", "journal_of", "gone", "QUEUED", "RESOLVE", "DIGEST",
           "SUMMARY", "RESOLVE_HELD", "WORK"]

QUEUED, RESOLVE, DIGEST, SUMMARY = "queued", "resolve", "digest", "summary"
RESOLVE_HELD = "resolve_held"
KINDS = (QUEUED, RESOLVE, DIGEST, SUMMARY, RESOLVE_HELD)
#: The kinds that wait for a worker. The others wait for a window of one sink.
WORK = (QUEUED, RESOLVE)
#: Rows changed by one statement (SQLite limits the variables of a statement).
_PART = 500
#: A claimant writes that it is still here this many times in the time its claims last.
BEATS = 3
#: How long the claims of a claimant last without a sign of it, when it does not say.
CLAIM_SECONDS = 60.0

_TABLES = (
    "CREATE TABLE IF NOT EXISTS detect_held ("
    "seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, sink_id TEXT NOT NULL, "
    "opened_at REAL NOT NULL, batch TEXT, body TEXT NOT NULL, at REAL NOT NULL, "
    "owner TEXT, claims INTEGER NOT NULL DEFAULT 0, ident TEXT)",
    "CREATE TABLE IF NOT EXISTS detect_claimants ("
    "owner TEXT PRIMARY KEY, place TEXT, pid INTEGER, seen REAL NOT NULL)",
)
#: Columns the first form of the table did not have. Its rows are nobody's, and they
#: do not say which alert they hold (`ident`: the id of the detection).
_ADDED = (("owner", "TEXT"), ("claims", "INTEGER NOT NULL DEFAULT 0"), ("ident", "TEXT"))
_INDEXES = (
    "CREATE INDEX IF NOT EXISTS detect_held_sink ON detect_held (kind, sink_id, seq)",
    "CREATE INDEX IF NOT EXISTS detect_held_batch ON detect_held (batch)",
    "CREATE INDEX IF NOT EXISTS detect_held_owner ON detect_held (owner, kind, seq)",
    "CREATE INDEX IF NOT EXISTS detect_held_alert ON detect_held (sink_id, ident)",
)
_COLUMNS = "seq, kind, sink_id, opened_at, batch, body, at, owner, claims"

# The claimants of this process that are in use. One that is no longer here (its
# deliverer was dropped) holds nothing in any memory, so its rows are free at once.
_LIVE = weakref.WeakValueDictionary()  # type: weakref.WeakValueDictionary
_PROCESS = [0, ""]      # the process id a token was made for, and the token
_PLACE = [0, None]      # the same for the place: Optional[str]


def _token() -> str:
    """A name for this very process. Another one that has the same process id (after
    a restart, or somewhere this one cannot look) has another token."""
    pid = os.getpid()
    if _PROCESS[0] != pid:
        _PROCESS[0], _PROCESS[1] = pid, os.urandom(6).hex()
    return str(_PROCESS[1])


def _place() -> Optional[str]:
    pid = os.getpid()
    if _PLACE[0] != pid:
        try:
            found = place_of(socket.gethostname())
        except Exception:  # noqa: BLE001 - then nothing is said about the place
            found = None
        _PLACE[0], _PLACE[1] = pid, found
    return _PLACE[1]  # type: ignore[return-value]


class Full(Exception):
    """As many alerts wait as the caller allows: this one was not written."""


class Claimant(object):
    """Who holds rows of the journal in its memory: one per deliverer, shared with the
    delivery state it sends from.

    period: how long its claims last without a sign of it. It writes that it is still
    here a few times in that time (`BEATS`), not at every step.
    """

    def __init__(self, period: float = CLAIM_SECONDS) -> None:
        self.name = "%s.%s" % (_token(), os.urandom(6).hex())
        self.pid = os.getpid()
        self.place = _place()
        self.period = float(period)
        _LIVE[self.name] = self

    def __repr__(self) -> str:
        return "Claimant(%s)" % self.name


def gone(name: Any, place: Any, pid: Any) -> bool:
    """True when it is certain that a claimant no longer runs. One of this very process
    is gone when it is no longer in use. One of another process is gone when it was
    written from this process's own place and names a process that does not exist. For
    every other one (another machine, another container, a place that cannot be told,
    this process's own id under another token) only the time decides."""
    if isinstance(name, str) and name.startswith(_token() + "."):
        return name not in _LIVE
    mine = _place()
    if not place or not mine or place != mine:
        return False
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return False
    try:
        return pid_gone(pid) is True
    except Exception:  # noqa: BLE001 - not known: the time decides
        return False


def journal_of(store: Any, clock: Optional[Callable[[], float]] = None) -> Optional["Journal"]:
    """The journal of a detection store that keeps its records in the metadata store
    (`StoreDetectionStore`); None for a store in memory, which has nothing to outlive."""
    inner = getattr(store, "store", None)
    if inner is None or not callable(getattr(inner, "transaction", None)):
        return None
    return Journal(inner, clock)


def _parts(numbers: Sequence[int]) -> Iterator[List[int]]:
    for start in range(0, len(numbers), _PART):
        yield list(numbers[start:start + _PART])


def _ident(kind: str, body: Dict[str, Any]) -> Optional[str]:
    """Which alert a row holds that waits for one sink (for its digest, its summary,
    or as a resolve): the id of its detection."""
    found = body.get("detection_id") if kind not in WORK else None
    return found if isinstance(found, str) and found else None


def _body(text: Any) -> Dict[str, Any]:
    try:
        found = json.loads(text)
    except (TypeError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


class Journal(object):
    """The held alerts of one metadata store. Safe to share between threads.

    clock: the time claims are measured by, as seconds; the store's own clock when it
    is left out. Processes that share a store are on one machine and so on one clock.
    """

    def __init__(self, store: Any, clock: Optional[Callable[[], float]] = None):
        self.store = store
        self.clock = clock
        self._ready = False

    def claimant(self, period: float = CLAIM_SECONDS) -> Claimant:
        """A new holder for rows of this journal."""
        return Claimant(period)

    def transaction(self) -> Any:
        """A transaction of the store: what is written in it is kept or undone together."""
        return self.store.transaction()

    def _now(self, now: Optional[float] = None) -> float:
        if now is None:
            clock = self.clock if callable(self.clock) else getattr(self.store, "now", None)
            now = clock() if callable(clock) else None
        if isinstance(now, bool) or not isinstance(now, (int, float)) or now != now:
            return time.time()
        return float(now)

    @contextmanager
    def _changing(self) -> Iterator[Any]:
        """One transaction with the tables in place. They are there for good once a
        transaction that made them was committed, which is the case when the call was
        not inside a caller's transaction: one that is undone takes them with it."""
        with self.store.transaction() as conn:
            if not self._ready:
                for statement in _TABLES:
                    conn.execute(statement)
                columns = [row[1] for row in conn.execute("PRAGMA table_info(detect_held)")]
                for name, kind in _ADDED:
                    if name not in columns:
                        conn.execute("ALTER TABLE detect_held ADD COLUMN %s %s" % (name, kind))
                for statement in _INDEXES:
                    conn.execute(statement)
            yield conn
        if not self._ready and getattr(getattr(self.store, "_local", None), "depth", 0) == 0:
            self._ready = True

    @staticmethod
    def _seen(conn: Any, owner: Claimant, now: float) -> None:
        """Write that a claimant is here, when what is written is no longer fresh."""
        found = conn.execute("SELECT seen FROM detect_claimants WHERE owner = ?",
                             (owner.name,)).fetchone()
        if found is None:
            conn.execute("INSERT INTO detect_claimants (owner, place, pid, seen) "
                         "VALUES (?, ?, ?, ?)", (owner.name, owner.place, owner.pid, now))
        elif now - float(found[0]) >= owner.period / BEATS or now < float(found[0]):
            conn.execute("UPDATE detect_claimants SET seen = ? WHERE owner = ?",
                         (now, owner.name))

    @staticmethod
    def _row(row: Any) -> Dict[str, Any]:
        seq, kind, sink_id, opened_at, batch, text, at, owner, claims = row
        return {"seq": int(seq), "kind": kind, "sink_id": sink_id,
                "opened_at": float(opened_at), "batch": batch, "body": _body(text),
                "at": float(at), "owner": owner, "claims": int(claims or 0)}

    # -- writing down --------------------------------------------------------------

    def hold(self, kind: str, sink_id: str, opened_at: float, body: Dict[str, Any],
             now: Optional[float] = None, owner: Optional[Claimant] = None,
             most: Optional[int] = None) -> int:
        """Write one held alert and return its number. `opened_at` is when the window it
        belongs to began (for `queued`: when it was accepted). With `owner` the row is
        that claimant's from the start (an alert held for a digest of its own); without,
        it is free for whoever claims it. Raises when it cannot be written, for a body
        that is not a JSON object, and `Full` when `most` rows of this kind wait
        already: the caller then knows that this alert is in memory only. What waits
        for a worker is counted together (`WORK`): an alert and a resolve share the
        room of one queue."""
        text = self._text(kind, body)
        moment = self._now(now)
        kinds = WORK if kind in WORK else (kind,)
        with self._changing() as conn:
            if most is not None and most > 0 and int(conn.execute(
                    "SELECT COUNT(*) FROM detect_held WHERE kind IN (%s)"
                    % ",".join("?" * len(kinds)), kinds).fetchone()[0]) >= most:
                raise Full("%d alerts wait already" % most)
            return self._insert(conn, kind, sink_id, opened_at, body, text, moment, owner)

    def hold_once(self, kind: str, sink_id: str, opened_at: float, body: Dict[str, Any],
                  now: Optional[float] = None, owner: Optional[Claimant] = None
                  ) -> Tuple[int, bool]:
        """Write one alert that is held for the digest or the summary of a sink (or a
        resolve that waits for it), unless that sink holds this alert so already: a row
        of this kind with the same detection id, open or being sent, whoever holds it.
        Returns the number of the row and whether it was written now. An alert without
        a detection id is always written."""
        text = self._text(kind, body)
        ident = _ident(kind, body)
        moment = self._now(now)
        with self._changing() as conn:
            if ident is not None:
                found = conn.execute(
                    "SELECT seq FROM detect_held WHERE sink_id = ? AND ident = ? AND kind = ? "
                    "ORDER BY seq LIMIT 1", (str(sink_id), ident, kind)).fetchone()
                if found is not None:
                    if owner is not None:
                        self._seen(conn, owner, moment)
                    return int(found[0]), False
            return self._insert(conn, kind, sink_id, opened_at, body, text, moment,
                                owner), True

    def holds(self, kind: str, sink_id: str, body: Dict[str, Any]) -> bool:
        """Whether a sink holds this alert for its digest or its summary already: a row
        with its detection id, open or being sent, whoever holds it."""
        ident = _ident(kind, body) if isinstance(body, dict) else None
        if ident is None or kind not in KINDS:
            return False
        with self._changing() as conn:
            return conn.execute(
                "SELECT 1 FROM detect_held WHERE sink_id = ? AND ident = ? AND kind = ? "
                "LIMIT 1", (str(sink_id), ident, kind)).fetchone() is not None

    @staticmethod
    def _text(kind: str, body: Dict[str, Any]) -> str:
        if kind not in KINDS:
            raise ValueError("a held alert is one of: %s" % ", ".join(KINDS))
        if not isinstance(body, dict):
            raise ValueError("a held alert is a JSON object")
        return json.dumps(body, separators=(",", ":"))

    def _insert(self, conn: Any, kind: str, sink_id: str, opened_at: float,
                body: Dict[str, Any], text: str, moment: float,
                owner: Optional[Claimant]) -> int:
        if owner is not None:
            self._seen(conn, owner, moment)
        return int(conn.execute(
            "INSERT INTO detect_held (kind, sink_id, opened_at, batch, body, at, owner, "
            "claims, ident) VALUES (?, ?, ?, NULL, ?, ?, ?, 0, ?)",
            (kind, str(sink_id), float(opened_at), text, moment,
             owner.name if owner is not None else None, _ident(kind, body))).lastrowid)

    # -- who holds what ------------------------------------------------------------

    def claim(self, owner: Claimant, period: Optional[float] = None,
              limit: Optional[int] = None) -> List[Dict[str, Any]]:
        """Take every row that nobody holds, and return them oldest first: the rows of a
        claimant that gave them back, that has not been seen for `period` seconds or
        that certainly no longer runs (`gone`), and the rows nobody ever held. Of what
        waits for a worker (queued alerts and resolves, oldest first) at most `limit`
        rows are taken (all of them without one); what is held for a digest or a
        summary is taken whole. Each row says under `again` whether somebody held it
        before, and so may have begun to send it."""
        period = owner.period if period is None else float(period)
        now = self._now()
        with self._changing() as conn:
            self._seen(conn, owner, now)
            others = conn.execute("SELECT owner, place, pid, seen FROM detect_claimants "
                                  "WHERE owner != ?", (owner.name,)).fetchall()
            for name, place, pid, seen in others:
                if now - float(seen) >= period or gone(name, place, pid):
                    conn.execute("UPDATE detect_held SET owner = NULL WHERE owner = ?", (name,))
                    conn.execute("DELETE FROM detect_claimants WHERE owner = ?", (name,))
            work = ",".join("?" * len(WORK))
            found = conn.execute(
                "SELECT %s FROM detect_held WHERE owner IS NULL AND kind NOT IN (%s) "
                "ORDER BY seq" % (_COLUMNS, work), WORK).fetchall()
            if limit is None:
                found += conn.execute(
                    "SELECT %s FROM detect_held WHERE owner IS NULL AND kind IN (%s) "
                    "ORDER BY seq" % (_COLUMNS, work), WORK).fetchall()
            elif limit > 0:
                found += conn.execute(
                    "SELECT %s FROM detect_held WHERE owner IS NULL AND kind IN (%s) "
                    "ORDER BY seq LIMIT ?" % (_COLUMNS, work), WORK + (int(limit),)).fetchall()
            for part in _parts([int(row[0]) for row in found]):
                conn.execute(
                    "UPDATE detect_held SET owner = ?, claims = claims + 1 WHERE seq IN (%s)"
                    % ",".join("?" * len(part)), [owner.name] + part)
        rows = [self._row(row) for row in found]
        for row in rows:
            row["again"] = row["claims"] > 0
            row["owner"] = owner.name
        return sorted(rows, key=lambda row: row["seq"])

    def beat(self, owner: Claimant) -> None:
        """Say that a claimant is still here, so that its rows stay its own."""
        now = self._now()
        with self._changing() as conn:
            self._seen(conn, owner, now)

    def owns(self, owner: Claimant, seq: int) -> bool:
        """Whether a row is this claimant's now. It is not when another one took it
        over, and when it is gone because its outcome was recorded."""
        now = self._now()
        with self._changing() as conn:
            found = conn.execute("SELECT 1 FROM detect_held WHERE seq = ? AND owner = ?",
                                 (int(seq), owner.name)).fetchone() is not None
            if found:
                self._seen(conn, owner, now)
        return found

    def take(self, kind: str, sink_id: str, owner: Optional[Claimant] = None,
             most: Optional[int] = None) -> Tuple[Optional[str], List[Dict[str, Any]], int]:
        """The open rows of one sink are being sent: give them a batch. Returns the name
        of the batch, the alerts in it oldest first (at most `most`) and how many there
        are. Only the rows of `owner` are taken (the rows nobody holds without one), so
        what comes back is what this claimant may send; `(None, [], 0)` when that is
        nothing."""
        batch = os.urandom(8).hex()
        who, names = ("owner = ?", [owner.name]) if owner is not None else ("owner IS NULL", [])
        where = "kind = ? AND sink_id = ? AND batch IS NULL AND " + who
        values = [kind, str(sink_id)] + names
        now = self._now()
        with self._changing() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM detect_held WHERE " + where,
                                     values).fetchone()[0])
            if not total:
                return None, [], 0
            texts = conn.execute(
                "SELECT body FROM detect_held WHERE " + where + " ORDER BY seq"
                + (" LIMIT %d" % int(most) if most is not None else ""), values).fetchall()
            conn.execute("UPDATE detect_held SET batch = ? WHERE " + where, [batch] + values)
            if owner is not None:
                self._seen(conn, owner, now)
        return batch, [body for body in (_body(text[0]) for text in texts) if body], total

    def batch(self, batch: str, owner: Optional[Claimant] = None,
              most: Optional[int] = None) -> Tuple[List[Dict[str, Any]], int]:
        """The alerts of a batch that is being sent, oldest first (at most `most`), and
        how many there are: `([], 0)` when it is not this claimant's any more, or its
        outcome is recorded."""
        who, names = ("owner = ?", [owner.name]) if owner is not None else ("owner IS NULL", [])
        where = "batch = ? AND " + who
        values = [str(batch)] + names
        now = self._now()
        with self._changing() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM detect_held WHERE " + where,
                                     values).fetchone()[0])
            if not total:
                return [], 0
            texts = conn.execute(
                "SELECT body FROM detect_held WHERE " + where + " ORDER BY seq"
                + (" LIMIT %d" % int(most) if most is not None else ""), values).fetchall()
            if owner is not None:
                self._seen(conn, owner, now)
        return [body for body in (_body(text[0]) for text in texts) if body], total

    def alerts(self, batch: str) -> List[Dict[str, Any]]:
        """Every alert of a batch, oldest first, whoever holds it: for the one that
        records what became of the batch and so of each alert in it."""
        with self._changing() as conn:
            texts = conn.execute("SELECT body FROM detect_held WHERE batch = ? ORDER BY seq",
                                 (str(batch),)).fetchall()
        return [body for body in (_body(text[0]) for text in texts) if body]

    def free(self, seqs: Sequence[int], owner: Optional[Claimant] = None) -> int:
        """Give rows back by number: whoever claims next takes them. With `owner`, only
        the ones that are still that claimant's: a row another one took over meanwhile
        stays with it."""
        wanted = [int(seq) for seq in seqs]
        changed = 0
        if not wanted:
            return 0
        who, names = (" AND owner = ?", [owner.name]) if owner is not None else ("", [])
        with self._changing() as conn:
            for part in _parts(wanted):
                changed += conn.execute(
                    "UPDATE detect_held SET owner = NULL WHERE seq IN (%s)%s"
                    % (",".join("?" * len(part)), who), part + names).rowcount
        return int(changed)

    def release(self, owner: Claimant, whole: bool = True, busy: Optional[int] = None) -> int:
        """A claimant stops: its rows are free for the next one at once. `whole` is for
        one that sends nothing any more; it is then no longer written as here. Without
        it, a row that is being sent stays its own: the queued alert `busy` and every
        batch. Returns how many rows were given back."""
        with self._changing() as conn:
            if whole:
                changed = conn.execute("UPDATE detect_held SET owner = NULL WHERE owner = ?",
                                       (owner.name,)).rowcount
                conn.execute("DELETE FROM detect_claimants WHERE owner = ?", (owner.name,))
            else:
                changed = conn.execute(
                    "UPDATE detect_held SET owner = NULL WHERE owner = ? AND batch IS NULL "
                    "AND seq != ?", (owner.name, -1 if busy is None else int(busy))).rowcount
        return int(changed)

    # -- the end of a row ----------------------------------------------------------

    def settle(self, batch: str) -> int:
        """Remove the rows of a batch whose outcome is recorded, whoever holds them now:
        one that took them over meanwhile finds them gone and does not send them again.
        Returns how many."""
        with self._changing() as conn:
            return int(conn.execute("DELETE FROM detect_held WHERE batch = ?",
                                    (str(batch),)).rowcount)

    def drop(self, seqs: Sequence[int]) -> int:
        """Remove rows by number (a queued alert or a resolve a worker has finished
        with)."""
        wanted = [int(seq) for seq in seqs]
        removed = 0
        if not wanted:
            return 0
        with self._changing() as conn:
            for part in _parts(wanted):
                removed += conn.execute(
                    "DELETE FROM detect_held WHERE seq IN (%s)" % ",".join("?" * len(part)),
                    part).rowcount
        return int(removed)

    def forget(self, sink_id: Optional[str] = None) -> int:
        """Remove what is held for the digest and the summary of one sink (of every sink
        without a name): the sink is gone, or its state was reset. What waits for a
        worker stays."""
        with self._changing() as conn:
            if sink_id is None:
                found = conn.execute("DELETE FROM detect_held WHERE kind IN (?, ?)",
                                     (DIGEST, SUMMARY))
            else:
                found = conn.execute(
                    "DELETE FROM detect_held WHERE kind IN (?, ?) AND sink_id = ?",
                    (DIGEST, SUMMARY, str(sink_id)))
            return int(found.rowcount)

    def end(self, sink_id: str, owner: Optional[Claimant] = None) -> List[Dict[str, Any]]:
        """A sink is gone: remove what is held for its digest and its summary, and
        return the rows that were removed, oldest first, as `rows` gives them. With
        `owner` only that claimant's rows: what another one holds is that one's to
        account for. Called inside a transaction of the caller, the removal is kept or
        undone together with what the caller writes there, which is a record for every
        alert that will now not be sent."""
        who, names = (" AND owner = ?", [owner.name]) if owner is not None else ("", [])
        with self._changing() as conn:
            found = conn.execute(
                "SELECT %s FROM detect_held WHERE kind != ? AND sink_id = ?%s ORDER BY seq"
                % (_COLUMNS, who), [QUEUED, str(sink_id)] + names).fetchall()
            for part in _parts([int(row[0]) for row in found]):
                conn.execute("DELETE FROM detect_held WHERE seq IN (%s)"
                             % ",".join("?" * len(part)), part)
        return [self._row(row) for row in found]

    # -- looking -------------------------------------------------------------------

    def rows(self, kind: Optional[str] = None) -> List[Dict[str, Any]]:
        """Every row, oldest first: `seq`, `kind`, `sink_id`, `opened_at`, `batch` (None
        while the window is open), `body`, `at`, `owner` (None when nobody holds it) and
        `claims` (how often it was claimed). A body that cannot be read is `{}`."""
        with self._changing() as conn:
            if kind is None:
                found = conn.execute("SELECT %s FROM detect_held ORDER BY seq"
                                     % _COLUMNS).fetchall()
            else:
                found = conn.execute("SELECT %s FROM detect_held WHERE kind = ? ORDER BY seq"
                                     % _COLUMNS, (kind,)).fetchall()
        return [self._row(row) for row in found]

    def listed(self, kind: str, owner: Claimant) -> List[Tuple[int, str, float]]:
        """The rows of one kind that a claimant holds, oldest first and without what
        they hold: the number, the sink and `opened_at` of each. For a caller that
        goes through many rows and reads only some (`read`)."""
        with self._changing() as conn:
            found = conn.execute(
                "SELECT seq, sink_id, opened_at FROM detect_held WHERE owner = ? AND kind = ? "
                "ORDER BY seq", (owner.name, kind)).fetchall()
        return [(int(seq), str(sink_id), float(opened_at)) for seq, sink_id, opened_at in found]

    def read(self, owner: Claimant, seq: int) -> Optional[Dict[str, Any]]:
        """What one row holds, when it is this claimant's now; None when another one
        took it over or its outcome is recorded (`owns`). A body that cannot be read
        is `{}`."""
        now = self._now()
        with self._changing() as conn:
            found = conn.execute("SELECT body FROM detect_held WHERE seq = ? AND owner = ?",
                                 (int(seq), owner.name)).fetchone()
            if found is None:
                return None
            self._seen(conn, owner, now)
        return _body(found[0])

    def count(self, kind: Optional[str] = None) -> int:
        """How many rows there are, of one kind or of all."""
        with self._changing() as conn:
            if kind is None:
                found = conn.execute("SELECT COUNT(*) FROM detect_held").fetchone()
            else:
                found = conn.execute("SELECT COUNT(*) FROM detect_held WHERE kind = ?",
                                     (kind,)).fetchone()
        return int(found[0])

    def claimants(self) -> List[Dict[str, Any]]:
        """Who is written as holding rows: `owner`, `place`, `pid`, `seen`."""
        with self._changing() as conn:
            found = conn.execute("SELECT owner, place, pid, seen FROM detect_claimants "
                                 "ORDER BY owner").fetchall()
        return [{"owner": name, "place": place, "pid": pid, "seen": float(seen)}
                for name, place, pid, seen in found]
