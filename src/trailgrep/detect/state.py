"""What the detect service keeps beside the rules themselves.

    state = DetectState(os.path.join(data_dir, "detect.db"))     # or DetectState() in memory

One SQLite file with six things, all but the fifth keyed by rule id:

- **Runs.** The last evaluation time each rule finished, so that after a restart the
  evaluator knows which windows it missed (see `trailgrep.detect.evaluator`), and what the
  last catch-up of each rule did. Also the last run that something other than the
  evaluator's tick recorded for a rule (`save_runs`: the demo's replay of a seeded
  period), so that the rule's health knows it ran, also after a restart.
- **Versions.** The body of a rule after every change, with who made it and when. At most
  `MAX_VERSIONS` per rule; the oldest are dropped.
- **Overrides.** A severity and a dedup period that replace the rule's own without
  editing the rule, so they survive a pack upgrade and a rule sync.
- **Maintenance windows.** A rule or a whole pack is muted between two times.
- **Checks of past data.** The record of each bulk backtest (`trailgrep.detect.hunt`) and
  its result rows, so `GET /v1/rules/backtest/{id}` answers after a restart. The rows
  hold group values, which are event data: they are read only through `HuntJobs`, which
  the routes guard with the data scope the check was made under.
- **Stream buckets.** The per-minute buckets of the stream rules and the ids of the
  events counted in them, so that a restart does not empty them (`save_rollup`, read back
  with `rollup_meta`, `rollup_heads`, `rollup_minutes` and `rollup_ids`). The matcher
  decides what is written and what the bytes mean (`trailgrep.detect.stream`,
  `trailgrep.detect.rollup`); this file only stores them. They hold sample events, which
  are event data, and no route reads them.

These are kept outside the rule record on purpose: a rule record holds only rule keys, and
packs and syncs replace it as a whole. `forget(rule_id)` removes everything about a rule
that was deleted.

The file is not the metadata store: it has no audit of its own. The routes that change
overrides and maintenance windows are audited by the router.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from trailgrep.sqlitefile import wal_mode

__all__ = ["DetectState", "MAX_VERSIONS", "FILE_NAME", "open_state"]

FILE_NAME = "detect.db"
MAX_VERSIONS = 50
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS rule_runs ("
    "rule_id TEXT PRIMARY KEY, last_slot INTEGER, updated_at REAL NOT NULL DEFAULT 0, "
    "catch_up TEXT)",
    "CREATE TABLE IF NOT EXISTS rule_versions ("
    "rule_id TEXT NOT NULL, n INTEGER NOT NULL, store_version INTEGER, at TEXT, by TEXT, "
    "change TEXT, body TEXT NOT NULL, PRIMARY KEY (rule_id, n))",
    "CREATE TABLE IF NOT EXISTS rule_overrides ("
    "rule_id TEXT PRIMARY KEY, body TEXT NOT NULL, at TEXT, by TEXT)",
    "CREATE TABLE IF NOT EXISTS maintenance_windows ("
    "id TEXT PRIMARY KEY, scope TEXT NOT NULL, target TEXT NOT NULL, starts REAL NOT NULL, "
    "ends REAL NOT NULL, reason TEXT, by TEXT, at TEXT, agreed INTEGER NOT NULL DEFAULT 1)",
    "CREATE INDEX IF NOT EXISTS maintenance_target ON maintenance_windows (scope, target)",
    "CREATE TABLE IF NOT EXISTS rule_last_runs ("
    "rule_id TEXT PRIMARY KEY, at REAL NOT NULL, body TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS backtest_jobs ("
    "id TEXT PRIMARY KEY, state TEXT NOT NULL, created REAL NOT NULL, finished REAL, "
    "made_under TEXT, owner TEXT, head TEXT NOT NULL, rows TEXT)",
    "CREATE INDEX IF NOT EXISTS backtest_created ON backtest_jobs (created)",
    # What `new_value` rules have seen: one row per combination of field values.
    "CREATE TABLE IF NOT EXISTS seen_values ("
    "rule_id TEXT NOT NULL, key TEXT NOT NULL, scope TEXT NOT NULL DEFAULT '', "
    "first_seen REAL NOT NULL, last_seen REAL NOT NULL, shown TEXT, "
    "PRIMARY KEY (rule_id, key))",
    "CREATE TABLE IF NOT EXISTS seen_rules ("
    "rule_id TEXT PRIMARY KEY, body TEXT NOT NULL)",
    # The buckets of the stream rules: one row per rule and minute of event time.
    "CREATE TABLE IF NOT EXISTS rollup_rules ("
    "rule_id TEXT PRIMARY KEY, body TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS rollup_minutes ("
    "rule_id TEXT NOT NULL, minute INTEGER NOT NULL, body BLOB NOT NULL, "
    "PRIMARY KEY (rule_id, minute)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS rollup_ids ("
    "rule_id TEXT NOT NULL, minute INTEGER NOT NULL, body BLOB NOT NULL, "
    "PRIMARY KEY (rule_id, minute)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS rollup_meta ("
    "name TEXT PRIMARY KEY, body TEXT NOT NULL)",
)
_ROLLUP_TABLES = ("rollup_minutes", "rollup_ids", "rollup_rules")
#: How often the overrides and the maintenance windows were changed: one number in the
#: file, which a trigger raises in the statement that changes a row of either table. So
#: it goes up for every writer of the file, whichever process or method that is.
_REVISION_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS state_revision ("
    "id INTEGER PRIMARY KEY CHECK (id = 1), n INTEGER NOT NULL)",
    "INSERT OR IGNORE INTO state_revision (id, n) VALUES (1, 0)",
) + tuple(
    "CREATE TRIGGER IF NOT EXISTS revision_%s_%s AFTER %s ON %s "
    "BEGIN UPDATE state_revision SET n = n + 1 WHERE id = 1; END"
    % (table, event.lower(), event, table)
    for table in ("rule_overrides", "maintenance_windows")
    for event in ("INSERT", "UPDATE", "DELETE"))


def open_state(app: Any) -> "DetectState":
    """The state of an app: `<data_dir>/detect.db`, or in memory when the app has no data
    folder (then nothing survives a restart)."""
    config = getattr(app, "config", None) or {}
    data_dir = config.get("data_dir")
    if not data_dir:
        return DetectState()
    os.makedirs(str(data_dir), exist_ok=True)
    return DetectState(os.path.join(str(data_dir), FILE_NAME))


def _dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


class DetectState(object):
    """Safe to use from several threads. `revision` goes up with every change to the
    overrides or the maintenance windows, so a reader can tell when to look again. The
    number is kept in the file: a change that another process made to the same file
    raises it for this one too, which is how a server that evaluates rules learns of an
    override or a window that was set through another server on the data directory."""

    def __init__(self, path: str = ":memory:", max_versions: int = MAX_VERSIONS) -> None:
        self.path = path
        self.persistent = path != ":memory:"
        self.max_versions = max(2, int(max_versions))
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, timeout=30.0, isolation_level=None,
                                   check_same_thread=False)
        if self.persistent:
            wal_mode(self._db)
            self._db.execute("PRAGMA synchronous=NORMAL")
        for statement in _SCHEMA:
            self._db.execute(statement)
        # A file from before windows said whether their maker could promote: those
        # windows were made under the rule of that time and keep muting what they muted.
        if "agreed" not in [row[1] for row in self._db.execute(
                "PRAGMA table_info(maintenance_windows)")]:
            try:
                self._db.execute("ALTER TABLE maintenance_windows ADD COLUMN agreed "
                                 "INTEGER NOT NULL DEFAULT 1")
            except sqlite3.OperationalError:      # another process added it meanwhile
                pass
        for statement in _REVISION_SCHEMA:
            self._db.execute(statement)

    @property
    def revision(self) -> int:
        """How often the overrides and the maintenance windows were changed, by anyone
        who has the file open. Read from the file each time it is asked."""
        return int(self._all("SELECT n FROM state_revision WHERE id = 1")[0][0])

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _all(self, sql: str, args: Iterable[Any] = ()) -> List[tuple]:
        with self._lock:
            return self._db.execute(sql, tuple(args)).fetchall()

    def _run(self, sql: str, args: Iterable[Any] = ()) -> int:
        with self._lock:
            return self._db.execute(sql, tuple(args)).rowcount

    # -- runs --------------------------------------------------------------------

    def last_slots(self) -> Dict[str, int]:
        """Rule id -> the last evaluation time (epoch seconds) that rule finished."""
        return dict((rule_id, int(slot)) for rule_id, slot in self._all(
            "SELECT rule_id, last_slot FROM rule_runs WHERE last_slot IS NOT NULL"))

    def save_slots(self, slots: Dict[str, int], now: Optional[float] = None) -> None:
        """Remember the last finished evaluation time of several rules, in one write."""
        if not slots:
            return
        moment = time.time() if now is None else float(now)
        with self._lock:
            self._db.execute("BEGIN")
            try:
                for rule_id, slot in slots.items():
                    self._db.execute(
                        "INSERT INTO rule_runs (rule_id, last_slot, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(rule_id) DO UPDATE SET last_slot = excluded.last_slot, "
                        "updated_at = excluded.updated_at", (rule_id, int(slot), moment))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def save_runs(self, runs: Dict[str, Dict[str, Any]]) -> int:
        """Remember the last run of several rules that was not made by the evaluator's
        tick: rule id -> `{"time", "slot", "mode", "detections"}` with `time` in RFC 3339.
        `at` (epoch seconds of `time`) decides: an older run never replaces a newer
        one. Returns how many were written."""
        written = 0
        with self._lock:
            self._db.execute("BEGIN")
            try:
                for rule_id, (at, body) in runs.items():
                    written += self._db.execute(
                        "INSERT INTO rule_last_runs (rule_id, at, body) VALUES (?, ?, ?) "
                        "ON CONFLICT(rule_id) DO UPDATE SET at = excluded.at, "
                        "body = excluded.body WHERE excluded.at >= rule_last_runs.at",
                        (rule_id, float(at), _dump(body))).rowcount
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
        return written

    def last_runs(self) -> Dict[str, Dict[str, Any]]:
        """Rule id -> `{"at", "slot", "mode", "detections"}` of the newest run that is
        known: the evaluator's last finished evaluation (`mode` and `detections` are not
        kept for those and are None) or a run recorded with `save_runs`. `at` and `slot`
        are epoch seconds."""
        out: Dict[str, Dict[str, Any]] = {}
        for rule_id, slot, at in self._all(
                "SELECT rule_id, last_slot, updated_at FROM rule_runs "
                "WHERE last_slot IS NOT NULL"):
            out[rule_id] = {"at": float(at or slot), "slot": float(slot), "mode": None,
                            "detections": None}
        for rule_id, at, body in self._all("SELECT rule_id, at, body FROM rule_last_runs"):
            if rule_id in out and out[rule_id]["at"] > float(at):
                continue
            found = json.loads(body)
            out[rule_id] = {"at": float(at), "slot": found.get("slot_at", float(at)),
                            "mode": found.get("mode"), "detections": found.get("detections")}
        return out

    def catch_ups(self) -> Dict[str, Dict[str, Any]]:
        """Rule id -> what the last catch-up of that rule did."""
        out = {}
        for rule_id, text in self._all(
                "SELECT rule_id, catch_up FROM rule_runs WHERE catch_up IS NOT NULL"):
            try:
                out[rule_id] = json.loads(text)
            except ValueError:
                continue
        return out

    def save_catch_up(self, rule_id: str, report: Optional[Dict[str, Any]]) -> None:
        text = _dump(report) if report is not None else None
        self._run("INSERT INTO rule_runs (rule_id, catch_up) VALUES (?, ?) "
                  "ON CONFLICT(rule_id) DO UPDATE SET catch_up = excluded.catch_up",
                  (rule_id, text))

    # -- versions ----------------------------------------------------------------

    @staticmethod
    def _version(row: tuple, body: bool = True) -> Dict[str, Any]:
        out = {"version": row[0], "store_version": row[1], "at": row[2], "by": row[3],
               "change": row[4]}
        if body:
            out["body"] = json.loads(row[5])
        return out

    def record_version(self, rule_id: str, body: Dict[str, Any],
                       store_version: Optional[int] = None, at: Optional[str] = None,
                       by: Optional[str] = None, change: str = "update",
                       ignore: Iterable[str] = ()) -> Optional[Dict[str, Any]]:
        """Keep `body` as the newest version of a rule. Returns the new version without
        its body, or None when the newest kept version already holds this body (then only
        its store version is brought up to date). Keys named in `ignore` do not count
        when the two bodies are compared."""
        text = _dump(body)
        skip = frozenset(ignore)

        def same(stored: str) -> bool:
            if stored == text:
                return True
            if not skip:
                return False
            try:
                before = json.loads(stored)
            except ValueError:
                return False
            return isinstance(before, dict) and \
                {key: value for key, value in before.items() if key not in skip} == \
                {key: value for key, value in json.loads(text).items() if key not in skip}

        with self._lock:
            newest = self._db.execute(
                "SELECT n, body FROM rule_versions WHERE rule_id = ? ORDER BY n DESC LIMIT 1",
                (rule_id,)).fetchone()
            if newest is not None and same(newest[1]):
                self._db.execute("UPDATE rule_versions SET store_version = ? "
                                 "WHERE rule_id = ? AND n = ?",
                                 (store_version, rule_id, newest[0]))
                return None
            number = (newest[0] if newest is not None else 0) + 1
            self._db.execute(
                "INSERT INTO rule_versions (rule_id, n, store_version, at, by, change, body) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rule_id, number, store_version, at, by, change, text))
            self._db.execute("DELETE FROM rule_versions WHERE rule_id = ? AND n <= ?",
                             (rule_id, number - self.max_versions))
        return {"version": number, "store_version": store_version, "at": at, "by": by,
                "change": change}

    def versions(self, rule_id: str, bodies: bool = False) -> List[Dict[str, Any]]:
        """The kept versions of a rule, newest first."""
        rows = self._all("SELECT n, store_version, at, by, change, body FROM rule_versions "
                         "WHERE rule_id = ? ORDER BY n DESC", (rule_id,))
        return [self._version(row, bodies) for row in rows]

    def version(self, rule_id: str, number: int) -> Optional[Dict[str, Any]]:
        rows = self._all("SELECT n, store_version, at, by, change, body FROM rule_versions "
                         "WHERE rule_id = ? AND n = ?", (rule_id, int(number)))
        return self._version(rows[0]) if rows else None

    def version_marks(self) -> Dict[str, int]:
        """Rule id -> the store version its newest kept version was taken from."""
        out: Dict[str, int] = {}
        for rule_id, _, store_version in self._all(
                "SELECT rule_id, MAX(n), store_version FROM rule_versions GROUP BY rule_id"):
            if store_version is not None:
                out[rule_id] = int(store_version)
        return out

    # -- overrides ---------------------------------------------------------------

    def overrides(self) -> Dict[str, Dict[str, Any]]:
        """Rule id -> `{"severity"?, "dedup"?, "at", "by"}` for every rule with one."""
        out = {}
        for rule_id, text, at, by in self._all(
                "SELECT rule_id, body, at, by FROM rule_overrides"):
            try:
                body = json.loads(text)
            except ValueError:
                continue
            if isinstance(body, dict) and body:
                out[rule_id] = dict(body, at=at, by=by)
        return out

    def override(self, rule_id: str) -> Optional[Dict[str, Any]]:
        return self.overrides().get(rule_id)

    def set_override(self, rule_id: str, values: Dict[str, Any], at: Optional[str] = None,
                     by: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Replace the overrides of a rule. An empty mapping removes them."""
        values = dict((key, value) for key, value in values.items() if value is not None)
        with self._lock:
            if values:
                self._db.execute(
                    "INSERT INTO rule_overrides (rule_id, body, at, by) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(rule_id) DO UPDATE SET body = excluded.body, "
                    "at = excluded.at, by = excluded.by", (rule_id, _dump(values), at, by))
            else:
                self._db.execute("DELETE FROM rule_overrides WHERE rule_id = ?", (rule_id,))
        return dict(values, at=at, by=by) if values else None

    # -- maintenance windows ------------------------------------------------------

    @staticmethod
    def _window(row: tuple) -> Dict[str, Any]:
        return {"id": row[0], "scope": row[1], "target": row[2], "start": row[3],
                "end": row[4], "reason": row[5], "by": row[6], "at": row[7],
                "agreed": bool(row[8])}

    def add_window(self, scope: str, target: str, start: float, end: float,
                   reason: Optional[str] = None, by: Optional[str] = None,
                   at: Optional[str] = None, agreed: bool = True) -> Dict[str, Any]:
        """agreed: whoever makes the window has `rules:promote`. A window made without
        it never mutes an active rule (`trailgrep.detect.tuning.mutes`)."""
        if scope not in ("rule", "pack"):
            raise ValueError("scope must be rule or pack")
        identity = "mw_" + os.urandom(8).hex()
        with self._lock:
            self._db.execute(
                "INSERT INTO maintenance_windows (id, scope, target, starts, ends, reason, by, "
                "at, agreed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (identity, scope, target, float(start), float(end), reason, by, at,
                 1 if agreed else 0))
        return self._window((identity, scope, target, float(start), float(end), reason, by, at,
                             agreed))

    def windows(self, scope: Optional[str] = None, target: Optional[str] = None,
                after: Optional[float] = None) -> List[Dict[str, Any]]:
        """Maintenance windows, earliest start first. `after` leaves out the ones that
        ended at or before that time."""
        sql = ("SELECT id, scope, target, starts, ends, reason, by, at, agreed "
               "FROM maintenance_windows")
        clauses, args = [], []  # type: List[str], List[Any]
        for name, value in (("scope", scope), ("target", target)):
            if value is not None:
                clauses.append("%s = ?" % name)
                args.append(value)
        if after is not None:
            clauses.append("ends > ?")
            args.append(float(after))
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        return [self._window(row) for row in self._all(sql + " ORDER BY starts, id", args)]

    def window(self, identity: str) -> Optional[Dict[str, Any]]:
        rows = self._all("SELECT id, scope, target, starts, ends, reason, by, at, agreed "
                         "FROM maintenance_windows WHERE id = ?", (identity,))
        return self._window(rows[0]) if rows else None

    def end_window(self, identity: str, at: float) -> bool:
        """Make a window end at `at` when it would have ended later. What it muted
        before then stays muted."""
        with self._lock:
            changed = self._db.execute(
                "UPDATE maintenance_windows SET ends = ? WHERE id = ? AND ends > ?",
                (float(at), identity, float(at))).rowcount
        return bool(changed)

    def delete_window(self, identity: str) -> bool:
        with self._lock:
            removed = self._db.execute("DELETE FROM maintenance_windows WHERE id = ?",
                                       (identity,)).rowcount
        return bool(removed)

    # -- forgetting --------------------------------------------------------------

    def rule_ids(self) -> List[str]:
        """Every rule id this state holds something about."""
        found = set()
        for table in ("rule_runs", "rule_versions", "rule_overrides", "rule_last_runs",
                      "seen_rules", "rollup_rules"):
            found.update(row[0] for row in self._all("SELECT DISTINCT rule_id FROM %s" % table))
        found.update(row[0] for row in self._all(
            "SELECT DISTINCT target FROM maintenance_windows WHERE scope = 'rule'"))
        return sorted(found)

    def forget(self, rule_id: str, versions: bool = True) -> int:
        """Remove what is kept about one rule: its run state, overrides and maintenance
        windows, and its versions unless `versions` is false. Returns the rows removed."""
        removed = 0
        with self._lock:
            tables = ["rule_runs", "rule_overrides", "rule_last_runs", "seen_values",
                      "seen_rules"] + list(_ROLLUP_TABLES) \
                + (["rule_versions"] if versions else [])
            for table in tables:
                removed += self._db.execute("DELETE FROM %s WHERE rule_id = ?" % table,
                                            (rule_id,)).rowcount
            removed += self._db.execute(
                "DELETE FROM maintenance_windows WHERE scope = 'rule' AND target = ?",
                (rule_id,)).rowcount
        return removed

    def reset_runs(self, rule_id: str) -> int:
        """Forget only the run state of a rule: it is then evaluated as a new rule, with
        no catch-up."""
        return self._run("DELETE FROM rule_runs WHERE rule_id = ?", (rule_id,)) \
            + self._run("DELETE FROM rule_last_runs WHERE rule_id = ?", (rule_id,))

    # -- what new_value rules have seen ------------------------------------------

    def seen(self, rule_id: str) -> Tuple[Optional[Dict[str, Any]], List[tuple]]:
        """`(head, rows)` of one rule's seen-set: `head` is what `save_seen` was given
        (None when the rule has none yet), each row
        `(key, scope, first_seen, last_seen, shown)` with `shown` a list of values."""
        found = self._all("SELECT body FROM seen_rules WHERE rule_id = ?", (rule_id,))
        if not found:
            return None, []
        rows = [(key, scope, first, last, json.loads(shown) if shown else [])
                for key, scope, first, last, shown in self._all(
                    "SELECT key, scope, first_seen, last_seen, shown FROM seen_values "
                    "WHERE rule_id = ?", (rule_id,))]
        return json.loads(found[0][0]), rows

    def save_seen(self, rule_id: str, head: Dict[str, Any], changed: Iterable[tuple] = (),
                  removed: Iterable[str] = (), replace: bool = False) -> None:
        """Write a rule's seen-set: `head` (when it began, what it is keyed by), the rows
        that changed (as `seen` returns them) and the keys that went. `replace` drops
        every row first."""
        with self._lock:
            if replace:
                self._db.execute("DELETE FROM seen_values WHERE rule_id = ?", (rule_id,))
            self._db.executemany(
                "DELETE FROM seen_values WHERE rule_id = ? AND key = ?",
                [(rule_id, key) for key in removed])
            self._db.executemany(
                "INSERT OR REPLACE INTO seen_values (rule_id, key, scope, first_seen, "
                "last_seen, shown) VALUES (?, ?, ?, ?, ?, ?)",
                [(rule_id, key, scope, float(first), float(last), _dump(list(shown)))
                 for key, scope, first, last, shown in changed])
            self._db.execute("INSERT OR REPLACE INTO seen_rules (rule_id, body) VALUES (?, ?)",
                             (rule_id, _dump(head)))

    def drop_seen(self, rule_id: str) -> int:
        """Forget what a `new_value` rule has seen: it learns again from the start."""
        return self._run("DELETE FROM seen_values WHERE rule_id = ?", (rule_id,)) \
            + self._run("DELETE FROM seen_rules WHERE rule_id = ?", (rule_id,))

    # -- the buckets of stream rules ----------------------------------------------

    def rollup_meta(self) -> Optional[Dict[str, Any]]:
        """What the last `save_rollup` said about itself (when it was, by whom), or None
        when stream buckets were never written or the entry cannot be read."""
        found = self._all("SELECT body FROM rollup_meta WHERE name = 'meta'")
        if not found:
            return None
        try:
            meta = json.loads(found[0][0])
        except ValueError:
            return None
        return meta if isinstance(meta, dict) else None

    def rollup_heads(self) -> Dict[str, Dict[str, Any]]:
        """Rule id -> what was stored about the rule whose buckets these are."""
        out = {}
        for rule_id, text in self._all("SELECT rule_id, body FROM rollup_rules"):
            try:
                head = json.loads(text)
            except ValueError:
                head = None
            out[rule_id] = head if isinstance(head, dict) else {}
        return out

    def rollup_minutes(self, rule_id: str, floor: Optional[int] = None
                       ) -> List[Tuple[int, bytes]]:
        """`(minute, stored bytes)` of one rule, oldest first, from minute `floor` on."""
        return [(int(minute), bytes(body)) for minute, body in self._all(
            "SELECT minute, body FROM rollup_minutes WHERE rule_id = ? AND minute >= ? "
            "ORDER BY minute", (rule_id, -(1 << 62) if floor is None else int(floor)))]

    def rollup_ids(self, rule_id: str, floor: Optional[int] = None
                   ) -> List[Tuple[int, bytes]]:
        """`(minute, stored bytes)` of the event ids of one rule, from minute `floor` on."""
        return [(int(minute), bytes(body)) for minute, body in self._all(
            "SELECT minute, body FROM rollup_ids WHERE rule_id = ? AND minute >= ? "
            "ORDER BY minute", (rule_id, -(1 << 62) if floor is None else int(floor)))]

    def save_rollup(self, meta: Dict[str, Any], heads: Optional[Dict[str, Any]] = None,
                    minutes: Iterable[Tuple[str, int, bytes]] = (),
                    ids: Iterable[Tuple[str, int, bytes]] = (),
                    floors: Optional[Dict[str, int]] = None,
                    ids_floor: Optional[int] = None, wipe: Iterable[str] = (),
                    gone: Iterable[str] = (), sync: bool = True) -> None:
        """Write one flush of the stream buckets, all of it or none of it.

        meta: stored as it is; `rollup_meta` returns it.
        heads: rule id -> what to store about the rule.
        minutes, ids: `(rule id, minute, bytes)` rows that are new or changed.
        floors: rule id -> the minute before which that rule's rows are dropped.
        ids_floor: the minute before which the event ids of every rule are dropped.
        wipe: rules whose stored rows are all dropped first (they start again).
        gone: rules that are no longer stream rules: everything about them is dropped.
        sync: after the commit, move it from the write-ahead log into the file and sync
            both, so that a power failure does not take this flush back. A file in
            memory has nothing to sync."""
        gone = list(gone)
        with self._lock:
            self._db.execute("BEGIN")
            try:
                for rule_id in list(wipe) + gone:
                    for table in _ROLLUP_TABLES[:2]:
                        self._db.execute("DELETE FROM %s WHERE rule_id = ?" % table,
                                         (rule_id,))
                self._db.executemany("DELETE FROM rollup_rules WHERE rule_id = ?",
                                     [(rule_id,) for rule_id in gone])
                self._db.executemany(
                    "INSERT OR REPLACE INTO rollup_rules (rule_id, body) VALUES (?, ?)",
                    [(rule_id, _dump(head)) for rule_id, head in (heads or {}).items()])
                self._db.executemany(
                    "INSERT OR REPLACE INTO rollup_minutes (rule_id, minute, body) "
                    "VALUES (?, ?, ?)", minutes)
                self._db.executemany(
                    "INSERT OR REPLACE INTO rollup_ids (rule_id, minute, body) "
                    "VALUES (?, ?, ?)", ids)
                self._db.executemany(
                    "DELETE FROM rollup_minutes WHERE rule_id = ? AND minute < ?",
                    [(rule_id, int(floor)) for rule_id, floor in (floors or {}).items()])
                if ids_floor is not None:
                    self._db.execute("DELETE FROM rollup_ids WHERE minute < ?",
                                     (int(ids_floor),))
                self._db.execute(
                    "INSERT OR REPLACE INTO rollup_meta (name, body) VALUES ('meta', ?)",
                    (_dump(meta),))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            if sync and self.persistent:
                self._db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()

    def rollup_size(self) -> Dict[str, int]:
        """How much is stored: rules, rows and the bytes of their bodies."""
        out = {"rules": self._all("SELECT COUNT(*) FROM rollup_rules")[0][0]}
        for name, table in (("minutes", "rollup_minutes"), ("ids", "rollup_ids")):
            rows, size = self._all(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(body)), 0) FROM %s" % table)[0]
            out[name] = int(rows)
            out[name + "_bytes"] = int(size)
        return out

    def drop_rollup(self) -> int:
        """Forget the stored buckets of every stream rule: they all start empty at the
        next start. Returns the rows removed."""
        removed = 0
        with self._lock:
            for table in _ROLLUP_TABLES + ("rollup_meta",):
                removed += self._db.execute("DELETE FROM %s" % table).rowcount
        return removed

    # -- checks of past data -----------------------------------------------------

    @staticmethod
    def _job(row: tuple, rows: bool = False) -> Dict[str, Any]:
        out = {"id": row[0], "state": row[1], "created": row[2], "finished": row[3],
               "made_under": row[4], "owner": row[5], "head": json.loads(row[6])}
        if rows:
            out["rows"] = json.loads(row[7]) if row[7] is not None else None
        return out

    def save_job(self, job_id: str, state: str, created: float, finished: Optional[float],
                 made_under: Optional[str], owner: Optional[str], head: Dict[str, Any],
                 rows: Optional[List[Dict[str, Any]]] = None, takeover: bool = False) -> bool:
        """Write the record of one check, new or changed. `rows` None keeps the rows that
        are stored (a progress update does not have them). A record that exists is
        changed only by the `owner` that wrote it, unless `takeover`: so a check that was
        declared interrupted stays that way. Returns whether anything was written."""
        sql = ("INSERT INTO backtest_jobs (id, state, created, finished, made_under, owner, "
               "head, rows) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
               "state = excluded.state, finished = excluded.finished, owner = excluded.owner, "
               "head = excluded.head, rows = COALESCE(excluded.rows, backtest_jobs.rows)")
        if not takeover:
            sql += " WHERE backtest_jobs.owner IS excluded.owner"
        return bool(self._run(sql, (
            job_id, state, float(created), None if finished is None else float(finished),
            made_under, owner, _dump(head), None if rows is None else _dump(rows))))

    def job(self, job_id: str) -> Optional[Dict[str, Any]]:
        """One check with its result rows, or None."""
        found = self._all("SELECT id, state, created, finished, made_under, owner, head, rows "
                          "FROM backtest_jobs WHERE id = ?", (job_id,))
        return self._job(found[0], rows=True) if found else None

    def jobs(self, limit: Optional[int] = None, state: Optional[str] = None
             ) -> List[Dict[str, Any]]:
        """The checks, newest first, without their result rows."""
        sql = "SELECT id, state, created, finished, made_under, owner, head FROM backtest_jobs"
        args: List[Any] = []
        if state is not None:
            sql += " WHERE state = ?"
            args.append(state)
        sql += " ORDER BY created DESC, rowid DESC"
        if limit is not None:
            sql += " LIMIT ?"
            args.append(int(limit))
        return [self._job(row) for row in self._all(sql, args)]

    def prune_jobs(self, keep: int, before: float) -> int:
        """Drop the checks that are over and finished before `before`, and all but the
        newest `keep` of the rest. A running one is never dropped. Returns how many."""
        with self._lock:
            removed = self._db.execute(
                "DELETE FROM backtest_jobs WHERE state != 'running' AND "
                "COALESCE(finished, created) < ?", (float(before),)).rowcount
            removed += self._db.execute(
                "DELETE FROM backtest_jobs WHERE state != 'running' AND id NOT IN ("
                "SELECT id FROM backtest_jobs ORDER BY created DESC, rowid DESC LIMIT ?)",
                (max(0, int(keep)),)).rowcount
        return removed
