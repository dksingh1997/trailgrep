"""The metadata store: SQLite, one table per resource kind.

    store = Store("/var/lib/trailgrep/trailgrep.db")
    sink = store.create("sinks", {"name": "secops", "type": "slack",
                                  "config": {"webhook_url": "env:TRAILGREP_SECRET_SLACK"}},
                        actor=principal)
    store.update("sinks", sink.id, body, version=sink.version, actor=principal)

Rules that hold for every kind:

- Every mutating call runs in one transaction together with its audit event.
- Read calls never return a secret: secret fields come back as the redacted marker, and
  private fields (password and key hashes) are left out. `reveal()` is the only method
  that returns secret values; use it at the moment the secret is needed.
- `update`, `patch` and `delete` take the `version` the caller last read. A stale
  version fails with `VersionConflictError` and changes nothing.
"""

import copy
import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import (Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set,
                    Tuple)

from trailgrep import measurements
from trailgrep.core.tenancy import tenant_id
from trailgrep.sqlitefile import wal_mode

from . import validators as _validators  # noqa: F401  (registers the built-in hooks)
from .audit import AuditMixin
from .errors import (BusyError, DuplicateError, NotFoundError, SecretError, StoreError,
                     ValidationError,
                     VersionConflictError)
from .kinds import KINDS, KindSpec, ValidationContext, is_secret_key, kind_spec
from .records import (Page, Record, actor_dict, decode_cursor, encode_cursor,
                      filter_digest, new_id, timestamp)
from .schema import body_expr, create_kind_table, current_version, json_path, migrate
from .secrets import (SecretBox, SecretPolicy, decode_plain, del_path, encode_plain,
                      find_paths, get_path, is_encrypted, is_marker, is_reference, marker,
                      old_keys, path_text, set_path)
from .usage import UsageMixin

MAX_LIMIT = 1000
MAX_BODY_BYTES = 4 * 1024 * 1024
_COLUMNS = {"id": "id", "created_at": "created_at", "updated_at": "updated_at",
            "created_by": "created_by", "version": "version"}
_OPS = {"eq": "=", "ne": "!=", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
_MISSING = object()


_BUSY = ("Another change is still being written, so this one was not made. "
         "Try again in a moment.")


class Store(AuditMixin, UsageMixin):
    """Open (and migrate) the metadata database at `path`.

    path: a file path, or ":memory:" for a throwaway database shared by all threads.
    secret_key: overrides TRAILGREP_SECRET_KEY. env: the environment to read keys and
    `env:` references from (default `os.environ`). clock: returns epoch seconds; tests
    pass a fake. busy_timeout: seconds a writer waits for another writer.
    """

    def __init__(self, path: str, secret_key: Optional[str] = None,
                 env: Optional[Mapping[str, str]] = None,
                 clock: Optional[Callable[[], float]] = None, busy_timeout: float = 10.0,
                 secret_policy: Optional[SecretPolicy] = None,
                 migrations: Optional[Sequence[Any]] = None):
        self.path = str(path)
        self.env = os.environ if env is None else env
        self.tenant_id = tenant_id(self.env)
        self.clock = clock or time.time
        self.busy_timeout = busy_timeout
        if secret_key is not None:
            self.box = SecretBox(secret_key, old_keys(self.env.get("TRAILGREP_SECRET_KEY_OLD")))
        else:
            self.box = SecretBox.from_env(self.env)
        self.policy = secret_policy or SecretPolicy.from_env(self.env)
        self._memory = self.path == ":memory:"
        self._local = threading.local()
        #: The connection of every thread that opened one, with the thread.
        self._conns = []  # type: List[Tuple[threading.Thread, sqlite3.Connection]]
        self._conns_lock = threading.Lock()
        #: id(connection): how many blocks its thread is in that work on it now.
        self._busy = {}  # type: Dict[int, int]
        #: id(connection): a connection that was at work when the store was closed. Its
        #: thread closes it when it is done with what it does.
        self._late = {}  # type: Dict[int, sqlite3.Connection]
        self._memory_lock = threading.RLock()
        self._shared = None  # type: Optional[sqlite3.Connection]
        self._closed = False
        self._tables = set()  # type: Set[str]
        #: kind: the hooks called inside the transaction of every change (`on_change`).
        self._change_hooks = {}  # type: Dict[str, List[Callable[[Dict[str, Any]], Any]]]
        #: Hooks that raised. A hook fails the change it was told about only when it was
        #: registered with `must`.
        self.change_hook_errors = 0
        #: The hooks that fail the change when they raise (`on_change(..., must=True)`).
        self._must_hooks = []  # type: List[Callable[[Dict[str, Any]], Any]]
        if not self._memory:
            folder = os.path.dirname(os.path.abspath(self.path))
            os.makedirs(folder, exist_ok=True)
        conn = self._conn()
        try:
            conn.execute("SELECT json_extract('{\"a\": 1}', '$.a')").fetchone()
        except sqlite3.OperationalError:
            raise StoreError("this SQLite build has no JSON functions; Trailgrep needs "
                             "SQLite 3.38 or newer")
        try:
            self.applied_migrations = migrate(conn, timestamp(self.clock()), migrations,
                                              tenant=self.tenant_id)
            self._ensure_tables(conn)
        except Exception:
            self.close()
            raise

    # --- connections and transactions ---------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=self.busy_timeout, isolation_level=None,
                               check_same_thread=False)
        conn.execute("PRAGMA busy_timeout = %d" % int(self.busy_timeout * 1000))
        conn.execute("PRAGMA foreign_keys = ON")
        if not self._memory:
            # Processes that start together on a new data directory all ask for WAL
            # mode, and whoever does not come first is refused at once: `wal_mode`
            # asks again until the busy timeout set above is over.
            wal_mode(conn)
            conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def _conn(self) -> sqlite3.Connection:
        """This thread's connection (one shared connection for ":memory:")."""
        if self._closed:
            # A thread that was at work when the store was closed ends what it does.
            conn = None if self._memory else getattr(self._local, "conn", None)
            if conn is None or not self._busy.get(id(conn)):
                raise StoreError("store is closed")
            return conn
        if self._memory:
            if self._shared is None:
                self._shared = self._connect()
            return self._shared
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
            # A server answers every request on a thread of its own. The connections of
            # the threads that have ended are closed here: kept, each would hold the
            # database file open for as long as the process runs.
            with self._conns_lock:
                ended = [old for thread, old in self._conns if not thread.is_alive()]
                self._conns = [(thread, old) for thread, old in self._conns
                               if thread.is_alive()]
                self._conns.append((threading.current_thread(), conn))
            for old in ended:
                try:
                    old.close()
                except sqlite3.Error:
                    pass
        return conn

    def close(self) -> None:
        """Close every connection this store opened, on any thread.

        A connection another thread is at work on is not closed under it: SQLite does
        not allow that, and the process would end with it. That thread ends what it
        does (a transaction it is in is committed or undone as it would have been),
        closes the connection itself and is told "store is closed" when it asks for
        the store again. Nothing new is begun once this was called."""
        # In memory there is one connection for all threads, and a thread that works on
        # it holds the lock: the close waits for it, for as long as a writer would.
        held = self._memory and self._memory_lock.acquire(
            timeout=max(0.0, float(self.busy_timeout)))
        try:
            with self._conns_lock:
                self._closed = True
                opened, self._conns = self._conns, []
                conns = []
                for _thread, conn in opened:
                    if self._busy.get(id(conn)):
                        self._late[id(conn)] = conn
                    else:
                        conns.append(conn)
            shared, self._shared = self._shared, None
            if shared is not None:
                self._shut(shared)
        finally:
            if held:
                self._memory_lock.release()
        for conn in conns:
            self._shut(conn)

    @staticmethod
    def _shut(conn: sqlite3.Connection) -> None:
        try:
            conn.close()
        except sqlite3.Error:
            pass

    @contextmanager
    def _using(self) -> Iterator[sqlite3.Connection]:
        """This thread's connection, for a block that works on it. `close` on another
        thread leaves the connection open until the block is over; then it is closed
        here."""
        conn = self._conn()
        if self._memory:
            yield conn
            return
        key = id(conn)
        with self._conns_lock:
            if self._closed and not self._busy.get(key):
                raise StoreError("store is closed")
            self._busy[key] = self._busy.get(key, 0) + 1
        try:
            yield conn
        finally:
            late = None
            with self._conns_lock:
                left = self._busy.get(key, 1) - 1
                if left > 0:
                    self._busy[key] = left
                else:
                    self._busy.pop(key, None)
                    late = self._late.pop(key, None)
            if late is not None:
                self._shut(late)

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    @contextmanager
    def transaction(self, wait: bool = True) -> Iterator[sqlite3.Connection]:
        """Group several calls into one atomic change.

        Nested use is allowed: an inner block that raises undoes only its own work if
        the outer block catches the error.

        One writer works at a time. A block that is still waiting for another writer
        when the busy timeout runs out raises `BusyError` and has changed nothing.
        wait=False gives up at once instead of waiting; it only matters for the
        outermost block.
        """
        with self._using() as conn:
            with self._transaction(conn, wait) as conn:
                yield conn

    @contextmanager
    def _transaction(self, conn: sqlite3.Connection, wait: bool) -> Iterator[sqlite3.Connection]:
        depth = getattr(self._local, "depth", 0)
        if depth == 0:
            timing = measurements.LockTiming("metadata")
            if self._memory and not self._memory_lock.acquire(blocking=wait):
                timing.acquired(False)
                raise BusyError(_BUSY)
            try:
                self._begin(conn, wait)
            except BaseException as err:
                if self._memory:
                    self._memory_lock.release()
                if isinstance(err, BusyError):
                    timing.acquired(False)
                raise
            timing.acquired()
        else:
            conn.execute("SAVEPOINT nested_%d" % depth)
        self._local.depth = depth + 1
        try:
            yield conn
        except BaseException:
            self._local.depth = depth
            if depth == 0:
                try:
                    conn.execute("ROLLBACK")
                finally:
                    if self._memory:
                        self._memory_lock.release()
            else:
                conn.execute("ROLLBACK TO nested_%d" % depth)
                conn.execute("RELEASE nested_%d" % depth)
            raise
        else:
            self._local.depth = depth
            if depth == 0:
                try:
                    conn.execute("COMMIT")
                finally:
                    if self._memory:
                        self._memory_lock.release()
            else:
                conn.execute("RELEASE nested_%d" % depth)
        finally:
            if depth == 0:
                timing.released()

    def _begin(self, conn: sqlite3.Connection, wait: bool) -> None:
        """Take the write lock, or raise `BusyError` when another writer keeps it."""
        if not wait:
            conn.execute("PRAGMA busy_timeout = 0")
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as err:
            text = str(err).lower()
            if "locked" in text or "busy" in text:
                raise BusyError(_BUSY)
            raise
        finally:
            if not wait:
                conn.execute("PRAGMA busy_timeout = %d" % int(self.busy_timeout * 1000))

    @contextmanager
    def _reading(self) -> Iterator[sqlite3.Connection]:
        if self._memory:
            with self._memory_lock:
                yield self._conn()
        else:
            with self._using() as conn:
                yield conn

    def _ensure_tables(self, conn: sqlite3.Connection) -> None:
        """Give kinds registered by other packages their table, and a table that is older
        than an index its kind declares that index. Both are made under the write lock
        and only if they are not there, so two processes that start together do it once;
        a database written before the index was declared gets it at its next start."""
        have = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        indexed = {}  # type: Dict[str, str]
        for table, sql in conn.execute(
                "SELECT tbl_name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL"):
            indexed[table] = indexed.get(table, "") + sql + "\n"
        for spec in list(KINDS.values()):
            if spec.table not in have or any(
                    "(%s)" % body_expr(field) not in indexed.get(spec.table, "")
                    for field in spec.indexed):
                with self.transaction() as tx:
                    create_kind_table(tx, spec.table, spec.indexed)
                have.add(spec.table)
        self._tables = have

    def _spec(self, kind: str) -> KindSpec:
        """The description of a kind, with its table in place.

        A package may register its kinds after this store was opened (a lazy import does
        it); such a kind gets its table the first time it is used.
        """
        spec = kind_spec(kind)
        if spec.table not in self._tables:
            inside = getattr(self._local, "depth", 0) > 0
            with self.transaction() as conn:
                create_kind_table(conn, spec.table, spec.indexed)
            if not inside:
                # Committed. Inside a caller's transaction the table may yet be undone
                # with it, so it is not remembered and is checked again next time.
                self._tables.add(spec.table)
        return spec

    def schema_version(self) -> int:
        with self._reading() as conn:
            return current_version(conn)

    def now(self) -> float:
        return float(self.clock())

    # --- body handling ---------------------------------------------------------------

    def _secret_paths(self, spec: KindSpec, body: Any) -> List[Tuple[Any, ...]]:
        if not spec.secrets and not spec.secret_scan:
            return []
        return find_paths(body, spec.secrets, spec.secret_scan,
                          is_secret_key if spec.secret_scan else None)

    @staticmethod
    def _aad(spec: KindSpec, record_id: str, path: Tuple[Any, ...]) -> str:
        return "%s/%s/%s" % (spec.name, record_id, path_text(path))

    def _public(self, spec: KindSpec, stored: Dict[str, Any],
                private: bool = False) -> Dict[str, Any]:
        """The body a read call returns: secrets as markers, private fields dropped."""
        body = copy.deepcopy(stored)
        for path in self._secret_paths(spec, body):
            set_path(body, path, marker(get_path(body, path)))
        if not private:
            for path in spec.private_paths():
                del_path(body, path)
        return body

    def _prepare(self, spec: KindSpec, record_id: str, incoming: Any,
                 stored: Optional[Dict[str, Any]], internal: bool, op: str) -> Dict[str, Any]:
        """Validate an incoming body and turn it into the form kept in the database."""
        if not isinstance(incoming, dict):
            raise ValidationError("%s body must be a JSON object" % spec.singular)
        body = copy.deepcopy(incoming)
        if spec.id_from:
            body.setdefault(spec.id_from, record_id)
            if body[spec.id_from] != record_id:
                raise ValidationError(
                    "%s cannot be changed: it is the %s's id" % (spec.id_from, spec.singular),
                    field=spec.id_from)
        for path in spec.private_paths():
            if not internal:
                if get_path(body, path, _MISSING) is not _MISSING:
                    raise ValidationError("%s is managed by the server and cannot be set"
                                          % path_text(path), field=path_text(path))
                kept = get_path(stored, path, _MISSING) if stored is not None else _MISSING
                if kept is not _MISSING and len(path) == 1:
                    body[path[0]] = copy.deepcopy(kept)
        if stored is not None:
            for path in spec.volatile_paths():
                kept = get_path(stored, path, _MISSING)
                if len(path) != 1:
                    continue
                if kept is _MISSING:
                    body.pop(path[0], None)
                else:
                    body[path[0]] = copy.deepcopy(kept)
        for path in self._secret_paths(spec, body):
            value = get_path(body, path)
            if is_marker(value):
                kept = get_path(stored, path) if stored is not None else None
                if kept is None:
                    del_path(body, path)
                else:
                    set_path(body, path, kept)
            elif value == "":
                del_path(body, path)
        context = ValidationContext(self, spec.name, record_id, stored, op)
        for hook in spec.validators:
            hook(body, context)
        for path in self._secret_paths(spec, body):
            value = get_path(body, path)
            kept = get_path(stored, path) if stored is not None else None
            if kept is not None and value == kept and (is_encrypted(kept) or is_reference(kept)):
                continue
            if is_reference(value):
                self.policy.check(value)
                continue
            set_path(body, path, self.box.encrypt(encode_plain(value),
                                                  self._aad(spec, record_id, path)))
        encoded = json.dumps(body, separators=(",", ":"), sort_keys=True)
        if len(encoded) > MAX_BODY_BYTES:
            raise ValidationError("%s body is larger than %d bytes"
                                  % (spec.singular, MAX_BODY_BYTES))
        return body

    @staticmethod
    def _ukey(spec: KindSpec, body: Dict[str, Any]) -> Optional[str]:
        if not spec.unique:
            return None
        value = body.get(spec.unique)
        if not isinstance(value, str) or not value:
            raise ValidationError("%s needs a non-empty %s" % (spec.singular, spec.unique),
                                  field=spec.unique)
        return value.casefold() if spec.fold_unique else value

    def _row(self, conn: sqlite3.Connection, spec: KindSpec, record_id: str) -> Optional[tuple]:
        return conn.execute(
            "SELECT seq, id, body, version, created_at, updated_at, created_by FROM %s "
            "WHERE id = ?" % spec.table, (record_id,)).fetchone()

    def _need_row(self, conn: sqlite3.Connection, spec: KindSpec, record_id: str) -> tuple:
        row = self._row(conn, spec, record_id) if isinstance(record_id, str) else None
        if row is None:
            raise NotFoundError("no %s with id %r" % (spec.singular, record_id),
                                kind=spec.name, id=str(record_id))
        return row

    def _record(self, spec: KindSpec, row: tuple, private: bool = False) -> Record:
        return Record(row[1], spec.name, self._public(spec, json.loads(row[2]), private),
                      row[3], row[4], row[5], row[6])

    @staticmethod
    def _check_version(spec: KindSpec, row: tuple, version: Optional[int]) -> None:
        if version is None:
            return
        if isinstance(version, bool) or not isinstance(version, int):
            raise ValidationError("version must be an integer", field="version")
        if version != row[3]:
            raise VersionConflictError(
                "%s %s was changed by someone else: you sent version %d, the current "
                "version is %d; read it again and retry"
                % (spec.singular, row[1], version, row[3]), expected=version, actual=row[3])

    # --- create, read ------------------------------------------------------------------

    def create(self, kind: str, body: Dict[str, Any], actor: Any = None,
               id: Optional[str] = None, internal: bool = False) -> Record:
        """Insert a record. Raises DuplicateError when the id or unique name is taken.

        id: only for kinds whose ids the caller chooses (rules, roles, indexes,
        settings, detections). internal: allow private fields such as password hashes;
        only `trailgrep.auth` sets this.
        """
        spec = self._spec(kind)
        who = actor_dict(actor)
        if not isinstance(body, dict):
            raise ValidationError("%s body must be a JSON object" % spec.singular)
        if spec.id_from and id is None:
            id = body.get(spec.id_from)
            if not isinstance(id, str) or not id:
                raise ValidationError("%s needs a non-empty %s" % (spec.singular, spec.id_from),
                                      field=spec.id_from)
        if spec.id_fn and id is None:
            id = spec.id_fn(body)
        if id is not None:
            if not spec.client_ids:
                raise ValidationError("%s ids are assigned by the server" % spec.singular,
                                      field="id")
            if not isinstance(id, str) or not id or len(id) > 255 or id != id.strip():
                raise ValidationError("id must be a non-empty string of at most 255 "
                                      "characters", field="id")
        record_id = id or new_id(spec.prefix, self.now())
        with self.transaction() as conn:
            stored = self._prepare(spec, record_id, body, None, internal, "create")
            now_text = timestamp(self.now())
            try:
                conn.execute(
                    "INSERT INTO %s (id, ukey, body, version, created_at, updated_at, "
                    "created_by) VALUES (?, ?, ?, 1, ?, ?, ?)" % spec.table,
                    (record_id, self._ukey(spec, stored),
                     json.dumps(stored, separators=(",", ":")), now_text, now_text,
                     who["id"]))
            except sqlite3.IntegrityError:
                raise self._duplicate(conn, spec, record_id, stored)
            self._audit_change(conn, who, "create", spec, record_id, None, stored)
            self._changed("create", spec, record_id, None, stored, who)
            return self._record(spec, self._need_row(conn, spec, record_id))

    def _duplicate(self, conn: sqlite3.Connection, spec: KindSpec, record_id: str,
                   body: Dict[str, Any]) -> DuplicateError:
        if self._row(conn, spec, record_id) is not None:
            return DuplicateError("a %s with id %r already exists" % (spec.singular, record_id),
                                  field="id")
        shown = "that value" if spec.unique in spec.private else repr(body.get(spec.unique))
        return DuplicateError("a %s with %s %s already exists"
                              % (spec.singular, spec.unique, shown), field=spec.unique)

    def get(self, kind: str, id: str, private: bool = False) -> Record:
        """Read one record. Secrets are redacted; `private=True` adds private fields."""
        spec = self._spec(kind)
        with self._reading() as conn:
            return self._record(spec, self._need_row(conn, spec, id), private)

    def find(self, kind: str, id: str, private: bool = False) -> Optional[Record]:
        """Like `get`, but returns None instead of raising when there is no record."""
        try:
            return self.get(kind, id, private)
        except NotFoundError:
            return None

    def exists(self, kind: str, id: str) -> bool:
        spec = self._spec(kind)
        with self._reading() as conn:
            return isinstance(id, str) and self._row(conn, spec, id) is not None

    def get_by_unique(self, kind: str, value: str, private: bool = False) -> Optional[Record]:
        """Look a record up by its unique field (name, username, key hash). None if absent."""
        spec = self._spec(kind)
        if not isinstance(value, str) or not value:
            return None
        if spec.id_from:
            return self.find(kind, value, private)
        if not spec.unique:
            raise ValidationError("%s has no unique field" % spec.singular)
        key = value.casefold() if spec.fold_unique else value
        with self._reading() as conn:
            row = conn.execute(
                "SELECT seq, id, body, version, created_at, updated_at, created_by FROM %s "
                "WHERE ukey = ?" % spec.table, (key,)).fetchone()
        return None if row is None else self._record(spec, row, private)

    get_by_name = get_by_unique

    def reveal(self, kind: str, id: str,
               unread: Optional[Dict[Tuple[Any, ...], SecretError]] = None) -> Record:
        """Read one record with its secrets decrypted or resolved, and private fields.

        This is the only call that returns secret values. Use it right before the
        secret is needed (sending to a sink, calling a vendor API) and do not log or
        return the result. Raises SecretError when a secret cannot be read.

        unread: a dict to collect the secrets that cannot be read, for a record that
        keeps several things with a secret each. With it nothing is raised: such a
        secret stays in the body as it is stored (the reference, or the encrypted
        text, never a value) and its path maps to the error.
        """
        spec = self._spec(kind)
        with self._reading() as conn:
            row = self._need_row(conn, spec, id)
        body = json.loads(row[2])
        for path in self._secret_paths(spec, body):
            value = get_path(body, path)
            try:
                if is_encrypted(value):
                    plain = self.box.decrypt(value, self._aad(spec, row[1], path))
                    set_path(body, path, decode_plain(plain))
                elif is_reference(value):
                    set_path(body, path, self.policy.resolve(value, self.env))
            except SecretError as err:
                if unread is None:
                    raise
                unread[path] = err
        return Record(row[1], spec.name, body, row[3], row[4], row[5], row[6])

    # --- change hooks ------------------------------------------------------------------

    def on_change(self, kind: str, hook: Callable[[Dict[str, Any]], Any],
                  must: bool = False) -> None:
        """Call `hook(change)` for every create, update and delete of a record of `kind`.

        The hook runs inside the transaction of the change, on the thread that makes
        it: what the hook writes to this store (an outbox row, say) is committed with
        the change and undone with it. `change` is `{"op", "kind", "id", "before",
        "after", "actor"}`; the bodies are the public form (secrets as markers, private
        fields dropped) and `before` or `after` is None for a create or a delete. A hook
        that raises is counted (`change_hook_errors`) and the change still goes through.
        `touch` (volatile bookkeeping) calls no hook.

        must: the hook writes what has to be written with the change or not at all (an
        outbox row that says the change is to be told). When such a hook raises, the
        change fails: the error leaves the call that made the change, and the change is
        undone with everything its hooks wrote.
        """
        self._spec(kind)
        if not callable(hook):
            raise TypeError("a change hook is a callable")
        self._change_hooks.setdefault(kind, []).append(hook)
        if must:
            self._must_hooks.append(hook)

    def _changed(self, op: str, spec: KindSpec, record_id: str,
                 old: Optional[Dict[str, Any]], new: Optional[Dict[str, Any]],
                 who: Dict[str, Any]) -> None:
        hooks = self._change_hooks.get(spec.name)
        if not hooks:
            return
        change = {"op": op, "kind": spec.name, "id": record_id,
                  "before": self._public(spec, old) if old is not None else None,
                  "after": self._public(spec, new) if new is not None else None,
                  "actor": dict(who)}
        for hook in list(hooks):
            try:
                with self.transaction():       # a savepoint: a failed hook leaves nothing
                    hook(change)
            except Exception:  # noqa: BLE001 - a listener must not fail the change
                self.change_hook_errors += 1
                if any(hook is found for found in self._must_hooks):
                    raise                      # unless the change is not whole without it

    # --- update, delete ----------------------------------------------------------------

    def _write(self, conn: sqlite3.Connection, spec: KindSpec, row: tuple,
               new_body: Dict[str, Any], who: Dict[str, Any], internal: bool,
               detail: Optional[Dict[str, Any]] = None) -> Record:
        old = json.loads(row[2])
        for guard in spec.guards:
            guard(old, ValidationContext(self, spec.name, row[1], old, "update"))
        stored = self._prepare(spec, row[1], new_body, old, internal, "update")
        try:
            conn.execute(
                "UPDATE %s SET ukey = ?, body = ?, version = version + 1, updated_at = ? "
                "WHERE id = ?" % spec.table,
                (self._ukey(spec, stored), json.dumps(stored, separators=(",", ":")),
                 timestamp(self.now()), row[1]))
        except sqlite3.IntegrityError:
            raise self._duplicate(conn, spec, "", stored)
        self._audit_change(conn, who, "update", spec, row[1], old, stored, detail)
        self._changed("update", spec, row[1], old, stored, who)
        return self._record(spec, self._need_row(conn, spec, row[1]))

    def update(self, kind: str, id: str, body: Dict[str, Any], version: Optional[int] = None,
               actor: Any = None, internal: bool = False) -> Record:
        """Replace a record's body.

        version: the version you read. If the record changed since, nothing is written
        and VersionConflictError is raised. None skips the check (last writer wins).
        A secret field sent back as the redacted marker keeps its stored value.
        """
        spec = self._spec(kind)
        who = actor_dict(actor)
        with self.transaction() as conn:
            row = self._need_row(conn, spec, id)
            self._check_version(spec, row, version)
            return self._write(conn, spec, row, body, who, internal)

    def patch(self, kind: str, id: str, changes: Dict[str, Any],
              version: Optional[int] = None, actor: Any = None,
              internal: bool = False) -> Record:
        """Merge `changes` into the body (JSON merge patch: null removes a key)."""
        spec = self._spec(kind)
        who = actor_dict(actor)
        if not isinstance(changes, dict):
            raise ValidationError("changes must be a JSON object")
        with self.transaction() as conn:
            row = self._need_row(conn, spec, id)
            self._check_version(spec, row, version)
            merged = _merge(self._public(spec, json.loads(row[2]), private=internal), changes)
            return self._write(conn, spec, row, merged, who, internal)

    def mutate(self, kind: str, id: str, change: Callable[[Dict[str, Any]], Any],
               actor: Any = None, internal: bool = False,
               detail: Optional[Dict[str, Any]] = None) -> Record:
        """Read, change and write one record atomically.

        `change` receives the body (secrets as markers; private fields when internal)
        and either edits it in place or returns a new body. No version is needed: the
        write lock is held from the read to the write.
        """
        spec = self._spec(kind)
        who = actor_dict(actor)
        with self.transaction() as conn:
            row = self._need_row(conn, spec, id)
            body = self._public(spec, json.loads(row[2]), private=internal)
            result = change(body)
            return self._write(conn, spec, row, body if result is None else result, who,
                               internal, detail)

    def delete(self, kind: str, id: str, version: Optional[int] = None,
               actor: Any = None, detail: Optional[Dict[str, Any]] = None) -> Record:
        """Remove a record and return what was removed (redacted)."""
        spec = self._spec(kind)
        who = actor_dict(actor)
        with self.transaction() as conn:
            row = self._need_row(conn, spec, id)
            self._check_version(spec, row, version)
            old = json.loads(row[2])
            for guard in spec.guards:
                guard(old, ValidationContext(self, spec.name, row[1], old, "delete"))
            conn.execute("DELETE FROM %s WHERE id = ?" % spec.table, (row[1],))
            self._audit_change(conn, who, "delete", spec, row[1], old, None, detail)
            self._changed("delete", spec, row[1], old, None, who)
            return self._record(spec, row)

    def touch(self, kind: str, id: str, changes: Dict[str, Any], wait: bool = True) -> bool:
        """Set volatile bookkeeping fields (last used, last seen, login counters).

        Only fields the kind declares volatile may be set. The version does not change
        and no audit event is written, so frequent touches neither flood the audit log
        nor make an administrator's edit fail with a version conflict. Returns False
        when the record no longer exists.

        wait=False is for a note that is not worth holding a request up for, such as
        when a session or a key was last seen: while another writer has the database
        the note is skipped, and the call returns False at once.
        """
        spec = self._spec(kind)
        for name in changes:
            if name not in spec.volatile:
                raise ValidationError("%s is not a volatile field of %s"
                                      % (name, spec.singular), field=name)
        try:
            return self._touch(spec, id, changes, wait)
        except BusyError:
            if wait:
                raise
            return False

    def _touch(self, spec: KindSpec, id: str, changes: Dict[str, Any], wait: bool) -> bool:
        with self.transaction(wait) as conn:
            row = self._row(conn, spec, id) if isinstance(id, str) else None
            if row is None:
                return False
            body = json.loads(row[2])
            for name, value in changes.items():
                if value is None:
                    body.pop(name, None)
                else:
                    body[name] = value
            conn.execute("UPDATE %s SET body = ? WHERE id = ?" % spec.table,
                         (json.dumps(body, separators=(",", ":")), row[1]))
            return True

    # --- list --------------------------------------------------------------------------

    def _filter_sql(self, spec: KindSpec, filters: Optional[Mapping[str, Any]],
                    private: bool) -> Tuple[str, List[Any]]:
        clauses = []  # type: List[str]
        params = []  # type: List[Any]
        for field, condition in (filters or {}).items():
            if field in _COLUMNS:
                expr = _COLUMNS[field]
            else:
                try:
                    expr = body_expr(field)
                except (ValueError, AttributeError):
                    raise ValidationError("cannot filter on %r" % (field,), field=str(field))
                if not private and self._hidden_field(spec, field):
                    raise ValidationError("cannot filter on %s: it is a secret or private "
                                          "field" % field, field=field)
            if isinstance(condition, Mapping):
                for op, value in condition.items():
                    if op in _OPS:
                        clauses.append("%s %s ?" % (expr, _OPS[op]))
                        params.append(_scalar(value, field))
                    elif op == "in":
                        clause, values = _any_of(expr, value, field)
                        clauses.append(clause)
                        params.extend(values)
                    elif op == "prefix":
                        clauses.append("substr(%s, 1, ?) = ?" % expr)
                        params.extend([len(str(value)), str(value)])
                    elif op == "exists":
                        clauses.append("%s IS %s NULL" % (expr, "NOT" if value else ""))
                    elif op == "contains" and field not in _COLUMNS:
                        # The field is a list in the body, and this is one of its values.
                        clauses.append("EXISTS (SELECT 1 FROM json_each(body, '%s') "
                                       "WHERE json_each.value = ?)" % json_path(field))
                        params.append(_scalar(value, field))
                    else:
                        raise ValidationError(
                            "unknown filter operator %r on %s; use eq, ne, gt, gte, lt, "
                            "lte, in, prefix, exists or contains (a list in the body)"
                            % (op, field), field=field)
            elif isinstance(condition, (list, tuple, set, frozenset)):
                clause, values = _any_of(expr, condition, field)
                clauses.append(clause)
                params.extend(values)
            elif condition is None:
                clauses.append("%s IS NULL" % expr)
            else:
                clauses.append("%s = ?" % expr)
                params.append(_scalar(condition, field))
        return " AND ".join(clauses), params

    def _hidden_field(self, spec: KindSpec, field: str) -> bool:
        parts = tuple(field.split("."))
        for path in spec.private_paths():
            if parts[:len(path)] == path:
                return True
        probe = {}  # type: Dict[str, Any]
        node = probe
        for part in parts[:-1]:
            node[part] = {}
            node = node[part]
        node[parts[-1]] = "x"
        hidden = self._secret_paths(spec, probe)
        return any(parts[:len(path)] == tuple(str(item) for item in path) for path in hidden)

    def list(self, kind: str, filters: Optional[Mapping[str, Any]] = None, limit: int = 100,
             cursor: Optional[str] = None, order: str = "asc", private: bool = False) -> Page:
        """List records in creation order, one page at a time.

        filters: {field: value} for equality, {field: [a, b]} for any-of, or
        {field: {"gte": x, "lt": y}} with the operators eq, ne, gt, gte, lt, lte, in,
        prefix, exists and contains (the field is a list in the body and holds this
        value). A field is a dotted body path, or one of id, created_at, updated_at,
        created_by, version. Conditions are AND-ed.
        A record that does not have the field passes none of these, except that None
        in a list of values ({field: [a, None]}, or "in") stands for the records
        without the field: those are found as well.
        order: "asc" (oldest first) or "desc" (newest first).
        cursor: `next_cursor` from the previous page, with the same filters and order.

        Pages are stable: a record keeps its position for life, so records created or
        deleted between two page reads never cause another record to be skipped or
        returned twice.
        """
        spec = self._spec(kind)
        if order not in ("asc", "desc"):
            raise ValidationError("order must be asc or desc", field="order")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValidationError("limit must be a positive integer", field="limit")
        limit = min(limit, MAX_LIMIT)
        where, params = self._filter_sql(spec, filters, private)
        digest = filter_digest(filters)
        clauses = [where] if where else []
        if cursor:
            after = decode_cursor(cursor, spec.name, order, digest)
            clauses.append("seq > ?" if order == "asc" else "seq < ?")
            params.append(after)
        sql = "SELECT seq, id, body, version, created_at, updated_at, created_by FROM %s" \
              % spec.table
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY seq %s LIMIT ?" % ("ASC" if order == "asc" else "DESC")
        params.append(limit + 1)
        with self._reading() as conn:
            rows = conn.execute(sql, params).fetchall()
        more = len(rows) > limit
        rows = rows[:limit]
        items = [self._record(spec, row, private) for row in rows]
        next_cursor = encode_cursor(spec.name, order, rows[-1][0], digest) if more else None
        return Page(items, next_cursor)

    def list_all(self, kind: str, filters: Optional[Mapping[str, Any]] = None,
                 private: bool = False) -> List[Record]:
        """Every matching record, following cursors. For small kinds (roles, groups)."""
        items = []  # type: List[Record]
        cursor = None
        while True:
            page = self.list(kind, filters, MAX_LIMIT, cursor, private=private)
            items.extend(page.items)
            cursor = page.next_cursor
            if cursor is None:
                return items

    def count(self, kind: str, filters: Optional[Mapping[str, Any]] = None,
              private: bool = False) -> int:
        spec = self._spec(kind)
        where, params = self._filter_sql(spec, filters, private)
        sql = "SELECT COUNT(*) FROM %s" % spec.table
        if where:
            sql += " WHERE " + where
        with self._reading() as conn:
            return conn.execute(sql, params).fetchone()[0]

    def count_by(self, kind: str, field: str, filters: Optional[Mapping[str, Any]] = None,
                 latest: Optional[str] = None,
                 tallies: Optional[Mapping[str, Mapping[str, Any]]] = None,
                 private: bool = False) -> Dict[Any, Dict[str, Any]]:
        """Counts per value of `field`, made by the database in one statement over every
        matching record, however many there are: `{value: {"count": n, "latest": ...,
        <tally>: n, ...}}`. Records without the field are counted under None.

        filters: as for `list`. latest: a field whose largest value in each group comes
        back as `latest` (a time kept as fixed-width text, say); None without one.
        tallies: `{name: filters}`; each name counts the records of the group that pass
        those filters as well.
        """
        spec = self._spec(kind)

        def expr_of(name: str) -> str:
            if name in _COLUMNS:
                return _COLUMNS[name]
            try:
                found = body_expr(name)
            except (ValueError, AttributeError):
                raise ValidationError("cannot count by %r" % (name,), field=str(name))
            if not private and self._hidden_field(spec, name):
                raise ValidationError("cannot count by %s: it is a secret or private "
                                      "field" % name, field=name)
            return found

        columns = [expr_of(field), "COUNT(*)",
                   "MAX(%s)" % expr_of(latest) if latest else "NULL"]
        params = []  # type: List[Any]
        names = list(tallies or {})
        for name in names:
            clause, values = self._filter_sql(spec, (tallies or {})[name], private)
            columns.append("SUM(CASE WHEN %s THEN 1 ELSE 0 END)" % (clause or "1"))
            params.extend(values)
        where, values = self._filter_sql(spec, filters, private)
        sql = "SELECT %s FROM %s" % (", ".join(columns), spec.table)
        if where:
            sql += " WHERE " + where
            params.extend(values)
        sql += " GROUP BY 1"
        with self._reading() as conn:
            rows = conn.execute(sql, params).fetchall()
        out = {}  # type: Dict[Any, Dict[str, Any]]
        for row in rows:
            entry = {"count": row[1], "latest": row[2]}
            for position, name in enumerate(names):
                entry[name] = row[3 + position]
            out[row[0]] = entry
        return out

    # --- settings and key rotation -----------------------------------------------------

    def get_setting(self, name: str, default: Any = None) -> Any:
        """The value of a setting. Secret values inside it are redacted."""
        record = self.find("settings", name)
        return default if record is None else record.body.get("value", default)

    def setting_version(self, name: str) -> int:
        """The version of a setting, for whoever shows it and writes it back: 0 while
        nothing is stored under that name.

        Read it before the value. A change that lands between the two reads then
        shows as a conflict when the value is written back, never as a lost change.
        """
        record = self.find("settings", name)
        return 0 if record is None else record.version

    def set_setting(self, name: str, value: Any, actor: Any = None,
                    version: Optional[int] = None) -> Record:
        """Store the value of a setting, whether or not the setting exists yet.

        version: the version you read (`setting_version`). If the setting changed
        since, or is no longer there, nothing is written and VersionConflictError is
        raised. 0 says that you read that nothing was stored: the value is written
        only while that is still so. None skips the check (last writer wins).
        """
        with self.transaction():
            if self.exists("settings", name):
                return self.update("settings", name, {"name": name, "value": value},
                                   version=version, actor=actor)
            if version is not None:
                if isinstance(version, bool) or not isinstance(version, int):
                    raise ValidationError("version must be an integer", field="version")
                if version != 0:
                    raise VersionConflictError(
                        "setting %s is not there: you sent version %d, so it was deleted "
                        "by someone else since you read it; read it again and retry"
                        % (name, version), expected=version)
            return self.create("settings", {"name": name, "value": value}, actor=actor)

    def secret_status(self, limit: int = 500) -> Dict[str, Any]:
        """Which key every stored inline secret is encrypted with.

        `key_id` is the id of the current key (TRAILGREP_SECRET_KEY) and `old_key_ids` those
        of the earlier keys this process was given (TRAILGREP_SECRET_KEY_OLD). Each stored
        value is `current`, `old` (readable, waiting for `rotate_secrets`) or
        `unreadable` (under a key this process does not have). `items` lists the values
        that are not under the current key, at most `limit`; `truncated` says there are
        more. References (`env:NAME`, `file:/path`) are counted, never read. No secret
        and no key is in the answer: a key id is a fingerprint.
        """
        current = self.box.key_id if self.box.configured else None
        old_ids = self.box.old_key_ids() if self.box.configured else []
        counts = {}  # type: Dict[str, int]
        items = []  # type: List[Dict[str, Any]]
        totals = {"current": 0, "old": 0, "unreadable": 0, "references": 0}
        waiting = 0
        with self._reading() as conn:
            for spec in list(KINDS.values()):
                if not spec.secrets and not spec.secret_scan:
                    continue
                self._spec(spec.name)
                for row_id, text in conn.execute(
                        "SELECT id, body FROM %s ORDER BY seq" % spec.table).fetchall():
                    body = json.loads(text)
                    for path in self._secret_paths(spec, body):
                        value = get_path(body, path)
                        if is_reference(value):
                            totals["references"] += 1
                            continue
                        key_id = SecretBox.key_id_of(value)
                        if key_id is None:
                            continue
                        counts[key_id] = counts.get(key_id, 0) + 1
                        state = "current" if key_id == current else \
                            "old" if key_id in old_ids else "unreadable"
                        totals[state] += 1
                        if state == "current":
                            continue
                        waiting += 1
                        if len(items) < limit:
                            label = body.get(spec.label) if spec.label else None
                            items.append({
                                "kind": spec.name, "id": row_id,
                                "name": label if isinstance(label, str) else None,
                                "path": path_text(path), "key_id": key_id, "state": state})
        keys = [{"key_id": key_id, "values": counts[key_id],
                 "state": "current" if key_id == current else
                 "old" if key_id in old_ids else "unreadable"}
                for key_id in sorted(counts, key=lambda name: (name != current, name))]
        return {"key_set": bool(self.box.configured), "key_id": current,
                "old_key_ids": list(old_ids),
                "values": totals["current"] + totals["old"] + totals["unreadable"],
                "current": totals["current"], "old": totals["old"],
                "unreadable": totals["unreadable"], "references": totals["references"],
                "needs_rotation": totals["old"] > 0, "keys": keys, "items": items,
                "truncated": waiting > len(items)}

    def rotate_secrets(self, actor: Any = None) -> int:
        """Re-encrypt every inline secret with the current TRAILGREP_SECRET_KEY.

        Run this after moving the previous key to TRAILGREP_SECRET_KEY_OLD. Returns the
        number of secret values rewritten. Record versions do not change.
        """
        rewritten = 0
        with self.transaction() as conn:
            for spec in list(KINDS.values()):
                if not spec.secrets and not spec.secret_scan:
                    continue
                self._spec(spec.name)
                for row_id, text in conn.execute(
                        "SELECT id, body FROM %s" % spec.table).fetchall():
                    body = json.loads(text)
                    changed = 0
                    for path in self._secret_paths(spec, body):
                        value = get_path(body, path)
                        if is_encrypted(value) and not self.box.is_current(value):
                            aad = self._aad(spec, row_id, path)
                            set_path(body, path,
                                     self.box.encrypt(self.box.decrypt(value, aad), aad))
                            changed += 1
                    if changed:
                        conn.execute("UPDATE %s SET body = ? WHERE id = ?" % spec.table,
                                     (json.dumps(body, separators=(",", ":")), row_id))
                        rewritten += changed
            if rewritten:
                self._audit_event(conn, actor_dict(actor), "secrets.rotate", None, "success",
                                  {"values": rewritten, "key_id": self.box.key_id})
        return rewritten


def _any_of(expr: str, wanted: Any, field: str) -> Tuple[str, List[Any]]:
    """The clause for "`expr` is one of `wanted`", and its values. None among them
    stands for the records that do not have the field: no value compares equal to
    nothing, so it is asked for by name."""
    wanted = list(wanted)
    values = [_scalar(item, field) for item in wanted if item is not None]
    clause = "%s IN (%s)" % (expr, ", ".join("?" * len(values))) if values else "0"
    if len(values) < len(wanted):
        clause = "(%s OR %s IS NULL)" % (clause, expr)
    return clause, values


def _scalar(value: Any, field: str) -> Any:
    if value is None or isinstance(value, (str, int, float)):
        return value
    raise ValidationError("filter value for %s must be text, a number or a boolean" % field,
                          field=field)


def _merge(base: Dict[str, Any], changes: Mapping[str, Any]) -> Dict[str, Any]:
    """JSON merge patch (RFC 7396)."""
    merged = dict(base)
    for key, value in changes.items():
        if value is None:
            merged.pop(key, None)
        elif isinstance(value, Mapping) and isinstance(merged.get(key), dict) \
                and not is_marker(merged.get(key)):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged
