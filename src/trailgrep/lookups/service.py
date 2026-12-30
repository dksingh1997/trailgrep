"""The `lookups` service: lookup tables for queries, rules and enrichment.

    lookups = app.service("lookups")
    lookups.put("assets", csv_bytes, key_column="ip", key_type="cidr", actor=principal)
    table = lookups["assets"]            # also lookups.get("assets"), "assets" in lookups
    table.lookup("198.51.100.77")        # the row of the most specific network
    run_stages(events, query.stages, lookups=lookups)

The service is the `lookups` mapping the query layer takes: `service[name]` gives a
`trailgrep.lookups.table.LookupTable` with `rows()`, `lookup(key)`, `key` and `columns`.

Where things are kept:

- the files, one folder per table under `<data_dir>/lookups/`, written and read by
  `trailgrep.enrich.tables.LookupTableStore` (the reader ingest-time enrichment uses);
- the metadata, in the store kind `lookup_tables`;
- loaded tables, in a cache bounded by memory (`trailgrep.lookups.table.TableCache`).

Replacing a table is atomic: the new file is written beside the old one, checked, and
swapped in with one rename. The version before stays on disk, so `rollback` can bring it
back. Tables shipped with Trailgrep (`trailgrep.lookups.builtin`) are read-only and are found
after uploaded tables of the same name.

Every change of a table reads something and writes it back: rows are added to the file
that was read, options are changed in the record that was read, a refresh notes its
outcome in it. So every change is made with the gate of that table held (`_gate`), and
reads the record and the file again once it has the gate. The gate is a lock in this
process and, where there is a data directory, a lock on a file in it (`GATE_FOLDER`),
so that it also holds between the server processes that share the directory: a standby
that answers the API and the worker that refreshes the tables, or two API processes.
Without it two appends through two processes each read the file, each wrote it with
its own rows added, each answered `appended`, and the rows of one were gone.

The file lock is the system's (`fcntl.lockf`): it goes when its process ends, however
it ends. Where the system has none (Windows) the gate is this process's alone. Whoever
cannot get the gate within `GATE_WAIT_SECONDS` gives up with 503 `lookup_table_busy`
and has changed nothing. And the record is written with the version that was read with
the gate held: should it have changed all the same (something that does not take the
gate wrote it), the write is refused with 409 `lookup_table_changed` and not made over
the other change.
"""

import errno
import hashlib
import os
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple

from trailgrep.core import UTC, to_rfc3339
from trailgrep.enrich.mmdb import MmdbError, MmdbReader
from trailgrep.enrich.tables import (ANY, LookupTableBusy, LookupTableChanged,
                                  LookupTableError, LookupTableStore, MmdbTable, RowTable,
                                  read_csv, read_jsonl)
from trailgrep.store import NotFoundError, VersionConflictError
from trailgrep.store.records import actor_dict

from . import cloud_ranges, formats, refs
from . import refresh as refreshing
from .builtin import BuiltinTables
from .errors import LookupsError
from .table import DEFAULT_CACHE_BYTES, LookupTable, TableCache, estimate_memory

try:
    import fcntl
except ImportError:  # pragma: no cover - a system without POSIX file locks
    fcntl = None  # type: ignore

NAME = "lookups"
TICK_SECONDS = 60
KIND = "lookup_tables"
FOLDER = "lookups"
MAX_ROWS_PAGE = 1000
_KEEP = object()   # "leave this option as it is"

#: How long a change of a lookup table waits for the gate of that table before it gives
#: up with 503 `lookup_table_busy`: another change of the same table is being made, in
#: this process or in another one that shares the data directory. Writing a large table
#: keeps the gate for as long as the file takes to check and write.
GATE_WAIT_VARIABLE = "TRAILGREP_LOOKUP_GATE_WAIT_SECONDS"
DEFAULT_GATE_WAIT_SECONDS = 30.0
GATE_WAIT_MOST = 3600.0
#: How often a waiting request asks for the file lock again.
GATE_POLL_SECONDS = 0.02
#: The folder inside `<data_dir>/lookups/` that holds one lock file for each table. Its
#: name is not a table name, so it is never listed as one. The files are empty and are
#: never removed, not even with their table: a lock file that is replaced while someone
#: holds it would let two processes in.
GATE_FOLDER = ".gates"


def _gate_wait_seconds() -> float:
    """`TRAILGREP_LOOKUP_GATE_WAIT_SECONDS`, read once when the program starts: from 0
    (do not wait) to an hour; the default when it is not set or is no number."""
    text = os.environ.get(GATE_WAIT_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_GATE_WAIT_SECONDS
    except ValueError:
        found = DEFAULT_GATE_WAIT_SECONDS
    if found != found:
        found = DEFAULT_GATE_WAIT_SECONDS
    return max(0.0, min(found, GATE_WAIT_MOST))


GATE_WAIT_SECONDS = _gate_wait_seconds()  # type: float
_GATES = {}  # type: Dict[Tuple[str, str], Any]
_GATES_LOCK = threading.Lock()


def busy(name: str, why: str = "") -> LookupsError:
    """503 `lookup_table_busy`: the gate of the table was not free in time. Nothing was
    changed."""
    return LookupsError(
        503, "lookup_table_busy",
        "Another request is changing the lookup table %s right now, and it did not finish "
        "in time%s. Nothing was changed. Try again." % (name, why), table=name)


def files_busy(name: str) -> LookupsError:
    """503 `lookup_table_busy`: the file layer did not get the lock of the folder in
    time (`trailgrep.enrich.tables.LOCK_WAIT_SECONDS`). That lock is taken inside the
    gate, for the moment a table's files are switched, by everything that writes table
    files, a threat feed too. The file layer has changed nothing, and no record is
    written after it."""
    return busy(name, ": something else was writing table files to the folder all that "
                      "time")


def changed(name: str) -> LookupsError:
    """409 `lookup_table_changed`: the record is not the one this change was made from."""
    return LookupsError(
        409, "lookup_table_changed",
        "The lookup table %s was changed by another request at the same moment. Read it "
        "again and repeat the request if it is still wanted." % name, table=name)


class _Gate(object):
    """The gate of one lookup table of one data directory (see the module text). One
    object for each lock file in a process, so that the threads of the process share
    its lock and only one of them at a time has the file open: a POSIX lock belongs to
    the process, and closing any handle of the file gives it up. The same thread may
    take it again inside."""

    def __init__(self, name: str, path: Optional[str]):
        self.name = name
        self.path = path
        self._lock = threading.RLock()
        self._depth = 0
        self._handle = None  # type: Any

    def __enter__(self) -> "_Gate":
        wait = GATE_WAIT_SECONDS
        deadline = time.monotonic() + wait
        if not (self._lock.acquire(timeout=wait) if wait > 0
                else self._lock.acquire(blocking=False)):
            raise busy(self.name)
        try:
            if self._depth == 0 and self.path is not None:
                self._handle = self._locked(deadline)
            self._depth += 1
        except BaseException:
            self._lock.release()
            raise
        return self

    def __exit__(self, *exc: Any) -> bool:
        try:
            self._depth -= 1
            if self._depth == 0 and self._handle is not None:
                handle, self._handle = self._handle, None
                try:
                    fcntl.lockf(handle, fcntl.LOCK_UN)
                finally:
                    handle.close()
        finally:
            self._lock.release()
        return False

    def _locked(self, deadline: float) -> Any:
        """The lock file, opened and locked for this process."""
        try:
            os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) \
                | getattr(os, "O_CLOEXEC", 0)
            handle = os.fdopen(os.open(self.path, flags, 0o600), "r+b")
        except OSError as err:
            # A change whose gate cannot be had must not be made.
            raise busy(self.name, ": its lock file could not be opened (%s)"
                       % (err.strerror or type(err).__name__))
        try:
            while True:
                try:
                    fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return handle
                except OSError as err:
                    if err.errno not in (errno.EACCES, errno.EAGAIN):
                        raise busy(self.name, ": its lock file could not be locked (%s)"
                                   % (err.strerror or type(err).__name__))
                    if time.monotonic() >= deadline:
                        raise busy(self.name)
                    time.sleep(GATE_POLL_SECONDS)
        except BaseException:
            handle.close()
            raise


def create(app: Any) -> "LookupService":
    config = getattr(app, "config", None) or {}
    return LookupService(
        app.store, config.get("data_dir"), now=app.now, log=getattr(app, "log", None),
        transport=config.get("lookups_transport"),
        max_bytes=int(config.get("lookups_max_bytes") or formats.MAX_BYTES),
        cache_bytes=int(config.get("lookups_cache_bytes") or DEFAULT_CACHE_BYTES))


class LookupService(object):
    """See the module docstring.

    store: `trailgrep.store.Store`. data_dir: the server's data directory; tables live in
    `<data_dir>/lookups/`. Without one, only the shipped tables can be read.
    transport: fetches refresh URLs (see `trailgrep.lookups.refresh`); the real one when None.
    max_bytes: the largest table accepted. cache_bytes: the memory the loaded tables may
    use together, by the estimate of `trailgrep.lookups.table.estimate_memory`.
    """

    def __init__(self, store: Any, data_dir: Optional[str],
                 now: Optional[Callable[[], float]] = None,
                 log: Optional[Callable[[str], None]] = None, transport: Any = None,
                 max_bytes: int = formats.MAX_BYTES,
                 cache_bytes: int = DEFAULT_CACHE_BYTES) -> None:
        import time
        self.store = store
        self.now = now or time.time
        self.log = log
        self.transport = transport
        self.max_bytes = int(max_bytes)
        self.root = os.path.join(str(data_dir), FOLDER) if data_dir else None
        #: The file layer. Hand it to ingest (`StepContext(tables=lookups.files)`) so that
        #: enrichment steps and queries read the same tables.
        self.files = LookupTableStore(self.root, max_bytes=self.max_bytes) if self.root else None
        self.builtin = BuiltinTables()
        self.cache = TableCache(cache_bytes)
        self._locks = {}  # type: Dict[str, threading.Lock]
        self._guard = threading.Lock()

    # -- small helpers ---------------------------------------------------------------

    def _lock(self, name: str) -> threading.Lock:
        """A lock of this process only: it keeps two threads from loading one table
        into the cache twice. Changes take `_gate`."""
        with self._guard:
            return self._locks.setdefault(name, threading.Lock())

    def _gate(self, name: str) -> Any:
        """The gate of one table: `with self._gate(name): ...` around everything that
        reads the table or its record and writes it back (see the module text). One
        for each table, so that a large upload keeps no other table waiting; nothing
        takes two of them at once."""
        # A name that cannot be a table's has no table to change: all of them share one
        # gate without a file, so that made-up names leave nothing behind.
        named = name if isinstance(name, str) and formats.NAME.match(name) else ""
        path = None
        if named and self.root is not None and fcntl is not None:
            path = os.path.join(os.path.realpath(os.path.abspath(self.root)), GATE_FOLDER,
                                "%s.lock" % named)
        # Without a file, the gate is of this service alone: nothing else shares it.
        key = (path or "service-%d" % id(self), named)
        with _GATES_LOCK:
            found = _GATES.get(key)
            if found is None:
                found = _GATES[key] = _Gate(named or str(name), path)
            return found

    def _files(self) -> LookupTableStore:
        if self.files is None:
            raise LookupsError(503, "lookups_read_only",
                               "Lookup tables cannot be changed because the server has no "
                               "data directory. Set TRAILGREP_DATA_DIR and restart.")
        return self.files

    def _stamp(self) -> str:
        return to_rfc3339(datetime.fromtimestamp(self.now(), UTC))

    def _record(self, name: Any) -> Any:
        if not isinstance(name, str) or not formats.NAME.match(name):
            return None
        return self.store.get_by_unique(KIND, name)

    @staticmethod
    def _public(record: Any) -> Dict[str, Any]:
        """A stored table's metadata as the API returns it."""
        body = dict(record.body)
        previous = body.pop("previous", None)
        body.setdefault("refresh", None)
        body.update({"id": record.id, "builtin": False, "created_at": record.created_at,
                     "can_rollback": bool(previous),
                     "previous_version": previous.get("version") if previous else None})
        return body

    # -- the mapping the query layer reads ---------------------------------------------

    def info(self, name: Any) -> Dict[str, Any]:
        """A table's metadata. An uploaded table hides a shipped one of the same name.
        Raises LookupsError (404) when there is none."""
        record = self._record(name)
        if record is not None:
            return self._public(record)
        found = self.builtin.info(name) if isinstance(name, str) else None
        if found is None:
            raise LookupsError.missing(name)
        return found

    def __getitem__(self, name: str) -> LookupTable:
        try:
            return LookupTable(self.info(name), self._loaded)
        except LookupsError:
            raise KeyError(name)

    def get(self, name: str, default: Any = None) -> Any:
        try:
            return self[name]
        except KeyError:
            return default

    def __contains__(self, name: object) -> bool:
        return self._record(name) is not None or name in self.builtin

    def keys(self) -> List[str]:
        names = {record.body["name"] for record in self.store.list_all(KIND)}
        names.update(self.builtin.names())
        return sorted(names)

    def __iter__(self) -> Iterator[str]:
        return iter(self.keys())

    def __len__(self) -> int:
        return len(self.keys())

    def __bool__(self) -> bool:
        return True

    def items(self) -> Iterator[Tuple[str, LookupTable]]:
        for name in self.keys():
            yield name, self[name]

    def values(self) -> Iterator[LookupTable]:
        for name in self.keys():
            yield self[name]

    def query_tables(self) -> "LookupService":
        """The mapping to pass to the query layer as `lookups`: the service itself."""
        return self

    def list(self) -> List[Dict[str, Any]]:
        """Metadata of every table, by name: uploaded ones, then shipped ones not hidden."""
        found = {record.body["name"]: self._public(record)
                 for record in self.store.list_all(KIND)}
        for name in self.builtin.names():
            if name not in found:
                found[name] = self.builtin.info(name)
        return [found[name] for name in sorted(found)]

    # -- loading -----------------------------------------------------------------------

    def _loaded(self, handle: LookupTable) -> Any:
        """The loaded table behind a handle: from the cache, else read once from disk."""
        key = (handle.name, handle.version)
        table = self.cache.get(key)
        if table is not None:
            return table
        with self._lock("load:" + handle.name):
            table = self.cache.get(key)
            if table is not None:
                return table
            if handle.builtin:
                table = self.builtin.load(handle.name)
                self.cache.put(key, table, estimate_memory(
                    handle.info.get("size_bytes") or 0, handle.row_count, len(handle.columns)))
                return table
            table, version = self._read(handle.name)
            # A handle made before the table was replaced follows the table from here on.
            handle.version = version
            return table

    def _read(self, name: str) -> Tuple[Any, str]:
        """Read the current file of an uploaded table and cache it by its version."""
        files = self._files()
        try:
            info = files.info(name)
            cached = self.cache.get((name, info.version))
            if cached is not None:
                return cached, info.version
            # The metadata and the file of one version, whatever replaces the table now.
            info, source = files.open(name)
            with source:
                if info.kind == "mmdb":
                    table = MmdbTable(info, MmdbReader(source.read()))  # type: Any
                    weight = 1024 * 1024
                else:
                    _, rows = (read_csv if info.kind == "csv" else read_jsonl)(source, name)
                    table = RowTable(info, rows)
                    weight = estimate_memory(info.size, len(rows), len(info.columns))
        except (LookupTableError, MmdbError, OSError) as err:
            raise LookupsError(500, "lookup_table_unreadable",
                               "The lookup table %s cannot be read: %s. Upload it again."
                               % (name, err))
        self.cache.put((name, info.version), table, weight)
        return table, info.version

    def cache_stats(self) -> Dict[str, Any]:
        return self.cache.stats()

    def rows(self, name: str, offset: int = 0, limit: int = 100,
             q: Optional[str] = None) -> Dict[str, Any]:
        """A page of a table's rows. `q` keeps rows where any value contains the text,
        ignoring case. `total` counts the rows that match."""
        table = self.get(name)
        if table is None:
            raise LookupsError.missing(name)
        offset = max(0, int(offset))
        limit = max(1, min(int(limit), MAX_ROWS_PAGE))
        needle = q.casefold() if isinstance(q, str) and q else None
        items = []  # type: List[Dict[str, str]]
        total = 0
        for row in table.rows():
            if needle is not None and not any(needle in str(value).casefold()
                                              for value in row.values()):
                continue
            if total >= offset and len(items) < limit:
                items.append(row)
            total += 1
        more = offset + len(items) < total
        return {"items": items, "columns": table.columns, "offset": offset, "limit": limit,
                "total": total, "next": str(offset + len(items)) if more else None}

    # -- writing -----------------------------------------------------------------------

    def _body(self, name: str, info: Any, checksum: str, old: Optional[Dict[str, Any]],
              actor: Any, description: Optional[str], refresh: Any) -> Dict[str, Any]:
        """The metadata record for a table whose file was just written."""
        body = {
            "name": name, "columns": list(info.columns), "rows": info.rows,
            "size_bytes": info.size, "key_column": info.key_column, "key_type": info.key_type,
            "format": info.kind, "description": info.description if description is None
            else description, "updated_by": actor_dict(actor)["id"], "updated_at": self._stamp(),
            "version": int((old or {}).get("version") or 0) + 1,
            "content_version": info.version, "checksum": checksum,
            "previous": None, "refresh": (old or {}).get("refresh"),
        }  # type: Dict[str, Any]
        if old:
            body["previous"] = {key: old.get(key) for key in (
                "version", "content_version", "format", "columns", "rows", "size_bytes",
                "key_column", "key_type", "updated_by", "updated_at")}
        if refresh is not _KEEP:
            body["refresh"] = refresh
        return body

    def _replace(self, name: str, record: Any, body: Dict[str, Any], actor: Any) -> Any:
        """Write the whole record over the one that was read with the gate held, and
        only over that one (see the module text)."""
        try:
            return self.store.update(KIND, record.id, body, version=record.version,
                                     actor=actor)
        except (VersionConflictError, NotFoundError):
            raise changed(name)

    def _save(self, name: str, record: Any, body: Dict[str, Any], actor: Any) -> Dict[str, Any]:
        if record is None:
            saved = self.store.create(KIND, body, actor=actor)
        else:
            saved = self._replace(name, record, body, actor)
        self.cache.discard(name, keep=body.get("content_version"))
        return self._public(saved)

    def _save_written(self, name: str, record: Any, body: Dict[str, Any],
                      actor: Any) -> Dict[str, Any]:
        """`_save` for a change that has switched the table's files already. When the
        record is refused, the folder holds the new content all the same, and the
        record would follow it at the next tick. It follows it now: whoever reads the
        table again, as the refusal says, sees that the content is in it and does not
        send it a second time."""
        try:
            return self._save(name, record, body, actor)
        except LookupsError:
            try:
                self.reconcile(only=name)
            except Exception as err:  # noqa: BLE001 - the refusal is what the caller gets
                if self.log is not None:
                    self.log("lookups: the record of %s could not follow its files after "
                             "a change that was refused: %s: %s"
                             % (name, type(err).__name__, err))
            raise

    def _write(self, name: str, payload: Any, kind: str, key_column: Optional[str],
               key_type: Optional[str], description: Optional[str],
               replaces: Any = ANY) -> Any:
        """Write the table's file. `replaces`: the version of the file the payload was
        made from, for a change that read the file; left out, whatever is there."""
        try:
            return self._files().put(name, payload, kind=kind, key_column=key_column,
                                     key_type=key_type, description=description,
                                     now=self.now(), replaces=replaces)
        except LookupTableChanged:
            # A writer of the file layer, which takes no gate (a threat feed), replaced
            # the file after it was read here. What it put is not written over.
            raise changed(name)
        except LookupTableBusy:
            raise files_busy(name)
        except LookupTableError as err:
            raise formats.plain(err, name)

    def put(self, name: str, data: bytes, format: Optional[str] = None,
            content_type: Optional[str] = None, key_column: Optional[str] = None,
            key_type: Optional[str] = None, description: Optional[str] = None,
            refresh: Any = _KEEP, actor: Any = None, create_only: bool = False) -> Dict[str, Any]:
        """Create a table or replace its content. Returns the new metadata.

        data: the table as CSV, JSON lines or a JSON array of objects (`format`, else the
        content type, else the first character decides). key_column: the column `lookup`
        matches; the first column for a new table, the current one when it still exists.
        key_type: `exact`, `ci` or `cidr`. Options left out keep their values.

        Nothing changes unless the whole body passes the checks of `trailgrep.lookups.formats`.
        Sending the content the table already has changes only the options.
        """
        formats.check_name(name)
        key_type = formats.check_key_type(key_type)
        if refresh is not _KEEP:
            refresh = refreshing.check_config(refresh)
        files = self._files()
        if not isinstance(data, (bytes, bytearray)):
            raise LookupsError.invalid("The table must be sent as bytes.", field="body")
        kind, payload = formats.prepare(bytes(data), formats.detect_format(
            bytes(data[:1024]), content_type, format), self.max_bytes)
        checksum = hashlib.sha256(payload).hexdigest()
        with self._gate(name):
            record = self._record(name)
            if record is not None and create_only:
                raise LookupsError(409, "duplicate", "A lookup table named %s already exists. "
                                   "Use PUT /v1/lookup-tables/%s to replace it." % (name, name))
            old = record.body if record is not None else None
            if old and old.get("checksum") == checksum and old.get("format") == kind \
                    and files.exists(name):
                changes = {"key_column": key_column, "key_type": key_type,
                           "description": description}  # type: Dict[str, Any]
                if refresh is not _KEEP:
                    changes["refresh"] = refresh
                return self._update(name, record, changes, actor)
            if key_type is None and old:
                key_type = old.get("key_type")
            info = self._write(name, payload, kind, key_column, key_type, description)
            return self._save_written(
                name, record,
                self._body(name, info, checksum, old, actor, description, refresh), actor)

    def _sync_file_meta(self, name: str, body: Mapping) -> None:
        """Keep the key column, key type and description in the table's `meta.json` equal
        to the metadata record, so ingest-time enrichment uses the same defaults."""
        if self.files is None:
            return
        # Through the file layer, which lets one writer at a time at the metadata: read
        # and written here, beside a writer of the file layer (a threat feed, another
        # process), it could bring back the metadata of a table that is gone.
        try:
            self.files.update(name, **{key: body.get(key) for key in (
                "key_column", "key_type", "description")})
        except LookupTableBusy:
            raise files_busy(name)
        except LookupTableError as err:
            if self.files.exists(name):
                raise formats.plain(err, name)

    def _update(self, name: str, record: Any, changes: Mapping, actor: Any) -> Dict[str, Any]:
        """Change options without touching the content. The gate of the table is held,
        and `record` was read with it held."""
        body = dict(record.body)
        columns = body.get("columns") or []
        before = dict(body)
        key_column = changes.get("key_column")
        if key_column is not None:
            if key_column not in columns:
                raise LookupsError.invalid("The table has no column %r. Its columns are: %s."
                                           % (key_column, ", ".join(columns)),
                                           field="key_column")
            body["key_column"] = key_column
        key_type = formats.check_key_type(changes.get("key_type"))
        if key_type is not None:
            body["key_type"] = key_type
        if changes.get("description") is not None:
            if not isinstance(changes["description"], str):
                raise LookupsError.invalid("The description must be text.", field="description")
            body["description"] = changes["description"]
        if "refresh" in changes:
            config = changes["refresh"]
            current = body.get("refresh") or {}
            if config and config.get("url") == current.get("url"):
                config = dict({key: current[key] for key in refreshing.STATE_KEYS
                               if key in current}, **config)
            body["refresh"] = config
        if body == before:
            return self._public(record)
        body["updated_by"] = actor_dict(actor)["id"]
        body["updated_at"] = self._stamp()
        self._sync_file_meta(name, body)
        try:
            saved = self._replace(name, record, body, actor)
        except LookupsError:
            # The record is not the one that was read, so this change is not made. Its
            # options are in the table's folder already: they are taken out again, or
            # the folder would hold options that no record has, and ingest would use
            # them.
            self._options_of_the_record(name)
            raise
        return self._public(saved)

    def _options_of_the_record(self, name: str) -> None:
        """Put the options in the table's folder back in step with the record as it is
        stored now, after a change of options whose record was refused. The gate of the
        table is held. Should this fail, the reason is logged and the refusal stays the
        answer; `reconcile` then finds the two apart, and the record takes the options
        of the folder as after any change that was cut off between the two."""
        try:
            record = self._record(name)
            if record is not None:
                self._sync_file_meta(name, record.body)
        except Exception as err:  # noqa: BLE001 - the refusal is what the caller gets
            if self.log is not None:
                self.log("lookups: the options of %s in its folder could not be put back "
                         "after a change that was refused: %s: %s"
                         % (name, type(err).__name__, err))

    def _need(self, name: Any) -> Any:
        """The record of an uploaded table, or the right refusal."""
        record = self._record(name)
        if record is None:
            if name in self.builtin:
                raise LookupsError(409, "builtin_lookup_table",
                                   "%s is a table shipped with Trailgrep and cannot be changed. "
                                   "Upload a table named %s to use your own data instead."
                                   % (name, name))
            raise LookupsError.missing(name)
        return record

    def update(self, name: str, changes: Mapping, actor: Any = None) -> Dict[str, Any]:
        """Change `key_column`, `key_type`, `description` or `refresh` of a table."""
        if not isinstance(changes, Mapping):
            raise LookupsError.invalid("Send an object with the options to change.")
        unknown = [key for key in changes
                   if key not in ("key_column", "key_type", "description", "refresh")]
        if unknown:
            raise LookupsError.invalid(
                "%s cannot be changed here. You can change key_column, key_type, description "
                "and refresh; upload the table again to change its content."
                % ", ".join(sorted(unknown)), field=sorted(unknown)[0])
        changes = dict(changes)
        if "refresh" in changes:
            changes["refresh"] = refreshing.check_config(changes["refresh"])
        self._need(name)   # no table, no gate: a made-up name leaves no lock file
        with self._gate(name):
            return self._update(name, self._need(name), changes, actor)

    def append(self, name: str, data: bytes, format: Optional[str] = None,
               content_type: Optional[str] = None, actor: Any = None) -> Dict[str, Any]:
        """Add rows at the end of a table. The body is CSV with a header row, JSON lines
        or a JSON array. The result is a new version, so `rollback` undoes the append.
        Returns the new metadata with `appended`, the number of rows added."""
        files = self._files()
        if not isinstance(data, (bytes, bytearray)):
            raise LookupsError.invalid("The rows must be sent as bytes.", field="body")
        data = bytes(data)
        self._need(name)
        with self._gate(name):
            record = self._need(name)
            old = record.body
            if old.get("format") not in ("csv", "jsonl"):
                raise LookupsError.invalid("Rows can be added to CSV and JSON lines tables "
                                           "only; %s is a %s table." % (name, old.get("format")))
            columns, rows = formats.parse_rows(
                data, formats.detect_format(data[:1024], content_type, format), name,
                self.max_bytes)
            rows = [row for row in rows if row]      # a row with no values adds nothing
            if not rows:
                raise LookupsError.invalid("There are no rows to add. Send at least one row "
                                           "with a value.", field="body")
            try:
                found, source = files.open(name)
                with source:
                    existing = source.read()
            except (LookupTableError, OSError) as err:
                raise LookupsError(500, "lookup_table_unreadable",
                                   "The lookup table %s cannot be read: %s. Upload it again."
                                   % (name, err))
            payload = formats.appended(existing, old["format"], list(old.get("columns") or []),
                                       columns, rows)
            formats.check_size(len(payload), self.max_bytes)
            info = self._write(name, payload, old["format"], old.get("key_column"),
                               old.get("key_type"), None, replaces=found.version)
            saved = self._save_written(name, record, self._body(
                name, info, hashlib.sha256(payload).hexdigest(), old, actor, None, _KEEP), actor)
            saved["appended"] = len(rows)
            return saved

    def rollback(self, name: str, actor: Any = None) -> Dict[str, Any]:
        """Bring back the version before the current one. The version rolled back from
        becomes the previous one, so a second rollback undoes the first.

        What is rolled back is the version the record names as the current one, and only
        that one: when the file is another one by now (a threat feed, which takes no
        gate, replaced it and the record has not followed yet), or becomes another one
        while the earlier file is copied, the answer is 409 `lookup_table_changed` and
        what the other writer stored stays."""
        files = self._files()
        self._need(name)
        with self._gate(name):
            record = self._need(name)
            previous = record.body.get("previous")
            if not previous:
                raise LookupsError(409, "no_previous_version",
                                   "There is no earlier version of %s to roll back to." % name)
            current = record.body.get("content_version")
            # The earlier file is opened before anything is asked about the table, so
            # that it is in hand whatever replaces the table from here on.
            try:
                source = open(os.path.join(files.root, name, "data-%s.%s" % (
                    previous.get("content_version"), previous.get("format"))),
                    "rb")  # type: Any
            except OSError:
                source = None
            try:
                try:
                    found = files.info(name)     # type: Any
                except LookupTableError:
                    found = None
                if found is not None and found.version != current:
                    raise changed(name)
                if found is None or source is None:
                    raise LookupsError(409, "previous_version_gone",
                                       "The earlier version of %s is no longer on disk, so "
                                       "it cannot be restored. Upload it again." % name)
                info = self._write(name, source, previous["format"], previous.get("key_column"),
                                   previous.get("key_type"), None, replaces=current)
            finally:
                if source is not None:
                    source.close()
            body = self._body(name, info, info.checksum, record.body, actor, None, _KEEP)
            saved = self._save_written(name, record, body, actor)
            saved["rolled_back_from"] = record.body.get("version")
            return saved

    def references(self, name: str) -> List[Dict[str, Any]]:
        """Rules and enrichment steps that refer to the table (`trailgrep.lookups.refs`)."""
        return refs.references(self.store, name)

    def delete(self, name: str, force: bool = False, actor: Any = None) -> Dict[str, Any]:
        """Delete an uploaded table. Refused (409) while a rule or an enrichment step
        refers to it, unless `force` is true. Returns the deleted metadata with the
        references that were found."""
        self._need(name)
        with self._gate(name):
            record = self._need(name)
            used = self.references(name)
            if used and not force:
                kinds = {}  # type: Dict[str, int]
                for item in used:
                    kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
                listed = " and ".join("%d %s%s" % (count, kind.replace("_", " "),
                                                   "" if count == 1 else "s")
                                      for kind, count in sorted(kinds.items()))
                raise LookupsError(409, "lookup_table_in_use",
                                   "The table %s is used by %s. Change them first, or add "
                                   "?force=true to delete it anyway." % (name, listed),
                                   references=used)
            if self.files is not None:
                try:
                    self.files.delete(name)
                except LookupTableBusy:
                    raise files_busy(name)
                except (LookupTableError, OSError) as err:
                    raise LookupsError(500, "lookup_table_not_deleted",
                                       "The files of %s could not be removed: %s." % (name, err))
            detail = {"forced": True, "references": len(used)} if used else None
            try:
                self.store.delete(KIND, record.id, version=record.version, actor=actor,
                                  detail=detail)
            except (VersionConflictError, NotFoundError):
                raise changed(name)
            self.cache.discard(name)
            return dict(self._public(record), deleted=True, references=used)

    # -- tables fetched from a URL -------------------------------------------------------

    def _fetch(self, config: Mapping) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
        """Fetch a refresh URL. Returns `(body, content type, etag)`; body is None when the
        server says the file has not changed. Raises LookupsError (502) otherwise."""
        url = refreshing.check_url(config.get("url"))
        headers = {"Accept": "*/*", "User-Agent": "trailgrep-lookups"}
        if config.get("etag"):
            headers["If-None-Match"] = str(config["etag"])
        transport = self.transport or refreshing.default_transport()
        try:
            response = transport(refreshing.Request("GET", url, headers))
        except LookupsError:
            raise
        except Exception as err:  # noqa: BLE001 - whatever the transport raises
            raise LookupsError(502, "refresh_failed", "The table could not be fetched from "
                               "%s: %s." % (url, err))
        status = int(getattr(response, "status", 0) or 0)
        found = {str(key).lower(): value
                 for key, value in (getattr(response, "headers", None) or {}).items()}
        if status == 304:
            return None, None, config.get("etag")
        if status != 200:
            raise LookupsError(502, "refresh_failed", "The table could not be fetched from "
                               "%s: the server answered %d." % (url, status))
        body = getattr(response, "body", b"") or b""
        formats.check_size(len(body), self.max_bytes)
        return bytes(body), found.get("content-type"), found.get("etag")

    def _converted(self, config: Mapping, body: bytes) -> Tuple[bytes, Optional[str]]:
        chosen = config.get("format")
        if chosen in cloud_ranges.FORMATS:
            return cloud_ranges.convert(chosen, body), "csv"
        return body, chosen

    def _refresh_state(self, name: str, status: str, error: Optional[str],
                       etag: Optional[str]) -> None:
        """Write the outcome of a refresh run into the table's metadata: only that, and
        into the record as it is stored at the moment of the write, so that nothing a
        request changed while the table was being fetched is written back as it was."""
        now = self.now()

        def note(body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            if not body.get("refresh"):
                return body      # the refresh was taken off the table meanwhile
            config = dict(body["refresh"])
            config["last_run_at"] = to_rfc3339(datetime.fromtimestamp(now, UTC))
            config["last_status"] = status
            config["last_error"] = error
            config["next_run_at"] = to_rfc3339(datetime.fromtimestamp(
                now + refreshing.every_seconds(config.get("every") or refreshing.DEFAULT_EVERY),
                UTC))
            if etag:
                config["etag"] = etag
            body["refresh"] = config
            return None

        if self._record(name) is None:
            return
        with self._gate(name):
            record = self._record(name)
            if record is None or not record.body.get("refresh"):
                return
            try:
                self.store.mutate(KIND, record.id, note)
            except NotFoundError:
                return           # deleted meanwhile: there is nothing to note it on

    def refresh_now(self, name: str, actor: Any = None) -> Dict[str, Any]:
        """Fetch a table's refresh URL now and replace the table when the content changed.

        Returns the metadata; `refresh.last_status` is `ok`, `unchanged` or `error`. A
        failed fetch or a file that fails the checks leaves the table as it was, records
        the reason in `refresh.last_error` and raises LookupsError.
        """
        record = self._need(name)
        config = record.body.get("refresh")
        if not config or not config.get("url"):
            raise LookupsError(409, "no_refresh_url", "The table %s has no refresh URL." % name)
        try:
            body, content_type, etag = self._fetch(config)
            status = "unchanged"
            if body is not None:
                body, chosen = self._converted(config, body)
                saved = self.put(name, body, format=chosen, content_type=content_type,
                                 actor=actor)
                if saved.get("checksum") != record.body.get("checksum"):
                    status = "ok"
        except LookupsError as err:
            self._refresh_state(name, "error", err.message, None)
            raise
        self._refresh_state(name, status, None, etag)
        return self.info(name)

    def put_from_url(self, name: str, refresh: Any, key_column: Optional[str] = None,
                     key_type: Optional[str] = None, description: Optional[str] = None,
                     actor: Any = None, create_only: bool = False) -> Dict[str, Any]:
        """Create or replace a table from its refresh URL, and keep refreshing it."""
        config = refreshing.check_config(refresh)
        if config is None:
            raise LookupsError.invalid("Give the table content, or a refresh url to fetch "
                                       "it from.", field="refresh")
        body, content_type, etag = self._fetch(config)
        if body is None:
            raise LookupsError(502, "refresh_failed", "The server sent no content for %s."
                               % config["url"])
        body, chosen = self._converted(config, body)
        self.put(name, body, format=chosen, content_type=content_type, key_column=key_column,
                 key_type=key_type, description=description, refresh=config, actor=actor,
                 create_only=create_only)
        self._refresh_state(name, "ok", None, etag)
        return self.info(name)

    # -- lifecycle ---------------------------------------------------------------------

    def reconcile(self, only: Optional[str] = None) -> int:
        """Make the metadata records agree with the files: a table whose file was written
        without its record (a crash in between, or a feed that writes tables into the same
        folder) gets or updates its record. Returns how many records changed.

        The same for the key column, the key type and the description of a table whose
        content is the record's: where the folder says something else (a change of the
        options that was cut off between the folder and the record, or a feed that put
        the same rows with its own options), the record takes what the folder says. It
        stays the same version of the table: there is nothing new to roll back from.

        With `only`, just the table of that name. A writer that has replaced a table's
        file (a threat feed refresh) calls this before it returns, so that queries and
        rules read the new rows at once and not after the next tick."""
        if self.files is None:
            return 0
        done = 0
        for listed in self.files.list():
            if only is not None and listed.name != only:
                continue
            if not formats.NAME.match(listed.name):
                continue
            try:
                with self._gate(listed.name):
                    try:
                        info = self.files.info(listed.name)
                    except LookupTableError:
                        continue
                    record = self._record(info.name)
                    if record is not None \
                            and record.body.get("content_version") == info.version:
                        options = {"key_column": info.key_column, "key_type": info.key_type,
                                   "description": info.description}
                        if any(record.body.get(key) != value
                               for key, value in options.items()):
                            self._replace(info.name, record, dict(
                                record.body, updated_by=actor_dict(None)["id"],
                                updated_at=self._stamp(), **options), None)
                            done += 1
                        continue
                    old = record.body if record is not None else None
                    self._save(info.name, record, self._body(
                        info.name, info, info.checksum, old, None, None, _KEEP), None)
                    done += 1
            except LookupsError as err:
                # The table is being changed at this moment, by a request that writes
                # its record itself. It is looked at again the next time; the tables
                # after it are not kept waiting for it.
                if err.code not in ("lookup_table_busy", "lookup_table_changed"):
                    raise
        return done

    def start(self) -> None:
        try:
            self.reconcile()
        except Exception as err:  # noqa: BLE001 - reading tables must still work
            if self.log is not None:
                self.log("lookups: could not check the table files: %s: %s"
                         % (type(err).__name__, err))

    def tick(self, now: Optional[float] = None) -> Dict[str, Any]:
        """Refresh the tables whose schedule is due. Never raises: a failure is recorded
        in the table's `refresh.last_error` and logged."""
        moment = self.now() if now is None else float(now)
        done = {"reconciled": 0, "refreshed": [], "unchanged": [],
                "failed": []}  # type: Dict[str, Any]
        try:
            done["reconciled"] = self.reconcile()
        except Exception as err:  # noqa: BLE001
            if self.log is not None:
                self.log("lookups: could not check the table files: %s: %s"
                         % (type(err).__name__, err))
        for record in self.store.list_all(KIND):
            config = record.body.get("refresh")
            if not config or not config.get("url"):
                continue
            due = config.get("next_run_at")
            if due:
                try:
                    from trailgrep.core import parse_rfc3339
                    if parse_rfc3339(due).timestamp() > moment:
                        continue
                except ValueError:
                    pass
            name = record.body["name"]
            try:
                saved = self.refresh_now(name)
                status = (saved.get("refresh") or {}).get("last_status")
                done["refreshed" if status == "ok" else "unchanged"].append(name)
            except Exception as err:  # noqa: BLE001 - one table must not stop the others
                done["failed"].append(name)
                if self.log is not None:
                    self.log("lookups: refreshing %s failed: %s" % (name, err))
        return done


# The service has the whole read-only mapping protocol. Registering it says so to callers
# that test `isinstance(lookups, Mapping)` before they pass it to the query layer.
Mapping.register(LookupService)
