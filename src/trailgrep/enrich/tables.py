"""Lookup tables: reference data that events and queries are matched against.

A `LookupTableStore` keeps tables in a directory, one folder per table:

    <root>/<name>/meta.json            what the table is (see `TableInfo`)
    <root>/<name>/data-<version>.csv   the uploaded file, unchanged
    <root>/.lock                       empty; locked by whoever changes a table

Because it is only files, the directory can live on a local disk, a network mount or a
folder that is synced to object storage.

    store = LookupTableStore("/var/lib/trailgrep/lookups")
    store.put("assets", "/tmp/assets.csv", key_column="ip", key_type="cidr")
    table = store.get("assets")
    table.lookup("198.51.100.77")      # the row of the most specific network
    list(table.rows())                 # every row, all values text

Three kinds of file are accepted: `csv` (a header row, then rows), `jsonl` (one JSON
object per line; nested objects become dotted column names) and `mmdb` (a MaxMind DB,
keyed by network). Three key types: `exact`, `ci` (case-insensitive) and `cidr` (the
key column holds IP addresses or networks; the most specific network wins).

Replacing a table is atomic. The new file is written beside the old one and `meta.json`
is swapped with one rename, so a reader sees the old table or the new one, never a mix.
A table object that is already loaded holds its rows in memory and is not affected.

Writers go one at a time. Whoever changes a table (`put`, `update`, `delete`) holds the
lock of the store, the file `.lock`, from its look at the current metadata until the
files that nothing names any more are removed, and so does every other thread and
process that writes to the directory. An upload is copied and checked before the lock is
taken, so a large file keeps nobody waiting. Under the lock a data file is put in place
before the metadata that names it, and a data file is removed only when the metadata on
disk names it neither as the current file nor as the one before. So the file that
`meta.json` names is always there.

A writer does not wait for the lock without end. When it is not free within
`TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS` (30 seconds; from 0, which is not to wait, to an
hour) the write gives up with `LookupTableBusy`: nothing was changed and nothing is
left behind, and the same write can be made again.

Readers take no lock. A reader looks at `meta.json` and then opens the file it names.
Two replacements may be finished between those two steps, and then that file is gone:
the reader looks at the metadata again, finds it changed and opens what it names now,
as often as that happens. Metadata that is byte for byte what it was (every write of it
carries a mark of its own, `commit`) still names the file that could not be opened: no
writer leaves that behind, so the file was lost (removed by hand), and the reader says
so at once.
"""

from __future__ import annotations

import contextlib
import csv
import errno
import hashlib
import io
import json
import os
import re
import threading
import time
from datetime import datetime
from typing import Any, BinaryIO, Dict, Iterable, Iterator, List, Optional, Tuple, Union

from trailgrep.core import UTC, jsondepth, to_rfc3339

from .cidr import CidrIndex, parse_ip
from .mmdb import METADATA_MARKER, MmdbError, MmdbReader, flatten_record

try:
    import fcntl
except ImportError:  # pragma: no cover - not on Windows
    fcntl = None  # type: ignore

KINDS = ("csv", "jsonl", "mmdb")
KEY_TYPES = ("exact", "ci", "cidr")
DEFAULT_MAX_BYTES = 200 * 1024 * 1024
MMDB_COLUMN_SAMPLE = 1000
#: The store's lock file, in its directory. No table can have this name.
LOCK_FILE = ".lock"
#: `put(..., replaces=ANY)`: whatever is there, the default.
ANY = object()
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_EXTENSIONS = {"csv": "csv", "jsonl": "jsonl", "mmdb": "mmdb"}
_CHUNK = 1024 * 1024
#: How long a writer waits for the lock of the store before it gives up with
#: `LookupTableBusy`: another writer is changing a table of the directory, in this
#: process or in another one. The lock is held for the moment a table is switched, not
#: while an upload is copied and checked, so a wait this long means a writer that is
#: stuck or a directory that answers very slowly.
LOCK_WAIT_VARIABLE = "TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS"
DEFAULT_LOCK_WAIT_SECONDS = 30.0
LOCK_WAIT_MOST = 3600.0
#: How often a waiting writer asks for the lock again.
LOCK_POLL_SECONDS = 0.02
#: How long after the last write to it a temporary file that no writer holds a lock on
#: is taken for what a writer that died left behind, and is removed by the next writer
#: of the table. A writer of this code holds a lock on the copy of its upload for as
#: long as it lives, however slow it is, so the time decides only where no lock is
#: held: for the upload of a server of an earlier release, during an upgrade, and for
#: the metadata file that a writer was writing when it died.
WRITER_SILENT_VARIABLE = "TRAILGREP_LOOKUP_WRITER_SILENT_SECONDS"
DEFAULT_WRITER_SILENT_SECONDS = 3600.0
WRITER_SILENT_LEAST = 60.0
WRITER_SILENT_MOST = 30 * 86400.0
#: One lock per store directory for the writers of this process: all there is where
#: files cannot be locked, and what keeps threads apart where a file lock keeps out
#: other processes only.
_GUARDS: Dict[str, threading.Lock] = {}
_GUARDS_LOCK = threading.Lock()
#: The copies of the uploads that the writers of this process are working on: the path
#: of each and the process that made it. Whoever cleans a folder leaves these alone
#: without asking the file system. The lock on such a copy tells the writers of other
#: processes apart. Between the threads of one process it cannot be relied on: on some
#: file systems a lock is of the process, so a second thread is granted it and gives
#: the writer's own lock up when it closes the file; on some systems there are none.
_UPLOADS: Dict[str, int] = {}
_UPLOADS_LOCK = threading.Lock()

Row = Dict[str, str]


def _seconds(variable: str, default: float, least: float, most: float) -> float:
    """A number of seconds from the environment, read once when the program starts and
    kept within `least` and `most`; the default when it is not set or is no number."""
    text = os.environ.get(variable, "").strip()
    try:
        found = float(text) if text else default
    except ValueError:
        found = default
    if found != found:      # not a number
        found = default
    return max(least, min(found, most))


LOCK_WAIT_SECONDS = _seconds(LOCK_WAIT_VARIABLE, DEFAULT_LOCK_WAIT_SECONDS, 0.0,
                             LOCK_WAIT_MOST)
WRITER_SILENT_SECONDS = _seconds(WRITER_SILENT_VARIABLE, DEFAULT_WRITER_SILENT_SECONDS,
                                 WRITER_SILENT_LEAST, WRITER_SILENT_MOST)


def _clock() -> float:
    """The time by which a wait for the lock is measured."""
    return time.monotonic()


def _pause(seconds: float) -> None:
    """What a writer does between two tries for a lock that is taken."""
    time.sleep(seconds)


def _guard(root: str) -> threading.Lock:
    # By the directory itself, not by how its path was written: two stores of one
    # process on one directory share the lock.
    with _GUARDS_LOCK:
        return _GUARDS.setdefault(os.path.realpath(root), threading.Lock())


def _upload_key(path: str) -> str:
    """One name for a copy of an upload, however its folder was spelled."""
    return os.path.realpath(path)


def _upload_of_this_process(path: str) -> bool:
    """Whether a writer of this process is working on the copy of an upload at `path`.
    A copy that a process inherited from the one it was forked from is not its own."""
    with _UPLOADS_LOCK:
        return _UPLOADS.get(_upload_key(path)) == os.getpid()


def _cannot_lock(name: str, where: str, err: OSError) -> OSError:
    """The error of a write that could not get its lock, in plain words. It stays an
    `OSError` of the same kind: the folder cannot be used, the upload is not at fault."""
    text = "lookup table %s: cannot lock %s to change the table: %s" % (
        name, where, err.strerror or err)
    return OSError(err.errno, text) if err.errno is not None else OSError(text)


class LookupTableError(ValueError):
    """A table is missing, or a file cannot be used as a table."""


class LookupTableMissing(LookupTableError):
    """There is no table of that name: it was never made, or it was deleted. A table
    that is there and cannot be read is a `LookupTableError` that is not this one."""


class LookupTableChanged(LookupTableError):
    """`put(..., replaces=version)` found another table than the one the caller had
    read: it was replaced, deleted or made in the meantime. Nothing was changed. Read
    the table again and make the change from what is there now."""


class LookupTableBusy(LookupTableError):
    """The lock of the store was not free within `LOCK_WAIT_SECONDS`: another writer
    was changing a table of the directory all that time. Nothing was changed and nothing
    is left behind. Make the same change again."""


class TableInfo(object):
    """What the store knows about a table.

    name: the table's name. kind: `csv`, `jsonl` or `mmdb`. columns: column names in
    file order. rows: number of rows. size: bytes of the file. checksum: SHA-256 of the
    file, hex. updated: RFC 3339 time of the last `put`. key_column, key_type: how
    `lookup` finds a row. version: names the data file. description: free text.
    extra: anything the writer wants to keep (the threat feeds record their source).
    """

    FIELDS = ("name", "kind", "columns", "rows", "size", "checksum", "updated", "key_column",
              "key_type", "version", "description", "extra")

    def __init__(self, **values: Any) -> None:
        self.name: str = values["name"]
        self.kind: str = values["kind"]
        self.columns: List[str] = list(values.get("columns") or [])
        self.rows: int = int(values.get("rows") or 0)
        self.size: int = int(values.get("size") or 0)
        self.checksum: str = values.get("checksum") or ""
        self.updated: str = values.get("updated") or ""
        self.key_column: Optional[str] = values.get("key_column")
        self.key_type: str = values.get("key_type") or "exact"
        self.version: str = values.get("version") or ""
        self.description: str = values.get("description") or ""
        self.extra: Dict[str, Any] = dict(values.get("extra") or {})

    def to_dict(self) -> Dict[str, Any]:
        return {name: getattr(self, name) for name in self.FIELDS}

    def __repr__(self) -> str:
        return "TableInfo(%s, %s, %d rows)" % (self.name, self.kind, self.rows)


# -- indexes over rows ---------------------------------------------------------------


class _Index(object):
    """Finds a row by key. Built once per (column, key type) and then only read."""

    def __init__(self, rows: Iterable[Row], column: str, key_type: str) -> None:
        self.key_type = key_type
        self.exact: Dict[str, Row] = {}
        self.networks: Optional[CidrIndex[Row]] = CidrIndex() if key_type == "cidr" else None
        fold = key_type != "exact"
        for row in rows:
            key = row.get(column)
            if not key:
                continue
            if self.networks is not None and self.networks.add(key, row):
                continue
            # In a cidr table, a key that is not a network (a domain or a hash in a
            # mixed indicator table) still matches, without regard to case.
            self.exact.setdefault(key.strip().casefold() if fold else key, row)

    def find(self, key: Any) -> Optional[Row]:
        kind = type(key)
        if kind is not str:
            if key is None or kind is dict or kind is list:
                return None
            key = ("true" if key else "false") if kind is bool else str(key)
        if self.key_type == "exact":
            return self.exact.get(key)
        if self.networks is not None:
            parsed = parse_ip(key)
            if parsed is not None:
                found = self.networks.lookup_int(parsed[0], parsed[1])
                return None if found is None else found[1]
        return self.exact.get(key.strip().casefold())


class Table(object):
    """A loaded table. It never changes; a `put` makes a new one."""

    def __init__(self, info: TableInfo) -> None:
        self.info = info

    def lookup(self, key: Any, column: Optional[str] = None,
               key_type: Optional[str] = None) -> Optional[Row]:
        """The first row whose key column matches `key`, or None. Never raises."""
        raise NotImplementedError

    def rows(self) -> Iterator[Row]:
        """Every row as `{column: text}`. Empty cells are left out."""
        raise NotImplementedError


class RowTable(Table):
    """A CSV or JSON lines table held as a list of rows."""

    def __init__(self, info: TableInfo, rows: List[Row]) -> None:
        Table.__init__(self, info)
        self._rows = rows
        self._indexes: Dict[Tuple[str, str], _Index] = {}
        self._lock = threading.Lock()

    def index(self, column: Optional[str] = None, key_type: Optional[str] = None) -> _Index:
        """The index for a key column and key type; the table's own when omitted."""
        column = column or self.info.key_column or (self.info.columns[0] if self.info.columns
                                                    else "")
        key_type = key_type or self.info.key_type
        if key_type not in KEY_TYPES:
            raise LookupTableError("unknown key type %r (use one of %s)"
                                   % (key_type, ", ".join(KEY_TYPES)))
        if column not in self.info.columns:
            raise LookupTableError("lookup table %s has no column %r (it has: %s)"
                                   % (self.info.name, column, ", ".join(self.info.columns)))
        found = self._indexes.get((column, key_type))
        if found is None:
            with self._lock:
                found = self._indexes.get((column, key_type))
                if found is None:
                    found = self._indexes[(column, key_type)] = _Index(self._rows, column,
                                                                       key_type)
        return found

    def lookup(self, key: Any, column: Optional[str] = None,
               key_type: Optional[str] = None) -> Optional[Row]:
        row = self.index(column, key_type).find(key)
        return None if row is None else dict(row)

    def rows(self) -> Iterator[Row]:
        for row in self._rows:
            yield dict(row)

    def __len__(self) -> int:
        return len(self._rows)


class MmdbTable(Table):
    """A MaxMind DB as a table keyed by network.

    `lookup(ip)` gives the flattened record with a `network` column. `record(ip)` gives
    the record as stored (nested, numbers as numbers) and the network.
    """

    def __init__(self, info: TableInfo, reader: MmdbReader) -> None:
        Table.__init__(self, info)
        self.reader = reader

    def record(self, address: Any) -> Optional[Tuple[Any, str]]:
        parsed = parse_ip(address)
        if parsed is None:
            return None
        return self.record_int(parsed[0], parsed[1])

    def record_int(self, version: int, value: int) -> Optional[Tuple[Any, str]]:
        found = self.reader.lookup_int(version, value)
        if found is None:
            return None
        bits = 32 if version == 4 else 128
        shift = bits - found[1]
        from .cidr import format_network
        return found[0], format_network(version, (value >> shift) << shift, found[1])

    def lookup(self, key: Any, column: Optional[str] = None,
               key_type: Optional[str] = None) -> Optional[Row]:
        found = self.record(key)
        if found is None:
            return None
        row = {"network": found[1]}
        flatten_record(found[0], out=row)
        return row

    def rows(self) -> Iterator[Row]:
        for network, record in self.reader.networks():
            row = {"network": network}
            flatten_record(record, out=row)
            yield row


# -- reading files -------------------------------------------------------------------


def detect_kind(head: bytes) -> str:
    """Guess the kind from the first bytes and, for MMDB, the marker near the end."""
    text = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if text[:1] == b"{":
        return "jsonl"
    return "csv"


def read_csv(handle: BinaryIO, name: str) -> Tuple[List[str], List[Row]]:
    """Read a CSV with a header row. Every value is text; empty cells are left out."""
    text = io.TextIOWrapper(handle, encoding="utf-8-sig", newline="")
    # strict: an unclosed quote is an error, not a value that swallows the rest of the file
    reader = csv.reader(text, strict=True)
    try:
        header = [cell.strip() for cell in next(reader, [])]
        if not header or all(not cell for cell in header):
            raise LookupTableError("lookup table %s: the CSV has no header row" % (name,))
        seen = set()
        for cell in header:
            if not cell:
                raise LookupTableError("lookup table %s: a column in the header row has no name"
                                       % (name,))
            if cell in seen:
                raise LookupTableError("lookup table %s: column %r appears twice in the header"
                                       % (name, cell))
            seen.add(cell)
        rows: List[Row] = []
        width = len(header)
        for cells in reader:
            if not cells or (len(cells) == 1 and not cells[0].strip()):
                continue  # a blank line
            if len(cells) > width and any(cell.strip() for cell in cells[width:]):
                raise LookupTableError(
                    "lookup table %s: line %d has %d values but the header has %d columns"
                    % (name, reader.line_num, len(cells), width))
            rows.append({column: cell for column, cell in zip(header, cells) if cell != ""})
    except csv.Error as err:
        raise LookupTableError("lookup table %s: line %d is not valid CSV: %s"
                               % (name, reader.line_num, err))
    except UnicodeDecodeError as err:
        raise LookupTableError("lookup table %s: the file is not UTF-8 text: %s" % (name, err))
    finally:
        text.detach()
    return header, rows


def read_jsonl(handle: BinaryIO, name: str) -> Tuple[List[str], List[Row]]:
    """Read JSON lines. Nested objects become dotted columns; arrays become JSON text."""
    columns: Dict[str, None] = {}
    rows: List[Row] = []
    for number, raw in enumerate(handle, 1):
        if number == 1 and raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        if not raw.strip():
            continue
        try:
            value = jsondepth.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError) as err:
            raise LookupTableError("lookup table %s: line %d is not valid JSON: %s"
                                   % (name, number, err))
        if not isinstance(value, dict):
            raise LookupTableError("lookup table %s: line %d is not a JSON object"
                                   % (name, number))
        row = {key: cell for key, cell in flatten_record(value).items() if cell != ""}
        for key in row:
            columns.setdefault(key, None)
        rows.append(row)
    return list(columns), rows


# -- the store -----------------------------------------------------------------------


class LookupTableStore(object):
    """Lookup tables in a directory. Safe to share between threads and processes.

    root: the directory; created on the first `put`.
    max_bytes: the largest file `put` accepts (200 MB by default).

    No reader and no writer fails, or leaves metadata that names a missing file, because
    of what other readers and writers of the directory do at the same time; the module
    docstring says how. Another object on the same directory, in this process or in
    another one, is such a reader or writer.
    """

    def __init__(self, root: Union[str, "os.PathLike[str]"],
                 max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self.root = os.fspath(root)
        self.max_bytes = int(max_bytes)
        #: name -> (the bytes of the metadata the table was loaded by, the table). The
        #: bytes and not the file's time and size: two writes within one tick of the
        #: file system's clock have the same time, and often the same size.
        self._cache: Dict[str, Tuple[bytes, Table]] = {}
        self._lock = threading.Lock()

    # -- paths -----------------------------------------------------------------------

    def _folder(self, name: str) -> str:
        if not isinstance(name, str) or not _NAME.match(name):
            raise LookupTableError(
                "invalid lookup table name %r: use letters, digits, '_' and '-' "
                "(at most 64, starting with a letter or digit)" % (name,))
        return os.path.join(self.root, name)

    def _read_meta(self, name: str) -> Tuple[Dict[str, Any], bytes]:
        """The table's metadata, and the bytes of `meta.json` it was read from. Two looks
        that give the same bytes saw the same write of the metadata."""
        path = os.path.join(self._folder(name), "meta.json")
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
            meta = json.loads(raw.decode("utf-8"))
        except FileNotFoundError:
            raise LookupTableMissing("no lookup table named %r" % (name,))
        except (OSError, ValueError) as err:
            raise LookupTableError("lookup table %s: cannot read its metadata: %s" % (name, err))
        if not isinstance(meta, dict) or "kind" not in meta:
            raise LookupTableError("lookup table %s: its metadata is damaged" % (name,))
        return meta, raw

    @staticmethod
    def _data_name(meta: Dict[str, Any]) -> str:
        return "data-%s.%s" % (meta.get("version"), _EXTENSIONS.get(meta.get("kind"), "bin"))

    # -- one writer at a time ----------------------------------------------------------

    @contextlib.contextmanager
    def _writing(self, name: str, create: bool = True) -> Iterator[bool]:
        """Hold the store's lock: one writer at a time, among the threads of this process
        and the processes that use the directory. `name` is the table, for the message.

        The block runs with False, and must then do nothing, when `create` is false and
        the directory does not exist: there is nothing to change and nothing is made.

        Raises LookupTableBusy when the lock is not free within `LOCK_WAIT_SECONDS`.
        """
        deadline = _clock() + LOCK_WAIT_SECONDS
        guard = _guard(self.root)
        # The lock of the process first, so that one thread of a process at a time is at
        # the file. Where the system keeps a file lock for the process and not for the
        # open file, a second thread would be let in at the file, and the first would
        # give the lock up for both when it is done.
        self._wait(name, deadline, lambda: guard.acquire(False))
        try:
            handle = None
            if fcntl is not None:
                handle = self._lock_file(name, create, deadline)
                if handle is None:
                    yield False
                    return
            elif not create and not os.path.isdir(self.root):  # pragma: no cover
                yield False
                return
            try:
                yield True
            finally:
                if handle is not None:
                    try:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    finally:
                        handle.close()
        finally:
            guard.release()

    def _wait(self, name: str, deadline: float, taken: Any) -> None:
        """Ask for a lock, `taken()`, until it is had. LookupTableBusy when it is not had
        by `deadline`: the caller has changed nothing yet."""
        while not taken():
            left = deadline - _clock()
            if left <= 0:
                raise self._busy(name)
            _pause(min(LOCK_POLL_SECONDS, left))

    def _busy(self, name: str) -> LookupTableBusy:
        return LookupTableBusy(
            "lookup table %s: another writer is changing a table in %s and was not done "
            "within %g seconds (%s); nothing was changed, try again"
            % (name, self.root, LOCK_WAIT_SECONDS, LOCK_WAIT_VARIABLE))

    def _lock_file(self, name: str, create: bool, deadline: float) -> Any:
        """The store's lock file, open and locked; None when the directory does not exist
        and `create` is false. A lock is of the file that was opened, so the file is
        looked at again once it is locked: when the directory was removed and made again
        while this waited, the file that is there now is taken instead."""
        path = os.path.join(self.root, LOCK_FILE)
        first = True
        while True:
            if not first:
                # The directory or its lock file went away under this writer: around
                # again, and that too no longer than the wait allows.
                if deadline - _clock() <= 0:
                    raise self._busy(name)
                _pause(LOCK_POLL_SECONDS)
            first = False
            try:
                if create:
                    os.makedirs(self.root, exist_ok=True)
                handle = open(path, "a+")
            except FileNotFoundError:
                if create:
                    continue    # the directory was removed between the two lines
                return None
            except OSError as err:
                raise _cannot_lock(name, "the folder %s" % (self.root,), err)
            try:
                self._wait(name, deadline, lambda: self._locked(name, handle))
            except BaseException:
                handle.close()
                raise
            try:
                same = os.path.samestat(os.fstat(handle.fileno()), os.stat(path))
            except OSError:
                same = False
            if same:
                return handle
            handle.close()      # which gives the lock of the file that is gone back

    def _locked(self, name: str, handle: Any) -> bool:
        """Try once to lock the open lock file; False when another process holds it."""
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as err:
            if err.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES):
                return False
            raise _cannot_lock(name, "the folder %s" % (self.root,), err)
        return True

    @staticmethod
    def _abandoned(path: str, cutoff: Optional[float]) -> bool:
        """Whether an upload's temporary file was left behind by a writer that died.

        The file of a writer of this process is never one: it is known by its path and
        is not opened here. A writer of another process keeps its temporary file open
        and locked until its `put` ends, so a file that can be locked has no writer.
        With `cutoff`, only a file last written before that time is tried at all (a
        writer of the code before this lock existed holds none): `WRITER_SILENT_SECONDS`
        ago, for a writer that cleans up. Where files cannot be locked, the time is all
        there is between processes."""
        if _upload_of_this_process(path):
            return False
        if cutoff is not None and os.path.getmtime(path) >= cutoff:
            return False
        if fcntl is None:  # pragma: no cover
            return True
        # Open for writing too: some network file systems lock a file for one holder
        # only when it is.
        with open(path, "r+b") as handle:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False    # its writer is alive, however slow
            except OSError:
                return True     # no locks here: by its age
            return True

    # -- writing ---------------------------------------------------------------------

    def put(self, name: str, file: Any, kind: Optional[str] = None,
            key_column: Optional[str] = None, key_type: Optional[str] = None,
            description: Optional[str] = None, extra: Optional[Dict[str, Any]] = None,
            now: Any = None, replaces: Any = ANY) -> TableInfo:
        """Create or replace a table from a file.

        file: a path, bytes, or an object with `read()` that returns bytes.
        kind: `csv`, `jsonl` or `mmdb`; worked out from the content when omitted.
        key_column: the column `lookup` matches (the first column when omitted).
        key_type: `exact` (default), `ci` or `cidr`.
        When the table exists, options left out keep their current values.
        replaces: for a writer whose new content was made from the table it read (rows
            added to it, a feed merged into it): the `version` of the table that was
            read, or None when there was none. The table is then replaced only when it
            still is that one; otherwise LookupTableChanged is raised and nothing is
            changed, so that what another writer put in the meantime is not written
            over. Left out, the table is replaced whatever it is.

        Raises LookupTableError when the file is too large or cannot be read as a
        table, LookupTableBusy (one of those) when another writer kept the lock of the
        store for longer than the wait allows, and OSError when the folder cannot be
        written to or locked; the existing table, if any, is then untouched, and no
        copy of the upload is left.

        The table that is replaced, and whose options are kept, is the one that is there
        when this write takes its turn (see the module docstring), not the one that was
        there when the upload began.
        """
        folder = self._folder(name)
        if kind is not None and kind not in KINDS:
            raise LookupTableError("unknown kind %r (use one of %s)" % (kind, ", ".join(KINDS)))
        if key_type is not None and key_type not in KEY_TYPES:
            raise LookupTableError("unknown key type %r (use one of %s)"
                                   % (key_type, ", ".join(KEY_TYPES)))
        temp, out = self._upload_file(name, folder)
        try:
            size, checksum, tail, head = self._copy_in(name, file, out)
            if fcntl is None:  # pragma: no cover - an open file cannot be renamed there
                out.close()
            if kind is None:
                kind = "mmdb" if METADATA_MARKER in tail else detect_kind(head)
            columns, count = self._inspect(name, temp, kind)
            if kind == "mmdb" and key_column not in (None, "network"):
                raise LookupTableError("lookup table %s: an MMDB table is keyed by "
                                       "'network', not %r" % (name, key_column))
            when = datetime.now(UTC) if now is None else _as_datetime(now)
            with self._writing(name):
                try:
                    previous: Optional[Dict[str, Any]] = self._read_meta(name)[0]
                except LookupTableError:
                    previous = None
                if replaces is not ANY and replaces != (previous or {}).get("version"):
                    raise LookupTableChanged(
                        "lookup table %s: it is not the table this change was made from "
                        "(%s); it was replaced, deleted or made in the meantime"
                        % (name, "version %s" % (replaces,) if replaces else "there was none"))
                if kind == "mmdb":
                    key_column, key_type = "network", "cidr"
                else:
                    if key_column is None and previous and previous.get("key_column") in columns:
                        key_column = previous["key_column"]
                    if key_column is None:
                        key_column = columns[0]
                    if key_column not in columns:
                        raise LookupTableError("lookup table %s has no column %r (it has: %s)"
                                               % (name, key_column, ", ".join(columns)))
                    if key_type is None:
                        key_type = (previous or {}).get("key_type") or "exact"
                if description is None:
                    description = (previous or {}).get("description") or ""
                if extra is None:
                    extra = (previous or {}).get("extra") or {}
                meta = {"name": name, "kind": kind, "columns": columns, "rows": count,
                        "size": size, "checksum": checksum, "updated": to_rfc3339(when),
                        "key_column": key_column, "key_type": key_type,
                        "version": checksum[:16], "description": description, "extra": extra}
                if previous and self._data_name(previous) != self._data_name(meta):
                    meta["previous_version"] = previous.get("version")
                    meta["previous_kind"] = previous.get("kind")
                elif previous and previous.get("previous_version"):
                    # The same file again: the one before it is still the one before.
                    meta["previous_version"] = previous["previous_version"]
                    meta["previous_kind"] = previous.get("previous_kind")
                try:
                    os.replace(temp, os.path.join(folder, self._data_name(meta)))
                except FileNotFoundError:
                    raise LookupTableError(
                        "lookup table %s: the copy of the upload was removed from %s before "
                        "it could be put in place; send the file again" % (name, folder))
                self._write_meta(folder, meta)
                self._sweep(folder, meta)
        finally:
            try:
                out.close()
            finally:
                try:
                    os.remove(temp)
                except FileNotFoundError:
                    pass
                finally:
                    with _UPLOADS_LOCK:
                        _UPLOADS.pop(_upload_key(temp), None)
        with self._lock:
            self._cache.pop(name, None)
        return TableInfo(**meta)

    def _upload_file(self, name: str, folder: str) -> Tuple[str, Any]:
        """A new temporary file for an upload in the table's folder, open for writing.

        The folder and the file are made under the store's lock, so a `delete` cannot
        take the folder away between the two. The file is noted as one of this process
        (`_UPLOADS`) until the `put` ends, and the writer keeps it open and locked until
        then: that tells a slow writer from a dead one (`_abandoned`), and neither a
        `delete` nor another writer's clean-up removes the file of a writer that is
        alive, in this process or in another one.
        """
        temp = os.path.join(folder, "tmp-%d-%s" % (os.getpid(), os.urandom(6).hex()))
        with self._writing(name):
            os.makedirs(folder, exist_ok=True)
            key = _upload_key(temp)
            with _UPLOADS_LOCK:
                _UPLOADS[key] = os.getpid()
            try:
                out = open(temp, "wb")
                if fcntl is not None:
                    try:
                        # Nobody else can hold it: the file is new, and whoever looks at
                        # the uploads of others holds the store's lock, as this does.
                        fcntl.flock(out.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError as err:
                        out.close()
                        os.remove(temp)
                        raise _cannot_lock(name, "the copy of the upload in %s" % (folder,),
                                           err)
            except BaseException:
                with _UPLOADS_LOCK:
                    _UPLOADS.pop(key, None)
                raise
        return temp, out

    def _copy_in(self, name: str, file: Any, out: Any) -> Tuple[int, str, bytes, bytes]:
        """Copy the upload to its temporary file, which stays open. Returns size, SHA-256,
        last and first bytes."""
        opened = None
        if isinstance(file, (bytes, bytearray, memoryview)):
            source: Any = io.BytesIO(bytes(file))
        elif isinstance(file, (str, os.PathLike)):
            try:
                source = opened = open(os.fspath(file), "rb")
            except OSError as err:
                raise LookupTableError("lookup table %s: cannot read %s: %s" % (name, file, err))
        elif hasattr(file, "read"):
            source = file
        else:
            raise LookupTableError("lookup table %s: give a path, bytes or an open file" % (name,))
        digest = hashlib.sha256()
        size = 0
        head = b""
        tail = b""
        try:
            while True:
                chunk = source.read(_CHUNK)
                if not chunk:
                    break
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                size += len(chunk)
                if size > self.max_bytes:
                    raise LookupTableError(
                        "lookup table %s: the file is larger than the limit of %d bytes "
                        "(%.0f MB)" % (name, self.max_bytes, self.max_bytes / 1048576.0))
                if len(head) < 512:
                    head += chunk[:512 - len(head)]
                tail = (tail + chunk)[-131072:]
                digest.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        finally:
            if opened is not None:
                opened.close()
        if size == 0:
            raise LookupTableError("lookup table %s: the file is empty" % (name,))
        return size, digest.hexdigest(), tail, head

    def _inspect(self, name: str, path: str, kind: str) -> Tuple[List[str], int]:
        """Read the file once to learn its columns and row count, refusing a bad one."""
        if kind == "mmdb":
            try:
                reader = MmdbReader.open(path)
            except MmdbError as err:
                raise LookupTableError("lookup table %s: %s" % (name, err))
            columns: Dict[str, None] = {"network": None}
            count = 0
            for _, record in reader.networks():
                if count < MMDB_COLUMN_SAMPLE:
                    for key in flatten_record(record):
                        columns.setdefault(key, None)
                count += 1
            return list(columns), count
        with open(path, "rb") as handle:
            header, rows = (read_csv if kind == "csv" else read_jsonl)(handle, name)
        if not header:
            raise LookupTableError("lookup table %s: the file has no rows" % (name,))
        return header, len(rows)

    @staticmethod
    def _write_meta(folder: str, meta: Dict[str, Any]) -> None:
        """Swap the metadata in with one rename. The store's lock is held. Every write
        gets a mark of its own (`commit`), so that a reader can tell two writes apart
        that say the same."""
        meta["commit"] = os.urandom(8).hex()
        temp = os.path.join(folder, "meta-%d-%s.tmp" % (os.getpid(), os.urandom(6).hex()))
        try:
            with open(temp, "w", encoding="utf-8") as handle:
                json.dump(meta, handle, indent=1, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, os.path.join(folder, "meta.json"))
        except BaseException:
            try:
                os.remove(temp)
            except OSError:
                pass
            raise

    def _sweep(self, folder: str, meta: Dict[str, Any]) -> None:
        """Remove data files no reader can still be about to open. The store's lock is
        held and `meta` is the metadata on disk, so no other writer has a data file in
        place that the metadata does not name yet.

        The current file and the one before it stay: a reader that read the old
        metadata an instant before the swap opens the old file and finds it.
        """
        keep = {"meta.json", self._data_name(meta)}
        if meta.get("previous_version"):
            keep.add(self._data_name({"version": meta["previous_version"],
                                      "kind": meta.get("previous_kind")}))
        cutoff = time.time() - WRITER_SILENT_SECONDS
        for entry in os.listdir(folder):
            path = os.path.join(folder, entry)
            try:
                if entry.startswith("data-"):
                    if entry not in keep:
                        os.remove(path)
                elif entry.startswith("tmp-"):
                    if self._abandoned(path, cutoff):
                        os.remove(path)  # left behind by a writer that died
                elif entry.endswith(".tmp") and os.path.getmtime(path) < cutoff:
                    os.remove(path)
            except OSError:
                pass

    def update(self, name: str, key_column: Optional[str] = None,
               key_type: Optional[str] = None,
               description: Optional[str] = None) -> TableInfo:
        """Change a table's key column, key type or description. The content stays, and
        so do the options left out. Returns the metadata as it is now.

        Raises LookupTableError when there is no such table, the table has no such
        column or the key type is unknown, and LookupTableBusy (one of those) when
        another writer kept the lock of the store for longer than the wait allows;
        nothing is changed then.
        """
        folder = self._folder(name)
        if key_type is not None and key_type not in KEY_TYPES:
            raise LookupTableError("unknown key type %r (use one of %s)"
                                   % (key_type, ", ".join(KEY_TYPES)))
        with self._writing(name, create=False) as held:
            if not held:
                raise LookupTableMissing("no lookup table named %r" % (name,))
            meta = self._read_meta(name)[0]
            columns = meta.get("columns") or []
            if key_column is not None and key_column not in columns:
                raise LookupTableError("lookup table %s has no column %r (it has: %s)"
                                       % (name, key_column, ", ".join(columns)))
            wanted = {"key_column": key_column, "key_type": key_type,
                      "description": description}
            changes = {key: value for key, value in wanted.items()
                       if value is not None and meta.get(key) != value}
            if changes:
                meta.update(changes)
                self._write_meta(folder, meta)
        with self._lock:
            self._cache.pop(name, None)
        return TableInfo(**meta)

    def delete(self, name: str) -> bool:
        """Remove a table. Returns False when there was none.

        An upload to the same table that is under way is left alone: its writer makes
        the table again when it is done, as if its `put` had come after this.

        Raises LookupTableBusy when another writer kept the lock of the store for
        longer than the wait allows; the table is then as it was.
        """
        folder = self._folder(name)
        meta = os.path.join(folder, "meta.json")
        if not os.path.exists(meta):
            return False
        with self._writing(name, create=False) as held:
            if not held:
                return False
            try:
                os.remove(meta)
            except FileNotFoundError:
                return False
            for entry in os.listdir(folder):
                path = os.path.join(folder, entry)
                try:
                    if not entry.startswith("tmp-") or self._abandoned(path, None):
                        os.remove(path)
                except OSError:
                    pass
            try:
                os.rmdir(folder)
            except OSError:
                pass
        with self._lock:
            self._cache.pop(name, None)
        return True

    # -- reading ---------------------------------------------------------------------

    def info(self, name: str) -> TableInfo:
        """The table's metadata. Raises LookupTableError when there is no such table."""
        return TableInfo(**self._read_meta(name)[0])

    def exists(self, name: str) -> bool:
        try:
            self._read_meta(name)
            return True
        except LookupTableError:
            return False

    def list(self) -> List[TableInfo]:
        """Every table, by name."""
        try:
            names = sorted(os.listdir(self.root))
        except OSError:
            return []
        out = []
        for name in names:
            if _NAME.match(name):
                try:
                    out.append(self.info(name))
                except LookupTableError:
                    continue
        return out

    def path(self, name: str) -> str:
        """Where the table's file is at this moment, to show it or to find its folder.

        To read the file use `open`: a path is a name, and after two replacements or a
        delete the file of that name is gone.
        """
        meta, _ = self._read_meta(name)
        return os.path.join(self._folder(name), self._data_name(meta))

    def open(self, name: str) -> Tuple[TableInfo, BinaryIO]:
        """The table's metadata and its file, open for reading in binary: the two are of
        one version, and the file stays readable whatever replaces or deletes the table
        afterwards. Close the file when you are done with it.

        Raises LookupTableError when there is no such table, or its file was lost.
        """
        meta, raw = self._read_meta(name)
        while True:
            handle = self._open_data(name, meta)
            if handle is not None:
                try:
                    return TableInfo(**meta), handle
                except BaseException:
                    handle.close()
                    raise
            meta, raw = self._look_again(name, raw)

    def get(self, name: str) -> Table:
        """Load a table (or return the loaded one when the table has not changed)."""
        meta, raw = self._read_meta(name)
        while True:
            with self._lock:
                cached = self._cache.get(name)
            if cached is not None and cached[0] == raw:
                return cached[1]
            handle = self._open_data(name, meta)
            if handle is not None:
                with handle:
                    table = self._load(name, meta, handle)
                # A reader that was slow may put an older table here over a newer one.
                # That costs the next reader a load and no more: what is kept is used
                # only for the very metadata it was loaded by.
                with self._lock:
                    self._cache[name] = (raw, table)
                return table
            meta, raw = self._look_again(name, raw)

    def _open_data(self, name: str, meta: Dict[str, Any]) -> Optional[BinaryIO]:
        """The data file the metadata names, open; None when it is not there."""
        try:
            return open(os.path.join(self._folder(name), self._data_name(meta)), "rb")
        except FileNotFoundError:
            return None

    def _look_again(self, name: str, raw: bytes) -> Tuple[Dict[str, Any], bytes]:
        """The metadata as it is now, after the data file that the metadata `raw` named
        was not there.

        Changed metadata means the table was replaced since the first look (twice, or the
        file would still be there): the caller opens what it names now. A table that was
        deleted since has no metadata, and that is the error. Metadata that is byte for
        byte what it was names the file that is not there, and no writer leaves that
        behind: the file was lost, and looking a third time will not bring it back.
        """
        again, raw_again = self._read_meta(name)
        if raw_again == raw:
            raise LookupTableError("lookup table %s: its data file is missing" % (name,))
        return again, raw_again

    @staticmethod
    def _load(name: str, meta: Dict[str, Any], handle: BinaryIO) -> Table:
        info = TableInfo(**meta)
        if info.kind == "mmdb":
            try:
                return MmdbTable(info, MmdbReader(handle.read()))
            except MmdbError as err:
                raise LookupTableError("lookup table %s: %s" % (name, err))
        _, rows = (read_csv if info.kind == "csv" else read_jsonl)(handle, name)
        return RowTable(info, rows)

    def rows(self, name: str, limit: Optional[int] = None) -> List[Row]:
        """The table's rows, or the first `limit` of them."""
        out: List[Row] = []
        for row in self.get(name).rows():
            if limit is not None and len(out) >= limit:
                break
            out.append(row)
        return out

    def lookups(self) -> "StoreLookups":
        """A read-only mapping `name -> rows` for the query engine's `lookups` argument."""
        return StoreLookups(self)

    def handle(self, name: str, refresh_seconds: float = 30.0) -> "TableHandle":
        """A handle a long-running step keeps: it notices when the table is replaced."""
        return TableHandle(self, name, refresh_seconds)


def _as_datetime(value: Any) -> datetime:
    from trailgrep.core import parse_time
    return parse_time(value)


class StoreLookups(object):
    """`lookups[name]` is the list of rows of a table. Rows are read on first use and
    read again when the table is replaced."""

    def __init__(self, store: LookupTableStore) -> None:
        self._store = store
        self._rows: Dict[str, Tuple[str, List[Row]]] = {}

    def __getitem__(self, name: str) -> List[Row]:
        try:
            table = self._store.get(name)
        except LookupTableError:
            raise KeyError(name)
        return self._rows_of(name, table)

    def _rows_of(self, name: str, table: Table) -> List[Row]:
        cached = self._rows.get(name)
        if cached is None or cached[0] != table.info.version:
            cached = self._rows[name] = (table.info.version, list(table.rows()))
        return cached[1]

    def get(self, name: str, default: Any = None) -> Any:
        try:
            return self[name]
        except KeyError:
            return default

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and bool(_NAME.match(name)) and self._store.exists(name)

    def __iter__(self) -> Iterator[str]:
        return iter([info.name for info in self._store.list()])

    def __len__(self) -> int:
        return len(self._store.list())

    def keys(self) -> List[str]:
        return list(self)

    def items(self) -> Iterator[Tuple[str, List[Row]]]:
        for name in self:
            try:
                table = self._store.get(name)
            except LookupTableMissing:
                continue    # deleted since the names were listed
            except LookupTableError:
                raise KeyError(name)
            yield name, self._rows_of(name, table)


class TableHandle(object):
    """Gives a step the current table without reading the disk for every event.

    `table()` returns the loaded table. At most once per `refresh_seconds` it asks the
    store whether the table was replaced. If the table is deleted or a new file cannot
    be read, the last good table stays in use.
    """

    def __init__(self, store: LookupTableStore, name: str, refresh_seconds: float = 30.0,
                 clock: Any = time.monotonic) -> None:
        self.store = store
        self.name = name
        self.refresh_seconds = refresh_seconds
        self._clock = clock
        self._table = store.get(name)       # raises now when the table is missing
        self._checked = clock()

    def table(self) -> Table:
        now = self._clock()
        if now - self._checked >= self.refresh_seconds:
            self._checked = now
            try:
                self._table = self.store.get(self.name)
            except (LookupTableError, OSError):
                pass
        return self._table


def default_store() -> LookupTableStore:
    """The store under the data directory: `$TRAILGREP_LOOKUP_DIR`, or
    `$TRAILGREP_DATA_DIR/lookups` (`./trailgrep-data/lookups` when neither is set). That is the
    folder the `lookups` service (`trailgrep.lookups`) keeps uploaded tables in, so ingest
    and queries read the same tables."""
    root = os.environ.get("TRAILGREP_LOOKUP_DIR")
    if not root:
        root = os.path.join(os.environ.get("TRAILGREP_DATA_DIR") or "./trailgrep-data", "lookups")
    return LookupTableStore(root)


def table_from_file(path: str, key_column: Optional[str] = None, key_type: str = "exact",
                    kind: Optional[str] = None, max_bytes: int = DEFAULT_MAX_BYTES) -> Table:
    """Load a table straight from a file, without a store (for a local config file)."""
    name = re.sub(r"[^A-Za-z0-9_-]", "_", os.path.basename(path))[:64] or "table"
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            head = handle.read(512)
            handle.seek(max(0, size - 131072))
            tail = handle.read()
    except OSError as err:
        raise LookupTableError("cannot read lookup table %s: %s" % (path, err))
    if size > max_bytes:
        raise LookupTableError("lookup table %s: the file is larger than the limit of %d bytes"
                               % (path, max_bytes))
    if kind is None:
        kind = "mmdb" if METADATA_MARKER in tail else detect_kind(head)
    if kind == "mmdb":
        try:
            reader = MmdbReader.open(path)
        except MmdbError as err:
            raise LookupTableError("lookup table %s: %s" % (path, err))
        info = TableInfo(name=name, kind="mmdb", columns=["network"], size=size,
                         key_column="network", key_type="cidr")
        return MmdbTable(info, reader)
    with open(path, "rb") as handle:
        columns, rows = (read_csv if kind == "csv" else read_jsonl)(handle, name)
    if key_column is None:
        key_column = columns[0] if columns else None
    if key_column not in columns:
        raise LookupTableError("lookup table %s has no column %r (it has: %s)"
                               % (path, key_column, ", ".join(columns)))
    info = TableInfo(name=name, kind=kind, columns=columns, rows=len(rows), size=size,
                     key_column=key_column, key_type=key_type)
    return RowTable(info, rows)
