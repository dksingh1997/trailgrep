"""Lookup tables: reference data that events and queries are matched against.

A `LookupTableStore` keeps tables in a directory, one folder per table:

    <root>/<name>/meta.json            what the table is (see `TableInfo`)
    <root>/<name>/data-<version>.csv   the uploaded file, unchanged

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
"""

from __future__ import annotations

import csv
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

KINDS = ("csv", "jsonl", "mmdb")
KEY_TYPES = ("exact", "ci", "cidr")
DEFAULT_MAX_BYTES = 200 * 1024 * 1024
MMDB_COLUMN_SAMPLE = 1000
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_EXTENSIONS = {"csv": "csv", "jsonl": "jsonl", "mmdb": "mmdb"}
_CHUNK = 1024 * 1024

Row = Dict[str, str]


class LookupTableError(ValueError):
    """A table is missing, or a file cannot be used as a table."""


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
    """

    def __init__(self, root: Union[str, "os.PathLike[str]"],
                 max_bytes: int = DEFAULT_MAX_BYTES) -> None:
        self.root = os.fspath(root)
        self.max_bytes = int(max_bytes)
        self._cache: Dict[str, Tuple[Tuple[int, int], Table]] = {}
        self._lock = threading.Lock()

    # -- paths -----------------------------------------------------------------------

    def _folder(self, name: str) -> str:
        if not isinstance(name, str) or not _NAME.match(name):
            raise LookupTableError(
                "invalid lookup table name %r: use letters, digits, '_' and '-' "
                "(at most 64, starting with a letter or digit)" % (name,))
        return os.path.join(self.root, name)

    def _read_meta(self, name: str) -> Tuple[Dict[str, Any], Tuple[int, int]]:
        path = os.path.join(self._folder(name), "meta.json")
        try:
            with open(path, "rb") as handle:
                stat = os.fstat(handle.fileno())
                meta = json.loads(handle.read().decode("utf-8"))
        except FileNotFoundError:
            raise LookupTableError("no lookup table named %r" % (name,))
        except (OSError, ValueError) as err:
            raise LookupTableError("lookup table %s: cannot read its metadata: %s" % (name, err))
        if not isinstance(meta, dict) or "kind" not in meta:
            raise LookupTableError("lookup table %s: its metadata is damaged" % (name,))
        return meta, (stat.st_mtime_ns, stat.st_size)

    @staticmethod
    def _data_name(meta: Dict[str, Any]) -> str:
        return "data-%s.%s" % (meta.get("version"), _EXTENSIONS.get(meta.get("kind"), "bin"))

    # -- writing ---------------------------------------------------------------------

    def put(self, name: str, file: Any, kind: Optional[str] = None,
            key_column: Optional[str] = None, key_type: Optional[str] = None,
            description: Optional[str] = None, extra: Optional[Dict[str, Any]] = None,
            now: Any = None) -> TableInfo:
        """Create or replace a table from a file.

        file: a path, bytes, or an object with `read()` that returns bytes.
        kind: `csv`, `jsonl` or `mmdb`; worked out from the content when omitted.
        key_column: the column `lookup` matches (the first column when omitted).
        key_type: `exact` (default), `ci` or `cidr`.
        When the table exists, options left out keep their current values.

        Raises LookupTableError when the file is too large or cannot be read as a
        table; the existing table, if any, is then untouched.
        """
        folder = self._folder(name)
        if kind is not None and kind not in KINDS:
            raise LookupTableError("unknown kind %r (use one of %s)" % (kind, ", ".join(KINDS)))
        if key_type is not None and key_type not in KEY_TYPES:
            raise LookupTableError("unknown key type %r (use one of %s)"
                                   % (key_type, ", ".join(KEY_TYPES)))
        try:
            previous: Optional[Dict[str, Any]] = self._read_meta(name)[0]
        except LookupTableError:
            previous = None
        os.makedirs(folder, exist_ok=True)
        temp = os.path.join(folder, "tmp-%d-%s" % (os.getpid(), os.urandom(6).hex()))
        try:
            size, checksum, tail, head = self._copy_in(name, file, temp)
            if kind is None:
                kind = "mmdb" if METADATA_MARKER in tail else detect_kind(head)
            columns, count = self._inspect(name, temp, kind)
            if kind == "mmdb":
                if key_column not in (None, "network"):
                    raise LookupTableError("lookup table %s: an MMDB table is keyed by "
                                           "'network', not %r" % (name, key_column))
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
            version = checksum[:16]
            when = datetime.now(UTC) if now is None else _as_datetime(now)
            meta = {"name": name, "kind": kind, "columns": columns, "rows": count, "size": size,
                    "checksum": checksum, "updated": to_rfc3339(when), "key_column": key_column,
                    "key_type": key_type, "version": version, "description": description,
                    "extra": extra}
            if previous and previous.get("version") != version:
                meta["previous_version"] = previous.get("version")
                meta["previous_kind"] = previous.get("kind")
            final = os.path.join(folder, self._data_name(meta))
            os.replace(temp, final)
            self._write_meta(folder, meta)
        finally:
            if os.path.exists(temp):
                os.remove(temp)
        self._sweep(folder, meta)
        with self._lock:
            self._cache.pop(name, None)
        return TableInfo(**meta)

    def _copy_in(self, name: str, file: Any, temp: str) -> Tuple[int, str, bytes, bytes]:
        """Copy the upload to a temporary file. Returns size, SHA-256, last and first bytes."""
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
            with open(temp, "wb") as out:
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
        temp = os.path.join(folder, "meta-%d-%s.tmp" % (os.getpid(), os.urandom(6).hex()))
        with open(temp, "w", encoding="utf-8") as handle:
            json.dump(meta, handle, indent=1, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, os.path.join(folder, "meta.json"))

    def _sweep(self, folder: str, meta: Dict[str, Any]) -> None:
        """Remove data files no reader can still be about to open.

        The current file and the one before it stay: a reader that read the old
        metadata an instant before the swap opens the old file and finds it.
        """
        keep = {"meta.json", self._data_name(meta)}
        if meta.get("previous_version"):
            keep.add(self._data_name({"version": meta["previous_version"],
                                      "kind": meta.get("previous_kind")}))
        cutoff = time.time() - 3600
        for entry in os.listdir(folder):
            path = os.path.join(folder, entry)
            try:
                if entry.startswith("data-") and entry not in keep:
                    os.remove(path)
                elif (entry.startswith("tmp-") or entry.endswith(".tmp")) \
                        and os.path.getmtime(path) < cutoff:
                    os.remove(path)  # left behind by a writer that died
            except OSError:
                pass

    def delete(self, name: str) -> bool:
        """Remove a table. Returns False when there was none."""
        folder = self._folder(name)
        try:
            os.remove(os.path.join(folder, "meta.json"))
        except FileNotFoundError:
            return False
        for entry in os.listdir(folder):
            try:
                os.remove(os.path.join(folder, entry))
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
        """Where the table's file is, for a download."""
        meta, _ = self._read_meta(name)
        return os.path.join(self._folder(name), self._data_name(meta))

    def get(self, name: str) -> Table:
        """Load a table (or return the loaded one when the file has not changed)."""
        for attempt in (1, 2):
            meta, stamp = self._read_meta(name)
            with self._lock:
                cached = self._cache.get(name)
            if cached is not None and cached[0] == stamp:
                return cached[1]
            path = os.path.join(self._folder(name), self._data_name(meta))
            try:
                table = self._load(name, meta, path)
            except FileNotFoundError:
                if attempt == 1:
                    continue  # replaced between the two reads; the new metadata is there now
                raise LookupTableError("lookup table %s: its data file is missing" % (name,))
            with self._lock:
                self._cache[name] = (stamp, table)
            return table
        raise LookupTableError("lookup table %s: its data file is missing" % (name,))

    @staticmethod
    def _load(name: str, meta: Dict[str, Any], path: str) -> Table:
        info = TableInfo(**meta)
        if info.kind == "mmdb":
            try:
                return MmdbTable(info, MmdbReader.open(path))
            except MmdbError as err:
                raise LookupTableError("lookup table %s: %s" % (name, err))
        with open(path, "rb") as handle:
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
            yield name, self[name]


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
