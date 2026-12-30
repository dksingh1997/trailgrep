"""One large object read as several byte ranges, side by side.

A backfill hands whole objects to its workers, so a bucket of many files is read in
parallel and one 90 MB file is not. This module cuts such a file into pieces when that
is safe:

- the format is read line by line and no line depends on another (`jsonl`, or `text`
  without a parser that keeps state such as the header of a Zeek file);
- the object is stored plain (its first bytes are not gzip, zstd or Parquet);
- the store can be opened in the middle (a folder, S3, Google Cloud Storage, Azure
  Blob Storage).

A piece is the byte range `[start, end)`; it owns every line that *starts* in it. Its
reader opens the object one byte before `start`, drops what is left of the line that
began earlier, and reads past `end` to finish its own last line, so every line is read
by exactly one piece whatever the boundaries cut through.

Exactly-once is kept per piece. Each piece has its own row in the record of finished
files (`ingest_files`), under the key `<key>#bytes=<start>-<end>`, with the number of
events the engine took; a later backfill skips the pieces that are done and continues
the others where they stopped. While pieces are open the object's own row says so
(`MARK`), which keeps the live reader from reading the whole object a second time.
The row becomes `done` when the last piece is.

`_id` hashes the object key and a position. Within a piece the position is the piece's
first byte plus the event's number in the piece: unique within the object, because a
piece holds fewer events than bytes, and the same on a second reading with the same
piece size.
"""

from __future__ import annotations

import dataclasses
import os
from typing import Any, Dict, List, Mapping, Optional, Tuple

from trailgrep.ingest import DONE, FAILED
from trailgrep.ingest.formats import PARQUET_MAGIC, detect_compression
from trailgrep.ingest.state import FileRecord
from trailgrep.objstore import LocalStore, S3Store, open_listed
from trailgrep.objstore.azure import AzureBlobStore

#: The size of one piece. An object is cut only when it holds at least two of them.
PIECE_BYTES = 16 * 1024 * 1024
MARK = "read in byte ranges"
_SKIP_CHUNK = 64 * 1024

Task = Tuple[Any, Optional[FileRecord]]


def piece_bytes(svc: Any) -> int:
    """Bytes per piece: `backfill_split_mb` in the configuration or
    `TRAILGREP_BACKFILL_SPLIT_MB`, 16 when neither is set. 0 turns splitting off."""
    wanted = svc.app.config.get("backfill_split_mb")
    if wanted is None:
        wanted = os.environ.get("TRAILGREP_BACKFILL_SPLIT_MB")
    if wanted is None or wanted == "":
        return PIECE_BYTES
    try:
        size = float(wanted)
    except (TypeError, ValueError):
        return PIECE_BYTES
    return 0 if size <= 0 else max(64 * 1024, int(size * 1024 * 1024))


class Piece(object):
    """The byte range `[start, end)` of an object, shaped like its `ObjectInfo`."""

    def __init__(self, info: Any, start: int, end: int):
        self.key = info.key
        self.etag = info.etag
        self.last_modified = info.last_modified
        self.size = end - start
        self.start = start
        self.end = end
        self.total = info.size

    def __repr__(self) -> str:
        return "Piece(%r, %d, %d)" % (self.key, self.start, self.end)


def piece_key(key: str, start: int, end: int) -> str:
    return "%s#bytes=%d-%d" % (key, start, end)


def cut(info: Any, size: int) -> List[Piece]:
    """The pieces of an object, `size` bytes each; the last one holds what is left."""
    count = max(1, -(-info.size // size))
    return [Piece(info, number * size, min(info.size, (number + 1) * size))
            for number in range(count)]


def openable(store: Any) -> bool:
    """True for a store whose objects can be opened in the middle: a folder, S3, Google
    Cloud Storage (which is read through the S3 protocol) and Azure Blob Storage."""
    return isinstance(store, (LocalStore, S3Store, AzureBlobStore))


def open_at(store: Any, key: str, offset: int, etag: Optional[str] = None) -> Any:
    """A binary stream over the object from `offset` to its end. With `etag`, the etag
    a listing gave for the object: over that object and no other under its key, or
    ObjectChanged (`trailgrep.objstore.open_listed`), where the class of the store can
    hold a read to an etag (`open_from`); another store is opened as it is."""
    if etag:
        held = getattr(type(store), "open_from", None)
        if held is not None:
            return held(store, key, offset, etag)
    if offset <= 0:
        return store.open(key)
    if isinstance(store, S3Store):
        return store.client.get_object(Bucket=store.bucket, Key=store.prefix + key,
                                       Range="bytes=%d-" % (offset,))["Body"]
    if isinstance(store, AzureBlobStore):
        return store.client.get_blob(store.container, store.prefix + key,
                                     range="bytes=%d-" % (offset,))["Body"]
    raw = store.open(key)
    raw.seek(offset)
    return raw


def line_wise(plan: Any) -> bool:
    """True when every line of the rule's format stands on its own."""
    if plan.format == "jsonl":
        return True
    return plan.format == "text" and not getattr(plan, "line_parser", None)


def stored_plain(store: Any, key: str) -> bool:
    """True when the object's first bytes are not those of a compressed file."""
    try:
        raw = store.open(key)
        try:
            head = raw.read(4)
        finally:
            closer = getattr(raw, "close", None)
            if closer is not None:
                closer()
    except Exception:  # noqa: BLE001 - not readable now: read it whole, and fail there
        return False
    return detect_compression(head) == "none" and head[:4] != PARQUET_MAGIC


class Lines(object):
    """The lines of an object that start in `[start, end)`, as a binary stream. `raw`
    must begin one byte before `start` (at 0 for the first piece)."""

    def __init__(self, raw: Any, start: int, end: int):
        self._raw = raw
        self._at = max(0, start - 1)     # the offset of the next byte `_next` hands out
        self._end = end
        self._held = b""
        self._skipping = start > 0
        self._tail = False               # past `end`, finishing the last line
        self._done = end <= start

    def _next(self, size: int) -> bytes:
        if self._held:
            data, self._held = self._held[:size], self._held[size:]
            return data
        return self._raw.read(size)

    def _step(self, size: int) -> bytes:
        if self._skipping:
            # What is left of the line that began before this piece belongs to the
            # piece before it.
            data = self._next(_SKIP_CHUNK)
            newline = data.find(b"\n")
            if not data or (newline < 0 and self._at + len(data) >= self._end):
                self._done = True        # one line covers the whole piece
                return b""
            if newline < 0:
                self._at += len(data)
                return b""
            self._at += newline + 1
            self._held = data[newline + 1:] + self._held
            self._skipping = False
            self._done = self._at >= self._end
            return b""
        if not self._tail:
            data = self._next(min(size, self._end - self._at))
            if not data:
                self._done = True
                return b""
            self._at += len(data)
            if self._at >= self._end:
                if data[-1:] == b"\n":
                    self._done = True
                else:
                    self._tail = True
            return data
        data = self._next(min(size, _SKIP_CHUNK))
        newline = data.find(b"\n")
        if not data or newline >= 0:
            self._done = True
            return data[:newline + 1]
        return data

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            parts = []
            while not self._done:
                parts.append(self._step(1 << 20))
            return b"".join(parts)
        out = b""
        while not out and not self._done and size > 0:
            out = self._step(size)
        return out

    def close(self) -> None:
        closer = getattr(self._raw, "close", None)
        if closer is not None:
            closer()

    def __enter__(self) -> "Lines":
        return self

    def __exit__(self, *error: Any) -> None:
        self.close()


class _AsItIs(object):
    """A store that `open_listed` opens without a condition and looks up again after
    the read: all that can be done behind a store that cannot hold a read to an etag."""

    def __init__(self, store: Any):
        self._store = store

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def open(self, key: str) -> Any:
        return self._store.open(key)


class PieceStore(object):
    """An object store in which the piece's object holds only the piece's lines."""

    def __init__(self, store: Any, piece: Piece):
        self._store = store
        self._piece = piece

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def open(self, key: str) -> Any:
        piece = self._piece
        if key != piece.key:
            return self._store.open(key)
        return Lines(open_at(self._store, key, piece.start - 1), piece.start, piece.end)

    def open_listed(self, info: Any) -> Tuple[Any, Any]:
        """The lines of the piece, of the object a listing described and of no other
        under its key (`trailgrep.objstore.open_listed`). A piece is read long after
        its object was listed, the last one of a large file minutes after. When the
        object was replaced since, the piece is not read: ObjectChanged, before a line
        of the other object is handed out as one of the listed object. Behind a store
        that cannot hold a read to an etag the piece is read as it is, and the object
        is looked up again after the read."""
        piece = self._piece
        if info.key != piece.key:
            return open_listed(self._store, info)
        etag = info.etag or piece.etag
        if etag and getattr(type(self._store), "open_from", None) is not None:
            raw = open_at(self._store, info.key, piece.start - 1, etag)
            return Lines(raw, piece.start, piece.end), getattr(raw, "confirm", None)
        return open_listed(_AsItIs(self), info)


def _settled(row: Optional[FileRecord], max_attempts: int) -> bool:
    return row is not None and (row.status == DONE or (
        row.status == FAILED and row.attempts >= max_attempts))


def unfinished(seen: Optional[FileRecord]) -> bool:
    """True for the row of an object whose pieces are not all read yet."""
    return seen is not None and seen.status == FAILED and str(seen.error or "").startswith(MARK)


class Splitter(object):
    """The backfill's side of it: which objects are cut, the tasks of their pieces, and
    the object's own row once every piece has settled. Used by one thread."""

    def __init__(self, svc: Any, plan: Any, store: Any, workers: int, max_attempts: int):
        self.state = svc.file_state
        self.plan = plan
        self.store = store
        self.size = piece_bytes(svc)
        self.max_attempts = max_attempts
        self.active = (workers > 1 and self.size > 0 and openable(store)
                       and line_wise(plan))
        self._wanted: Dict[Tuple[str, str], bool] = {}
        self._open: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def wants(self, info: Any, seen: Optional[FileRecord] = None) -> bool:
        """True when this object is read in pieces: it is large enough and plain, or an
        earlier backfill already began to read it that way."""
        if unfinished(seen):
            return True
        if not self.active or info.size < 2 * self.size:
            return False
        if seen is not None and (int(seen.events or 0) or seen.pending is not None):
            # Partly read as a whole: continue as a whole. A row with a receipt the
            # engine has not been asked about counts no event yet, and its events may
            # be stored all the same: cut into pieces, the object would be read from
            # its first line, and the row that says so would be written over.
            return False
        slot = (info.key, info.etag)
        if slot not in self._wanted:
            self._wanted[slot] = stored_plain(self.store, info.key)
        return self._wanted[slot]

    def count(self, info: Any, seen: Optional[FileRecord] = None) -> int:
        """How many tasks this object makes."""
        return len(self._pieces(info, seen)) if self.wants(info, seen) else 1

    def _pieces(self, info: Any, seen: Optional[FileRecord]) -> List[Piece]:
        size = self.size or PIECE_BYTES
        if unfinished(seen):
            # Continue with the size the first reading used; it is in the row.
            try:
                size = int(str(seen.error).rsplit("=", 1)[1])      # type: ignore[union-attr]
            except (IndexError, ValueError):
                pass
        return cut(info, size)

    def begin(self, info: Any, seen: Optional[FileRecord]
              ) -> Tuple[List[Task], Optional[FileRecord]]:
        """Start (or continue) reading an object in pieces: the tasks of the pieces
        that still need reading, and the object's own row when there is none left.
        Marks the object as read in pieces before a task is handed out."""
        found = self._pieces(info, seen)
        size = found[0].size if len(found) > 1 else (self.size or PIECE_BYTES)
        rule_id = self.plan.rule.id
        rows: Dict[int, FileRecord] = {}
        todo: List[Task] = []
        for piece in found:
            row = self.state.get(rule_id, piece_key(info.key, piece.start, piece.end),
                                 info.etag)
            if row is not None and _settled(row, self.max_attempts):
                rows[piece.start] = row
                continue
            seed = None if row is None else dataclasses.replace(row, key=info.key)
            todo.append((piece, seed))
        entry = {"count": len(found), "rows": rows, "rule_id": rule_id}
        if not todo:
            return [], self._whole(info.key, info.etag, entry)
        self._open[(info.key, info.etag)] = entry
        if not unfinished(seen):
            self.state.put(FileRecord(
                rule_id=rule_id, key=info.key, etag=info.etag, status=FAILED,
                attempts=self.max_attempts,
                error="%s; the ranges that are not done are read by the next backfill. "
                      "piece_bytes=%d" % (MARK, size)))
        return todo, None

    def _whole(self, key: str, etag: str, entry: Mapping[str, Any]) -> FileRecord:
        """The object's own row, from the rows of its pieces."""
        rows = [entry["rows"][at] for at in sorted(entry["rows"])]
        failed = [(at, item) for at, item in sorted(entry["rows"].items())
                  if item.status != DONE]
        made = FileRecord(
            rule_id=entry["rule_id"], key=key, etag=etag,
            status=FAILED if failed else DONE,
            events=sum(int(item.events or 0) for item in rows),
            raw_bytes=sum(int(item.raw_bytes or 0) for item in rows),
            bad_records=sum(int(item.bad_records or 0) for item in rows),
            rejected=sum(int(item.rejected or 0) for item in rows))
        if failed:
            made.attempts = self.max_attempts
            made.error = "%d of %d byte ranges could not be read (the first begins at " \
                         "byte %d): %s" % (len(failed), len(rows), failed[0][0],
                                           failed[0][1].error or "no reason recorded")
        return made

    def settle(self, piece: Tuple[str, str, int, int],
               records: List[FileRecord]) -> Optional[FileRecord]:
        """Take in what a piece's worker recorded. Returns the object's own row once
        every piece has settled, else None."""
        key, etag, start, end = piece
        mine = [record for record in records if record.key == key and record.etag == etag]
        entry = self._open.get((key, etag))
        if not mine or entry is None:
            return None
        row = dataclasses.replace(mine[-1], key=piece_key(key, start, end))
        self.state.put(row)     # in place of what was written down while it was read
        if not _settled(row, self.max_attempts):
            return None
        entry["rows"][start] = row
        if len(entry["rows"]) < entry["count"]:
            return None
        del self._open[(key, etag)]
        return self._whole(key, etag, entry)

    def left_open(self) -> List[Tuple[str, str]]:
        """The objects whose pieces did not all settle in this run."""
        return sorted(self._open)


def result_piece(tasks: List[Task]) -> Optional[Piece]:
    """The piece a chunk is about, or None for a chunk of whole objects."""
    if len(tasks) == 1 and isinstance(tasks[0][0], Piece):
        return tasks[0][0]
    return None


def as_tuple(piece: Piece) -> Tuple[str, str, int, int]:
    return (piece.key, piece.etag, piece.start, piece.end)


def as_piece_row(piece: Piece, record: FileRecord) -> FileRecord:
    """A record of the piece's reading as the record of finished files keeps it: under
    the key of the piece. A worker reads a piece as if it were the object, so what it
    records carries the object's key, and under that key is the object's own row."""
    return dataclasses.replace(record, key=piece_key(piece.key, piece.start, piece.end))


__all__ = ["MARK", "PIECE_BYTES", "Lines", "Piece", "PieceStore", "Splitter",
           "as_piece_row", "as_tuple", "cut", "line_wise", "open_at", "openable",
           "piece_bytes", "piece_key", "result_piece", "stored_plain", "unfinished"]
