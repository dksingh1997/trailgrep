"""Segment files: the unit the chunk engine writes, lists, merges and deletes.

A segment is one immutable file:

    magic                     8 bytes  b"TGSEG01\\n"
    chunk 0 .. chunk n-1      the encoded chunks (`codec.encode_chunk`), one after the other
    token index               `tokenindex.build` over the n chunks
    footer                    JSON, zlib-compressed: the segment's id, what it replaces,
                              where the token index is, its crc32 and how many bytes at
                              its end say where its slices are, and per chunk what
                              `ChunkInfo` holds
    trailer                   24 bytes: offset of the footer (8), its length (4),
                              crc32 of the compressed footer (4), b"TGSEGEND"

A segment is a file in a folder or an object in a bucket (`remote.py`), with the same
bytes. A file is memory-mapped. Of an object only the parts a search asks for are read:
the footer, the token index, and the chunks, each with one ranged request and kept in a
cache on the local disk. The token index of a large segment is cut into slices
(`tokenindex.py`), and of such a one only the slices a search asks are read; where they
are is written at the end of the index, right before the footer, so that the request
for the footer brings it.

Nothing in a segment is ever changed. A new one is written under a temporary name and
renamed into place, so a reader sees a whole segment or none. A segment that takes the
place of others (after a merge, a deletion or the removal of old chunks) names them in
`replaces`; a reader that finds both ignores the replaced ones, and the writer removes
them afterwards. That is all the coordination there is: any number of processes may
write segments to one index at the same time.

Per chunk the footer keeps what lets a search skip it without reading it: the number of
rows, the smallest and largest `_time`, and the `_type` values with their counts (`*`
alone when there are too many to list).

A chunk's `uid` is given when the chunk is first written and kept when the chunk moves
to another segment. It starts with the time, so chunks sort in the order they were
written. With the row number it identifies an event (`_shard_doc`): a paged search
goes on from the event it stopped at, and aggregations read events in the order they
came in. A chunk whose rows are no longer the rows it was written with (it lost some
to a deletion, or it was made from several small chunks) lists in `origins` the `uid`s
its rows were first written under, and each of its rows keeps its first place (see
`rows.ROW_ORIGIN`), so an event has one number for as long as it is stored.
"""

from __future__ import annotations

import json
import mmap
import os
import struct
import threading
import time
import zlib
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .. import EngineError

__all__ = ["MAGIC", "SUFFIX", "ChunkInfo", "Segment", "Vanished", "write_segment",
           "pack_segment", "new_segment_id", "new_chunk_uid", "identify_chunks",
           "original_segment_id",
           "KIND_BITS", "TRAILER", "END"]

MAGIC = b"TGSEG01\n"
_END = END = b"TGSEGEND"
_TRAILER = TRAILER = struct.Struct("<QII8s")
SUFFIX = ".tgs"
FOOTER_VERSION = 1
#: The bit of each kind of value in the footer's `kinds` (see `contract.FIELD_KINDS`).
KIND_BITS = {"text": 1, "int": 2, "float": 4, "bool": 8, "date": 16}


class Vanished(EngineError):
    """A segment a search was reading is gone: it was merged away or deleted after the
    search listed the index. The engine runs the search again on what the index holds
    now. A file that is already open is not affected; this is a worker process that
    opens it by its path, and an object in a bucket."""
#: 2026-01-01T00:00:00Z in microseconds: where the time in a chunk's `uid` starts.
_UID_EPOCH_US = 1767225600 * 1000000
#: 13 hexadecimal digits of milliseconds and 12 of randomness in `new_segment_id`.
_SEGMENT_ID_BITS = (13 + 12) * 4


def new_segment_id() -> str:
    """A name that sorts by the time it was made and does not repeat across processes."""
    return "%013x-%s" % (int(time.time() * 1000), os.urandom(6).hex())


_UID_LOCK = threading.Lock()
_LAST_UID = [0]


#: The random bits at the end of a chunk's `uid`.
UID_RANDOM_BITS = 63


def new_chunk_uid() -> int:
    """The ordering prefix for a new chunk, below 2**112: larger than every number this process
    gave before, and larger than the ones any process gave a few microseconds earlier.
    The time since 2026 is in front (49 bits of microseconds), 63 random bits follow.

    Independent writers can draw the same prefix. SegmentWriter appends the ID of
    the original segment before publishing a chunk. A merge already carries the
    original UIDs in `origins`, so a merged chunk needs only this number for itself.
    Older writers used just this number, and earlier ones used 13 random bits."""
    made = ((int(time.time() * 1000000) - _UID_EPOCH_US) & ((1 << 49) - 1)) << UID_RANDOM_BITS
    made |= int.from_bytes(os.urandom(8), "big") >> (64 - UID_RANDOM_BITS)
    with _UID_LOCK:
        if made <= _LAST_UID[0]:
            made = _LAST_UID[0] + 1
        _LAST_UID[0] = made
    return made


class ChunkInfo(object):
    """What the footer says about one chunk."""

    __slots__ = ("uid", "offset", "length", "rows", "min_ns", "max_ns", "types", "origins")

    def __init__(self, uid: int, offset: int, length: int, rows: int, min_ns: int,
                 max_ns: int, types: Dict[str, int],
                 origins: Optional[List[int]] = None) -> None:
        self.uid = uid
        self.offset = offset
        self.length = length
        self.rows = rows
        self.min_ns = min_ns
        self.max_ns = max_ns
        self.types = types
        #: None: row `n` of the chunk is event `uid << 20 | n`. A list: the rows say
        #: themselves which event they are, as a place in this list and a row number.
        self.origins = origins

    def as_list(self) -> List[Any]:
        listed = [self.uid, self.offset, self.length, self.rows, self.min_ns, self.max_ns,
                  self.types]
        if self.origins is not None:
            listed.append(self.origins)
        return listed


def identify_chunks(segment_id: str, chunks: Sequence[Tuple[ChunkInfo, bytes]]) -> None:
    """Give newly ingested chunks permanent, distinct event-number prefixes.

    Keep the time and random draw first for ordering. The 25 hex digits of the
    original segment ID distinguish writers even if the draws repeat. Within
    this segment advance a repeated draw, keeping chunks in insertion order.
    A merge or deletion must never run this again on existing events.
    """
    origin = int(segment_id.replace("-", ""), 16)
    # Even a clock at the epoch and an all-zero draw must sort after old UIDs.
    previous = (1 << (112 - _SEGMENT_ID_BITS)) - 1
    for info, _ in chunks:
        previous = max(previous + 1, info.uid)
        info.uid = (previous << _SEGMENT_ID_BITS) | origin


def original_segment_id(uid: int) -> Optional[str]:
    """Undo the suffix added by `identify_chunks`. Legacy numbers have no suffix."""
    if type(uid) is not int or not (1 << 112) <= uid < (1 << (112 + _SEGMENT_ID_BITS)):
        return None
    digits = "%025x" % (uid & ((1 << _SEGMENT_ID_BITS) - 1))
    return digits[:13] + "-" + digits[13:]


def sync_folder(path: str) -> None:
    """Have a folder itself written to disk, so that a file that was just renamed into
    it is still there under its name after the machine lost power. Nothing happens
    where the file system cannot do that for a folder."""
    try:
        handle = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(handle)
    except OSError:
        pass
    finally:
        os.close(handle)


def pack_segment(segment_id: str, chunks: Sequence[Tuple[ChunkInfo, bytes]],
                 token_index: bytes, kinds: Dict[str, int], replaces: Sequence[str] = (),
                 opstamp: int = 0, created: Optional[float] = None,
                 index_end: int = 0, index_uid: Optional[str] = None) -> List[bytes]:
    """The bytes of a segment, as the parts they are made of: the magic, the chunks,
    the token index, and the footer with its trailer as the last part. `chunks` are
    `(info, encoded chunk)`; the offsets and lengths in `info` are set here. A chunk
    without rows has no bytes. `index_end` is the number of bytes at the end of a token
    index that is cut into slices which say where the slices are (`Formats.index_end`).
    `index_uid` is the identity of the index the segment is written for (`"uid"` in the
    index's settings): a reader takes a segment only when it names the index it is
    found in, so what an index of the same name left behind, or a writer that outlived
    it wrote late, is not read as part of a later one. None for an index that was made
    before indexes had one."""
    parts: List[bytes] = [MAGIC]
    offset = len(MAGIC)
    listed = []
    for info, blob in chunks:
        info.offset, info.length = offset, len(blob)
        parts.append(blob)
        offset += len(blob)
        listed.append(info.as_list())
    parts.append(token_index)
    place = [offset, len(token_index), zlib.crc32(token_index) & 0xffffffff]
    if index_end:
        place.append(int(index_end))
    described: Dict[str, Any] = {
        "v": FOOTER_VERSION, "id": segment_id,
        "created": time.time() if created is None else created,
        "replaces": list(replaces), "opstamp": int(opstamp),
        "tix": place,
        "chunks": listed, "kinds": kinds,
    }
    if index_uid:
        described["index"] = index_uid
    footer = zlib.compress(json.dumps(described, separators=(",", ":")).encode("utf-8"), 6)
    start = offset + len(token_index)
    parts.append(footer + _TRAILER.pack(start, len(footer), zlib.crc32(footer) & 0xffffffff,
                                        _END))
    return parts


def write_segment(folder: str, segment_id: str, chunks: Sequence[Tuple[ChunkInfo, bytes]],
                  token_index: bytes, kinds: Dict[str, int], replaces: Sequence[str] = (),
                  opstamp: int = 0, created: Optional[float] = None,
                  index_end: int = 0, index_uid: Optional[str] = None,
                  before_publish: Optional[Callable[[int], None]] = None,
                  stands: bool = False) -> str:
    """Write a segment file and return its path (see `pack_segment`).

    The file is written under a temporary name and renamed. A shared folder can
    carry the rename out and answer it with an error, so its answer is not what says
    whether the segment is stored: the files are. It is stored when the file that was
    written is under the name of the segment, and this returns as if the rename had
    answered. It is not when the temporary file could still be removed: a rename that
    was carried out leaves none. Otherwise it cannot be told.

    `stands`: the segment is part of its index from the moment it is stored (new
    events, in an index that does not go by receipts). When it cannot be told whether
    such a one is stored, the error says so (`EngineError.unknown`) and carries what
    `ChunkEngine.resolve` asks by; of any other segment the error is a plain one,
    because a receipt or a commit record has yet to make it count."""
    path = os.path.join(folder, segment_id + SUFFIX)
    temporary = "%s.%d.%s.tmp" % (path, os.getpid(), os.urandom(4).hex())
    written: Any = None              # the status of the file, once its rename is tried
    try:
        with open(temporary, "wb") as out:
            for part in pack_segment(segment_id, chunks, token_index, kinds, replaces,
                                     opstamp, created, index_end, index_uid):
                out.write(part)
            out.flush()
            os.fsync(out.fileno())
            if before_publish is not None:
                before_publish(out.tell())
            status = os.fstat(out.fileno())
        written = status
        os.replace(temporary, path)
        sync_folder(folder)
    except OSError as err:
        if written is not None and _is_file(path, written):
            try:
                sync_folder(folder)
            except OSError:
                pass                     # as `sync_folder` itself: it is stored
            return path                  # renamed, whatever the answer was
        try:
            os.unlink(temporary)
        except OSError as left:
            if written is not None and not _is_file(temporary, written):
                error = EngineError("chunk engine: it cannot be told whether %s was "
                                    "written (%s, then %s)" % (path, err, left))
                if stands:
                    error.unknown = True
                    error.pending = {"kind": "index", "segments": [segment_id],
                                     "unseen": True}
                raise error
        raise EngineError("chunk engine: cannot write %s: %s" % (path, err))
    return path


def _is_file(path: str, written: Any) -> bool:
    """Whether the file under `path` is the one `written` is the status of. False
    when it is another one, when there is none, and when it cannot be looked at."""
    try:
        return os.path.samestat(os.stat(path), written)
    except OSError:
        return False


class Segment(object):
    """One segment, opened for reading. Its footer is read at once, the token index and
    the chunks when a search asks for them.

    A segment file is memory-mapped. A segment in a bucket is given with `source`
    (`remote.RemoteSource`), which reads the parts asked for and keeps them in a cache
    on the local disk; `path` is then the address shown in messages.

    `sliced` is what reads a token index that is cut into slices without reading all of
    it (`Formats.sliced`: `SlicedIndex(data)` and `open_parts(end, size, fetch)`).
    Without it such an index is read whole, like any other."""

    def __init__(self, path: str, token_index_class: Any, source: Any = None,
                 sliced: Any = None) -> None:
        self.path = path
        #: None for a file; for an object in a bucket, where its bytes come from.
        self.remote = source
        self._index_class = token_index_class
        self._sliced = sliced
        self._index: Any = None
        #: The index is read slice by slice from the bucket.
        self._in_parts = False
        self._tix_view: Any = None
        self._map: Any = None
        if source is None:
            try:
                with open(path, "rb") as handle:
                    self.size = os.fstat(handle.fileno()).st_size
                    if self.size < len(MAGIC) + _TRAILER.size:
                        raise ValueError("too short")
                    self._map = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
            except FileNotFoundError:
                raise Vanished("chunk engine: the segment %s is gone: it was merged or "
                               "deleted after the index was listed" % (path,))
            except (OSError, ValueError) as err:
                raise EngineError("chunk engine: cannot open segment %s: %s" % (path, err))
        else:
            self.size = int(source.size)
        try:
            if self.size < len(MAGIC) + _TRAILER.size:
                raise ValueError("too short")
            if source is None:
                view = self._map
                start, length, crc, end = _TRAILER.unpack(view[self.size - _TRAILER.size:])
                if view[:len(MAGIC)] != MAGIC or end != _END \
                        or start + length != self.size - _TRAILER.size:
                    raise ValueError("not a segment file")
                packed = view[start:start + length]
                if zlib.crc32(packed) & 0xffffffff != crc:
                    raise ValueError("the footer is damaged")
            else:
                packed = source.footer()
            footer = json.loads(zlib.decompress(packed).decode("utf-8"))
            if not isinstance(footer, dict):
                raise ValueError("the footer is not one this engine writes")
            if footer.get("v") != FOOTER_VERSION:
                raise ValueError("footer version %r" % (footer.get("v"),))
            self.id: str = footer["id"]
            self.created: float = float(footer["created"])
            self.replaces: List[str] = list(footer["replaces"])
            self.opstamp: int = int(footer["opstamp"])
            #: The identity of the index the segment was written for; None in a segment
            #: of an index that was made before indexes had one.
            named = footer.get("index")
            self.index_uid: Optional[str] = named if isinstance(named, str) and named \
                else None
            self.kinds: Dict[str, int] = footer["kinds"]
            self._tix: Tuple[int, int] = (int(footer["tix"][0]), int(footer["tix"][1]))
            #: The crc32 of the token index; None in a segment written before it was kept.
            self._tix_crc: Optional[int] = int(footer["tix"][2]) if len(footer["tix"]) > 2 \
                else None
            #: The bytes at the end of the token index that say where its slices are;
            #: 0 for an index that is not cut into slices.
            self._tix_end: int = int(footer["tix"][3]) if len(footer["tix"]) > 3 else 0
            if not 0 <= self._tix_end <= self._tix[1]:
                raise ValueError("the end of the token index is longer than the index")
            self.chunks: List[ChunkInfo] = [ChunkInfo(*item) for item in footer["chunks"]]
        except (ValueError, KeyError, TypeError, IndexError, AttributeError, zlib.error,
                struct.error) as err:
            self.close()
            raise EngineError("chunk engine: segment %s cannot be read: %s" % (path, err))
        except EngineError:
            self.close()
            raise
        if source is not None:
            # What came with the footer in one read is kept: for a small segment that
            # is the token index and the chunks as well, for a large one the end of
            # its token index.
            source.adopt(self._tix, self.chunks, self._tix_end)
        self.rows = sum(chunk.rows for chunk in self.chunks)
        live = [chunk for chunk in self.chunks if chunk.rows]
        self.min_ns: Optional[int] = min(chunk.min_ns for chunk in live) if live else None
        self.max_ns: Optional[int] = max(chunk.max_ns for chunk in live) if live else None
        self._everything = 0
        for ordinal, chunk in enumerate(self.chunks):
            if chunk.rows:
                self._everything |= 1 << ordinal
        self._types: Dict[str, int] = {}
        self._any_type = 0   # chunks that hold too many `_type` values to list (`*`)
        for ordinal, chunk in enumerate(self.chunks):
            for value in chunk.types:
                if value == "*":
                    self._any_type |= 1 << ordinal
                else:
                    self._types[value] = self._types.get(value, 0) | (1 << ordinal)

    def close(self) -> None:
        self._index = None
        self._in_parts = False
        self._tix_view = None
        try:
            if self._map is not None:
                self._map.close()
        except (AttributeError, ValueError, BufferError):
            pass
        if self.remote is not None:
            self.remote.close()

    # -- reading -----------------------------------------------------------------

    @property
    def everything(self) -> int:
        """A bitmap with a bit for every chunk that holds rows."""
        return self._everything

    @property
    def locator(self) -> Any:
        """What another process opens this segment with (`fanout`): the path of a
        file, or what `remote.open_segment` takes for an object in a bucket."""
        return self.path if self.remote is None else self.remote.locator

    @property
    def token_index_size(self) -> int:
        """The bytes of the token index, from the footer: nothing is read."""
        return self._tix[1]

    @property
    def token_index_end(self) -> int:
        """The bytes at the end of the token index that say where its slices are, from
        the footer; 0 for an index that is not cut into slices."""
        return self._tix_end

    def footer_parts(self) -> Tuple[bytes, bytes]:
        """Of a segment in a bucket, what the footers object of its index keeps of it
        (`remote.pack_footers`): its compressed footer and the end of its token index,
        which is empty for an index that is not cut into slices."""
        return self.remote.footer_parts(self._tix, self._tix_end)

    def _token_index_view(self) -> Any:
        """The token index as it was written. One that is not is refused: a damaged
        one would leave chunks out of a search without a word."""
        if self._tix_view is not None:
            return self._tix_view
        start, length = self._placed()
        if self.remote is None:
            view = memoryview(self._map)[start:start + length]
            good = self._tix_crc is None or zlib.crc32(view) & 0xffffffff == self._tix_crc
        else:
            view = self.remote.token_index(start, length)
            good = self._tix_crc is None or zlib.crc32(view) & 0xffffffff == self._tix_crc
            if not good:
                # The copy in the cache may be the damaged one: read the object itself.
                view = self.remote.token_index(start, length, fresh=True)
                good = zlib.crc32(view) & 0xffffffff == self._tix_crc
        if not good:
            raise EngineError("chunk engine: the token index of %s is damaged" % (self.path,))
        self._tix_view = view
        if self._in_parts:
            # All of it is at hand now: it is read from there, not slice by slice.
            self._index = None
            self._in_parts = False
        return view

    def _placed(self) -> Tuple[int, int]:
        """Where the token index is, checked against the size of the segment."""
        start, length = self._tix
        if start < len(MAGIC) or start + length > self.size:
            raise EngineError("chunk engine: the token index of %s is not where the footer "
                              "says" % (self.path,))
        return start, length

    def _parted(self) -> bool:
        """Whether the token index would be read slice by slice from the bucket: it is
        cut into slices and not all of it is at hand."""
        return bool(self._tix_end) and self._sliced is not None and self.remote is not None \
            and self._tix_view is None and not self.remote.holds_token_index(self._tix[1])

    def token_index_end_job(self) -> Any:
        """For a segment in a bucket whose token index is read slice by slice and whose
        end (where the slices are) did not come with the footer: a function that
        fetches it into the cache. None when there is nothing to fetch."""
        if self._index is not None or not self._parted():
            return None
        start, length = self._tix
        return self.remote.token_index_end_job(start + length - self._tix_end, self._tix_end)

    def token_index_jobs(self, hashes: Any = None) -> List[Any]:
        """For a segment in a bucket: functions that fetch into the cache what the token
        index lacks there to answer for these hashes, to be run beside those of other
        segments. That is the slices the hashes are in, or the whole index: when
        `hashes` is None, when the index is not cut into slices, and when all of it
        takes less than the slices would."""
        if self.remote is None or self._tix_view is not None or not self._tix[1]:
            return []
        start, length = self._tix
        slices = None
        if hashes is not None and (self._in_parts or self._parted()):
            try:
                index = self.token_index()
            except EngineError:
                return []           # the search says so when it asks the index
            if self._in_parts:
                slices = index.unread(hashes)
                if not slices:
                    return []       # read before and still in memory: nothing is asked
        jobs, whole = self.remote.token_jobs(start, length, slices)
        if not (whole and jobs and self._in_parts):
            return jobs
        fetch = jobs[0]

        def all_of_it() -> None:
            fetch()
            self._index = None      # opened again, from all of it
            self._in_parts = False

        return [all_of_it]

    def token_index_bytes(self) -> bytes:
        return bytes(self._token_index_view())

    def _slice(self, number: int, offset: int, length: int, fresh: bool = False) -> Any:
        return self.remote.token_slice(number, self._tix[0], offset, length, fresh)

    def _opened(self) -> Any:
        """The reader of the token index. One that is cut into slices is not read whole
        to be checked: every slice is checked when it is first read."""
        if self._tix_end and self._sliced is not None and self._tix_view is None:
            start, length = self._placed()
            if self.remote is None:
                return self._sliced.SlicedIndex(memoryview(self._map)[start:start + length])
            if not self.remote.holds_token_index(length):
                at = start + length - self._tix_end
                try:
                    index = self._sliced.open_parts(
                        self.remote.token_index_end(at, self._tix_end), length, self._slice)
                except ValueError:
                    # The copy in the cache may be the damaged one: read the object.
                    index = self._sliced.open_parts(
                        self.remote.token_index_end(at, self._tix_end, fresh=True), length,
                        self._slice)
                self._in_parts = True
                return index
        return self._index_class(self._token_index_view())

    def token_index(self) -> Any:
        if self._index is None:
            try:
                self._index = self._opened()
            except ValueError as err:
                raise EngineError("chunk engine: the token index of %s cannot be read: %s"
                                  % (self.path, err))
        return self._index

    def types_mask(self, value: str) -> int:
        """A bitmap of the chunks that can hold an event with this `_type`."""
        return self._types.get(value, 0) | self._any_type

    def origin_numbers(self) -> Any:
        """The segments in which the events of this one were first written, each as
        the number `identify_chunks` put into the numbers of its chunks, as far as
        the chunks that hold rows say: a chunk from before chunks named their
        segment names none. Worked out when it is first asked and kept, because a
        segment never changes."""
        found = getattr(self, "_origin_numbers", None)
        if found is None:
            low, mask = 1 << 112, (1 << _SEGMENT_ID_BITS) - 1
            pieces = set()
            for chunk in self.chunks:
                if not chunk.rows:
                    continue
                for number in chunk.origins if chunk.origins is not None else (chunk.uid,):
                    if type(number) is int and low <= number < low << _SEGMENT_ID_BITS:
                        pieces.add(number & mask)
            found = self._origin_numbers = frozenset(pieces)
        return found

    def in_time(self, low: Optional[int], high: Optional[int]) -> int:
        """A bitmap of the chunks that can hold an event with `low <= _time < high`."""
        if low is None and high is None:
            return self._everything
        mask = 0
        for ordinal, chunk in enumerate(self.chunks):
            if chunk.rows and (high is None or chunk.min_ns < high) \
                    and (low is None or chunk.max_ns >= low):
                mask |= 1 << ordinal
        return mask

    def chunk_bytes(self, ordinal: int) -> bytes:
        chunk = self.chunks[ordinal]
        if self.remote is not None:
            return self.remote.chunk(ordinal, chunk.offset, chunk.length)
        return self._map[chunk.offset:chunk.offset + chunk.length]
