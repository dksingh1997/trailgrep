"""An index of the chunk engine kept in object storage.

    TRAILGREP_ENGINE=chunk
    TRAILGREP_ENGINE_URL=s3://my-bucket/trailgrep        (gs:// and az:// work the same)

The bucket holds what the folder of a local index holds, under the same names:

    <prefix>/<index>/index.json       the settings
    <prefix>/<index>/<id>.tgs         segments, never changed once written
    <prefix>/<index>/added.<id>.<size>.<identity>  the receipt of a segment of new
                                      events (`receipt.py`)
    <prefix>/<index>/commit.<n>-<identity>  which segments are part of the index
                                      (`commit.py`)
    <prefix>/<index>/rewrite.lease.<n>  who may merge and delete in the index right now
    <prefix>/<index>/footers.<n>-<crc>.tgf  the footers of its segments, once more

so a folder copied into a bucket is an index there, and the other way round.

Reading. A search lists the objects of the index (one request), and of each segment
reads only what it needs, each part with one ranged request: the footer, the token
index when the query names a token, and the chunks the token index and the time range
leave. Of the token index of a large segment, which is cut into slices, it reads the
slices the tokens of the query are in: one request for each, sent for all segments
side by side, where the whole index would be megabytes a segment. Every part read is
kept in a cache on the local disk (`Cache`), so the second search that needs it reads a
file. The cache is a folder of the machine, bounded in size, safe to delete at any
time, and never the only copy of anything. Chunks a search is known to need are fetched
side by side, neighbours in one request (`RemoteSource.runs`).

The footers object. A reader with an empty cache would ask for the end of every
segment, one request each. The footers of the segments are therefore kept once more in
one object (`pack_footers`): for each live segment that is larger than the end a
reader asks for, its footer and the end of its token index, and the names of the
segments a merge has replaced and not yet deleted. A reader that lacks the footers of
several segments fetches that object with one request, puts what it holds into its
cache, and does not open the replaced segments at all (`Bucket.install_footers`). The
object is a copy and never what decides: the listing says which segments there are, a
segment is never changed and a replaced one never comes back, so what the object says
of a segment is true for as long as the segment is listed, and a segment it does not
name is read as it was before. It is written by whoever holds the lock of the index
(`IndexBucket.write_footers`): after a forced merge, a deletion and retention, and
while events are ingested at most once in `FOOTERS_SECONDS`. Its name says which
segments it lists and which it names as replaced, so the writer sees in the listing
whether it is up to date. An index of which it would say something about fewer than
`FOOTERS_MIN` segments has none.

Writing. A new segment is one PUT of the whole object and one of its receipt, an
object without content whose name says which segment it is for (`receipt.py`); an
event can be searched when `ingest` returns, by every machine, because every search
lists the bucket again (`TRAILGREP_CHUNK_LIST_SECONDS` trades that for fewer requests).
The segment is part of the index from its receipt on: an upload that arrives after its
sender gave up has none and is never read. The writer keeps the parts of what it wrote
in its cache.

The settings. They are the one object of an index that is written again. A request
that the bucket finishes late would put old settings over newer ones, so they are
written with a write that is done only on the object that was read (`write_meta`,
`objstore.put_if_match`), and the first ones of an index only when there are none.

Taking away. Segments that a merge replaced stay in the bucket for a grace period
(`TRAILGREP_CHUNK_GRACE_SECONDS`, 300), so that a search another machine started
before the merge can finish; readers ignore them, as they ignore every segment another
one names in `replaces`. A deletion and the removal of old events delete objects at
once. A search that finds an object gone (`Vanished`) is run again by the engine on
what the index holds now.

Locking. The three things that take segments away (a merge, a deletion, retention)
are serialized on one machine by a file lock in the cache folder, and between machines
by a lease (`objstore/lease.py`): an object the taker writes with a write that only
succeeds when no such object exists, so of any number of machines that try in the same
moment exactly one gets it. Any number of machines may therefore ingest into one index
and merge it. The lease is short (`LEASE_SECONDS`) and its holder writes it again from
a thread of its own, so the lease of a machine that died ends soon and the others merge
again; a holder that was held up for longer than the lease writes nothing more. What is
left to chance: the clocks of the machines have to agree to within a few seconds, and
a store that cannot make the conditional write (none of the built-in ones) is used
with a pause and a look back instead, which is a check and not a guarantee.

Committing. The lease says who may rewrite; it cannot stop a request that is already
on its way. An upload that the bucket finishes after its sender gave up, or after the
sender's lease ran out, would put a segment into the index that was made from what the
index held some time ago: events deleted since would be back, and events merged since
would be there twice. So a segment that replaces others counts only once a commit
record names it (`commit.py`), and a record is written with the same conditional
write as the lease, under the number after the one the rewrite started from. Whoever
publishes that number first has rewritten the index; anyone else finds the number
taken and what it wrote is never read. The record also names every segment the index
holds, so a segment that is lost is noticed and not passed over, and a reader that
keeps its listing for a while (`TRAILGREP_CHUNK_LIST_SECONDS`) asks with two small
requests whether its record is still the newest: what was deleted or merged on another
machine is seen by the next search, and only new events may be late. The name of a
record carries the identity of the index, so the record of an index that was deleted
and created again is not taken for the one of the listing.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import logging
import mmap
import os
import shutil
import struct
import tempfile
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import quote

from ... import measurements
from ...core.scrub import scrub
from .. import EngineError, engine_index_id
from .commit import PREFIX as COMMIT_PREFIX
from .commit import Commit, name_of, number_of, parts_of, tag_of
from .receipt import PENDING, VOID, voided_among, voided_has, voided_lines, voided_name
from .receipt import name_of as receipt_name
from .receipt import parts_of as receipt_parts
from .segment import END, MAGIC, SUFFIX, TRAILER, ChunkInfo, Segment, Vanished, pack_segment
from .store import (CURRENT, DEFAULT_SEAL_SECONDS, LOOKS, META_FILE, STALE_SECONDS, Formats,
                    IndexFolder, Survey, _others, asked, by_receipt, by_record, settings_text,
                    uid_of)

try:
    import fcntl
except ImportError:  # pragma: no cover - not on Windows
    fcntl = None  # type: ignore

__all__ = ["Bucket", "Cache", "IndexBucket", "RemoteSource", "Vanished", "bucket_of",
           "open_bucket", "open_segment", "is_bucket_url", "warm", "warm_token_indexes",
           "CACHE_DIR_VARIABLE", "CACHE_BYTES_VARIABLE", "CACHE_FREE_VARIABLE",
           "DEFAULT_CACHE_FREE", "GRACE_VARIABLE", "LIST_VARIABLE",
           "AS_BUCKET_VARIABLE", "FOOTERS_PREFIX", "FOOTERS_SUFFIX", "FOOTERS_SECONDS",
           "FOOTERS_MIN", "FOOTERS_SEGMENTS", "footers_name", "pack_footers",
           "read_footers", "TAIL_VARIABLE", "RUN_GAP_VARIABLE", "RUN_BYTES_VARIABLE",
           "FETCH_THREADS_VARIABLE", "REQUEST_BYTES_VARIABLE", "FOOTERS_SECONDS_VARIABLE",
           "FOOTERS_SEGMENTS_VARIABLE", "DEFAULT_TAIL_BYTES", "DEFAULT_RUN_GAP",
           "DEFAULT_RUN_BYTES", "DEFAULT_FETCH_THREADS", "DEFAULT_REQUEST_BYTES",
           "DEFAULT_FOOTERS_SECONDS", "DEFAULT_FOOTERS_SEGMENTS", "SETTINGS", "GONE",
           "GONE_SIZE", "gone_mark", "is_gone"]

log = logging.getLogger(__name__)

#: The folder the cache is kept in (a folder per bucket is made inside it).
CACHE_DIR_VARIABLE = "TRAILGREP_CHUNK_CACHE_DIR"
#: The most bytes the cache of one bucket holds: a number, or one with KB, MB, GB, TB.
CACHE_BYTES_VARIABLE = "TRAILGREP_CHUNK_CACHE_BYTES"
#: The bytes the cache leaves free on the disk it is on, written like the size above.
#: 0: it may fill the disk, as far as its size lets it.
CACHE_FREE_VARIABLE = "TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES"
#: Seconds a segment that a merge replaced stays in the bucket.
GRACE_VARIABLE = "TRAILGREP_CHUNK_GRACE_SECONDS"
#: Seconds a listing of an index, and its settings, may be used again.
LIST_VARIABLE = "TRAILGREP_CHUNK_LIST_SECONDS"
#: For tests: `1` makes the engine treat a folder as a bucket, through `LocalStore`.
AS_BUCKET_VARIABLE = "TRAILGREP_CHUNK_AS_BUCKET"

DEFAULT_CACHE_BYTES = 8 << 30
DEFAULT_CACHE_FREE = 256 << 20
DEFAULT_GRACE_SECONDS = 300.0
#: The lease of an index is the objects `<index>/rewrite.lease.<generation>`.
LEASE_NAME = "rewrite"
#: A lease is good for this long after it was written. Its holder writes it again
#: every third of that for as long as it holds it, so the lease of a holder that died
#: ends this long (and the few seconds the clocks may differ) after its last sign of life.
LEASE_SECONDS = 90.0
#: Seconds between writing a lease and reading it back, on a store that cannot write
#: an object only when none is there.
LEASE_SETTLE_SECONDS = 0.3
#: What an index that was deleted has in the place of its settings (`gone_mark`,
#: `IndexBucket.destroy`), and how long that is: the settings of an index are never
#: this short, so a listing tells the two apart without a request.
GONE = b"TGGONE1\n"
GONE_SIZE = len(GONE) + 17


def gone_mark() -> bytes:
    """The mark a deletion writes over the settings of its index. No two are the same,
    so a request that was made on one mark is refused on a later one."""
    return GONE + os.urandom(8).hex().encode("ascii") + b"\n"


def is_gone(data: Any) -> bool:
    """Whether what was read under the name of the settings is the mark of a deleted
    index and not settings."""
    return bytes(data[:len(GONE)]) == GONE
#: The pauses, in seconds, before the reservation of a receipt that this process has
#: just written is looked for again, when the store does not show it yet: two more
#: reads at most, and never a second write.
RESERVATION_READ_PAUSES = (0.02, 0.08)
#: How a reader asks the bucket, as settings of the machine that reads. Each is read
#: once, when the program starts; a value that is no number, or no size such as
#: `256KiB`, leaves the default, and one outside its range is brought to the nearest
#: end of it. `SETTINGS` lists them as `{variable: (default, least, most)}`.
TAIL_VARIABLE = "TRAILGREP_CHUNK_TAIL_BYTES"
RUN_GAP_VARIABLE = "TRAILGREP_CHUNK_RUN_GAP_BYTES"
RUN_BYTES_VARIABLE = "TRAILGREP_CHUNK_RUN_BYTES"
FETCH_THREADS_VARIABLE = "TRAILGREP_CHUNK_FETCH_THREADS"
REQUEST_BYTES_VARIABLE = "TRAILGREP_CHUNK_REQUEST_BYTES"
FOOTERS_SECONDS_VARIABLE = "TRAILGREP_CHUNK_FOOTERS_SECONDS"
FOOTERS_SEGMENTS_VARIABLE = "TRAILGREP_CHUNK_FOOTERS_SEGMENTS"
DEFAULT_TAIL_BYTES = 256 << 10
DEFAULT_RUN_GAP = 64 << 10
DEFAULT_RUN_BYTES = 16 << 20
DEFAULT_FETCH_THREADS = 16
DEFAULT_REQUEST_BYTES = 1 << 20
DEFAULT_FOOTERS_SECONDS = 60.0
DEFAULT_FOOTERS_SEGMENTS = 1024
SETTINGS = {
    TAIL_VARIABLE: (DEFAULT_TAIL_BYTES, 64, 64 << 20),
    RUN_GAP_VARIABLE: (DEFAULT_RUN_GAP, 0, 64 << 20),
    RUN_BYTES_VARIABLE: (DEFAULT_RUN_BYTES, 64 << 10, 1 << 30),
    FETCH_THREADS_VARIABLE: (DEFAULT_FETCH_THREADS, 1, 256),
    REQUEST_BYTES_VARIABLE: (DEFAULT_REQUEST_BYTES, 0, 1 << 30),
    FOOTERS_SECONDS_VARIABLE: (DEFAULT_FOOTERS_SECONDS, 0, 86400),
    FOOTERS_SEGMENTS_VARIABLE: (DEFAULT_FOOTERS_SEGMENTS, 0, 65535),
}


def _setting(variable: str) -> Any:
    """The value of one of `SETTINGS` from the environment: a size in bytes, a count
    or a number of seconds, as its default is."""
    default, low, high = SETTINGS[variable]
    text = os.environ.get(variable, "").strip()
    if not text:
        return default
    try:
        if isinstance(default, float):
            found: Any = float(text)
            if found != found:
                return default
        elif variable.endswith("_BYTES"):
            found = _size(text, variable, int(default))
        else:
            found = int(text)
    except (ValueError, EngineError):
        return default
    return type(default)(max(low, min(found, high)))
#: The object that holds the footers of the segments of an index is
#: `<index>/footers.<segments>-<crc32 of their names>.tgf`.
FOOTERS_PREFIX = "footers."
FOOTERS_SUFFIX = ".tgf"
FOOTERS_MAGIC = b"TGFOOT1\n"
#: An index gets a footers object once the object would say something about this many
#: segments: fewer, and it saves no request.
FOOTERS_MIN = 2
#: Where the cache keeps the footers object of an index: `<index>/footers/<its name>`.
_FOOTERS_PART = "footers"
_FOOTERS_COUNT = struct.Struct("<I")
_FOOTERS_ENTRY = struct.Struct("<HQII")
_FOOTERS_NAME = struct.Struct("<H")
#: A listing made to see whether an index exists serves the call that follows it.
_HANDOFF_SECONDS = 2.0
#: A part in the cache is marked as used again at most this often.
_TOUCH_SECONDS = 600.0
#: What a disk answers that has no room left for a file.
_NO_ROOM = (errno.ENOSPC, errno.EDQUOT)
#: Seconds for which the cache does not look again for room that it could not make.
_ROOM_SECONDS = 5.0
#: How often a sweep reads the record of the cancelled publications again and writes
#: it again, when someone else wrote it in between (`IndexBucket._recorded`).
_VOIDED_TRIES = 4
_CRC = struct.Struct("<I")


def _seconds(value: Any, variable: str, default: float) -> float:
    text = os.environ.get(variable, "") if value is None else str(value)
    text = text.strip()
    if not text:
        return default
    try:
        number = float(text)
    except ValueError:
        number = -1.0
    if number < 0 or number != number:
        raise EngineError("%s must be a number of seconds, 0 or more: %r" % (variable, text))
    return number


def _size(value: Any, variable: str, default: int) -> int:
    """A number of bytes from a setting: `8589934592`, `8GB`, `512 MiB`, `0`."""
    text = os.environ.get(variable, "") if value is None else str(value)
    text = text.strip().lower().replace(" ", "")
    if not text:
        return default
    units = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}
    number, scale = text, 1
    for ending in ("ib", "b"):
        if number.endswith(ending):
            number = number[:-len(ending)]
            break
    if number and number[-1] in units:
        scale, number = units[number[-1]], number[:-1]
    try:
        found = float(number) * scale
    except ValueError:
        found = -1.0
    if found < 0 or found != found:
        raise EngineError("%s must be a size such as 8GB or a number of bytes: %r"
                          % (variable, text))
    return int(found)


#: The end of a segment object that is read to find its footer.
TAIL_BYTES = _setting(TAIL_VARIABLE)
#: Chunks are fetched in one request when the bytes between them are fewer than this,
#: up to this many bytes a request.
RUN_GAP = _setting(RUN_GAP_VARIABLE)
RUN_BYTES = _setting(RUN_BYTES_VARIABLE)
#: Requests in flight at once for one bucket.
FETCH_THREADS = _setting(FETCH_THREADS_VARIABLE)
#: What a request is taken to cost beside the bytes it reads, in bytes: slices of a
#: token index are fetched one by one while that takes less than fetching all of it.
REQUEST_BYTES = _setting(REQUEST_BYTES_VARIABLE)
#: While events are ingested the footers object is written again at most this often.
FOOTERS_SECONDS = _setting(FOOTERS_SECONDS_VARIABLE)
#: The footers object lists at most this many segments, the oldest: what a writer
#: sends again and a reader fetches in one piece stays bounded. The ends of the
#: segments beyond them are read one by one, as they were before there was the object.
#: With 0 no footers object is written, and none is read.
FOOTERS_SEGMENTS = _setting(FOOTERS_SEGMENTS_VARIABLE)


# --------------------------------------------------------------------------- the footers


def footers_name(segments: Iterable[str], replaced: Iterable[str] = ()) -> str:
    """The name of the footers object that holds the footers of the segments named and
    says that those of `replaced` are replaced: it changes when either does, so a
    listing of the index says whether the object is up to date."""
    names = sorted(segments)
    said = "\n".join(names) + "\n\n" + "\n".join(sorted(replaced))
    return "%s%d-%08x%s" % (FOOTERS_PREFIX, len(names),
                            zlib.crc32(said.encode("utf-8")) & 0xffffffff, FOOTERS_SUFFIX)


def pack_footers(entries: Sequence[Tuple[str, int, bytes, bytes]],
                 replaced: Sequence[str] = ()) -> bytes:
    """The bytes of a footers object. `entries` are segments as `(name, size of the
    object, compressed footer, end of the token index)`, the last empty for an index
    that is not cut into slices; `replaced` are the names of segments that are still in
    the bucket and that a merge has replaced.

        magic                 8 bytes  b"TGFOOT1\\n"
        number of segments    4 bytes
        per segment           length of its name (2), size of its object (8), length of
                              its footer (4), length of the end of its token index (4),
                              then the three
        number of replaced    4 bytes
        per replaced segment  length of its name (2), the name
        crc32 of all before   4 bytes
    """
    parts: List[bytes] = [FOOTERS_MAGIC, _FOOTERS_COUNT.pack(len(entries))]
    for name, size, packed, end in entries:
        raw = name.encode("utf-8")
        parts.append(_FOOTERS_ENTRY.pack(len(raw), int(size), len(packed), len(end)))
        parts.extend((raw, bytes(packed), bytes(end)))
    parts.append(_FOOTERS_COUNT.pack(len(replaced)))
    for name in replaced:
        raw = name.encode("utf-8")
        parts.extend((_FOOTERS_NAME.pack(len(raw)), raw))
    body = b"".join(parts)
    return body + _CRC.pack(zlib.crc32(body) & 0xffffffff)


def read_footers(data: bytes) -> Tuple[Dict[str, Tuple[int, bytes, bytes]], List[str]]:
    """What `pack_footers` wrote: `{name: (size, compressed footer, end of the token
    index)}` and the names of the replaced segments. ValueError when the bytes are not a
    footers object or are damaged."""
    head = len(FOOTERS_MAGIC)
    body = len(data) - _CRC.size
    if body < head + 2 * _FOOTERS_COUNT.size or bytes(data[:head]) != FOOTERS_MAGIC:
        raise ValueError("not a footers object")
    if zlib.crc32(data[:body]) & 0xffffffff != _CRC.unpack_from(data, body)[0]:
        raise ValueError("the footers object is damaged")
    try:
        at = head + _FOOTERS_COUNT.size
        entries: Dict[str, Tuple[int, bytes, bytes]] = {}
        for _ in range(_FOOTERS_COUNT.unpack_from(data, head)[0]):
            name_length, size, footer_length, end_length = _FOOTERS_ENTRY.unpack_from(data, at)
            at += _FOOTERS_ENTRY.size
            stop = at + name_length + footer_length + end_length
            if stop > body:
                raise ValueError("the footers object is cut short")
            name = bytes(data[at:at + name_length]).decode("utf-8")
            at += name_length
            entries[name] = (size, bytes(data[at:at + footer_length]),
                             bytes(data[at + footer_length:stop]))
            at = stop
        replaced: List[str] = []
        count = _FOOTERS_COUNT.unpack_from(data, at)[0]
        at += _FOOTERS_COUNT.size
        for _ in range(count):
            length = _FOOTERS_NAME.unpack_from(data, at)[0]
            at += _FOOTERS_NAME.size
            if at + length > body:
                raise ValueError("the footers object is cut short")
            replaced.append(bytes(data[at:at + length]).decode("utf-8"))
            at += length
    except struct.error:
        raise ValueError("the footers object is cut short")
    if at != body:
        raise ValueError("the footers object holds bytes that belong to nothing")
    return entries, replaced


def _modified(info: Any) -> float:
    """When an object of a listing was written, as seconds; 0 when the store does not
    say."""
    try:
        return float(info.last_modified.timestamp())
    except (AttributeError, TypeError, ValueError, OverflowError, OSError):
        return 0.0


# --------------------------------------------------------------------------- the cache


class Cache(object):
    """Parts of segments on the local disk: `<folder>/<index>/<segment>/<part>`.

    The parts are `footer`, `tix` (the token index, as it is in the segment so that it
    can be memory-mapped), `tixd` (the end of a token index that is cut into slices,
    which says where they are), `t<n>` (slice `n` of it) and `c<n>` (chunk `n`). The
    footers object of an index is kept as `<index>/footers/<its name>`. Every
    part but `tix` is written with its crc32 in front and read back only when that
    still fits, so a part the disk damaged is fetched again instead of being believed;
    the token index is checked against the crc32 in the footer by `Segment`, and a
    slice against the one in the end of the index.

    The cache holds at most `limit` bytes: when a write takes it past that, the parts
    used longest ago are removed until it is at four fifths. A limit of 0 turns the
    cache off. Several processes may share one folder.

    It also leaves `reserve` bytes of its disk free. A part that would take the disk
    under that is kept only after the parts used longest ago have made room for it, so
    a cache that is larger than its disk turns over like one that is at its limit; it
    is not kept when they cannot make that room, which is when something else has
    filled the disk. `release` gives room back to a program that asks for it: all the
    cache holds is a copy of what the bucket has.

    Parts are removed for room, or for the limit, only by a process that keeps parts
    there itself (`_mine`). One whose cache is off keeps none, so the folder holds what
    the processes it shares it with have read: a limit of 0 is not a size to bring
    their folder down to. And the folder has to be this user's own, as it has to be
    for a part to be written into it.
    """

    def __init__(self, directory: str, limit: int, reserve: Optional[Any] = None) -> None:
        self.directory = directory
        self.limit = max(0, int(limit))
        #: Bytes of its disk the cache leaves free (`CACHE_FREE_VARIABLE`).
        self.reserve = _size(reserve, CACHE_FREE_VARIABLE, DEFAULT_CACHE_FREE)
        self._lock = threading.Lock()
        self._known: Optional[int] = None    # bytes in the folder when it was last walked
        self._added = 0                      # bytes written since
        self._ready = False
        self._room_lock = threading.Lock()   # one walk for room at a time
        #: The most free bytes that removing parts could make when it was last tried in
        #: vain, and until when, on the clock that never goes back, more is not tried.
        self._refused: Tuple[int, float] = (0, 0.0)
        #: The kind of the failure that `failed` said last, None after `worked`.
        self._failing: Optional[Tuple[Any, ...]] = None

    def check(self) -> None:
        """Refuse a folder that is not this user's own, as `write` does, while nothing
        depends on the answer yet: an `EngineError` that names the setting. A writer
        asks before it puts a segment into the bucket. Refused after that, the call
        that stored the events would fail, and its caller would send them again.

        A cache that is off is not asked. A folder that cannot be made is no error
        here either: nothing is kept, and the parts are read from the bucket."""
        if self.limit > 0:
            self._prepare()

    def failed(self, err: BaseException) -> None:
        """Say that the parts of a segment this process wrote could not be kept, once
        for each kind of failure: one that stays would otherwise write a line for
        every segment. `worked` says when it is over."""
        kind = (type(err).__name__, getattr(err, "errno", None))
        if self._failing == kind:
            return
        self._failing = kind
        try:
            text = scrub("%s: %s" % (type(err).__name__, err))
        except Exception:  # noqa: BLE001 - what cannot be said is named by its kind
            text = type(err).__name__
        log.warning("The cache folder %s could not keep the parts of a new segment (%s). "
                    "The segment is stored and published; its parts are read from the "
                    "bucket when they are wanted.", self.directory, text)

    def worked(self) -> None:
        if self._failing is not None:
            self._failing = None
            log.warning("The cache folder %s keeps the parts of new segments again.",
                        self.directory)

    def _prepare(self) -> bool:
        """Make the folder, for this user only. False when that cannot be done."""
        if self._ready:
            return True
        try:
            os.makedirs(self.directory, mode=0o700, exist_ok=True)
            if not self._own(os.lstat(self.directory)):
                # Somebody else could put parts there for this process to read.
                raise EngineError(
                    "chunk engine: the cache folder %s belongs to another user or can "
                    "be written by others; set %s to a folder of your own"
                    % (self.directory, CACHE_DIR_VARIABLE))
        except OSError:
            return False
        self._ready = True
        return True

    @staticmethod
    def _own(found: Any) -> bool:
        """Whether a folder with that status is this user's and nobody else can write
        to it. Always, where the system has no users to tell apart."""
        return not hasattr(os, "geteuid") \
            or (found.st_uid == os.geteuid() and not found.st_mode & 0o022)

    def _mine(self) -> bool:
        """Whether the parts in the folder are this process's to remove: its cache is
        on, and the folder is one it writes to, or would (it is not made for the
        question). Removing is not reading: with the cache off this process has kept
        nothing there, and what is there belongs to those that share the folder."""
        if self.limit <= 0:
            return False
        if self._ready:
            return True
        try:
            return self._own(os.lstat(self.directory))
        except OSError:
            return False                 # no folder: nothing to remove

    def path(self, group: str, segment: str, part: str) -> str:
        return os.path.join(self.directory, group, segment, part)

    def has(self, group: str, segment: str, part: str) -> bool:
        return self.limit > 0 and os.path.exists(self.path(group, segment, part))

    def touch(self, path: str, modified: float) -> None:
        """Mark a part as used now, when it was last marked a while ago."""
        if time.time() - modified > _TOUCH_SECONDS:
            try:
                os.utime(path, None)
            except OSError:
                pass

    def read(self, group: str, segment: str, part: str,
             length: Optional[int] = None) -> Optional[bytes]:
        """A sealed part as it was written, or None: not there, not `length` bytes, or
        damaged (it is then removed)."""
        if self.limit <= 0:
            return None
        path = self.path(group, segment, part)
        try:
            with open(path, "rb") as handle:
                modified = os.fstat(handle.fileno()).st_mtime
                head = handle.read(_CRC.size)
                data = handle.read()
        except OSError:
            return None
        if len(head) != _CRC.size or (length is not None and len(data) != length) \
                or zlib.crc32(data) & 0xffffffff != _CRC.unpack(head)[0]:
            self.forget(group, segment, part)
            return None
        self.touch(path, modified)
        return data

    def write(self, group: str, segment: str, part: str, data: Any,
              sealed: bool = True) -> Optional[str]:
        """Keep a part and return its path; None when the cache is off or cannot be
        written, which is no error: the part is read from the bucket next time."""
        if self.limit <= 0 or not self._prepare():
            return None
        size = len(data) + (_CRC.size if sealed else 0)
        if self.reserve > 0 and not self._reclaim(self.reserve + size):
            return None
        path = self.path(group, segment, part)
        for last in (False, True):
            temporary = "%s.%d.%s.tmp" % (path, os.getpid(), os.urandom(4).hex())
            try:
                os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                with open(temporary, "wb") as out:
                    if sealed:
                        out.write(_CRC.pack(zlib.crc32(data) & 0xffffffff))
                    out.write(data)
                os.replace(temporary, path)
                break
            except OSError as err:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                # A disk that is full although it looked free enough, or a cache with
                # no reserve: the oldest parts go, and the part is written once more.
                if last or err.errno not in _NO_ROOM \
                        or not self._reclaim(self.reserve + size, full=True):
                    return None
        with self._lock:
            self._added += len(data)
            full = self._known is None or self._known + self._added > self.limit
        if full:
            self.trim()
        return path

    def forget(self, group: str, segment: str, part: str) -> None:
        try:
            os.unlink(self.path(group, segment, part))
        except OSError:
            pass

    def drop(self, group: str, segment: Optional[str] = None) -> None:
        """Remove the parts of one segment, or of a whole index."""
        if not group:
            return
        path = os.path.join(self.directory, group) if segment is None \
            else os.path.join(self.directory, group, segment)
        shutil.rmtree(path, ignore_errors=True)

    def free(self) -> Optional[int]:
        """The bytes free on the disk of the cache, or None when that cannot be told."""
        path = self.directory
        while True:
            try:
                return int(shutil.disk_usage(path).free)
            except FileNotFoundError:
                parent = os.path.dirname(path)
                if parent == path:
                    return None
                path = parent
            except OSError:
                return None

    def release(self, wanted: int) -> bool:
        """Give room back: remove the parts used longest ago until the disk of the
        cache has `wanted` bytes free. True when it has them, or cannot say; False when
        all the cache holds would not make that much room, and it then keeps what it
        holds. For a writer that is short of room for its next batch.

        A cache that is off has nothing to give, and neither has one whose folder is
        not this user's own (`_mine`): it removes nothing and says whether the disk
        has the room as it is."""
        return self._reclaim(int(wanted))

    def _reclaim(self, wanted: int, full: bool = False) -> bool:
        """Whether the disk has `wanted` bytes free, after removing the parts used
        longest ago when it has not. `full`: the disk refused a write whatever it says
        is free, so parts go in any case. A walk that could not make the room is not
        repeated for `_ROOM_SECONDS`."""
        free = self.free()
        if free is None:
            return not full
        if full:
            wanted = max(wanted, free + 1)
        elif free >= wanted:
            return True
        if not self._mine():
            return False
        with self._room_lock:
            if not full:
                free = self.free()
                if free is None or free >= wanted:
                    return True          # another thread made the room meanwhile
            most, until = self._refused
            if wanted > most and time.monotonic() < until:
                return False
            held = self.trim(wanted)
            free = self.free()
            if free is None or free >= wanted:
                return True
            # Not reached: all the cache holds would not make that room, or the disk
            # does not give back what was removed. Less than that may still be asked.
            most = free + held if wanted > free + held else free
            self._refused = (most, time.monotonic() + _ROOM_SECONDS)
            return False

    def trim(self, wanted: int = 0) -> int:
        """Bring the cache under its limit and return the bytes it holds. With
        `wanted`, the parts used longest ago also go until the disk has that many
        bytes free, and a fifth of the cache more so that the next parts fit without
        another walk; none go for that when all of them would not make the room.

        Nothing goes, and the folder is not walked, when its parts are not this
        process's to remove (`_mine`): it holds none of them, which is 0."""
        if not self._mine():
            return 0
        found: List[Tuple[float, int, str]] = []
        total = 0
        now = time.time()
        for folder, _, names in os.walk(self.directory):
            for name in names:
                if name == "lock" or name.endswith(".lock"):
                    continue
                path = os.path.join(folder, name)
                try:
                    stat = os.stat(path)
                except OSError:
                    continue
                if name.endswith(".tmp"):
                    if now - stat.st_mtime > 3600:   # left by a process that died
                        try:
                            os.unlink(path)
                        except OSError:
                            pass
                    continue
                found.append((stat.st_mtime, stat.st_size, path))
                total += stat.st_size
        goal = self.limit * 4 // 5 if total > self.limit else total
        if wanted > 0:
            free = self.free()
            short = wanted - free if free is not None else 0
            if 0 < short <= total:
                goal = min(goal, max(0, total - short - total // 5))
        if goal < total:
            found.sort()
            for _, size, path in found:
                if total <= goal:
                    break
                try:
                    os.unlink(path)
                except OSError:
                    continue
                total -= size
                try:
                    os.rmdir(os.path.dirname(path))   # the last part of its segment
                except OSError:
                    pass
        with self._lock:
            self._known, self._added = total, 0
        return total


# --------------------------------------------------------------------------- the bucket


def _address_of(url: str) -> str:
    """A store URL as it is shown: without its options and without a `/` at the end."""
    return url.split("?", 1)[0].rstrip("/")


def is_bucket_url(url: Any) -> bool:
    """Whether an engine address names a bucket (`s3://`, `gs://`, `az://`, or a scheme
    a plugin added) and not a folder."""
    text = str(url or "").strip()
    if "://" not in text:
        return False
    scheme = text.split("://", 1)[0].lower()
    if scheme in ("file", "http", "https", ""):
        return False
    from ...objstore import store_schemes

    return scheme in store_schemes()


def default_cache_folder(address: str, base: Optional[str] = None) -> str:
    """The cache folder of the bucket at `address`: a folder named after it in `base`,
    `TRAILGREP_CHUNK_CACHE_DIR`, or a folder of this user under the temporary files."""
    base = base or os.environ.get(CACHE_DIR_VARIABLE, "").strip()
    if not base:
        owner = "-%d" % os.geteuid() if hasattr(os, "geteuid") else ""
        base = os.path.join(tempfile.gettempdir(), "trailgrep-chunk-cache" + owner)
    base = os.path.abspath(os.path.expanduser(base))
    return os.path.join(base, hashlib.sha256(address.encode("utf-8")).hexdigest()[:16])


class _LeaseStore(object):
    """What `objstore.lease` asks of a store, sent through the bucket: counted with
    the rest, and failing the way the rest fails."""

    def __init__(self, bucket: "Bucket") -> None:
        self.bucket = bucket

    def list(self, prefix: str) -> List[Any]:
        return self.bucket.list(prefix)

    def open(self, key: str) -> Any:
        return io.BytesIO(self.bucket.get(key))

    def put(self, key: str, data: bytes) -> None:
        self.bucket.put(key, data)

    def delete(self, key: str) -> None:
        self.bucket.delete(key)

    def put_if_absent(self, key: str, data: bytes) -> Optional[bool]:
        return self.bucket.put_if_absent(key, data)


class _View(object):
    """What one thread sees for the length of a `Bucket.view`: the listing of each
    index it has read (`IndexBucket._listing`), by the index's name in the bucket, and
    the names of the indexes."""

    __slots__ = ("listings", "names", "surveys")

    def __init__(self) -> None:
        self.listings: Dict[str, Any] = {}
        self.surveys: Dict[str, Survey] = {}
        self.names: Optional[List[str]] = None


class Bucket(object):
    """A store, the cache in front of it, and the count of what was asked of it.

    `url` is what `objstore.open_store` takes. With `store` given (an object with the
    methods of `ObjectStore`) the URL is only a name, and the bucket cannot be opened
    again in another process (`shared` is False).
    """

    def __init__(self, url: str, cache_dir: Optional[str] = None,
                 cache_bytes: Optional[int] = None, store: Any = None,
                 grace: Optional[float] = None, list_seconds: Optional[float] = None,
                 settle: Optional[float] = None) -> None:
        self.url = url
        self.address_root = _address_of(url)
        #: The folder behind the bucket when it is one (`as_bucket`), else None.
        self.folder: Optional[str] = None
        self.shared = store is None
        self._store = store
        self._store_lock = threading.Lock()
        limit = _size(cache_bytes, CACHE_BYTES_VARIABLE, DEFAULT_CACHE_BYTES)
        self.cache = Cache(cache_dir or default_cache_folder(self.address_root), limit)
        self.grace = _seconds(grace, GRACE_VARIABLE, DEFAULT_GRACE_SECONDS)
        self.list_seconds = _seconds(list_seconds, LIST_VARIABLE, 0.0)
        #: None: decided when the store is opened (0 for a folder, where the file lock
        #: is all the locking there is).
        self._settle = settle
        self._leases: Optional[_LeaseStore] = None
        self._counts = {"gets": 0, "lists": 0, "puts": 0, "deletes": 0, "bytes_read": 0,
                        "newest_asked": 0,
                        "bytes_written": 0, "cache_hits": 0}
        self._count_lock = threading.Lock()
        self._fill_lock = threading.Lock()
        self._fills: Dict[Tuple[str, str], threading.Event] = {}
        #: The footers object of each index as it was last listed here: `{index: (name,
        #: size)}`. A search node is told it with the chunks it is sent.
        self.footers: Dict[str, Tuple[str, int]] = {}
        #: Per index, the footers object last read: its name, the segments it holds
        #: the footers of, and the segments it says are replaced.
        self._footers_read: Dict[str, Tuple[str, Any, Any, bool]] = {}
        #: Per index, when this process last wrote its footers object, on the clock of
        #: this machine that never goes back.
        self._footers_written: Dict[str, float] = {}
        self._threads: Any = None
        self._warm_slots = threading.BoundedSemaphore(FETCH_THREADS)
        self._views = threading.local()

    # -- one view for the calls of one query ----------------------------------------

    @contextlib.contextmanager
    def view(self, independent: bool = False) -> Iterator[None]:
        """What this thread asks inside the block is asked of the bucket once: a
        listing or the settings of an index are not read again by the next call. One
        query makes several calls (the index names, the settings, the kinds of its
        fields, one or two searches), and each would list the index again. The view
        keeps what it listed for itself (`_View`), so what another thread lists in the
        meantime does not change what this one sees."""
        depth = getattr(self._views, "depth", 0)
        previous = self.viewing()
        if not depth or independent:
            self._views.token = _View()
        self._views.depth = depth + 1
        try:
            yield
        finally:
            self._views.depth = depth
            self._views.token = previous

    def viewing(self) -> Any:
        """What stands for the view this thread is inside, or None."""
        return getattr(self._views, "token", None)

    # -- what a worker process opens the same bucket with ---------------------------

    @property
    def spec(self) -> Tuple[str, str, int]:
        return (self.url, self.cache.directory, self.cache.limit)

    @property
    def store(self) -> Any:
        if self._store is None:
            with self._store_lock:
                if self._store is None:
                    from ...objstore import ObjectStoreError, open_store

                    try:
                        self._store = open_store(self.url)
                    except (ObjectStoreError, ValueError) as err:
                        raise EngineError("chunk engine: %s" % (err,))
        return self._store

    @property
    def settle(self) -> float:
        if self._settle is None:
            from ...objstore import LocalStore

            self._settle = 0.0 if isinstance(self.store, LocalStore) else LEASE_SETTLE_SECONDS
        return self._settle

    def address(self, key: str) -> str:
        return "%s/%s" % (self.address_root, key)

    # -- counting ---------------------------------------------------------------------

    def _count(self, name: str, amount: int = 1) -> None:
        with self._count_lock:
            self._counts[name] += amount

    def hit(self) -> None:
        self._count("cache_hits")

    def stats(self) -> Dict[str, int]:
        """What this object asked of the store since it was made: `gets`, `lists`,
        `puts`, `deletes`, their sum as `requests`, `bytes_read`, `bytes_written`, and
        the parts the cache answered (`cache_hits`). `newest_asked`: how many of the
        `gets` were the requests by key that a look sends after its listing, for the
        commit record it went by and for the one after it (`IndexBucket._crossed`)."""
        with self._count_lock:
            out = dict(self._counts)
        out["requests"] = out["gets"] + out["lists"] + out["puts"] + out["deletes"]
        return out

    # -- requests ---------------------------------------------------------------------

    def _failed(self, what: str, key: str, err: Exception) -> EngineError:
        return EngineError("chunk engine: cannot %s %s: %s" % (what, self.address(key), err))

    def read(self, key: str, start: int, length: int) -> bytes:
        """Bytes of an object, with one ranged request. FileNotFoundError when the
        object is not there."""
        from ...objstore import read_range

        self._count("gets")
        try:
            data = read_range(self.store, key, start, length)
        except (FileNotFoundError, EngineError):
            raise
        except Exception as err:  # noqa: BLE001 - whatever the store's client raises
            raise self._failed("read", key, err)
        self._count("bytes_read", len(data))
        return data

    def get(self, key: str) -> bytes:
        """A whole object. FileNotFoundError when it is not there."""
        from ...objstore import read_current

        self._count("gets")
        try:
            data = read_current(self.store, key)
        except (FileNotFoundError, EngineError):
            raise
        except Exception as err:  # noqa: BLE001
            raise self._failed("read", key, err)
        self._count("bytes_read", len(data))
        return data

    def get_tagged(self, key: str) -> Tuple[bytes, str]:
        """A whole object and the tag of exactly what was read (`objstore.read_tagged`),
        "" when the store does not say. FileNotFoundError when it is not there."""
        from ...objstore import read_tagged

        self._count("gets")
        try:
            data, tag = read_tagged(self.store, key)
        except (FileNotFoundError, EngineError):
            raise
        except Exception as err:  # noqa: BLE001
            raise self._failed("read", key, err)
        self._count("bytes_read", len(data))
        return data, str(tag or "")

    def put_if_match(self, key: str, data: bytes, tag: str) -> Optional[bool]:
        """Write an object in the place of the one that has this tag, and only of that
        one (`objstore.put_if_match`): True, or False when another object or none is
        there, or None when the store cannot do that."""
        from ...objstore import put_if_match

        self._count("puts")
        try:
            done = put_if_match(self.store, key, data, tag)
        except EngineError:
            raise
        except Exception as err:  # noqa: BLE001
            raise self._failed("write", key, err)
        if done:
            self._count("bytes_written", len(data))
        return done

    def exists(self, key: str) -> bool:
        """Whether an object is there, with one request that reads nothing of it."""
        self._count("gets")
        try:
            return bool(self.store.exists(key))
        except EngineError:
            raise
        except Exception as err:  # noqa: BLE001
            raise self._failed("look for", key, err)

    def put(self, key: str, data: bytes) -> None:
        self._count("puts")
        try:
            self.store.put(key, data)
        except EngineError:
            raise
        except Exception as err:  # noqa: BLE001
            raise self._failed("write", key, err)
        self._count("bytes_written", len(data))

    def put_if_absent(self, key: str, data: bytes) -> Optional[bool]:
        """Write an object only when none is there (`objstore.put_if_absent`): True, or
        False when one is, or None when the store cannot do that."""
        from ...objstore import put_if_absent

        self._count("puts")
        try:
            done = put_if_absent(self.store, key, data)
        except EngineError:
            raise
        except Exception as err:  # noqa: BLE001
            raise self._failed("write", key, err)
        if done:
            self._count("bytes_written", len(data))
        return done

    def leases(self) -> _LeaseStore:
        """The store as `objstore.lease` uses it. One object for the life of the
        bucket, so that what it found out about the store is asked once."""
        with self._count_lock:
            if self._leases is None:
                self._leases = _LeaseStore(self)
            return self._leases

    def delete(self, key: str) -> None:
        self._count("deletes")
        try:
            self.store.delete(key)
        except EngineError:
            raise
        except Exception as err:  # noqa: BLE001
            raise self._failed("delete", key, err)

    def list(self, prefix: str, delimiter: Optional[str] = None) -> List[Any]:
        """The objects under a prefix (`ObjectInfo`). With a delimiter, only those
        whose keys do not hold it after the prefix (`objstore.list_folded`)."""
        from ...objstore import list_folded

        self._count("lists")
        try:
            if delimiter:
                return list(list_folded(self.store, prefix, delimiter))
            return list(self.store.list(prefix))
        except EngineError:
            raise
        except Exception as err:  # noqa: BLE001
            raise EngineError("chunk engine: cannot list %s: %s" % (self.address(prefix), err))

    # -- the footers of an index, from one object -------------------------------------

    def install_footers(self, group: str, name: str, size: int,
                        wanted: Sequence[Tuple[str, int]]) -> Any:
        """Put into the cache the footers of segments from the footers object `name`
        of the index `group`, so that their ends are not asked for one by one, and
        return the names of those among them that the object says are replaced: they
        need not be opened to read the index.

        `wanted` are segments as `(name, size of the object)`. The object is fetched,
        with one request, when that takes less than the ends of the segments that the
        cache has no footer of would, a request counted as `REQUEST_BYTES`; it is then
        kept in the cache, and fetched again on the same terms when the cache has
        dropped it and the footers it gave. A segment the object does not name, or
        names with another size, is left alone and read as it always was, and so is
        every segment when the object is gone or damaged. Nothing is done when the
        cache is off."""
        cache = self.cache
        if cache.limit <= 0 or FOOTERS_SEGMENTS <= 0:
            return frozenset()
        lacking = [(segment, length) for segment, length in wanted
                   if not cache.has(group, segment, "footer")]
        if not lacking:
            return frozenset()
        with self._count_lock:
            known = self._footers_read.get(group)
        read = known is not None and known[0] == name
        if read:
            # What this object says is known: only the segments it holds are worth it.
            said = frozenset(segment for segment, _ in lacking if segment in known[2])
            lacking = [(segment, length) for segment, length in lacking
                       if segment in known[1]]
            if not lacking:
                return said
        data = cache.read(group, _FOOTERS_PART, name)
        if data is None:
            if read and not known[3]:
                return said     # the cache kept nothing of it the last time either
            saved = sum(min(length, TAIL_BYTES) + REQUEST_BYTES for _, length in lacking)
            if len(lacking) < 2 or size + REQUEST_BYTES >= saved:
                return said if read else frozenset()
            try:
                data = self.get("%s/%s" % (group, name))
            except (FileNotFoundError, EngineError):
                # A newer one took its place since the listing.
                return said if read else frozenset()
            cache.write(group, _FOOTERS_PART, name, data)
        try:
            entries, replaced = read_footers(data)
        except ValueError:
            cache.forget(group, _FOOTERS_PART, name)
            entries, replaced = {}, []
        kept = self._install(group, entries, lacking)
        with self._count_lock:
            self._footers_read[group] = (name, frozenset(entries), frozenset(replaced),
                                         kept > 0)
        if known is not None and not read:
            cache.forget(group, _FOOTERS_PART, known[0])
        if read:
            return said
        gone = frozenset(replaced)
        return frozenset(segment for segment, _ in lacking if segment in gone)

    def forget_footers(self, group: str) -> None:
        """Forget what was read and written of the footers object of an index that is
        deleted or made anew."""
        with self._count_lock:
            self.footers.pop(group, None)
            self._footers_read.pop(group, None)
            self._footers_written.pop(group, None)

    def _install(self, group: str, entries: Dict[str, Tuple[int, bytes, bytes]],
                 lacking: Sequence[Tuple[str, int]]) -> int:
        """Write the footers `entries` has of the segments `lacking` into the cache,
        and return how many the cache took."""
        cache = self.cache
        kept = 0
        for segment, length in lacking:
            entry = entries.get(segment)
            if entry is None or entry[0] != length:
                continue
            packed, end = entry[1], entry[2]
            start = length - TRAILER.size - len(packed)
            if start < len(MAGIC):
                continue
            tail = packed + TRAILER.pack(start, len(packed), zlib.crc32(packed) & 0xffffffff,
                                         END)
            if cache.write(group, segment, "footer", tail) is None:
                continue
            kept += 1
            if end:
                cache.write(group, segment, "tixd", end)
        return kept

    # -- many requests at once --------------------------------------------------------

    def run_all(self, jobs: Sequence[Callable[[], None]], *, warmup: bool = False) -> None:
        """Run jobs side by side. One that fails is left alone: the read that needs
        what it would have fetched asks again and reports the failure. Only search
        cache fills may outlive a request. Metadata and publish work must finish."""
        from ... import searchguard

        def quiet(job: Callable[[], None]) -> None:
            try:
                job()
            except Exception:  # noqa: BLE001
                pass

        if not jobs:
            return
        guarded = warmup and searchguard.remaining() is not None
        if len(jobs) == 1 and not guarded:
            quiet(jobs[0])
            return
        with self._store_lock:
            if self._threads is None:
                self._threads = ThreadPoolExecutor(FETCH_THREADS, "trailgrep-fetch")
            threads = self._threads
        if not guarded:
            list(threads.map(quiet, jobs))
            return

        # A running storage call cannot be interrupted. Bound submitted work
        # across all searches, including calls whose clients have gone away.
        # Releasing on Future.cancel() would leave cancelled items (and their
        # references to segments) in the executor's unbounded work queue.
        abandoned = threading.Event()

        def fetch(job: Callable[[], None]) -> None:
            try:
                if not abandoned.is_set():
                    quiet(job)
            finally:
                self._warm_slots.release()

        pending = set()
        try:
            for job in jobs:
                while not self._warm_slots.acquire(timeout=searchguard.wait_time(None)):
                    searchguard.check()
                try:
                    searchguard.check()
                    task = threads.submit(fetch, job)
                except BaseException:
                    self._warm_slots.release()
                    raise
                pending.add(task)
            while pending:
                done, pending = wait(pending, timeout=searchguard.wait_time(None))
                for task in done:
                    task.result()
            searchguard.check()
        finally:
            abandoned.set()

    def fetch_all(self, jobs: Sequence[Tuple[int, Callable[[], None]]],
                  budget: Optional[int] = None) -> None:
        """Run fetch jobs (`RemoteSource.runs`) side by side, as many as fit in
        `budget` bytes: half the cache when not given, so that what was fetched is
        still there when it is read. The chunks left out are read when their turn
        comes."""
        if budget is None:
            budget = self.cache.limit // 2
        picked: List[Callable[[], None]] = []
        total = 0
        for size, job in jobs:
            if picked and total + size > budget:
                break
            picked.append(job)
            total += size
        self.run_all(picked, warmup=True)

    def close(self) -> None:
        with self._store_lock:
            threads, self._threads = self._threads, None
        if threads is not None:
            threads.shutdown(wait=False)


_BUCKETS: Dict[Any, Bucket] = {}
_BUCKETS_LOCK = threading.Lock()


def open_bucket(spec: Tuple[str, str, int]) -> Bucket:
    """The bucket of a `Bucket.spec`, one object per process."""
    with _BUCKETS_LOCK:
        bucket = _BUCKETS.get(spec)
        if bucket is None:
            bucket = _BUCKETS[spec] = Bucket(spec[0], cache_dir=spec[1], cache_bytes=spec[2])
        return bucket


def bucket_of(url: Any, options: Dict[str, Any]) -> Optional[Bucket]:
    """The bucket an engine address names, or None for a folder.

    Options (all optional): `store`, an object store to use instead of opening the URL;
    `cache_dir` and `cache_bytes`; `grace_seconds`; `list_seconds`; `lease_settle`;
    `as_bucket`, which with a folder address makes the folder a bucket through
    `LocalStore` (what `TRAILGREP_CHUNK_AS_BUCKET=1` does, for tests)."""
    text = str(url or "").strip()
    settings = {"cache_bytes": options.get("cache_bytes"), "grace": options.get("grace_seconds"),
                "list_seconds": options.get("list_seconds"),
                "settle": options.get("lease_settle")}
    base = options.get("cache_dir")
    store = options.get("store")
    if store is not None:
        name = text or "store://%x" % id(store)
        return Bucket(name, cache_dir=default_cache_folder(_address_of(name), base),
                      store=store, **settings)
    if is_bucket_url(text):
        return Bucket(text, cache_dir=default_cache_folder(_address_of(text), base), **settings)
    as_bucket = options.get("as_bucket")
    if as_bucket is None:
        as_bucket = os.environ.get(AS_BUCKET_VARIABLE, "").strip() == "1"
    if not as_bucket:
        return None
    from .engine import _root_of

    root = _root_of(text)
    address = "file://" + quote(root)
    if base or os.environ.get(CACHE_DIR_VARIABLE, "").strip():
        folder = default_cache_folder(address, base)
    else:
        folder = root.rstrip(os.sep) + ".cache"    # beside the folder, and removed with it
    bucket = Bucket(address, cache_dir=folder, **settings)
    bucket.folder = root
    return bucket


# --------------------------------------------------------------------------- one segment


class RemoteSource(object):
    """Where the bytes of one segment object come from: the cache, else the bucket."""

    def __init__(self, bucket: Bucket, key: str, size: int) -> None:
        self.bucket = bucket
        self.key = key
        self.size = int(size)
        self.group, _, name = key.rpartition("/")
        self.name = name[:-len(SUFFIX)] if name.endswith(SUFFIX) else name
        self.path = bucket.address(key)
        #: The end of the object as it was read to find the footer: `(offset, bytes)`.
        self._window: Optional[Tuple[int, bytes]] = None
        #: The end of a token index that is cut into slices, once it was read.
        self._end: Optional[bytes] = None
        self._maps: List[Any] = []

    @property
    def locator(self) -> Tuple[str, Any, str, int]:
        return ("bucket", self.bucket.spec, self.key, self.size)

    def _read(self, start: int, length: int) -> bytes:
        try:
            data = self.bucket.read(self.key, start, length)
        except FileNotFoundError:
            raise Vanished("chunk engine: the segment %s is gone: it was merged or deleted "
                           "while it was read" % (self.path,))
        if len(data) != length:
            raise EngineError("chunk engine: %s gave %d bytes from byte %d where %d were "
                              "asked for" % (self.path, len(data), start, length))
        return data

    # -- the footer -------------------------------------------------------------------

    def load(self) -> None:
        """Read the end of the object, where the footer is, unless the cache has the
        footer. Safe to run in a thread of its own before `footer`."""
        if self._window is None and not self.bucket.cache.has(self.group, self.name, "footer"):
            self._fetch_tail()

    def _fetch_tail(self) -> None:
        take = min(self.size, TAIL_BYTES)
        self._window = (self.size - take, self._read(self.size - take, take))

    def _packed(self, tail: bytes) -> bytes:
        """The compressed footer in `tail` (the footer and the trailer), checked.
        ValueError when it is not the end of a segment of this size."""
        if len(tail) < TRAILER.size:
            raise ValueError("too short")
        start, length, crc, end = TRAILER.unpack(tail[-TRAILER.size:])
        if end != END or start < len(MAGIC) or start + length != self.size - TRAILER.size \
                or len(tail) != length + TRAILER.size:
            raise ValueError("not a segment file")
        packed = tail[:length]
        if zlib.crc32(packed) & 0xffffffff != crc:
            raise ValueError("the footer is damaged")
        return packed

    def footer(self) -> bytes:
        """The compressed footer of the segment. ValueError when the object is not a
        segment or its footer is damaged."""
        cache = self.bucket.cache
        if self._window is None:
            tail = cache.read(self.group, self.name, "footer")
            if tail is not None:
                try:
                    packed = self._packed(tail)
                except ValueError:
                    cache.forget(self.group, self.name, "footer")   # read the object itself
                else:
                    self.bucket.hit()
                    return packed
            self._fetch_tail()
        base, data = self._window  # type: ignore[misc]
        if len(data) < TRAILER.size:
            raise ValueError("too short")
        start, length, _, end = TRAILER.unpack(data[-TRAILER.size:])
        if end != END or start < len(MAGIC) or start + length != self.size - TRAILER.size:
            raise ValueError("not a segment file")
        if base == 0 and data[:len(MAGIC)] != MAGIC:
            raise ValueError("not a segment file")
        if start < base:      # a footer larger than what was read of the end
            tail = self._read(start, length + TRAILER.size)
        else:
            tail = data[start - base:]
        packed = self._packed(tail)
        cache.write(self.group, self.name, "footer", tail)
        return packed

    def footer_parts(self, tix: Tuple[int, int], end: int) -> Tuple[bytes, bytes]:
        """What the footers object of the index keeps of this segment: its compressed
        footer, and the last `end` bytes of its token index, which is at `tix` (empty
        when `end` is 0). From the cache when it has them, as the process that wrote
        or opened the segment does."""
        try:
            packed = self.footer()
        finally:
            self._window = None
        if not end:
            return bytes(packed), b""
        start, length = tix
        found = self._end if self._end is not None and len(self._end) == end else None
        if found is None:
            found = self.bucket.cache.read(self.group, self.name, "tixd", end)
        if found is None:
            found = self._of_whole(length - end, end)
        if found is None:
            found = self.token_index_end(start + length - end, end)
        return bytes(packed), bytes(found)

    def adopt(self, tix: Tuple[int, int], chunks: Sequence[ChunkInfo], end: int = 0) -> None:
        """Keep what was read together with the footer: the token index and the chunks
        that lie in the end of the object that was read. For a small segment that is
        all of it, and one request was all it took. Of a token index that is cut into
        slices and does not lie there, its last `end` bytes are kept, which say where
        the slices are."""
        window, self._window = self._window, None
        if window is None:
            return
        base, data = window
        cache = self.bucket.cache
        start, length = tix
        if length and start >= base:
            cache.write(self.group, self.name, "tix", data[start - base:start - base + length],
                        sealed=False)
        elif end and start + length - end >= base:
            at = start + length - end - base
            self._end = data[at:at + end]
            cache.write(self.group, self.name, "tixd", self._end)
        for ordinal, info in enumerate(chunks):
            if info.length and info.offset >= base:
                cache.write(self.group, self.name, "c%d" % ordinal,
                            data[info.offset - base:info.offset - base + info.length])

    # -- the token index ----------------------------------------------------------------

    def _mapped(self, length: int) -> Any:
        cache = self.bucket.cache
        if cache.limit <= 0:
            return None
        path = cache.path(self.group, self.name, "tix")
        try:
            with open(path, "rb") as handle:
                found = os.fstat(handle.fileno())
                if found.st_size != length:
                    return None
                mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        except (OSError, ValueError):
            return None
        self._maps.append(mapped)
        cache.touch(path, found.st_mtime)
        return memoryview(mapped)

    def token_index(self, start: int, length: int, fresh: bool = False) -> Any:
        """The token index as a buffer: the cached file, memory-mapped, or the bytes
        from the bucket. `fresh` reads the bucket whatever the cache holds."""
        if not length:
            return memoryview(b"")
        cache = self.bucket.cache
        if fresh:
            cache.forget(self.group, self.name, "tix")
        else:
            view = self._mapped(length)
            if view is not None:
                self.bucket.hit()
                return view
        data = self._read(start, length)
        if cache.write(self.group, self.name, "tix", data, sealed=False) is not None:
            view = self._mapped(length)
            if view is not None:
                return view
        return memoryview(data)

    def holds_token_index(self, length: int) -> bool:
        """Whether the cache holds the whole token index, `length` bytes."""
        cache = self.bucket.cache
        if cache.limit <= 0:
            return False
        try:
            return os.path.getsize(cache.path(self.group, self.name, "tix")) == length
        except OSError:
            return False

    def token_jobs(self, start: int, length: int,
                   slices: Optional[Sequence[Tuple[int, int, int]]] = None
                   ) -> Tuple[List[Callable[[], None]], bool]:
        """Jobs that fetch into the cache what a search is about to ask of the token
        index, and whether that is the whole index. `slices` are the slices the search
        reads, as `(number, offset in the index, length)`; None for an index that is
        read whole. Slices that lie close together are fetched with one request. The
        whole index is fetched when that takes less than the slices would, a request
        counted as `REQUEST_BYTES`. No jobs when the cache has it all, or is off."""
        cache = self.bucket.cache
        if cache.limit <= 0 or cache.has(self.group, self.name, "tix"):
            return [], False
        if slices is not None:
            wanted = sorted((start + offset, size, number) for number, offset, size in slices
                            if size and not cache.has(self.group, self.name, "t%d" % number))
            jobs = self._runs_of(wanted, "t")
            if sum(size + REQUEST_BYTES for size, _ in jobs) < length + REQUEST_BYTES:
                return [job for _, job in jobs], False

        def fetch() -> None:
            cache.write(self.group, self.name, "tix", self._read(start, length), sealed=False)

        return [fetch], True

    def token_index_end(self, start: int, length: int, fresh: bool = False) -> bytes:
        """The end of a token index that is cut into slices: the `length` bytes from
        byte `start` of the object. They came with the footer when that was read from
        the bucket; else the cache has them, or one request fetches them. `fresh` reads
        the bucket whatever is kept."""
        cache = self.bucket.cache
        if fresh:
            self._end = None
            cache.forget(self.group, self.name, "tixd")
        else:
            if self._end is not None and len(self._end) == length:
                return self._end
            data = cache.read(self.group, self.name, "tixd", length)
            if data is not None:
                self.bucket.hit()
                self._end = data
                return data
        data = self._read(start, length)
        cache.write(self.group, self.name, "tixd", data)
        self._end = data
        return data

    def token_index_end_job(self, start: int, length: int) -> Optional[Callable[[], None]]:
        """A job that fetches the end of a token index into the cache, or None when it
        is at hand or the cache is off."""
        cache = self.bucket.cache
        if self._end is not None or cache.limit <= 0 \
                or cache.has(self.group, self.name, "tixd"):
            return None

        def fetch() -> None:
            cache.write(self.group, self.name, "tixd", self._read(start, length))

        return fetch

    def token_slice(self, number: int, base: int, offset: int, length: int,
                    fresh: bool = False) -> bytes:
        """Slice `number` of the token index that starts at byte `base` of the object:
        the `length` bytes at `offset` of the index. From the cache, which holds the
        slice or the whole index, else from the bucket with one request. `fresh` reads
        the bucket whatever the cache holds."""
        cache = self.bucket.cache
        part = "t%d" % number
        if fresh:
            cache.forget(self.group, self.name, part)
        else:
            data = cache.read(self.group, self.name, part, length)
            if data is None:
                data = self._of_whole(offset, length)
            if data is not None:
                self.bucket.hit()
                return data
        data = self._read(base + offset, length)
        cache.write(self.group, self.name, part, data)
        return data

    def _of_whole(self, offset: int, length: int) -> Optional[bytes]:
        """Bytes of the token index from the copy of all of it in the cache, or None."""
        cache = self.bucket.cache
        if cache.limit <= 0:
            return None
        try:
            with open(cache.path(self.group, self.name, "tix"), "rb") as handle:
                handle.seek(offset)
                data = handle.read(length)
        except OSError:
            return None
        return data if len(data) == length else None

    # -- the chunks ---------------------------------------------------------------------

    def chunk(self, ordinal: int, offset: int, length: int) -> bytes:
        if not length:
            return b""
        cache = self.bucket.cache
        part = "c%d" % ordinal
        data = cache.read(self.group, self.name, part, length)
        if data is not None:
            self.bucket.hit()
            return data
        data = self._read(offset, length)
        cache.write(self.group, self.name, part, data)
        return data

    def runs(self, chunks: Sequence[ChunkInfo], ordinals: Iterable[int]
             ) -> List[Tuple[int, Callable[[], None]]]:
        """Jobs that fetch into the cache the chunks named that it lacks, neighbours in
        one request, each job with the bytes it reads. None when the cache is off."""
        cache = self.bucket.cache
        if cache.limit <= 0:
            return []
        wanted = sorted((chunks[ordinal].offset, chunks[ordinal].length, ordinal)
                        for ordinal in set(ordinals)
                        if chunks[ordinal].length
                        and not cache.has(self.group, self.name, "c%d" % ordinal))
        return self._runs_of(wanted, "c")

    def _runs_of(self, wanted: Sequence[Tuple[int, int, int]], kind: str
                 ) -> List[Tuple[int, Callable[[], None]]]:
        """Jobs that fetch parts of one kind (`c`: chunks, `t`: slices of the token
        index), given sorted as `(offset in the object, length, number)`: one request
        for parts that lie close together."""
        jobs: List[Tuple[int, Callable[[], None]]] = []
        run: List[Tuple[int, int, int]] = []
        for item in wanted:
            if run and (item[0] - (run[-1][0] + run[-1][1]) > RUN_GAP
                        or item[0] + item[1] - run[0][0] > RUN_BYTES):
                jobs.append(self._job(run, kind))
                run = []
            run.append(item)
        if run:
            jobs.append(self._job(run, kind))
        return jobs

    def _job(self, run: List[Tuple[int, int, int]], kind: str = "c"
             ) -> Tuple[int, Callable[[], None]]:
        start = run[0][0]
        length = run[-1][0] + run[-1][1] - start
        cache = self.bucket.cache

        def fetch() -> None:
            # Different predicates can warm overlapping parts of one immutable
            # segment. Claim the misses together, never holding the lock over I/O.
            bucket = self.bucket
            pending = set()
            done = threading.Event()
            claimed = []
            try:
                with bucket._fill_lock:
                    for offset, size, number in run:
                        part = "%s%d" % (kind, number)
                        key = (self.key, part)
                        other = bucket._fills.get(key)
                        if other is not None:
                            pending.add(other)
                        elif not cache.has(self.group, self.name, part):
                            bucket._fills[key] = done
                            claimed.append((offset, size, part))
                # Keep the range coalescing policy even when another job took
                # the middle of this run. A failed warm is retried on demand.
                i = 0
                while i < len(claimed):
                    first = i
                    base, size, _ = claimed[i]
                    end = base + size
                    i += 1
                    while i < len(claimed) and claimed[i][0] - end <= RUN_GAP:
                        end = claimed[i][0] + claimed[i][1]
                        i += 1
                    data = self._read(base, end - base)
                    for offset, size, part in claimed[first:i]:
                        cache.write(self.group, self.name, part,
                                    data[offset - base:offset - base + size])
            finally:
                with bucket._fill_lock:
                    for _, _, part in claimed:
                        del bucket._fills[self.key, part]
                    done.set()
            # Publish our parts first so two overlapping jobs cannot deadlock.
            for other in pending:
                other.wait()

        return length, fetch

    def close(self) -> None:
        maps, self._maps = self._maps, []
        for mapped in maps:
            try:
                mapped.close()
            except (ValueError, BufferError):
                pass     # still read by a search: freed with its last reader


def open_segment(locator: Tuple[str, Any, str, int], formats: Formats) -> Segment:
    """The segment a `Segment.locator` of a bucket names, opened in this process."""
    _, spec, key, size = locator
    source = RemoteSource(open_bucket(spec), key, size)
    return Segment(source.path, formats.open_index, source=source, sliced=formats.sliced)


def _side_by_side(found: Iterable[Tuple[Segment, Sequence[Callable[[], None]]]]) -> None:
    by_bucket: Dict[int, Tuple[Bucket, List[Callable[[], None]]]] = {}
    for segment, jobs in found:
        if jobs:
            bucket = segment.remote.bucket
            by_bucket.setdefault(id(bucket), (bucket, []))[1].extend(jobs)
    for bucket, jobs in by_bucket.values():
        bucket.run_all(jobs, warmup=True)


def warm_token_indexes(segments: Iterable[Segment],
                       hashes: Optional[Sequence[int]] = None) -> None:
    """Fetch, side by side, what the token indexes of the segments in a bucket lack in
    the cache to answer a search. A search calls this with the segments whose index it
    is about to ask and the hashes of the tokens it asks for: of an index that is cut
    into slices only the slices those are in are fetched. Without `hashes` the whole
    index of every segment is."""
    distant = [segment for segment in segments if segment.remote is not None]
    if hashes is not None:
        # Where the slices are came with the footer, unless that was read from the cache.
        ends = [(segment, segment.token_index_end_job()) for segment in distant]
        _side_by_side((segment, [job]) for segment, job in ends if job is not None)
    _side_by_side((segment, segment.token_index_jobs(hashes)) for segment in distant)


def warm(pairs: Iterable[Tuple[Segment, int]]) -> None:
    """Fetch, side by side, the chunks of `(segment, ordinal)` that are in a bucket and
    not in the cache. A search calls this with the chunks it is about to read."""
    wanted: Dict[int, Tuple[Segment, List[int]]] = {}
    for segment, ordinal in pairs:
        if segment.remote is not None:
            wanted.setdefault(id(segment), (segment, []))[1].append(ordinal)
    by_bucket: Dict[int, Tuple[Bucket, List[Tuple[int, Callable[[], None]]]]] = {}
    for segment, ordinals in wanted.values():
        jobs = segment.remote.runs(segment.chunks, ordinals)
        if jobs:
            bucket = segment.remote.bucket
            by_bucket.setdefault(id(bucket), (bucket, []))[1].extend(jobs)
    for bucket, jobs in by_bucket.values():
        bucket.fetch_all(jobs)


# --------------------------------------------------------------------------- one index


class _LeaseTimeout(EngineError):
    """The rewrite lease remained held for the entire acquisition window."""


class LeaseLost(EngineError):
    """The lease ended, or was taken, while its holder was at work (`_renew`)."""


class IndexBucket(IndexFolder):
    """One index in a bucket: `IndexFolder` with requests in the place of files."""

    #: Naming new segments in a commit record takes the lease and three requests: it
    #: is done once in this many seconds, not with every call that stores events.
    seal_wait = DEFAULT_SEAL_SECONDS

    def __init__(self, bucket: Bucket, name: str, formats: Formats) -> None:
        self.name = name
        self.group = engine_index_id(name)   # checks the name
        self.bucket = bucket
        self.prefix = self.group + "/"
        self.path = bucket.address(self.group)
        self.formats = formats
        self._open: Dict[str, Segment] = {}
        self._guard = threading.Lock()
        self._begin()
        #: The last listing: when, the segment objects with their sizes, the tag of
        #: the settings object ("" when it has none, None when it is not there), the
        #: footers objects, the newest first, as `(name, size, when written)`, the
        #: commit records in order as `(number, name, size, tag)`, when each segment
        #: and receipt object was written, and the receipts by their names, as
        #: `IndexFolder._entries` gives them.
        self._seen: Optional[Tuple[float, Dict[str, int], Optional[str], Any, Any, Any,
                                   Any]] = None
        #: The listing the last look read a commit record for, and the name of that
        #: record (None: the listing shows none for this index).
        self._went_by: Optional[Tuple[Any, Optional[str]]] = None
        #: The listing that was kept because its commit record was still the newest
        #: when that was asked a moment ago (`_unchanged`): the look that is taken
        #: from it does not ask the same two questions once more (`survey`).
        self._vouched: Any = None
        #: The tag the settings had when `meta` read them under the lease: what
        #: `write_meta` writes them back on.
        self._read_tag = ""
        #: When a listing that is kept was last found to show the newest commit
        #: record (`_unchanged`), on the clock that never goes back.
        self._checked = 0.0
        #: The footers objects of the last listing, the newest first: `(name, size,
        #: when it was written)`. There is one, and two while a new one replaces it.
        self._footers: List[Tuple[str, int, float]] = []
        self._handed: Optional[int] = None       # the thread `exists` listed for
        #: The settings as last read: when, the text, and the tag the listing gave.
        self._settings: Optional[Tuple[float, str, str]] = None
        #: While this object holds the lease of the index: what keeps it in force.
        self._kept: Any = None
        #: While this object creates the index: the mark of a deleted index that was
        #: under the name of the settings when `create` was done with it, which the
        #: first settings may be written on (`write_meta`). Empty: none was there.
        self._fence = b""
        #: And its first commit record, by name, with the identity it is for (`start`).
        self._first: Optional[Tuple[str, Optional[str]]] = None

    # -- settings ----------------------------------------------------------------

    @property
    def meta_path(self) -> str:
        return self.bucket.address(self.prefix + META_FILE)

    def _missing(self) -> EngineError:
        return EngineError("index %r not found" % (self.group,), status=404)

    def _look(self, reuse: bool = False) -> Tuple[Dict[str, int], bool]:
        """The segment objects of the index with their sizes, and whether it has
        settings, from one listing (`_listing`)."""
        found = self._listing(reuse)
        return found[1], found[2] is not None

    def _listing(self, reuse: bool = False, recheck: bool = True
                 ) -> Tuple[float, Dict[str, int], Optional[str], Any, Any, Any, Any]:
        """One listing of the index, as `_seen` keeps it. A listing is used again for
        `TRAILGREP_CHUNK_LIST_SECONDS`, when the commit record it shows is still the
        newest (`_unchanged`); by the calls a thread makes inside one view
        (`Bucket.view`), which keeps it for itself, so that another thread that lists
        the index meanwhile does not change what the view sees; and with `reuse` when
        `exists` made it a moment ago for the same thread: the two calls of one
        operation."""
        view = self.bucket.viewing()
        handed = reuse and self._handed == threading.get_ident()
        if reuse:
            self._handed = None
        if view is not None:
            pinned = view.listings.get(self.group)
            if pinned is not None:
                return pinned
        seen = self._seen
        if seen is not None:
            now = time.monotonic()
            kept = False
            if handed and now - max(seen[0], self._checked) <= _HANDOFF_SECONDS:
                kept = True
            elif 0 < self.bucket.list_seconds >= now - seen[0] \
                    and not any(parts[3] == len(PENDING) for parts in seen[6].values()) \
                    and self._unchanged(seen):
                self._checked = time.monotonic()
                self._vouched = seen
                kept = True
            if kept:
                if view is not None:
                    view.listings[self.group] = seen
                return seen
        sizes: Dict[str, int] = {}
        modified: Dict[str, float] = {}
        tag: Optional[str] = None
        footers: List[Tuple[float, str, int]] = []
        commits: List[Tuple[int, str, int, str]] = []
        receipts: Dict[str, Tuple[str, int, str, int]] = {}
        saw_settings = False
        skip = len(self.prefix)
        shown: Dict[str, int] = {}
        twice: List[str] = []
        for info in self.bucket.list(self.prefix):
            name = info.key[skip:]
            if name in shown:
                # A key that is listed twice is one object, and is taken once: with
                # the later of two times, so that nothing is removed sooner for it.
                if shown[name] != int(info.size):
                    twice.append(name)
                elif name in modified:
                    modified[name] = max(modified[name], _modified(info))
                continue
            shown[name] = int(info.size)
            if name == META_FILE:
                saw_settings = True
                # The mark of an index that was deleted is no settings (`destroy`).
                if int(info.size) != GONE_SIZE:
                    tag = str(getattr(info, "etag", "") or "")
            elif name.endswith(SUFFIX) and "/" not in name:
                sizes[name] = int(info.size)
                modified[name] = _modified(info)
            elif name.startswith(FOOTERS_PREFIX) and name.endswith(FOOTERS_SUFFIX) \
                    and "/" not in name:
                footers.append((_modified(info), name, int(info.size)))
            elif number_of(name) is not None:
                commits.append((int(number_of(name) or 0), name, int(info.size),
                                str(getattr(info, "etag", "") or "")))
            elif receipt_parts(name) is not None:
                # Nonempty receipts are pending or cancelled. Recheck listings
                # with a pending receipt on the next independent read.
                receipts[name] = receipt_parts(name) + (int(info.size),)  # type: ignore
                modified[name] = _modified(info)
        if twice:
            # One key with two sizes: the listing shows an object in two states and
            # does not say which it is in. Whichever was taken, a segment could be
            # read by a size it does not have, or a receipt by a state it has left.
            # The index is listed once more, and after that nothing is concluded.
            self._forget()
            if recheck:
                return self._listing(recheck=False)
            raise EngineError(
                "chunk engine: the listing of the index %s names %s twice, with "
                "different sizes: it shows an object in two states and does not say "
                "which it is in. It was listed twice; nothing was concluded from it "
                "and nothing was changed. Run the call again."
                % (self.name, ", ".join(sorted(set(twice))[:3])), status=503)
        if not saw_settings and (self._settings is not None or sizes or commits or receipts):
            # A concurrent directory scan (or a store with stale listings) can
            # omit index.json. A writer would interpret that as deletion and
            # discard a batch it just published. Confirm absence by key. If the
            # settings still exist, *none* of this listing can be trusted.
            try:
                self._settings_text(self.bucket.get)
            except EngineError as err:
                if err.status != 404:
                    raise
            else:
                self._forget()
                if recheck:
                    return self._listing(recheck=False)
                raise EngineError("chunk engine: the listing of %s omits its settings"
                                  % self.name, status=503)
        for name, parts in sorted(receipts.items()):
            if parts[3] != len(PENDING) or parts[0] + SUFFIX not in sizes:
                continue
            # A reservation is the one state of a receipt that changes, and a listing
            # can show an object as it was a moment before. A receipt that reads as a
            # reservation keeps its segment out of the look: taken at its word, one
            # that was published by now left acknowledged events out of an answer
            # that was called exact. So where the segment is stored, the receipt
            # itself is asked.
            try:
                length = len(self.bucket.get(self.prefix + name))
            except FileNotFoundError:
                # A commit took it over: the listing is older than its record.
                if recheck:
                    self._forget()
                    return self._listing(recheck=False)
                # Listed twice as a reservation and not there: it is left out, as in
                # a folder (`IndexFolder._entries`), and its segment is one without a
                # receipt, which the look asks about (`_gaps`). Kept as a reservation,
                # it had its segment left out as one that is still being written, and
                # nothing said that the answer was short.
                del receipts[name]
                continue
            receipts[name] = parts[:3] + (length,)
        footers.sort(reverse=True)
        commits.sort()
        self._footers = [(name, size, written) for written, name, size in footers]
        if footers:
            self.bucket.footers[self.group] = (footers[0][1], footers[0][2])
        else:
            self.bucket.footers.pop(self.group, None)
        found = (time.monotonic(), sizes, tag, self._footers, commits, modified, receipts)
        self._seen = found
        if view is not None:
            view.listings[self.group] = found
        return found

    def _unchanged(self, seen: Any) -> bool:
        """Whether a listing that is kept still shows the newest commit record of the
        index. Whoever takes events out of an index (a deletion, retention, a merge)
        writes the record with the next number before its call returns. The records
        that are stored always have numbers without a gap (`IndexFolder._drop_records`),
        so the record of the listing is the newest exactly when it is still there and
        the next number is not: two small requests, side by side. Then nothing was
        taken out since, and all the listing can lack are segments of new events,
        which is what keeping it trades. Otherwise the index is listed again, and what
        was deleted on another machine is not read once more.

        The record is asked for by its name, which carries the identity of the index.
        An index that was deleted and created again has records of other names,
        whatever their numbers, so the record of the listing is not there any more and
        the new index is listed: what the deleted one held is not read once more."""
        commits = seen[4]
        try:
            own = tag_of(self._uid_at(seen[2]))
        except EngineError:
            return False
        went = self._went_by
        if went is not None and went[0] is seen:
            name = went[1]
        else:
            mine = [entry[1] for entry in commits
                    if (parts_of(entry[1]) or (0, ""))[1] in ("", own)]
            name = mine[-1] if mine else None
        if name is None:
            if commits:
                return False       # records, and none this index is read by: look again
            # No record yet (an index from before there were records): the first one
            # is the sign, whatever its number.
            return not [info for info in self.bucket.list(self.prefix + COMMIT_PREFIX)
                        if number_of(info.key[len(self.prefix):]) is not None]
        found: Dict[str, bool] = {}
        later = name_of((number_of(name) or 0) + 1, own or None)

        def here() -> None:
            found["here"] = self.bucket.exists(self.prefix + name)

        def after() -> None:
            found["after"] = self.bucket.exists(self.prefix + later)

        self.bucket.run_all([here, after])
        return found.get("here") is True and found.get("after") is False

    def _look_again(self) -> None:
        self._forget()

    def _forget(self) -> None:
        """Forget the last listing, and the one the view of this thread keeps: the
        index has changed, or is about to be rewritten."""
        self._seen = None
        self._handed = None
        view = self.bucket.viewing()
        if view is not None:
            view.listings.pop(self.group, None)
            view.surveys.pop(self.group, None)

    def refresh(self) -> None:
        self._forget()
        self._settings = None
        self._read_tag = ""

    def exists(self) -> bool:
        has_meta = self._look()[1]
        self._handed = threading.get_ident()
        return has_meta

    def uid(self) -> Optional[str]:
        """The identity of this creation of the index (`IndexFolder.uid`), for the
        listing this thread sees. The next call of this thread uses that listing."""
        found = self._listing(reuse=True)
        if found[2] is None:
            raise self._missing()
        self._handed = threading.get_ident()
        return self._uid_at(found[2])

    def identity(self) -> Tuple[Optional[str], bool]:
        """`IndexFolder.identity`, for the listing this thread sees (`uid`)."""
        found = self._listing(reuse=True)
        if found[2] is None:
            raise self._missing()
        self._handed = threading.get_ident()
        uid, _, gated = self._settings_at(found[2])
        return uid, gated

    def _uid_at(self, tag: Optional[str]) -> Optional[str]:
        """The identity of the index whose settings object has this tag in a listing
        (`_settings_at`)."""
        return self._settings_at(tag)[0]

    def _settings_at(self, tag: Optional[str]) -> Tuple[Optional[str], bool, bool]:
        """What the settings object that has this tag in a listing says of the index:
        its identity, whether it has gone by commit records since it was created
        (`by_record`), and whether it goes by receipts (`by_receipt`). The settings
        are read again only when the tag is not the one
        they were last read with, so a search asks for them once and then again when
        they change: an index that is created again has other settings, and with them
        another tag."""
        kept = self._settings
        if self.bucket.folder is not None:
            # A folder behind the bucket (for tests): the tag of a file is its size and
            # its time, which two settings written in one tick of the clock can share.
            # The file is at hand, so it is compared itself, and a request is counted
            # when it is not what was read last, as a store with exact tags would be
            # asked then.
            path = os.path.join(self.bucket.folder, self.group, META_FILE)
            try:
                text = asked(path, settings_text, "the settings of the index %s cannot be "
                             "read" % (self.name,))
            except FileNotFoundError:
                raise self._missing()
            except (OSError, ValueError) as err:
                raise EngineError("chunk engine: the settings of the index %s cannot be "
                                  "read: %s" % (self.name, err))
            if is_gone(text.encode("utf-8")):
                raise self._missing()
            if kept is None or kept[1] != text:
                self.bucket._count("gets")
                self.bucket._count("bytes_read", len(text))
                kept = (time.monotonic(), text, tag or "")
                self._settings = kept
        elif kept is None or not tag or kept[2] != tag:
            text = self._settings_text(self.bucket.get)
            kept = (time.monotonic(), text, tag or "")
            self._settings = kept
        try:
            meta = json.loads(kept[1])
            return uid_of(meta), by_record(meta), by_receipt(meta)
        except ValueError as err:
            raise EngineError("chunk engine: the settings of the index %s cannot be read: %s"
                              % (self.name, err))

    def create(self) -> None:
        """Under the lease, clear the objects of an unfinished deletion or creation.
        Fence off a previous creator's delayed settings write before removing its
        record. If it already won the name, leave the whole index alone.

        What is under the name of the settings when this is done is kept (`_fence`):
        the mark this wrote, the mark of a deleted index that was there, or nothing.
        The first settings are written on that and on nothing else. A mark that is
        there later was written by a creator that took this creation for an
        unfinished one, and has removed its record."""
        seen = self._listing(reuse=True)
        sizes, has_meta = seen[1], seen[2] is not None
        if has_meta:
            self.refresh()
            raise self._overtaken()
        key, mark, data = self.prefix + META_FILE, gone_mark(), b""
        if sizes or self._footers or seen[4] or seen[6]:
            self._renew()
            try:
                data, tag = self.bucket.get_tagged(key)
            except FileNotFoundError:
                # No settings and no mark of a deletion. Segments that a commit
                # record names are then the events of an index that lost its
                # settings (a copy that came without them), and are not cleared.
                held = self._stranded(seen)
                if held:
                    from . import store as folders
                    raise folders.settings_lost(self.name, held)
                reserved = self.bucket.put_if_absent(key, mark)
            else:
                reserved = False
                if is_gone(data):
                    reserved = self.bucket.put_if_match(key, mark, tag) if tag else None
            if reserved is False:
                self.refresh()
                raise self._overtaken()
            self._fence = mark if reserved else bytes(data)
            # Receipts first: a receipt never stands without its segment.
            for name in list(seen[6]) + list(sizes) + [name for name, _, _ in self._footers] \
                    + [entry[1] for entry in seen[4]]:
                self._renew()
                self.bucket.delete(self.prefix + name)
            self.bucket.cache.drop(self.group)
            self.bucket.forget_footers(self.group)
            self._forget()
        else:
            # Nothing to clear. A mark that is there is the one to write on; settings
            # that no listing showed are another creator's, as `write_meta` finds.
            try:
                data = self.bucket.get(key)
            except FileNotFoundError:
                pass
            self._fence = bytes(data) if is_gone(data) else b""

    def _stranded(self, seen: Any) -> List[str]:
        """Of a listing without settings: the ids of the stored segments that a
        stored commit record names, or that a published receipt speaks for beside a
        record (`IndexFolder.stranded`)."""
        sizes, commits, receipts = seen[1], seen[4], seen[6]
        if not sizes or not commits:
            return []
        spoken = set(parts[0] for parts in receipts.values() if not parts[3])
        for entry in commits:
            try:
                spoken.update(Commit.read(self.bucket.get(self.prefix + entry[1])).segments)
            except (FileNotFoundError, ValueError):
                continue
        return sorted(name[:-len(SUFFIX)] for name in sizes if name[:-len(SUFFIX)] in spoken)

    def _settings_text(self, read: Callable[[str], bytes]) -> str:
        """The settings as text, read with `read`. A 404 when there are none, or what
        is there is the mark of an index that was deleted (`destroy`).

        "Not there" is the answer of one request. It is asked again, and is taken for
        "no such index" only when no listing shows the settings either
        (`store.asked`): one such answer once made `resolve` say that stored events
        are not stored, and `delete_index` answer without deleting."""
        try:
            data = asked(self.prefix + META_FILE, read, "the settings of the index %s "
                         "cannot be read" % (self.name,), self._lists_settings)
            if is_gone(data):
                raise self._missing()
            return data.decode("utf-8")
        except FileNotFoundError:
            raise self._missing()
        except UnicodeDecodeError as err:
            raise EngineError("chunk engine: the settings of the index %s cannot be "
                              "read: %s" % (self.name, err))

    def _lists_settings(self, key: str) -> bool:
        """For `store.asked`: whether a listing shows the settings object, and not the
        mark of an index that was deleted."""
        return any(info.key == key and int(info.size) != GONE_SIZE
                   for info in self.bucket.list(key))

    def destroy(self, uid: Any = CURRENT) -> None:
        """Delete the index: the one with the identity `uid` when that is given, and
        nothing when another index has the name by now.

        The settings go first: from then on the index does not exist. They are not
        deleted. A request to delete an object deletes whatever has that name when the
        bucket gets to it, and the settings are the one object of an index whose name
        the next index of the name uses again: a request that timed out here and
        arrived after the index was created again would take the settings of that new
        index, and with them the index. So the settings are written over with a mark
        that says the index is gone (`gone_mark`), by a write that is done only on
        the settings that were read (`objstore.put_if_match`). When that request
        arrives late and the name holds anything else by then, the bucket refuses it.
        The mark stays; an index that is created under the name is written on it, in
        the same way (`write_meta`). Every other object of an index has a name no
        other index uses, so a late request for one of those finds nothing.

        A store that cannot write on a condition has its settings deleted, as before."""
        self._renew()
        gone = self._mark_gone(uid)
        self._forget()
        self._settings = None
        self._read_tag = ""
        self._record_kept = None
        if not gone:
            return                       # another index has the name: it stays whole
        found = [info for info in self.bucket.list(self.prefix)
                 if info.key[len(self.prefix):] != META_FILE]
        # Then the commit records, the newest last: a machine that keeps its listing
        # of the index asks for the record of that listing before each search.
        records = [info for info in found if number_of(info.key[len(self.prefix):]) is not None]
        for info in records + [info for info in found if info not in records]:
            self._renew()
            self.bucket.delete(info.key)
        with self._guard:
            self._open.clear()
        self.bucket.cache.drop(self.group)
        self.bucket.forget_footers(self.group)

    def _mark_gone(self, uid: Any) -> bool:
        """Write the mark of a deleted index over the settings (`destroy`). True when
        the settings of the index are gone now: this wrote the mark, or it was there,
        or there were no settings. False when what has the name is another index,
        which is left as it is."""
        key = self.prefix + META_FILE
        for _ in range(4):
            try:
                data, tag = self.bucket.get_tagged(key)
            except FileNotFoundError:
                if self._lists_settings(key):
                    continue             # listed, and answered "not there": read again
                return True
            if is_gone(data):
                return True              # a deletion that did not get further
            if uid is not CURRENT:
                try:
                    found = uid_of(json.loads(data.decode("utf-8")))
                except ValueError:
                    found = uid          # not to be read: it goes with its index
                if found != uid:
                    return False
            done = self.bucket.put_if_match(key, gone_mark(), tag) if tag else None
            if done is None:
                self.bucket.delete(key)  # a store that cannot write on a condition
                return True
            if done:
                return True
            # Refused: the settings are not what was read a moment ago. Read them again.
        raise EngineError("chunk engine: the settings of the index %s kept changing while "
                          "it was being deleted. Nothing was deleted: run it again."
                          % (self.name,), status=409)

    def meta(self) -> Dict[str, Any]:
        kept = self._settings
        text: Optional[str] = None
        tag = ""
        if self._kept is not None and self._holder == threading.get_ident():
            # The thread that holds the lease may be about to write the settings. It
            # reads them now, whatever is kept of them, with the tag they have, and
            # `write_meta` writes them back only on the object with that tag.
            def tagged(key: str) -> bytes:
                data, self._read_tag = self.bucket.get_tagged(key)
                return data

            text = self._settings_text(tagged)
            if kept is not None and kept[1] == text:
                tag = kept[2]
            self._settings = (time.monotonic(), text, tag)
        elif kept is not None and self.bucket.list_seconds > 0 \
                and time.monotonic() - kept[0] <= self.bucket.list_seconds:
            text = kept[1]
        elif self.bucket.viewing() is not None:
            # Inside a view the index is listed anyway, and the listing says whether
            # the settings are what was read last: they seldom change.
            seen = self._listing()
            if seen[2] is None:
                raise self._missing()
            tag = seen[2] or ""
            if kept is not None and tag and kept[2] == tag:
                text = kept[1]
        if text is None:
            text = self._settings_text(self.bucket.get)
            if not tag and kept is not None and kept[1] == text:
                tag = kept[2]     # read outside a view, and nothing changed
            self._settings = (time.monotonic(), text, tag)
        try:
            found = json.loads(text)
        except ValueError as err:
            raise EngineError("chunk engine: the settings of the index %s cannot be read: %s"
                              % (self.name, err))
        if not isinstance(found, dict):
            raise EngineError("chunk engine: the settings of the index %s are not an object"
                              % (self.name,))
        return found

    def write_meta(self, meta: Dict[str, Any], new: bool = False) -> bool:
        """Write the settings, with the lease held. The write is done only on the
        settings `meta` read under this lease (`objstore.put_if_match`), and the first
        settings of an index (`new`) only when there are none
        (`objstore.put_if_absent`; False when another creator's are there, and
        nothing was written): the condition goes with the request, so a request
        that the bucket finishes late, after its sender gave up and someone else
        changed the settings, is refused there and does not put the old settings back.
        When the settings are no longer what was read this raises, and nothing was
        written. A store that cannot write on a condition is written to as it is; its
        first settings are written between two looks, which is said where it is done.

        Where an index of the name was deleted, its mark has the name (`destroy`):
        the first settings are then written on that mark only, so of two requests
        that create the index, one of them late, the bucket does one. They are
        written on the mark this creator found or wrote when it cleared the place
        (`create`), and on no other: a mark that is there since is of a creator that
        took this creation for an unfinished one and removed its commit record. The
        settings were once written on that mark too, and the index had settings and
        no record. Then, and when what refused the write cannot be read as the
        settings of another creator, this raises a 409 and the creation starts over
        (`ChunkEngine.create_index`)."""
        text = json.dumps(meta, sort_keys=True)
        key, data = self.prefix + META_FILE, text.encode("utf-8")
        self._renew()
        tag, self._read_tag = self._read_tag, ""
        done: Optional[bool] = None
        theirs = False
        if new:
            done = self.bucket.put_if_absent(key, data)
            for _ in range(2):
                # Refused: what is there is looked at, and looked at again when the
                # write on the mark is refused too, which says that another creator
                # wrote there first: its settings, or a mark of its own.
                if done is not False:
                    break
                try:
                    there, mark = self.bucket.get_tagged(key)
                except (FileNotFoundError, EngineError):
                    there, mark = b"", ""
                theirs = bool(there) and not is_gone(there)
                if not is_gone(there) or bytes(there) != self._fence:
                    break
                self._renew()
                done = self.bucket.put_if_match(key, data, mark) if mark else None
        elif tag:
            done = self.bucket.put_if_match(key, data, tag)
        if done is False and self._stored_as(key, data) is not True:
            # Not this request done twice either: someone else wrote first.
            self.refresh()
            if new and theirs:
                # Another creator at the same moment: its index is the index, and
                # the caller takes it (`ChunkEngine.create_index`). No error.
                return False
            if new:
                # A mark this creator does not know, or nothing that can be read.
                raise self._overtaken()
            raise EngineError("chunk engine: the settings of the index %s were changed by "
                              "another writer after this one read them, so this change "
                              "was not written. Run it again: it starts from the settings "
                              "as they are now." % (self.name,), status=409)
        if done is None:
            # A store that cannot write on a condition. Its first settings are
            # written as its lease is taken: a look, the write, the settle time of
            # the lease, a second look. Settings of another creator at either look:
            # that index is the index, and it is not replaced. Of two creators one
            # index is left, and both have it, as long as neither is held up for
            # longer than the settle time between a look and the write after it,
            # which is as far as the lease of such a store holds. One that is held
            # up for longer writes last and its settings stand: the other was told
            # that it made the index, and what it stored since is not read.
            # There was one look, before the write, and when it failed the settings
            # were written all the same, over whatever was there.
            if new and self._settled(key, data) is False:
                return False
            self.bucket.put(key, data)
            if new and not self._stand(key, data):
                return False
        self._settings = (time.monotonic(), text, "")
        self._forget()
        return True

    def _stand(self, key: str, data: bytes) -> bool:
        """After the write of the first settings on a store that cannot write on a
        condition: wait for the settle time of the lease, make sure of the first
        commit record (`_keep_first`) and look again. False: the settings of another
        creator are there now. Nothing there: a deletion took them away, or the
        request of one that arrived late, and this raises the 409 that starts the
        creation over. A look that fails raises too, and says that the settings
        were written."""
        if self.bucket.settle > 0:
            time.sleep(self.bucket.settle)
        self._keep_first()
        try:
            mine = self._settled(key, data)
        except EngineError as err:
            if err.status is not None:
                raise
            raise EngineError("chunk engine: the first settings of the index %s were "
                              "written, and it could not be found out whether they stand "
                              "(%s). Run the call again: it goes on with the index that is "
                              "there." % (self.name, err))
        if mine is None:
            self.refresh()
            raise self._overtaken()
        return mine

    def _settled(self, key: str, data: bytes) -> Optional[bool]:
        """For the first settings on a store that cannot write on a condition: what
        has their name, asked as the settings are (`store.asked`). True: `data`,
        these settings. False: the settings of another creator. None: nothing, or
        the mark this creator knows (`_fence`), which is what they are written on. A
        mark it does not know raises a 409, as in `write_meta`. A look that fails
        raises: nothing is concluded from it."""
        try:
            there = bytes(asked(key, self.bucket.get, "the settings of the index %s cannot "
                                "be read" % (self.name,), self._lists_settings))
        except FileNotFoundError:
            there = b""
        if there == data:
            return True
        if not there or there == self._fence:
            return None
        self.refresh()
        if is_gone(there):
            raise self._overtaken()
        return False

    def start(self, uid: Optional[str]) -> Tuple[str, List[str]]:
        """`IndexFolder.start`. Which record it wrote is kept for `_keep_first`."""
        self._first = None
        record, older = super().start(uid)
        self._first = (record, uid)
        return record, older

    def _keep_first(self) -> None:
        """On a store that cannot write on a condition, when the first settings of
        this creator may stand: store its first commit record again when it is gone.

        A creator that finds a commit record and no settings removes the record as
        what an unfinished creation left (`create`). Where a store writes on a
        condition it puts a mark in the place of the settings first, and the
        settings of the creation it took for unfinished are refused. Here there is
        no such mark: that creation wrote its settings, the other creator found
        them and withdrew, and the index had settings and no record. The name of
        the record is of this creation alone, so writing it again takes the place
        of nothing. When it cannot be told whether the record is there it is
        written too, which changes nothing when it was."""
        first = self._first
        if first is None:
            return
        key = self.prefix + first[0]
        try:
            self.bucket.get(key)
            return
        except (FileNotFoundError, EngineError):
            pass
        record = Commit(number_of(first[0]) or 1, first[1], {}, (), time.time(), self._owner)
        self.bucket.put(key, record.pack())
        self._forget()

    # -- the lock ----------------------------------------------------------------

    @contextlib.contextmanager
    def _file_lock(self, wait: bool) -> Iterator[bool]:
        """The lock between the processes of this machine: a file in the cache folder."""
        if fcntl is None:  # pragma: no cover
            yield True
            return
        folder = self.bucket.cache.directory
        try:
            os.makedirs(folder, mode=0o700, exist_ok=True)
            handle = open(os.path.join(folder, self.group + ".lock"), "a+")
        except OSError as err:
            raise EngineError("chunk engine: cannot lock the index %s: %s" % (self.name, err))
        try:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            except OSError:
                if wait:
                    raise EngineError("chunk engine: cannot lock the index %s" % (self.name,))
                yield False
                return
            try:
                yield True
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()

    def _take_lease(self, wait: bool) -> Any:
        """The lease between machines: a held `objstore.lease.Lease`, or None when it
        is another machine's and `wait` is off. See the top of this file."""
        from ...objstore import lease as leases

        lease = leases.Lease(self.bucket.leases(), self.prefix + LEASE_NAME, self._owner,
                             seconds=LEASE_SECONDS, settle=self.bucket.settle,
                             margin=leases.MARGIN_SECONDS)
        give_up = time.monotonic() + LEASE_SECONDS + 60.0
        while True:
            if lease.take():
                return lease
            if not wait:
                return None
            if time.monotonic() >= give_up:
                raise _LeaseTimeout("chunk engine: the index %s is being rewritten from another "
                                    "machine and its lease did not end" % (self.name,))
            time.sleep(0.5)

    def _renew(self) -> None:
        """Before something is written or deleted under the lease: stop when the lease
        is no longer this machine's. Its time ran out without it being written again
        (this machine was held up, or could not reach the bucket), or another machine
        has taken it since, and may be rewriting the index by now."""
        kept = self._kept
        if kept is not None and not kept.held:
            raise LeaseLost("chunk engine: the lease of the index %s ran out or was taken "
                            "while it was being rewritten; nothing more is written"
                            % (self.name,))

    @contextlib.contextmanager
    def locked(self, wait: bool = True) -> Iterator[bool]:
        from ...objstore.lease import Renewer

        timing = measurements.LockTiming("bucket")
        with self._file_lock(wait) as held:
            try:
                lease = self._take_lease(wait) if held else None
            except _LeaseTimeout:
                timing.acquired(False)
                raise
            timing.acquired(lease is not None)
            if lease is None:
                yield False
                return
            try:
                with Renewer(lease) as kept:
                    self._kept = kept
                    try:
                        # What is rewritten is the index as it is now, not as it was
                        # listed or as its settings were read some time ago: another
                        # machine may have merged it, deleted from it or changed its
                        # settings since, and a rewrite that starts from the old state
                        # would bring back what is gone and drop what was added.
                        self.refresh()
                        with self._holding():
                            yield True
                    finally:
                        self._kept = None
            finally:
                try:
                    lease.release()
                except EngineError:
                    pass                 # it ends by itself
                finally:
                    timing.released()

    # -- segments ----------------------------------------------------------------

    def _listed(self) -> List[str]:
        sizes, has_meta = self._look(reuse=True)
        if not has_meta:
            raise self._missing()
        return sorted(sizes)

    def segments(self, reading: bool = False) -> List[Segment]:
        """Every segment object of the index, replaced ones included, oldest first
        (`survey`)."""
        return self.survey(reading=reading).found

    def survey(self, go_on: bool = False, reading: bool = False) -> Survey:
        """Look at the index (`IndexFolder.survey`). The footers of the segments not
        seen before come from the footers object of the index when it holds them, and
        are else read side by side. With `reading`, for a search, the segments the
        commit record says are removed and those the footers object says are replaced
        are left out unless they are open already: they hold nothing a search
        reads."""
        suspect: Any = None
        behind: Optional[List[str]] = None
        patience: Optional[Iterator[bool]] = None
        left = LOOKS
        while left:
            left -= 1
            seen = self._listing(reuse=True)
            sizes = self._with_written_sizes(seen[1])
            if seen[2] is None:
                raise self._missing()
            self._both(seen)
            uid, strict, gated = self._settings_at(seen[2])
            try:
                record, unread = self._record_at(seen, uid, go_on)
            except Vanished:
                self._forget()           # a newer record took its place since the listing
                continue
            names = sorted(sizes)
            receipts = seen[6]
            if reading and record is not None:
                names = [name for name in names
                         if name[:-len(SUFFIX)] not in record.removed or name in self._open]
            with self._guard:
                fresh = [name for name in names if name not in self._open]
                listed = seen[3]
                if fresh and listed:
                    gone = self.bucket.install_footers(
                        self.group, listed[0][0], listed[0][1],
                        [(name[:-len(SUFFIX)], sizes[name]) for name in fresh])
                    if reading and gone:
                        fresh = [name for name in fresh if name[:-len(SUFFIX)] not in gone]
                sources = [RemoteSource(self.bucket, self.prefix + name, sizes[name])
                           for name in fresh]
                if len(sources) > 1:
                    self.bucket.run_all([source.load for source in sources])
                try:
                    for name, source in zip(fresh, sources):
                        self._open[name] = Segment(source.path, self.formats.open_index,
                                                   source=source, sliced=self.formats.sliced)
                except Vanished:
                    self._forget()       # merged away since the index was listed
                    continue
                if seen is self._seen:
                    # Only by the newest listing: a view that still reads an older one
                    # must not close what a later listing brought.
                    for name in [name for name in self._open if name not in sizes]:
                        closed = self._open.pop(name)
                        self.bucket.cache.drop(self.group, closed.remote.name)
                every = [self._open[name] for name in names if name in self._open]
            found = self._sorted(every, dict((name[:-len(SUFFIX)], size)
                                             for name, size in sizes.items()),
                                 record, unread, [(entry[0], entry[1]) for entry in seen[4]],
                                 uid, strict, receipts, gated)
            self._read(found)
            if found.lost or found.resized or found.unread:
                # Once more before the index is called damaged, and before `repair`
                # goes on without a segment (`IndexFolder.survey`).
                mark = (found.record.number if found.record else 0, found.lost, found.resized)
                if suspect != mark:
                    suspect = mark
                    self._forget()
                    continue
                # Twice the same. As in a folder, what the listing lacks is asked for
                # by its key before the listing is believed: a segment the record or
                # a receipt names, the commit record after the one the look went by,
                # the one this object read last when none is listed, and for `repair`
                # the receipt that says a segment is no part of the index. What is
                # there is listed late. The index was called damaged for it, and
                # `repair` was the way out it was told.
                unlisted = self._unlisted(found)
                if go_on:
                    # A record that is listed and cannot be read was not left out.
                    listed = set(name for _, name in found.records)
                    unlisted = [name for name in unlisted if name not in listed] \
                        + self._unlisted_proofs(found)
                elif not unlisted:
                    raise self._damaged(found)
                if unlisted or self._record_unknown(found):
                    # Listed again for as long as a writer looks for its reservation,
                    # and that is not one of the LOOKS.
                    if patience is None:
                        patience = self._receipt_looks()
                    if next(patience, False):
                        left += 1
                        self._forget()
                        continue
                    if unlisted:
                        raise self._listed_late(unlisted)
            newer: Optional[List[str]] = None
            if found.unacked:
                # What a folder does with such a look (`IndexFolder.survey`), with the
                # objects asked for by their keys. Without it, a look that a commit
                # crossed came back with a published segment as one nobody published,
                # and `missing_receipt` took the new record for proof that the segment
                # was published after the look: a search answered without acknowledged
                # events and called its answer exact.
                gaps = self._gaps(found)
                if gaps is not None:
                    found.unacked = gaps
                newer = self._newer(found, gaps is None)
            elif found.record is not None:
                asked = self._vouched is seen and self._went_by == (seen, name_of(
                    found.record.number, found.record.index))
                newer = self._newer(found, False if asked else None)
            self._vouched = None
            if newer is not None:
                # `IndexFolder.survey`: a look that is not by the newest commit record
                # is taken again, and one that is shown the same record twice with the
                # next one stored is listed again for the time of a reservation.
                if newer and newer == behind:
                    if patience is None:
                        patience = self._receipt_looks()
                    if not next(patience, False):
                        raise self._listed_late(newer)
                    left += 1
                behind = newer
                if left or not found.unacked:
                    self._forget()
                    continue
                found.doubted = True
            return self._looked(found)
        raise EngineError("chunk engine: the segments of the index %s keep changing"
                          % (self.name,))

    def _with_written_sizes(self, sizes: Dict[str, int]) -> Dict[str, int]:
        """The segment objects a listing gave, with those this holder of the lease
        wrote in the place of others and has not committed where the listing does
        not show them (`IndexFolder._with_written`): a store can list an object
        late. Their sizes are those they were written with (`write`)."""
        if not self._pending or not self._mine():
            return sizes
        late = [key for key in list(self._pending)
                if key + SUFFIX not in sizes and key in self._written]
        if not late:
            return sizes
        whole = dict(sizes)
        for key in late:
            whole[key + SUFFIX] = self._written[key]
        return whole

    def _receipt_at(self, name: str) -> Optional[int]:
        """`IndexFolder._receipt_at`: the receipt is asked for by its key."""
        try:
            return len(self.bucket.get(self.prefix + name))
        except FileNotFoundError:
            return None

    def _has(self, name: str) -> bool:
        """`IndexFolder._has`: the object is asked for by its key."""
        return self.bucket.exists(self.prefix + name)

    def _there(self, segment: Segment) -> bool:
        """`IndexFolder._there`: the object is asked for by its key."""
        return self.bucket.exists(segment.remote.key)

    def _crossed(self, found: Survey) -> bool:
        """`IndexFolder._crossed`, with the keys asked for side by side: every look
        asks, and it is one wait for it and not two."""
        record = found.record
        if record is None:
            return False
        own = ("", tag_of(found.uid))
        names = [name_of(record.number + 1, record.index)] + [
            name for number, name in found.records
            if number == record.number and (parts_of(name) or (0, None))[1] in own]
        said: Dict[str, bool] = {}

        def ask(name: str) -> Callable[[], None]:
            def call() -> None:
                said[name] = self.bucket.exists(self.prefix + name)
            return call

        self.bucket.run_all([ask(name) for name in names])
        self.bucket._count("newest_asked", len(names))
        if len(said) != len(names):
            raise EngineError("chunk engine: the commit records of the index %s could "
                              "not be asked for" % (self.name,), status=503)
        return said[names[0]] or not any(said[name] for name in names[1:])

    def _listed_late(self, unlisted: Sequence[str]) -> EngineError:
        """`IndexFolder._listed_late`, in the words of a store."""
        from . import store as folders        # the time as it is set now
        return EngineError(
            "chunk engine: the listing of the index %s does not name %d of the objects "
            "that are stored in it (%s), %s seconds after they were first looked for. A "
            "search would answer without events, so it is not run, and nothing was "
            "changed. Run the call again when the store lists what it holds, or allow "
            "more time with %s"
            % (self.name, len(unlisted), ", ".join(unlisted[:folders.UNLISTED_NAMED])
               + (" and %d more" % (len(unlisted) - folders.UNLISTED_NAMED)
                  if len(unlisted) > folders.UNLISTED_NAMED else ""),
               folders.RECEIPT_WAIT_SECONDS, folders.RECEIPT_WAIT_VARIABLE))

    def read_view(self) -> Survey:
        # Reopening just the listed commit is not enough: it can be retired
        # between the guards and the aggregation, or between two pages.
        view = self.bucket.viewing()
        if view is None:
            return self.survey(reading=True)
        if self.group not in view.surveys:
            view.surveys[self.group] = self.survey(reading=True)
        return view.surveys[self.group]

    def checked_view(self) -> Tuple[Survey, List[Segment]]:
        """`IndexFolder.checked_view` in a bucket: the look as it is. The receipt a
        listing left out is asked for by its key in the look itself (`_asked`), and
        a look that a commit crossed is taken again or says that it is not sure
        (`survey`). A segment whose receipt is there when it is asked for after the
        look makes the look be taken again, and what the last look still has without
        a receipt is handed back, to be counted as not verified (`settled_view`)."""
        found, unsettled = self.settled_view()
        return found, [segment for segment, _ in unsettled]

    def left_out(self, segments: Sequence[Segment], every: bool = False) -> List[str]:
        """`IndexFolder.left_out`: the receipts are asked for by their keys, and read."""
        # Do not carry a listing from the middle of publication into the next
        # query. A view that already pinned it still sees its original snapshot.
        self._seen = None
        self._handed = None
        return super().left_out(segments, every)

    def _look_after(self) -> Survey:
        """`IndexFolder._look_after`. A long search can outlive both publication and
        sealing: the index is listed again by an object of its own, so that the view
        of this thread keeps the listing it pinned."""
        with self.bucket.view(independent=True):
            return IndexBucket(self.bucket, self.name, self.formats).survey(reading=True)

    # -- the commit record ---------------------------------------------------------

    def _records(self) -> List[Tuple[int, str]]:
        self._forget()
        return [(entry[0], entry[1]) for entry in self._listing()[4]]

    def _record_at(self, seen: Any, uid: Optional[str],
                   go_on: bool = False) -> Tuple[Optional[Commit], bool]:
        """The commit record the index is read by, given a listing
        (`IndexFolder._record_of`): the newest that is for this index. Which one it
        was is kept for `_unchanged`."""
        own = tag_of(uid)
        self._went_by = (seen, None)
        for entry in reversed(seen[4]):
            tag = (parts_of(entry[1]) or (0, ""))[1]
            if tag and tag != own:
                continue                 # the name says it: a record of another index
            try:
                record = self._fetch_record(entry)
            except FileNotFoundError:
                raise Vanished("chunk engine: the commit record %s of the index %s is gone"
                               % (entry[1], self.name))
            except ValueError as err:
                if go_on:
                    return None, True
                raise self._unreadable(entry[1], err)
            if record.index == uid:
                self._went_by = (seen, entry[1])
                return record, False
        return None, False

    def _fetch_record(self, entry: Tuple[int, str, int, str]) -> Commit:
        """The commit record of one entry of a listing, read once: a record is never
        changed, so the one read last is the one of the same number, size and tag."""
        kept = self._record_kept
        if self.bucket.folder is not None:
            # A folder behind the bucket (for tests): the tag of a file is its size and
            # time, which two records can share. The file is at hand, so it is compared
            # itself, and a request is counted when it is not what was read last.
            with open(os.path.join(self.bucket.folder, self.group, entry[1]), "rb") as handle:
                data = handle.read()
            if kept is not None and kept[0] == data:
                return kept[1]
            self.bucket._count("gets")
            self.bucket._count("bytes_read", len(data))
            record = Commit.read(data)
            self._record_kept = (data, record)
            return record
        key = (entry[0], entry[2], entry[3])
        if kept is not None and kept[0] == key and entry[3]:
            return kept[1]
        record = Commit.read(self.bucket.get(self.prefix + entry[1]))
        self._record_kept = (key, record)
        return record

    def _both(self, seen: Any) -> None:
        """A reader that is new to an index needs its settings and its commit record:
        they are asked for side by side, so the second is no round trip more."""
        if self.bucket.folder is not None or not seen[4] or not seen[2]:
            return
        kept, entry = self._settings, seen[4][-1]
        record = self._record_kept
        if not (kept is None or kept[2] != seen[2]) \
                or (record is not None and record[0] == (entry[0], entry[2], entry[3])):
            return

        def settings() -> None:
            try:
                self._uid_at(seen[2])
            except EngineError:
                pass                     # asked again, and raised, by the look itself

        def commit_record() -> None:
            try:
                self._fetch_record(entry)
            except (EngineError, FileNotFoundError, ValueError):
                pass

        self.bucket.run_all([settings, commit_record])

    def _publish(self, record: Commit) -> bool:
        """Store a commit record under its name, only when nothing has that name
        (`IndexFolder._publish`). A request can fail on its way back and have been
        done: so when it did not answer, or says the name is taken, the record that is
        there is read. It is this one or it is not. When it cannot be told, what this
        holder wrote stays where it is, because the record may yet arrive and name it;
        if it does not, those segments are part of nothing and are removed later."""
        name = name_of(record.number, record.index)
        key, data = self.prefix + name, record.pack()
        self._renew()
        try:
            done = self.bucket.put_if_absent(key, data)
        except EngineError as err:
            stored = self._stored_as(key, data)
            if stored is None:
                self._pending = set()
                self._forget()
                raise EngineError("chunk engine: it cannot be told whether the commit "
                                  "record %s of the index %s was stored (%s). Run the "
                                  "operation again." % (name, self.name, err))
            done = stored
        if done is None:
            # A store that cannot write only when nothing is there: a look, then the
            # write. A check and not a guarantee, as the lease is on such a store.
            self._forget()
            commits = self._listing()[4]
            if commits and commits[-1][0] >= record.number:
                return False
            # And the name is asked for by itself: a listing can show a record late,
            # and the record of another writer was then written over. What it named
            # was part of nothing from there on.
            if self.bucket.exists(key):
                return False
            try:
                self.bucket.put(key, data)
            except EngineError as err:
                # As above. This write replaces what is there, so another record
                # under the name does not say that this one will not arrive.
                if not self._stored_as(key, data):
                    self._pending = set()
                    self._forget()
                    raise EngineError("chunk engine: it cannot be told whether the commit "
                                      "record %s of the index %s was stored (%s). Run the "
                                      "operation again." % (name, self.name, err))
            done = True
        elif not done:
            # Refused: the name is taken, by another writer's record or by this one,
            # stored by a request that was sent twice. What is there says which, and
            # when it cannot be read it cannot be told, as above.
            done = self._stored_as(key, data)
            if done is None:
                self._pending = set()
                self._forget()
                raise EngineError("chunk engine: it cannot be told whether the commit "
                                  "record %s of the index %s was stored (its name is taken "
                                  "and what has it could not be read). Run the operation "
                                  "again." % (name, self.name))
        self._forget()
        return bool(done)

    def _record_named(self, name: str) -> Commit:
        return Commit.read(self.bucket.get(self.prefix + name))

    def _stored_as(self, key: str, data: bytes) -> Optional[bool]:
        """Whether the object under `key` is `data`: True, False for another object,
        None when there is none (yet) or the store does not answer."""
        try:
            return self.bucket.get(key) == data
        except (FileNotFoundError, EngineError):
            return None

    def _drop_records(self, names: Sequence[str]) -> None:
        """Remove commit records a newer one has taken the place of
        (`IndexFolder._drop_records`): the oldest first, and none after one that could
        not be removed."""
        try:
            for name in sorted(names, key=lambda name: (number_of(name) or 0, name)):
                self.bucket.delete(self.prefix + name)
        except EngineError:
            pass                         # the next rewrite or sweep removes the rest
        if names:
            self._forget()

    # -- receipts ------------------------------------------------------------------

    def _reserve_receipt(self, segment_id: str, size: int, uid: Optional[str]) -> Optional[str]:
        """Reserve a nonempty receipt before exposing the data. Stores lacking
        conditional replacement keep the legacy protocol and its gap checks."""
        if not all(callable(getattr(self.bucket.store, method, None))
                   for method in ("read_tagged", "put_if_match", "put_if_absent")):
            return None
        key = self.prefix + receipt_name(segment_id, size, uid)
        created = self.bucket.put_if_absent(key, PENDING)
        if created is None:
            return None
        if not created:
            raise EngineError("chunk engine: receipt already exists for %s" % segment_id,
                              status=409)
        # The exclusive PUT succeeded. Re-read only: re-creating a missing
        # marker could undo a concurrent cancellation. A changed marker must
        # still fail immediately, and publication still requires its exact tag.
        for delay in (0.0,) + RESERVATION_READ_PAUSES:
            if delay:
                time.sleep(delay)
            try:
                data, tag = self.bucket.get_tagged(key)
                break
            except FileNotFoundError:
                continue
        else:
            raise EngineError("chunk engine: reservation vanished for %s" % segment_id)
        if data != PENDING or not tag:
            raise EngineError("chunk engine: cannot verify reservation for %s" % segment_id)
        return tag

    def _acknowledge(self, segment_id: str, size: int, uid: Optional[str],
                     reservation: Optional[str] = None) -> None:
        """Publish by replacing this writer's reservation, or by an exclusive
        create on a legacy store. When the request times out, cancellation uses
        the same condition so only one transition can win. A merge or seal may
        already have consumed the receipt. Check the commit evidence before
        telling the caller to retry, and report an unknown outcome if necessary."""
        try:
            key = self.prefix + receipt_name(segment_id, size, uid)
        except ValueError as err:
            raise EngineError("chunk engine: cannot write the receipt of the segment %s of "
                              "the index %s: %s" % (segment_id, self.name, err))
        written = time.time()
        try:
            done = self.bucket.put_if_match(key, b"", reservation) if reservation \
                else self.bucket.put_if_absent(key, b"")
            if done is None and reservation:
                raise EngineError("the store cannot conditionally publish a receipt")
            if done is None:
                # A store that cannot write only when nothing is there: the plain
                # write, and no void one when it fails.
                self.bucket.put(key, b"")
            if done is False and reservation:
                done = self._publish_again(key, reservation)
        except EngineError as err:
            try:
                void = self.bucket.put_if_match(key, VOID, reservation) if reservation \
                    else self.bucket.put_if_absent(key, VOID)
            except EngineError:
                void = None
            try:
                committed = self._committed(segment_id, uid, size, check_receipt=void is False)
            except EngineError as gone:
                if gone.status != 404:
                    raise
                return      # no such index any more: the look after the write says so
            if committed:
                self._forget()
                return                   # a commit record speaks for the segment
            if void is True and committed is False:
                raise EngineError("chunk engine: the receipt of the segment %s of the "
                                  "index %s was not stored (%s). Its events are not part "
                                  "of the index and will not be: send them again."
                                  % (segment_id, self.name, err))
            error = EngineError(
                "chunk engine: it cannot be told whether the receipt of the segment %s of "
                "the index %s was stored (%s). If it was, the events of that segment are "
                "part of the index, and sending them again stores them a second time; if "
                "it was not, they are not." % (segment_id, self.name, err))
            error.unknown = True
            error.pending = {"kind": "receipt", "segment": segment_id, "size": size,
                             "written": written}
            raise error
        if done is False:
            self._check_prior_receipt(segment_id, size, uid)
        self._forget()

    def _publish_again(self, key: str, reservation: str) -> bool:
        """The store said no to the replacement of this writer's reservation by the
        receipt: another object is under the key, or none. A store, or what stands
        between it and this process, can say that of a reservation that is there and
        unchanged: an answer from a copy that had not caught up, a folder that hides
        a file for a moment, or a conflict with a request that was under way, which
        `objstore.put_if_match` gives up on after a few tries. Taken at its word, the
        writer asked next what had become of its publication (`acknowledged`), and
        that question cancels a reservation that is still pending: its own.

        So the reservation is read. While it is the one this writer made (pending,
        under the tag it was made with) the replacement is asked for again, and while
        it is not there it is looked for again, with the pauses and for the time of
        `IndexFolder._receipt_looks` (`store.RECEIPT_WAIT_SECONDS`). The first read
        that shows anything else ends it: someone settled the publication, one way
        or the other, and what became of it is asked as before. True when the
        receipt was published here. A request that fails is the caller's to settle,
        like the first one."""
        looks = self._receipt_looks()
        while True:
            try:
                data, tag = self.bucket.get_tagged(key)
                there = True
            except FileNotFoundError:
                there = False
            if there and (data != PENDING or tag != reservation):
                return False
            if not next(looks, False):
                return False
            if there and self.bucket.put_if_match(key, b"", reservation):
                return True

    def _committed(self, segment_id: str, uid: Optional[str], size: int,
                   check_receipt: bool = False) -> Optional[bool]:
        """Resolve an uncertain receipt using evidence from the current generation.
        A segment can disappear through loss as well as through a merge. Its absence
        alone never proves success. If the record no longer mentions the input of
        a merge, the committed replacement's footer may still identify it."""
        for _ in range(4):
            self._forget()
            try:
                seen = self._listing()
                if seen[2] is None or self._uid_at(seen[2]) != uid:
                    raise self._missing()
                record, _ = self._record_at(seen, uid, go_on=True)
            except Vanished:
                continue                 # a newer record took its place: look again
            except EngineError as err:
                if err.status == 404:
                    raise
                return None
            if record is None:
                return None
            if segment_id in record.removed:
                return True
            stored = seen[1].get(segment_id + SUFFIX)
            if segment_id in record.segments:
                return True if stored == size == record.segments[segment_id] else None
            if stored is not None:
                if stored != size:
                    return None
                if check_receipt:
                    receipt = seen[6].get(receipt_name(segment_id, size, uid))
                    if receipt is not None and not receipt[3]:
                        return True
                # An old copy may still be stored after a merge. Check the live
                # replacements before calling it an unpublished upload.
            if not record.segments:
                return False if stored is not None else None
            try:
                found = self.survey(reading=True)
            except EngineError as err:
                if err.status == 404:
                    raise
                return None
            if found.uid != uid:
                raise self._missing()
            if found.confirms_replacements([segment_id]):
                return True
            if stored is not None and any(segment.id == segment_id and segment.size == size
                                          for segment in found.loose):
                return False
            return None
        return None

    def acknowledged(self, segment_id: str, size: int, uid: Optional[str],
                     written: float = 0.0) -> Optional[bool]:
        """Settle an uncertain write using cancellation and commit evidence.
        Absence of the marker alone proves neither publication nor failure."""
        try:
            key = self.prefix + receipt_name(segment_id, size, uid)
            void = self._cancel_receipt(key)
            committed = self._committed(segment_id, uid, size, check_receipt=True)
        except EngineError as err:
            return False if err.status == 404 else None
        except ValueError:
            return None
        if committed:
            return True
        if void is None:
            # No receipt that says so. A sweep puts an old void receipt away and
            # deletes it after that (`_recorded`): the receipt was asked for first,
            # the record of the cancelled publications is asked second.
            try:
                void = True if self._voided(key[len(self.prefix):], uid) else None
            except EngineError:
                return None
        if void is True and committed is False:
            return False
        if void is True and committed is None:
            # The void receipt stands and the segment may be gone: a sweep removes the
            # segment of a cancelled publication and keeps its void receipt. Only one
            # of "publish" and "cancel" can replace a reservation, so the receipt is
            # the proof, once a look at the index has found nothing against it.
            return False if self._unpublished(segment_id, uid) else None
        return None

    def _unpublished(self, segment_id: str, uid: Optional[str]) -> bool:
        """With the void receipt of a segment standing: whether a look at the index
        agrees that the segment is no part of it. It is not stored, or stored and
        part of nothing, and neither the commit record nor a merge speaks for it.
        False as well when the index cannot be looked at."""
        try:
            self._forget()
            found = self.survey(reading=True)
        except EngineError:
            return False
        if found.uid != uid or found.record is None or found.unread:
            return False
        if found.confirms([segment_id]):
            return False
        return not any(segment.id == segment_id for segment in found.found)

    def _voided(self, name: str, uid: Optional[str]) -> bool:
        """Whether the void receipt under this name was put away: whether the record
        of the cancelled publications of the index with this identity holds the name
        (`_recorded`)."""
        try:
            return voided_has(self.bucket.get(self.prefix + voided_name(uid)), name)
        except FileNotFoundError:
            return False

    def _recorded(self, uid: Optional[str], names: Sequence[str]) -> List[str]:
        """Of some old void receipts, those that can be deleted because the record
        of the cancelled publications of the index holds their names now, with the
        lease held: what `IndexFolder._put_away` does in a folder.

        The record is one object beside the receipts, with the identity of the index
        in its name like them, so it goes with the index and is not read for a later
        one of the name. It is written whole, with the new names at its end, and only
        in the place of what was read (`objstore.put_if_match`), or of nothing: a
        holder of the lease that lost it and writes late does not take out what the
        next one added. A store that cannot write on a condition has the lease alone,
        as for its commit records. A receipt whose segment is still stored stays, and
        so does every one when the record cannot be read or written: the next sweep
        tries again."""
        seen = self._seen
        stored = seen[1] if seen is not None else {}
        old = []
        for name in names:
            parts = receipt_parts(name)
            if parts is not None and parts[0] + SUFFIX not in stored:
                old.append(name)
        if not old:
            return []
        key = self.prefix + voided_name(uid)
        try:
            for _ in range(_VOIDED_TRIES):
                self._renew()
                try:
                    data, tag = self.bucket.get_tagged(key)
                    done: Optional[bool] = None
                except FileNotFoundError:
                    data, tag, done = b"", "", False
                new = set(old) - voided_among(io.BytesIO(data), old)
                if not new:
                    return old
                whole = data + voided_lines(new, data[-1:])
                if done is False:
                    done = self.bucket.put_if_absent(key, whole)
                elif tag:
                    done = self.bucket.put_if_match(key, whole, tag)
                if done is None:
                    self.bucket.put(key, whole)
                    done = True
                if done:
                    return old
        except EngineError as err:
            log.warning("chunk engine: the cancelled publications of the index %s were not "
                        "recorded, their receipts stay: %s", self.name, err)
        return []

    def _cancel_receipt(self, key: str) -> Optional[bool]:
        """Cancel a pending reservation. Do not recreate a missing receipt.
        A failed conditional swap never proves cancellation."""
        try:
            data, tag = self.bucket.get_tagged(key)
        except FileNotFoundError:
            return None
        if data != PENDING:
            return bool(data)
        if tag and self.bucket.put_if_match(key, VOID, tag):
            return True
        return None

    def _void_proves(self, pending: bool = False) -> bool:
        """`IndexFolder._void_proves`, in a bucket: a void receipt is the proof of a
        cancellation where the store replaces an object only on a condition, which
        is where a segment is written with a reservation (`_reserve_receipt`)."""
        return pending or all(callable(getattr(self.bucket.store, method, None))
                              for method in ("read_tagged", "put_if_match", "put_if_absent"))

    def _refuse(self, segment_id: str, size: int, uid: Optional[str]) -> None:
        """The upload of a segment of new events got no answer, and the bucket may
        yet store it. A void receipt is written for it, so that the segment, if it
        arrives, is known for what it is: an upload whose call failed, and not a
        segment that has lost its receipt (`Survey.unacked`). When this request fails
        as well, such a segment is one of those."""
        try:
            key = self.prefix + receipt_name(segment_id, size, uid)
            # This path knows the writer has not attempted publication.
            void = self.bucket.put_if_absent(key, VOID)
            if void is False:
                self._cancel_receipt(key)
            elif void is None:
                self.bucket.put(key, VOID)
        except (EngineError, ValueError):
            pass

    def _fenced(self, segment: Segment) -> bool:
        """`IndexFolder._fenced`, in a bucket: the proof of a cancellation is written
        under the key of the receipt only when no object is there. A store that
        cannot write on that condition is asked for the receipt instead, as it was
        before (`_receipted`)."""
        try:
            key = self.prefix + receipt_name(segment.id, segment.size, segment.index_uid)
        except ValueError:
            return True               # an id no receipt can be named for
        self._renew()
        try:
            void = self.bucket.put_if_absent(key, VOID)
            if void is None:
                return not self._receipted(segment)
            if void:
                return True
            held = self.bucket.get(key)
        except (EngineError, FileNotFoundError):
            return False
        return bool(held) and held != PENDING

    def _settle(self, names: Sequence[str]) -> None:
        """Remove receipts that have done their work (`IndexFolder._settle`), side by
        side."""
        if not names:
            return
        self._renew()
        failed: List[str] = []

        def job_of(name: str) -> Callable[[], None]:
            def job() -> None:
                try:
                    self.bucket.delete(self.prefix + name)
                except EngineError as err:
                    failed.append("%s: %s" % (name, err))
            return job

        self.bucket.run_all([job_of(name) for name in names])
        self._forget()
        if failed:
            raise EngineError("chunk engine: cannot remove %d receipts of the index %s (%s)"
                              % (len(failed), self.name, failed[0]))

    def _old_voids(self, names: Sequence[str], seconds: float = STALE_SECONDS) -> List[str]:
        """Of some receipts, those written `seconds` ago. A reservation that old is
        cancelled: its writer is not about to publish. A void receipt is what tells
        the writer of the cancelled publication to send its events again: one that
        is older than `IndexFolder._void_age` is put away, and deleted only when its
        name is in the record of the cancelled publications (`_recorded`)."""
        seen = self._seen
        written = seen[5] if seen is not None else {}
        now = time.time()
        return [name for name in names if 0 < written.get(name, 0.0) < now - seconds]

    # -- the footers object ------------------------------------------------------

    def _in_footers(self, found: Sequence[Segment]) -> Tuple[List[Segment], List[str]]:
        """What the footers object says, given every segment of the index: the segments
        it holds the footers of, which are the live ones of which a reader would ask
        for the end and get less than all of them, and of those the oldest
        `FOOTERS_SEGMENTS`; and the names of the replaced segments that are still in
        the bucket."""
        if FOOTERS_SEGMENTS <= 0:
            return [], []          # switched off: an object that is there goes
        replaced = set(name for segment in found for name in segment.replaces)
        return ([segment for segment in found
                 if segment.id not in replaced and segment.size > TAIL_BYTES
                 ][:FOOTERS_SEGMENTS],
                sorted(segment.remote.name for segment in found if segment.id in replaced))

    def footers_due(self, found: Sequence[Segment], force: bool = False) -> bool:
        """Whether `write_footers` would write, given every segment of the index. The
        object is due when it does not list the segments there are now and, unless
        `force`, the one in the bucket is older than `FOOTERS_SECONDS`: by the time
        the bucket gives for it, and by the clock of this process when this process
        wrote it, so that a clock that is ahead of the bucket's does not have it
        written with every ingest."""
        if self.bucket.cache.limit <= 0:
            return False       # the footers come from the cache of the writer
        newest = self._footers[0] if self._footers else None
        wanted, gone = self._in_footers(found)
        if len(wanted) + len(gone) < FOOTERS_MIN:
            return newest is not None      # it has nothing to say any more: it goes
        if newest is not None and newest[0] == footers_name(
                (segment.remote.name for segment in wanted), gone):
            return len(self._footers) > 1  # what an earlier one left goes
        if force or newest is None:
            return True
        written = self.bucket._footers_written.get(self.group)
        if written is not None and time.monotonic() - written < FOOTERS_SECONDS:
            return False
        return time.time() - newest[2] >= FOOTERS_SECONDS

    def write_footers(self, force: bool = False) -> bool:
        """Write the footers object of the index again when it is due (`footers_due`),
        and delete the one it takes the place of. Call it with the lock held. True
        when something was written or deleted. It is a help to readers and nothing
        depends on it, so a failure is no error: the next call tries again."""
        try:
            found = self.segments()
            if not self.footers_due(found, force):
                return False
            wanted, gone = self._in_footers(found)
            old = [name for name, _, _ in self._footers]
            self._renew()
            if len(wanted) + len(gone) >= FOOTERS_MIN:
                name = footers_name((segment.remote.name for segment in wanted), gone)
                if name not in old:
                    self.bucket.put(self.prefix + name, pack_footers(
                        [(segment.remote.name, segment.size) + segment.footer_parts()
                         for segment in wanted], gone))
                    self.bucket._footers_written[self.group] = time.monotonic()
                old = [other for other in old if other != name]
            for other in old:
                self.bucket.delete(self.prefix + other)
            return True
        except (EngineError, ValueError):
            return False
        finally:
            self._forget()

    def write(self, segment_id: str, chunks: Sequence[Tuple[ChunkInfo, bytes]],
              token_index: bytes, kinds: Dict[str, int], replaces: Sequence[str] = (),
              opstamp: int = 0, created: Optional[float] = None,
              index_uid: Any = CURRENT, receipt: Optional[bool] = None,
              before_receipt: Optional[Callable[[str, int], None]] = None) -> str:
        """Write a new segment as one object, and keep its parts in the cache: the
        machine that wrote a segment reads it without asking the bucket. `index_uid`
        and `receipt` as in `IndexFolder.write`.

        A cache folder that is refused is refused before anything is stored
        (`Cache.check`). Once the segment is in the bucket and published, nothing the
        cache does fails the call (`_keep`)."""
        self.bucket.cache.check()
        uid, acked = self._writing(index_uid, receipt, replaces)
        parts = pack_segment(segment_id, chunks, token_index, kinds, replaces, opstamp,
                             created, self.formats.index_end(token_index), uid)
        key = self.prefix + segment_id + SUFFIX
        data = b"".join(parts)
        self._renew()
        reservation = self._reserve_receipt(segment_id, len(data), uid) if acked else None
        try:
            self.bucket.put(key, data)
        except EngineError as err:
            if acked:
                self._refuse(segment_id, len(data), uid)
                raise
            # No receipt keeps this segment out of the index: one of new events counts
            # from the moment it is stored, and a request can be carried out and
            # answered with an error. So the object is asked for. It is there: the
            # segment is written. It cannot be asked: it cannot be told, and the
            # error says so of a segment that counts by being stored.
            try:
                stored = self.bucket.exists(key)
            except EngineError:
                if not replaces:
                    err.unknown = True
                    err.pending = {"kind": "index", "segments": [segment_id],
                                   "unseen": True}
                raise err
            if not stored:
                raise
        self._forget()
        self._wrote(segment_id, replaces)
        if segment_id in self._pending:
            # What its writer knows of it without a listing (`_with_written_sizes`).
            self._written = dict((key, size) for key, size in self._written.items()
                                 if key in self._pending)
            self._written[segment_id] = len(data)
        if acked:
            if before_receipt is not None:
                try:
                    before_receipt(segment_id, len(data))
                except Exception:
                    # No receipt was sent. Do not leave a stored but unpublished
                    # segment looking like an event whose receipt was lost.
                    self._refuse(segment_id, len(data), uid)
                    raise
            self._acknowledge(segment_id, len(data), uid, reservation)
        self._keep(segment_id, parts[-1], token_index, chunks)
        return self.bucket.address(key)

    def _keep(self, segment_id: str, footer: bytes, token_index: bytes,
              chunks: Sequence[Tuple[ChunkInfo, bytes]]) -> None:
        """Keep the parts of a segment this process has just written in its cache.

        The segment is in the bucket by now, and published. Whatever the cache fails
        with ends here. An error out of `write` would tell the caller that its events
        are not stored: `ChunkEngine.ingest` would count none of them as settled, the
        caller would send them again, and they would be stored twice. A part that is
        not kept is read from the bucket when it is wanted, and the failure is said
        (`Cache.failed`)."""
        cache = self.bucket.cache
        try:
            cache.write(self.group, segment_id, "footer", footer)
            if token_index:
                cache.write(self.group, segment_id, "tix", token_index, sealed=False)
            for ordinal, (_, blob) in enumerate(chunks):
                if blob:
                    cache.write(self.group, segment_id, "c%d" % ordinal, blob)
        except Exception as err:  # noqa: BLE001 - the segment is stored whatever it is
            cache.failed(err)
        else:
            cache.worked()

    def remove(self, segments: Sequence[Segment]) -> None:
        self.commit(segments)
        self._delete(segments)

    def _delete(self, segments: Sequence[Segment]) -> None:
        """Delete segment objects that are not part of the index: these and no
        others. Of two of them, the one the other replaced goes first, so that an index
        from before there were commit records never shows a replaced segment without
        the one that replaced it. What a segment says it replaced is not deleted with
        it: a rewrite that was never committed names segments that are part of the
        index, and whoever takes a segment out says in the commit record what else is
        no longer part of it (`IndexFolder.commit`)."""
        known = dict((segment.id, segment) for segment in segments)
        order: List[Segment] = []
        seen = set()

        def visit(segment: Segment) -> None:
            if segment.id in seen:
                return
            seen.add(segment.id)
            for name in segment.replaces:
                older = known.get(name)
                if older is not None:
                    visit(older)
            order.append(segment)

        for segment in segments:
            visit(segment)
        try:
            for segment in order:
                self._renew()
                self.bucket.delete(segment.remote.key)
                self.bucket.cache.drop(self.group, segment.remote.name)
        finally:
            self._forget()

    def take_back(self, segment_ids: Sequence[str], uid: Any = CURRENT) -> List[str]:
        """What a writer of new events does with what it wrote when it found the
        index `uid` gone (`IndexFolder.take_back`). Returns the ids that may still be
        part of an index: none when the index is gone, and every one when that
        cannot be told, and then nothing was deleted.

        A folder reads the commit records and removes the segments with its lock
        held. A lease does not do that for a bucket. A request can be carried out
        after its sender gave up: a commit record that another machine sent before,
        or the request that deletes the segment, may arrive when the lease is
        somebody else's. So nothing is deleted while the index may be there, and
        that it is gone is taken only from an answer that came: what has the name of
        the settings is the mark of a deleted index (`destroy`), or the settings of
        another index. No record that anybody reads names a segment of an index that
        is gone, then or later, so nothing has to be held to delete it.

        "Not there" is no such answer. The deletion of an index leaves its mark, so
        settings that are not there were taken away by something else, or are there
        and the store answered wrongly. With the lease held, so that nobody is
        creating the index meanwhile, the mark is written by a write that is done
        only when nothing has the name: done, there were none; refused, something is
        there, and it is read once more. A store that cannot write on a condition
        leaves no mark when an index is deleted and cannot be asked this way: there
        the lease and the look at the commit records (`discard`) are all there is, a
        check and not a guarantee, as the lease is on such a store. A segment that is
        not there counts as taken back only where no commit record is left, as in a
        folder (`IndexFolder.discard`)."""
        wanted = sorted(set(segment_ids))
        try:
            gone = self._index_gone(uid)
            if gone is None:
                with self.locked(wait=False) as held:
                    if not held:
                        return wanted
                    self._renew()
                    done = self.bucket.put_if_absent(self.prefix + META_FILE, gone_mark())
                    if done is None:
                        # A request to delete does not say whether the object was
                        # there. One that is not, in an index that still has a commit
                        # record, may have been merged away: it is not taken back.
                        missing = [key for key in wanted
                                   if not self.bucket.exists(self.prefix + key + SUFFIX)]
                        left = self.discard(wanted)
                        if missing and self._listing()[4]:
                            left = sorted(set(left).union(missing))
                        return left
                    gone = done or self._index_gone(uid)
        except EngineError:
            return wanted
        if not gone:
            return wanted
        # What cannot be deleted now is part of nothing. It goes when an index of
        # the name is created (`create`).
        self.discard(wanted)
        return []

    def _index_gone(self, uid: Any) -> Optional[bool]:
        """For `take_back`: what the name of the settings says of the index `uid`.
        True: it holds the mark of a deleted index (`destroy`) or the settings of
        another index, so that one is gone. False: it holds the settings of that
        index, or something that cannot be read. None: nothing has the name."""
        try:
            data = self.bucket.get(self.prefix + META_FILE)
        except FileNotFoundError:
            return None
        if is_gone(data):
            return True
        try:
            found = json.loads(data.decode("utf-8"))
        except ValueError:
            return False
        return isinstance(found, dict) and uid is not CURRENT and uid_of(found) != uid

    def unwritten(self, segment_ids: Sequence[str], found: Survey, since: Any = None) -> bool:
        """`IndexFolder.unwritten` in a bucket, where a request that failed leaves no
        temporary object behind. So there is one proof: no commit was made since the
        writer began (`_newest_still`). Each segment is asked for by its key first,
        and is not there only when that is said each time and no listing shows it
        (`store.asked`). A request that the bucket carries out after that is not
        seen: such a segment is read late, as after any write that failed in an index
        without receipts, where nothing but a receipt would keep it out."""
        def look(key: str) -> bool:
            if not self.bucket.exists(key):
                raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), key)
            return True

        def listed(key: str) -> bool:
            return any(info.key == key for info in self.bucket.list(key))

        try:
            for segment_id in segment_ids:
                key = self.prefix + segment_id + SUFFIX
                try:
                    asked(key, look, "the segment %s cannot be looked at" % (key,), listed)
                    return False
                except FileNotFoundError:
                    pass
            return bool(segment_ids) and self._newest_still(found, since)
        except EngineError:
            return False

    def discard(self, segment_ids: Sequence[str]) -> List[str]:
        """`IndexFolder.discard`: nothing a stored commit record speaks for is
        deleted, and the ids that are left stored are returned. An object that was
        not there is not told from one that was deleted."""
        wanted = set(segment_ids)
        self._forget()
        try:
            receipts = self._listing()[6]
            if self._spoken_for(wanted):
                return sorted(wanted)
        except EngineError:
            # What has a receipt, or what a record names, cannot be told: everything
            # stays, unread.
            return sorted(wanted)
        kept = set()
        for name, parts in receipts.items():
            if parts[0] in wanted:
                try:
                    self.bucket.delete(self.prefix + name)
                except EngineError:
                    kept.add(parts[0])   # then its segment stays as well
        for segment_id in segment_ids:
            if segment_id in kept:
                continue
            try:
                self.bucket.delete(self.prefix + segment_id + SUFFIX)
            except EngineError:
                kept.add(segment_id)
            self.bucket.cache.drop(self.group, segment_id)
        self._forget()
        return sorted(kept)

    def retire(self, segments: Sequence[Segment]) -> None:
        """Segments a merge has just replaced are out of the index from the commit
        record on, and stay in the bucket for the grace period: a search on another
        machine may be reading them. `sweep` deletes them afterwards."""
        self.commit(segments)
        if self.bucket.grace <= 0:
            self._delete(segments)

    def _due(self, found: Sequence[Segment], removed: Any = ()) -> List[Segment]:
        """Of the segments of the index, those to delete now: what another segment
        replaced a grace period ago, and what the commit record says is removed
        without anything in its place (a deletion that did not get to it)."""
        now = time.time()
        replaced: Dict[str, float] = {}
        for segment in found:
            for name in segment.replaces:
                replaced[name] = max(replaced.get(name, 0.0), segment.created)
        return [segment for segment in found
                if (segment.id in replaced
                    and now - replaced[segment.id] >= self.bucket.grace)
                or (segment.id in removed and segment.id not in replaced)]

    def _older(self, segments: Sequence[Segment], seconds: float) -> List[Segment]:
        seen = self._seen
        written = seen[5] if seen is not None else {}
        now = time.time()
        return [segment for segment in segments
                if 0 < written.get(segment.remote.name + SUFFIX, 0.0) < now - seconds]

    def overdue(self, found: Sequence[Segment]) -> bool:
        return bool(self._due(found, self._gone)) or bool(self._strange) \
            or bool(self._stale(self._loose)) or bool(self._spare)

    def sweep(self) -> None:
        """Delete the replaced segments whose grace period is over, the segments that
        were written for another index of this name, rewrites that were never
        committed and are old, and commit records a newer one took the place of.
        Call it with the lock held."""
        looked = self.survey()
        due = self._due(looked.found, looked.removed) + looked.strange \
            + self._abandoned(looked)
        # Receipts nothing needs go before any segment does.
        spare = looked.spare + looked.stray \
            + self._recorded(looked.uid, self._old_voids(looked.voids, self._void_age()))
        for name in self._old_voids(list(looked.publishing.values())):
            self._renew()
            self._cancel_receipt(self.prefix + name)
        self._strange, self._loose, self._spare = [], [], []
        if spare:
            self._settle(spare)
        if due:
            self._delete(due)
        self._drop_records(_others(looked))
