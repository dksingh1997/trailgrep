"""Writing segments: new events, removals, and merges.

`SegmentWriter` turns a stream of events into chunks and segments. `remove_rows` takes
events out of an index by writing the segments that held them again. `compact` merges
small segments into larger ones and small chunks into full ones, which is what keeps
the token index small: a token that is in many chunks of one segment is stored once.

`remove_rows` and `compact` must run with the index's lock held (`IndexFolder.locked`).
"""

from __future__ import annotations

import os
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..contract import EngineError
from .rows import (ROW_NUMBER, ROW_ORIGIN, index_keys, prepare, row_time, row_types, tokens_of,
                   visible)
from .segment import ChunkInfo, Segment, identify_chunks, new_chunk_uid, new_segment_id
from .store import CURRENT, Formats, IndexFolder

__all__ = ["SegmentWriter", "remove_rows", "stage_removals", "compact", "wants_merge",
           "tier", "CHUNK_ROWS",
           "CHUNK_BYTES", "SEGMENT_CHUNKS", "MAX_SEGMENT_CHUNKS", "COMPACT_AT", "MAX_TYPES",
           "ROWS_VARIABLE", "SEGMENT_CHUNKS_VARIABLE", "MERGE_AT_VARIABLE",
           "DEFAULT_CHUNK_ROWS", "DEFAULT_MAX_SEGMENT_CHUNKS", "DEFAULT_COMPACT_AT"]

#: The sizes a deployment can set. They are read once, when the program starts, by
#: every process that writes or merges; a search reads chunks and segments of any size,
#: so an index can hold both old and new ones.
ROWS_VARIABLE = "TRAILGREP_CHUNK_ROWS"
SEGMENT_CHUNKS_VARIABLE = "TRAILGREP_CHUNK_SEGMENT_CHUNKS"
MERGE_AT_VARIABLE = "TRAILGREP_CHUNK_MERGE_AT"
DEFAULT_CHUNK_ROWS = 8000
DEFAULT_MAX_SEGMENT_CHUNKS = 256
DEFAULT_COMPACT_AT = 8


def _size(name: str, default: int, low: int, high: int) -> int:
    text = (os.environ.get(name) or "").strip()
    try:
        value = int(text) if text else default
    except ValueError:
        return default
    return max(low, min(value, high))


#: A chunk is cut at this many events, or at this much text in their values.
CHUNK_ROWS = _size(ROWS_VARIABLE, DEFAULT_CHUNK_ROWS, 100, 1000000)
CHUNK_BYTES = max(12 * 1024 * 1024, CHUNK_ROWS * 1536)
#: A chunk with fewer events is merged with its neighbours when its segment is merged.
SMALL_CHUNK = CHUNK_ROWS // 2
#: One `ingest` call starts a new segment after this many chunks.
SEGMENT_CHUNKS = 16
#: A merge makes segments of up to this many chunks. With 2, nothing is ever merged.
MAX_SEGMENT_CHUNKS = _size(SEGMENT_CHUNKS_VARIABLE, DEFAULT_MAX_SEGMENT_CHUNKS, 2, 4096)
#: Small segments are merged once there are this many.
COMPACT_AT = _size(MERGE_AT_VARIABLE, DEFAULT_COMPACT_AT, 2, 64)
#: A chunk that holds more `_type` values than this lists none (`*`).
MAX_TYPES = 64
#: The most chunks one merge reads, and the most rounds of merges one forced call does.
_MAX_MERGE_INPUT = 4096
_MAX_ROUNDS = 8


def _types_of(counts: Dict[str, int], rows: int) -> Dict[str, int]:
    return {"*": rows} if len(counts) > MAX_TYPES or "*" in counts else counts


def _makes_keys(writer: Any) -> bool:
    """Whether the native writer makes index keys (`native.can_hash_ascii`). A
    library that cannot be asked makes none."""
    asks = getattr(writer, "can_hash_ascii", None)
    if asks is None:
        return False
    try:
        return bool(asks())
    except writer.NativeError:
        return False


class SegmentWriter(object):
    """Events in, segments out. `add` buffers; `close` writes what is left, and `abort`
    drops it. `index_uid` is the identity of the index the events are for
    (`IndexFolder.uid`), read when the writer is made if it is not given: every segment
    it writes names that index, however long the writing takes. `receipts`: whether
    each segment gets a receipt (`receipt.py`), which is what that index goes by
    (`IndexFolder.identity`); read with the identity if it is not given."""

    def __init__(self, folder: IndexFolder, chunk_rows: int = CHUNK_ROWS,
                 chunk_bytes: int = CHUNK_BYTES, segment_chunks: int = SEGMENT_CHUNKS,
                 places: Optional[Dict[str, List[int]]] = None,
                 index_uid: Any = CURRENT, receipts: Optional[bool] = None) -> None:
        if index_uid is CURRENT or receipts is None:
            found, gated = folder.identity()
            index_uid = found if index_uid is CURRENT else index_uid
            receipts = gated if receipts is None else receipts
        self.index_uid: Optional[str] = index_uid
        self.receipts = bool(receipts)
        #: What `rows.prepare` remembers from one event to the next; a caller that
        #: writes one object with several writers hands the same one to each.
        self.places: Dict[str, List[int]] = {} if places is None else places
        self.folder = folder
        self.formats = folder.formats
        self.chunk_rows = chunk_rows
        self.chunk_bytes = chunk_bytes
        self.segment_chunks = segment_chunks
        self.before_receipt: Optional[Callable[[str, int], None]] = None
        self.written: List[str] = []
        #: The ids of the segments written, in the order of `written`.
        self.ids: List[str] = []
        self._chunks: List[Tuple[ChunkInfo, bytes]] = []
        self._hashes: List[Set[int]] = []
        self._kinds: Dict[str, int] = {}
        self._start()

    def _start(self) -> None:
        self._rows: List[Dict[str, Any]] = []
        self._tokens: Set[str] = set()
        self._seen: Set[str] = set()
        self._types: Dict[str, int] = {}
        self._low: Optional[int] = None
        self._high: Optional[int] = None
        self._size = 0
        #: The JSON text of every row so far, as it was when its event was taken
        #: (`rows.Prepared.text`): what the native writer writes the chunk from. None
        #: once a row has no such text, and where chunks are not written natively:
        #: the Python writer then writes the chunk from the rows.
        writer = getattr(self.formats, "writer", None)
        self._texts: Optional[List[bytes]] = [] if writer is not None else None
        #: The ASCII values of the rows so far, where the native writer makes their
        #: index keys in one call when the chunk is cut (`native.ascii_hashes`); the
        #: tokens of every other value are in `_tokens`. None where chunks are not
        #: written natively (`TRAILGREP_CHUNK_NATIVE_WRITE=off`, no library, a library
        #: from before it made keys): every token is then in `_tokens`.
        self._ascii: Optional[List[str]] = [] if _makes_keys(writer) else None

    def add(self, event: Any) -> bool:
        """Take one event. False for one the engine cannot store."""
        prepared = prepare(event, self._tokens, self._kinds, self.places, self._seen,
                           self._texts is not None, self._ascii)
        if prepared is None:
            return False
        self._rows.append(prepared.row)
        if self._texts is not None:
            if prepared.text is None:
                self._texts = None
            else:
                self._texts.append(prepared.text)
        moment = prepared.time_ns
        if self._low is None or moment < self._low:
            self._low = moment
        if self._high is None or moment > self._high:
            self._high = moment
        for value in prepared.types:
            self._types[value] = self._types.get(value, 0) + 1
        self._size += prepared.size
        if len(self._rows) >= self.chunk_rows or self._size >= self.chunk_bytes:
            self._cut()
        return True

    def _cut(self) -> None:
        rows = self._rows
        if not rows:
            return
        blob = self.formats.encode(rows, "dense" if len(rows) >= SMALL_CHUNK else "fast",
                                   texts=self._texts)
        info = ChunkInfo(new_chunk_uid(), 0, 0, len(rows), self._low or 0, self._high or 0,
                         _types_of(self._types, len(rows)))
        token_hash = self.formats.token_hash
        self._chunks.append((info, blob))
        hashes = {token_hash(token) for token in self._tokens}
        if self._ascii:
            hashes.update(self._keys_of(self._ascii))
        self._hashes.append(hashes)
        self._start()
        if len(self._chunks) >= self.segment_chunks:
            self._flush()

    def _keys_of(self, values: List[str]) -> Iterable[int]:
        """The index keys of the ASCII values that were set aside for the library.
        When the library cannot be asked any more, the Python tokenizer makes the
        same keys from the same values: the events are stored either way."""
        writer = self.formats.writer
        try:
            return writer.ascii_hashes(values)
        except writer.NativeError:
            token_hash = self.formats.token_hash
            return [token_hash(token) for token in tokens_of(values)]

    def _flush(self) -> None:
        if not self._chunks:
            return
        segment_id = new_segment_id()
        # A failed write can leave this buffer intact. Retry from the original
        # ordering prefixes, never from numbers that already include a segment.
        chunks = [(_copy(info), blob) for info, blob in self._chunks]
        identify_chunks(segment_id, chunks)
        options = {"before_receipt": self.before_receipt} if self.before_receipt else {}
        self.written.append(self.folder.write(
            segment_id, chunks, self.formats.build(self._hashes), self._kinds,
            index_uid=self.index_uid, receipt=self.receipts, **options))
        self.ids.append(segment_id)
        self._chunks, self._hashes, self._kinds = [], [], {}
        from ... import measurements
        measurements.inc("writer_chunks_created_total", len(chunks))
        measurements.inc("writer_segments_created_total")

    def close(self) -> List[str]:
        """Write everything that was taken and return the paths of the segments."""
        self._cut()
        self._flush()
        return self.written

    def abort(self) -> None:
        """Drop the events that were taken and not yet written. For a call that failed:
        its caller sends the events again, and must not find some of them stored by the
        call that said it failed. Segments that are written stay written."""
        self._chunks, self._hashes, self._kinds = [], [], {}
        self._start()


# --------------------------------------------------------------------------- removals


def _numbered(info: ChunkInfo, rows: Sequence[Dict[str, Any]], ordinals: Sequence[int],
              origins: List[int]) -> List[Dict[str, Any]]:
    """Some rows of a chunk (those at `ordinals`) as they are kept in a chunk that is
    written again: each says which event it is. The chunks they were first written in
    are added to `origins`."""
    out = []
    shift = len(origins)
    if info.origins is None:
        origins.append(info.uid)
        for ordinal, row in zip(ordinals, rows):
            row = dict(row)
            row[ROW_ORIGIN] = shift
            row[ROW_NUMBER] = ordinal
            out.append(row)
        return out
    origins.extend(info.origins)
    for row in rows:
        row = dict(row)
        row[ROW_ORIGIN] += shift
        out.append(row)
    return out


def _settled(rows: List[Dict[str, Any]], origins: List[int]) -> List[int]:
    """Put numbered rows in the order of their events and return the origins they
    still name, in order; the rows are changed to name those."""
    used = sorted(set(row[ROW_ORIGIN] for row in rows), key=origins.__getitem__)
    place = dict((old, new) for new, old in enumerate(used))
    for row in rows:
        row[ROW_ORIGIN] = place[row[ROW_ORIGIN]]
    rows.sort(key=lambda row: (row[ROW_ORIGIN], row[ROW_NUMBER]))
    return [origins[old] for old in used]


def _info_of(uid: int, rows: Sequence[Dict[str, Any]],
             origins: Optional[List[int]] = None) -> ChunkInfo:
    """The footer entry of a chunk with these rows."""
    low: Optional[int] = None
    high: Optional[int] = None
    types: Dict[str, int] = {}
    for row in rows:
        moment = row_time(row)
        if moment is None:
            continue
        low = moment if low is None or moment < low else low
        high = moment if high is None or moment > high else high
        for value in row_types(visible(row)):
            types[value] = types.get(value, 0) + 1
    return ChunkInfo(uid, 0, 0, len(rows), low or 0, high or 0, _types_of(types, len(rows)),
                     origins)


def _copy(info: ChunkInfo) -> ChunkInfo:
    return ChunkInfo(info.uid, 0, 0, info.rows, info.min_ns, info.max_ns, dict(info.types),
                     None if info.origins is None else list(info.origins))


def remove_rows(folder: IndexFolder, whole: Callable[[ChunkInfo], bool],
                mask_of: Optional[Callable[[Segment], int]] = None,
                pick: Optional[Callable[[Any, ChunkInfo], List[int]]] = None) -> int:
    """Take events out of the index and return how many went.

    `whole(info)` is True for a chunk that goes as a whole. `mask_of(segment)` is a
    bitmap of the other chunks to look into, and `pick(chunk, info)` names the rows of
    one of those that go. A segment that loses rows is written again under a new name
    that replaces the old one; its token index is kept as it is, which still names
    every chunk a token is in. The rows that stay keep the numbers their events had
    (`_numbered`), so a paged search goes on where it was.

    The whole deletion is one commit record: every segment that loses rows is written
    again first, then one record puts all of the new ones in the place of the old
    ones, and only then are the old ones removed. A search sees the index before the
    deletion or after it, never a part of it; one that was reading an old segment when
    it went is run again and reads by the new record, so it meets a deletion once and
    not once for every segment it touched. When the deletion fails on the way, nothing
    of it is part of the index."""
    removed, changed = stage_removals(folder, folder.live(), whole, mask_of, pick)
    if changed:
        # At once, in a bucket too: what was deleted is gone when this returns.
        folder.remove(changed)
    return removed


def stage_removals(folder: IndexFolder, segments: Sequence[Segment],
                   whole: Callable[[ChunkInfo], bool],
                   mask_of: Optional[Callable[[Segment], int]],
                   pick: Optional[Callable[[Any, ChunkInfo], List[int]]]
                   ) -> Tuple[int, List[Segment]]:
    """Write filtered replacements without publishing them. Deletion and recovery
    both need all the changes in one commit, under the lock of the index."""
    formats = folder.formats
    removed = 0
    changed: List[Segment] = []
    for segment in segments:
        mask = mask_of(segment) if mask_of is not None and pick is not None else 0
        changes: Dict[int, Optional[Tuple[ChunkInfo, bytes]]] = {}
        for ordinal, info in enumerate(segment.chunks):
            if not info.rows:
                continue
            if whole(info):
                changes[ordinal] = None
                removed += info.rows
                continue
            if not (mask >> ordinal) & 1 or pick is None:
                continue
            chunk = formats.decode(segment.chunk_bytes(ordinal))
            gone = set(pick(chunk, info))
            if not gone:
                continue
            removed += len(gone)
            keep = [row for row in range(chunk.count) if row not in gone]
            if not keep:
                changes[ordinal] = None
                continue
            origins: List[int] = []
            rows = _numbered(info, chunk.rows(keep), keep, origins)
            origins = _settled(rows, origins)
            # Rows that were read from a chunk hold what JSON has and nothing else.
            changes[ordinal] = (_info_of(info.uid, rows, origins),
                                formats.encode(rows, "dense" if len(rows) >= SMALL_CHUNK
                                               else "fast", plain=True))
        if not changes:
            continue
        chunks: List[Tuple[ChunkInfo, bytes]] = []
        for ordinal, info in enumerate(segment.chunks):
            if ordinal not in changes:
                chunks.append((_copy(info), segment.chunk_bytes(ordinal)))
            elif changes[ordinal] is None:
                chunks.append((ChunkInfo(info.uid, 0, 0, 0, 0, 0, {}), b""))
            else:
                chunks.append(changes[ordinal])  # type: ignore[arg-type]
        if any(info.rows for info, _ in chunks):
            folder.write(new_segment_id(), chunks, segment.token_index_bytes(),
                         segment.kinds, replaces=[segment.id], opstamp=segment.opstamp,
                         created=segment.created, index_uid=segment.index_uid)
        changed.append(segment)
    return removed, changed


# --------------------------------------------------------------------------- merges


def rebuild_index(formats: Formats, blobs: Sequence[bytes]) -> bytes:
    """The token index of some chunks, from their rows. The slow way, for chunks whose
    indexes cannot be merged."""
    sets = []
    for blob in blobs:
        keys: Set[str] = set()
        if blob:
            for row in formats.decode(blob).rows():
                keys |= index_keys(row)
        sets.append(set(formats.token_hash(key) for key in keys))
    return formats.build(sets)


def _merge(folder: IndexFolder, group: Sequence[Segment]) -> None:
    formats = folder.formats
    chunks: List[Tuple[ChunkInfo, bytes]] = []
    mapping: List[int] = []
    pending: List[Tuple[int, Segment, int]] = []
    pending_rows = [0]

    def flush() -> None:
        if not pending:
            return
        target = len(chunks)
        if len(pending) == 1:
            position, segment, ordinal = pending[0]
            chunks.append((_copy(segment.chunks[ordinal]), segment.chunk_bytes(ordinal)))
        else:
            rows: List[Dict[str, Any]] = []
            origins: List[int] = []
            low: Optional[int] = None
            high: Optional[int] = None
            types: Dict[str, int] = {}
            for position, segment, ordinal in pending:
                info = segment.chunks[ordinal]
                rows.extend(_numbered(info, formats.decode(segment.chunk_bytes(ordinal)).rows(),
                                      range(info.rows), origins))
                low = info.min_ns if low is None else min(low, info.min_ns)
                high = info.max_ns if high is None else max(high, info.max_ns)
                for value, count in info.types.items():
                    types[value] = types.get(value, 0) + count
            origins = _settled(rows, origins)
            chunks.append((ChunkInfo(new_chunk_uid(), 0, 0, len(rows), low or 0, high or 0,
                                     _types_of(types, len(rows)), origins),
                           formats.encode(rows, "dense" if len(rows) >= SMALL_CHUNK else "fast",
                                          plain=True)))
        for position, _, _ in pending:
            mapping[position] = target
        del pending[:]
        pending_rows[0] = 0

    for segment in group:
        for ordinal, info in enumerate(segment.chunks):
            position = len(mapping)
            mapping.append(-1)
            if not info.rows:
                continue
            if info.rows >= SMALL_CHUNK:
                mapping[position] = len(chunks)
                chunks.append((_copy(info), segment.chunk_bytes(ordinal)))
                continue
            pending.append((position, segment, ordinal))
            pending_rows[0] += info.rows
            if pending_rows[0] >= CHUNK_ROWS:
                flush()
    flush()
    if chunks:
        index: Optional[bytes] = formats.merge([segment.token_index_bytes() for segment in group])
        if index is not None and mapping != list(range(len(chunks))):
            index = formats.remap(index, mapping, len(chunks))
        if index is None:
            index = rebuild_index(formats, [blob for _, blob in chunks])
        kinds: Dict[str, int] = {}
        for segment in group:
            for path, mask in segment.kinds.items():
                kinds[path] = kinds.get(path, 0) | mask
        # What comes out is for the index its inputs were for: they are live segments
        # of this index, so that is the index as it is.
        folder.write(new_segment_id(), chunks, index, kinds,
                     replaces=[segment.id for segment in group],
                     opstamp=max(segment.opstamp for segment in group),
                     index_uid=group[0].index_uid)
        folder.retire(group)
    else:
        folder.remove(group)   # nothing replaces them: they held no rows


def _untidy(segment: Segment) -> bool:
    """A segment that a merge with itself would make smaller."""
    small = sum(1 for info in segment.chunks if 0 < info.rows < SMALL_CHUNK)
    return small > 1 or any(not info.rows for info in segment.chunks)


def _recut(folder: IndexFolder, segment: Segment) -> bool:
    """Write a segment again when its token index is one piece and would be cut into
    slices if it were written now: a segment from before there were slices, or from a
    writer that cut none. The chunks are copied as they are. True when it was written."""
    formats = folder.formats
    if segment.token_index_end or not segment.token_index_size or not formats.cuts():
        return False
    index = formats.merge([segment.token_index_bytes()])
    if index is None or not formats.index_end(index):
        return False
    chunks = [(_copy(info), segment.chunk_bytes(ordinal))
              for ordinal, info in enumerate(segment.chunks)]
    folder.write(new_segment_id(), chunks, index, dict(segment.kinds),
                 replaces=[segment.id], opstamp=segment.opstamp,
                 index_uid=segment.index_uid)
    folder.retire([segment])
    return True


def _load(segment: Segment) -> Tuple[int, int]:
    """The chunks of a segment a merge keeps as they are, and the rows of the others."""
    whole = sum(1 for info in segment.chunks if info.rows >= SMALL_CHUNK)
    return whole, sum(info.rows for info in segment.chunks if info.rows < SMALL_CHUNK)


def _merged_size(whole: int, loose: int) -> int:
    """About how many chunks a merge writes."""
    return whole + (loose + CHUNK_ROWS - 1) // CHUNK_ROWS


def tier(segment: Segment) -> int:
    """The tier of a small segment, by its events: 0 below an eighth of a chunk, and one
    more for every `COMPACT_AT` times that. -1 for a segment that is large enough to be
    left alone."""
    whole, loose = _load(segment)
    if _merged_size(whole, loose) >= MAX_SEGMENT_CHUNKS // 2:
        return -1
    rows = whole * CHUNK_ROWS + loose
    level, bound = 0, max(1, CHUNK_ROWS // COMPACT_AT)
    while rows >= bound:
        level += 1
        bound *= COMPACT_AT
    return level


def _pools(live: Sequence[Segment], force: bool) -> List[List[Segment]]:
    """The small segments that are merged with each other. Segments are merged with
    others of their tier once `COMPACT_AT` of them have gathered, and what comes out is
    about a tier higher. So an event is written again once for each tier its segment
    passes, and not once for every few calls of `ingest`: a merge writes whole
    segments, and in a bucket every byte of them is sent. A forced merge takes every
    small segment."""
    small = [segment for segment in live if tier(segment) >= 0]
    if force:
        return [small] if small else []
    tiers: Dict[int, List[Segment]] = {}
    for segment in small:
        tiers.setdefault(tier(segment), []).append(segment)
    return [tiers[level] for level in sorted(tiers) if len(tiers[level]) >= COMPACT_AT]


def wants_merge(live: Sequence[Segment]) -> bool:
    """True when `compact` without `force` would merge some of these live segments."""
    return bool(_pools(live, False))


def check_merge_settings() -> None:
    """Read the settings an automatic merge reads when it starts, and refuse a
    malformed one in the engine's own words. An engine does this when it is made:
    left to the merge, the error came out of the ingest call that set the merge off,
    after its batch was stored."""
    from ...cluster.writerlimits import check_merge_settings as check

    try:
        check()
    except ValueError as error:
        raise EngineError(str(error))


def _compact_once(folder: IndexFolder, force: bool,
                  leaving: Optional[Callable[[], bool]] = None) -> int:
    live = folder.live()
    pools = _pools(live, force)
    if not pools and not force:
        return 0
    small = [segment for pool in pools for segment in pool]
    from ...cluster.writerlimits import defer_merge, merge_room, merge_waits

    # A merge holds what it reads in memory. One that nobody asked for reads no more
    # than the node has room for: where many segments have gathered, several smaller
    # merges are made of them, and what they write is merged again when it fits.
    room = None if force else merge_room()
    groups: List[List[Segment]] = []
    for pool in pools:
        current: List[Segment] = []
        whole = loose = read = size = 0
        for segment in pool:
            more_whole, more_loose = _load(segment)
            # A merge reads the token indexes of its segments as one, which bounds the
            # number of chunks it can read.
            if current and (_merged_size(whole + more_whole, loose + more_loose)
                            > MAX_SEGMENT_CHUNKS
                            or read + len(segment.chunks) > _MAX_MERGE_INPUT
                            or (room is not None and size + segment.size > room)):
                groups.append(current)
                current, whole, loose, read, size = [], 0, 0, 0, 0
            current.append(segment)
            whole += more_whole
            loose += more_loose
            read += len(segment.chunks)
            size += segment.size
        if current:
            groups.append(current)
    if room is not None and pools and not any(len(group) > 1 for group in groups):
        merge_waits()       # no two segments of a tier fit in the memory there is

    done = 0
    for group in groups:
        if len(group) > 1 or (force and _untidy(group[0])):
            # Finish each atomic replacement before yielding. The caller
            # still seals and sweeps the index when an automatic merge waits.
            if not force and leaving is not None and leaving():
                merge_waits()   # the node was told to stop: the next writer merges these
                break
            if not force and defer_merge(folder, sum(segment.size for segment in group), len(live)):
                break
            _merge(folder, group)
            done += 1
        elif force and _recut(folder, group[0]):
            done += 1
    if force:
        for segment in live:
            if segment in small:
                continue
            if _untidy(segment):
                _merge(folder, [segment])
                done += 1
            elif _recut(folder, segment):
                done += 1
    return done


def compact(folder: IndexFolder, force: bool = False,
            leaving: Optional[Callable[[], bool]] = None) -> int:
    """Merge the small segments of the index and return how many merges were done.
    Without `force` nothing happens until `COMPACT_AT` small segments of one tier have
    gathered, and one round of merges is done. With it the merging goes on until a round finds
    nothing to do, so a second call has nothing to do either; and a segment whose token
    index is one piece where a new one would be cut into slices is written again.

    `leaving` is asked before each merge that nobody asked for: when it says True the
    node of this writer was told to stop, and no further merge is started. One that
    is under way is finished, because it replaces its segments in one step. A merge
    reads and writes whole segments, which over a slow store takes longer than a node
    is given to stop; the segments stay as they are for the next writer."""
    folder.sweep()
    done = _compact_once(folder, force, leaving)
    rounds = 1
    while force and rounds < _MAX_ROUNDS:
        more = _compact_once(folder, True)
        if not more:
            break
        done += more
        rounds += 1
    return done
