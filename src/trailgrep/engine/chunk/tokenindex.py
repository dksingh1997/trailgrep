"""The token index of a segment: which of its chunks can hold a token.

    data = build([hashes_of(tokens_of_chunk_0), hashes_of(tokens_of_chunk_1)])
    index = TokenIndex(data)                      # bytes, or a memoryview over a mapped file
    bitmap = index.lookup(token_hash("alice"))    # bit i is set when chunk i holds the token
    both = merge([data, other])                   # the index of two segments, one after the other
    kept = remap(data, [0, -1], 1)                # the index after chunk 1 was deleted

The index stores the CRC-32 of a token, not its text: the tokens of a security log are mostly
long identifiers that never repeat, and their text is several times larger than this whole
index. Two tokens with one hash share an entry, so a search may open a chunk it did not
need; it never misses one. With respect to the hashes it is given, the index is exact.

Most tokens are identifiers that occur in one chunk only, so the cost of such a key decides
the size. The keys are split into two maps: single-chunk keys, whose value is a chunk
ordinal, and shared keys (two or more chunks), whose value is a set of chunks.

How a map stores its sorted keys (Elias-Fano coding). A key is cut into a bucket number (its
high bits) and `low` low bits; `low` is chosen so that there are about as many buckets as
keys. The low bits of all keys are packed one after the other, `low` bits each. The bucket
sizes are written in unary: a 1 for each key of a bucket, then a 0. A small table gives, for
every 128th bucket (a block), how many keys come before it, so a lookup reads two table
entries, the unary code of one block (a few dozen bytes) and the low bits of one bucket.
This costs about `low + 2` bits a key, where a sorted array of hashes costs 32. The value
of a key is found by the position of the key among the sorted keys.

The file, all integers little-endian:

    header, 40 bytes   magic "TGTI", version, flags, chunk count, the two key counts, the
                       parameters of the two maps, the number of set members, a CRC-32 of
                       the body, a CRC-32 of the header
    single-chunk map   block table: one signed entry per block boundary, the number of keys
                         before it minus `boundary * keys / blocks` (1 to 5 bytes an entry)
                       unary bucket sizes, first bit in the high bit of the first byte
                       low bits, `low` bits a key
                       chunk ordinals, as many bits a key as the largest ordinal needs
    shared map         block table, unary bucket sizes and low bits as above
    shared values      either a bitmap of the chunks per key (flag bit 0; at most 64 chunks)
                       or, per key, the size of its set (1 byte; 2 above 3,060 chunks)
                         for every 64th key, the number of members before its set
                         the members of all sets one after the other, each as many bits as
                         the largest ordinal needs

A set is written as its ordinals in rising order. A set that would be longer that way than a
bitmap of the chunks is written as that bitmap, cut into members, and its size is then the
number of members a bitmap takes, which no list has. A set of every chunk has size 0 and no
members. `build` keeps whichever of the two forms of shared values is smaller, and for each
map the `low` that gives the smaller map.

Hashes that are not spread evenly (a CRC-32 is) would make a block long; a map with more
than 1,024 keys in a block is stored as a plain sorted array of 32-bit keys (`low` = 32) and
searched by bisection, so a lookup stays bounded for any input.

`build`, `merge` and `remap` all end in one function that takes (key, chunk) pairs, so the
three give the same bytes for the same sets. `merge` and `remap` decode the arrays of their
inputs straight into such pairs; no set of keys is rebuilt. The work is done by sorting and
by whole-array operations (slices with a step, big-integer arithmetic over a column), not key
by key, which is what makes a pure Python build fast enough. Building holds about 40 bytes
per pair for a short while: the pairs as a list of floats, to sort them.

Slices. A large index is cut into slices, so that a search of a segment in a bucket fetches
the slice a hash is in and not the whole index. The first `s` bits of a hash say which slice
it is in; a slice is a file as above over the other `32 - s` bits of its keys (the header
names `s` where an index that is not cut has 0, and `32 - s` takes the place of 32 in the
maps). `s` is chosen so that a slice holds at most `SLICE_PAIRS` pairs, about 64 KB; an index
of up to four times that is not cut, and its bytes are what they were before there were
slices. The file of an index that is cut:

    head, 8 bytes      magic "TGTS", version, `s`, two zero bytes
    slices             2**s of them; one that holds no key has no bytes
    directory          per slice its length (4) and the CRC-32 of its bytes (4)
    tail, 24 bytes     the number of keys (8), the CRC-32 of the directory (4), the chunk
                       count (2), `s`, the version, "TGTS", the CRC-32 of these 20 bytes

The directory and the tail are the end of the file (`end_bytes` of them): a reader that has
them reads any slice with one request (`open_parts`). `open_index(data)` reads either kind
of index when all of it is at hand.

Limits: 65,535 chunks; hashes from 0 to 2**32 - 1. `TokenIndex(data)` checks the header and
the length and reads nothing else; `verify()` reads everything and checks the body checksum
(`merge` and `remap` do that for their inputs). `SlicedIndex` checks its directory when it
is opened and every slice when it first reads it.

Measured on 100,000 AWS CloudTrail events cut into 13 chunks of 8,000 (474,000 keys, 432,000
of them in one chunk): 1.21 MB, 0.90% of the raw log; 2.42 bytes per single-chunk key and
3.97 per shared key. On one core of a laptop: `build` 3 million pairs a second, `merge` 3
million keys a second, a warm `lookup` 3 to 5 microseconds.
"""

import os
import struct
import sys
import threading
import zlib
from array import array
from bisect import bisect_left
from collections import OrderedDict
from itertools import accumulate, chain, compress, count, repeat
from operator import sub
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

__all__ = ["MAX_CHUNKS", "MAX_HASH", "SLICE_PAIRS", "SLICE_VARIABLE", "DEFAULT_SLICE_PAIRS",
           "SlicedIndex", "TokenIndex", "build", "end_bytes", "hashes_of", "merge",
           "open_index", "open_parts", "remap", "token_hash"]

MAX_CHUNKS = 0xFFFF
MAX_HASH = 0xFFFFFFFF

#: The most (key, chunk) pairs a slice of a large index holds; 0: no index is cut into slices.
#: Read once, when the program starts, by every process that writes or merges. A reader
#: reads slices of any size, so an index can hold both old and new ones.
SLICE_VARIABLE = "TRAILGREP_CHUNK_SLICE_KEYS"
DEFAULT_SLICE_PAIRS = 1 << 15


def _slice_pairs() -> int:
    text = (os.environ.get(SLICE_VARIABLE) or "").strip()
    try:
        value = int(text) if text else DEFAULT_SLICE_PAIRS
    except ValueError:
        return DEFAULT_SLICE_PAIRS
    return 0 if value <= 0 else max(64, min(value, 1 << 22))


SLICE_PAIRS = _slice_pairs()

_MAGIC = b"TGTI"
_VERSION = 1
# magic, version, flags, chunks, single keys, shared keys, then for each map its low bits,
# block shift and table entry bytes, two zero bytes, the number of set members, the CRC-32 of
# the body. A CRC-32 of these 36 bytes follows.
_HEADER = struct.Struct("<4sBBHIIBBBBBBHQI")
_HEADER_BYTES = _HEADER.size + 4
_INLINE = 1                 # flag: the value of a shared key is its chunk bitmap
_BLOCK_SHIFT = 7            # a block is 128 buckets
_MAX_BLOCK_KEYS = 1024      # more keys than this in a block: store the map as a sorted array
_SCAN = 8                   # a bucket up to this size is scanned, a larger one bisected
_GROUP_SHIFT = 6            # the members before a set are counted from every 64th key
_GROUP = 1 << _GROUP_SHIFT
_DROPPED = 0xFFFF           # never an ordinal, because there are at most 65,535 chunks

# A (key, chunk) pair is 8 bytes: the ordinal (2), the key (4), then 00 40. Read as an IEEE
# double these are numbers from 2 to 4 that sort as the pairs do, and a list of floats is the
# fastest thing Python sorts.
_PAIR = struct.Struct("<HIH")
_PAIR_TOP = 0x4000

# An index that is cut into slices: its first bytes, an entry of its directory, its tail.
_SLICED_MAGIC = b"TGTS"
_SLICED_VERSION = 1
_HEAD = struct.Struct("<4sBBH")             # magic, version, slice bits, zero
_ENTRY = struct.Struct("<II")               # the length of a slice, the CRC-32 of its bytes
# keys, the CRC-32 of the directory, chunks, slice bits, version, magic; their CRC-32 follows.
_TAIL = struct.Struct("<QIHBB4s")
_TAIL_BYTES = _TAIL.size + 4
_MAX_SLICE_BITS = 16
_OPEN_SLICES = 16           # slices of an index that is all at hand which are kept open
_RECENT_BYTES = 32 << 20    # slices fetched one by one that are kept, of all indexes

_BIG_ENDIAN = sys.byteorder == "big"
_KEEP = [bytes(byte & ((1 << bits) - 1) for byte in range(256)) for bits in range(8)]
_NONZERO = bytes(1 if byte else 0 for byte in range(256))
_FLIP = bytes(0 if byte else 1 for byte in range(256))
_BITS = bytes(1 if byte == 0x31 else 0 for byte in range(256))      # "1" and "0" to 1 and 0
_RUNS = {zeros: "0" * zeros + "1" for zeros in range(64)}
_CORRUPT = "token index is corrupt: "

for _code, _size in (("H", 2), ("I", 4), ("Q", 8), ("q", 8), ("d", 8)):
    if array(_code).itemsize != _size:                              # pragma: no cover
        raise ImportError("array type %r is not %d bytes on this platform" % (_code, _size))


def token_hash(token: str) -> int:
    """The hash a token is indexed under: the CRC-32 of its UTF-8 bytes, unsigned.

    A lone surrogate, which is not valid UTF-8, is encoded as it stands and not refused, so
    that every string has a hash.
    """
    return zlib.crc32(token.encode("utf-8", "surrogatepass")) & MAX_HASH


def hashes_of(tokens: Iterable[str]) -> Set[int]:
    """The set of hashes of some tokens."""
    encoded = map(str.encode, tokens, repeat("utf-8"), repeat("surrogatepass"))
    return set(map(zlib.crc32, encoded))


# --------------------------------------------------------------------------- columns
#
# A column is a bytes-like object of fixed-size little-endian fields. Whole columns are
# moved with slices that have a step, and computed on as one big integer.


def _array(code: str, raw) -> array:
    out = array(code)
    out.frombytes(raw)
    if _BIG_ENDIAN:                                                 # pragma: no cover
        out.byteswap()
    return out


def _raw(values: array) -> bytes:
    if _BIG_ENDIAN:                                                 # pragma: no cover
        values = array(values.typecode, values)
        values.byteswap()
    return values.tobytes()


def _repeat(value: int, size: int, times: int) -> int:
    """The big integer of a column that holds `value` in every field."""
    return int.from_bytes(value.to_bytes(size, "little") * times, "little")


def _column(fields, offset: int, size: int) -> bytearray:
    """`size` bytes at `offset` of every 8-byte pair, as a column."""
    out = bytearray(size * (len(fields) >> 3))
    for byte in range(size):
        out[byte::size] = fields[offset + byte::8]
    return out


def _narrow(values: array, width: int) -> bytes:
    """The low `width` bytes of every 8-byte item, as a column."""
    wide = _raw(values)
    out = bytearray(width * len(values))
    for byte in range(width):
        out[byte::width] = wide[byte::8]
    return bytes(out)


def _pairs(keys, ordinals) -> bytearray:
    """Pairs from a column of 4-byte keys and a column of 2-byte ordinals."""
    out = bytearray(_PAIR.pack(0, 0, _PAIR_TOP) * (len(keys) >> 2))
    out[0::8] = ordinals[0::2]
    out[1::8] = ordinals[1::2]
    for byte in range(4):
        out[2 + byte::8] = keys[byte::4]
    return out


def _pack(fields, size: int, width: int, items: int) -> bytes:
    """Pack the low `width` bits of `items` fields of `size` bytes into a bit stream.

    Item i takes bits i * width to (i + 1) * width, where bit p is bit p % 8 of byte p // 8.
    Eight items fill `width` whole bytes, so the items are packed in eight passes: pass j
    lays items j, j + 8, ... `width` bytes apart and shifts them all by j * width bits.
    """
    if not width or not items:
        return b""
    whole, rest = divmod(width, 8)
    step = 8 * size
    out = 0
    for lane in range(min(8, items)):
        lane_items = (items - lane + 7) >> 3
        stop = (lane_items - 1) * width + 1
        spaced = bytearray(lane_items * width)
        start = lane * size
        for byte in range(whole):
            spaced[byte:byte + stop:width] = fields[start + byte::step]
        if rest:
            top = bytes(fields[start + whole::step]).translate(_KEEP[rest])
            spaced[whole:whole + stop:width] = top
        out |= int.from_bytes(spaced, "little") << (lane * width)
    return out.to_bytes((items * width + 7) >> 3, "little")


def _unpack(packed, width: int, items: int, size: int) -> bytearray:
    """The reverse of `_pack`: a column of `items` fields of `size` bytes."""
    out = bytearray(items * size)
    if not width or not items:
        return out
    whole, rest = divmod(width, 8)
    step = 8 * size
    stream = int.from_bytes(packed, "little")
    for lane in range(min(8, items)):
        lane_items = (items - lane + 7) >> 3
        stop = (lane_items - 1) * width + 1
        spaced = (stream >> (lane * width)).to_bytes(max(len(packed), lane_items * width),
                                                     "little")
        start = lane * size
        out_stop = (lane_items - 1) * step + 1
        for byte in range(whole):
            out[start + byte:start + byte + out_stop:step] = spaced[byte:byte + stop:width]
        if rest:
            top = spaced[whole:whole + stop:width].translate(_KEEP[rest])
            out[start + whole:start + whole + out_stop:step] = top
    return out


def _field(data, at: int, index: int, width: int) -> int:
    """Item `index` of a bit stream of `width`-bit items that starts at byte `at`."""
    bit = index * width
    word = int.from_bytes(data[at + (bit >> 3):at + ((bit + width + 7) >> 3)], "little")
    return (word >> (bit & 7)) & ((1 << width) - 1)


def _run_ends(column, size: int) -> bytearray:
    """One byte per field of a sorted column: 1 when the next field holds another value."""
    fields = int.from_bytes(column, "little")
    changed = (fields ^ (fields >> (8 * size))).to_bytes(len(column), "little")
    any_byte = int.from_bytes(changed.translate(_NONZERO), "little")
    shift = 8
    while shift < 8 * size:
        any_byte |= any_byte >> shift
        shift *= 2
    ends = bytearray(any_byte.to_bytes(len(column), "little")[0::size])
    ends[-1] = 1
    return ends


# --------------------------------------------------------------------------- writing a map


class _Runs(dict):
    """`runs[n]` is the unary code of a key that starts n buckets after the key before."""

    def __missing__(self, zeros: int) -> str:
        text = self[zeros] = "0" * zeros + "1"
        return text


def _block_table(keys: array, items: int, low: int,
                 bits: int = 32) -> Optional[Tuple[int, int, int, int, bytes]]:
    """(map bytes, low, shift, entry bytes, table) for one choice of `low`; a key has `bits`
    bits.

    None when a block would hold more keys than a lookup should have to read.
    """
    high = bits - low
    shift = min(high, _BLOCK_SHIFT)
    spread = high - shift
    span = low + shift
    before = [bisect_left(keys, block << span) for block in range((1 << spread) + 1)]
    if low < bits and max(map(sub, before[1:], before)) > _MAX_BLOCK_KEYS:
        return None
    drift = [have - ((block * items) >> spread) for block, have in enumerate(before)]
    lowest, highest = min(drift), max(drift)
    width = 1
    while lowest < -(1 << (8 * width - 1)) or highest >= 1 << (8 * width - 1):
        width += 1
    table = _narrow(array("q", drift), width)
    size = len(table) + ((items + (1 << high) + 7) >> 3) + ((items * low + 7) >> 3)
    return size, low, shift, width, table


def _unary(keys, items: int, low: int, bits: int = 32) -> bytes:
    """The bucket sizes of a sorted column of keys: per bucket a 1 for each key, then a 0."""
    high = bits - low
    buckets = int.from_bytes(keys, "little")
    if low:
        buckets = (buckets >> low) & _repeat((1 << high) - 1, 4, items)
    last = buckets >> (32 * (items - 1))
    # Field i of this is bucket i minus bucket i - 1: the zeros to write before key i.
    steps = buckets - (buckets << 32) + (last << (32 * items))
    runs = _Runs(_RUNS)
    text = "".join(map(runs.__getitem__, _array("I", steps.to_bytes(4 * items, "little"))))
    text += "0" * ((1 << high) - last)
    text += "0" * (-len(text) % 8)
    return int(text, 2).to_bytes(len(text) >> 3, "big")


def _write_map(keys, items: int, bits: int = 32) -> Tuple[int, int, int, bytes]:
    """(low, shift, entry bytes, block table + unary + low bits) of a sorted key column,
    whose keys have `bits` bits."""
    if not items:
        return 0, 0, 0, b""
    sorted_keys = _array("I", keys)
    low = bits - (items - 1).bit_length()       # the buckets: the power of two from `items` up
    plans = [plan for plan in (_block_table(sorted_keys, items, each, bits)
                               for each in sorted({min(bits, low + 1), low}, reverse=True))
             if plan is not None]
    plan = min(plans, key=lambda each: each[0]) if plans \
        else _block_table(sorted_keys, items, bits, bits)
    _, low, shift, width, table = plan
    return low, shift, width, b"".join((table, _unary(keys, items, low, bits),
                                        _pack(keys, 4, low, items)))


def _map_bytes(items: int, low: int, shift: int, width: int,
               bits: int = 32) -> Tuple[int, int, int]:
    """The bytes of the block table, the unary code and the low bits of a map."""
    if not items:
        return 0, 0, 0
    high = bits - low
    return (((1 << (high - shift)) + 1) * width, (items + (1 << high) + 7) >> 3,
            (items * low + 7) >> 3)


# --------------------------------------------------------------------------- writing the sets


def _set_shape(chunks: int) -> Tuple[int, int, int]:
    """(bits of a member, members a bitmap takes, bytes of a set size) for a chunk count."""
    bits = max(1, (chunks - 1).bit_length())
    bitmap = -(-chunks // bits)
    return bits, bitmap, 1 if bitmap <= 255 else 2


def _set_bytes(keys: int, chunks: int, members: int) -> Tuple[int, int, int]:
    """The bytes of the set sizes, the member counts and the members of `keys` listed sets."""
    bits, _, size_bytes = _set_shape(chunks)
    count_bytes = max(1, (members.bit_length() + 7) >> 3)
    return (keys * size_bytes, ((keys + _GROUP - 1) >> _GROUP_SHIFT) * count_bytes,
            (members * bits + 7) >> 3)


class _Bitmaps(dict):
    """`bitmaps[ordinals]` is the chunk bitmap of a set given as one byte per ordinal."""

    def __missing__(self, ordinals: bytes) -> int:
        bitmap = self[ordinals] = sum(map((1).__lshift__, ordinals))
        return bitmap


def _write_sets(sets: List[bytes], chunks: int, ordinal_bytes: int) -> Tuple[int, int, bytes]:
    """(flags, members, value bytes) for the sets of the shared keys, in key order.

    A set comes as its ordinals in rising order, `ordinal_bytes` each.
    """
    bits, bitmap, size_bytes = _set_shape(chunks)
    as_bitmap = bitmap * ordinal_bytes          # a list this long is written as a bitmap
    every = chunks * ordinal_bytes
    lengths = list(map(len, sets))
    size_of = {length: min(length // ordinal_bytes, bitmap) for length in set(lengths)}
    size_of[every] = 0
    sizes = list(map(size_of.__getitem__, lengths))
    members = sum(sizes)
    if chunks <= 64 and (len(sets) * chunks + 7) >> 3 <= sum(_set_bytes(len(sets), chunks,
                                                                        members)):
        bitmaps = _Bitmaps()
        fields = _raw(array("Q", map(bitmaps.__getitem__, sets)))
        return _INLINE, 0, _pack(fields, 8, chunks, len(sets))

    records = sets
    if max(lengths) >= as_bitmap:
        records = list(sets)
        cut: Dict[bytes, bytes] = {}
        for at, length in enumerate(lengths):
            if length >= as_bitmap:
                ordinals = sets[at]
                if length == every:
                    records[at] = b""
                elif ordinals in cut:
                    records[at] = cut[ordinals]
                else:
                    image = bytearray((bitmap * bits + 7) >> 3)
                    for ordinal in ordinals if ordinal_bytes == 1 else _array("H", ordinals):
                        image[ordinal >> 3] |= 1 << (ordinal & 7)
                    records[at] = cut[ordinals] = bytes(_unpack(image, bits, bitmap,
                                                                ordinal_bytes))
    before = [0] + list(accumulate(sizes))[_GROUP - 1::_GROUP]
    del before[(len(sets) + _GROUP - 1) >> _GROUP_SHIFT:]
    count_bytes = max(1, (members.bit_length() + 7) >> 3)
    return 0, members, b"".join((
        bytes(sizes) if size_bytes == 1 else _raw(array("H", sizes)),
        _narrow(array("Q", before), count_bytes),
        _pack(b"".join(records), ordinal_bytes, bits, members),
    ))


# --------------------------------------------------------------------------- writing an index


def _sorted(runs: List[bytes], distinct: bool) -> array:
    """The pairs of all runs as one sorted array of doubles, each pair once; empties `runs`."""
    column = array("d")
    while runs:
        column.frombytes(runs.pop())
    if _BIG_ENDIAN:                                                 # pragma: no cover
        column.byteswap()
    pairs = column.tolist()
    del column
    pairs.sort()
    column = array("d", pairs)
    del pairs
    if column and not distinct:
        last = _run_ends(_raw(column), 8)
        if 0 in last:
            column = array("d", compress(column, last))
    return column


def _slice_bits(pairs: int) -> int:
    """How many of the first bits of a key say which slice it is in, for an index of so many
    pairs: 0 for one that is not cut."""
    most = SLICE_PAIRS
    if most <= 0 or pairs <= 4 * most:
        return 0
    return min(_MAX_SLICE_BITS, ((pairs - 1) // most).bit_length())


def _short(keys, items: int, cut: int):
    """A column of keys without their first `cut` bits."""
    if not cut or not items:
        return keys
    kept = int.from_bytes(keys, "little") & _repeat((1 << (32 - cut)) - 1, 4, items)
    return kept.to_bytes(4 * items, "little")


def _assemble(chunks: int, runs: List[bytes], distinct: bool = True) -> bytes:
    """The index of some (key, chunk) pairs, given in any order.

    `distinct` says that no pair is given twice. `runs` is emptied, so that the pairs are
    not held twice while they are sorted.
    """
    column = _sorted(runs, distinct)
    cut = _slice_bits(len(column))
    if not cut:
        return _file(chunks, column)
    # The pairs are sorted by key: a slice is the pairs up to the first one of the next.
    width = 32 - cut
    stops = [bisect_left(column, struct.unpack("<d", _PAIR.pack(0, number << width,
                                                                _PAIR_TOP))[0])
             for number in range(1, 1 << cut)]
    stops.append(len(column))
    parts = [_HEAD.pack(_SLICED_MAGIC, _SLICED_VERSION, cut, 0)]
    entries = []
    keys = start = 0
    for stop in stops:
        part = _file(chunks, column[start:stop], cut) if stop > start else b""
        if part:
            keys += sum(_HEADER.unpack_from(part)[4:6])
        parts.append(part)
        entries.append(_ENTRY.pack(len(part), zlib.crc32(part)))
        start = stop
    del column
    directory = b"".join(entries)
    tail = _TAIL.pack(keys, zlib.crc32(directory), chunks, cut, _SLICED_VERSION, _SLICED_MAGIC)
    parts.extend((directory, tail, zlib.crc32(tail).to_bytes(4, "little")))
    return b"".join(parts)


def _file(chunks: int, column: array, cut: int = 0) -> bytes:
    """One file of sorted pairs: a whole index, or with `cut` the slice of the pairs whose
    keys start with the same `cut` bits, which are left out."""
    bits = 32 - cut
    single = _raw(column)
    shared = ends = b""
    if column:
        last = _run_ends(_column(single, 2, 4), 4)
        before = int.from_bytes(b"\x01" + last[:-1], "little")
        alone = (int.from_bytes(last, "little") & before).to_bytes(len(column), "little")
        if 0 in alone:
            together = alone.translate(_FLIP)
            single = _raw(array("d", compress(column, alone)))
            shared = _raw(array("d", compress(column, together)))
            ends = bytes(compress(last, together))
        del last, before, alone
    del column

    # Single-chunk keys: the key and its ordinal.
    singles = len(single) >> 3
    keys = _short(_column(single, 2, 4), singles, cut)
    low1, shift1, width1, map1 = _write_map(keys, singles, bits)
    ordinals = _pack(_column(single, 0, 2), 2, (chunks - 1).bit_length(), singles)
    del single, keys

    # Shared keys: the pairs of a key lie together with rising ordinals, and the ordinal
    # bytes of a key, cut out at the key's last pair, are its set.
    flags = members = shared_keys = 0
    keys = values = b""
    if shared:
        ordinal_bytes = 1 if chunks <= 256 else 2
        every = bytes(_column(shared, 0, ordinal_bytes))
        stops = list(compress(range(ordinal_bytes, len(every) + 1, ordinal_bytes), ends))
        sets = list(map(every.__getitem__, map(slice, chain((0,), stops), stops)))
        shared_keys = len(sets)
        keys = _short(_raw(array("I", compress(_array("I", _column(shared, 2, 4)), ends))),
                      shared_keys, cut)
        flags, members, values = _write_sets(sets, chunks, ordinal_bytes)
    del shared
    low2, shift2, width2, map2 = _write_map(keys, shared_keys, bits)

    if singles > MAX_HASH or shared_keys > MAX_HASH:
        raise ValueError("a token index holds at most %d keys of each kind" % MAX_HASH)
    body = b"".join((map1, ordinals, map2, values))
    head = _HEADER.pack(_MAGIC, _VERSION, flags, chunks, singles, shared_keys, low1, shift1,
                        width1, low2, shift2, width2, cut, members, zlib.crc32(body))
    return b"".join((head, zlib.crc32(head).to_bytes(4, "little"), body))


def _chunk_limit(chunks: int) -> None:
    if chunks > MAX_CHUNKS:
        raise ValueError("a segment holds at most %d chunks, not %d" % (MAX_CHUNKS, chunks))


def build(chunks: Sequence[Iterable[int]]) -> bytes:
    """The index of a segment; `chunks[i]` holds the hashes present in chunk i.

    The same sets give the same bytes, whatever order they are iterated in.
    """
    if not isinstance(chunks, (list, tuple)):
        chunks = list(chunks)
    _chunk_limit(len(chunks))
    runs = []
    for ordinal, hashes in enumerate(chunks):
        try:
            keys = array("I", hashes if isinstance(hashes, (set, frozenset)) else set(hashes))
        except (OverflowError, TypeError):
            raise ValueError("chunk %d: a token hash is an int from 0 to %d"
                             % (ordinal, MAX_HASH)) from None
        if keys:
            raw = _raw(keys)
            pairs = bytearray(_PAIR.pack(ordinal, 0, _PAIR_TOP) * len(keys))
            for byte in range(4):
                pairs[2 + byte::8] = raw[byte::4]
            runs.append(pairs)
    return _assemble(len(chunks), runs)


def merge(indexes: Sequence[bytes]) -> bytes:
    """The index of the segment made of the inputs' chunks, one input after the other.

    The chunks of each input are numbered after those of the inputs before it. The result is
    byte for byte what `build` gives for all the chunk sets in that order.
    """
    opened = [open_index(data) for data in indexes]
    _chunk_limit(sum(index.chunk_count for index in opened))
    runs: List[bytes] = []
    first = 0
    for index in opened:
        index.verify()
        runs.extend(index._runs(list(range(first, first + index.chunk_count))))
        first += index.chunk_count
    return _assemble(first, runs)


def remap(data, mapping: Sequence[int], chunk_count: int) -> bytes:
    """The index after the chunks were renumbered, united or dropped.

    `mapping[i]` is the new ordinal of chunk i, or -1 when the chunk is dropped. Chunks that
    get the same ordinal are united; an ordinal no chunk gets is an empty chunk; a key left
    in no chunk disappears. The result is byte for byte what `build` gives for the new sets.
    """
    index = open_index(data)
    if not isinstance(chunk_count, int) or chunk_count < 0:
        raise ValueError("the chunk count is an int from 0 to %d, not %r"
                         % (MAX_CHUNKS, chunk_count))
    _chunk_limit(chunk_count)
    if len(mapping) != index.chunk_count:
        raise ValueError("the mapping has %d entries and the index has %d chunks"
                         % (len(mapping), index.chunk_count))
    new = []
    for old, ordinal in enumerate(mapping):
        if not isinstance(ordinal, int) or not -1 <= ordinal < chunk_count:
            raise ValueError("chunk %d is mapped to %r: give -1 or an ordinal below %d"
                             % (old, ordinal, chunk_count))
        new.append(_DROPPED if ordinal < 0 else int(ordinal))
    index.verify()
    kept = [ordinal for ordinal in new if ordinal != _DROPPED]
    # United chunks give a key they both hold the same pair twice.
    return _assemble(chunk_count, index._runs(new), distinct=len(set(kept)) == len(kept))


# --------------------------------------------------------------------------- reading


def _find(data, where: Tuple[int, ...], key: int) -> int:
    """The position of `key` among the sorted keys of a map, or -1."""
    items, low, shift, width, spread, table, unary, lows, low_mask, block_mask, high = where
    bucket = key >> low
    if not high:
        first, size = 0, items
    else:
        block = bucket >> shift
        at = table + block * width
        first = (int.from_bytes(data[at:at + width], "little", signed=True)
                 + ((block * items) >> spread))
        end = (int.from_bytes(data[at + width:at + 2 * width], "little", signed=True)
               + (((block + 1) * items) >> spread))
        if first == end:
            return -1
        if not 0 <= first < end <= items or end - first > _MAX_BLOCK_KEYS:
            raise ValueError(_CORRUPT + "the block table is out of order")
        # The unary code of the block starts after one 1 per earlier key and one 0 per
        # earlier bucket. Cutting it at its zeros gives the sizes of its buckets; the cuts
        # are counted from whichever end of the block is nearer to the bucket.
        start = first + (block << shift)
        length = end - first + block_mask + 1
        skip = 3 + (start & 7)
        code = data[unary + (start >> 3):unary + ((start + length + 7) >> 3)]
        text = bin(int.from_bytes(b"\x01" + code, "big"))[skip:skip + length]
        nth = bucket & block_mask
        if nth <= block_mask >> 1:
            sizes = text.split("0", nth + 1)
            if len(sizes) < nth + 2:
                raise ValueError(_CORRUPT + "a block has too few buckets")
            size = len(sizes[nth])
            first += length - len(sizes[nth + 1]) - nth - 1 - size
        else:
            sizes = text.rsplit("0", block_mask - nth + 2)
            if len(sizes) < block_mask - nth + 3:
                raise ValueError(_CORRUPT + "a block has too few buckets")
            size = len(sizes[1])
            first += len(sizes[0]) - nth + 1
        if not size:
            return -1
        if first + size > end:
            raise ValueError(_CORRUPT + "a bucket runs past its block")
    if not low:
        return first
    want = key & low_mask
    if size <= _SCAN:
        bit = first * low
        word = int.from_bytes(data[lows + (bit >> 3):lows + ((bit + size * low + 7) >> 3)],
                              "little") >> (bit & 7)
        for position in range(first, first + size):
            have = word & low_mask
            if have >= want:
                return position if have == want else -1
            word >>= low
        return -1
    stop = first + size
    while first < stop:
        middle = (first + stop) >> 1
        bit = middle * low
        have = (int.from_bytes(data[lows + (bit >> 3):lows + ((bit + low + 7) >> 3)], "little")
                >> (bit & 7)) & low_mask
        if have == want:
            return middle
        if have < want:
            first = middle + 1
        else:
            stop = middle
    return -1


def _ordinals_of(bitmap: int) -> List[int]:
    return [bit for bit, char in enumerate(bin(bitmap)[:1:-1]) if char == "1"]


class _Members(dict):
    """`members[bitmap]` is the ordinals of a bitmap as 2-byte fields; `sizes` counts them."""

    def __init__(self) -> None:
        super().__init__()
        self.sizes: Dict[int, int] = {}

    def __missing__(self, bitmap: int) -> bytes:
        ordinals = _ordinals_of(bitmap)
        self.sizes[bitmap] = len(ordinals)
        fields = self[bitmap] = _raw(array("H", ordinals))
        return fields


class TokenIndex:
    """Read an index made by `build`, `merge` or `remap` without decoding it.

    `data` is bytes, a bytearray or a memoryview, which may be over a memory-mapped file;
    it is not copied. Opening reads the 40-byte header and checks it and the length.

    This reads one file: an index that is not cut into slices, or with `cut` and `prefix`
    one slice, of the keys that start with the `cut` bits `prefix`. `open_index` reads an
    index of either kind.
    """

    def __init__(self, data, cut: int = 0, prefix: int = 0) -> None:
        if not 0 <= cut <= _MAX_SLICE_BITS or not 0 <= prefix < 1 << cut:
            raise ValueError("a slice is named by up to %d bits, not %r of %r"
                             % (_MAX_SLICE_BITS, prefix, cut))
        if not isinstance(data, bytes):
            data = memoryview(data)
            if data.format != "B" or data.ndim != 1:
                data = data.cast("B")
        if len(data) < _HEADER_BYTES:
            raise ValueError("token index is truncated: %d bytes, and the header alone is %d"
                             % (len(data), _HEADER_BYTES))
        head = bytes(data[:_HEADER_BYTES])
        (magic, version, flags, chunks, singles, shared, low1, shift1, width1, low2, shift2,
         width2, left_out, members, body_crc) = _HEADER.unpack_from(head)
        bits = 32 - cut
        if magic != _MAGIC:
            raise ValueError("not a token index: it does not start with %r" % _MAGIC)
        if version != _VERSION:
            raise ValueError("token index version %d is not supported (this code reads %d)"
                             % (version, _VERSION))
        if zlib.crc32(head[:-4]) != int.from_bytes(head[-4:], "little"):
            raise ValueError(_CORRUPT + "the header does not match its checksum")
        inline = bool(flags & _INLINE)
        problems = (
            flags & ~_INLINE or left_out != cut
            or _bad_map(singles, low1, shift1, width1, bits)
            or _bad_map(shared, low2, shift2, width2, bits)
            or (singles and not chunks) or (shared and chunks < 2)
            or (inline and (not shared or chunks > 64 or members))
            or (members and not shared)
        )
        if problems:
            raise ValueError(_CORRUPT + "the header fields do not fit together")

        self._data = data
        self._key_bits = bits
        self._key_mask = (1 << bits) - 1
        self._prefix = prefix
        self.chunk_count = chunks
        self.key_count = singles + shared
        self._singles = singles
        self._shared_keys = shared
        self._body_crc = body_crc
        self._inline = inline
        self._members = members
        self._ordinal_bits = (chunks - 1).bit_length() if chunks else 0
        self._member_bits, self._bitmap_members, self._size_bytes = _set_shape(chunks)
        self._count_bytes = max(1, (members.bit_length() + 7) >> 3)

        at = _HEADER_BYTES
        sizes1 = _map_bytes(singles, low1, shift1, width1, bits)
        self._single = _where(singles, low1, shift1, width1, at, sizes1, bits)
        self._ordinals_at = at + sum(sizes1)
        ordinal_bytes = (singles * self._ordinal_bits + 7) >> 3
        at = self._ordinals_at + ordinal_bytes
        sizes2 = _map_bytes(shared, low2, shift2, width2, bits)
        self._shared = _where(shared, low2, shift2, width2, at, sizes2, bits)
        self._values_at = at + sum(sizes2)
        if inline:
            sets = ((shared * chunks + 7) >> 3, 0, 0, 0)
        elif shared:
            sets = (0,) + _set_bytes(shared, chunks, members)
        else:
            sets = (0, 0, 0, 0)
        self._counts_at = self._values_at + sets[1]
        self._members_at = self._counts_at + sets[2]
        self._sizes = (sizes1, ordinal_bytes, sizes2, sets)
        end = self._values_at + sum(sets)
        if end != len(data):
            raise ValueError("token index is %s: the header says %d bytes and there are %d"
                             % ("truncated" if len(data) < end else "too long", end, len(data)))

    def lookup(self, token_hash: int) -> int:
        """The chunks that hold a hash, as a bitmap: bit i is set for chunk i. 0 when none."""
        if not isinstance(token_hash, int) or not 0 <= token_hash <= MAX_HASH:
            raise ValueError("a token hash is an int from 0 to %d, not %r"
                             % (MAX_HASH, token_hash))
        if token_hash >> self._key_bits != self._prefix:
            return 0
        token_hash &= self._key_mask
        data = self._data
        where = self._single
        if where is not None:
            at = _find(data, where, token_hash)
            if at >= 0:
                bits = self._ordinal_bits
                ordinal = _field(data, self._ordinals_at, at, bits) if bits else 0
                if ordinal >= self.chunk_count:
                    raise ValueError(_CORRUPT + "a key names a chunk the index does not have")
                return 1 << ordinal
        where = self._shared
        if where is not None:
            at = _find(data, where, token_hash)
            if at >= 0:
                if self._inline:
                    return _field(data, self._values_at, at, self.chunk_count)
                return self._set(at)
        return 0

    def stats(self) -> Dict[str, int]:
        """Counts and where the bytes go; computed from the header alone."""
        (table1, unary1, lows1), ordinals, (table2, unary2, lows2), sets = self._sizes
        return {
            "bytes": len(self._data),
            "chunks": self.chunk_count,
            "keys": self.key_count,
            "single_chunk_keys": self._singles,
            "shared_keys": self._shared_keys,
            "set_members": self._members,
            "header_bytes": _HEADER_BYTES,
            "single_bytes": table1 + unary1 + lows1 + ordinals,
            "single_block_table_bytes": table1,
            "single_bucket_bytes": unary1,
            "single_low_bytes": lows1,
            "single_ordinal_bytes": ordinals,
            "shared_bytes": table2 + unary2 + lows2 + sum(sets),
            "shared_block_table_bytes": table2,
            "shared_bucket_bytes": unary2,
            "shared_low_bytes": lows2,
            "shared_bitmap_bytes": sets[0],
            "shared_set_size_bytes": sets[1],
            "shared_member_count_bytes": sets[2],
            "shared_member_bytes": sets[3],
        }

    def verify(self) -> None:
        """Read the whole index and raise ValueError when it does not match its checksum."""
        if zlib.crc32(self._data[_HEADER_BYTES:]) != self._body_crc:
            raise ValueError(_CORRUPT + "the body does not match its checksum")

    def _set(self, position: int) -> int:
        """The chunk bitmap of the shared key at `position`, from the listed sets."""
        data = self._data
        size_bytes = self._size_bytes
        group = position >> _GROUP_SHIFT
        at = self._values_at + position * size_bytes
        earlier = data[self._values_at + (group << _GROUP_SHIFT) * size_bytes:at]
        if size_bytes == 1:
            size = data[at]
            skipped = sum(earlier)
        else:
            size = int.from_bytes(data[at:at + 2], "little")
            skipped = sum(earlier[0::2]) + (sum(earlier[1::2]) << 8)
        if not size:
            return (1 << self.chunk_count) - 1
        at = self._counts_at + group * self._count_bytes
        first = int.from_bytes(data[at:at + self._count_bytes], "little") + skipped
        if size == 1 or size > self._bitmap_members or first + size > self._members:
            raise ValueError(_CORRUPT + "a set has a size it cannot have")
        bits = self._member_bits
        bit = first * bits
        at = self._members_at
        word = int.from_bytes(data[at + (bit >> 3):at + ((bit + size * bits + 7) >> 3)],
                              "little") >> (bit & 7)
        if size == self._bitmap_members:
            bitmap = word & ((1 << (size * bits)) - 1)
        else:
            bitmap = 0
            mask = (1 << bits) - 1
            for _ in range(size):
                bitmap |= 1 << (word & mask)
                word >>= bits
        if bitmap >> self.chunk_count:
            raise ValueError(_CORRUPT + "a set names a chunk the index does not have")
        return bitmap

    # ----------------------------------------------------------------------- decoding

    def _keys(self, where: Tuple[int, ...]) -> bytes:
        """All keys of a map, as a sorted column of 4-byte fields."""
        items, low = where[0], where[1]
        unary, lows = where[6], where[7]
        data = self._data
        high = where[10]
        code = b"\x01" + data[unary:unary + ((items + (1 << high) + 7) >> 3)]
        ones = bin(int.from_bytes(code, "big")).encode("ascii")[3:].translate(_BITS)
        # A key's bucket is the number of zeros before its 1: its position minus its rank.
        buckets = array("I", map(sub, compress(count(), ones), count()))
        if len(buckets) != items or buckets[-1] >> high:
            raise ValueError(_CORRUPT + "the bucket sizes do not add up to the key count")
        column = int.from_bytes(_raw(buckets), "little") << low
        column |= int.from_bytes(_unpack(data[lows:lows + ((items * low + 7) >> 3)], low, items,
                                         4), "little")
        if self._prefix:
            column |= _repeat(self._prefix << self._key_bits, 4, items)
        return column.to_bytes(4 * items, "little")

    def _sets(self) -> Tuple[List[int], array]:
        """Per shared key the size of its set, and the ordinals of all sets end to end."""
        data = self._data
        items = self._shared_keys
        chunks = self.chunk_count
        if self._inline:
            packed = data[self._values_at:self._values_at + ((items * chunks + 7) >> 3)]
            bitmaps = _array("Q", _unpack(packed, chunks, items, 8))
            members = _Members()
            ordinals = b"".join(map(members.__getitem__, bitmaps))
            return list(map(members.sizes.__getitem__, bitmaps)), _array("H", ordinals)
        bits, bitmap, size_bytes = self._member_bits, self._bitmap_members, self._size_bytes
        codes = data[self._values_at:self._values_at + items * size_bytes]
        sizes = list(codes) if size_bytes == 1 else _array("H", codes).tolist()
        if sum(sizes) != self._members or 1 in sizes or max(sizes) > bitmap:
            raise ValueError(_CORRUPT + "the set sizes do not add up to the member count")
        packed = data[self._members_at:self._members_at + ((self._members * bits + 7) >> 3)]
        listed = _array("H", _unpack(packed, bits, self._members, 2))
        if 0 not in sizes and bitmap not in sizes:
            return sizes, listed
        # Some sets are bitmaps or stand for every chunk: put their ordinals in their place.
        ordinals = array("H")
        every = array("H", range(chunks))
        done = at = 0
        for position, size in enumerate(sizes):
            if not size:
                ordinals.extend(listed[done:at])
                ordinals.extend(every)
                done = at
                sizes[position] = chunks
            elif size == bitmap:
                ordinals.extend(listed[done:at])
                image = int.from_bytes(_pack(_raw(listed[at:at + size]), 2, bits, size), "little")
                found = _ordinals_of(image)
                ordinals.extend(array("H", found))
                done = at + size
                sizes[position] = len(found)
            at += size
        ordinals.extend(listed[done:])
        return sizes, ordinals

    def _runs(self, new: List[int]) -> List[bytes]:
        """Every (key, chunk) pair of the index, with ordinal i replaced by `new[i]`.

        Pairs of a chunk whose new ordinal is `_DROPPED` are left out.
        """
        maps = []
        if self._single is not None:
            bits = self._ordinal_bits
            packed = self._data[self._ordinals_at:
                                self._ordinals_at + ((self._singles * bits + 7) >> 3)]
            maps.append((self._keys(self._single),
                         _array("H", _unpack(packed, bits, self._singles, 2))))
        if self._shared is not None:
            sizes, ordinals = self._sets()
            keys = _array("I", self._keys(self._shared))
            maps.append((_raw(array("I", chain.from_iterable(map(repeat, keys, sizes)))),
                         ordinals))
        dropping = _DROPPED in new
        moved_up = bool(new) and not dropping and new == list(range(new[0], new[0] + len(new)))
        runs: List[bytes] = []
        for keys, olds in maps:
            if olds and max(olds) >= self.chunk_count:
                raise ValueError(_CORRUPT + "a key names a chunk the index does not have")
            if moved_up:
                ordinals = int.from_bytes(_raw(olds), "little") + _repeat(new[0], 2, len(olds))
                runs.append(_pairs(keys, ordinals.to_bytes(2 * len(olds), "little")))
                continue
            moved = array("H", map(new.__getitem__, olds))
            if dropping:
                kept = bytes(map(_DROPPED.__ne__, moved))
                keys = _raw(array("I", compress(_array("I", keys), kept)))
                moved = array("H", compress(moved, kept))
            runs.append(_pairs(keys, _raw(moved)))
        return runs


def _bad_map(items: int, low: int, shift: int, width: int, bits: int = 32) -> bool:
    if not items:
        return bool(low or shift or width)
    return bool(low > bits or shift > bits - low or not 1 <= width <= 5
                or (items - 1) >> bits)


def _where(items: int, low: int, shift: int, width: int, at: int,
           sizes: Tuple[int, int, int], bits: int = 32) -> Optional[Tuple[int, ...]]:
    """What `_find` needs to know about a map that starts at byte `at`."""
    if not items:
        return None
    unary = at + sizes[0]
    return (items, low, shift, width, bits - low - shift, at, unary, unary + sizes[1],
            (1 << low) - 1, (1 << shift) - 1, bits - low)


# --------------------------------------------------------------------------- reading slices


class _Recent(object):
    """The slices read last, of every index of the process that is read in parts, up to a
    number of bytes: what keeps a search that asks a slice again from reading it again."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._lock = threading.Lock()
        self._held: "OrderedDict[Tuple[int, int], Tuple[TokenIndex, int]]" = OrderedDict()
        self._bytes = 0

    def get(self, key: Tuple[int, int]) -> Optional["TokenIndex"]:
        with self._lock:
            found = self._held.get(key)
            if found is None:
                return None
            self._held.move_to_end(key)
            return found[0]

    def put(self, key: Tuple[int, int], part: "TokenIndex", size: int) -> None:
        with self._lock:
            old = self._held.pop(key, None)
            if old is not None:
                self._bytes -= old[1]
            self._held[key] = (part, size)
            self._bytes += size
            while self._bytes > self._limit and len(self._held) > 1:
                _, (_, gone) = self._held.popitem(last=False)
                self._bytes -= gone


_RECENT = _Recent(_RECENT_BYTES)
_SERIAL = count(1)


def _sliced_tail(tail: bytes) -> Tuple[int, int, int, int]:
    """(keys, CRC-32 of the directory, chunks, slice bits) from the last bytes of an index."""
    keys, directory_crc, chunks, cut, version, magic = _TAIL.unpack_from(tail)
    if magic != _SLICED_MAGIC:
        raise ValueError("not a token index that is cut into slices: it does not end with %r"
                         % _SLICED_MAGIC)
    if version != _SLICED_VERSION:
        raise ValueError("token index version %d is not supported (this code reads %d)"
                         % (version, _SLICED_VERSION))
    if zlib.crc32(tail[:_TAIL.size]) != int.from_bytes(tail[_TAIL.size:], "little"):
        raise ValueError(_CORRUPT + "its last bytes do not match their checksum")
    if not 1 <= cut <= _MAX_SLICE_BITS:
        raise ValueError(_CORRUPT + "it cannot be cut into 2**%d slices" % cut)
    return keys, directory_crc, chunks, cut


class SlicedIndex(object):
    """Read an index that is cut into slices, all of it or in parts.

    `SlicedIndex(data)` reads one that is all at hand: bytes, a bytearray or a memoryview,
    which may be over a memory-mapped file; it is not copied. `open_parts(end, size, fetch)`
    reads one of `size` bytes of which only the last `end_bytes` are at hand.

    Opening checks the directory. A slice is checked against the directory when it is first
    read, so a lookup never answers from a slice that is not the one that was written.
    """

    def __init__(self, data: Any = None, end: Any = None, size: int = 0,
                 fetch: Optional[Callable[[int, int, int, bool], Any]] = None) -> None:
        if data is not None:
            data = memoryview(data)
            if data.format != "B" or data.ndim != 1:
                data = data.cast("B")
            size = len(data)
            if size < _HEAD.size + _TAIL_BYTES:
                raise ValueError("token index is truncated: %d bytes, and the first and the "
                                 "last bytes alone are %d" % (size, _HEAD.size + _TAIL_BYTES))
            tail = bytes(data[size - _TAIL_BYTES:])
        else:
            if fetch is None:
                raise ValueError("an index that is read in parts needs a way to fetch them")
            end = bytes(end)
            if len(end) < _TAIL_BYTES:
                raise ValueError("token index is truncated: the %d bytes of its end are fewer "
                                 "than %d" % (len(end), _TAIL_BYTES))
            tail = end[len(end) - _TAIL_BYTES:]
        keys, directory_crc, chunks, cut = _sliced_tail(tail)
        listed = _ENTRY.size << cut
        least = _HEAD.size + listed + _TAIL_BYTES
        if size < least:
            raise ValueError("token index is truncated: %d bytes, and the directory of %d "
                             "slices alone ends at %d" % (size, 1 << cut, least))
        if data is not None:
            if bytes(data[:_HEAD.size]) != _HEAD.pack(_SLICED_MAGIC, _SLICED_VERSION, cut, 0):
                raise ValueError(_CORRUPT + "its first bytes and its last do not fit together")
            directory = bytes(data[size - _TAIL_BYTES - listed:size - _TAIL_BYTES])
        else:
            if len(end) != listed + _TAIL_BYTES:
                raise ValueError("the end of a token index of %d slices is %d bytes, not %d"
                                 % (1 << cut, listed + _TAIL_BYTES, len(end)))
            directory = end[:listed]
        if zlib.crc32(directory) != directory_crc:
            raise ValueError(_CORRUPT + "the directory does not match its checksum")
        fields = _array("I", directory)
        self._lengths = fields[0::2]
        self._crcs = fields[1::2]
        self._offsets = list(accumulate(self._lengths, initial=_HEAD.size))
        if self._offsets[-1] + listed + _TAIL_BYTES != size:
            raise ValueError("token index is %s: the directory says %d bytes and there are %d"
                             % ("truncated" if size < self._offsets[-1] + listed + _TAIL_BYTES
                                else "too long", self._offsets[-1] + listed + _TAIL_BYTES,
                                size))
        self._data = data
        self._fetch = fetch
        self._size = size
        self._width = 32 - cut
        self._serial = next(_SERIAL)
        self._open: Dict[int, TokenIndex] = {}
        self.slice_bits = cut
        self.slice_count = 1 << cut
        self.chunk_count = chunks
        self.key_count = keys

    def _slice(self, number: int) -> "TokenIndex":
        """Slice `number`, checked against the directory. Not for a slice without keys."""
        offset, length, crc = self._offsets[number], self._lengths[number], self._crcs[number]
        if self._data is not None:
            part = self._data[offset:offset + length]
            good = zlib.crc32(part) == crc
        else:
            part = self._fetch(number, offset, length, False)   # type: ignore[misc]
            good = len(part) == length and zlib.crc32(part) == crc
            if not good:
                # The copy that was kept of it may be the damaged one: read it again.
                part = self._fetch(number, offset, length, True)   # type: ignore[misc]
                good = len(part) == length and zlib.crc32(part) == crc
        if not good:
            raise ValueError(_CORRUPT + "slice %d does not match its checksum" % number)
        opened = TokenIndex(part, self.slice_bits, number)
        if opened.chunk_count != self.chunk_count:
            raise ValueError(_CORRUPT + "slice %d is of an index with another chunk count"
                             % number)
        return opened

    def lookup(self, token_hash: int) -> int:
        """The chunks that hold a hash, as a bitmap: bit i is set for chunk i. 0 when none."""
        if not isinstance(token_hash, int) or not 0 <= token_hash <= MAX_HASH:
            raise ValueError("a token hash is an int from 0 to %d, not %r"
                             % (MAX_HASH, token_hash))
        number = token_hash >> self._width
        if not self._lengths[number]:
            return 0
        if self._data is not None:
            # Views into the data: kept with the index and let go with it.
            part = self._open.get(number)
            if part is None:
                part = self._slice(number)
                while len(self._open) >= _OPEN_SLICES:
                    self._open.pop(next(iter(self._open)), None)
                self._open[number] = part
        else:
            key = (self._serial, number)
            part = _RECENT.get(key)
            if part is None:
                part = self._slice(number)
                _RECENT.put(key, part, self._lengths[number])
        return part.lookup(token_hash)

    def slices(self, hashes: Iterable[int]) -> List[Tuple[int, int, int]]:
        """The slices `lookup` reads for these hashes, as `(number, offset, length)` in the
        order they lie in the index, each once; a slice without keys is not read."""
        numbers = sorted(set(each >> self._width for each in hashes
                             if isinstance(each, int) and 0 <= each <= MAX_HASH))
        return [(number, self._offsets[number], self._lengths[number]) for number in numbers
                if self._lengths[number]]

    def unread(self, hashes: Iterable[int]) -> List[Tuple[int, int, int]]:
        """Of `slices(hashes)`, the ones `lookup` would ask `fetch` for: an index that is
        read in parts keeps the slices it read last in memory, and one that has all its
        data asks for none."""
        if self._data is not None:
            return []
        return [each for each in self.slices(hashes)
                if _RECENT.get((self._serial, each[0])) is None]

    def stats(self) -> Dict[str, int]:
        """Counts and where the bytes go. For an index that is read in parts only what the
        directory says: reading the rest would fetch every slice."""
        full = [length for length in self._lengths if length]
        out = {"bytes": self._size, "chunks": self.chunk_count, "keys": self.key_count,
               "slices": self.slice_count, "slices_with_keys": len(full),
               "largest_slice_bytes": max(full) if full else 0}
        if self._data is None:
            return out
        fixed = _HEAD.size + (_ENTRY.size << self.slice_bits) + _TAIL_BYTES
        total: Dict[str, int] = {"header_bytes": fixed}
        for number in range(self.slice_count):
            if self._lengths[number]:
                for name, value in self._slice(number).stats().items():
                    if name not in ("bytes", "chunks", "keys"):
                        total[name] = total.get(name, 0) + value
        out.update(total)
        return out

    def verify(self) -> None:
        """Read the whole index and raise ValueError when it is not what was written."""
        keys = 0
        for number in range(self.slice_count):
            if self._lengths[number]:
                part = self._slice(number)
                part.verify()
                keys += part.key_count
        if keys != self.key_count:
            raise ValueError(_CORRUPT + "the slices hold %d keys and the index says %d"
                             % (keys, self.key_count))

    def _runs(self, new: List[int]) -> List[bytes]:
        """Every (key, chunk) pair of the index, as `TokenIndex._runs` gives them."""
        runs: List[bytes] = []
        for number in range(self.slice_count):
            if self._lengths[number]:
                runs.extend(self._slice(number)._runs(new))
        return runs


def open_index(data: Any) -> Any:
    """The reader of an index made by `build`, `merge` or `remap` that is all at hand: a
    `TokenIndex`, or a `SlicedIndex` for one that is cut into slices."""
    if bytes(data[:len(_SLICED_MAGIC)]) == _SLICED_MAGIC:
        return SlicedIndex(data)
    return TokenIndex(data)


def end_bytes(data: Any) -> int:
    """How many bytes at the end of an index say where its slices are: what `open_parts`
    takes. 0 for an index that is not cut into slices, which is read whole."""
    if len(data) < _HEAD.size + _TAIL_BYTES or bytes(data[:len(_SLICED_MAGIC)]) != _SLICED_MAGIC:
        return 0
    cut = _sliced_tail(bytes(data[len(data) - _TAIL_BYTES:]))[3]
    return (_ENTRY.size << cut) + _TAIL_BYTES


def open_parts(end: Any, size: int,
               fetch: Callable[[int, int, int, bool], Any]) -> SlicedIndex:
    """Read an index of `size` bytes that is cut into slices, of which the last bytes are
    at hand (`end`, `end_bytes` of them) and the slices are fetched when a lookup needs one.

    `fetch(number, offset, length, fresh)` gives the `length` bytes of slice `number`, which
    lie at `offset` of the index. With `fresh` they come from where the index is stored and
    not from a copy: the copy did not match the directory.
    """
    return SlicedIndex(None, end, size, fetch)
