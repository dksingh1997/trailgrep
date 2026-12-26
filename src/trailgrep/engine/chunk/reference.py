"""Reference implementations of the chunk codec and the token index.

They are plain, obviously right and large. The engine uses `codec` and `tokenindex`;
the tests compare those with this module, and the engine runs on this module when it
is asked to (`TRAILGREP_CHUNK_REFERENCE=1`), which is how a doubt about the compact
formats is settled.
"""

from __future__ import annotations

import json
import struct
import zlib
from array import array
from bisect import bisect_left
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

__all__ = ["encode_chunk", "decode_chunk", "Chunk", "token_hash", "hashes_of", "build",
           "merge", "remap", "TokenIndex"]

_CHUNK_MAGIC = b"TGR1"
_INDEX_MAGIC = b"TGX0"


# --------------------------------------------------------------------------- the codec


def encode_chunk(events: Sequence[Dict[str, Any]], effort: str = "dense") -> bytes:
    """One JSON document per line, compressed with zlib."""
    lines = [json.dumps(event, ensure_ascii=False, separators=(",", ":")) for event in events]
    text = "\n".join(lines).encode("utf-8", "surrogatepass")
    return _CHUNK_MAGIC + struct.pack("<I", len(lines)) + zlib.compress(text, 6)


class Chunk(object):
    """The rows of one chunk."""

    def __init__(self, lines: List[bytes]) -> None:
        self.count = len(lines)
        self._lines = lines
        self._lower: Optional[List[bytes]] = None

    def row(self, ordinal: int) -> Dict[str, Any]:
        return json.loads(self._lines[ordinal].decode("utf-8", "surrogatepass"))

    def rows(self, ordinals: Optional[Iterable[int]] = None) -> List[Dict[str, Any]]:
        if ordinals is None:
            ordinals = range(self.count)
        return [self.row(ordinal) for ordinal in ordinals]

    def find(self, needle: bytes) -> List[int]:
        """The rows whose JSON text holds `needle` after ASCII letters are lowercased. A
        leaf that holds the needle has it in its JSON text too: the needle is letters
        and digits, and JSON escapes never replace those."""
        if self._lower is None:
            self._lower = [line.lower() for line in self._lines]
        return [ordinal for ordinal, line in enumerate(self._lower) if needle in line]


def decode_chunk(data: bytes) -> Chunk:
    data = bytes(data)
    if len(data) < 8 or data[:4] != _CHUNK_MAGIC:
        raise ValueError("not a reference chunk")
    count = struct.unpack("<I", data[4:8])[0]
    try:
        text = zlib.decompress(data[8:])
    except zlib.error as err:
        raise ValueError("corrupt reference chunk: %s" % err)
    lines = text.split(b"\n") if count else []
    if len(lines) != count:
        raise ValueError("corrupt reference chunk: %d rows, expected %d" % (len(lines), count))
    return Chunk(lines)


# --------------------------------------------------------------------------- the token index


def token_hash(token: str) -> int:
    return zlib.crc32(token.encode("utf-8", "surrogatepass")) & 0xffffffff


def hashes_of(tokens: Iterable[str]) -> Set[int]:
    return set(token_hash(token) for token in tokens)


def _write(found: Dict[int, int], chunk_count: int) -> bytes:
    if chunk_count > 65535:
        raise ValueError("a token index holds at most 65,535 chunks, got %d" % chunk_count)
    keys = sorted(key for key, bits in found.items() if bits)
    width = (chunk_count + 7) // 8
    out = [_INDEX_MAGIC, struct.pack("<II", chunk_count, len(keys)), array("I", keys).tobytes()]
    out.extend(found[key].to_bytes(width, "little") for key in keys)
    return b"".join(out)


def build(chunks: Sequence[Iterable[int]]) -> bytes:
    found: Dict[int, int] = {}
    for ordinal, hashes in enumerate(chunks):
        bit = 1 << ordinal
        for value in hashes:
            if not 0 <= value <= 0xffffffff:
                raise ValueError("a token hash must be an unsigned 32-bit number, got %r"
                                 % (value,))
            found[value] = found.get(value, 0) | bit
    return _write(found, len(chunks))


class TokenIndex(object):
    """`lookup(hash)` gives a bitmap of the chunks that hold the hash."""

    def __init__(self, data: Any) -> None:
        data = bytes(data)
        if len(data) < 12 or data[:4] != _INDEX_MAGIC:
            raise ValueError("not a reference token index")
        self.chunk_count, self.key_count = struct.unpack("<II", data[4:12])
        self._width = (self.chunk_count + 7) // 8
        end = 12 + 4 * self.key_count
        if len(data) != end + self._width * self.key_count:
            raise ValueError("corrupt reference token index")
        self._keys = array("I")
        self._keys.frombytes(data[12:end])
        self._bits = data[end:]
        self._size = len(data)

    def lookup(self, value: int) -> int:
        at = bisect_left(self._keys, value)
        if at >= self.key_count or self._keys[at] != value:
            return 0
        return int.from_bytes(self._bits[at * self._width:(at + 1) * self._width], "little")

    def items(self) -> Dict[int, int]:
        return dict((key, self.lookup(key)) for key in self._keys)

    def stats(self) -> Dict[str, int]:
        single = sum(1 for bits in self.items().values() if bits & (bits - 1) == 0)
        return {"bytes": self._size, "keys": self.key_count, "single_chunk_keys": single,
                "shared_keys": self.key_count - single, "chunks": self.chunk_count}


def remap(data: Any, mapping: Sequence[int], chunk_count: int) -> bytes:
    """The index after old chunk `i` became chunk `mapping[i]` (-1: dropped)."""
    index = TokenIndex(data)
    if len(mapping) != index.chunk_count:
        raise ValueError("the mapping names %d chunks, the index has %d"
                         % (len(mapping), index.chunk_count))
    found: Dict[int, int] = {}
    for key, bits in index.items().items():
        new = 0
        ordinal = 0
        while bits:
            if bits & 1 and mapping[ordinal] >= 0:
                if mapping[ordinal] >= chunk_count:
                    raise ValueError("chunk %d is outside the new count %d"
                                     % (mapping[ordinal], chunk_count))
                new |= 1 << mapping[ordinal]
            bits >>= 1
            ordinal += 1
        found[key] = new
    return _write(found, chunk_count)


def merge(indexes: Sequence[Any]) -> bytes:
    found: Dict[int, int] = {}
    shift = 0
    for data in indexes:
        index = TokenIndex(data)
        for key, bits in index.items().items():
            found[key] = found.get(key, 0) | (bits << shift)
        shift += index.chunk_count
    return _write(found, shift)
