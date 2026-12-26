"""Kafka wire protocol primitives: big-endian integers, strings, varints and CRC-32C.

Written from the Apache Kafka protocol guide. Only the classic (non-flexible) request
versions are used by this client, so compact strings and tagged fields are not needed.
"""

from __future__ import annotations

import struct
from typing import Any, Callable, List, Optional


class KafkaProtocolError(Exception):
    """A broker reply is cut short or does not follow the protocol."""


# -- CRC-32C (Castagnoli), table driven ----------------------------------------------------

_CRC32C_POLY = 0x82F63B78  # the Castagnoli polynomial, bit-reflected


def _make_table() -> List[int]:
    table = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            crc = (crc >> 1) ^ _CRC32C_POLY if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC32C_TABLE = _make_table()


def crc32c(data: Any, crc: int = 0) -> int:
    """CRC-32C of `data` (bytes or memoryview). Pass a previous result to continue it."""
    table = _CRC32C_TABLE
    crc ^= 0xFFFFFFFF
    for byte in bytes(data):
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


# -- writing -------------------------------------------------------------------------------


class Writer(object):
    """Builds a request body."""

    def __init__(self) -> None:
        self._parts: List[bytes] = []

    def int8(self, value: int) -> "Writer":
        self._parts.append(struct.pack(">b", value))
        return self

    def int16(self, value: int) -> "Writer":
        self._parts.append(struct.pack(">h", value))
        return self

    def int32(self, value: int) -> "Writer":
        self._parts.append(struct.pack(">i", value))
        return self

    def int64(self, value: int) -> "Writer":
        self._parts.append(struct.pack(">q", value))
        return self

    def string(self, value: Optional[str]) -> "Writer":
        """A nullable string: 16-bit length (-1 for null), then UTF-8."""
        if value is None:
            return self.int16(-1)
        data = value.encode("utf-8")
        self.int16(len(data))
        self._parts.append(data)
        return self

    def bytes_(self, value: Optional[bytes]) -> "Writer":
        """Nullable bytes: 32-bit length (-1 for null), then the bytes."""
        if value is None:
            return self.int32(-1)
        self.int32(len(value))
        self._parts.append(bytes(value))
        return self

    def array(self, items: Optional[List[Any]], write: Callable[["Writer", Any], Any]
              ) -> "Writer":
        """A nullable array: 32-bit count (-1 for null), then each item."""
        if items is None:
            return self.int32(-1)
        self.int32(len(items))
        for item in items:
            write(self, item)
        return self

    def raw(self, data: bytes) -> "Writer":
        self._parts.append(data)
        return self

    def build(self) -> bytes:
        return b"".join(self._parts)


# -- reading -------------------------------------------------------------------------------


class Reader(object):
    """Reads fields from a reply. Raises KafkaProtocolError when the data runs out."""

    def __init__(self, data: Any, position: int = 0, end: Optional[int] = None):
        self._data = data if isinstance(data, memoryview) else memoryview(data)
        self.position = position
        self._end = len(self._data) if end is None else end

    def remaining(self) -> int:
        return self._end - self.position

    def _take(self, size: int) -> memoryview:
        if size < 0 or self.position + size > self._end:
            raise KafkaProtocolError("reply is cut short: wanted %d bytes, %d left"
                                     % (size, self.remaining()))
        start = self.position
        self.position += size
        return self._data[start:self.position]

    def int8(self) -> int:
        return struct.unpack(">b", self._take(1))[0]

    def int16(self) -> int:
        return struct.unpack(">h", self._take(2))[0]

    def int32(self) -> int:
        return struct.unpack(">i", self._take(4))[0]

    def int64(self) -> int:
        return struct.unpack(">q", self._take(8))[0]

    def uint32(self) -> int:
        return struct.unpack(">I", self._take(4))[0]

    def string(self) -> Optional[str]:
        size = self.int16()
        if size < 0:
            return None
        return bytes(self._take(size)).decode("utf-8", "replace")

    def bytes_(self) -> Optional[bytes]:
        size = self.int32()
        if size < 0:
            return None
        return bytes(self._take(size))

    def raw(self, size: int) -> bytes:
        return bytes(self._take(size))

    def view(self, size: int) -> memoryview:
        """`size` bytes without copying them."""
        return self._take(size)

    def array(self, read: Callable[["Reader"], Any]) -> List[Any]:
        count = self.int32()
        if count < 0:
            return []
        if count > self.remaining():  # every item takes at least one byte
            raise KafkaProtocolError("reply announces %d items but is too short" % (count,))
        return [read(self) for _ in range(count)]

    def uvarint(self) -> int:
        """An unsigned base-128 varint."""
        value = shift = 0
        while True:
            byte = self._take(1)[0]
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise KafkaProtocolError("varint is longer than 10 bytes")

    def varint(self) -> int:
        """A zigzag-encoded signed varint (used for both varint and varlong fields)."""
        value = self.uvarint()
        return (value >> 1) ^ -(value & 1)


__all__ = ["KafkaProtocolError", "Reader", "Writer", "crc32c"]
