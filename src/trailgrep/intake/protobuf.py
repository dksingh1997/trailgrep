"""The protobuf wire format, read and written by hand.

Only what OTLP needs: the four wire types in use (varint, 64-bit, length-delimited,
32-bit) and nothing generated. Reading never copies: a length-delimited field is
returned as its `(start, end)` span in the input.

    for number, wire, value in fields(data):
        if number == 1 and wire == LEN:
            start, end = value
            ...

Every fault in the input raises `ProtobufError` with a sentence that says where it
is. Nothing here trusts a length it has not checked against the bytes that are left,
so a few bytes that claim to be gigabytes long are refused, not allocated.
"""

from __future__ import annotations

import struct
from typing import Any, Iterator, Optional, Tuple

VARINT = 0
I64 = 1
LEN = 2
START_GROUP = 3
END_GROUP = 4
I32 = 5

_WIRE_NAMES = {VARINT: "varint", I64: "64-bit", LEN: "length-delimited", I32: "32-bit"}
MAX_FIELD_NUMBER = (1 << 29) - 1


class ProtobufError(ValueError):
    """The bytes are not a well-formed protobuf message."""


def read_varint(data: bytes, position: int, end: int) -> Tuple[int, int]:
    """`(value, position after it)`. A varint is at most ten bytes and 64 bits."""
    value = 0
    shift = 0
    start = position
    while True:
        if position >= end:
            raise ProtobufError("a varint that starts at byte %d is cut off" % (start,))
        byte = data[position]
        position += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
        if shift >= 70:
            raise ProtobufError("a varint that starts at byte %d is longer than ten "
                                "bytes" % (start,))
    if value >> 64:
        raise ProtobufError("a varint that starts at byte %d does not fit in 64 bits"
                            % (start,))
    return value, position


def fields(data: bytes, start: int = 0,
           end: Optional[int] = None) -> Iterator[Tuple[int, int, Any]]:
    """The fields of the message in `data[start:end]`, in order.

    Yields `(field number, wire type, value)`. The value is an unsigned int for a
    varint, a 64-bit or a 32-bit field, and a `(start, end)` span for a
    length-delimited one.
    """
    position = start
    stop = len(data) if end is None else end
    while position < stop:
        at = position
        key, position = read_varint(data, position, stop)
        number, wire = key >> 3, key & 7
        if number < 1 or number > MAX_FIELD_NUMBER:
            raise ProtobufError("the field number %d at byte %d is not valid"
                                % (number, at))
        if wire == VARINT:
            value, position = read_varint(data, position, stop)
            yield number, wire, value
        elif wire == LEN:
            length, position = read_varint(data, position, stop)
            if length > stop - position:
                raise ProtobufError(
                    "field %d at byte %d says it is %d bytes long but only %d are left"
                    % (number, at, length, stop - position))
            yield number, wire, (position, position + length)
            position += length
        elif wire == I64:
            if stop - position < 8:
                raise ProtobufError("the 64-bit field %d at byte %d is cut off"
                                    % (number, at))
            yield number, wire, struct.unpack_from("<Q", data, position)[0]
            position += 8
        elif wire == I32:
            if stop - position < 4:
                raise ProtobufError("the 32-bit field %d at byte %d is cut off"
                                    % (number, at))
            yield number, wire, struct.unpack_from("<I", data, position)[0]
            position += 4
        elif wire in (START_GROUP, END_GROUP):
            raise ProtobufError("field %d at byte %d is a group, which OTLP does not use"
                                % (number, at))
        else:
            raise ProtobufError("field %d at byte %d has the unknown wire type %d"
                                % (number, at, wire))


def wire_name(wire: int) -> str:
    return _WIRE_NAMES.get(wire, "wire type %d" % (wire,))


def int64(value: int) -> int:
    """A varint or 64-bit value read as a signed 64-bit number."""
    value &= 0xFFFFFFFFFFFFFFFF
    return value - (1 << 64) if value >> 63 else value


def int32(value: int) -> int:
    """A varint read as a signed 32-bit number (how an enum or int32 is carried)."""
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >> 31 else value


def double(value: int) -> float:
    """The 64 bits of a 64-bit field read as a double."""
    return struct.unpack("<d", struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))[0]


def text(data: bytes, span: Tuple[int, int], what: str) -> str:
    """A string field. protobuf strings are UTF-8; anything else is refused."""
    try:
        return bytes(data[span[0]:span[1]]).decode("utf-8")
    except UnicodeDecodeError:
        raise ProtobufError("%s at byte %d is not valid UTF-8" % (what, span[0]))


# -- writing ---------------------------------------------------------------------------


def varint(value: int) -> bytes:
    """`value` as a varint. A negative number is written as its 64-bit two's
    complement, the way protobuf carries int32, int64 and enums."""
    value &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def tag(number: int, wire: int) -> bytes:
    return varint((number << 3) | wire)


def field_varint(number: int, value: int) -> bytes:
    return tag(number, VARINT) + varint(value)


def field_bytes(number: int, value: bytes) -> bytes:
    return tag(number, LEN) + varint(len(value)) + bytes(value)


def field_text(number: int, value: str) -> bytes:
    return field_bytes(number, value.encode("utf-8"))


def field_fixed64(number: int, value: int) -> bytes:
    return tag(number, I64) + struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF)


def field_fixed32(number: int, value: int) -> bytes:
    return tag(number, I32) + struct.pack("<I", value & 0xFFFFFFFF)


def field_double(number: int, value: float) -> bytes:
    return tag(number, I64) + struct.pack("<d", value)


__all__ = ["END_GROUP", "I32", "I64", "LEN", "MAX_FIELD_NUMBER", "ProtobufError",
           "START_GROUP", "VARINT", "double", "field_bytes", "field_double",
           "field_fixed32", "field_fixed64", "field_text", "field_varint", "fields",
           "int32", "int64", "read_varint", "tag", "text", "varint", "wire_name"]
