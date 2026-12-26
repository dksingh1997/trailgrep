"""A small MaxMind DB writer, for tests only.

It follows the same published format the reader does, so the reader is tested against
real bytes and not against its own idea of the format. It is not part of the product:
it holds the whole tree as Python lists and is slow.

    writer = MmdbWriter(ip_version=6, record_size=28)
    writer.insert("198.51.100.0/24", {"country": {"iso_code": "NL"}})
    data = writer.to_bytes()
"""

import ipaddress
import struct
from typing import Any, Dict, List, Optional, Tuple

MARKER = b"\xab\xcd\xefMaxMind.com"


class Typed(object):
    """A value that must be written with one particular MMDB type."""

    def __init__(self, kind: str, value: Any) -> None:
        self.kind = kind
        self.value = value


def U16(value: int) -> Typed:
    return Typed("uint16", value)


def U32(value: int) -> Typed:
    return Typed("uint32", value)


def U64(value: int) -> Typed:
    return Typed("uint64", value)


def U128(value: int) -> Typed:
    return Typed("uint128", value)


def I32(value: int) -> Typed:
    return Typed("int32", value)


def F32(value: float) -> Typed:
    return Typed("float", value)


def PTR(value: Any, size: Optional[int] = None) -> Typed:
    """Write `value` once and refer to it with a pointer of the given size (0 to 3)."""
    return Typed("pointer", (value, size))


TYPE_NUMBERS = {"pointer": 1, "string": 2, "double": 3, "bytes": 4, "uint16": 5, "uint32": 6,
                "map": 7, "int32": 8, "uint64": 9, "uint128": 10, "array": 11, "boolean": 14,
                "float": 15}


def control(kind: str, size: int) -> bytes:
    """The control byte, the extended type byte when needed, and the length bytes."""
    number = TYPE_NUMBERS[kind]
    if size < 29:
        low, extra = size, b""
    elif size < 285:
        low, extra = 29, bytes([size - 29])
    elif size < 65821:
        low, extra = 30, struct.pack(">H", size - 285)
    else:
        low, extra = 31, struct.pack(">I", size - 65821)[1:]
    if number <= 7:
        return bytes([(number << 5) | low]) + extra
    return bytes([low, number - 7]) + extra


def pointer_bytes(value: int, size: Optional[int] = None) -> bytes:
    """Encode a pointer to data-section offset `value`, in the smallest or a forced size."""
    if size is None:
        size = 0 if value < 2048 else 1 if value < 526336 else 2 if value < 134744064 else 3
    if size == 0:
        assert value < 2048
        return bytes([0x20 | (value >> 8), value & 0xFF])
    if size == 1:
        value -= 2048
        assert 0 <= value < (1 << 19)
        return bytes([0x28 | (value >> 16), (value >> 8) & 0xFF, value & 0xFF])
    if size == 2:
        value -= 526336
        assert 0 <= value < (1 << 27)
        return bytes([0x30 | (value >> 24), (value >> 16) & 0xFF, (value >> 8) & 0xFF,
                      value & 0xFF])
    return bytes([0x38]) + struct.pack(">I", value)


def shortest(value: int, width: int) -> bytes:
    """An unsigned integer in as few bytes as it needs (zero is no bytes at all)."""
    raw = value.to_bytes(width, "big").lstrip(b"\x00")
    return raw


class DataSection(object):
    """Encodes values one after another and remembers where pointer targets live."""

    def __init__(self) -> None:
        self.out = bytearray()
        self.targets: Dict[str, int] = {}

    def add(self, value: Any) -> int:
        """Append a value; returns its offset from the start of the section."""
        offset = len(self.out)
        self.out += self.encode(value)
        return offset

    def encode(self, value: Any) -> bytes:
        if isinstance(value, Typed):
            kind, inner = value.kind, value.value
            if kind == "pointer":
                target, size = inner
                key = repr(_plain(target))
                if key not in self.targets:
                    # The target must already be in the section; write it out of line.
                    raise AssertionError("call DataSection.add for a pointer target first")
                return pointer_bytes(self.targets[key], size)
            if kind == "uint16":
                raw = shortest(inner, 2)
            elif kind == "uint32":
                raw = shortest(inner, 4)
            elif kind == "uint64":
                raw = shortest(inner, 8)
            elif kind == "uint128":
                raw = shortest(inner, 16)
            elif kind == "int32":
                raw = struct.pack(">i", inner) if inner < 0 else shortest(inner, 4)
            elif kind == "float":
                raw = struct.pack(">f", inner)
            else:
                raise AssertionError(kind)
            return control(kind, len(raw)) + raw
        if isinstance(value, bool):
            return control("boolean", 1 if value else 0)
        if isinstance(value, str):
            raw = value.encode("utf-8")
            return control("string", len(raw)) + raw
        if isinstance(value, (bytes, bytearray)):
            return control("bytes", len(value)) + bytes(value)
        if isinstance(value, float):
            return control("double", 8) + struct.pack(">d", value)
        if isinstance(value, int):
            if value < 0:
                return self.encode(I32(value))
            if value < (1 << 32):
                return self.encode(U32(value))
            if value < (1 << 64):
                return self.encode(U64(value))
            return self.encode(U128(value))
        if isinstance(value, dict):
            out = control("map", len(value))
            for key, child in value.items():
                out += self.encode(key) + self.encode(child)
            return out
        if isinstance(value, (list, tuple)):
            out = control("array", len(value))
            for child in value:
                out += self.encode(child)
            return out
        raise AssertionError("cannot encode %r" % (value,))

    def add_target(self, value: Any) -> int:
        """Write a value that later values will point at."""
        offset = self.add(value)
        self.targets[repr(_plain(value))] = offset
        return offset


class MmdbWriter(object):
    def __init__(self, ip_version: int = 6, record_size: int = 24, database_type: str = "Test",
                 padding: int = 0, alias_ipv4: bool = False,
                 pointer_targets: Tuple[Any, ...] = ()) -> None:
        """
        padding: bytes of filler put first in the data section, to push the records to
            high offsets (large tree records, long pointers).
        alias_ipv4: also reach the IPv4 subtree from `::ffff:0:0/96`, as real files do.
        pointer_targets: values written before any record so records can `PTR` to them.
        """
        self.ip_version = ip_version
        self.record_size = record_size
        self.database_type = database_type
        self.padding = padding
        self.alias_ipv4 = alias_ipv4
        self.pointer_targets = pointer_targets
        self.entries: List[Tuple[int, int, Any]] = []  # (bits value, prefix length, record)

    def insert(self, network: str, record: Any) -> None:
        net = ipaddress.ip_network(network, strict=False)
        value, prefix = int(net.network_address), net.prefixlen
        if self.ip_version == 6 and net.version == 4:
            prefix += 96
        elif self.ip_version == 4 and net.version == 6:
            raise AssertionError("an IPv4 tree cannot hold %s" % (network,))
        bits = 32 if self.ip_version == 4 else 128
        self.entries.append((value >> (bits - prefix) if prefix else 0, prefix, record))

    def _build_tree(self) -> List[Any]:
        """Nested lists `[left, right]`; a leaf is None (empty) or ("data", record index)."""
        root: List[Any] = [None, None]
        ordered = sorted(enumerate(self.entries), key=lambda item: item[1][1])
        for index, (value, prefix, _) in ordered:
            if prefix == 0:
                root[0] = root[1] = ("data", index)
                continue
            node = root
            for depth in range(prefix):
                bit = (value >> (prefix - 1 - depth)) & 1
                if depth == prefix - 1:
                    node[bit] = ("data", index)
                    break
                child = node[bit]
                if not isinstance(child, list):
                    # Going below a wider network: it now covers both halves.
                    child = node[bit] = [child, child]
                node = child
        if self.alias_ipv4 and self.ip_version == 6:
            v4 = root
            for _ in range(96):
                if not isinstance(v4[0], list):
                    v4[0] = [v4[0], v4[0]]
                v4 = v4[0]
            node = root  # ::ffff:0:0/96 is 80 zero bits, 16 one bits
            path = [0] * 80 + [1] * 16
            for depth, bit in enumerate(path):
                if depth == len(path) - 1:
                    node[bit] = v4
                    break
                if not isinstance(node[bit], list):
                    node[bit] = [node[bit], node[bit]]
                node = node[bit]
        return root

    def to_bytes(self) -> bytes:
        root = self._build_tree()
        section = DataSection()
        if self.padding:
            section.add(b"\x00" * self.padding)
        for target in self.pointer_targets:
            section.add_target(target)
        offsets: Dict[str, int] = {}
        record_offsets: List[int] = []
        for _, _, record in self.entries:
            key = repr(_plain(record))
            if key not in offsets:
                offsets[key] = section.add(record)
            record_offsets.append(offsets[key])
        # Number the nodes breadth first. A shared node (an alias) gets one number.
        numbers: Dict[int, int] = {}
        order: List[List[Any]] = []
        queue = [root]
        while queue:
            node = queue.pop(0)
            if id(node) in numbers:
                continue
            numbers[id(node)] = len(order)
            order.append(node)
            for child in node:
                if isinstance(child, list):
                    queue.append(child)
        node_count = len(order)
        tree = bytearray()
        for node in order:
            records = []
            for child in node:
                if child is None:
                    records.append(node_count)
                elif isinstance(child, list):
                    records.append(numbers[id(child)])
                else:
                    records.append(node_count + 16 + record_offsets[child[1]])
            tree += pack_node(records[0], records[1], self.record_size)
        metadata = DataSection().encode({
            "binary_format_major_version": U16(2),
            "binary_format_minor_version": U16(0),
            "build_epoch": U64(1797760801),
            "database_type": self.database_type,
            "description": {"en": "Synthetic test database"},
            "ip_version": U16(self.ip_version),
            "languages": ["en"],
            "node_count": U32(node_count),
            "record_size": U16(self.record_size),
        })
        return bytes(tree) + b"\x00" * 16 + bytes(section.out) + MARKER + metadata


def pack_node(left: int, right: int, record_size: int) -> bytes:
    if record_size == 24:
        assert left < (1 << 24) and right < (1 << 24), "records need more than 24 bits"
        return left.to_bytes(3, "big") + right.to_bytes(3, "big")
    if record_size == 28:
        assert left < (1 << 28) and right < (1 << 28), "records need more than 28 bits"
        middle = ((left >> 24) << 4) | (right >> 24)
        return ((left & 0xFFFFFF).to_bytes(3, "big") + bytes([middle])
                + (right & 0xFFFFFF).to_bytes(3, "big"))
    return struct.pack(">II", left, right)


def _plain(value: Any) -> Any:
    """The value with type wrappers turned into something `repr` can tell apart."""
    if isinstance(value, Typed):
        return (value.kind, _plain(value.value))
    if isinstance(value, dict):
        return {key: _plain(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(child) for child in value]
    return value


def build(networks: Dict[str, Any], **options: Any) -> bytes:
    """Shorthand: a database holding `{network: record}`."""
    writer = MmdbWriter(**options)
    for network, record in networks.items():
        writer.insert(network, record)
    return writer.to_bytes()
