"""A reader for MaxMind DB (`.mmdb`) files, written from the published format.

The format (MaxMind DB File Format Specification 2.0) has three parts:

1. A binary search tree. Each node holds two records of 24, 28 or 32 bits. Walking the
   bits of an address from the most significant one, a record is either the number of
   the next node, the node count (meaning "no data"), or a larger number that points
   into the data section.
2. A data section of typed values: maps, arrays, strings, numbers, and pointers to
   values stored elsewhere in the section.
3. A metadata map at the end of the file, after the marker `\\xab\\xcd\\xefMaxMind.com`.

An IPv6 tree stores IPv4 addresses under `::/96`, so an IPv4 lookup first walks 96 zero
bits. This reader keeps the whole file in memory; the free country and ASN databases
are 5 to 10 MB and the city ones 60 to 130 MB.

    reader = MmdbReader.open("/data/geo.mmdb")
    record, prefix = reader.lookup("203.0.113.9")     # ({"country": {...}}, 24)
"""

from __future__ import annotations

import struct
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .cidr import format_network, parse_ip

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
DATA_SEPARATOR = 16      # zero bytes between the search tree and the data section
MAX_POINTER_DEPTH = 32   # the format forbids pointer chains; a damaged file may have one
MAX_NESTING = 64


class MmdbError(ValueError):
    """The file is not a readable MaxMind DB."""


class MmdbReader(object):
    """One MaxMind DB held in memory.

    `metadata` is the file's metadata map (`database_type`, `ip_version`, `node_count`,
    `record_size`, `build_epoch`, `description`, `languages`, and the format version).
    """

    def __init__(self, data: bytes) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise MmdbError("an MMDB must be given as bytes")
        self._data = bytes(data)
        marker = self._data.rfind(METADATA_MARKER)
        if marker < 0:
            raise MmdbError("not a MaxMind DB file: the metadata marker is missing")
        # Pointers inside the metadata count from the start of the metadata itself.
        self._data_start = marker + len(METADATA_MARKER)
        self._data_end = len(self._data)
        try:
            metadata, _ = self._decode(marker + len(METADATA_MARKER), 0, 0)
        except MmdbError:
            raise
        except (IndexError, struct.error, UnicodeDecodeError, RecursionError) as err:
            raise MmdbError("damaged MaxMind DB metadata: %s" % (err,))
        if not isinstance(metadata, dict):
            raise MmdbError("damaged MaxMind DB: the metadata is not a map")
        self.metadata: Dict[str, Any] = metadata
        try:
            self.node_count = int(metadata["node_count"])
            self.record_size = int(metadata["record_size"])
            self.ip_version = int(metadata["ip_version"])
        except (KeyError, TypeError, ValueError):
            raise MmdbError("damaged MaxMind DB: node_count, record_size or ip_version missing")
        if self.record_size not in (24, 28, 32):
            raise MmdbError("unsupported record size %r (24, 28 and 32 are defined)"
                            % (self.record_size,))
        if self.ip_version not in (4, 6):
            raise MmdbError("unsupported ip_version %r" % (self.ip_version,))
        major = metadata.get("binary_format_major_version", 2)
        if major != 2:
            raise MmdbError("unsupported MaxMind DB format version %r" % (major,))
        self._node_bytes = self.record_size // 4
        self._tree_size = self.node_count * self._node_bytes
        self._data_start = self._tree_size + DATA_SEPARATOR
        if self._data_start > marker:
            raise MmdbError("damaged MaxMind DB: the search tree is longer than the file")
        self._data_end = marker
        self._bits = 32 if self.ip_version == 4 else 128
        self._ipv4_start: Optional[Tuple[int, int]] = None
        self._record_cache: Dict[int, Any] = {}

    @classmethod
    def open(cls, path: str) -> "MmdbReader":
        with open(path, "rb") as handle:
            return cls(handle.read())

    # -- search tree -----------------------------------------------------------------

    def _read_record(self, node: int, right: int) -> int:
        """The left (`right=0`) or right (`right=1`) record of a node."""
        data = self._data
        base = node * self._node_bytes
        size = self.record_size
        if size == 24:
            base += 3 * right
            return (data[base] << 16) | (data[base + 1] << 8) | data[base + 2]
        if size == 28:
            middle = data[base + 3]
            if right:
                return (((middle & 0x0F) << 24) | (data[base + 4] << 16)
                        | (data[base + 5] << 8) | data[base + 6])
            return (((middle >> 4) << 24) | (data[base] << 16)
                    | (data[base + 1] << 8) | data[base + 2])
        base += 4 * right
        return ((data[base] << 24) | (data[base + 1] << 16)
                | (data[base + 2] << 8) | data[base + 3])

    def _ipv4_root(self) -> Tuple[int, int]:
        """Where IPv4 addresses start in an IPv6 tree: `(record value, bits walked)`.

        Normally 96 left branches from the root. A small tree may end earlier, at a data
        or empty record that then covers all of IPv4.
        """
        if self._ipv4_start is None:
            node = 0
            depth = 0
            if self.ip_version == 6:
                while depth < 96 and node < self.node_count:
                    node = self._read_record(node, 0)
                    depth += 1
            self._ipv4_start = (node, depth)
        return self._ipv4_start

    def _find(self, version: int, value: int) -> Tuple[int, int]:
        """Walk the tree for an address. Returns `(record value, prefix length)`.

        The prefix length counts bits of the address's own family, so an IPv4 match in
        an IPv6 tree reports 0 to 32.
        """
        node_count = self.node_count
        if version == 4:
            if self.ip_version == 6:
                node, walked = self._ipv4_root()
                if node >= node_count:
                    # The whole IPv4 space resolved before the 96th bit.
                    return node, 0
            else:
                node = 0
            bits = 32
        else:
            if self.ip_version == 4:
                return node_count, 0  # an IPv4-only database has no IPv6 data
            node = 0
            bits = 128
        read = self._read_record
        depth = 0
        while depth < bits and node < node_count:
            node = read(node, (value >> (bits - 1 - depth)) & 1)
            depth += 1
        return node, depth

    def lookup(self, address: Any) -> Optional[Tuple[Any, int]]:
        """Find an address. Returns `(record, prefix length)` or None when it has no data.

        Text that is not an IP address gives None; a lookup never raises on its input.
        """
        parsed = parse_ip(address)
        if parsed is None:
            return None
        return self.lookup_int(parsed[0], parsed[1])

    def lookup_int(self, version: int, value: int) -> Optional[Tuple[Any, int]]:
        if self.node_count == 0:
            return None
        try:
            record, prefix = self._find(version, value)
            if record <= self.node_count:
                return None
            return self._resolve(record), prefix
        except (IndexError, struct.error, UnicodeDecodeError, RecursionError, MmdbError):
            return None  # a damaged region of the file reads as "no data"

    def _resolve(self, record: int) -> Any:
        """The data a tree record points at. Decoded values are remembered."""
        cached = self._record_cache.get(record)
        if cached is not None:
            return cached
        offset = record - self.node_count + self._tree_size
        if offset >= self._data_end:
            raise MmdbError("damaged MaxMind DB: a record points past the data section")
        value, _ = self._decode(offset, 0, 0)
        if len(self._record_cache) < 200000:
            self._record_cache[record] = value
        return value

    # -- data section ----------------------------------------------------------------

    def _decode(self, offset: int, pointer_depth: int, nesting: int) -> Tuple[Any, int]:
        """Decode the value at a file offset. Returns `(value, offset after it)`."""
        if nesting > MAX_NESTING:
            raise MmdbError("damaged MaxMind DB: values nested too deeply")
        data = self._data
        control = data[offset]
        offset += 1
        kind = control >> 5
        if kind == 1:  # pointer: its size bits live where other types keep the length
            size = (control >> 3) & 0x3
            low = control & 0x7
            if size == 0:
                pointer = (low << 8) | data[offset]
            elif size == 1:
                pointer = ((low << 16) | (data[offset] << 8) | data[offset + 1]) + 2048
            elif size == 2:
                pointer = ((low << 24) | (data[offset] << 16) | (data[offset + 1] << 8)
                           | data[offset + 2]) + 526336
            else:
                pointer = struct.unpack_from(">I", data, offset)[0]
            offset += size + 1
            if pointer_depth >= MAX_POINTER_DEPTH:
                raise MmdbError("damaged MaxMind DB: a chain of pointers is too long")
            target = self._data_start + pointer
            if target >= self._data_end:
                raise MmdbError("damaged MaxMind DB: a pointer leaves the data section")
            value, _ = self._decode(target, pointer_depth + 1, nesting + 1)
            return value, offset
        if kind == 0:  # extended type: the real type is 7 plus the next byte
            kind = 7 + data[offset]
            offset += 1
        size = control & 0x1F
        if size == 29:
            size = 29 + data[offset]
            offset += 1
        elif size == 30:
            size = 285 + ((data[offset] << 8) | data[offset + 1])
            offset += 2
        elif size == 31:
            size = 65821 + ((data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2])
            offset += 3
        if kind == 7:  # map: `size` pairs of key and value
            out: Dict[str, Any] = {}
            for _ in range(size):
                key, offset = self._decode(offset, pointer_depth, nesting + 1)
                value, offset = self._decode(offset, pointer_depth, nesting + 1)
                out[key if isinstance(key, str) else str(key)] = value
            return out, offset
        if kind == 11:  # array of `size` values
            items: List[Any] = []
            for _ in range(size):
                value, offset = self._decode(offset, pointer_depth, nesting + 1)
                items.append(value)
            return items, offset
        if kind == 14:  # boolean: the length field is the value
            return size != 0, offset
        end = offset + size
        if end > len(data):
            raise MmdbError("damaged MaxMind DB: a value runs past the end of the file")
        chunk = data[offset:end]
        if kind == 2:
            return chunk.decode("utf-8"), end
        if kind in (5, 6, 9, 10):  # unsigned 16, 32, 64 and 128 bit, shortest form
            return int.from_bytes(chunk, "big"), end
        if kind == 8:  # signed 32 bit, shortest form; only a full 4 bytes can be negative
            number = int.from_bytes(chunk, "big")
            if size == 4 and number & 0x80000000:
                number -= 1 << 32
            return number, end
        if kind == 3:
            if size != 8:
                raise MmdbError("damaged MaxMind DB: a double must be 8 bytes")
            return struct.unpack(">d", chunk)[0], end
        if kind == 15:
            if size != 4:
                raise MmdbError("damaged MaxMind DB: a float must be 4 bytes")
            return struct.unpack(">f", chunk)[0], end
        if kind == 4:
            return chunk, end
        if kind == 12:  # data cache container: a writer's helper, never part of a record
            return None, end
        if kind == 13:  # end marker
            return None, end
        raise MmdbError("damaged MaxMind DB: unknown data type %d" % (kind,))

    # -- every network ---------------------------------------------------------------

    def networks(self) -> Iterator[Tuple[str, Any]]:
        """Yield `(network in CIDR form, record)` for every network that has data.

        In an IPv6 database the networks under `::/96` are IPv4 and are written as such
        (`198.51.100.0/24`). Aliases of the IPv4 subtree (`::ffff:0:0/96`, `2002::/16`)
        point at the same nodes and are reported once.
        """
        if self.node_count == 0:
            return
        node_count = self.node_count
        bits = self._bits
        seen = set()
        # Depth first with an explicit stack of records: (record, address bits, depth).
        # The right record is pushed first so the left one (lower addresses) pops first,
        # which lists the networks in address order.
        stack: List[Tuple[int, int, int]] = [(0, 0, 0)]
        while stack:
            record, prefix_bits, depth = stack.pop()
            if record > node_count:
                try:
                    value = self._resolve(record)
                except (IndexError, struct.error, UnicodeDecodeError, RecursionError,
                        MmdbError):
                    continue
                yield self._network_text(prefix_bits, depth), value
                continue
            if record == node_count or depth >= bits or record in seen:
                continue
            seen.add(record)
            try:
                left = self._read_record(record, 0)
                right = self._read_record(record, 1)
            except IndexError:
                continue
            stack.append((right, (prefix_bits << 1) | 1, depth + 1))
            stack.append((left, prefix_bits << 1, depth + 1))

    def _network_text(self, prefix_bits: int, depth: int) -> str:
        value = prefix_bits << (self._bits - depth)
        if self.ip_version == 4:
            return format_network(4, value, depth)
        if depth >= 96 and value >> 32 == 0:
            return format_network(4, value, depth - 96)
        return format_network(6, value, depth)


def flatten_record(value: Any, prefix: str = "", out: Optional[Dict[str, Any]] = None,
                   as_text: bool = True) -> Dict[str, Any]:
    """Turn a nested record into one level of dotted names.

    `{"country": {"iso_code": "NL", "names": {"en": "Netherlands"}}}` becomes
    `{"country.iso_code": "NL", "country.names.en": "Netherlands"}`. Arrays become JSON
    text. With `as_text`, numbers and booleans become text too (table rows are text).
    """
    import json

    if out is None:
        out = {}
    if isinstance(value, dict):
        for key, child in value.items():
            flatten_record(child, prefix + "." + str(key) if prefix else str(key), out, as_text)
        return out
    if not prefix:
        prefix = "value"
    if isinstance(value, (list, tuple)):
        out[prefix] = json.dumps(_jsonable(value), separators=(",", ":"), sort_keys=True)
    elif isinstance(value, bytes):
        out[prefix] = value.hex()
    elif value is None:
        pass
    elif not as_text:
        out[prefix] = value
    elif isinstance(value, bool):
        out[prefix] = "true" if value else "false"
    elif isinstance(value, float):
        out[prefix] = repr(value)
    else:
        out[prefix] = str(value)
    return out


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _jsonable(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(child) for child in value]
    if isinstance(value, bytes):
        return value.hex()
    return value
