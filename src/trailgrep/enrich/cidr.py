"""IP addresses, networks and longest-prefix matching.

`CidrIndex` answers "which stored network is the most specific one that contains this
address". It keeps one dict per prefix length that occurs in the table, keyed by the
network's leading bits. A lookup shifts the address once per stored prefix length,
longest first, and stops at the first hit. Tables rarely hold more than a handful of
distinct prefix lengths, so a lookup costs a few dict probes whatever the table size.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Dict, Generic, Iterator, List, Optional, Tuple, TypeVar

T = TypeVar("T")

V4_MAPPED_PREFIX = 0xFFFF << 32  # ::ffff:0:0/96
V4_MAX = (1 << 32) - 1
V6_MAX = (1 << 128) - 1


def parse_ip(text: Any) -> Optional[Tuple[int, int]]:
    """Read an address and return `(version, integer)`, or None when it is not one.

    IPv4-mapped IPv6 addresses (`::ffff:198.51.100.7`) count as IPv4. Surrounding
    spaces, square brackets and an IPv6 zone (`%eth0`) are ignored.
    """
    if type(text) is not str:
        return None
    if ":" not in text:
        # Fast path for dotted IPv4, which is nearly every address in a log.
        parts = text.strip().split(".")
        if len(parts) != 4:
            return None
        value = 0
        for part in parts:
            if not part.isdigit() or len(part) > 3 or not part.isascii():
                return None
            if len(part) > 1 and part[0] == "0":
                return None  # leading zeros are ambiguous (octal in some tools)
            octet = int(part)
            if octet > 255:
                return None
            value = (value << 8) | octet
        return 4, value
    cleaned = text.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.split("%", 1)[0]
    try:
        value = int(ipaddress.IPv6Address(cleaned))
    except ValueError:
        return None
    if value >> 32 == 0xFFFF:
        return 4, value & V4_MAX
    return 6, value


def parse_network(text: Any) -> Optional[Tuple[int, int, int]]:
    """Read `address/prefix` (or a bare address) as `(version, network integer, prefix)`.

    Host bits below the prefix are cleared, so `198.51.100.7/24` is `198.51.100.0/24`.
    """
    if type(text) is not str:
        return None
    address, slash, length = text.strip().partition("/")
    parsed = parse_ip(address)
    if parsed is None:
        return None
    version, value = parsed
    bits = 32 if version == 4 else 128
    if not slash:
        return version, value, bits
    if not length.isdigit() or not length.isascii() or len(length) > 3:
        return None
    prefix = int(length)
    if version == 4 and ":" in address:
        prefix -= 96  # a prefix written against the IPv4-mapped IPv6 form
    if prefix < 0 or prefix > bits:
        return None
    shift = bits - prefix
    return version, (value >> shift) << shift, prefix


def format_ip(version: int, value: int) -> str:
    if version == 4:
        return "%d.%d.%d.%d" % (value >> 24, (value >> 16) & 255, (value >> 8) & 255, value & 255)
    return str(ipaddress.IPv6Address(value))


def format_network(version: int, value: int, prefix: int) -> str:
    return "%s/%d" % (format_ip(version, value), prefix)


# Ranges that never identify a host on the public internet. GeoIP and threat feeds have
# nothing useful to say about them.
_RESERVED_V4 = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
]
_RESERVED_V6 = [
    "::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001:db8::/32", "2001:2::/48",
    "fc00::/7", "fe80::/10", "ff00::/8",
]
# The documentation ranges are reserved too, but tests and examples use them as stand-ins
# for public addresses, so a caller can ask to treat them as public.
_DOCUMENTATION = frozenset(["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                            "2001:db8::/32"])


def _ranges(names: List[str]) -> List[Tuple[int, int]]:
    out = []
    for name in names:
        version, value, prefix = parse_network(name)  # type: ignore
        bits = 32 if version == 4 else 128
        out.append((value, value | ((1 << (bits - prefix)) - 1)))
    return out


_V4_ALL = _ranges(_RESERVED_V4)
_V6_ALL = _ranges(_RESERVED_V6)
_V4_NO_DOC = _ranges([name for name in _RESERVED_V4 if name not in _DOCUMENTATION])
_V6_NO_DOC = _ranges([name for name in _RESERVED_V6 if name not in _DOCUMENTATION])


def is_reserved(version: int, value: int, documentation: bool = True) -> bool:
    """True for private, loopback, link-local, multicast and other reserved addresses.

    documentation: when False, the documentation ranges (`192.0.2.0/24`,
    `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) count as public.
    """
    if version == 4:
        ranges = _V4_ALL if documentation else _V4_NO_DOC
    else:
        ranges = _V6_ALL if documentation else _V6_NO_DOC
    for low, high in ranges:
        if low <= value <= high:
            return True
    return False


class CidrIndex(Generic[T]):
    """Networks mapped to values, with longest-prefix lookup.

        index = CidrIndex()
        index.add("198.51.100.0/24", "office")
        index.add("198.51.100.64/26", "lab")
        index.lookup("198.51.100.70")   # "lab"

    The first value added for a network wins, like the first row of a lookup table.
    """

    def __init__(self) -> None:
        # One table per address family: {prefix length: {leading bits: value}}.
        self._tables: Dict[int, Dict[int, Dict[int, T]]] = {4: {}, 6: {}}
        # Prefix lengths present, longest first, rebuilt when a new length appears.
        self._lengths: Dict[int, List[int]] = {4: [], 6: []}
        self._count = 0

    def __len__(self) -> int:
        return self._count

    def add(self, network: str, value: T) -> bool:
        """Store a network. Returns False when the text is not an address or network."""
        parsed = parse_network(network)
        if parsed is None:
            return False
        version, start, prefix = parsed
        bits = 32 if version == 4 else 128
        by_length = self._tables[version]
        table = by_length.get(prefix)
        if table is None:
            table = by_length[prefix] = {}
            self._lengths[version] = sorted(by_length, reverse=True)
        key = start >> (bits - prefix)
        if key not in table:
            table[key] = value
            self._count += 1
        return True

    def lookup_int(self, version: int, value: int) -> Optional[Tuple[int, T]]:
        """Longest match for an address given as an integer: `(prefix length, value)`."""
        bits = 32 if version == 4 else 128
        by_length = self._tables[version]
        for prefix in self._lengths[version]:
            found = by_length[prefix].get(value >> (bits - prefix))
            if found is not None:
                return prefix, found
        return None

    def lookup(self, address: Any) -> Optional[T]:
        """The value of the most specific network that contains the address, or None."""
        parsed = parse_ip(address)
        if parsed is None:
            return None
        found = self.lookup_int(parsed[0], parsed[1])
        return None if found is None else found[1]

    def lookup_network(self, address: Any) -> Optional[Tuple[str, T]]:
        """Like `lookup`, and also says which network matched: `(cidr text, value)`."""
        parsed = parse_ip(address)
        if parsed is None:
            return None
        version, value = parsed
        found = self.lookup_int(version, value)
        if found is None:
            return None
        bits = 32 if version == 4 else 128
        shift = bits - found[0]
        return format_network(version, (value >> shift) << shift, found[0]), found[1]

    def items(self) -> Iterator[Tuple[str, T]]:
        """Every stored network as `(cidr text, value)`, IPv4 first, widest first."""
        for version in (4, 6):
            bits = 32 if version == 4 else 128
            for prefix in sorted(self._tables[version]):
                table = self._tables[version][prefix]
                for key in sorted(table):
                    yield format_network(version, key << (bits - prefix), prefix), table[key]
