"""IP parsing and longest-prefix matching, checked against a brute-force reference."""

import ipaddress
import random

import pytest

from trailgrep.enrich.cidr import (CidrIndex, format_ip, format_network, is_reserved, parse_ip,
                                parse_network)


@pytest.mark.parametrize("text,expected", [
    ("198.51.100.7", (4, 0xC6336407)),
    ("0.0.0.0", (4, 0)),
    ("255.255.255.255", (4, 0xFFFFFFFF)),
    (" 198.51.100.7 ", (4, 0xC6336407)),
    ("::1", (6, 1)),
    ("2001:db8::1", (6, int(ipaddress.IPv6Address("2001:db8::1")))),
    ("[2001:db8::1]", (6, int(ipaddress.IPv6Address("2001:db8::1")))),
    ("fe80::1%eth0", (6, int(ipaddress.IPv6Address("fe80::1")))),
    ("::ffff:198.51.100.7", (4, 0xC6336407)),      # IPv4-mapped counts as IPv4
    ("2001:DB8::A", (6, int(ipaddress.IPv6Address("2001:db8::a")))),
])
def test_parse_ip(text, expected):
    assert parse_ip(text) == expected


@pytest.mark.parametrize("text", [
    "", " ", "198.51.100", "198.51.100.7.1", "198.51.100.256", "198.51.100.-1", "198.51.100.07",
    "1.2.3.4a", "a.b.c.d", "1..2.3", "１.２.３.４", "::g", ":::", "2001:db8", None, 5, 1.5, True,
    ["198.51.100.7"], {"ip": "198.51.100.7"}, "198.51.100.7/24", "1234.1.1.1",
])
def test_parse_ip_rejects_what_is_not_an_address(text):
    assert parse_ip(text) is None


@pytest.mark.parametrize("text,expected", [
    ("198.51.100.0/24", (4, 0xC6336400, 24)),
    ("198.51.100.77/24", (4, 0xC6336400, 24)),        # host bits are cleared
    ("198.51.100.77", (4, 0xC633644D, 32)),
    ("0.0.0.0/0", (4, 0, 0)),
    ("2001:db8::/32", (6, 0x20010DB8 << 96, 32)),
    ("2001:db8::1", (6, (0x20010DB8 << 96) | 1, 128)),
    ("::ffff:198.51.100.0/120", (4, 0xC6336400, 24)),
    (" 203.0.113.0/25 ", (4, 0xCB007100, 25)),
])
def test_parse_network(text, expected):
    assert parse_network(text) == expected


@pytest.mark.parametrize("text", ["198.51.100.0/33", "198.51.100.0/-1", "198.51.100.0/", "/24",
                                  "198.51.100.0/2x", "2001:db8::/129", "::ffff:1.2.3.4/90",
                                  "hello/24", "198.51.100.0/24/8", None, 24])
def test_parse_network_rejects_bad_networks(text):
    assert parse_network(text) is None


def test_format_round_trips():
    assert format_ip(4, 0xC6336407) == "198.51.100.7"
    assert format_ip(6, 1) == "::1"
    assert format_network(4, 0xC6336400, 24) == "198.51.100.0/24"
    assert format_network(6, 0x20010DB8 << 96, 32) == "2001:db8::/32"


@pytest.mark.parametrize("address,reserved", [
    ("10.1.2.3", True), ("172.16.0.1", True), ("172.31.255.255", True), ("172.32.0.1", False),
    ("192.168.1.1", True), ("127.0.0.1", True), ("169.254.169.254", True), ("100.64.0.1", True),
    ("0.0.0.0", True), ("224.0.0.1", True), ("255.255.255.255", True), ("198.18.0.1", True),
    ("8.8.8.8", False), ("1.1.1.1", False), ("193.0.0.1", False),
    ("::1", True), ("::", True), ("fe80::1", True), ("fc00::1", True), ("fd12:3456::1", True),
    ("ff02::1", True), ("2606:4700::1111", False), ("2a00:1450::1", False),
])
def test_is_reserved(address, reserved):
    version, value = parse_ip(address)
    assert is_reserved(version, value) is reserved


def test_documentation_ranges_can_count_as_public():
    for address in ("192.0.2.1", "198.51.100.7", "203.0.113.200", "2001:db8::1"):
        version, value = parse_ip(address)
        assert is_reserved(version, value) is True
        assert is_reserved(version, value, documentation=False) is False
    version, value = parse_ip("10.0.0.1")
    assert is_reserved(version, value, documentation=False) is True


def test_longest_prefix_wins():
    index = CidrIndex()
    assert index.add("198.51.100.0/24", "office")
    assert index.add("198.51.100.64/26", "lab")
    assert index.add("198.51.100.77", "printer")
    assert index.add("0.0.0.0/0", "internet")
    assert index.add("2001:db8::/32", "v6 office")
    assert index.add("2001:db8:1::/48", "v6 lab")
    assert len(index) == 6
    assert index.lookup("198.51.100.77") == "printer"
    assert index.lookup("198.51.100.78") == "lab"
    assert index.lookup("198.51.100.1") == "office"
    assert index.lookup("203.0.113.1") == "internet"
    assert index.lookup("2001:db8:1::5") == "v6 lab"
    assert index.lookup("2001:db8:2::5") == "v6 office"
    assert index.lookup("2001:db9::1") is None       # no IPv6 default route was added
    assert index.lookup("::ffff:198.51.100.78") == "lab"
    assert index.lookup_network("198.51.100.78") == ("198.51.100.64/26", "lab")
    assert index.lookup_network("203.0.113.1") == ("0.0.0.0/0", "internet")
    assert index.lookup_network("nope") is None


def test_first_value_for_a_network_wins_and_bad_networks_are_refused():
    index = CidrIndex()
    assert index.add("198.51.100.0/24", "first")
    assert index.add("198.51.100.9/24", "second")      # same network once host bits clear
    assert index.lookup("198.51.100.1") == "first" and len(index) == 1
    assert index.add("not a network", "x") is False
    assert index.add("198.51.100.0/40", "x") is False
    assert index.add(None, "x") is False  # type: ignore
    assert len(index) == 1


def test_values_that_are_falsy_are_still_found():
    index = CidrIndex()
    index.add("198.51.100.0/24", 0)
    index.add("203.0.113.0/24", "")
    assert index.lookup_int(4, parse_ip("198.51.100.1")[1]) == (24, 0)
    assert index.lookup_network("203.0.113.9") == ("203.0.113.0/24", "")


@pytest.mark.parametrize("value", ["", "x", None, 7, 1.5, [], {}, "198.51.100", "999.1.1.1"])
def test_lookup_of_a_non_address_is_none(value):
    index = CidrIndex()
    index.add("0.0.0.0/0", "all")
    assert index.lookup(value) is None


def test_items_lists_every_network():
    index = CidrIndex()
    for network in ("203.0.113.0/24", "198.51.100.0/24", "198.51.100.64/26", "2001:db8::/32"):
        index.add(network, network.upper())
    assert list(index.items()) == [
        ("198.51.100.0/24", "198.51.100.0/24"), ("203.0.113.0/24", "203.0.113.0/24"),
        ("198.51.100.64/26", "198.51.100.64/26"), ("2001:db8::/32", "2001:DB8::/32")]


def _reference(networks, address):
    """The slow, obviously right answer: scan every network, keep the longest that fits."""
    best = None
    for network, value in networks:
        if address.version == network.version and address in network:
            if best is None or network.prefixlen > best[0].prefixlen:
                best = (network, value)
    return None if best is None else best[1]


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_against_brute_force_ipv4(seed):
    rng = random.Random(seed)
    index = CidrIndex()
    networks = []
    seen = set()
    for number in range(2000):
        prefix = rng.randint(0, 32) if rng.random() < 0.3 else rng.choice([8, 16, 20, 24, 28, 32])
        base = (rng.getrandbits(32) >> (32 - prefix) << (32 - prefix)) if prefix else 0
        network = ipaddress.IPv4Network((base, prefix))
        if network in seen:
            continue
        seen.add(network)
        networks.append((network, number))
        assert index.add(str(network), number)
    assert len(index) == len(networks)
    for _ in range(3000):
        if rng.random() < 0.6:
            network = rng.choice(networks)[0]
            address = ipaddress.IPv4Address(
                int(network.network_address) + rng.randrange(network.num_addresses))
        else:
            address = ipaddress.IPv4Address(rng.getrandbits(32))
        assert index.lookup(str(address)) == _reference(networks, address), str(address)


def test_against_brute_force_ipv6_and_mixed_families():
    rng = random.Random(11)
    index = CidrIndex()
    networks = []
    seen = set()
    for number in range(800):
        if rng.random() < 0.5:
            prefix = rng.choice([16, 24, 32])
            base = rng.getrandbits(32) >> (32 - prefix) << (32 - prefix)
            network = ipaddress.IPv4Network((base, prefix))
        else:
            prefix = rng.choice([16, 32, 48, 56, 64, 96, 128])
            base = (0x20010DB8 << 96 | rng.getrandbits(80)) >> (128 - prefix) << (128 - prefix)
            network = ipaddress.IPv6Network((base, prefix))
        if network in seen:
            continue
        seen.add(network)
        networks.append((network, number))
        index.add(str(network), number)
    for _ in range(2000):
        network = rng.choice(networks)[0]
        offset = rng.randrange(min(network.num_addresses, 1 << 40))
        address = ipaddress.ip_address(int(network.network_address) + offset)
        if network.version == 6 and rng.random() < 0.3:
            address = ipaddress.IPv6Address((0x20010DB8 << 96) | rng.getrandbits(80))
        assert index.lookup(str(address)) == _reference(networks, address), str(address)


def test_lookup_cost_does_not_grow_with_table_size():
    """Not a linear scan: 200,000 networks are probed as fast as 200."""
    import time

    def build(count):
        rng = random.Random(5)
        index = CidrIndex()
        for number in range(count):
            index.add("%d.%d.%d.0/24" % (rng.randrange(1, 224), rng.randrange(256),
                                         rng.randrange(256)), number)
        return index

    probes = ["%d.%d.%d.%d" % (n % 223 + 1, n * 7 % 256, n * 13 % 256, n % 256)
              for n in range(20000)]

    def cost(index):
        best = None
        for _ in range(3):
            started = time.perf_counter()
            for probe in probes:
                index.lookup(probe)
            elapsed = time.perf_counter() - started
            best = elapsed if best is None else min(best, elapsed)
        return best

    small, large = cost(build(200)), cost(build(200000))
    assert large < small * 5, (small, large)
