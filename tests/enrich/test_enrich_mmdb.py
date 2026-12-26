"""The MMDB reader against files built in the test by `enrich_mmdb_writer`."""

import ipaddress
import random

import pytest

from enrich_mmdb_writer import (F32, I32, MARKER, PTR, U16, U32, U64, U128, build, control,
                                pointer_bytes)
from trailgrep.enrich.mmdb import MmdbError, MmdbReader, flatten_record

NL = {"country": {"iso_code": "NL", "names": {"en": "Netherlands"}}}
DE = {"country": {"iso_code": "DE", "names": {"en": "Germany"}}}
US = {"country": {"iso_code": "US", "names": {"en": "United States"}}}


def reader(networks, **options):
    return MmdbReader(build(networks, **options))


# -- metadata --------------------------------------------------------------------------


def test_metadata_is_read():
    db = reader({"198.51.100.0/24": NL}, ip_version=4, record_size=28, database_type="Geo-Test")
    assert db.metadata["database_type"] == "Geo-Test"
    assert db.metadata["ip_version"] == 4 and db.ip_version == 4
    assert db.metadata["record_size"] == 28 and db.record_size == 28
    assert db.metadata["binary_format_major_version"] == 2
    assert db.metadata["build_epoch"] == 1797760801
    assert db.metadata["languages"] == ["en"]
    assert db.metadata["description"] == {"en": "Synthetic test database"}
    assert db.node_count == db.metadata["node_count"] > 0


def test_the_last_metadata_marker_wins():
    # A record may contain the marker bytes; the metadata is after the last one.
    db = reader({"198.51.100.0/24": {"blob": MARKER + b"inside a record"}}, ip_version=4)
    assert db.lookup("198.51.100.1")[0] == {"blob": MARKER + b"inside a record"}
    assert db.metadata["ip_version"] == 4


# -- search tree: every record size, both address families -----------------------------


@pytest.mark.parametrize("record_size", [24, 28, 32])
@pytest.mark.parametrize("ip_version", [4, 6])
def test_lookup_for_each_record_size_and_tree_kind(record_size, ip_version):
    db = reader({"198.51.100.0/24": NL, "203.0.113.0/25": DE, "203.0.113.128/25": US},
                ip_version=ip_version, record_size=record_size)
    assert db.lookup("198.51.100.0") == (NL, 24)
    assert db.lookup("198.51.100.255") == (NL, 24)
    assert db.lookup("203.0.113.5") == (DE, 25)
    assert db.lookup("203.0.113.200") == (US, 25)
    assert db.lookup("198.51.101.0") is None
    assert db.lookup("192.0.2.1") is None


@pytest.mark.parametrize("record_size", [24, 28, 32])
def test_ipv6_addresses_and_ipv4_inside_an_ipv6_tree(record_size):
    db = reader({"2001:db8::/32": NL, "2001:db8:ff00::/40": DE, "198.51.100.0/24": US},
                ip_version=6, record_size=record_size)
    # The /40 inside the /32 splits it: the tree keeps the halves, not the original prefix.
    assert db.lookup("2001:db8::1") == (NL, 33)
    assert db.lookup("2001:db8:ff12::9") == (DE, 40)
    assert db.lookup("2001:db9::1") is None
    # IPv4 lives under ::/96; the prefix is reported in IPv4 terms.
    assert db.lookup("198.51.100.77") == (US, 24)
    assert db.lookup("::ffff:198.51.100.77") == (US, 24)   # IPv4-mapped form
    assert db.lookup("198.51.99.1") is None


def test_ipv4_aliases_in_an_ipv6_tree_are_found_and_listed_once():
    db = reader({"198.51.100.0/24": NL, "2001:db8::/32": DE}, ip_version=6, alias_ipv4=True)
    assert db.lookup("198.51.100.9") == (NL, 24)
    assert sorted(db.networks()) == [("198.51.100.0/24", NL), ("2001:db8::/32", DE)]


def test_an_ipv6_address_in_an_ipv4_database_has_no_data():
    db = reader({"198.51.100.0/24": NL}, ip_version=4)
    assert db.lookup("2001:db8::1") is None
    assert db.lookup("::ffff:198.51.100.3") == (NL, 24)


@pytest.mark.parametrize("record_size,padding", [(28, 17 * 1024 * 1024), (32, 17 * 1024 * 1024)])
def test_records_that_need_more_than_24_bits(record_size, padding):
    # 17 MB of filler pushes the data offsets past 2**24, so the 28-bit middle nibble
    # and the fourth byte of 32-bit records carry real bits.
    db = reader({"198.51.100.0/24": NL, "203.0.113.0/24": DE}, ip_version=4,
                record_size=record_size, padding=padding)
    assert db.lookup("198.51.100.1") == (NL, 24)
    assert db.lookup("203.0.113.1") == (DE, 24)
    assert db.lookup("192.0.2.1") is None


def test_a_single_network_covering_everything():
    db = reader({"0.0.0.0/0": NL}, ip_version=4)
    assert db.lookup("198.51.100.1") == (NL, 1)   # both halves of the root hold the record
    assert db.lookup("8.8.8.8") == (NL, 1)


def test_host_routes_and_nested_networks():
    db = reader({"198.51.100.0/24": NL, "198.51.100.64/26": DE, "198.51.100.77/32": US},
                ip_version=4)
    assert db.lookup("198.51.100.77") == (US, 32)
    assert db.lookup("198.51.100.76")[0] == DE
    assert db.lookup("198.51.100.1")[0] == NL
    assert db.lookup("198.51.100.200")[0] == NL


def test_random_networks_agree_with_a_linear_scan():
    rng = random.Random(7)
    networks = {}
    for index in range(300):
        prefix = rng.choice([8, 12, 16, 20, 24, 28, 32])
        base = rng.getrandbits(32) >> (32 - prefix) << (32 - prefix)
        networks["%s/%d" % (ipaddress.IPv4Address(base), prefix)] = {"n": index}
    for record_size in (24, 28, 32):
        db = reader(networks, ip_version=6, record_size=record_size)
        parsed = [(ipaddress.ip_network(name), value) for name, value in networks.items()]
        for _ in range(500):
            if rng.random() < 0.7:  # mostly addresses near a stored network
                net = rng.choice(parsed)[0]
                address = ipaddress.IPv4Address(
                    int(net.network_address) + rng.randrange(net.num_addresses))
            else:
                address = ipaddress.IPv4Address(rng.getrandbits(32))
            best = None
            for net, value in parsed:
                if address in net and (best is None or net.prefixlen > best[0].prefixlen):
                    best = (net, value)
            found = db.lookup(str(address))
            assert (found[0] if found else None) == (best[1] if best else None), str(address)


# -- data section: every type ----------------------------------------------------------


def test_every_data_type_decodes():
    record = {
        "text": "Zürich ☃", "empty": "", "double": 52.37, "float": F32(1.5),
        "bytes": b"\x00\x01\xff", "u16": U16(65535), "u16_zero": U16(0), "u32": U32(4294967295),
        "u64": U64(2 ** 64 - 1), "u128": U128(2 ** 128 - 1), "i32": I32(-42),
        "i32_min": I32(-2147483648), "i32_positive": I32(7), "yes": True, "no": False,
        "list": ["a", U16(2), {"deep": [1.25, False]}], "map": {"a": {"b": {"c": "d"}}},
        "empty_map": {}, "empty_list": [],
    }
    db = reader({"198.51.100.0/24": record}, ip_version=4)
    found, prefix = db.lookup("198.51.100.5")
    assert prefix == 24
    assert found == {
        "text": "Zürich ☃", "empty": "", "double": 52.37, "float": 1.5,
        "bytes": b"\x00\x01\xff", "u16": 65535, "u16_zero": 0, "u32": 4294967295,
        "u64": 2 ** 64 - 1, "u128": 2 ** 128 - 1, "i32": -42, "i32_min": -2147483648,
        "i32_positive": 7, "yes": True, "no": False,
        "list": ["a", 2, {"deep": [1.25, False]}], "map": {"a": {"b": {"c": "d"}}},
        "empty_map": {}, "empty_list": [],
    }
    assert type(found["yes"]) is bool and type(found["double"]) is float


@pytest.mark.parametrize("length", [0, 1, 28, 29, 30, 284, 285, 286, 65820, 65821, 65822, 70000])
def test_string_lengths_around_every_size_boundary(length):
    text = "x" * length
    db = reader({"198.51.100.0/24": {"s": text, "after": "ok"}}, ip_version=4)
    assert db.lookup("198.51.100.1")[0] == {"s": text, "after": "ok"}


def test_a_map_with_more_than_28_keys_and_a_long_array():
    record = {"k%02d" % index: index for index in range(40)}
    record["items"] = list(range(300))
    db = reader({"198.51.100.0/24": record}, ip_version=4)
    assert db.lookup("198.51.100.1")[0] == record


@pytest.mark.parametrize("size,padding", [(0, 0), (1, 3000), (2, 600000), (3, 0), (3, 600000)])
def test_pointers_of_every_size(size, padding):
    shared = {"iso_code": "NL", "names": {"en": "Netherlands"}}
    record = {"country": PTR(shared, size), PTR("key-by-pointer", size): "value",
              "list": [PTR("key-by-pointer", size), PTR(shared, size)]}
    db = reader({"198.51.100.0/24": record}, ip_version=4, padding=padding,
                pointer_targets=("key-by-pointer", shared))
    found = db.lookup("198.51.100.1")[0]
    assert found == {"country": shared, "key-by-pointer": "value",
                     "list": ["key-by-pointer", shared]}


def test_pointer_encoding_helper_uses_the_documented_bases():
    assert pointer_bytes(0) == b"\x20\x00" and pointer_bytes(2047) == b"\x27\xff"
    assert pointer_bytes(2048) == b"\x28\x00\x00"
    assert pointer_bytes(526335) == b"\x2f\xff\xff"
    assert pointer_bytes(526336) == b"\x30\x00\x00\x00"
    assert pointer_bytes(134744064) == b"\x38\x08\x08\x08\x00"
    assert control("string", 28) == b"\x5c" and control("string", 29) == b"\x5d\x00"
    assert control("uint64", 8) == b"\x08\x02" and control("boolean", 1) == b"\x01\x07"


def test_two_networks_with_the_same_record_share_it():
    db = reader({"198.51.100.0/24": NL, "203.0.113.0/24": NL}, ip_version=4)
    first = db.lookup("198.51.100.1")[0]
    assert first == NL and db.lookup("203.0.113.1")[0] is first


# -- listing every network -------------------------------------------------------------


def test_networks_lists_every_entry_in_cidr_form():
    entries = {"198.51.100.0/24": NL, "203.0.113.0/25": DE, "2001:db8::/32": US}
    db = reader(entries, ip_version=6, record_size=28)
    assert dict(db.networks()) == entries
    v4 = reader({"198.51.100.0/24": NL, "203.0.113.128/25": DE}, ip_version=4)
    assert list(v4.networks()) == [("198.51.100.0/24", NL), ("203.0.113.128/25", DE)]


def test_networks_splits_a_range_around_a_more_specific_one():
    db = reader({"198.51.100.0/24": NL, "198.51.100.128/25": DE}, ip_version=4)
    assert list(db.networks()) == [("198.51.100.0/25", NL), ("198.51.100.128/25", DE)]


def test_flatten_record():
    record = {"country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
              "location": {"latitude": 52.37, "accuracy_radius": 100},
              "subdivisions": [{"iso_code": "NH"}], "is_anycast": True, "raw": b"\x01\x02",
              "nothing": None}
    assert flatten_record(record) == {
        "country.iso_code": "NL", "country.names.en": "Netherlands",
        "location.latitude": "52.37", "location.accuracy_radius": "100",
        "subdivisions": '[{"iso_code":"NH"}]', "is_anycast": "true", "raw": "0102"}
    typed = flatten_record(record, as_text=False)
    assert typed["location.latitude"] == 52.37 and typed["is_anycast"] is True
    assert flatten_record("just text") == {"value": "just text"}


# -- bad input -------------------------------------------------------------------------


@pytest.mark.parametrize("address", ["", "not an ip", "198.51.100", "198.51.100.256",
                                     "198.51.100.1.2", "1e3", None, 5, ["198.51.100.1"],
                                     "198.51.100.01", "::g", " "])
def test_lookup_of_something_that_is_not_an_address_is_none(address):
    db = reader({"0.0.0.0/0": NL}, ip_version=4)
    assert db.lookup(address) is None


def test_files_that_are_not_mmdb_are_refused():
    with pytest.raises(MmdbError, match="metadata marker"):
        MmdbReader(b"ip,country\n198.51.100.1,NL\n")
    with pytest.raises(MmdbError, match="metadata marker"):
        MmdbReader(b"")
    with pytest.raises(MmdbError, match="bytes"):
        MmdbReader("text")  # type: ignore
    with pytest.raises(MmdbError, match="metadata"):
        MmdbReader(MARKER)                      # marker but nothing after it
    with pytest.raises(MmdbError, match="not a map"):
        MmdbReader(MARKER + b"\x41a")           # the metadata is a string


def test_damaged_metadata_values_are_refused():
    good = build({"198.51.100.0/24": NL}, ip_version=4)
    start = good.rfind(MARKER) + len(MARKER)

    def with_metadata(**changes):
        from enrich_mmdb_writer import DataSection
        fields = {"binary_format_major_version": U16(2), "ip_version": U16(4),
                  "node_count": U32(24), "record_size": U16(24)}
        fields.update(changes)
        fields = {key: value for key, value in fields.items() if value is not None}
        return good[:start] + DataSection().encode(fields)

    assert MmdbReader(with_metadata()).lookup("198.51.100.1")[0] == NL
    with pytest.raises(MmdbError, match="record size"):
        MmdbReader(with_metadata(record_size=U16(20)))
    with pytest.raises(MmdbError, match="ip_version"):
        MmdbReader(with_metadata(ip_version=U16(5)))
    with pytest.raises(MmdbError, match="format version"):
        MmdbReader(with_metadata(binary_format_major_version=U16(3)))
    with pytest.raises(MmdbError, match="missing"):
        MmdbReader(with_metadata(node_count=None))
    with pytest.raises(MmdbError, match="longer than the file"):
        MmdbReader(with_metadata(node_count=U32(10 ** 6)))


def test_a_truncated_or_scrambled_data_section_never_raises_from_lookup():
    good = build({"198.51.100.0/24": {"a": "x" * 50, "b": [1, 2, 3]}, "203.0.113.0/24": NL},
                 ip_version=4)
    marker = good.rfind(MARKER)
    tree_end = MmdbReader(good)._data_start
    rng = random.Random(3)
    for _ in range(200):
        damaged = bytearray(good)
        for _ in range(rng.randrange(1, 6)):
            damaged[rng.randrange(tree_end, marker)] = rng.randrange(256)
        db = MmdbReader(bytes(damaged))
        for address in ("198.51.100.1", "203.0.113.1", "192.0.2.1"):
            db.lookup(address)            # any answer is fine; an exception is not
        list(db.networks())


def test_a_pointer_loop_is_reported_as_no_data():
    # A record that is a pointer to itself: the format forbids it, a broken file may have it.
    good = build({"198.51.100.0/24": {"a": 1}}, ip_version=4)
    db = MmdbReader(good)
    record_offset = db._data_start
    damaged = bytearray(good)
    damaged[record_offset:record_offset + 2] = pointer_bytes(0, 0)
    assert MmdbReader(bytes(damaged)).lookup("198.51.100.1") is None


def test_open_reads_a_file(tmp_path):
    path = tmp_path / "geo.mmdb"
    path.write_bytes(build({"198.51.100.0/24": NL}, ip_version=4))
    assert MmdbReader.open(str(path)).lookup("198.51.100.1") == (NL, 24)
