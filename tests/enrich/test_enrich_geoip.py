"""The `geoip` and `lookup` steps, against databases and tables written in the test."""

import json

import pytest

from enrich_mmdb_writer import build
from trailgrep.enrich.geoip import GeoIP, ecs_fields
from trailgrep.enrich.tables import LookupTableStore, TableHandle
from trailgrep.ingest.transforms import TransformError, apply_steps, compile_steps

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}

CITY = {
    "city": {"names": {"en": "Amsterdam", "nl": "Amsterdam (nl)"}},
    "continent": {"code": "EU", "names": {"en": "Europe"}},
    "country": {"iso_code": "NL", "names": {"en": "Netherlands", "nl": "Nederland"}},
    "location": {"latitude": 52.37, "longitude": 4.89, "time_zone": "Europe/Amsterdam"},
    "postal": {"code": "1012"},
    "subdivisions": [{"iso_code": "NH", "names": {"en": "North Holland"}}],
}
CITY_GEO = {
    "country_iso_code": "NL", "country_name": "Netherlands", "continent_code": "EU",
    "continent_name": "Europe", "region_iso_code": "NL-NH", "region_name": "North Holland",
    "city_name": "Amsterdam", "location": {"lat": 52.37, "lon": 4.89},
    "timezone": "Europe/Amsterdam", "postal_code": "1012",
}
COUNTRY_DE = {"country": {"iso_code": "DE", "names": {"en": "Germany"}},
              "continent": {"code": "EU", "names": {"en": "Europe"}}}
ASN = {"autonomous_system_number": 64500, "autonomous_system_organization": "Example Net"}
FLAT = {"country": "Netherlands", "country_code": "nl", "continent": "Europe",
        "continent_code": "EU", "asn": "AS64501", "as_name": "Example Transit",
        "as_domain": "example.net"}


@pytest.fixture
def store(tmp_path):
    store = LookupTableStore(tmp_path / "tables")
    store.put("city", build({"198.51.100.0/24": CITY, "203.0.113.0/24": COUNTRY_DE,
                             "2001:db8::/32": COUNTRY_DE, "10.0.0.0/8": CITY}))
    store.put("asn", build({"198.51.100.0/24": ASN, "203.0.113.0/25": ASN}))
    store.put("flat", build({"198.51.100.0/24": FLAT}, ip_version=4))
    return store


def run(steps, event, **options):
    if isinstance(steps, dict):
        steps = [steps]
    return apply_steps(compile_steps(steps, **options), event, METADATA)


# -- the field mapping -----------------------------------------------------------------


def test_ecs_fields_from_the_maxmind_layout():
    assert ecs_fields(CITY) == {"geo": CITY_GEO}
    assert ecs_fields(CITY, "nl")["geo"]["country_name"] == "Nederland"
    assert ecs_fields(CITY, "xx")["geo"]["country_name"] == "Netherlands"   # falls back to en
    assert ecs_fields(ASN) == {"as": {"number": 64500, "organization": {"name": "Example Net"}}}
    assert ecs_fields(COUNTRY_DE) == {"geo": {
        "country_iso_code": "DE", "country_name": "Germany", "continent_code": "EU",
        "continent_name": "Europe"}}
    # Only a registered country: use it.
    assert ecs_fields({"registered_country": {"iso_code": "FR"}}) == {
        "geo": {"country_iso_code": "FR"}}


def test_ecs_fields_from_the_flat_layout():
    assert ecs_fields(FLAT) == {
        "geo": {"country_iso_code": "NL", "country_name": "Netherlands", "continent_code": "EU",
                "continent_name": "Europe"},
        "as": {"number": 64501, "organization": {"name": "Example Transit"}}}
    # Rows of a CSV table are all text.
    assert ecs_fields({"country": "NL", "city": "Amsterdam", "latitude": "52.37",
                       "longitude": "4.89", "timezone": "Europe/Amsterdam", "asn": "64500",
                       "org": "Example Net", "region": "North Holland",
                       "postal_code": "1012"}) == {
        "geo": {"country_iso_code": "NL", "city_name": "Amsterdam", "region_name": "North Holland",
                "location": {"lat": 52.37, "lon": 4.89}, "timezone": "Europe/Amsterdam",
                "postal_code": "1012"},
        "as": {"number": 64500, "organization": {"name": "Example Net"}}}


@pytest.mark.parametrize("record", [
    None, "text", 5, [], {}, {"country": None}, {"country": 5}, {"country": {"iso_code": 7}},
    {"location": {"latitude": 91, "longitude": 0}}, {"location": {"latitude": "x"}},
    {"location": "here"}, {"asn": "ASxyz"}, {"asn": -5}, {"asn": "9" * 30}, {"asn": 1.5},
    {"subdivisions": []}, {"subdivisions": ["x"]}, {"subdivisions": [{}]}, {"postal": {}},
    {"city": {"names": {}}}, {"city": {"names": "x"}}, {"continent": []},
])
def test_ecs_fields_never_raises_and_leaves_out_what_is_unusable(record):
    out = ecs_fields(record)
    assert out == {} or out == {"geo": {"region_name": "x"}}
    json.dumps(out)


# -- the step --------------------------------------------------------------------------


def test_geoip_step_writes_geo_and_as_fields(store):
    step = {"type": "geoip", "tables": ["city", "asn"], "field": "client.ip", "target": "client"}
    out = run(step, {"client": {"ip": "198.51.100.7", "port": 443}}, tables=store)
    assert out == {"client": {"ip": "198.51.100.7", "port": 443, "geo": CITY_GEO,
                              "as": {"number": 64500, "organization": {"name": "Example Net"}}}}
    # In the city table only: geo but no as.
    partly = run(step, {"client": {"ip": "203.0.113.200"}}, tables=store)["client"]
    assert partly["geo"]["country_iso_code"] == "DE" and "as" not in partly
    # IPv6, and IPv4 written as IPv4-mapped IPv6.
    assert run(step, {"client": {"ip": "2001:db8::1"}}, tables=store)["client"]["geo"][
        "country_name"] == "Germany"
    assert run(step, {"client": {"ip": "::ffff:198.51.100.7"}}, tables=store)["client"]["geo"][
        "city_name"] == "Amsterdam"
    # In no table: the event is not changed.
    assert run(step, {"client": {"ip": "192.0.2.1"}}, tables=store) == {
        "client": {"ip": "192.0.2.1"}}


def test_geoip_default_fields_are_the_ecs_source_and_destination(store):
    out = run({"type": "geoip", "table": "city"},
              {"ecs": {"source": {"ip": "198.51.100.7"}, "destination": {"ip": "203.0.113.9"}}},
              tables=store)
    assert out["ecs"]["source"]["geo"] == CITY_GEO
    assert out["ecs"]["destination"]["geo"]["country_iso_code"] == "DE"
    several = {"type": "geoip", "table": "flat", "fields": {"src": "source", "dst": "dest"}}
    out = run(several, {"src": "198.51.100.1", "dst": "198.51.100.2"}, tables=store)
    assert out["source"]["as"]["number"] == 64501 and out["dest"]["geo"]["country_iso_code"] == "NL"


def test_geoip_skips_private_and_reserved_addresses(store):
    step = {"type": "geoip", "table": "city", "field": "ip", "target": "where"}
    for address in ("10.1.2.3", "192.168.1.1", "172.16.5.5", "127.0.0.1", "169.254.1.1",
                    "100.64.0.1", "224.0.0.1", "255.255.255.255", "0.0.0.0", "::1", "fe80::1",
                    "fc00::1", "ff02::1", "::ffff:10.1.2.3"):
        assert run(step, {"ip": address}, tables=store) == {"ip": address}, address
    # The database does have 10.0.0.0/8; it is used only when you ask.
    out = run(dict(step, skip_private=False), {"ip": "10.1.2.3"}, tables=store)
    assert out["where"]["geo"]["city_name"] == "Amsterdam"


@pytest.mark.parametrize("value", [
    None, "", " ", "not an address", "198.51.100", "198.51.100.300", "198.51.100.7/24", 5, True,
    1.5, {}, {"ip": "198.51.100.7"}, [], [None, 5], "198.51.100.07", "1" * 5000, "\x00", "::g",
])
def test_geoip_leaves_events_without_a_usable_address_alone(store, value):
    step = {"type": "geoip", "table": "city", "field": "ip", "target": "where"}
    assert run(step, {"ip": value}, tables=store) == {"ip": value}
    assert run(step, {}, tables=store) == {}


def test_geoip_uses_the_first_address_of_a_list_and_keeps_existing_fields(store):
    step = {"type": "geoip", "table": "city", "field": "ip", "target": "where"}
    out = run(step, {"ip": [None, "198.51.100.7", "203.0.113.9"]}, tables=store)
    assert out["where"]["geo"]["city_name"] == "Amsterdam"
    kept = run(step, {"ip": "198.51.100.7", "where": {"geo": {"city_name": "Mine", "x": 1}}},
               tables=store)["where"]["geo"]
    assert kept["city_name"] == "Mine" and kept["x"] == 1 and kept["country_iso_code"] == "NL"
    replaced = run(dict(step, overwrite=True),
                   {"ip": "198.51.100.7", "where": {"geo": {"city_name": "Mine"}}},
                   tables=store)["where"]["geo"]
    assert replaced["city_name"] == "Amsterdam"


def test_geoip_results_are_copies_so_events_do_not_share_objects(store):
    compiled = compile_steps([{"type": "geoip", "table": "city", "field": "ip",
                               "target": "where"}], tables=store)
    first = apply_steps(compiled, {"ip": "198.51.100.7"}, METADATA)
    first["where"]["geo"]["location"]["lat"] = 0
    first["where"]["geo"]["city_name"] = "changed"
    second = apply_steps(compiled, {"ip": "198.51.100.7"}, METADATA)
    assert second["where"]["geo"] == CITY_GEO


def test_geoip_language_option(store):
    step = {"type": "geoip", "table": "city", "field": "ip", "target": "w", "language": "nl"}
    assert run(step, {"ip": "198.51.100.7"}, tables=store)["w"]["geo"]["country_name"] == \
        "Nederland"


def test_geoip_from_a_file_path_and_from_a_csv_table_keyed_by_network(store, tmp_path):
    path = tmp_path / "city.mmdb"
    path.write_bytes(build({"198.51.100.0/24": CITY}))
    step = {"type": "geoip", "path": str(path), "field": "ip", "target": "w"}
    assert run(step, {"ip": "198.51.100.7"})["w"]["geo"] == CITY_GEO
    with pytest.raises(TransformError, match=r"step 1 \(geoip\): 'path': reading a file by path "
                                             r"is not allowed here"):
        compile_steps([step], allow_files=False)
    store.put("sites", b"network,country,city,asn\n198.51.100.0/25,NL,Amsterdam,64500\n",
              key_type="cidr")
    out = run({"type": "geoip", "table": "sites", "field": "ip", "target": "w"},
              {"ip": "198.51.100.7"}, tables=store)
    assert out["w"] == {"geo": {"country_iso_code": "NL", "city_name": "Amsterdam"},
                        "as": {"number": 64500}}
    store.put("plain", b"ip,country\n198.51.100.7,NL\n")
    with pytest.raises(TransformError, match="is not keyed by network"):
        compile_steps([{"type": "geoip", "table": "plain"}], tables=store)


@pytest.mark.parametrize("change,message", [
    ({"table": None}, "does not ship a GeoIP database"),
    ({"table": "missing"}, "'table': .*no lookup table"),
    ({"table": 5}, "'table' must be a lookup table name"),
    ({"tables": "city", "table": None}, None),
    ({"tables": [], "table": None}, "'tables'"),
    ({"path": "/nonexistent/geo.mmdb", "table": None}, "'path': cannot read"),
    ({"fields": {"a": "b"}, "field": "ip"}, "not both"),
    ({"fields": {}}, "'fields' must map"),
    ({"fields": ["ip"]}, "'fields' must map"),
    ({"field": "ip"}, "missing 'target'"),
    ({"target": "w"}, "missing 'field'"),
    ({"field": "ip", "target": "_geo"}, "reserved"),
    ({"cache_size": -1}, "'cache_size' must be at least 0"),
    ({"cache_size": "big"}, "'cache_size' must be a whole number"),
    ({"skip_private": "no"}, "'skip_private' must be true or false"),
    ({"language": 5}, "'language' must be text"),
    ({"database": "x"}, "unknown option 'database'"),
])
def test_geoip_refuses_bad_options(store, change, message):
    spec = dict({"type": "geoip", "table": "city"}, **change)
    spec = {key: value for key, value in spec.items() if value is not None}
    if message is None:
        compile_steps([spec], tables=store)
        return
    with pytest.raises(TransformError, match=r"step 1 \(geoip\): .*" + message):
        compile_steps([spec], tables=store)


# -- the cache -------------------------------------------------------------------------


def test_geoip_cache_is_least_recently_used(store):
    engine = GeoIP([TableHandle(store, "city").table], cache_size=3)
    for address in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):
        engine.lookup(address)
    assert engine.cache_info() == {"hits": 0, "misses": 3, "size": 3, "max_size": 3}
    engine.lookup("198.51.100.1")                      # a hit, and now the most recent
    engine.lookup("198.51.100.4")                      # pushes out .2, the least recent
    assert engine.cache_info() == {"hits": 1, "misses": 4, "size": 3, "max_size": 3}
    engine.lookup("198.51.100.1")
    engine.lookup("198.51.100.3")
    assert engine.cache_info()["hits"] == 3
    engine.lookup("198.51.100.2")                      # was pushed out: a miss again
    assert engine.cache_info()["misses"] == 5
    # Misses, private addresses and junk are remembered too, so they cost one lookup.
    for address in ("192.0.2.1", "192.0.2.1", "10.0.0.1", "10.0.0.1", "junk", "junk"):
        assert engine.lookup(address) is None
    assert engine.cache_info()["hits"] == 6
    assert engine.lookup(None) is None and engine.lookup(5) is None


def test_geoip_cache_can_be_turned_off(store):
    engine = GeoIP([TableHandle(store, "city").table], cache_size=0)
    for _ in range(3):
        assert engine.lookup("198.51.100.7")["geo"]["city_name"] == "Amsterdam"
    assert engine.cache_info() == {"hits": 0, "misses": 3, "size": 0, "max_size": 0}


def test_geoip_follows_a_replaced_database(store):
    handle = TableHandle(store, "city", refresh_seconds=0)
    engine = GeoIP([handle.table], cache_size=100)
    assert engine.lookup("198.51.100.7")["geo"]["country_iso_code"] == "NL"
    assert engine.lookup("192.0.2.1") is None
    store.put("city", build({"198.51.100.0/24": COUNTRY_DE, "192.0.2.0/24": CITY}))
    # A new address makes the engine notice the new database and forget old answers.
    assert engine.lookup("192.0.2.2")["geo"]["country_iso_code"] == "NL"
    assert engine.lookup("198.51.100.7")["geo"]["country_iso_code"] == "DE"
    assert engine.lookup("192.0.2.1")["geo"]["city_name"] == "Amsterdam"


def test_geoip_notices_a_replaced_database_even_when_every_address_is_cached(store):
    handle = TableHandle(store, "city", refresh_seconds=0)
    engine = GeoIP([handle.table], cache_size=100)
    assert engine.lookup("198.51.100.7")["geo"]["country_iso_code"] == "NL"
    store.put("city", build({"198.51.100.0/24": COUNTRY_DE}))
    seen = set()
    for _ in range(3000):
        seen.add(engine.lookup("198.51.100.7")["geo"]["country_iso_code"])
    assert seen == {"NL", "DE"}
    assert engine.lookup("198.51.100.7")["geo"]["country_iso_code"] == "DE"


def test_geoip_keeps_working_when_the_table_is_deleted(store):
    compiled = compile_steps([{"type": "geoip", "table": "city", "field": "ip", "target": "w"}],
                             tables=store)
    compiled[0].geoip.getters[0].__self__.refresh_seconds = 0
    assert "w" in apply_steps(compiled, {"ip": "198.51.100.7"}, METADATA)
    store.delete("city")
    assert apply_steps(compiled, {"ip": "198.51.100.8"}, METADATA)["w"]["geo"] == CITY_GEO


# -- the lookup step -------------------------------------------------------------------

ASSETS = (b"network,owner,team,notes\n"
          b"198.51.100.0/24,alice,payments,\n"
          b"198.51.100.64/26,bob,search,lab range\n"
          b"203.0.113.9,carol,infra,single host\n")
USERS = (b"email,department,manager\n"
         b"Alice@Example.com,Payments,dana@example.com\n"
         b"bob@example.com,Search,\n")


@pytest.fixture
def tables(tmp_path):
    store = LookupTableStore(tmp_path / "tables")
    store.put("assets", ASSETS, key_type="cidr")
    store.put("users", USERS)
    store.put("users_ci", USERS, key_type="ci")
    store.put("ports", b'{"port": 22, "service": "ssh", "risky": true}\n'
                       b'{"port": 443, "service": "https", "detail": {"tls": true}}\n',
              key_column="port")
    store.put("city", build({"198.51.100.0/24": CITY}))
    return store


def test_lookup_copies_the_row_under_the_target(tables):
    step = {"type": "lookup", "table": "users", "field": "user", "target": "directory"}
    assert run(step, {"user": "bob@example.com"}, tables=tables) == {
        "user": "bob@example.com", "directory": {"department": "Search"}}   # no empty cells
    # An exact table is case-sensitive; a `ci` table, or `match: ci`, is not.
    assert run(step, {"user": "alice@example.com"}, tables=tables) == {"user": "alice@example.com"}
    assert run(dict(step, table="users_ci"), {"user": "ALICE@example.com"}, tables=tables)[
        "directory"]["department"] == "Payments"
    assert run(dict(step, match="ci"), {"user": "ALICE@example.com"}, tables=tables)[
        "directory"]["department"] == "Payments"


def test_lookup_by_network_takes_the_longest_prefix(tables):
    step = {"type": "lookup", "table": "assets", "field": "ip", "target": "asset"}
    assert run(step, {"ip": "198.51.100.70"}, tables=tables)["asset"] == {
        "owner": "bob", "team": "search", "notes": "lab range"}
    assert run(step, {"ip": "198.51.100.7"}, tables=tables)["asset"]["owner"] == "alice"
    assert run(step, {"ip": "203.0.113.9"}, tables=tables)["asset"]["owner"] == "carol"
    assert run(step, {"ip": "203.0.113.10"}, tables=tables) == {"ip": "203.0.113.10"}
    # A list of addresses: the first one that is in the table.
    assert run(step, {"ip": ["192.0.2.1", "203.0.113.9"]}, tables=tables)["asset"]["team"] == \
        "infra"


def test_lookup_output_picks_columns(tables):
    listed = {"type": "lookup", "table": "assets", "field": "ip", "target": "asset",
              "output": ["owner"]}
    assert run(listed, {"ip": "198.51.100.70"}, tables=tables)["asset"] == {"owner": "bob"}
    mapped = {"type": "lookup", "table": "assets", "field": "ip",
              "output": {"owner": "asset.owner", "team": "labels.team"}}
    assert run(mapped, {"ip": "198.51.100.70", "labels": {"team": "mine"}}, tables=tables) == {
        "ip": "198.51.100.70", "asset": {"owner": "bob"}, "labels": {"team": "mine"}}
    assert run(dict(mapped, overwrite=True), {"ip": "198.51.100.70", "labels": {"team": "mine"}},
               tables=tables)["labels"]["team"] == "search"


def test_lookup_another_key_column_and_json_lines(tables):
    by_manager = {"type": "lookup", "table": "users", "field": "boss", "column": "manager",
                  "target": "report"}
    assert run(by_manager, {"boss": "dana@example.com"}, tables=tables)["report"] == {
        "email": "Alice@Example.com", "department": "Payments"}
    ports = {"type": "lookup", "table": "ports", "field": "dport", "target": "port"}
    # Rows of a JSON lines table are text too, and nested objects are dotted columns.
    assert run(ports, {"dport": 22}, tables=tables)["port"] == {"service": "ssh", "risky": "true"}
    assert run(ports, {"dport": "443"}, tables=tables)["port"] == {
        "service": "https", "detail.tls": "true"}
    assert run(ports, {"dport": 8080}, tables=tables) == {"dport": 8080}


def test_lookup_in_an_mmdb_table(tables):
    step = {"type": "lookup", "table": "city", "field": "ip", "target": "db"}
    assert run(step, {"ip": "198.51.100.7"}, tables=tables)["db"] == CITY
    flat = dict(step, output={"country.iso_code": "country", "location.latitude": "lat"})
    del flat["target"]
    assert run(flat, {"ip": "198.51.100.7"}, tables=tables) == {
        "ip": "198.51.100.7", "country": "NL", "lat": 52.37}
    assert run(step, {"ip": "nope"}, tables=tables) == {"ip": "nope"}


def test_lookup_from_a_file_path(tmp_path):
    path = tmp_path / "users.csv"
    path.write_bytes(USERS)
    step = {"type": "lookup", "path": str(path), "field": "user", "target": "d", "match": "ci"}
    assert run(step, {"user": "BOB@EXAMPLE.COM"})["d"] == {"department": "Search"}
    with pytest.raises(TransformError, match=r"step 1 \(lookup\): 'path': reading a file by path "
                                             r"is not allowed here"):
        compile_steps([step], allow_files=False)


@pytest.mark.parametrize("value", [None, "", {}, [], [None, {}], {"user": "bob@example.com"},
                                   "\x00", 1.5, True, "x" * 10000])
def test_lookup_never_raises_on_odd_keys(tables, value):
    for table in ("users", "users_ci", "assets", "ports", "city"):
        step = {"type": "lookup", "table": table, "field": "k", "target": "out"}
        assert run(step, {"k": value}, tables=tables) == {"k": value}


@pytest.mark.parametrize("change,message", [
    ({"table": None}, "give 'table' .* or 'path'"),
    ({"path": "/tmp/x.csv"}, "one of the two"),
    ({"table": "missing"}, "'table': .*no lookup table"),
    ({"field": None}, "missing 'field'"),
    ({"target": None}, "give 'target'"),
    ({"target": "_x"}, "reserved"),
    ({"column": "nope"}, "no column 'nope'"),
    ({"column": 5}, "'column' must be text"),
    ({"match": "fuzzy"}, "'match' must be one of"),
    ({"output": ["nope"]}, "'output': the table has no column 'nope'"),
    ({"output": {"owner": "_x"}}, "reserved"),
    ({"output": {"": "x"}}, "'output' must map column names"),
    ({"output": 5}, "'output'"),
    ({"overwrite": "yes"}, "'overwrite' must be true or false"),
    ({"default": "x"}, "unknown option 'default'"),
])
def test_lookup_refuses_bad_options(tables, change, message):
    spec = dict({"type": "lookup", "table": "assets", "field": "ip", "target": "asset"}, **change)
    spec = {key: value for key, value in spec.items() if value is not None}
    with pytest.raises(TransformError, match=r"step 1 \(lookup\): .*" + message):
        compile_steps([spec], tables=tables)


def test_lookup_error_names_the_directory_tables_are_read_from(tmp_path):
    with pytest.raises(TransformError) as caught:
        compile_steps([{"type": "lookup", "table": "nope", "field": "a", "target": "b"}],
                      tables=str(tmp_path / "empty"))
    assert str(tmp_path / "empty") in str(caught.value)


def test_lookup_reads_the_default_store_from_the_environment(tmp_path, monkeypatch):
    LookupTableStore(tmp_path / "data" / "lookups").put("users", USERS)
    monkeypatch.delenv("TRAILGREP_LOOKUP_DIR", raising=False)
    monkeypatch.setenv("TRAILGREP_DATA_DIR", str(tmp_path / "data"))
    step = {"type": "lookup", "table": "users", "field": "user", "target": "d"}
    assert run(step, {"user": "bob@example.com"})["d"]["department"] == "Search"
