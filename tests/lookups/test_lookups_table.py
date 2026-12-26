"""The service as the `lookups` mapping: handles, key lookups, the cache and its bound."""

import pytest

from trailgrep.enrich import tables as reader
from trailgrep.lookups import LookupTable, TableCache
from trailgrep.lookups.table import estimate_memory

from lookups_testlib import ASSETS, ASSETS_V2, USERS, make_service, many_rows


@pytest.fixture
def service(tmp_path):
    made = make_service(tmp_path)
    yield made
    made.store.close()


@pytest.fixture
def reads(monkeypatch):
    """Counts how often a CSV table file is read from disk."""
    seen = []
    real = reader.read_csv

    def counting(source, name="table"):
        seen.append(name)
        return real(source, name)

    monkeypatch.setattr("trailgrep.lookups.service.read_csv", counting)
    return seen


# -- the mapping -----------------------------------------------------------------------------

def test_the_service_is_the_lookups_mapping(service):
    service.put("assets", ASSETS, key_type="cidr")
    assert "assets" in service and "nothing" not in service
    assert 7 not in service and None not in service and "../etc" not in service
    table = service["assets"]
    assert isinstance(table, LookupTable)
    assert service.get("assets").name == "assets"
    assert service.get("nothing") is None and service.get("nothing", "x") == "x"
    with pytest.raises(KeyError):
        service["nothing"]
    assert "assets" in service.keys() and "country_codes" in service.keys()
    assert list(service) == service.keys() and len(service) == len(service.keys())
    assert dict(service.items())["assets"].name == "assets"
    assert [item.name for item in service.values()] == service.keys()
    import collections.abc
    assert isinstance(service, collections.abc.Mapping)    # the server checks for this
    assert service.query_tables() is service
    assert hash(service) == hash(service) and service == service
    # `trailgrep.query.execute` copies the mapping with dict(); that must not read any file.
    copied = dict(service)
    assert sorted(copied) == service.keys()
    assert service.cache_stats()["loads"] == 0


def test_a_table_object_has_rows_lookup_key_and_columns(service):
    service.put("assets", ASSETS, key_type="cidr")
    table = service["assets"]
    assert table.key == "ip" and table.key_column == "ip" and table.key_type == "cidr"
    assert table.columns == ["ip", "owner", "team"]
    assert len(table) == 3 and table.row_count == 3 and table.builtin is False
    assert list(table.rows()) == [
        {"ip": "198.51.100.7", "owner": "ana", "team": "web"},
        {"ip": "198.51.100.0/24", "owner": "ben", "team": "platform"},
        {"ip": "203.0.113.0/24", "owner": "chi", "team": "data"}]
    assert table.lookup("198.51.100.7") == {"ip": "198.51.100.7", "owner": "ana", "team": "web"}
    assert "assets" in repr(table)


def test_handles_are_lazy(service, reads):
    service.put("assets", ASSETS)
    table = service["assets"]
    assert (table.columns, table.key, len(table)) == (["ip", "owner", "team"], "ip", 3)
    assert reads == [] and service.cache_stats()["tables"] == 0
    table.lookup("198.51.100.7")
    assert reads == ["assets"]


# -- key lookups -----------------------------------------------------------------------------

def test_cidr_keys_match_by_longest_prefix(service):
    service.put("nets", b"cidr,zone\n"
                        b"198.51.100.0/24,office\n"
                        b"198.51.100.128/25,lab\n"
                        b"198.51.100.200/32,printer\n"
                        b"0.0.0.0/0,internet\n"
                        b"2001:db8::/32,docs\n"
                        b"2001:db8:1::/48,docs-one\n", key_type="cidr")
    table = service["nets"]
    assert table.lookup("198.51.100.5")["zone"] == "office"
    assert table.lookup("198.51.100.130")["zone"] == "lab"
    assert table.lookup("198.51.100.200")["zone"] == "printer"
    assert table.lookup("203.0.113.9")["zone"] == "internet"
    assert table.lookup("2001:db8:1::5")["zone"] == "docs-one"
    assert table.lookup("2001:db8:2::5")["zone"] == "docs"
    assert table.lookup("2001:db9::1") is None
    assert table.lookup("not an ip") is None and table.lookup(None) is None


def test_a_single_address_is_a_network_of_one(service):
    service.put("assets", ASSETS, key_type="cidr")
    table = service["assets"]
    assert table.lookup("198.51.100.7")["owner"] == "ana"      # the /32 wins over the /24
    assert table.lookup("198.51.100.8")["owner"] == "ben"
    assert table.lookup("192.0.2.1") is None


def test_an_exact_table_does_not_match_networks(service):
    service.put("assets", ASSETS)
    table = service["assets"]
    assert table.key_type == "exact"
    assert table.lookup("198.51.100.7")["owner"] == "ana"
    assert table.lookup("198.51.100.8") is None
    assert table.lookup("198.51.100.0/24")["owner"] == "ben"


def test_case_insensitive_keys_are_an_option(service):
    service.put("users", USERS)
    assert service["users"].lookup("Ana@Example.com")["department"] == "finance"
    assert service["users"].lookup("ana@example.com") is None
    service.put("users", USERS, key_type="ci")
    table = service["users"]
    assert table.key_type == "ci"
    assert table.lookup("ana@example.com")["department"] == "finance"
    assert table.lookup("ANA@EXAMPLE.COM")["department"] == "finance"
    assert table.lookup("BEN@example.com")["department"] == "security"
    assert table.lookup("  ben@example.com ")["department"] == "security"
    assert table.lookup("cat@example.com") is None


def test_the_first_row_wins_for_a_repeated_key(service):
    service.put("dupes", b"host,owner\nweb-1,ana\nweb-1,ben\n")
    assert service["dupes"].lookup("web-1")["owner"] == "ana"


def test_numbers_and_booleans_are_looked_up_as_text(service):
    service.put("ports", b"port,service\n443,https\n22,ssh\n")
    assert service["ports"].lookup(443)["service"] == "https"
    assert service["ports"].lookup({"a": 1}) is None


# -- the cache -------------------------------------------------------------------------------

def test_a_table_is_read_from_disk_once_per_version(service, reads):
    service.put("big", many_rows(5000))
    table = service["big"]
    for number in range(0, 5000, 250):
        assert table.lookup("host-%06d" % number)["owner"] == "owner-%d" % (number % 7)
    assert service["big"].lookup("host-004999")["owner"] == "owner-1"   # another handle
    assert sum(1 for _ in service["big"].rows()) == 5000
    assert service.rows("big", 10, 2)["items"][0]["host"] == "host-000010"
    assert reads == ["big"]
    stats = service.cache_stats()
    assert stats["loads"] == 1 and stats["tables"] == 1 and stats["hits"] >= 20
    service.put("big", many_rows(5000, start=1))
    assert service["big"].lookup("host-005000") is not None
    assert reads == ["big", "big"]
    assert service.cache_stats()["tables"] == 1     # the old version was let go


def test_the_key_index_is_built_once(service, monkeypatch):
    built = []
    real = reader._Index.__init__

    def counting(self, rows, column, key_type):
        built.append((column, key_type))
        real(self, rows, column, key_type)

    monkeypatch.setattr(reader._Index, "__init__", counting)
    service.put("big", many_rows(2000))
    table = service["big"]
    for number in range(200):
        table.lookup("host-%06d" % number)
    service["big"].lookup("host-000001")
    assert built == [("host", "exact")]


def test_memory_is_bounded_and_the_table_used_longest_ago_goes_first(tmp_path, reads):
    one_table = estimate_memory(len(many_rows(1000)), 1000, 2)
    service = make_service(tmp_path, cache_bytes=int(one_table * 2.5))
    try:
        for name in ("t1", "t2", "t3"):
            service.put(name, many_rows(1000))
        service["t1"].lookup("host-000001")
        service["t2"].lookup("host-000001")
        assert service.cache_stats()["tables"] == 2 and service.cache_stats()["evictions"] == 0
        service["t1"].lookup("host-000002")          # t1 is now the most recently used
        service["t3"].lookup("host-000001")          # over the limit: t2 goes
        stats = service.cache_stats()
        assert stats["tables"] == 2 and stats["evictions"] == 1
        assert stats["bytes"] <= stats["max_bytes"] == int(one_table * 2.5)
        assert sorted(item.split("@")[0] for item in stats["loaded"]) == ["t1", "t3"]
        assert reads == ["t1", "t2", "t3"]
        service["t2"].lookup("host-000001")          # read again, t1 goes
        assert reads == ["t1", "t2", "t3", "t2"]
        assert sorted(item.split("@")[0] for item in service.cache_stats()["loaded"]) == [
            "t2", "t3"]
    finally:
        service.store.close()


def test_a_table_over_the_whole_budget_is_still_kept_while_it_is_the_last_used(tmp_path, reads):
    service = make_service(tmp_path, cache_bytes=1000)
    try:
        service.put("big", many_rows(2000))
        table = service["big"]
        for number in range(50):
            table.lookup("host-%06d" % number)
        assert reads == ["big"]
        stats = service.cache_stats()
        assert stats["tables"] == 1 and stats["bytes"] > stats["max_bytes"]
        service.put("other", many_rows(10))
        service["other"].lookup("host-000001")
        assert [item.split("@")[0] for item in service.cache_stats()["loaded"]] == ["other"]
    finally:
        service.store.close()


def test_table_cache_accounting():
    cache = TableCache(100)
    cache.put(("a", "1"), "table a", 60)
    cache.put(("b", "1"), "table b", 30)
    assert cache.get(("a", "1")) == "table a" and cache.get(("c", "1")) is None
    cache.put(("c", "1"), "table c", 40)             # 130 > 100: b is the oldest
    assert cache.get(("b", "1")) is None
    assert cache.stats()["bytes"] == 100 and cache.stats()["evictions"] == 1
    cache.put(("a", "2"), "table a2", 10)            # a@1 goes, the rest fits
    assert cache.stats()["bytes"] == 50
    cache.discard("a", keep="2")
    assert cache.get(("a", "2")) == "table a2"
    cache.discard("a")
    assert cache.get(("a", "2")) is None and cache.stats()["bytes"] == 40
    cache.clear()
    assert cache.stats()["tables"] == 0 and cache.stats()["bytes"] == 0
    assert estimate_memory(1000, 10, 2) == 1000 + 10 * (360 + 112)


# -- pages of rows ---------------------------------------------------------------------------

def test_rows_pages_and_search(service):
    service.put("assets", ASSETS + b"203.0.113.50,Ana,data\n")
    page = service.rows("assets", 0, 2)
    assert [row["owner"] for row in page["items"]] == ["ana", "ben"]
    assert (page["total"], page["offset"], page["limit"], page["next"]) == (4, 0, 2, "2")
    assert page["columns"] == ["ip", "owner", "team"]
    last = service.rows("assets", 2, 2)
    assert [row["owner"] for row in last["items"]] == ["chi", "Ana"] and last["next"] is None
    found = service.rows("assets", 0, 10, "ANA")
    assert [row["ip"] for row in found["items"]] == ["198.51.100.7", "203.0.113.50"]
    assert found["total"] == 2
    assert service.rows("assets", 0, 10, "data")["total"] == 2
    assert service.rows("assets", 50, 10)["items"] == []
    assert service.rows("assets", 0, 99999)["limit"] == 1000
    with pytest.raises(Exception) as caught:
        service.rows("nothing")
    assert caught.value.status == 404


def test_replaced_content_is_what_a_page_shows(service):
    service.put("assets", ASSETS)
    assert service.rows("assets")["total"] == 3
    service.put("assets", ASSETS_V2)
    assert [row["owner"] for row in service.rows("assets")["items"]] == ["dee", "eli"]


# -- repair ----------------------------------------------------------------------------------

def test_reconcile_gives_a_table_written_by_the_file_layer_its_record(service):
    service.files.put("feed", b"ip,list\n203.0.113.5,blocked\n", kind="csv", key_type="cidr")
    assert "feed" not in service
    assert service.reconcile() == 1
    info = service.info("feed")
    assert info["rows"] == 1 and info["key_type"] == "cidr" and info["version"] == 1
    assert service["feed"].lookup("203.0.113.5")["list"] == "blocked"
    assert service.reconcile() == 0
    service.files.put("feed", b"ip,list\n203.0.113.6,blocked\n", kind="csv", key_type="cidr")
    assert service.tick()["reconciled"] == 1
    assert service.info("feed")["version"] == 2
    assert service["feed"].lookup("203.0.113.6") is not None


def test_an_unreadable_table_file_is_a_plain_error(service):
    import os
    saved = service.put("assets", ASSETS)
    os.remove(os.path.join(service.root, "assets", "data-%s.csv" % saved["content_version"]))
    with pytest.raises(Exception) as caught:
        service["assets"].lookup("198.51.100.7")
    assert caught.value.status == 500 and caught.value.code == "lookup_table_unreadable"
    assert "Upload it again" in caught.value.message


def test_ingest_enrichment_reads_the_same_table_through_the_file_layer(service):
    # `service.files` is what ingest hands to its enrichment steps.
    service.put("assets", ASSETS)
    assert service.files.get("assets").lookup("198.51.100.9") is None        # exact keys
    service.update("assets", {"key_type": "cidr"})
    assert service.files.info("assets").key_type == "cidr"
    assert service.files.get("assets").lookup("198.51.100.9")["owner"] == "ben"
    service.put("assets", ASSETS_V2)
    assert service.files.get("assets").lookup("203.0.113.5")["owner"] == "eli"
    service.rollback("assets")
    assert service.files.get("assets").lookup("203.0.113.200")["owner"] == "chi"
