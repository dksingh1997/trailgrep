"""The lookup table store: put, get, list, delete, key types and atomic replace."""

import hashlib
import io
import json
import os
import threading

import pytest

from enrich_mmdb_writer import build
from trailgrep.enrich.tables import (LookupTableError, LookupTableStore, MmdbTable, RowTable,
                                  TableHandle, default_store, detect_kind, table_from_file)

ASSETS = (b"ip,owner,team,notes\n"
          b"198.51.100.0/24,alice,payments,\n"
          b"198.51.100.64/26,bob,search,lab range\n"
          b"203.0.113.9,carol,infra,single host\n")
USERS = (b"email,department,manager\n"
         b"Alice@Example.com,Payments,dana@example.com\n"
         b"bob@example.com,Search,\n"
         b"bob@example.com,Duplicate,ignored@example.com\n")
NL = {"country": {"iso_code": "NL", "names": {"en": "Netherlands"}}, "tags": ["a", "b"]}
DE = {"country": {"iso_code": "DE", "names": {"en": "Germany"}}, "asn": 64500}


@pytest.fixture
def store(tmp_path):
    return LookupTableStore(tmp_path / "tables")


# -- put and metadata ------------------------------------------------------------------


def test_put_csv_records_metadata(store):
    info = store.put("assets", ASSETS, key_column="ip", key_type="cidr",
                     description="Asset inventory", now="2026-12-20T10:00:01Z")
    assert info.name == "assets" and info.kind == "csv"
    assert info.columns == ["ip", "owner", "team", "notes"]
    assert info.rows == 3 and info.size == len(ASSETS)
    assert info.checksum == hashlib.sha256(ASSETS).hexdigest()
    assert info.updated == "2026-12-20T10:00:01.000Z"
    assert info.key_column == "ip" and info.key_type == "cidr"
    assert info.description == "Asset inventory"
    assert store.info("assets").to_dict() == info.to_dict()
    assert json.loads(json.dumps(info.to_dict()))["rows"] == 3
    with open(store.path("assets"), "rb") as handle:
        assert handle.read() == ASSETS           # the upload is kept byte for byte


def test_put_accepts_a_path_bytes_or_an_open_file(store, tmp_path):
    path = tmp_path / "users.csv"
    path.write_bytes(USERS)
    assert store.put("from-path", str(path)).rows == 3
    assert store.put("from-pathlike", path).rows == 3
    assert store.put("from-bytes", USERS).rows == 3
    assert store.put("from-file", io.BytesIO(USERS)).rows == 3
    with pytest.raises(LookupTableError, match="cannot read"):
        store.put("missing", str(tmp_path / "nope.csv"))
    with pytest.raises(LookupTableError, match="path, bytes or an open file"):
        store.put("wrong", 12345)


def test_kind_is_worked_out_from_the_content(store):
    assert store.put("a", ASSETS).kind == "csv"
    assert store.put("b", b'{"ip": "198.51.100.1", "owner": "alice"}\n').kind == "jsonl"
    assert store.put("c", build({"198.51.100.0/24": NL}, ip_version=4)).kind == "mmdb"
    assert store.put("d", b"\xef\xbb\xbf  \n{\"a\": 1}\n").kind == "jsonl"
    assert detect_kind(b"name,value\n") == "csv" and detect_kind(b' {"a":1}') == "jsonl"


def test_csv_values_are_text_and_empty_cells_are_left_out(store):
    store.put("t", b"id,count,flag,empty\n007,12,true,\n8,1.50,FALSE,\n")
    assert store.rows("t") == [{"id": "007", "count": "12", "flag": "true"},
                               {"id": "8", "count": "1.50", "flag": "FALSE"}]
    assert store.info("t").columns == ["id", "count", "flag", "empty"]


def test_csv_quoting_bom_blank_lines_and_short_rows(store):
    data = ('\ufeffname,comment\r\n"Smith, Jane","said ""hi""\nthen left"\r\n\r\n'
            'short\r\nlast,row,\r\n').encode("utf-8")
    info = store.put("t", data)
    assert info.columns == ["name", "comment"] and info.rows == 3
    assert store.rows("t") == [{"name": "Smith, Jane", "comment": 'said "hi"\nthen left'},
                               {"name": "short"}, {"name": "last", "comment": "row"}]


@pytest.mark.parametrize("data,message", [
    (b"", "the file is empty"),
    (b"\n\n", "no header row"),
    (b",,\n1,2,3\n", "no header row"),
    (b"a,,c\n1,2,3\n", "has no name"),
    (b"a,b,a\n1,2,3\n", "'a' appears twice"),
    (b"a,b\n1,2,3\n", "line 2 has 3 values but the header has 2 columns"),
    (b"a,b\n\xff\xfe,2\n", "not UTF-8"),
    (b'a,b\n"unclosed,2\n', "not valid CSV"),
])
def test_bad_csv_is_refused_with_a_clear_message(store, data, message):
    with pytest.raises(LookupTableError, match=message):
        store.put("bad", data, kind="csv")
    assert not store.exists("bad")


def test_size_cap(tmp_path):
    small = LookupTableStore(tmp_path / "t", max_bytes=64)
    assert small.put("ok", b"a,b\n1,2\n").rows == 1
    with pytest.raises(LookupTableError, match=r"larger than the limit of 64 bytes"):
        small.put("big", b"a,b\n" + b"1,2\n" * 100)
    assert not small.exists("big")
    # A failed replace leaves the table that was there.
    with pytest.raises(LookupTableError, match="larger than the limit"):
        small.put("ok", b"a,b\n" + b"3,4\n" * 100)
    assert small.rows("ok") == [{"a": "1", "b": "2"}]
    assert sorted(os.listdir(tmp_path / "t" / "ok")) == sorted(
        ["meta.json", os.path.basename(small.path("ok"))])


@pytest.mark.parametrize("name", ["", "a b", "../etc", "a/b", ".hidden", "-lead", "x" * 65,
                                  "tab\tle", None, 5, "naïve"])
def test_bad_names_are_refused(store, name):
    with pytest.raises(LookupTableError, match="invalid lookup table name"):
        store.put(name, ASSETS)
    with pytest.raises(LookupTableError):
        store.get(name)


def test_bad_options_are_refused(store):
    with pytest.raises(LookupTableError, match="unknown kind 'xlsx'"):
        store.put("t", ASSETS, kind="xlsx")
    with pytest.raises(LookupTableError, match="unknown key type 'fuzzy'"):
        store.put("t", ASSETS, key_type="fuzzy")
    with pytest.raises(LookupTableError, match="no column 'hostname' .it has: ip, owner"):
        store.put("t", ASSETS, key_column="hostname")
    with pytest.raises(LookupTableError, match="keyed by 'network'"):
        store.put("t", build({"198.51.100.0/24": NL}, ip_version=4), key_column="ip")
    with pytest.raises(LookupTableError, match="metadata marker"):
        store.put("t", ASSETS, kind="mmdb")
    assert store.list() == []


# -- JSON lines ------------------------------------------------------------------------


def test_jsonl_rows_are_flattened_to_text(store):
    data = (b'{"host": "web-1", "owner": {"name": "alice", "id": 7}, "tags": ["a", "b"]}\n'
            b'\n'
            b'{"host": "db-1", "prod": true, "cost": 1.5, "gone": null, "empty": ""}\n')
    info = store.put("hosts", data, key_column="host")
    assert info.kind == "jsonl" and info.rows == 2
    assert info.columns == ["host", "owner.name", "owner.id", "tags", "prod", "cost"]
    assert store.rows("hosts") == [
        {"host": "web-1", "owner.name": "alice", "owner.id": "7", "tags": '["a","b"]'},
        {"host": "db-1", "prod": "true", "cost": "1.5"}]
    assert store.get("hosts").lookup("db-1") == {"host": "db-1", "prod": "true", "cost": "1.5"}


@pytest.mark.parametrize("data,message", [
    (b'{"a": 1}\nnot json\n', "line 2 is not valid JSON"),
    (b'{"a": 1}\n[1, 2]\n', "line 2 is not a JSON object"),
    (b'{}\n', "no rows"),
])
def test_bad_jsonl_is_refused(store, data, message):
    with pytest.raises(LookupTableError, match=message):
        store.put("bad", data, kind="jsonl")


# -- key types -------------------------------------------------------------------------


def test_exact_keys(store):
    store.put("users", USERS)
    table = store.get("users")
    assert isinstance(table, RowTable) and len(table) == 3
    assert table.lookup("bob@example.com") == {"email": "bob@example.com",
                                               "department": "Search"}   # the first row wins
    assert table.lookup("alice@example.com") is None                     # case matters
    assert table.lookup("Alice@Example.com")["department"] == "Payments"
    for key in ("", "nobody@example.com", None, 5, 1.5, True, [], {}, ["bob@example.com"]):
        assert table.lookup(key) is None


def test_case_insensitive_keys(store):
    store.put("users", USERS, key_type="ci")
    table = store.get("users")
    for key in ("alice@example.com", "ALICE@EXAMPLE.COM", " Alice@Example.com "):
        assert table.lookup(key)["manager"] == "dana@example.com"
    assert table.lookup("carol@example.com") is None
    # The table's own key type can be overridden for one lookup, and so can the column.
    assert table.lookup("alice@example.com", key_type="exact") is None
    assert table.lookup("search", column="department", key_type="ci")["email"] == \
        "bob@example.com"
    with pytest.raises(LookupTableError, match="no column 'nope'"):
        table.lookup("x", column="nope")
    with pytest.raises(LookupTableError, match="unknown key type"):
        table.lookup("x", key_type="regex")


def test_cidr_keys_use_the_longest_prefix(store):
    store.put("assets", ASSETS, key_column="ip", key_type="cidr")
    table = store.get("assets")
    assert table.lookup("198.51.100.70")["owner"] == "bob"      # /26 beats /24
    assert table.lookup("198.51.100.5")["owner"] == "alice"
    assert table.lookup("203.0.113.9")["owner"] == "carol"      # a bare address is a /32
    assert table.lookup("203.0.113.10") is None
    assert table.lookup("::ffff:198.51.100.70")["owner"] == "bob"
    assert table.lookup("not an ip") is None
    assert table.lookup(3325256774) is None                     # a number is not an address


def test_cidr_table_with_keys_that_are_not_networks(store):
    data = (b"indicator,type\n198.51.100.0/24,cidr\nEvil.Example.com,domain\n"
            b"44D88612FEA8A8F36DE82E1278ABB02F,md5\n2001:db8::/32,cidr\n")
    store.put("iocs", data, key_type="cidr")
    table = store.get("iocs")
    assert table.lookup("198.51.100.200")["type"] == "cidr"
    assert table.lookup("2001:db8::99")["type"] == "cidr"
    assert table.lookup("evil.example.com")["type"] == "domain"
    assert table.lookup("44d88612fea8a8f36de82e1278abb02f")["type"] == "md5"
    assert table.lookup("good.example.com") is None


def test_rows_and_lookup_return_copies(store):
    store.put("users", USERS)
    table = store.get("users")
    table.lookup("bob@example.com")["department"] = "changed"
    next(iter(table.rows()))["email"] = "changed"
    assert table.lookup("bob@example.com")["department"] == "Search"
    assert store.rows("users", limit=1) == [{"email": "Alice@Example.com",
                                             "department": "Payments",
                                             "manager": "dana@example.com"}]


# -- MMDB tables -----------------------------------------------------------------------


def test_mmdb_table_rows_and_lookup(store):
    data = build({"198.51.100.0/24": NL, "2001:db8::/32": DE}, ip_version=6, record_size=28)
    info = store.put("geo", data)
    assert info.kind == "mmdb" and info.rows == 2
    assert info.key_column == "network" and info.key_type == "cidr"
    assert info.columns == ["network", "country.iso_code", "country.names.en", "tags", "asn"]
    table = store.get("geo")
    assert isinstance(table, MmdbTable)
    assert list(table.rows()) == [
        {"network": "198.51.100.0/24", "country.iso_code": "NL",
         "country.names.en": "Netherlands", "tags": '["a","b"]'},
        {"network": "2001:db8::/32", "country.iso_code": "DE",
         "country.names.en": "Germany", "asn": "64500"}]
    assert table.lookup("198.51.100.9") == {
        "network": "198.51.100.0/24", "country.iso_code": "NL",
        "country.names.en": "Netherlands", "tags": '["a","b"]'}
    assert table.record("2001:db8::5") == (DE, "2001:db8::/32")     # typed, nested
    assert table.lookup("203.0.113.1") is None and table.record("nope") is None


# -- list, delete ----------------------------------------------------------------------


def test_list_and_delete(store):
    assert store.list() == []
    store.put("zeta", USERS)
    store.put("alpha", ASSETS)
    assert [info.name for info in store.list()] == ["alpha", "zeta"]
    assert store.exists("alpha")
    assert store.delete("alpha") is True
    assert store.delete("alpha") is False
    assert [info.name for info in store.list()] == ["zeta"]
    with pytest.raises(LookupTableError, match="no lookup table named 'alpha'"):
        store.get("alpha")
    with pytest.raises(LookupTableError, match="no lookup table named 'alpha'"):
        store.info("alpha")
    assert not os.path.exists(os.path.join(store.root, "alpha"))
    os.makedirs(os.path.join(store.root, "stray-folder"))        # not a table: ignored
    assert [info.name for info in store.list()] == ["zeta"]


# -- atomic replace --------------------------------------------------------------------


def test_replace_keeps_settings_and_a_loaded_table_keeps_working(store):
    store.put("assets", ASSETS, key_column="ip", key_type="cidr", description="v1")
    old = store.get("assets")
    assert store.get("assets") is old                      # cached while unchanged
    new_data = b"ip,owner\n198.51.100.0/24,zoe\n"
    info = store.put("assets", new_data)
    assert (info.key_column, info.key_type, info.description) == ("ip", "cidr", "v1")
    new = store.get("assets")
    assert new is not old
    assert new.lookup("198.51.100.70") == {"ip": "198.51.100.0/24", "owner": "zoe"}
    # The table loaded before the replace still answers from the old rows.
    assert old.lookup("198.51.100.70")["owner"] == "bob"
    assert len(list(old.rows())) == 3
    # After a delete too.
    store.delete("assets")
    assert old.lookup("198.51.100.5")["owner"] == "alice"
    assert new.lookup("198.51.100.5")["owner"] == "zoe"


def test_replace_keeps_one_previous_file_and_removes_older_ones(store):
    folder = os.path.join(store.root, "t")
    names = []
    for value in (b"1", b"2", b"3"):
        store.put("t", b"k,v\na," + value + b"\n")
        names.append(os.path.basename(store.path("t")))
    assert sorted(os.listdir(folder)) == sorted(["meta.json", names[1], names[2]])
    # Putting the same bytes again changes nothing on disk except the update time.
    store.put("t", b"k,v\na,3\n")
    assert os.path.basename(store.path("t")) == names[2]
    assert store.rows("t") == [{"k": "a", "v": "3"}]


def test_a_reader_never_sees_a_half_written_table(store):
    """Readers loop on get() while a writer replaces the table many times."""
    def content(number):
        rows = "".join("k%d,%d\n" % (index, number) for index in range(200))
        return ("key,value\n" + rows).encode("ascii")

    store.put("t", content(0))
    failures = []
    stop = threading.Event()

    def read():
        while not stop.is_set():
            try:
                rows = store.rows("t")
                values = {row["value"] for row in rows}
                if len(rows) != 200 or len(values) != 1:
                    failures.append("mixed table: %d rows, values %r" % (len(rows), values))
            except Exception as err:  # noqa: BLE001 - any failure is the finding
                failures.append("%s: %s" % (type(err).__name__, err))

    readers = [threading.Thread(target=read) for _ in range(4)]
    for thread in readers:
        thread.start()
    for number in range(1, 60):
        store.put("t", content(number))
    stop.set()
    for thread in readers:
        thread.join()
    assert failures == []
    assert store.rows("t")[0]["value"] == "59"


def test_a_second_store_on_the_same_directory_sees_the_change(store):
    other = LookupTableStore(store.root)
    store.put("t", b"k,v\na,1\n")
    assert other.rows("t") == [{"k": "a", "v": "1"}]
    store.put("t", b"k,v\na,2\n")
    assert other.rows("t") == [{"k": "a", "v": "2"}]


def test_handle_follows_replacements_and_survives_delete(store):
    store.put("t", b"k,v\na,1\n")
    ticks = [0.0]
    handle = TableHandle(store, "t", refresh_seconds=30, clock=lambda: ticks[0])
    assert handle.table().lookup("a")["v"] == "1"
    store.put("t", b"k,v\na,2\n")
    ticks[0] = 10.0
    assert handle.table().lookup("a")["v"] == "1"       # not checked again yet
    ticks[0] = 31.0
    assert handle.table().lookup("a")["v"] == "2"
    store.delete("t")
    ticks[0] = 100.0
    assert handle.table().lookup("a")["v"] == "2"       # the last good table stays
    with pytest.raises(LookupTableError, match="no lookup table named"):
        store.handle("t")


# -- for the query engine --------------------------------------------------------------


def test_lookups_mapping_for_queries(store):
    store.put("users", USERS)
    store.put("geo", build({"198.51.100.0/24": NL}, ip_version=4))
    lookups = store.lookups()
    assert sorted(lookups) == ["geo", "users"] and len(lookups) == 2
    assert "users" in lookups and "nope" not in lookups and "../x" not in lookups
    assert lookups["users"][0]["email"] == "Alice@Example.com"
    assert lookups["users"] is lookups["users"]                  # rows are read once
    assert lookups.get("nope") is None and lookups.get("nope", []) == []
    with pytest.raises(KeyError):
        lookups["nope"]
    assert lookups["geo"] == [{"network": "198.51.100.0/24", "country.iso_code": "NL",
                               "country.names.en": "Netherlands", "tags": '["a","b"]'}]
    assert all(isinstance(value, str) for row in lookups["users"] for value in row.values())
    store.put("users", b"email\nnew@example.com\n")
    assert lookups["users"] == [{"email": "new@example.com"}]
    assert dict(lookups.items())["users"] == [{"email": "new@example.com"}]


def test_default_store_uses_the_environment(monkeypatch, tmp_path):
    monkeypatch.delenv("TRAILGREP_LOOKUP_DIR", raising=False)
    monkeypatch.setenv("TRAILGREP_DATA_DIR", str(tmp_path / "data"))
    assert default_store().root == str(tmp_path / "data" / "lookups")
    monkeypatch.setenv("TRAILGREP_LOOKUP_DIR", str(tmp_path / "elsewhere"))
    assert default_store().root == str(tmp_path / "elsewhere")
    monkeypatch.delenv("TRAILGREP_LOOKUP_DIR")
    monkeypatch.delenv("TRAILGREP_DATA_DIR")
    assert default_store().root == os.path.join("./trailgrep-data", "lookups")


def test_table_from_file(tmp_path):
    path = tmp_path / "assets.csv"
    path.write_bytes(ASSETS)
    table = table_from_file(str(path), key_type="cidr")
    assert table.lookup("198.51.100.70")["owner"] == "bob"
    geo = tmp_path / "geo.mmdb"
    geo.write_bytes(build({"198.51.100.0/24": NL}, ip_version=4))
    assert table_from_file(str(geo)).lookup("198.51.100.1")["country.iso_code"] == "NL"
    lines = tmp_path / "hosts.jsonl"
    lines.write_bytes(b'{"host": "web-1", "team": "search"}\n')
    assert table_from_file(str(lines)).lookup("web-1") == {"host": "web-1", "team": "search"}
    with pytest.raises(LookupTableError, match="cannot read"):
        table_from_file(str(tmp_path / "nope.csv"))
    with pytest.raises(LookupTableError, match="no column 'x'"):
        table_from_file(str(path), key_column="x")
    with pytest.raises(LookupTableError, match="larger than the limit"):
        table_from_file(str(path), max_bytes=10)
