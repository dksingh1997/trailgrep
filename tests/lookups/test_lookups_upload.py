"""Uploading a table: the checks, atomic replace, rollback and append."""

import json
import os

import pytest

from trailgrep.lookups import LookupsError
from trailgrep.lookups import formats

from lookups_testlib import ASSETS, ASSETS_V2, USERS, Clock, make_service, table_files


@pytest.fixture
def service(tmp_path):
    made = make_service(tmp_path)
    yield made
    made.store.close()


def _refused(call, *args, **kwargs):
    with pytest.raises(LookupsError) as caught:
        call(*args, **kwargs)
    return caught.value


# -- what an upload returns --------------------------------------------------------------

def test_upload_returns_the_metadata_and_stores_it_in_the_store(service):
    saved = service.put("assets", ASSETS, key_type="cidr", description="Who owns what",
                        actor={"id": "usr_1", "type": "user", "name": "ana"})
    assert saved["name"] == "assets"
    assert saved["columns"] == ["ip", "owner", "team"]
    assert saved["rows"] == 3
    assert saved["size_bytes"] == len(ASSETS)
    assert saved["key_column"] == "ip" and saved["key_type"] == "cidr"
    assert saved["description"] == "Who owns what"
    assert saved["updated_by"] == "usr_1"
    assert saved["updated_at"] == "2026-12-24T10:05:00.000Z"
    assert saved["version"] == 1 and saved["format"] == "csv"
    assert saved["can_rollback"] is False and saved["previous_version"] is None
    assert saved["builtin"] is False and saved["refresh"] is None
    record = service.store.get_by_unique("lookup_tables", "assets")
    assert record.id == saved["id"] and record.id.startswith("lkp")
    assert record.body["rows"] == 3 and record.body["checksum"] == saved["checksum"]


def test_tables_are_files_under_the_lookups_folder_of_the_data_dir(service, tmp_path):
    service.put("assets", ASSETS)
    assert service.root == os.path.join(str(tmp_path), "lookups")
    names = table_files(service, "assets")
    assert "meta.json" in names
    data = [name for name in names if name.startswith("data-")]
    assert len(data) == 1 and data[0].endswith(".csv")
    with open(os.path.join(service.root, "assets", data[0]), "rb") as source:
        assert source.read() == ASSETS


def test_key_column_defaults_to_the_first_column_and_can_be_named(service):
    assert service.put("users", USERS)["key_column"] == "user"
    assert service.put("teams", USERS, key_column="department")["key_column"] == "department"
    error = _refused(service.put, "bad", USERS, key_column="nope")
    assert error.status == 400 and "nope" in error.message
    assert "bad" not in service


# -- the three body formats --------------------------------------------------------------

def test_json_lines_and_json_arrays_are_accepted(service):
    lines = b'{"ip": "198.51.100.7", "owner": "ana"}\n{"ip": "203.0.113.9", "owner": "ben"}\n'
    saved = service.put("from_lines", lines)
    assert saved["format"] == "jsonl" and saved["rows"] == 2
    assert saved["columns"] == ["ip", "owner"]
    array = json.dumps([{"ip": "198.51.100.7", "owner": "ana"},
                        {"ip": "203.0.113.9", "owner": "ben", "team": "web"}]).encode()
    saved = service.put("from_array", array)
    assert saved["format"] == "jsonl" and saved["rows"] == 2
    assert saved["columns"] == ["ip", "owner", "team"]
    assert service["from_array"].lookup("203.0.113.9") == {
        "ip": "203.0.113.9", "owner": "ben", "team": "web"}
    assert service["from_lines"].lookup("198.51.100.7")["owner"] == "ana"


def test_format_is_taken_from_the_caller_then_the_content_type_then_the_first_character():
    assert formats.detect_format(b"a,b\n1,2\n") == "csv"
    assert formats.detect_format(b'  [{"a": 1}]') == "json"
    assert formats.detect_format(b'{"a": 1}\n') == "jsonl"
    assert formats.detect_format(b'{"a": 1}\n', "text/csv") == "csv"
    assert formats.detect_format(b'{"a": 1}\n', "application/json") == "jsonl"
    assert formats.detect_format(b'[{"a": 1}]', "application/json; charset=utf-8") == "json"
    assert formats.detect_format(b"a,b\n", "application/x-ndjson") == "jsonl"
    assert formats.detect_format(b"a,b\n", "text/csv", "ndjson") == "jsonl"
    with pytest.raises(LookupsError) as caught:
        formats.detect_format(b"a,b\n", None, "xlsx")
    assert caught.value.status == 400 and "csv, jsonl or json" in caught.value.message


# -- refusals, each with a plain message ---------------------------------------------------

@pytest.mark.parametrize("name", ["", "9lives", "has space", "a/b", "..", "x" * 65, None, 7])
def test_bad_names_are_refused(service, name):
    error = _refused(service.put, name, ASSETS)
    assert error.status == 400 and error.code == "invalid_lookup_table"
    assert "starts with a letter" in error.message
    assert not os.path.isdir(service.root) or os.listdir(service.root) == []


def test_missing_header_is_refused(service):
    error = _refused(service.put, "t", b"\n198.51.100.7,ana\n")
    assert error.status == 400 and "no header row" in error.message
    error = _refused(service.put, "t", b"ip,,team\n1,2,3\n")
    assert "Column 2 in the header row has no name" in error.message
    error = _refused(service.put, "t", b"ip,owner,ip\n1,2,3\n")
    assert "names the column 'ip' twice" in error.message
    assert "t" not in service


def test_row_width_is_checked_and_the_line_is_named(service):
    short = _refused(service.put, "t", b"ip,owner\n198.51.100.7,ana\n198.51.100.8\n")
    assert short.status == 400
    assert short.message.startswith("Line 3 has 1 values but the header has 2 columns.")
    assert short.details["line"] == 3
    wide = _refused(service.put, "t", b"ip,owner\n198.51.100.7,ana,extra\n")
    assert wide.message.startswith("Line 2 has 3 values but the header has 2 columns.")
    assert "quotes around a value that contains a comma" in wide.message
    assert "t" not in service


def test_blank_lines_and_quoted_commas_pass_the_width_check(service):
    saved = service.put("t", b'ip,owner\n\n198.51.100.7,"ana, the first"\n\n')
    assert saved["rows"] == 1
    assert service["t"].lookup("198.51.100.7")["owner"] == "ana, the first"


def test_encoding_is_checked(service):
    error = _refused(service.put, "t", b"ip,owner\n198.51.100.7,an\xff\xfe\n")
    assert error.status == 400
    assert "not UTF-8" in error.message and "near byte 24" in error.message
    error = _refused(service.put, "t", b"ip,owner\n1,\x00\n")
    assert "zero bytes" in error.message
    assert "t" not in service


def test_a_byte_order_mark_is_allowed(service):
    saved = service.put("t", b"\xef\xbb\xbfip,owner\n198.51.100.7,ana\n")
    assert saved["columns"] == ["ip", "owner"]
    assert service["t"].lookup("198.51.100.7") == {"ip": "198.51.100.7", "owner": "ana"}


def test_size_is_checked_before_anything_is_written(tmp_path):
    service = make_service(tmp_path, max_bytes=64)
    try:
        error = _refused(service.put, "big", b"ip,owner\n" + b"198.51.100.7,ana\n" * 10)
        assert error.status == 413 and error.code == "lookup_table_too_large"
        assert "at most" in error.message and error.details["max_bytes"] == 64
        assert "big" not in service and not os.path.isdir(os.path.join(service.root, "big"))
        empty = _refused(service.put, "none", b"")
        assert empty.status == 400 and "empty" in empty.message
    finally:
        service.store.close()


def test_the_default_size_limit_is_200_megabytes(service):
    assert formats.MAX_BYTES == 200 * 1024 * 1024 and service.max_bytes == formats.MAX_BYTES
    with pytest.raises(LookupsError) as caught:
        formats.check_size(formats.MAX_BYTES + 1)
    assert caught.value.status == 413 and "200.0 MB" in caught.value.message
    formats.check_size(formats.MAX_BYTES)


def test_bad_json_is_refused(service):
    error = _refused(service.put, "t", b'[{"ip": "198.51.100.7"}, 5]')
    assert "Row 2 is not a JSON object" in error.message
    error = _refused(service.put, "t", b'[{"ip": ')
    assert "does not parse" in error.message
    error = _refused(service.put, "t", b"[]")
    assert "no rows" in error.message
    error = _refused(service.put, "t", b'{"ip": "198.51.100.7"}\nnot json\n')
    assert error.status == 400 and error.code == "invalid_lookup_table"
    error = _refused(service.put, "t", b'{"a": 1}', format="json")
    assert "array of objects" in error.message
    assert "t" not in service


def test_bad_key_type_is_refused(service):
    error = _refused(service.put, "t", ASSETS, key_type="regex")
    assert error.status == 400 and "exact, ci (ignore case) or cidr" in error.message


def test_a_cidr_table_may_mix_networks_with_other_keys(service):
    # The table reader allows it on purpose: an indicator table lists networks and
    # domains together. A key that is not a network matches as text, ignoring case.
    service.put("t", b"indicator,kind\n203.0.113.0/24,net\nBad.Example.com,domain\n",
                key_type="cidr")
    assert service["t"].lookup("203.0.113.9")["kind"] == "net"
    assert service["t"].lookup("bad.example.com")["kind"] == "domain"
    assert service["t"].lookup("198.51.100.1") is None


# -- atomic replace ------------------------------------------------------------------------

def test_a_failed_upload_leaves_the_table_as_it_was(service):
    first = service.put("assets", ASSETS, key_type="cidr")
    before = table_files(service, "assets")
    table = service["assets"]
    assert table.lookup("198.51.100.7")["owner"] == "ana"
    _refused(service.put, "assets", b"ip,owner,team\n198.51.100.7,zed\n")
    _refused(service.put, "assets", b"ip,owner,team\n198.51.100.7,an\xff,web\n")
    _refused(service.put, "assets", b"[1, 2]")
    assert table_files(service, "assets") == before
    assert service.info("assets") == first
    assert service["assets"].lookup("198.51.100.7")["owner"] == "ana"
    assert not [name for name in os.listdir(os.path.join(service.root, "assets"))
                if name.endswith(".tmp")]


def test_replace_swaps_the_content_and_keeps_the_options(service):
    service.put("assets", ASSETS, key_type="cidr", description="Who owns what")
    old_handle = service["assets"]
    assert old_handle.lookup("203.0.113.200")["owner"] == "chi"
    saved = service.put("assets", ASSETS_V2, actor={"id": "usr_2"})
    assert saved["version"] == 2 and saved["rows"] == 2
    assert saved["key_column"] == "ip" and saved["key_type"] == "cidr"
    assert saved["description"] == "Who owns what" and saved["updated_by"] == "usr_2"
    assert saved["can_rollback"] is True and saved["previous_version"] == 1
    table = service["assets"]
    assert table.lookup("198.51.100.7")["owner"] == "dee"
    assert table.lookup("203.0.113.200") is None
    assert table.lookup("203.0.113.5")["owner"] == "eli"
    # A handle made before the replace reads the new content, not a stale copy.
    assert old_handle.lookup("198.51.100.7")["owner"] == "dee"


def test_replace_keeps_exactly_the_current_and_the_previous_file(service):
    service.put("assets", ASSETS)
    service.put("assets", ASSETS_V2)
    service.put("assets", ASSETS_V2 + b"198.51.100.99,fay,web\n")
    data = [name for name in table_files(service, "assets") if name.startswith("data-")]
    assert len(data) == 2
    assert service.info("assets")["version"] == 3


def test_the_same_content_again_changes_only_the_options(service):
    service.put("assets", ASSETS)
    second = service.put("assets", ASSETS_V2)
    again = service.put("assets", ASSETS_V2, key_type="cidr", description="now with a note")
    assert again["version"] == 2 and again["content_version"] == second["content_version"]
    assert again["key_type"] == "cidr" and again["description"] == "now with a note"
    assert again["can_rollback"] is True
    assert service.rollback("assets")["rows"] == 3


def test_create_only_refuses_a_name_that_is_taken(service):
    service.put("assets", ASSETS)
    error = _refused(service.put, "assets", ASSETS_V2, create_only=True)
    assert error.status == 409 and error.code == "duplicate"
    assert "PUT /v1/lookup-tables/assets" in error.message
    assert service.info("assets")["version"] == 1


def test_without_a_data_directory_uploads_are_refused(tmp_path):
    from trailgrep.lookups.service import LookupService
    from trailgrep.store import Store
    store = Store(":memory:", secret_key="test-secret-key-for-lookups-0001")
    try:
        service = LookupService(store, None)
        error = _refused(service.put, "assets", ASSETS)
        assert error.status == 503 and "TRAILGREP_DATA_DIR" in error.message
        assert "private_ip_ranges" in service
    finally:
        store.close()


# -- rollback ------------------------------------------------------------------------------

def test_rollback_brings_back_the_previous_content_as_a_new_version(service):
    clock = service.now
    first = service.put("assets", ASSETS, key_type="cidr")
    service.put("assets", ASSETS_V2)
    clock.advance(60)
    rolled = service.rollback("assets", actor={"id": "usr_3"})
    assert rolled["version"] == 3 and rolled["rolled_back_from"] == 2
    assert rolled["content_version"] == first["content_version"]
    assert rolled["checksum"] == first["checksum"] and rolled["rows"] == 3
    assert rolled["key_type"] == "cidr" and rolled["updated_by"] == "usr_3"
    assert rolled["updated_at"] == "2026-12-24T10:06:00.000Z"
    assert service["assets"].lookup("203.0.113.200")["owner"] == "chi"


def test_a_second_rollback_undoes_the_first(service):
    service.put("assets", ASSETS)
    second = service.put("assets", ASSETS_V2)
    service.rollback("assets")
    again = service.rollback("assets")
    assert again["version"] == 4 and again["content_version"] == second["content_version"]
    assert service["assets"].lookup("198.51.100.7")["owner"] == "dee"


def test_rollback_restores_the_key_options_of_the_previous_version(service):
    service.put("users", USERS, key_column="user", key_type="ci")
    service.put("users", b"department,head\nfinance,gus\n")
    assert service.info("users")["key_column"] == "department"
    rolled = service.rollback("users")
    assert rolled["key_column"] == "user" and rolled["key_type"] == "ci"
    assert service["users"].lookup("ANA@EXAMPLE.COM")["department"] == "finance"


def test_rollback_refusals(service):
    service.put("assets", ASSETS)
    error = _refused(service.rollback, "assets")
    assert error.status == 409 and error.code == "no_previous_version"
    assert _refused(service.rollback, "nothing").status == 404
    builtin = _refused(service.rollback, "country_codes")
    assert builtin.status == 409 and builtin.code == "builtin_lookup_table"
    service.put("assets", ASSETS_V2)
    previous = service.store.get_by_unique("lookup_tables", "assets").body["previous"]
    os.remove(os.path.join(service.root, "assets", "data-%s.csv" % previous["content_version"]))
    gone = _refused(service.rollback, "assets")
    assert gone.status == 409 and gone.code == "previous_version_gone"
    assert service["assets"].lookup("198.51.100.7")["owner"] == "dee"


# -- append --------------------------------------------------------------------------------

def test_append_adds_rows_and_can_be_rolled_back(service):
    service.put("assets", ASSETS, key_type="cidr")
    saved = service.append("assets", b"owner,ip\ngus,203.0.113.77\n")
    assert saved["appended"] == 1 and saved["rows"] == 4 and saved["version"] == 2
    assert saved["key_type"] == "cidr"
    assert service["assets"].lookup("203.0.113.77") == {"ip": "203.0.113.77", "owner": "gus"}
    more = service.append("assets", b'[{"ip": "198.51.100.200", "owner": "hal", "team": "it"}]')
    assert more["appended"] == 1 and more["rows"] == 5
    assert service["assets"].lookup("198.51.100.200")["team"] == "it"
    assert service.rollback("assets")["rows"] == 4


def test_append_refusals_leave_the_table_alone(service):
    service.put("assets", ASSETS)
    unknown = _refused(service.append, "assets", b"ip,colour\n203.0.113.77,red\n")
    assert unknown.status == 400 and "no column colour" in unknown.message
    assert "ip, owner, team" in unknown.message
    assert "no rows to add" in _refused(service.append, "assets", b"ip,owner\n").message
    assert _refused(service.append, "nothing", b"ip\n1\n").status == 404
    assert _refused(service.append, "country_codes", b"code\nZZ\n").code == "builtin_lookup_table"
    info = service.info("assets")
    assert info["rows"] == 3 and info["version"] == 1


def test_append_to_a_json_lines_table_takes_new_columns(service):
    service.put("notes", b'{"host": "web-1", "note": "old"}\n')
    saved = service.append("notes", b'{"host": "web-2", "tier": "gold"}\n')
    assert saved["rows"] == 2 and saved["columns"] == ["host", "note", "tier"]
    assert service["notes"].lookup("web-2") == {"host": "web-2", "tier": "gold"}


# -- options -------------------------------------------------------------------------------

def test_update_changes_options_without_a_new_content_version(service):
    first = service.put("users", USERS)
    assert service["users"].lookup("ana@example.com") is None
    saved = service.update("users", {"key_type": "ci", "description": "People"},
                           actor={"id": "usr_4"})
    assert saved["key_type"] == "ci" and saved["description"] == "People"
    assert saved["version"] == 1 and saved["content_version"] == first["content_version"]
    assert saved["updated_by"] == "usr_4"
    assert service["users"].lookup("ana@example.com")["department"] == "finance"
    with open(os.path.join(service.root, "users", "meta.json"), encoding="utf-8") as source:
        meta = json.load(source)
    assert meta["key_type"] == "ci" and meta["description"] == "People"


def test_update_refusals(service):
    service.put("users", USERS)
    assert "no column 'nope'" in _refused(service.update, "users", {"key_column": "nope"}).message
    error = _refused(service.update, "users", {"rows": 5})
    assert error.status == 400 and "rows cannot be changed here" in error.message
    assert _refused(service.update, "nothing", {"description": "x"}).status == 404
    assert _refused(service.update, "country_codes", {"description": "x"}).status == 409


def test_clock_is_used_for_updated_at(tmp_path):
    clock = Clock(1798106700.0 + 3600)
    service = make_service(tmp_path, clock)
    try:
        assert service.put("assets", ASSETS)["updated_at"] == "2026-12-24T11:05:00.000Z"
    finally:
        service.store.close()
