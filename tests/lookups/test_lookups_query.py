"""Lookup tables used from real queries, and the tables shipped with Trailgrep."""

import csv
import io
import ipaddress
import json
import os

import pytest

from trailgrep.engine.fake import FakeEngine
from trailgrep.lookups import LookupsError
from trailgrep.lookups.builtin import DIRECTORY, BuiltinTables
from trailgrep.query import execute, parse, run_stages

from lookups_testlib import ASSETS, T0, USERS, make_service

EVENTS = [
    {"_time": "2026-12-24T10:04:50Z", "eventName": "ConsoleLogin", "sourceIPAddress": "198.51.100.7",
     "user": "ANA@example.com", "errorCode": "AccessDenied", "country": "nl"},
    {"_time": "2026-12-24T10:04:40Z", "eventName": "GetObject", "sourceIPAddress": "198.51.100.99",
     "user": "ben@example.com", "country": "US"},
    {"_time": "2026-12-24T10:04:30Z", "eventName": "PutObject", "sourceIPAddress": "192.0.2.44",
     "user": "cat@example.com", "errorCode": "Throttling", "country": "ZZ"},
    {"_time": "2026-12-24T10:04:20Z", "eventName": "ListBuckets", "sourceIPAddress": "10.1.2.3",
     "user": "ana@example.com"},
]


@pytest.fixture
def service(tmp_path):
    made = make_service(tmp_path)
    made.put("assets", ASSETS, key_type="cidr")
    made.put("users", USERS, key_type="ci")
    yield made
    made.store.close()


def _stages(text, service, events=None):
    return run_stages([dict(event) for event in (events or EVENTS)], parse(text).stages,
                      lookups=service, now=T0)


# -- through run_stages ----------------------------------------------------------------------

def test_lookup_stage_reads_the_service_as_the_lookups_mapping(service):
    result = _stages("* | lookup assets ip as sourceIPAddress | table eventName, owner, team",
                     service)
    assert result.columns == ["eventName", "owner", "team"]
    assert result.rows == [["ConsoleLogin", "ana", "web"],        # the single address
                           ["GetObject", "ben", "platform"],      # the /24 around it
                           ["PutObject", None, None],
                           ["ListBuckets", None, None]]


def test_lookup_stage_uses_the_case_insensitive_key(service):
    result = _stages("* | lookup users user | table user, department", service)
    assert result.rows == [["ANA@example.com", "finance"], ["ben@example.com", "security"],
                           ["cat@example.com", None], ["ana@example.com", "finance"]]


def test_lookup_stage_with_chosen_output_columns_and_later_stages(service):
    result = _stages("* | lookup assets ip as sourceIPAddress output team "
                     "| stats count() as n by team | sort -n", service)
    assert result.columns == ["team", "n"]
    # `stats ... by team` leaves out the events with no team.
    assert sorted(result.rows) == [["platform", 1], ["web", 1]]


def test_lookup_on_a_column_that_is_not_the_key_reads_the_rows(service):
    result = _stages("* | eval owner = \"chi\" | lookup assets owner | table owner, team | head 1",
                     service)
    assert result.rows == [["chi", "data"]]


def test_a_query_with_many_events_reads_the_table_once(service, monkeypatch):
    seen = []
    from trailgrep.enrich import tables as reader
    real = reader.read_csv
    monkeypatch.setattr("trailgrep.lookups.service.read_csv",
                        lambda source, name="table": seen.append(name) or real(source, name))
    events = [{"_time": "2026-12-24T10:00:00Z", "sourceIPAddress": "198.51.100.%d" % (number % 250)}
              for number in range(3000)]
    for _ in range(3):
        result = _stages("* | lookup assets ip as sourceIPAddress | stats count() by owner",
                         service, events)
        assert sorted(result.rows) == [["ana", 12], ["ben", 2988]]
    assert seen == ["assets"]
    assert service.cache_stats()["loads"] == 1


def test_an_unknown_table_is_a_query_error(service):
    from trailgrep.query import QueryError
    with pytest.raises(QueryError):
        _stages("* | lookup nothing ip", service)


def test_shipped_tables_work_in_a_lookup_stage(service):
    result = _stages("* | lookup private_ip_ranges cidr as sourceIPAddress output name, category "
                     "| table sourceIPAddress, name, category", service)
    assert result.rows == [["198.51.100.7", "Documentation (TEST-NET-2)", "documentation"],
                           ["198.51.100.99", "Documentation (TEST-NET-2)", "documentation"],
                           ["192.0.2.44", "Documentation (TEST-NET-1)", "documentation"],
                           ["10.1.2.3", "Private use", "private"]]
    denied = _stages("* | lookup aws_denied_error_codes error_code as errorCode output category "
                     "| where category = \"authorization\" | table eventName", service)
    assert denied.rows == [["ConsoleLogin"]]
    countries = _stages("* | lookup country_codes code as country output name "
                        "| table country, name", service)
    assert countries.rows == [["nl", "Netherlands"], ["US", "United States"], ["ZZ", None],
                              [None, None]]


# -- through execute, with an engine ---------------------------------------------------------

@pytest.fixture
def engine():
    made = FakeEngine()
    made.create_index("main")
    made.ingest("main", [dict(event, _type="aws:cloudtrail") for event in EVENTS])
    return made


def test_execute_takes_the_service_as_lookups(service, engine):
    result = execute(parse("_index=main | lookup assets ip as sourceIPAddress "
                           "| where owner = \"ana\" | table eventName, owner"),
                     engine, None, None, lookups=service, now=T0)
    assert result.rows == [["ConsoleLogin", "ana"]]


def test_in_lookuptable_filters_by_the_table(service, engine):
    result = execute(parse('_index=main sourceIPAddress in lookuptable("assets", "ip") '
                           '| table eventName'),
                     engine, None, None, lookups=service, now=T0)
    assert sorted(row[0] for row in result.rows) == ["ConsoleLogin", "GetObject"]
    outside = execute(parse('_index=main not sourceIPAddress in lookuptable("assets", "ip") '
                            '| table eventName'),
                      engine, None, None, lookups=service, now=T0)
    assert sorted(row[0] for row in outside.rows) == ["ListBuckets", "PutObject"]


def test_join_lookuptable(service, engine):
    result = execute(parse('_index=main | join type=inner lookuptable("assets") '
                           'on sourceIPAddress = ip | table eventName, team'),
                     engine, None, None, lookups=service, now=T0)
    assert sorted(result.rows) == [["ConsoleLogin", "web"], ["GetObject", "platform"]]


def test_a_replaced_table_is_what_the_next_query_sees(service, engine):
    query = parse("_index=main | lookup assets ip as sourceIPAddress | stats count() by owner")
    assert sorted(execute(query, engine, None, None, lookups=service, now=T0).rows) == [
        ["ana", 1], ["ben", 1]]
    service.put("assets", b"ip,owner\n10.0.0.0/8,zoe\n")
    assert execute(query, engine, None, None, lookups=service, now=T0).rows == [["zoe", 1]]


# -- the shipped tables ----------------------------------------------------------------------

BUILTIN = ["attack_tactics", "aws_denied_error_codes", "cloud_ip_ranges", "common_ports",
           "country_codes", "private_ip_ranges"]


def _rows(name):
    with open(os.path.join(DIRECTORY, name + ".csv"), encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def test_the_shipped_tables_are_listed_and_described(service):
    assert BuiltinTables().names() == BUILTIN
    listed = {item["name"]: item for item in service.list()}
    for name in BUILTIN:
        info = listed[name]
        assert info["builtin"] is True and info["version"] == 1
        assert info["description"] and info["source"] and info["licence"]
        assert info["key_column"] == info["columns"][0]
        assert info["rows"] == len(_rows(name))
        assert info["can_rollback"] is False
    assert listed["assets"]["builtin"] is False


def test_every_shipped_file_is_in_the_manifest_and_passes_the_upload_checks():
    from trailgrep.lookups import formats
    with open(os.path.join(DIRECTORY, "manifest.json"), encoding="utf-8") as source:
        manifest = json.load(source)
    files = sorted(entry["file"] for entry in manifest["tables"])
    assert files == sorted(name for name in os.listdir(DIRECTORY) if name.endswith(".csv"))
    for name in files:
        with open(os.path.join(DIRECTORY, name), "rb") as source:
            data = source.read()
        formats.check_utf8(data)
        assert formats.check_csv(data)


def test_private_ip_ranges(service):
    rows = _rows("private_ip_ranges")
    networks = [ipaddress.ip_network(row["cidr"], strict=True) for row in rows]
    assert len(set(networks)) == len(networks) >= 30
    assert all(row["name"] and row["category"] and row["reference"] for row in rows)
    table = service["private_ip_ranges"]
    assert table.key_type == "cidr"
    expected = {"10.20.30.40": "private", "172.16.5.4": "private", "192.168.1.1": "private",
                "127.0.0.1": "loopback", "169.254.169.254": "link_local",
                "100.64.1.1": "shared", "198.51.100.7": "documentation",
                "203.0.113.200": "documentation", "::1": "loopback", "fe80::1": "link_local",
                "fd00::1": "private", "2001:db8::1": "documentation"}
    assert {ip: (table.lookup(ip) or {}).get("category") for ip in expected} == expected
    # Public addresses match nothing. (The reader counts an IPv4-mapped IPv6 network as
    # its IPv4 network, so the table must not list ::ffff:0:0/96: it would match them all.)
    for public in ("8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "192.169.0.1",
                   "100.128.0.1", "2606:4700::1", "2a00:1450::1"):
        assert table.lookup(public) is None, public
    assert "::ffff:0:0/96" not in [row["cidr"] for row in rows]


def test_common_ports(service):
    rows = _rows("common_ports")
    assert len({row["port"] for row in rows}) == len(rows) >= 60
    assert all(1 <= int(row["port"]) <= 65535 for row in rows)
    assert {row["transport"] for row in rows} <= {"tcp", "udp", "tcp/udp"}
    assert {row["registered"] for row in rows} == {"yes", "no"}
    table = service["common_ports"]
    assert table.lookup("22")["service"] == "ssh"
    assert table.lookup(443)["service"] == "https"
    assert table.lookup("53")["service"] == "domain"
    assert table.lookup("3389")["service"] == "ms-wbt-server"
    assert table.lookup("65535") is None


def test_aws_denied_error_codes(service):
    rows = _rows("aws_denied_error_codes")
    assert len({row["error_code"] for row in rows}) == len(rows) >= 15
    assert {row["category"] for row in rows} == {"authorization", "authentication", "account"}
    table = service["aws_denied_error_codes"]
    for code in ("AccessDenied", "AccessDeniedException", "Client.UnauthorizedOperation",
                 "UnauthorizedOperation"):
        assert table.lookup(code)["category"] == "authorization"
    assert table.lookup("Throttling") is None and table.lookup("NoSuchBucket") is None


def test_attack_tactics(service):
    rows = _rows("attack_tactics")
    assert len(rows) == 14
    assert [int(row["order"]) for row in rows] == list(range(1, 15))
    for row in rows:
        assert row["tactic_id"].startswith("TA00") and len(row["tactic_id"]) == 6
        assert row["url"] == "https://attack.mitre.org/tactics/%s/" % row["tactic_id"]
        assert row["shortname"] == row["name"].lower().replace(" ", "-")
    table = service["attack_tactics"]
    assert table.lookup("TA0001")["name"] == "Initial Access"
    assert table.lookup("ta0040")["name"] == "Impact"
    assert table.lookup("TA0006")["shortname"] == "credential-access"
    assert table.lookup("TA9999") is None


def test_country_codes(service):
    rows = _rows("country_codes")
    assert len(rows) == 249
    codes = [row["code"] for row in rows]
    assert codes == sorted(set(codes)) and all(len(code) == 2 and code.isupper() for code in codes)
    assert len({row["alpha3"] for row in rows}) == 249
    assert all(len(row["alpha3"]) == 3 for row in rows)
    assert {row["region"] for row in rows} == {"Africa", "Americas", "Antarctica", "Asia",
                                               "Europe", "Oceania"}
    table = service["country_codes"]
    assert table.lookup("NL") == {"code": "NL", "name": "Netherlands", "alpha3": "NLD",
                                  "region": "Europe"}
    assert table.lookup("jp")["alpha3"] == "JPN"
    assert table.lookup("XX") is None


def test_cloud_ip_ranges_ships_as_a_format_with_no_data(service):
    from trailgrep.lookups import cloud_ranges
    info = service.info("cloud_ip_ranges")
    assert info["rows"] == 0 and tuple(info["columns"]) == cloud_ranges.SCHEMA
    assert info["key_column"] == "cidr" and info["key_type"] == "cidr"
    assert service["cloud_ip_ranges"].lookup("198.51.100.7") is None
    assert list(service["cloud_ip_ranges"].rows()) == []


def test_shipped_tables_are_read_only(service):
    for action in (lambda: service.delete("country_codes"),
                   lambda: service.delete("country_codes", force=True),
                   lambda: service.append("country_codes", b"code,name\nXX,Nowhere\n"),
                   lambda: service.update("country_codes", {"key_type": "exact"}),
                   lambda: service.rollback("country_codes")):
        with pytest.raises(LookupsError) as caught:
            action()
        assert caught.value.status == 409 and caught.value.code == "builtin_lookup_table"
        assert "shipped with Trailgrep" in caught.value.message
    assert service["country_codes"].lookup("NL")["name"] == "Netherlands"


def test_an_uploaded_table_takes_the_place_of_a_shipped_one_until_deleted(service):
    saved = service.put("country_codes", b"code,name\nNL,Holland\n", key_type="ci")
    assert saved["builtin"] is False and saved["version"] == 1
    assert service["country_codes"].lookup("nl") == {"code": "NL", "name": "Holland"}
    assert service["country_codes"].lookup("JP") is None
    assert [item["builtin"] for item in service.list() if item["name"] == "country_codes"] == [
        False]
    service.delete("country_codes")
    assert service.info("country_codes")["builtin"] is True
    assert service["country_codes"].lookup("jp")["name"] == "Japan"


def test_shipped_tables_are_loaded_once(service, monkeypatch):
    loads = []
    real = service.builtin.load
    monkeypatch.setattr(service.builtin, "load", lambda name: loads.append(name) or real(name))
    for _ in range(5):
        assert service["country_codes"].lookup("NL") is not None
    assert loads == ["country_codes"]
