"""Threat intelligence: every feed parser against a hand-written sample in the feed's
documented format, `refresh` through a fake transport, and the `threat_intel` step.

Nothing here touches the network. Every address, name and id in the samples is made up.
"""

import json
import re

import pytest

from trailgrep.enrich import indicators as ind
from trailgrep.enrich import threatintel
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.enrich.threatintel import (COLUMNS, FEEDS, Feed, FeedError, Request, Response, is_due,
                                       merge, refresh, refresh_due, table_bytes)
from trailgrep.ingest.transforms import TransformError, apply_steps, compile_steps

METADATA = {"rule_id": "r1", "rule": "Test rule", "index": "main", "key": "logs/a.json.gz"}
NOW = "2026-12-20T10:00:00Z"


class FakeTransport(object):
    """Answers requests from a table of URLs and remembers what was asked."""

    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.requests = []

    def __call__(self, request):
        assert isinstance(request, Request)
        self.requests.append(request)
        answer = self.routes.get(request.url)
        if answer is None:
            return Response(404)
        if callable(answer):
            answer = answer(request)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, Response):
            return answer
        return Response(200, answer)

    @property
    def urls(self):
        return [request.url for request in self.requests]


def no_network(request):
    raise AssertionError("a test tried to fetch %s" % (request.url,))


@pytest.fixture(autouse=True)
def never_the_real_network(monkeypatch):
    monkeypatch.setattr(threatintel, "urllib_transport", lambda *args, **kwargs: no_network)


@pytest.fixture
def store(tmp_path):
    return LookupTableStore(tmp_path / "tables")


def rows(store, name):
    return {row["indicator"]: row for row in store.get(name).rows()}


# -- samples in each feed's documented format ------------------------------------------

FEODO_CSV = b'''# Botnet C2 blocklist sample, written by hand for this test
# Generated 2026-12-20 09:55:01 UTC
#
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2026-11-02 08:15:42","198.51.100.23","443","online","2026-12-20","Emotet"
"2026-12-01 21:03:10","203.0.113.77","8080","offline","2026-12-18","QakBot"
"2026-12-05 00:00:00","not-an-address","1","online","2026-12-18","Broken"
# END 3 entries
'''
FEODO_JSON = json.dumps([
    {"ip_address": "198.51.100.23", "port": 443, "status": "online", "hostname": None,
     "as_number": 64500, "as_name": "EXAMPLE-NET", "country": "NL",
     "first_seen": "2026-11-02 08:15:42", "last_online": "2026-12-20", "malware": "Emotet"},
    "not an object", {"ip_address": None}, {"port": 1},
]).encode()
TOR_EXITS = b'''@type tordnsel 1.0
Downloaded 2026-12-20 10:02:03
ExitNode AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1
Published 2026-12-19 08:28:55
LastStatus 2026-12-19 21:00:00
ExitAddress 198.51.100.5 2026-12-19 21:11:56
ExitNode AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA2
Published 2026-12-19 13:01:10
LastStatus 2026-12-20 09:00:00
ExitAddress 203.0.113.40 2026-12-20 09:14:02
ExitAddress 2001:DB8::40 2026-12-20 09:14:05
ExitAddress
ExitAddress not-an-ip 2026-12-20 09:14:05
'''
CISA_KEV = json.dumps({
    "title": "Known exploited vulnerabilities, sample for this test",
    "catalogVersion": "2026.12.20", "dateReleased": "2026-12-20T09:00:00.000Z", "count": 3,
    "vulnerabilities": [
        {"cveID": "CVE-2099-10001", "vendorProject": "Example Corp", "product": "Example Gateway",
         "vulnerabilityName": "Example Gateway command injection", "dateAdded": "2026-12-01",
         "shortDescription": "A made-up vulnerability.", "requiredAction": "Apply updates.",
         "dueDate": "2026-12-22", "knownRansomwareCampaignUse": "Known", "notes": "",
         "cwes": ["CWE-78"]},
        {"cveID": "CVE-2099-10002", "vendorProject": "Sample, Inc.", "product": "Mail Server",
         "vulnerabilityName": "Mail Server deserialization", "dateAdded": "2026-11-15",
         "shortDescription": "Another made-up vulnerability.", "requiredAction": "Apply updates.",
         "dueDate": "2026-12-06", "knownRansomwareCampaignUse": "Unknown", "notes": "",
         "cwes": []},
        {"cveID": "not a cve id", "dateAdded": "2026-11-15"},
        "junk",
    ]}).encode()
MISP_MANIFEST = json.dumps({
    "5f0e0000-0000-4000-8000-000000000001": {"info": "Phishing wave", "timestamp": "1797750000",
                                             "threat_level_id": "1"},
    "5f0e0000-0000-4000-8000-000000000002": {"info": "Older report", "timestamp": "1797000000"},
    "../../etc/hosts": {"timestamp": "1797760000"},
}).encode()
MISP_EVENT_1 = json.dumps({"Event": {
    "uuid": "5f0e0000-0000-4000-8000-000000000001", "info": "Phishing wave",
    "threat_level_id": "1", "date": "2026-12-19", "timestamp": "1797750000",
    "Tag": [{"name": "tlp:clear"}, {"name": "phishing"}],
    "Attribute": [
        {"type": "ip-dst", "category": "Network activity", "value": "198.51.100.99",
         "to_ids": True, "timestamp": "1797750000"},
        {"type": "domain", "category": "Network activity", "value": "Login.Example.NET",
         "to_ids": True, "timestamp": "1797750000", "Tag": [{"name": "credential-theft"}]},
        {"type": "ip-dst|port", "category": "Network activity", "value": "203.0.113.50|8443",
         "to_ids": True, "timestamp": "1797750000"},
        {"type": "filename|sha256", "category": "Payload delivery",
         "value": "invoice.exe|" + "ab" * 32, "to_ids": True, "timestamp": "1797750000"},
        {"type": "url", "category": "Network activity", "value": "https://example.org/context",
         "to_ids": False, "timestamp": "1797750000"},
        {"type": "comment", "category": "Other", "value": "free text", "to_ids": True},
        {"type": "md5", "value": 5, "to_ids": True},
        "junk",
    ],
    "Object": [{"name": "file", "Attribute": [
        {"type": "md5", "category": "Payload delivery", "value": "D41D8CD98F00B204E9800998ECF8427E",
         "to_ids": True, "timestamp": "1797750000"}]}],
}}).encode()
MISP_EVENT_2 = json.dumps({"Event": {
    "uuid": "5f0e0000-0000-4000-8000-000000000002", "info": "Older report",
    "threat_level_id": "3",
    "Attribute": [{"type": "hostname", "value": "c2.example.org", "to_ids": True,
                   "timestamp": "1797000000"}]}}).encode()
STIX_BUNDLE = json.dumps({"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000001",
                          "objects": [
    {"type": "indicator", "spec_version": "2.1",
     "id": "indicator--00000000-0000-4000-8000-000000000001",
     "created": "2026-12-01T00:00:00.000Z", "modified": "2026-12-10T00:00:00.000Z",
     "name": "C2 address", "indicator_types": ["malicious-activity"], "labels": ["c2"],
     "pattern": "[ipv4-addr:value = '198.51.100.44']", "pattern_type": "stix",
     "valid_from": "2026-12-01T00:00:00Z", "confidence": 85},
    {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000002",
     "created": "2026-12-02T00:00:00.000Z", "modified": "2026-12-02T00:00:00.000Z",
     "pattern": "[domain-name:value IN ('a.example.com', 'b.example.com')] OR "
                "[file:hashes.'SHA-256' = '" + "cd" * 32 + "' AND file:name = 'x.exe']",
     "pattern_type": "stix", "valid_from": "2026-12-02T00:00:00Z"},
    {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000003",
     "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
     "pattern": "[ipv4-addr:value = '198.51.100.45']", "pattern_type": "stix",
     "valid_from": "2026-01-01T00:00:00Z", "valid_until": "2026-06-01T00:00:00Z"},
    {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000004",
     "created": "2026-12-02T00:00:00.000Z", "modified": "2026-12-02T00:00:00.000Z",
     "pattern": "[ipv4-addr:value = '198.51.100.46']", "pattern_type": "stix",
     "valid_from": "2026-12-02T00:00:00Z", "revoked": True},
    {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000005",
     "created": "2026-12-02T00:00:00.000Z", "modified": "2026-12-02T00:00:00.000Z",
     "pattern": "alert tcp any any -> 198.51.100.47 any", "pattern_type": "snort",
     "valid_from": "2026-12-02T00:00:00Z"},
    {"type": "malware", "id": "malware--00000000-0000-4000-8000-000000000006",
     "name": "not an indicator"},
    {"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000007",
     "created": "2026-12-03T00:00:00.000Z", "modified": "2026-12-03T00:00:00.000Z",
     "pattern": "[ipv4-addr:value ISSUBSET '203.0.113.0/24']", "pattern_type": "stix",
     "valid_from": "2026-12-03T00:00:00Z", "confidence": 250},
    "junk",
]}).encode()


# -- parsers ---------------------------------------------------------------------------


def test_feodo_csv():
    assert list(ind.parse_feodo(FEODO_CSV)) == [
        {"indicator": "198.51.100.23", "type": "ip", "first_seen": "2026-11-02T08:15:42.000Z",
         "last_seen": "2026-12-20T00:00:00.000Z", "confidence": "100",
         "tags": ["botnet-c2", "malware:Emotet", "port:443", "status:online"]},
        {"indicator": "203.0.113.77", "type": "ip", "first_seen": "2026-12-01T21:03:10.000Z",
         "last_seen": "2026-12-18T00:00:00.000Z", "confidence": "100",
         "tags": ["botnet-c2", "malware:QakBot", "port:8080", "status:offline"]}]


def test_feodo_json_gives_the_same_indicator():
    assert list(ind.parse_feodo(FEODO_JSON)) == list(ind.parse_feodo(FEODO_CSV))[:1]


def test_tor_exit_list():
    assert list(ind.parse_tor_exits(TOR_EXITS)) == [
        {"indicator": "198.51.100.5", "type": "ip", "first_seen": "2026-12-19T21:11:56.000Z",
         "last_seen": "2026-12-19T21:11:56.000Z", "confidence": "", "tags": ["tor-exit"]},
        {"indicator": "203.0.113.40", "type": "ip", "first_seen": "2026-12-20T09:14:02.000Z",
         "last_seen": "2026-12-20T09:14:02.000Z", "confidence": "", "tags": ["tor-exit"]},
        {"indicator": "2001:db8::40", "type": "ip", "first_seen": "2026-12-20T09:14:05.000Z",
         "last_seen": "2026-12-20T09:14:05.000Z", "confidence": "", "tags": ["tor-exit"]}]
    # The plain list of addresses some mirrors publish.
    plain = list(ind.parse_tor_exits(b"# exits\n198.51.100.5\n203.0.113.40\nexample.com\n"))
    assert [item["indicator"] for item in plain] == ["198.51.100.5", "203.0.113.40"]
    assert plain[0]["tags"] == ["tor-exit"] and plain[0]["last_seen"] == ""


def test_cisa_kev():
    assert list(ind.parse_cisa_kev(CISA_KEV)) == [
        {"indicator": "CVE-2099-10001", "type": "cve", "first_seen": "2026-12-01T00:00:00.000Z",
         "last_seen": "", "confidence": "100",
         "tags": ["known-exploited", "vendor:Example Corp", "product:Example Gateway",
                  "ransomware", "due:2026-12-22", "CWE-78"]},
        {"indicator": "CVE-2099-10002", "type": "cve", "first_seen": "2026-11-15T00:00:00.000Z",
         "last_seen": "", "confidence": "100",
         "tags": ["known-exploited", "vendor:Sample Inc.", "product:Mail Server",
                  "due:2026-12-06"]}]


def test_misp_event():
    found = list(ind.parse_misp_event(MISP_EVENT_1))
    assert [(item["type"], item["indicator"]) for item in found] == [
        ("ip", "198.51.100.99"), ("domain", "login.example.net"), ("ip", "203.0.113.50"),
        ("sha256", "ab" * 32), ("md5", "d41d8cd98f00b204e9800998ecf8427e")]
    assert found[0] == {
        "indicator": "198.51.100.99", "type": "ip", "first_seen": "2026-12-20T07:00:00.000Z",
        "last_seen": "2026-12-20T07:00:00.000Z", "confidence": "90",
        "tags": ["tlp:clear", "phishing", "category:Network activity"]}
    assert found[1]["tags"] == ["tlp:clear", "phishing", "credential-theft",
                                "category:Network activity"]
    assert "port:8443" in found[2]["tags"]
    # Attributes not meant for detection are included only when asked.
    everything = list(ind.parse_misp_event(MISP_EVENT_1, only_ids=False))
    assert ("url", "https://example.org/context") in [
        (item["type"], item["indicator"]) for item in everything]
    low = list(ind.parse_misp_event(MISP_EVENT_2))
    assert low == [{"indicator": "c2.example.org", "type": "domain",
                    "first_seen": "2026-12-11T14:40:00.000Z",
                    "last_seen": "2026-12-11T14:40:00.000Z", "confidence": "30", "tags": []}]


def test_misp_manifest_lists_events_newest_first_and_only_real_ids():
    assert ind.misp_manifest_events(MISP_MANIFEST) == [
        "5f0e0000-0000-4000-8000-000000000001", "5f0e0000-0000-4000-8000-000000000002"]
    assert ind.misp_manifest_events(MISP_MANIFEST, limit=1) == [
        "5f0e0000-0000-4000-8000-000000000001"]
    for junk in (b"", b"[]", b"not json", b'{"a": 5}', b'"text"'):
        assert ind.misp_manifest_events(junk) == []


def test_plain_lists():
    text = (b"# a comment\n; another\n// and another\n\n"
            b"198.51.100.7  # trailing comment\n"
            b"0.0.0.0 ads.example.com\n"
            b"bad.example.org,extra,columns\n"
            b"hxxps://evil[.]example[.]net/a\n"
            b"not an indicator\n"
            b"203.0.113.0/24\n"
            b"198.51.100.8:8080\n"
            b"D41D8CD98F00B204E9800998ECF8427E\n")
    found = list(ind.parse_plain(text, None, ["blocklist"]))
    assert [(item["type"], item["indicator"]) for item in found] == [
        ("ip", "198.51.100.7"), ("domain", "ads.example.com"), ("domain", "bad.example.org"),
        ("url", "https://evil.example.net/a"), ("cidr", "203.0.113.0/24"), ("ip", "198.51.100.8"),
        ("md5", "d41d8cd98f00b204e9800998ecf8427e")]
    assert found[0]["tags"] == ["blocklist"] and found[5]["tags"] == ["blocklist", "port:8080"]
    assert all(item["first_seen"] == "" and item["confidence"] == "" for item in found)
    # A list of single-label host names needs to be told what it holds.
    assert [item["indicator"] for item in ind.parse_plain(b"intranet\nMail\n", "domain")] == [
        "intranet", "mail"]
    assert list(ind.parse_plain(b"intranet\nmail\n")) == []
    assert list(ind.parse_plain(b"\xef\xbb\xbf198.51.100.7\r\n")) [0]["indicator"] == "198.51.100.7"


def test_csv_with_a_column_mapping():
    text = (b"# a made-up export\n"
            b"id,dateadded,url,url_status,last_online,threat,tags\n"
            b'"1","2026-12-19 08:00:00","http://198.51.100.61/bin.sh","online",'
            b'"2026-12-20 09:00:00","malware_download","elf,mirai"\n'
            b'"2","2026-12-18 08:00:00","https://dl.example.net/a.exe","offline",'
            b'"","malware_download",""\n'
            b'"3","2026-12-18 08:00:00","","offline","","",""\n')
    found = list(ind.parse_csv(text, {"indicator": "url", "first_seen": "dateadded",
                                      "last_seen": "last_online",
                                      "tags": ["threat", "url_status"]}, tags=["urls"]))
    assert found == [
        {"indicator": "http://198.51.100.61/bin.sh", "type": "url",
         "first_seen": "2026-12-19T08:00:00.000Z", "last_seen": "2026-12-20T09:00:00.000Z",
         "confidence": "", "tags": ["urls", "threat:malware_download", "url_status:online"]},
        {"indicator": "https://dl.example.net/a.exe", "type": "url",
         "first_seen": "2026-12-18T08:00:00.000Z", "last_seen": "", "confidence": "",
         "tags": ["urls", "threat:malware_download", "url_status:offline"]}]


def test_csv_without_a_header_with_types_and_confidence():
    text = (b"198.51.100.70:4444;ip:port;75;2026-12-19\n"
            b"evil.example.com;domain;50;2026-12-18\n"
            b"abcdef;md5_hash;90;2026-12-18\n"
            b"198.51.100.71;domain;500;\n")
    found = list(ind.parse_csv(
        text, {"indicator": "ioc", "type": "kind", "confidence": "score", "first_seen": "seen"},
        columns=["ioc", "kind", "score", "seen"], delimiter=";",
        type_map={"ip:port": "ip", "md5_hash": "md5"}))
    assert [(item["type"], item["indicator"], item["confidence"]) for item in found] == [
        ("ip", "198.51.100.70", "75"), ("domain", "evil.example.com", "50"),
        ("ip", "198.51.100.71", "100")]        # an address is an ip whatever the feed says
    assert found[0]["tags"] == ["port:4444"]
    assert found[0]["first_seen"] == "2026-12-19T00:00:00.000Z"


@pytest.mark.parametrize("parser", [
    ind.parse_feodo, ind.parse_tor_exits, ind.parse_cisa_kev, ind.parse_misp_event,
    ind.parse_plain, lambda data: ind.parse_csv(data, {"indicator": "a"}),
])
@pytest.mark.parametrize("data", [
    b"", b"\x00\xff\xfe", b"not the format at all", b"[", b"{", b"null", b"[1, 2, 3]",
    b'{"vulnerabilities": 5}', b'{"Event": []}', b'{"Event": {"Attribute": "x"}}',
    b'"a","b\n"unclosed', b"\n\n\n", b"a\n" * 1000, "\ud800".encode("utf-8", "surrogatepass"),
    None, 5, "text not bytes", b'[{"ip_address": {"nested": true}}]', b"ExitAddress " * 50,
])
def test_no_parser_raises_on_a_feed_that_is_not_what_it_should_be(parser, data):
    for item in parser(data):
        assert set(item) == {"indicator", "type", "first_seen", "last_seen", "confidence", "tags"}
        assert item["type"] in ind.TYPES


@pytest.mark.parametrize("value,expected", [
    ("198.51.100.7", ("ip", "198.51.100.7", [])),
    ("198.51.100.0/24", ("cidr", "198.51.100.0/24", [])),
    ("198.51.100.7/32", ("ip", "198.51.100.7", [])),
    ("198.51.100.77/24", ("cidr", "198.51.100.0/24", [])),
    ("2001:DB8::1", ("ip", "2001:db8::1", [])),
    ("Example.COM.", ("domain", "example.com", [])),
    ("_dmarc.example.com", ("domain", "_dmarc.example.com", [])),
    ("hxxp://bad[.]example[.]com/x", ("url", "http://bad.example.com/x", [])),
    ("198.51.100.7:8080", ("ip", "198.51.100.7", ["port:8080"])),
    ("[2001:db8::1]:443", ("ip", "2001:db8::1", ["port:443"])),
    ("d41d8cd98f00b204e9800998ecf8427e", ("md5", "d41d8cd98f00b204e9800998ecf8427e", [])),
    ("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
     ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", [])),
    ("ab" * 32, ("sha256", "ab" * 32, [])), ("ab" * 64, ("sha512", "ab" * 64, [])),
    ("cve-2099-12345", ("cve", "CVE-2099-12345", [])),
    ("Bob@Example.com", ("email", "bob@example.com", [])),
    (" '198.51.100.7' ", ("ip", "198.51.100.7", [])),
    ("word", None), ("", None), ("a b", None), ("1.2.3", None), ("999.1.1.1", None),
    ("x" * 5000, None), (None, None), (5, None), ("http://exa mple.com", None),
    ("-bad.example.com", None), ("198.51.100.7:99999", None), ("abc", None), ("a@b", None),
    ("198.51.100.7/40", None), ("example", None),
])
def test_classify(value, expected):
    assert ind.classify(value) == expected


def test_make_normalises_and_bounds_what_a_feed_says():
    item = ind.make("198.51.100.7", "domain", "2026-12-19", 1797760800, "250",
                    ["a tag, with a comma", "x" * 200, None, "a tag with a comma", "dup", "dup"])
    assert item["type"] == "ip" and item["confidence"] == "100"
    assert item["first_seen"] == "2026-12-19T00:00:00.000Z"
    assert item["last_seen"] == "2026-12-20T10:00:00.000Z"
    assert item["tags"] == ["a tag with a comma", "x" * 64, "dup"]
    assert ind.make("198.51.100.7", confidence="-5")["confidence"] == "0"
    assert ind.make("198.51.100.7", confidence="high")["confidence"] == ""
    assert ind.make("198.51.100.7", first_seen="never")["first_seen"] == ""
    assert len(ind.make("198.51.100.7", tags=range(100))["tags"]) == 16
    assert ind.make("intranet", "domain")["indicator"] == "intranet"
    assert ind.make("example.com/login", "url")["type"] == "url"
    for value, kind in (("intranet", None), ("intranet", "ip"), ("not a hash", "md5"),
                        ("two words", "domain"), ("", "domain"), (None, "ip"), ("x y/z", "url")):
        assert ind.make(value, kind) is None


# -- feed definitions ------------------------------------------------------------------


def test_built_in_feeds_record_their_licence_and_where_it_is_stated():
    assert set(FEEDS) == {"feodo_tracker", "tor_exit_nodes", "cisa_kev"}
    for name, feed in FEEDS.items():
        assert feed.name == name and feed.table == name
        assert feed.url.startswith("https://")
        assert "CC0" in feed.licence
        assert feed.terms_url.startswith("https://")
        assert feed.format in threatintel.FORMATS and feed.interval_seconds >= 3600
        assert not feed.headers and feed.username is None and feed.bearer_token is None


@pytest.mark.parametrize("values,message", [
    ({"name": "bad name", "url": "https://example.com/x", "format": "plain"}, "invalid feed name"),
    ({"name": "", "url": "https://example.com/x", "format": "plain"}, "invalid feed name"),
    ({"name": "../x", "url": "https://example.com/x", "format": "plain"}, "invalid feed name"),
    ({"name": "f", "url": "https://example.com/x", "format": "xml"}, "unknown format 'xml'"),
    ({"name": "f", "url": "ftp://example.com/x", "format": "plain"}, "must be an https URL"),
    ({"name": "f", "url": "file:///etc/hosts", "format": "plain"}, "must be an https URL"),
    ({"name": "f", "url": "/etc/hosts", "format": "plain"}, "must be an https URL"),
    ({"name": "f", "url": 5, "format": "plain"}, "must be an https URL"),
    ({"name": "f", "url": "https://example.com/x", "format": "csv"}, "options.mapping.indicator"),
    ({"name": "f", "url": "https://example.com/x", "format": "csv",
      "options": {"mapping": {"type": "t"}}}, "options.mapping.indicator"),
    ({"name": "f", "url": "https://example.com/x", "format": "taxii"}, "options.collection"),
    ({"name": "f", "url": "https://example.com/x", "format": "plain", "interval_seconds": -1},
     "'interval_seconds' must be a whole number"),
    ({"name": "f", "url": "https://example.com/x", "format": "plain",
      "expire_after_seconds": "1d"}, "'expire_after_seconds' must be a whole number"),
    ({"name": "f", "url": "https://example.com/x", "format": "plain", "options": []},
     "'options' must be an object"),
    ({"name": "f", "url": "https://example.com/x", "format": "plain", "api_key": "x"},
     "unknown key 'api_key'"),
    ({"name": "f", "format": "plain"}, "missing 'url'"),
    ({"url": "https://example.com/x", "format": "plain"}, "missing 'name'"),
    ("not an object", "must be an object"),
])
def test_feed_definitions_are_checked(values, message):
    with pytest.raises(FeedError, match=message):
        Feed.from_dict(values)


def test_feed_to_dict_hides_secrets_but_keeps_placeholders():
    feed = Feed("mine", "https://example.com/list?key=${FEED_KEY}", "plain",
                headers={"Auth-Key": "abcdef0123456789", "X-Other": "${OTHER}",
                         "Accept": "text/plain"},
                username="reader", password="hunter2", bearer_token="${TOKEN}")
    shown = feed.to_dict()
    assert shown["headers"] == {"Auth-Key": "***", "X-Other": "${OTHER}", "Accept": "text/plain"}
    assert shown["password"] == "***" and shown["bearer_token"] == "${TOKEN}"
    assert "hunter2" not in json.dumps(shown) and "abcdef0123456789" not in json.dumps(shown)
    assert Feed.from_dict({key: value for key, value in feed.to_dict().items()
                           if key not in ("password", "headers")}).url == feed.url


# -- refresh ---------------------------------------------------------------------------


def test_refresh_writes_a_table_with_the_feed_columns(store):
    transport = FakeTransport({FEEDS["feodo_tracker"].url: FEODO_CSV})
    result = refresh("feodo_tracker", transport, NOW, store)
    assert result.to_dict() == {"table": "feodo_tracker", "changed": True, "not_modified": False,
                                "fetched": 2, "added": 2, "updated": 0, "kept": 0, "expired": 0,
                                "total": 2}
    info = store.info("feodo_tracker")
    assert tuple(info.columns) == COLUMNS == (
        "indicator", "type", "source", "first_seen", "last_seen", "confidence", "tags")
    assert info.rows == 2 and info.key_column == "indicator" and info.key_type == "cidr"
    assert info.updated == "2026-12-20T10:00:00.000Z"
    assert info.extra["feed"] == "feodo_tracker" and info.extra["fetched_at"] == info.updated
    assert "CC0" in info.extra["licence"]
    assert info.extra["terms_url"] == "https://abuse.ch/terms-of-use/"
    assert rows(store, "feodo_tracker")["198.51.100.23"] == {
        "indicator": "198.51.100.23", "type": "ip", "source": "abuse.ch Feodo Tracker",
        "first_seen": "2026-11-02T08:15:42.000Z", "last_seen": "2026-12-20T00:00:00.000Z",
        "confidence": "100", "tags": "botnet-c2,malware:Emotet,port:443,status:online"}
    # One request, with a client name and no credentials.
    assert transport.urls == [FEEDS["feodo_tracker"].url]
    assert transport.requests[0].headers == {"User-Agent": "trailgrep-threat-intel/1"}
    assert transport.requests[0].method == "GET" and transport.requests[0].body is None


def test_refresh_of_the_other_built_in_feeds(store):
    listing = (b'<html><body><a href="?C=N;O=D">Name</a>'
               b'<a href="2026-12-20-08-02-00">2026-12-20-08-02-00</a>'
               b'<a href="2026-12-20-09-02-00">2026-12-20-09-02-00</a>'
               b'<a href="2026-12-19-23-02-00">2026-12-19-23-02-00</a></body></html>')
    base = FEEDS["tor_exit_nodes"].url
    transport = FakeTransport({base: listing, base + "2026-12-20-09-02-00": TOR_EXITS,
                               FEEDS["cisa_kev"].url: CISA_KEV})
    tor = refresh("tor_exit_nodes", transport, NOW, store)
    assert tor.total == 3 and transport.urls == [base, base + "2026-12-20-09-02-00"]
    assert store.info("tor_exit_nodes").extra["file"] == "2026-12-20-09-02-00"
    assert rows(store, "tor_exit_nodes")["2001:db8::40"]["tags"] == "tor-exit"
    # The same newest file again: nothing is downloaded a second time.
    again = refresh("tor_exit_nodes", transport, "2026-12-20T10:30:00Z", store)
    assert again.not_modified and not again.changed and again.total == 3
    assert transport.urls[2:] == [base]
    kev = refresh("cisa_kev", transport, NOW, store)
    assert kev.total == 2
    assert rows(store, "cisa_kev")["CVE-2099-10001"]["type"] == "cve"
    # A feed without a last-seen time gets the refresh time.
    assert rows(store, "cisa_kev")["CVE-2099-10001"]["last_seen"] == "2026-12-20T10:00:00.000Z"


def test_refresh_merges_with_the_table_and_expires_what_the_feed_dropped(store):
    feed = Feed("blocklist", "https://feeds.example.com/list.txt", "plain", source="Example list",
                expire_after_seconds=3 * 86400)
    transport = FakeTransport({feed.url: b"198.51.100.1\n198.51.100.2\nbad.example.com\n"})
    first = refresh(feed, transport, "2026-12-10T00:00:00Z", store)
    assert (first.added, first.total) == (3, 3)
    # Two days later one indicator is gone and one is new.
    transport.routes[feed.url] = b"198.51.100.1\n198.51.100.3\n"
    second = refresh(feed, transport, "2026-12-12T00:00:00Z", store)
    assert second.to_dict() == {"table": "blocklist", "changed": True, "not_modified": False,
                                "fetched": 2, "added": 1, "updated": 1, "kept": 2, "expired": 0,
                                "total": 4}
    table = rows(store, "blocklist")
    assert table["198.51.100.1"]["first_seen"] == "2026-12-10T00:00:00.000Z"   # the earliest
    assert table["198.51.100.1"]["last_seen"] == "2026-12-12T00:00:00.000Z"    # still listed
    assert table["198.51.100.2"]["last_seen"] == "2026-12-10T00:00:00.000Z"    # delisted, kept
    assert table["198.51.100.3"]["first_seen"] == "2026-12-12T00:00:00.000Z"
    # Two more days: the delisted ones are older than three days and go.
    third = refresh(feed, transport, "2026-12-14T00:00:00Z", store)
    assert (third.kept, third.expired, third.total) == (0, 2, 2)
    assert set(rows(store, "blocklist")) == {"198.51.100.1", "198.51.100.3"}
    assert store.info("blocklist").extra["counts"]["expired"] == 2


def test_refresh_with_no_expiry_and_with_a_maximum_age(store):
    forever = Feed("forever", "https://feeds.example.com/a.txt", "plain",
                   expire_after_seconds=None)
    transport = FakeTransport({forever.url: b"198.51.100.1\n"})
    refresh(forever, transport, "2020-01-01T00:00:00Z", store)
    transport.routes[forever.url] = b"198.51.100.2\n"
    assert refresh(forever, transport, "2026-12-20T00:00:00Z", store).total == 2
    aged = Feed("aged", "https://feeds.example.com/b.csv", "feodo", max_age_seconds=5 * 86400)
    transport.routes[aged.url] = FEODO_CSV
    result = refresh(aged, transport, "2026-12-24T12:00:00Z", store)
    # 203.0.113.77 was last online on the 18th, more than five days before.
    assert result.total == 1 and result.expired == 1
    assert set(rows(store, "aged")) == {"198.51.100.23"}


def test_merge_keeps_the_widest_view_of_an_indicator_listed_twice():
    fetched = [ind.make("198.51.100.1", None, "2026-12-05", "2026-12-06", 40, ["a"]),
               ind.make("198.51.100.1", None, "2026-12-01", "2026-12-09", 70, ["b"]),
               ind.make("198.51.100.1", None, None, None, None, ["a", "c"])]
    merged, counts = merge({}, fetched, "src", "2026-12-20T00:00:00.000Z", None)
    assert counts == {"fetched": 3, "added": 1, "updated": 0, "kept": 0, "expired": 0}
    assert merged == {"198.51.100.1": {
        "indicator": "198.51.100.1", "type": "ip", "source": "src",
        "first_seen": "2026-12-01T00:00:00.000Z", "last_seen": "2026-12-09T00:00:00.000Z",
        "confidence": "70", "tags": "a,b,c"}}
    assert table_bytes(merged) == (
        b"indicator,type,source,first_seen,last_seen,confidence,tags\n"
        b'198.51.100.1,ip,src,2026-12-01T00:00:00.000Z,2026-12-09T00:00:00.000Z,70,"a,b,c"\n')
    # Rows with a last_seen that cannot be read are dropped once anything expires.
    kept, counts = merge({"x.example.com": {"indicator": "x.example.com", "last_seen": "junk"}},
                         [], "src", "2026-12-20T00:00:00.000Z", 86400)
    assert kept == {} and counts["expired"] == 1


def test_refresh_same_content_is_not_a_change(store):
    feed = Feed("stable", "https://feeds.example.com/kev.json", "cisa_kev",
                expire_after_seconds=None)
    transport = FakeTransport({feed.url: CISA_KEV})
    assert refresh(feed, transport, NOW, store).changed is True
    first = store.info("stable").checksum
    again = refresh(feed, transport, "2026-12-21T10:00:00Z", store)
    assert again.updated == 2 and again.added == 0
    assert again.changed is True          # last_seen moved to the new refresh time
    assert store.info("stable").checksum != first
    assert store.info("stable").extra["fetched_at"] == "2026-12-21T10:00:00.000Z"
    dated = Feed("dated", "https://feeds.example.com/c2.csv", "feodo")
    transport.routes[dated.url] = FEODO_CSV
    refresh(dated, transport, NOW, store)
    assert refresh(dated, transport, "2026-12-20T11:00:00Z", store).changed is False


def test_refresh_uses_the_etag(store):
    feed = Feed("tagged", "https://feeds.example.com/list.txt", "plain")
    seen = []

    def answer(request):
        seen.append(request.headers.get("If-None-Match"))
        if request.headers.get("If-None-Match") == '"v1"':
            return Response(304)
        return Response(200, b"198.51.100.1\n", {"ETag": '"v1"'})

    transport = FakeTransport({feed.url: answer})
    assert refresh(feed, transport, NOW, store).total == 1
    assert store.info("tagged").extra["etag"] == '"v1"'
    second = refresh(feed, transport, "2026-12-20T11:00:00Z", store)
    assert second.not_modified and second.total == 1 and seen == [None, '"v1"']
    # The table was not rewritten.
    assert store.info("tagged").extra["fetched_at"] == "2026-12-20T10:00:00.000Z"
    # A feed whose URL changed does not send the old tag.
    moved = Feed("tagged", "https://feeds.example.com/other.txt", "plain")
    transport.routes[moved.url] = answer
    refresh(moved, transport, "2026-12-20T12:00:00Z", store)
    assert seen[-1] is None


def test_refresh_misp_feed(store):
    feed = Feed("misp_example", "https://misp.example.org/feed", "misp", source="Example MISP",
                options={"max_events": 10})
    base = "https://misp.example.org/feed/"
    transport = FakeTransport({
        base + "manifest.json": MISP_MANIFEST,
        base + "5f0e0000-0000-4000-8000-000000000001.json": MISP_EVENT_1,
        base + "5f0e0000-0000-4000-8000-000000000002.json": MISP_EVENT_2})
    result = refresh(feed, transport, NOW, store)
    assert result.total == 6 and store.info("misp_example").extra["events"] == 2
    # The manifest entry that is not an event id was never turned into a URL.
    assert transport.urls == [base + "manifest.json",
                              base + "5f0e0000-0000-4000-8000-000000000001.json",
                              base + "5f0e0000-0000-4000-8000-000000000002.json"]
    table = rows(store, "misp_example")
    assert table["login.example.net"]["confidence"] == "90"
    assert table["c2.example.org"]["source"] == "Example MISP"


def test_refresh_stix_bundle(store):
    feed = Feed("stix_example", "https://cti.example.org/bundle.json", "stix")
    result = refresh(feed, FakeTransport({feed.url: STIX_BUNDLE}), NOW, store)
    table = rows(store, "stix_example")
    # Left out: the expired one, the revoked one, the snort rule, the malware object.
    assert set(table) == {"198.51.100.44", "a.example.com", "b.example.com", "cd" * 32,
                          "203.0.113.0/24"}
    assert result.total == 5
    assert table["198.51.100.44"] == {
        "indicator": "198.51.100.44", "type": "ip", "source": "stix_example",
        "first_seen": "2026-12-01T00:00:00.000Z", "last_seen": "2026-12-10T00:00:00.000Z",
        "confidence": "85", "tags": "malicious-activity,c2"}
    assert table["203.0.113.0/24"]["type"] == "cidr"
    assert table["203.0.113.0/24"]["confidence"] == "100"
    assert table["cd" * 32]["type"] == "sha256"


def test_refresh_csv_feed_with_a_key_from_the_environment(store, monkeypatch):
    feed = Feed.from_dict({
        "name": "my_urls",
        "url": "https://feeds.example.com/export/${TRAILGREP_SECRET_FEED_ID}/recent.csv",
        "format": "csv", "source": "My URL feed",
        "headers": {"Auth-Key": "${TRAILGREP_SECRET_FEED_AUTH_KEY}"},
        "options": {"mapping": {"indicator": "url", "first_seen": "dateadded",
                                "tags": ["threat"]}}})
    monkeypatch.setenv("TRAILGREP_SECRET_FEED_ID", "team-7")
    monkeypatch.setenv("TRAILGREP_SECRET_FEED_AUTH_KEY", "0123456789abcdef0123456789abcdef")
    body = (b"id,dateadded,url,threat\n"
            b'1,2026-12-19 08:00:00,http://198.51.100.61/bin.sh,malware_download\n')
    transport = FakeTransport({"https://feeds.example.com/export/team-7/recent.csv": body})
    assert refresh(feed, transport, NOW, store).total == 1
    assert transport.requests[0].headers["Auth-Key"] == "0123456789abcdef0123456789abcdef"
    # The key is not written anywhere in the store.
    for path in store.root.rglob("*") if hasattr(store.root, "rglob") else []:
        if path.is_file():
            assert b"0123456789abcdef0123456789abcdef" not in path.read_bytes()
    assert store.info("my_urls").extra["url"] == feed.url          # the placeholder, not the id
    monkeypatch.delenv("TRAILGREP_SECRET_FEED_AUTH_KEY")
    asked = len(transport.requests)
    with pytest.raises(FeedError, match="header Auth-Key names "
                                        r"\$\{TRAILGREP_SECRET_FEED_AUTH_KEY\}: environment "
                                        "variable TRAILGREP_SECRET_FEED_AUTH_KEY is not set"):
        refresh(feed, transport, NOW, store)
    assert len(transport.requests) == asked


@pytest.mark.parametrize("name,words", [
    ("TRAILGREP_ADMIN_API_KEY", "can never be used as a secret reference"),
    ("TRAILGREP_SECRET_KEY", "can never be used as a secret reference"),
    ("TRAILGREP_SECRET_KEY_OLD", "can never be used as a secret reference"),
    ("AWS_SECRET_ACCESS_KEY", "is not allowed as a secret reference; allowed names: "
                              "TRAILGREP_SECRET_\\* \\(change with TRAILGREP_SECRET_ENV_ALLOW\\)"),
])
@pytest.mark.parametrize("where", ["url", "headers", "username", "password", "bearer_token"])
def test_a_placeholder_reads_only_what_a_secret_reference_may_read(
        store, monkeypatch, name, words, where):
    """Without a policy handed in, the one of this process's environment decides."""
    value = "value-of-the-servers-own-key-0042"
    monkeypatch.setenv(name, value)
    monkeypatch.delenv("TRAILGREP_SECRET_ENV_ALLOW", raising=False)
    written = "${%s}" % name
    fields = {"url": "https://feeds.example.com/list.txt"}
    fields.update({"url": {"url": "https://feeds.example.com/%s/list.txt" % written},
                   "headers": {"headers": {"X-Key": written}},
                   "username": {"username": written, "password": "typed"},
                   "password": {"username": "reader", "password": written},
                   "bearer_token": {"bearer_token": written}}[where])
    feed = Feed("probe", fields.pop("url"), "plain", **fields)
    transport = FakeTransport()
    for call in (lambda: refresh(feed, transport, NOW, store),
                 lambda: threatintel.fetch(feed, transport, NOW),
                 lambda: refresh_due([feed], transport, NOW, store)["probe"]):
        try:
            caught = call()
        except FeedError as err:
            caught = err
        assert isinstance(caught, FeedError)
        assert re.search("feed probe: nothing was fetched, because its .* names "
                         + re.escape(written) + ".*" + words, str(caught)), str(caught)
        assert value not in str(caught)
    assert transport.requests == []


def test_the_allowed_names_are_those_of_secret_references(store, monkeypatch):
    feed = Feed("mine", "https://feeds.example.com/list.txt", "plain",
                bearer_token="${PARTNER_FEED_KEY}")
    monkeypatch.setenv("PARTNER_FEED_KEY", "partner-token-1")
    transport = FakeTransport({feed.url: b"198.51.100.1\n"})
    with pytest.raises(FeedError, match="is not allowed as a secret reference"):
        refresh(feed, transport, NOW, store)
    monkeypatch.setenv("TRAILGREP_SECRET_ENV_ALLOW", "TRAILGREP_SECRET_*,PARTNER_*")
    assert refresh(feed, transport, NOW, store).total == 1
    assert transport.requests[0].headers["Authorization"] == "Bearer partner-token-1"
    # A reader that is handed in decides instead (a server hands in its store's policy).
    refused = Feed("mine", feed.url, "plain", bearer_token="${TRAILGREP_SECRET_X}")

    def never(name):
        raise ValueError("no variable is read here")
    with pytest.raises(FeedError, match="names \\$\\{TRAILGREP_SECRET_X\\}: no variable is read"):
        refresh(refused, transport, NOW, store, never)
    assert len(transport.requests) == 1


@pytest.mark.parametrize("fmt,options", [("plain", {}), ("misp", {}),
                                         ("taxii", {"collection": "indicators"}),
                                         ("plain", {"latest_from_listing": True})])
def test_no_error_text_carries_what_a_placeholder_stood_for(store, monkeypatch, fmt, options):
    """Not whole, and not the part of it that the hiding of long keys leaves over."""
    value = "tenant.0123456789abcdef0123456789abcdef"
    monkeypatch.setenv("TRAILGREP_SECRET_TENANT", value)
    feed = Feed("keyed", "https://feeds.example.com/${TRAILGREP_SECRET_TENANT}/list", fmt,
                headers={"X-Key": "${TRAILGREP_SECRET_TENANT}"}, options=options)

    def echo(request):
        raise ValueError("Invalid header value %r at %s" % (request.headers["X-Key"],
                                                            request.url))
    for transport in (FakeTransport(), echo, lambda request: Response(200, b"<html>")):
        try:
            refresh(feed, transport, NOW, store)
        except FeedError as err:
            text = str(err)
            assert "tenant" not in text and "0123456789abcdef" not in text, text
            assert "https://feeds.example.com/${TRAILGREP_SECRET_TENANT}/" in text, text
    request = Request("https://feeds.example.com/%s/list" % value)
    assert "tenant.***" in repr(request)       # a request of your own hides long keys only
    seen = []
    with pytest.raises(FeedError):
        refresh(feed, lambda asked: seen.append(repr(asked)) or Response(500), NOW, store)
    assert seen and "tenant" not in seen[0] and "${TRAILGREP_SECRET_TENANT}" in seen[0]


def test_the_real_transport_names_a_url_with_its_placeholder(store, monkeypatch):
    value = "tenant.0123456789abcdef0123456789abcdef"
    monkeypatch.setenv("TRAILGREP_SECRET_TENANT", value)
    monkeypatch.undo()  # the real transport, not the fixture's stand-in
    monkeypatch.setenv("TRAILGREP_SECRET_TENANT", value)
    feed = Feed("keyed", "https://feeds.example.com/${TRAILGREP_SECRET_TENANT}/list", "plain")

    def refused_connection(scheme, host, port, address, timeout):
        raise ConnectionRefusedError(61, "Connection refused")
    transport = threatintel.urllib_transport(
        resolver=lambda host, port: ["203.0.113.10"], connection_factory=refused_connection,
        proxies=lambda scheme, host: None)
    with pytest.raises(FeedError) as caught:
        refresh(feed, transport, NOW, store)
    assert str(caught.value) == ("feed keyed: cannot fetch https://feeds.example.com/"
                                 "${TRAILGREP_SECRET_TENANT}/list: ConnectionRefusedError: "
                                 "Connection refused")


def test_refresh_sends_basic_or_bearer_authentication(store):
    basic = Feed("basic", "https://feeds.example.com/a.txt", "plain", username="reader",
                 password="s3cret")
    bearer = Feed("bearer", "https://feeds.example.com/b.txt", "plain", bearer_token="tok-123")
    transport = FakeTransport({basic.url: b"198.51.100.1\n", bearer.url: b"198.51.100.1\n"})
    refresh(basic, transport, NOW, store)
    refresh(bearer, transport, NOW, store)
    assert transport.requests[0].headers["Authorization"] == "Basic cmVhZGVyOnMzY3JldA=="
    assert transport.requests[1].headers["Authorization"] == "Bearer tok-123"


@pytest.mark.parametrize("answer,message", [
    (Response(500), "answered HTTP 500"),
    (Response(403), "answered HTTP 403"),
    (Response(304), "answered HTTP 304"),
    (None, "answered HTTP 404"),
    (OSError("connection reset"), "cannot fetch .*OSError: connection reset"),
    (ValueError("bad"), "cannot fetch"),
    ("a string, not a Response", None),
])
def test_a_failed_refresh_leaves_the_table_as_it_was(store, answer, message):
    feed = Feed("fragile", "https://feeds.example.com/list.txt", "plain")
    transport = FakeTransport({feed.url: b"198.51.100.1\n198.51.100.2\n"})
    refresh(feed, transport, NOW, store)
    before = (store.info("fragile").to_dict(), rows(store, "fragile"))
    failing = transport
    if isinstance(answer, str):
        failing = lambda request: answer                # noqa: E731 - a transport gone wrong
        message = "the transport returned 'str'"
    elif answer is None:
        del transport.routes[feed.url]
    else:
        transport.routes[feed.url] = answer
    with pytest.raises(FeedError, match="feed fragile: .*" + message):
        refresh(feed, failing, "2026-12-21T10:00:00Z", store)
    assert (store.info("fragile").to_dict(), rows(store, "fragile")) == before


def test_refresh_errors_do_not_show_keys_in_urls(store):
    feed = Feed("keyed", "https://feeds.example.com/v1/0123456789abcdef0123456789abcdef/list.txt"
                         "?token=secret-in-query", "plain")
    with pytest.raises(FeedError) as caught:
        refresh(feed, FakeTransport(), NOW, store)
    assert "0123456789abcdef0123456789abcdef" not in str(caught.value)
    assert "secret-in-query" not in str(caught.value)
    assert "https://feeds.example.com/v1/***/list.txt answered HTTP 404" in str(caught.value)


def test_refresh_refuses_to_overwrite_a_table_it_did_not_write(store):
    store.put("assets", b"ip,owner\n198.51.100.1,alice\n")
    feed = Feed("assets", "https://feeds.example.com/list.txt", "plain")
    with pytest.raises(FeedError, match="exists and was not written by this feed"):
        refresh(feed, FakeTransport({feed.url: b"198.51.100.9\n"}), NOW, store)
    assert store.get("assets").lookup("198.51.100.1") == {"ip": "198.51.100.1", "owner": "alice"}
    other = Feed("other", "https://feeds.example.com/list.txt", "plain", table="shared")
    refresh(other, FakeTransport({other.url: b"198.51.100.9\n"}), NOW, store)
    second = Feed("second", "https://feeds.example.com/list.txt", "plain", table="shared")
    with pytest.raises(FeedError, match="was not written by this feed"):
        refresh(second, FakeTransport({second.url: b"198.51.100.9\n"}), NOW, store)


def test_refresh_argument_errors(store):
    with pytest.raises(FeedError, match="no built-in feed named 'urlhaus'"):
        refresh("urlhaus", FakeTransport(), NOW, store)
    with pytest.raises(FeedError, match="give a Feed"):
        refresh({"name": "x"}, FakeTransport(), NOW, store)
    with pytest.raises(FeedError, match="'now' is not a time"):
        refresh("cisa_kev", FakeTransport(), "whenever", store)


def test_refresh_without_a_transport_would_use_the_network_and_tests_forbid_it(store):
    with pytest.raises(FeedError, match="a test tried to fetch"):
        refresh("cisa_kev", None, NOW, store)


def test_the_real_transport_refuses_anything_but_https(monkeypatch):
    monkeypatch.undo()                                   # the real urllib_transport again
    send = threatintel.urllib_transport()
    for url in ("file:///etc/hosts", "ftp://example.com/x", "gopher://example.com", "/etc/hosts"):
        with pytest.raises(FeedError, match="must start with https"):
            send(Request(url))
    with pytest.raises(FeedError, match="must use https"):
        send(Request("http://feeds.example.com/x"))


def test_is_due_and_refresh_due(store):
    hourly = Feed("hourly", "https://feeds.example.com/h.txt", "plain", interval_seconds=3600)
    daily = Feed("daily", "https://feeds.example.com/d.txt", "plain", interval_seconds=86400)
    broken = Feed("broken", "https://feeds.example.com/missing.txt", "plain")
    transport = FakeTransport({hourly.url: b"198.51.100.1\n", daily.url: b"198.51.100.2\n"})
    assert is_due(hourly, store, NOW)
    first = refresh_due([hourly, daily, broken], transport, NOW, store)
    assert sorted(first) == ["broken", "daily", "hourly"]
    assert first["hourly"].total == 1 and isinstance(first["broken"], FeedError)
    assert not is_due(hourly, store, "2026-12-20T10:59:59Z")
    assert is_due(hourly, store, "2026-12-20T11:00:00Z")
    later = refresh_due([hourly, daily], transport, "2026-12-20T11:30:00Z", store)
    assert list(later) == ["hourly"]


# -- the table at query time -----------------------------------------------------------


def test_feed_tables_are_ordinary_lookup_tables(store):
    refresh("feodo_tracker", FakeTransport({FEEDS["feodo_tracker"].url: FEODO_CSV}), NOW, store)
    table = store.get("feodo_tracker")
    assert table.lookup("198.51.100.23")["tags"].startswith("botnet-c2")
    assert table.lookup("198.51.100.24") is None
    listed = [info.name for info in store.list()]
    assert listed == ["feodo_tracker"]
    # The mapping the query engine takes for lookuptable("name").
    lookups = store.lookups()
    assert "feodo_tracker" in lookups
    assert [row["indicator"] for row in lookups["feodo_tracker"]] == [
        "198.51.100.23", "203.0.113.77"]


def test_a_feed_table_works_with_lookuptable_in_a_query(store):
    parser = pytest.importorskip("trailgrep.query.parser")
    stages = pytest.importorskip("trailgrep.query.stages")
    refresh("feodo_tracker", FakeTransport({FEEDS["feodo_tracker"].url: FEODO_CSV}), NOW, store)
    blocks = Feed("blocks", "https://feeds.example.com/nets.txt", "plain", source="Nets")
    refresh(blocks, FakeTransport({blocks.url: b"203.0.113.0/24\n"}), NOW, store)
    events = [{"dst": "198.51.100.23", "n": 1}, {"dst": "192.0.2.1", "n": 2},
              {"dst": "203.0.113.200", "n": 3}]
    lookups = store.lookups()
    joined = stages.run_stages(events, parser.parse(
        '* | join type=inner lookuptable("feodo_tracker") on dst = indicator').stages, lookups)
    assert [(event["n"], event["source"]) for event in joined.events] == [
        (1, "abuse.ch Feodo Tracker")]
    # A network in the table matches the addresses inside it.
    inside = stages.run_stages(events, parser.parse(
        '* | join type=inner lookuptable("blocks") on dst = indicator').stages, lookups)
    assert [event["n"] for event in inside.events] == [3]
    enriched = stages.run_stages(events, parser.parse(
        "* | lookup feodo_tracker indicator as dst output tags").stages, lookups)
    assert [event.get("tags") for event in enriched.events] == [
        "botnet-c2,malware:Emotet,port:443,status:online", None, None]


# -- the threat_intel step -------------------------------------------------------------


@pytest.fixture
def intel(store):
    refresh("feodo_tracker", FakeTransport({FEEDS["feodo_tracker"].url: FEODO_CSV}), NOW, store)
    mixed = Feed("mixed", "https://feeds.example.com/mixed.csv", "csv", source="Example mix",
                 options={"mapping": {"indicator": "ioc", "confidence": "score", "tags": ["why"]}})
    body = (b"ioc,score,why\n"
            b"203.0.113.0/24,40,scanner-range\n"
            b"203.0.113.77,80,scanner\n"
            b"evil.example.com,70,phishing\n"
            b"http://evil.example.net/login,60,phishing\n"
            b"D41D8CD98F00B204E9800998ECF8427E,90,dropper\n"
            b"bob@example.org,20,spam\n"
            b"CVE-2099-10001,100,exploited\n")
    refresh(mixed, FakeTransport({mixed.url: body}), NOW, store)
    return store


def run(steps, event, **options):
    if isinstance(steps, dict):
        steps = [steps]
    return apply_steps(compile_steps(steps, **options), event, METADATA)


def test_threat_intel_step_marks_a_matching_event(intel):
    step = {"type": "threat_intel", "table": "feodo_tracker", "fields": ["dst.ip", "src.ip"]}
    out = run(step, {"src": {"ip": "192.0.2.10"}, "dst": {"ip": "198.51.100.23"}}, tables=intel)
    assert out["threat"] == {"indicator": {
        "value": "198.51.100.23", "type": "ip", "source": "abuse.ch Feodo Tracker",
        "first_seen": "2026-11-02T08:15:42.000Z", "last_seen": "2026-12-20T00:00:00.000Z",
        "confidence": 100, "tags": ["botnet-c2", "malware:Emotet", "port:443", "status:online"],
        "table": "feodo_tracker", "matched_field": "dst.ip", "matched_value": "198.51.100.23"}}
    clean = {"src": {"ip": "192.0.2.10"}, "dst": {"ip": "192.0.2.11"}}
    assert run(step, json.loads(json.dumps(clean)), tables=intel) == clean


def test_threat_intel_matches_networks_names_urls_hashes_and_more(intel):
    step = {"type": "threat_intel", "table": "mixed",
            "fields": ["ip", "host", "url", "hash", "mail", "cve"]}

    def hit(event):
        return run(step, event, tables=intel).get("threat", {}).get("indicator", {})

    assert hit({"ip": "203.0.113.200"})["value"] == "203.0.113.0/24"           # in the network
    assert hit({"ip": "203.0.113.77"})["value"] == "203.0.113.77"              # longest prefix
    assert hit({"ip": "::ffff:203.0.113.77"})["value"] == "203.0.113.77"
    assert hit({"host": "EVIL.example.com"})["type"] == "domain"               # any case
    assert hit({"url": "http://evil.example.net/login"})["type"] == "url"
    assert hit({"url": "https://evil.example.com/other/page"})["value"] == "evil.example.com"
    assert hit({"hash": "d41d8cd98f00b204e9800998ecf8427e"})["tags"] == ["why:dropper"]
    assert hit({"hash": "D41D8CD98F00B204E9800998ECF8427E"})["type"] == "md5"
    assert hit({"mail": "Bob@Example.org"})["confidence"] == 20
    assert hit({"cve": ["CVE-2099-00001", "cve-2099-10001"]})["matched_value"] == "cve-2099-10001"
    assert hit({"host": "sub.evil.example.com"}) == {}
    assert hit({"ip": "198.51.100.23"}) == {}                                  # another table


def test_threat_intel_options(intel):
    base = {"type": "threat_intel", "tables": ["feodo_tracker", "mixed"], "fields": ["ip", "host"]}
    # Subdomains are matched only when asked.
    sub = run(dict(base, match_subdomains=True), {"host": "a.b.evil.example.com"}, tables=intel)
    assert sub["threat"]["indicator"]["value"] == "evil.example.com"
    assert sub["threat"]["indicator"]["matched_value"] == "a.b.evil.example.com"
    # The best match is the one with the highest confidence.
    best = run(base, {"ip": "203.0.113.77"}, tables=intel)["threat"]["indicator"]
    assert (best["table"], best["confidence"]) == ("feodo_tracker", 100)
    # all_matches lists every match as well.
    every = run(dict(base, all_matches=True), {"ip": "203.0.113.77", "host": "evil.example.com"},
                tables=intel)["threat"]
    assert [(item["indicator"]["table"], item["indicator"]["value"], item["matched"]["field"])
            for item in every["enrichments"]] == [
        ("feodo_tracker", "203.0.113.77", "ip"), ("mixed", "203.0.113.77", "ip"),
        ("mixed", "evil.example.com", "host")]
    assert every["enrichments"][0]["matched"] == {"atomic": "203.0.113.77", "field": "ip"}
    assert "matched_field" not in every["enrichments"][0]["indicator"]
    # The best match is repeated in the list, but no value is shared between the two:
    # changing one place must not change the other.
    first = every["enrichments"][0]["indicator"]
    assert first["tags"] == every["indicator"]["tags"] and first["tags"]
    assert first["tags"] is not every["indicator"]["tags"]
    # A confidence floor and a type filter.
    floor = dict(base, min_confidence=90)
    assert run(floor, {"host": "evil.example.com"}, tables=intel) == {"host": "evil.example.com"}
    assert run(floor, {"ip": "203.0.113.77"}, tables=intel)["threat"]["indicator"]["table"] == \
        "feodo_tracker"
    only_domains = dict(base, types=["domain"])
    assert "threat" not in run(only_domains, {"ip": "203.0.113.77"}, tables=intel)
    assert "threat" in run(only_domains, {"host": "evil.example.com"}, tables=intel)
    # Another target, and no host-of-URL matching.
    moved = run(dict(base, target="intel"), {"ip": "198.51.100.23"}, tables=intel)
    assert moved["intel"]["indicator"]["value"] == "198.51.100.23" and "threat" not in moved
    no_host = {"type": "threat_intel", "table": "mixed", "fields": ["url"], "url_host": False}
    assert "threat" not in run(no_host, {"url": "https://evil.example.com/x"}, tables=intel)


def test_threat_intel_reads_lists_and_objects_of_values(intel):
    step = {"type": "threat_intel", "table": "mixed", "fields": ["answers", "related"]}
    out = run(step, {"answers": ["192.0.2.1", None, 5, "evil.example.com"]}, tables=intel)
    assert out["threat"]["indicator"]["matched_value"] == "evil.example.com"
    nested = run(step, {"related": {"ip": ["203.0.113.5"], "hosts": {"a": "ok.example.com"}}},
                 tables=intel)
    assert nested["threat"]["indicator"]["value"] == "203.0.113.0/24"
    assert nested["threat"]["indicator"]["matched_field"] == "related"


@pytest.mark.parametrize("value", [
    None, "", " ", 5, 1.5, True, [], {}, [None, [], {}], "\x00", "x" * 100000, "http://[::1",
    "://", "a" * 300 + ".example.com", {"a": {"b": {"c": [1, 2, {"d": None}]}}},
    ["198.51.100.%d" % (n,) for n in range(500)],
])
def test_threat_intel_never_raises_on_odd_values(intel, value):
    step = {"type": "threat_intel", "tables": ["feodo_tracker", "mixed"], "fields": ["v"],
            "match_subdomains": True, "all_matches": True}
    out = run(step, {"v": value}, tables=intel)
    assert out["v"] == value


def test_threat_intel_from_a_file_and_a_plain_csv(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_bytes(b"indicator,type,source,confidence\nbad.example.com,domain,Mine,55\n")
    step = {"type": "threat_intel", "path": str(path), "fields": ["host"]}
    found = run(step, {"host": "bad.example.com"})["threat"]["indicator"]
    assert found == {"value": "bad.example.com", "type": "domain", "source": "Mine",
                     "confidence": 55, "table": "bad_csv", "matched_field": "host",
                     "matched_value": "bad.example.com"}
    with pytest.raises(TransformError, match="reading a file by path is not allowed here"):
        compile_steps([step], allow_files=False)


@pytest.mark.parametrize("change,message", [
    ({"table": None}, "give 'tables'"),
    ({"table": "nope"}, "'table': .*no lookup table"),
    ({"fields": None}, "'fields' must be"),
    ({"fields": []}, "'fields' must be"),
    ({"fields": ["a..b"]}, "invalid field name"),
    ({"target": "_threat"}, "reserved"),
    ({"all_matches": "yes"}, "'all_matches' must be true or false"),
    ({"match_subdomains": 1}, "'match_subdomains' must be true or false"),
    ({"min_confidence": 101}, "'min_confidence' must be at most 100"),
    ({"min_confidence": -1}, "'min_confidence' must be at least 0"),
    ({"types": ["ipv4"]}, "unknown indicator type 'ipv4'"),
    ({"feed": "feodo_tracker"}, "unknown option 'feed'"),
])
def test_threat_intel_refuses_bad_options(intel, change, message):
    spec = dict({"type": "threat_intel", "table": "mixed", "fields": ["ip"]}, **change)
    spec = {key: value for key, value in spec.items() if value is not None}
    with pytest.raises(TransformError, match=r"step 1 \(threat_intel\): .*" + message):
        compile_steps([spec], tables=intel)


def test_threat_intel_refuses_an_mmdb_table(intel):
    from enrich_mmdb_writer import build
    intel.put("geo", build({"198.51.100.0/24": {"country": {"iso_code": "NL"}}}))
    with pytest.raises(TransformError, match="is an MMDB; a threat_intel step needs a table of "
                                             "indicators"):
        compile_steps([{"type": "threat_intel", "table": "geo", "fields": ["ip"]}], tables=intel)
