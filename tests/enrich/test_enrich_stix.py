"""STIX 2.1 patterns and the TAXII 2.1 client, against a fake server. No network."""

import json
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from trailgrep.enrich.stix import (TAXII_MEDIA_TYPE, TaxiiClient, TaxiiError, indicator_objects,
                                parse_stix, pattern_values, stix_indicators)
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.enrich.threatintel import Feed, FeedError, Request, Response, refresh

NOW = "2026-12-20T10:00:00.000Z"
ROOT = "https://taxii.example.org/api1/"
COLLECTION = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"


def indicator(number, pattern, **more):
    item = {"type": "indicator", "spec_version": "2.1",
            "id": "indicator--00000000-0000-4000-8000-%012d" % (number,),
            "created": "2026-12-01T00:00:00.000Z", "modified": "2026-12-02T00:00:00.000Z",
            "pattern": pattern, "pattern_type": "stix", "valid_from": "2026-12-01T00:00:00Z"}
    item.update(more)
    return item


# -- patterns --------------------------------------------------------------------------


@pytest.mark.parametrize("pattern,expected", [
    ("[ipv4-addr:value = '198.51.100.7']", [("ip", "198.51.100.7")]),
    ("[ipv6-addr:value = '2001:db8::7']", [("ip", "2001:db8::7")]),
    ("[ipv4-addr:value ISSUBSET '198.51.100.0/24']", [("ip", "198.51.100.0/24")]),
    ("[domain-name:value = 'bad.example.com']", [("domain", "bad.example.com")]),
    ("[url:value = 'https://bad.example.com/a?b=1']", [("url", "https://bad.example.com/a?b=1")]),
    ("[email-addr:value = 'phish@example.com']", [("email", "phish@example.com")]),
    ("[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
     [("md5", "d41d8cd98f00b204e9800998ecf8427e")]),
    ("[file:hashes.'SHA-1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']",
     [("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709")]),
    ("[file:hashes.'SHA-256' = '" + "ab" * 32 + "']", [("sha256", "ab" * 32)]),
    ("[file:hashes.\"SHA-512\" = '" + "ab" * 64 + "']", [("sha512", "ab" * 64)]),
    ("[artifact:hashes.'SHA-256' = '" + "cd" * 32 + "']", [("sha256", "cd" * 32)]),
    ("[network-traffic:dst_ref.value = '203.0.113.9' AND network-traffic:dst_port = 443]",
     [("ip", "203.0.113.9")]),
    ("[network-traffic:src_ref.value = '203.0.113.8']", [("ip", "203.0.113.8")]),
    ("[email-message:from_ref.value = 'boss@example.net']", [("email", "boss@example.net")]),
    # IN lists, several comparisons, several observation expressions
    ("[domain-name:value IN ('a.example.com', 'b.example.com','c.example.com')]",
     [("domain", "a.example.com"), ("domain", "b.example.com"), ("domain", "c.example.com")]),
    ("[ipv4-addr:value = '198.51.100.7' OR ipv4-addr:value = '198.51.100.8']",
     [("ip", "198.51.100.7"), ("ip", "198.51.100.8")]),
    ("[ipv4-addr:value = '198.51.100.7'] FOLLOWEDBY [domain-name:value = 'x.example.com'] "
     "WITHIN 300 SECONDS", [("ip", "198.51.100.7"), ("domain", "x.example.com")]),
    ("[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e' AND file:name = 'evil.exe']",
     [("md5", "d41d8cd98f00b204e9800998ecf8427e")]),
    # the same value twice is given once; escapes inside a string are undone
    ("[ipv4-addr:value = '198.51.100.7' OR ipv4-addr:value = '198.51.100.7']",
     [("ip", "198.51.100.7")]),
    ("[url:value = 'http://example.com/it\\'s\\\\here']", [("url", "http://example.com/it's\\here")]),
    ("[IPV4-ADDR:value = '198.51.100.7']", [("ip", "198.51.100.7")]),
    ("[ipv4-addr:value='198.51.100.7']", [("ip", "198.51.100.7")]),
    # nothing usable
    ("[domain-name:value MATCHES '^evil']", []), ("[domain-name:value LIKE '%.example.com']", []),
    ("[ipv4-addr:value != '198.51.100.7']", []), ("[process:name = 'cmd.exe']", []),
    ("[file:name = 'x.exe']", []), ("[file:hashes.SSDEEP = '3:abc:def']", []),
    ("[windows-registry-key:key = 'HKLM\\\\Software']", []), ("[ipv4-addr:value = '']", []),
    ("", []), ("not a pattern", []), ("[", []), ("[ipv4-addr:value = 'unclosed]", []),
])
def test_pattern_values(pattern, expected):
    assert pattern_values(pattern) == expected


@pytest.mark.parametrize("pattern", [None, 5, [], {}, b"[ipv4-addr:value = '198.51.100.7']"])
def test_pattern_values_of_something_that_is_not_text(pattern):
    assert pattern_values(pattern) == []


def test_pattern_scanning_stays_fast_on_hostile_text():
    started = time.perf_counter()
    for text in ("[ipv4-addr:value IN (" + "'198.51.100.7', " * 20000,
                 "a:b.c.d.e.f" * 20000, "'" * 100000, "x:" + "'a'." * 30000 + " =",
                 "[a:b = '" + "\\" * 100001, "[ipv4-addr:value IN (" + "'" * 50001 + ")]",
                 "y" * 2000000):
        pattern_values(text)
    assert time.perf_counter() - started < 5.0


# -- indicator objects -----------------------------------------------------------------


def test_indicators_from_a_bundle():
    bundle = {"type": "bundle", "id": "bundle--1", "objects": [
        indicator(1, "[ipv4-addr:value = '198.51.100.44']", confidence=85,
                  indicator_types=["malicious-activity"], labels=["c2", "c2"]),
        indicator(2, "[domain-name:value = 'Bad.Example.COM']", valid_from=None,
                  created="2026-11-30T12:00:00Z", modified=None),
        {"type": "identity", "id": "identity--1", "name": "Example CERT"},
    ]}
    assert list(parse_stix(json.dumps(bundle).encode(), NOW)) == [
        {"indicator": "198.51.100.44", "type": "ip", "first_seen": "2026-12-01T00:00:00.000Z",
         "last_seen": "2026-12-02T00:00:00.000Z", "confidence": "85",
         "tags": ["malicious-activity", "c2"]},
        {"indicator": "bad.example.com", "type": "domain",
         "first_seen": "2026-11-30T12:00:00.000Z", "last_seen": "2026-11-30T12:00:00.000Z",
         "confidence": "", "tags": []}]


def test_indicators_that_are_skipped():
    items = [
        indicator(1, "[ipv4-addr:value = '198.51.100.1']", revoked=True),
        indicator(2, "[ipv4-addr:value = '198.51.100.2']", valid_until="2026-12-20T09:59:59Z"),
        indicator(3, "[ipv4-addr:value = '198.51.100.3']", valid_until="2026-12-20T10:00:01Z"),
        indicator(4, "alert ip any any -> 198.51.100.4 any", pattern_type="snort"),
        indicator(5, "rule x { condition: true }", pattern_type="yara"),
        indicator(6, "[ipv4-addr:value = 'not an address']"),
        indicator(7, "[ipv4-addr:value = '198.51.100.7']", pattern_type=None),
        indicator(8, "[ipv4-addr:value = '198.51.100.8']", valid_until="garbage"),
        indicator(9, None),
    ]
    assert [item["indicator"] for item in stix_indicators(items, NOW)] == [
        "198.51.100.3", "198.51.100.7", "198.51.100.8"]
    # Without a time, nothing is treated as expired.
    assert "198.51.100.2" in [item["indicator"] for item in stix_indicators(items)]


def test_indicator_objects_accepts_a_bundle_an_envelope_a_list_or_one_object():
    one = indicator(1, "[ipv4-addr:value = '198.51.100.1']")
    for document in ({"type": "bundle", "objects": [one, {"type": "malware"}]},
                     {"more": False, "objects": [one]}, [one, "junk", None, 5], one):
        assert list(indicator_objects(document)) == [one]
    for document in (None, 5, "text", {}, {"objects": "x"}, {"objects": None}, {"type": "malware"}):
        assert list(indicator_objects(document)) == []


@pytest.mark.parametrize("data", [b"", b"not json", b"[]", b"{}", b"null", b'{"objects": 5}',
                                  b'{"objects": [{"type": "indicator"}]}',
                                  b'{"objects": [{"type": "indicator", "pattern": 5}]}',
                                  b'{"objects": [{"type": "indicator", "pattern": "[", '
                                  b'"labels": "x", "confidence": "high"}]}', None, 5])
def test_parse_stix_never_raises(data):
    assert list(parse_stix(data, NOW)) == []


# -- a fake TAXII 2.1 server -----------------------------------------------------------


class FakeTaxii(object):
    """Serves discovery, an API root, collections and paged objects."""

    def __init__(self, objects, page=2):
        self.objects = list(objects)
        self.page = page
        self.requests = []
        self.collections = [
            {"id": COLLECTION, "title": "Indicators", "can_read": True, "can_write": False,
             "media_types": [TAXII_MEDIA_TYPE]},
            {"id": "52892447-4d7e-4f70-b94d-d7f22742ff63", "title": "Reports", "can_read": True}]

    def __call__(self, request):
        assert isinstance(request, Request)
        self.requests.append(request)
        parts = urlsplit(request.url)
        query = {key: values[0] for key, values in parse_qs(parts.query).items()}
        if request.headers.get("Authorization") != "Bearer taxii-token":
            return Response(401)
        if request.headers.get("Accept") != TAXII_MEDIA_TYPE:
            return Response(406)
        if parts.path == "/taxii2/":
            return self.json({"title": "Example TAXII", "default": ROOT, "api_roots": [ROOT]})
        if parts.path == "/api1/":
            return self.json({"title": "API root 1", "versions": [TAXII_MEDIA_TYPE],
                              "max_content_length": 10485760})
        if parts.path == "/api1/collections/":
            return self.json({"collections": self.collections})
        if parts.path == "/api1/collections/%s/objects/" % (COLLECTION,):
            assert query.get("match[type]") == "indicator"
            wanted = self.objects
            if query.get("added_after"):
                wanted = [item for item in wanted if item["modified"] > query["added_after"]]
            limit = min(int(query["limit"]), self.page)
            start = int(query.get("next") or 0)
            chunk = wanted[start:start + limit]
            envelope = {"objects": chunk, "more": start + limit < len(wanted)}
            if envelope["more"]:
                envelope["next"] = str(start + limit)
            return self.json(envelope)
        return Response(404)

    @staticmethod
    def json(document):
        return Response(200, json.dumps(document).encode(),
                        {"Content-Type": TAXII_MEDIA_TYPE})

    @property
    def paths(self):
        return [urlsplit(request.url).path for request in self.requests]


OBJECTS = [indicator(n, "[ipv4-addr:value = '198.51.100.%d']" % (n,),
                     modified="2026-12-%02dT00:00:00.000Z" % (n,)) for n in range(1, 6)]


def client(server, **options):
    def request(url, headers):
        merged = dict(headers)
        merged["Authorization"] = "Bearer taxii-token"
        response = server(Request(url, merged))
        return response.status, response.headers, response.body
    return TaxiiClient(ROOT, request, **options)


def test_taxii_discovery_api_root_and_collections():
    server = FakeTaxii(OBJECTS)
    taxii = client(server)
    assert taxii.discovery("https://taxii.example.org/taxii2/")["api_roots"] == [ROOT]
    assert taxii.api_root_information()["title"] == "API root 1"
    assert [item["title"] for item in taxii.collections()] == ["Indicators", "Reports"]
    assert taxii.collection_id("Indicators") == COLLECTION       # by title
    assert taxii.collection_id(COLLECTION) == COLLECTION         # by id
    with pytest.raises(TaxiiError, match="no collection 'Nope' \\(it has: Indicators, Reports\\)"):
        taxii.collection_id("Nope")
    assert all(request.headers["Accept"] == TAXII_MEDIA_TYPE for request in server.requests)
    # An API root given without the trailing slash works the same.
    assert TaxiiClient(ROOT.rstrip("/"), lambda url, headers: (200, {}, b"{}")).api_root == ROOT


def test_taxii_objects_follow_the_pages():
    server = FakeTaxii(OBJECTS, page=2)
    found = list(client(server, page_size=100).objects(COLLECTION, types=["indicator"]))
    assert [item["id"] for item in found] == [item["id"] for item in OBJECTS]
    asked = [parse_qs(urlsplit(request.url).query) for request in server.requests]
    assert [query.get("next") for query in asked] == [None, ["2"], ["4"]]
    assert all(query["limit"] == ["100"] for query in asked)


def test_taxii_added_after_is_sent_and_respected():
    server = FakeTaxii(OBJECTS, page=10)
    found = list(client(server).objects(COLLECTION, "2026-12-03T00:00:00.000Z", ["indicator"]))
    assert [item["id"] for item in found] == [item["id"] for item in OBJECTS[3:]]
    assert "added_after=2026-12-03T00%3A00%3A00.000Z" in server.requests[0].url


def test_taxii_stops_at_the_page_limit():
    server = FakeTaxii(OBJECTS, page=1)
    with pytest.raises(TaxiiError, match="more than 3 pages of 1000 objects"):
        list(client(server, max_pages=3).objects(COLLECTION, types=["indicator"]))


def test_taxii_collection_ids_are_escaped_in_the_url():
    seen = []

    def request(url, headers):
        seen.append(url)
        return 200, {}, b'{"objects": []}'

    list(TaxiiClient(ROOT, request).objects("../../admin?x=1#frag"))
    assert seen == [ROOT + "collections/..%2F..%2Fadmin%3Fx%3D1%23frag/objects/?limit=1000"]


@pytest.mark.parametrize("answer,message", [
    ((401, {}, b""), "answered 401"),
    ((500, {}, b"oops"), "answered 500"),
    ((200, {}, b"<html>"), "invalid JSON"),
    ((200, {}, b"[1, 2]"), "a JSON list, not an object"),
])
def test_taxii_errors(answer, message):
    taxii = TaxiiClient(ROOT, lambda url, headers: answer)
    with pytest.raises(TaxiiError, match=message):
        taxii.collections()
    with pytest.raises(TaxiiError, match=message):
        list(taxii.objects(COLLECTION))


def test_taxii_tolerates_odd_but_valid_answers():
    answers = iter([b'{"collections": "none"}', b"{}", b'{"objects": [1, "x", {"id": "a"}]}',
                    b'{"objects": null, "more": true}', b'{"more": true, "next": ""}', b""])
    taxii = TaxiiClient(ROOT, lambda url, headers: (200, {}, next(answers)))
    assert taxii.collections() == []
    assert taxii.collections() == []
    assert list(taxii.objects(COLLECTION)) == [{"id": "a"}]
    assert list(taxii.objects(COLLECTION)) == []          # `more` without `next` ends it
    assert list(taxii.objects(COLLECTION)) == []
    assert list(taxii.objects(COLLECTION)) == []          # an empty body is an empty envelope


# -- a taxii feed through refresh ------------------------------------------------------


@pytest.fixture
def store(tmp_path):
    return LookupTableStore(tmp_path / "tables")


def test_refresh_a_taxii_feed(store):
    server = FakeTaxii(OBJECTS, page=2)
    feed = Feed("taxii_example", ROOT, "taxii", source="Example TAXII",
                bearer_token="taxii-token", options={"collection": "Indicators"})
    result = refresh(feed, server, NOW, store)
    assert result.total == 5 and result.added == 5
    assert server.paths == ["/api1/collections/"] + ["/api1/collections/%s/objects/"
                                                     % (COLLECTION,)] * 3
    info = store.info("taxii_example")
    assert info.extra["collection"] == COLLECTION and info.extra["format"] == "taxii"
    row = store.get("taxii_example").lookup("198.51.100.3")
    assert row == {"indicator": "198.51.100.3", "type": "ip", "source": "Example TAXII",
                   "first_seen": "2026-12-01T00:00:00.000Z",
                   "last_seen": "2026-12-03T00:00:00.000Z"}


def test_refresh_a_taxii_feed_incrementally(store):
    server = FakeTaxii(OBJECTS[:3], page=10)
    feed = Feed("taxii_inc", ROOT, "taxii", bearer_token="taxii-token",
                expire_after_seconds=None,
                options={"collection": COLLECTION, "incremental": True, "page_size": 50})
    assert refresh(feed, server, "2026-12-03T12:00:00Z", store).total == 3
    server.objects = OBJECTS
    second = refresh(feed, server, "2026-12-06T00:00:00Z", store)
    # Only what changed after the last fetch was asked for; the rest stays in the table.
    assert "added_after=2026-12-03T12%3A00%3A00.000Z" in server.requests[-1].url
    assert "limit=50" in server.requests[-1].url
    assert (second.fetched, second.added, second.kept, second.total) == (2, 2, 3, 5)


def test_refresh_a_taxii_feed_reports_server_errors(store):
    server = FakeTaxii(OBJECTS)
    wrong_token = Feed("taxii_denied", ROOT, "taxii", bearer_token="wrong",
                       options={"collection": "Indicators"})
    with pytest.raises(FeedError, match="feed taxii_denied: TAXII server answered 401"):
        refresh(wrong_token, server, NOW, store)
    missing = Feed("taxii_missing", ROOT, "taxii", bearer_token="taxii-token",
                   options={"collection": "Nope"})
    with pytest.raises(FeedError, match="feed taxii_missing: the TAXII server has no collection"):
        refresh(missing, server, NOW, store)
    assert not store.exists("taxii_denied") and not store.exists("taxii_missing")
