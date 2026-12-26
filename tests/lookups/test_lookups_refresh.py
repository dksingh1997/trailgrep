"""Tables fetched from an HTTPS URL through an injected transport, the cloud range
formats, and what protects a table from being deleted."""

import json

import pytest

from trailgrep.lookups import LookupsError, cloud_ranges, refs
from trailgrep.lookups import refresh as refreshing

from lookups_testlib import (ASSETS, ASSETS_V2, T0, Clock, FakeTransport, csv_reply,
                             make_service)

URL = "https://example.com/tables/assets.csv"


def _service(tmp_path, *replies, **options):
    transport = FakeTransport(*replies)
    service = make_service(tmp_path, Clock(), transport=transport, **options)
    return service, transport


def _refused(call, *args, **kwargs):
    with pytest.raises(LookupsError) as caught:
        call(*args, **kwargs)
    return caught.value


# -- fetching --------------------------------------------------------------------------------

def test_a_table_can_be_created_from_its_refresh_url(tmp_path):
    service, transport = _service(tmp_path, csv_reply(ASSETS, etag='"v1"'))
    try:
        saved = service.put_from_url("assets", {"url": URL, "every": "6h"}, key_type="cidr",
                                     actor={"id": "usr_1"})
        assert saved["rows"] == 3 and saved["key_type"] == "cidr" and saved["version"] == 1
        assert saved["refresh"] == {
            "url": URL, "every": "6h", "etag": '"v1"', "last_status": "ok", "last_error": None,
            "last_run_at": "2026-12-24T10:05:00.000Z", "next_run_at": "2026-12-24T16:05:00.000Z"}
        assert service["assets"].lookup("198.51.100.9")["owner"] == "ben"
        request = transport.requests[0]
        assert (request.method, request.url) == ("GET", URL)
        assert "If-None-Match" not in request.headers
        assert sorted(request.headers) == ["Accept", "User-Agent"]
    finally:
        service.store.close()


def test_tick_refreshes_only_when_the_schedule_is_due(tmp_path):
    service, transport = _service(tmp_path, csv_reply(ASSETS, etag='"v1"'),
                                  csv_reply(ASSETS_V2, etag='"v2"'))
    try:
        clock = service.now
        service.put_from_url("assets", {"url": URL, "every": "1h"})
        assert service.tick(clock.advance(600)) == {
            "reconciled": 0, "refreshed": [], "unchanged": [], "failed": []}
        assert len(transport.requests) == 1
        done = service.tick(clock.advance(3000))            # one hour after the first fetch
        assert done["refreshed"] == ["assets"] and done["failed"] == []
        assert transport.requests[1].headers["If-None-Match"] == '"v1"'
        info = service.info("assets")
        assert info["version"] == 2 and info["rows"] == 2 and info["can_rollback"] is True
        assert info["refresh"]["etag"] == '"v2"' and info["refresh"]["last_status"] == "ok"
        assert info["refresh"]["next_run_at"] == "2026-12-24T12:05:00.000Z"
        assert service["assets"].lookup("198.51.100.7")["owner"] == "dee"
        assert service.tick(clock.advance(60))["refreshed"] == []
        assert len(transport.requests) == 2
    finally:
        service.store.close()


def test_not_modified_and_identical_content_leave_the_version_alone(tmp_path):
    from trailgrep.lookups.refresh import Response
    service, transport = _service(tmp_path, csv_reply(ASSETS, etag='"v1"'), Response(304),
                                  csv_reply(ASSETS, etag='"v1"'))
    try:
        clock = service.now
        service.put_from_url("assets", {"url": URL, "every": "5m"})
        assert service.tick(clock.advance(300))["unchanged"] == ["assets"]
        info = service.info("assets")
        assert info["version"] == 1 and info["refresh"]["last_status"] == "unchanged"
        assert info["refresh"]["etag"] == '"v1"'
        assert service.tick(clock.advance(300))["unchanged"] == ["assets"]   # same bytes again
        assert service.info("assets")["version"] == 1
        assert len(transport.requests) == 3
    finally:
        service.store.close()


def test_a_failed_refresh_keeps_the_table_and_records_why(tmp_path):
    from trailgrep.lookups.refresh import Response
    service, transport = _service(
        tmp_path, csv_reply(ASSETS), Response(503, b"busy"), OSError("connection reset"),
        csv_reply(b"ip,owner,team\n198.51.100.7,zed\n"), csv_reply(ASSETS_V2))
    try:
        clock = service.now
        service.put_from_url("assets", {"url": URL, "every": "5m"}, key_type="cidr")
        logs = []
        service.log = logs.append
        for expected in ("the server answered 503", "connection reset", "Line 2 has 2 values"):
            assert service.tick(clock.advance(300))["failed"] == ["assets"]
            info = service.info("assets")
            assert info["refresh"]["last_status"] == "error"
            assert expected in info["refresh"]["last_error"]
            assert info["version"] == 1 and info["rows"] == 3
            assert service["assets"].lookup("203.0.113.200")["owner"] == "chi"
        assert len(logs) == 3 and "refreshing assets failed" in logs[0]
        assert service.tick(clock.advance(300))["refreshed"] == ["assets"]
        info = service.info("assets")
        assert info["refresh"]["last_status"] == "ok" and info["refresh"]["last_error"] is None
        assert info["version"] == 2 and info["key_type"] == "cidr"
    finally:
        service.store.close()


def test_refresh_now_raises_the_reason(tmp_path):
    from trailgrep.lookups.refresh import Response
    service, _ = _service(tmp_path, csv_reply(ASSETS), Response(404))
    try:
        service.put_from_url("assets", {"url": URL})
        error = _refused(service.refresh_now, "assets")
        assert error.status == 502 and error.code == "refresh_failed"
        assert "the server answered 404" in error.message
        service.put("plain", ASSETS)
        none = _refused(service.refresh_now, "plain")
        assert none.status == 409 and none.code == "no_refresh_url"
        assert _refused(service.refresh_now, "nothing").status == 404
    finally:
        service.store.close()


def test_a_first_fetch_that_fails_creates_nothing(tmp_path):
    from trailgrep.lookups.refresh import Response
    service, _ = _service(tmp_path, Response(500))
    try:
        assert _refused(service.put_from_url, "assets", {"url": URL}).status == 502
        assert "assets" not in service
        assert _refused(service.put_from_url, "assets", None).status == 400
    finally:
        service.store.close()


def test_a_fetched_file_over_the_size_limit_is_refused(tmp_path):
    service, _ = _service(tmp_path, csv_reply(ASSETS), max_bytes=32)
    try:
        error = _refused(service.put_from_url, "assets", {"url": URL})
        assert error.status == 413 and "assets" not in service
    finally:
        service.store.close()


def test_refresh_can_be_set_and_switched_off_on_an_uploaded_table(tmp_path):
    service, transport = _service(tmp_path, csv_reply(ASSETS_V2, etag='"n"'))
    try:
        clock = service.now
        service.put("assets", ASSETS)
        saved = service.update("assets", {"refresh": {"url": URL, "every": "30m"}})
        assert saved["refresh"] == {"url": URL, "every": "30m"} and saved["version"] == 1
        assert service.tick(clock.advance(1))["refreshed"] == ["assets"]   # never run: due now
        assert service.info("assets")["version"] == 2
        kept = service.update("assets", {"refresh": {"url": URL, "every": "1h"}})
        assert kept["refresh"]["etag"] == '"n"' and kept["refresh"]["every"] == "1h"
        off = service.update("assets", {"refresh": None})
        assert off["refresh"] is None
        assert service.tick(clock.advance(86400)) == {
            "reconciled": 0, "refreshed": [], "unchanged": [], "failed": []}
        assert len(transport.requests) == 1
    finally:
        service.store.close()


# -- what may be fetched ---------------------------------------------------------------------

@pytest.mark.parametrize("url, words", [
    ("http://example.com/t.csv", "Only https://"),
    ("ftp://example.com/t.csv", "Only https://"),
    ("example.com/t.csv", "Only https://"),
    ("https:///t.csv", "Only https://"),
    ("", "starts with https://"),
    (None, "starts with https://"),
    ("https://ana:pw@example.com/t.csv", "user name or password"),
    ("https://localhost/t.csv", "private or local"),
    ("https://db.internal/t.csv", "private or local"),
    ("https://printer.local/t.csv", "private or local"),
    ("https://127.0.0.1/t.csv", "private or local"),
    ("https://10.1.2.3/t.csv", "private or local"),
    ("https://192.168.1.10:8443/t.csv", "private or local"),
    ("https://169.254.169.254/latest/meta-data/", "private or local"),
    ("https://[::1]/t.csv", "private or local"),
    ("https://[fd00::5]/t.csv", "private or local"),
])
def test_urls_that_are_not_fetched(url, words):
    with pytest.raises(LookupsError) as caught:
        refreshing.check_url(url)
    assert caught.value.status == 400 and words in caught.value.message


def test_urls_that_are_fetched():
    for url in ("https://example.com/t.csv", "https://example.com:8443/a/b.json?x=1",
                "https://203.0.113.9/t.csv", "  https://example.com/t.csv  "):
        assert refreshing.check_url(url) == url.strip()


def test_refresh_options_are_checked(tmp_path):
    assert refreshing.check_config(None) is None and refreshing.check_config({}) is None
    assert refreshing.check_config({"url": URL}) == {"url": URL, "every": "24h"}
    assert refreshing.check_config({"url": URL, "every": "2d", "format": "aws-ip-ranges"}) == {
        "url": URL, "every": "2d", "format": "aws-ip-ranges"}
    assert (refreshing.every_seconds("5m"), refreshing.every_seconds("6h"),
            refreshing.every_seconds("1d")) == (300, 21600, 86400)
    for bad, words in (({"url": URL, "every": "4m"}, "at least 5m"),
                       ({"url": URL, "every": "soon"}, "at least 5m"),
                       ({"url": URL, "every": 60}, "at least 5m"),
                       ({"url": URL, "headers": {"Authorization": "x"}}, "no option headers"),
                       ({"url": URL, "format": "xml"}, "refresh format must be one of"),
                       ("https://example.com", "must be an object")):
        with pytest.raises(LookupsError) as caught:
            refreshing.check_config(bad)
        assert words in caught.value.message
    service, transport = _service(tmp_path, csv_reply(ASSETS))
    try:
        _refused(service.put_from_url, "assets", {"url": "https://10.0.0.1/t.csv"})
        _refused(service.put, "assets", ASSETS, refresh={"url": "http://example.com/t.csv"})
        assert transport.requests == [] and "assets" not in service
    finally:
        service.store.close()


# -- the cloud range formats -----------------------------------------------------------------

AWS = {"syncToken": "1", "createDate": "2026-12-01-00-00-00", "prefixes": [
    {"ip_prefix": "198.51.100.0/24", "region": "us-east-1", "service": "AMAZON"},
    {"ip_prefix": "198.51.100.0/24", "region": "us-east-1", "service": "EC2"},
    {"ip_prefix": "203.0.113.0/25", "region": "GLOBAL", "service": "CLOUDFRONT"},
    {"ip_prefix": "not a network", "region": "us-east-1", "service": "S3"}],
    "ipv6_prefixes": [
        {"ipv6_prefix": "2001:db8:100::/40", "region": "eu-west-1", "service": "S3"}]}
GCP = {"syncToken": "2", "creationTime": "2026-12-02T00:00:00", "prefixes": [
    {"ipv4Prefix": "203.0.113.128/25", "service": "Google Cloud", "scope": "europe-west4"},
    {"ipv6Prefix": "2001:db8:200::/40", "service": "Google Cloud", "scope": "global"}]}
AZURE = {"changeNumber": 7, "cloud": "Public", "values": [
    {"name": "Storage.WestEurope", "id": "Storage.WestEurope", "properties": {
        "region": "westeurope", "systemService": "AzureStorage",
        "addressPrefixes": ["198.51.100.64/26", "2001:db8:300::/48"]}},
    {"name": "AzureCloud", "properties": {"region": "", "systemService": "",
                                          "addressPrefixes": ["198.51.100.64/26"]}}]}


def test_aws_ranges_become_rows_in_the_schema():
    rows = cloud_ranges.rows_from("aws-ip-ranges", AWS)
    assert rows == [
        {"cidr": "198.51.100.0/24", "provider": "aws", "service": "EC2;AMAZON",
         "region": "us-east-1", "published": "2026-12-01-00-00-00"},
        {"cidr": "203.0.113.0/25", "provider": "aws", "service": "CLOUDFRONT",
         "region": "GLOBAL", "published": "2026-12-01-00-00-00"},
        {"cidr": "2001:db8:100::/40", "provider": "aws", "service": "S3",
         "region": "eu-west-1", "published": "2026-12-01-00-00-00"}]


def test_gcp_and_azure_ranges_become_rows_in_the_schema():
    assert cloud_ranges.rows_from("gcp-ip-ranges", GCP) == [
        {"cidr": "203.0.113.128/25", "provider": "gcp", "service": "Google Cloud",
         "region": "europe-west4", "published": "2026-12-02T00:00:00"},
        {"cidr": "2001:db8:200::/40", "provider": "gcp", "service": "Google Cloud",
         "region": "global", "published": "2026-12-02T00:00:00"}]
    assert cloud_ranges.rows_from("azure-service-tags", AZURE) == [
        {"cidr": "198.51.100.64/26", "provider": "azure", "service": "AzureStorage;AzureCloud",
         "region": "westeurope", "published": "change 7"},
        {"cidr": "2001:db8:300::/48", "provider": "azure", "service": "AzureStorage",
         "region": "westeurope", "published": "change 7"}]


def test_converted_ranges_load_as_a_cidr_table(tmp_path):
    service = make_service(tmp_path)
    try:
        rows = (cloud_ranges.rows_from("aws-ip-ranges", AWS)
                + cloud_ranges.rows_from("gcp-ip-ranges", GCP)
                + cloud_ranges.rows_from("azure-service-tags", AZURE))
        data = cloud_ranges.to_csv(rows)
        assert data.splitlines()[0] == b"cidr,provider,service,region,published"
        saved = service.put("cloud_ip_ranges", data, key_column="cidr", key_type="cidr")
        assert saved["rows"] == 7 and tuple(saved["columns"]) == cloud_ranges.SCHEMA
        table = service["cloud_ip_ranges"]
        assert table.lookup("198.51.100.70")["provider"] == "azure"     # the /26 inside the /24
        assert table.lookup("198.51.100.5")["service"] == "EC2;AMAZON"
        assert table.lookup("203.0.113.200")["provider"] == "gcp"
        assert table.lookup("2001:db8:100::9")["region"] == "eu-west-1"
        assert table.lookup("192.0.2.1") is None
    finally:
        service.store.close()


def test_files_in_the_wrong_format_are_refused():
    assert cloud_ranges.convert("aws-ip-ranges", json.dumps(AWS).encode()).count(b"\n") == 4
    for chosen, data, words in (
            ("aws-ip-ranges", b"<html>", "the JSON does not parse"),
            ("aws-ip-ranges", b"[]", "it is not a JSON object"),
            ("aws-ip-ranges", b'{"values": []}', "it has no prefixes list"),
            ("gcp-ip-ranges", b'{"prefixes": {}}', "it has no prefixes list"),
            ("azure-service-tags", b'{"prefixes": []}', "it has no values list"),
            ("gcp-ip-ranges", b'{"prefixes": []}', "it lists no networks"),
            ("oracle", b"{}", "Unknown cloud range format")):
        with pytest.raises(LookupsError) as caught:
            cloud_ranges.convert(chosen, data)
        assert caught.value.status == 400 and words in caught.value.message


def test_a_refresh_url_in_a_cloud_format_is_converted(tmp_path):
    from trailgrep.lookups.refresh import Response
    service, _ = _service(tmp_path, Response(200, json.dumps(AWS).encode(),
                                             {"Content-Type": "application/json"}),
                          Response(200, b'{"oops": true}', {"Content-Type": "application/json"}))
    try:
        url = "https://example.com/ip-ranges.json"
        saved = service.put_from_url("cloud_ip_ranges", {"url": url, "format": "aws-ip-ranges"},
                                     key_column="cidr", key_type="cidr")
        assert saved["rows"] == 3 and saved["format"] == "csv"
        assert saved["refresh"]["format"] == "aws-ip-ranges"
        assert service["cloud_ip_ranges"].lookup("203.0.113.9")["service"] == "CLOUDFRONT"
        error = _refused(service.refresh_now, "cloud_ip_ranges")
        assert "not in the aws-ip-ranges format" in error.message
        assert service.info("cloud_ip_ranges")["rows"] == 3
    finally:
        service.store.close()


# -- who refers to a table -------------------------------------------------------------------

def _rule(store, rule_id, query):
    return store.create("rules", {"id": rule_id, "name": rule_id, "severity": "low",
                                  "query": query})


@pytest.mark.parametrize("query, expected", [
    ("_type=aws:cloudtrail | lookup assets ip as sourceIPAddress", True),
    ('sourceIPAddress in lookuptable("assets", "ip")', True),
    ('not sourceIPAddress in lookuptable.read("assets")', True),
    ('* | join type=left lookuptable("assets") on sourceIPAddress = ip', True),
    ('let known = lookuptable("assets", "ip"); sourceIPAddress in $known', True),
    ('user in {{ _type=okta | lookup assets ip as client.ip | fields user }}', True),
    ("assets | lookup other_assets ip", False),
    ('note="lookup assets ip" | count', False),
    ("eventName=assets", False),
    ("* | lookup assets_old ip", False),
])
def test_query_mentions(query, expected):
    assert refs.query_mentions(query, "assets") is expected


def test_a_query_that_does_not_parse_is_checked_as_text():
    assert refs.query_mentions("* | lookup assets ip | | (", "assets") is True
    assert refs.query_mentions('x in lookuptable("assets") | | (', "assets") is True
    assert refs.query_mentions("* | lookup assets2 ip | | (", "assets") is False
    assert refs.query_mentions(None, "assets") is False


def test_steps_mention():
    step = {"type": "lookup", "table": "assets", "key": "ip"}
    assert refs.steps_mention({"transforms": [{"type": "drop_field"}, step]}, "assets")
    assert refs.steps_mention({"config": {"enrich": {"steps": [step]}}}, "assets")
    assert refs.steps_mention({"transforms": [{"type": "threat_match",
                                               "tables": ["tor", "assets"]}]}, "assets")
    assert not refs.steps_mention({"transforms": [step]}, "other")
    assert not refs.steps_mention({"name": "assets", "table": "assets"}, "assets")   # no step


def test_delete_is_refused_while_a_rule_or_an_enrichment_step_uses_the_table(tmp_path):
    service = make_service(tmp_path)
    try:
        store = service.store
        service.put("assets", ASSETS, key_type="cidr")
        service.put("spare", ASSETS)
        rule = _rule(store, "aws.unknown-asset",
                     "_type=aws:cloudtrail | lookup assets ip as sourceIPAddress "
                     "| where owner = null")
        index_rule = store.create("index_rules", {
            "name": "cloudtrail", "source_type": "aws:cloudtrail", "index": "main",
            "transforms": [{"type": "lookup", "table": "assets", "key": "sourceIPAddress"}]})
        error = _refused(service.delete, "assets")
        assert error.status == 409 and error.code == "lookup_table_in_use"
        assert error.message == ("The table assets is used by 1 index rule and 1 rule. Change "
                                 "them first, or add ?force=true to delete it anyway.")
        assert error.details["references"] == [
            {"kind": "rule", "id": rule.id, "name": "aws.unknown-asset"},
            {"kind": "index_rule", "id": index_rule.id, "name": "cloudtrail"}]
        assert error.to_dict()["error"]["references"] == error.details["references"]
        assert "assets" in service and service["assets"].lookup("198.51.100.7") is not None
        assert service.references("spare") == []
        assert service.delete("spare")["deleted"] is True and "spare" not in service
        store.delete("rules", rule.id)
        still = _refused(service.delete, "assets")
        assert still.message.startswith("The table assets is used by 1 index rule.")
        gone = service.delete("assets", force=True, actor={"id": "usr_9"})
        assert gone["deleted"] is True and len(gone["references"]) == 1
        assert "assets" not in service and service.get("assets") is None
        import os
        assert not os.path.exists(os.path.join(service.root, "assets"))
        assert _refused(service.delete, "assets").status == 404
    finally:
        service.store.close()


def test_delete_lets_go_of_the_loaded_table(tmp_path):
    service = make_service(tmp_path)
    try:
        service.put("assets", ASSETS)
        handle = service["assets"]
        assert handle.lookup("198.51.100.7") is not None
        service.delete("assets")
        assert service.cache_stats()["tables"] == 0
        service.put("assets", ASSETS_V2)
        assert service.info("assets")["version"] == 1
        assert service["assets"].lookup("198.51.100.7")["owner"] == "dee"
        assert T0 == service.now()
    finally:
        service.store.close()
