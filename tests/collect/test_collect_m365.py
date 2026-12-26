"""Microsoft 365 Management Activity API collector against a fake transport."""

import logging
from urllib.parse import parse_qs

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.m365 import M365AuditCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
TENANT = "00001111-aaaa-2222-bbbb-3333cccc4444"
ROOT = "https://manage.office.com/api/v1.0/%s/activity/feed" % TENANT
CONFIG = {"tenant_id": TENANT, "client_id": "11112222-bbbb-3333-cccc-4444dddd5555",
          "client_secret": "example-m365-secret", "content_types": "Audit.General"}
ENABLED = [{"contentType": "Audit.General", "status": "enabled", "webhook": None}]


def token(value="example-office-token"):
    return {"token_type": "Bearer", "expires_in": 3599, "access_token": value}


def blob(ident, created, content_type="Audit.General"):
    return {"contentType": content_type, "contentId": ident,
            "contentUri": "%s/audit/%s" % (ROOT, ident),
            "contentCreated": created, "contentExpiration": "2026-12-27T00:00:00.000Z"}


def record(ident):
    return {"Id": ident, "CreationTime": "2026-12-20T11:00:00", "Operation": "FileAccessed",
            "Workload": "SharePoint", "UserId": "alice@example.com"}


def ready(transport, subscriptions=ENABLED):
    """Queue the token and the subscription list that every new collector asks for."""
    return transport.add(200, token()).add(200, subscriptions)


def test_first_poll_starts_missing_subscriptions_and_reads_blobs(build, transport):
    config = dict(CONFIG, content_types="Audit.AzureActiveDirectory, Audit.General")
    ready(transport)
    transport.add(200, {"contentType": "Audit.AzureActiveDirectory", "status": "enabled"})
    transport.add(200, [])                                             # AAD: nothing yet
    transport.add(200, [blob("b1", "2026-12-20T11:40:00.000Z")])       # General: one blob
    transport.add(200, [record("r1"), record("r2")])
    events, cursor = build(M365AuditCollector, config).poll(None)

    access, listed, started, aad, general, content = transport.requests
    assert access.url == "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % TENANT
    form = {name: values[0] for name, values in parse_qs(access.body.decode()).items()}
    assert form["scope"] == "https://manage.office.com/.default"
    assert form["grant_type"] == "client_credentials"
    assert listed.method == "GET" and transport.path(1).endswith("/subscriptions/list")
    assert started.method == "POST" and transport.path(2).endswith("/subscriptions/start")
    assert transport.query(2) == {"contentType": "Audit.AzureActiveDirectory",
                                  "PublisherIdentifier": TENANT}
    assert started.body == b""  # no webhook is registered
    assert transport.path(3) == "/api/v1.0/%s/activity/feed/subscriptions/content" % TENANT
    assert transport.query(3) == {"contentType": "Audit.AzureActiveDirectory",
                                  "startTime": "2026-12-19T12:00:00",
                                  "endTime": "2026-12-20T12:00:00",
                                  "PublisherIdentifier": TENANT}
    assert transport.query(4)["contentType"] == "Audit.General"
    assert content.url == ROOT + "/audit/b1"
    assert content.headers["Authorization"] == "Bearer example-office-token"
    assert [event["Id"] for event in events] == ["r1", "r2"]
    assert sorted(cursor["streams"]) == ["Audit.AzureActiveDirectory", "Audit.General"]
    state = cursor["streams"]["Audit.General"]
    assert state["since"] == "2026-12-20T11:30:00.000Z"  # blob time minus ten minutes
    assert [ident for _, ident in state["seen"]] == ["b1"]


def test_listing_pages_follow_the_next_page_header(build, transport):
    more = ROOT + "/subscriptions/content?contentType=Audit.General&nextPage=2026122000R01"
    ready(transport)
    transport.add(200, [blob("b1", "2026-12-20T10:00:00.000Z")], headers={"NextPageUri": more})
    transport.add(200, [record("r1")])
    transport.add(200, [blob("b2", "2026-12-20T10:30:00.000Z")])
    transport.add(200, [record("r2")])
    events, cursor = build(M365AuditCollector, CONFIG).poll(None)
    assert [event["Id"] for event in events] == ["r1", "r2"]
    assert transport.requests[4].url == more
    assert "resume" not in cursor["streams"]["Audit.General"]


def test_next_poll_skips_blobs_it_has_delivered(build, transport, clock, roundtrip):
    collector = build(M365AuditCollector, CONFIG)
    ready(transport)
    transport.add(200, [blob("b1", "2026-12-20T11:40:00.000Z")]).add(200, [record("r1")])
    _, cursor = collector.poll(None)
    clock.now = NOW + 300
    transport.add(200, [blob("b1", "2026-12-20T11:40:00.000Z"),
                        blob("b2", "2026-12-20T12:03:00.000Z")])
    transport.add(200, [record("r2")])
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["Id"] for event in events] == ["r2"]
    assert transport.requests[-1].url == ROOT + "/audit/b2"  # b1 was not fetched again
    assert transport.query(-2)["startTime"] == "2026-12-20T11:30:00"
    assert transport.query(-2)["endTime"] == "2026-12-20T12:05:00"
    # The subscription list is read once per collector, not on every poll.
    assert sum(1 for request in transport.requests if "/subscriptions/list" in request.url) == 1


def test_long_gap_is_read_a_day_at_a_time_and_at_most_a_week_back(build, transport):
    old = {"version": 1, "streams": {"Audit.General": {"since": "2026-12-01T00:00:00.000Z",
                                                        "seen": []}}}
    ready(transport)
    for _ in range(8):
        transport.add(200, [])
    events, cursor = build(M365AuditCollector, CONFIG).poll(old)
    assert events == []
    windows = [(transport.query(index)["startTime"], transport.query(index)["endTime"])
               for index in range(2, 10)]
    assert windows[0] == ("2026-12-13T12:10:00", "2026-12-14T12:10:00")
    assert windows[1] == ("2026-12-14T12:00:00", "2026-12-15T12:00:00")
    assert windows[-1][1] == "2026-12-20T12:00:00"
    assert all(start < end for start, end in windows)
    assert windows[-1][0] == "2026-12-20T11:00:00"  # each window re-reads ten minutes
    assert cursor["streams"]["Audit.General"]["since"] == "2026-12-20T11:00:00.000Z"


def test_blob_that_fails_is_fetched_again_next_poll(build, transport, clock, roundtrip):
    collector = build(M365AuditCollector, CONFIG)
    ready(transport)
    transport.add(200, [blob("b1", "2026-12-20T11:00:00.000Z"),
                        blob("b2", "2026-12-20T11:20:00.000Z"),
                        blob("b3", "2026-12-20T11:40:00.000Z")])
    transport.add(200, [record("r1")])
    for _ in range(4):
        transport.add(500, {"error": {"code": "AF50000", "message": "Retry the request."}})
    events, cursor = collector.poll(None)
    assert [event["Id"] for event in events] == ["r1"]
    assert isinstance(collector.errors[0], HttpError) and collector.errors[0].status == 500
    state = cursor["streams"]["Audit.General"]
    assert state["since"] == "2026-12-19T12:00:00.000Z"  # has not moved past b2
    assert [ident for _, ident in state["seen"]] == ["b1"] and "resume" not in state

    clock.now = NOW + 300
    transport.add(200, [blob("b1", "2026-12-20T11:00:00.000Z"),
                        blob("b2", "2026-12-20T11:20:00.000Z"),
                        blob("b3", "2026-12-20T11:40:00.000Z")])
    transport.add(200, [record("r2")]).add(200, [record("r3")])
    transport.add(200, [])  # the saved window ended at 12:00; a second one reaches "now"
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["Id"] for event in events] == ["r2", "r3"]
    assert [request.url for request in transport.requests[-3:-1]] == [
        ROOT + "/audit/b2", ROOT + "/audit/b3"]  # b1 was not fetched again
    assert collector.errors == []
    assert cursor["streams"]["Audit.General"]["since"] == "2026-12-20T11:50:00.000Z"


def test_expired_blob_is_recorded_and_passed_over(build, transport):
    collector = build(M365AuditCollector, CONFIG)
    ready(transport)
    transport.add(200, [blob("b1", "2026-12-20T11:00:00.000Z"),
                        blob("b2", "2026-12-20T11:20:00.000Z")])
    transport.add(400, {"error": {"code": "AF20051", "message": "Content requested with the "
                                  "key b1 has already expired."}})
    transport.add(200, [record("r2")])
    events, cursor = collector.poll(None)
    assert [event["Id"] for event in events] == ["r2"]
    assert "AF20051" in str(collector.errors[0])
    state = cursor["streams"]["Audit.General"]
    assert state["since"] == "2026-12-20T11:10:00.000Z" and "resume" not in state


def test_token_refresh_on_401(build, transport, clock):
    collector = build(M365AuditCollector, CONFIG)
    ready(transport).add(200, [])
    collector.poll(None)
    clock.now = NOW + 600
    transport.add(401, {"error": {"code": "AF10001"}})
    transport.add(200, token("second"))
    transport.add(200, [blob("b1", "2026-12-20T12:05:00.000Z")]).add(200, [record("r1")])
    events, _ = collector.poll(None)
    assert len(events) == 1
    assert transport.requests[-1].headers["Authorization"] == "Bearer second"

    transport.add(401, {"error": "invalid_client"})
    with pytest.raises(AuthError):
        build(M365AuditCollector, CONFIG).poll(None)


def test_throttling_backs_off(build, transport, sleeps):
    ready(transport)
    transport.add(429, {"error": {"code": "AF429", "message": "Too many requests."}})
    transport.add(200, [blob("b1", "2026-12-20T11:00:00.000Z")])
    transport.add(429, headers={"Retry-After": "9"})
    transport.add(200, [record("r1")])
    events, _ = build(M365AuditCollector, CONFIG).poll(None)
    assert len(events) == 1 and sleeps == [2.0, 9.0]

    ready(transport).add(200, [blob("b1", "2026-12-20T11:00:00.000Z")])
    transport.add(429, headers={"Retry-After": "900"})
    with pytest.raises(RateLimited) as err:
        build(M365AuditCollector, CONFIG).poll(None)
    assert err.value.retry_after == 900.0


def test_subscription_rules(build, transport):
    # Not allowed to start one: say which content type is missing.
    ready(transport, [])
    with pytest.raises(CollectorError) as err:
        build(M365AuditCollector, dict(CONFIG, start_subscriptions="false")).poll(None)
    assert "Audit.General" in str(err.value) and len(transport.requests) == 2
    # A disabled subscription is started again.
    ready(transport, [{"contentType": "Audit.General", "status": "disabled"}])
    transport.add(200, {"contentType": "Audit.General", "status": "enabled"}).add(200, [])
    build(M365AuditCollector, CONFIG).poll(None)
    assert transport.requests[-2].method == "POST"
    # Stopped behind the collector's back: the next poll checks the list again.
    collector = build(M365AuditCollector, CONFIG)
    ready(transport)
    transport.add(400, {"error": {"code": "AF20022", "message": "No subscription found for "
                                  "the specified content type."}})
    with pytest.raises(HttpError):
        collector.poll(None)
    transport.add(200, []).add(200, {"status": "enabled"}).add(200, [])
    assert collector.poll(None)[0] == []
    assert transport.requests[-2].method == "POST"


def test_malformed_responses_and_samples(build, transport):
    ready(transport, {"error": "x"}).add(200, {}).add(200, {"value": []})
    assert build(M365AuditCollector, CONFIG).poll(None)[0] == []  # list is not an array
    ready(transport).add(200, [None, "x", {"contentId": 5}])
    with pytest.raises(CollectorError) as err:
        build(M365AuditCollector, CONFIG).poll(None)
    assert "contentUri" in str(err.value)
    ready(transport).add(200, [blob("b1", "2026-12-20T11:00:00.000Z")]).add(200, {"Id": "r1"})
    with pytest.raises(CollectorError) as err:
        build(M365AuditCollector, CONFIG).poll(None)
    assert "not a JSON array" in str(err.value)
    ready(transport).add(200, raw=b"<html>")
    with pytest.raises(CollectorError):
        build(M365AuditCollector, CONFIG).poll(None)
    samples = list(get_source("m365:audit").samples)
    ready(transport).add(200, [blob("b1", "2026-12-20T11:00:00.000Z")])
    transport.add(200, samples + [None, "junk"])
    assert build(M365AuditCollector, CONFIG).poll(None)[0] == samples


def test_content_on_another_host_is_refused(build, transport):
    ready(transport)
    entry = blob("b1", "2026-12-20T11:00:00.000Z")
    entry["contentUri"] = "https://manage.example.net/api/v1.0/x/activity/feed/audit/b1"
    transport.add(200, [entry])
    with pytest.raises(CollectorError) as err:
        build(M365AuditCollector, CONFIG).poll(None)
    assert "another host" in str(err.value) and len(transport.requests) == 3


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(M365AuditCollector, CONFIG)
    ready(transport)
    transport.add(200, [blob("b1", "2026-12-20T11:00:00.000Z"),
                        blob("b2", "2026-12-20T11:20:00.000Z")])
    transport.add(200, [record("r1")])
    transport.add(403, raw=b"example-office-token for example-m365-secret is not allowed")
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "example-m365-secret" not in text and "example-office-token" not in text
    assert "[redacted]" in text
    assert M365AuditCollector.secret_fields() == ["client_secret"]


@pytest.mark.parametrize("config", [
    dict(CONFIG, content_types="Audit.Everything"),
    dict(CONFIG, content_types=" , "),
    dict(CONFIG, tenant_id="example.com"),
    dict(CONFIG, publisher_id="not-a-guid"),
    dict(CONFIG, base_url="manage.office.com"),
    {"tenant_id": TENANT, "client_id": "x"},
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(M365AuditCollector, config)


def test_government_cloud_urls(build, transport):
    config = dict(CONFIG, base_url="https://manage.office365.us",
                  login_url="https://login.microsoftonline.us")
    ready(transport).add(200, [])
    build(M365AuditCollector, config).poll(None)
    assert b"scope=https%3A%2F%2Fmanage.office365.us%2F.default" in transport.requests[0].body
    assert transport.requests[2].url.startswith("https://manage.office365.us/api/v1.0/")
