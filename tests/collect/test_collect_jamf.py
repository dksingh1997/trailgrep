"""Jamf audit and inventory collectors against a fake transport."""

import logging
from urllib.parse import parse_qs, urlsplit

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.jamf import JamfAuditCollector, JamfInventoryCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
ENV = "e77c1408-10c8-4007-b177-abc9157fbcaa"
AUDIT = {"environment_id": ENV, "client_id": "example-client-id",
         "client_secret": "example-jamf-secret"}
INVENTORY = {"server": "example.jamfcloud.com", "client_id": "example-client-id",
             "client_secret": "example-jamf-secret"}


def token(value="example-jamf-token", expires_in=900):
    return {"access_token": value, "expires_in": expires_in, "token_type": "Bearer"}


def audit(ident, time):
    return {"auditId": ident, "txId": "tx-" + ident, "auditSource": "api-gateway",
            "auditType": "api.call", "orgId": "org-1a2b3c", "time": time}


def computer(ident, reported):
    return {"id": ident, "udid": "UDID-" + ident, "general": {"name": "mac-" + ident,
                                                              "reportDate": reported}}


# -- audit events --------------------------------------------------------------------------


def test_audit_first_poll_gets_a_token_then_one_window(build, transport):
    transport.add(200, token()).add(200, {"items": []})
    events, cursor = build(JamfAuditCollector, AUDIT).poll(None)
    oauth, listing = transport.requests
    assert oauth.method == "POST" and oauth.url == "https://us.api.jamfcloud.com/auth/token"
    assert parse_qs(oauth.body.decode()) == {
        "grant_type": ["client_credentials"], "client_id": ["example-client-id"],
        "client_secret": ["example-jamf-secret"]}
    assert oauth.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert urlsplit(listing.url).netloc == "us.api.jamfcloud.com"
    assert transport.path(1) == "/audit/v1/audit"
    assert transport.query(1) == {
        "audit-source": "api-gateway,blueprints,ai-policy",
        "since": "2026-12-19T12:00:00.000Z", "until": "2026-12-20T12:00:00.000Z",
        "page-size": "200"}
    assert listing.headers["Authorization"] == "Bearer example-jamf-token"
    assert listing.headers["X-Environment-Id"] == ENV
    assert events == [] and "example-jamf-secret" not in listing.url


def test_audit_pages_newest_first_and_moves_on_only_when_complete(build, transport, roundtrip):
    collector = build(JamfAuditCollector, dict(AUDIT, region="eu"))
    collector.max_pages = 1
    transport.add(200, token())
    transport.add(200, {"items": [audit("c", "2026-12-20T11:50:00Z"),
                                  audit("b", "2026-12-20T11:40:00Z")], "nextCursor": "cur2"})
    events, cursor = collector.poll(None)
    state = cursor["streams"]["events"]
    assert [event["auditId"] for event in events] == ["c", "b"]
    assert state["since"] == "2026-12-19T12:00:00.000Z"  # older pages are still unread
    assert state["resume"]["page"] == "cur2"

    transport.add(200, {"items": [audit("a", "2026-12-20T11:30:00Z")]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["auditId"] for event in events] == ["a"]
    assert transport.query()["cursor"] == "cur2"
    assert transport.query()["until"] == "2026-12-20T12:00:00.000Z"  # the same window
    assert transport.requests[-1].url.startswith("https://eu.api.jamfcloud.com/")
    state = cursor["streams"]["events"]
    assert "resume" not in state and state["since"] == "2026-12-20T11:48:00.000Z"
    assert len(transport.requests) == 3  # the token was reused


def test_audit_overlap_repeats_are_dropped(build, transport, clock, roundtrip):
    collector = build(JamfAuditCollector, AUDIT)
    transport.add(200, token()).add(200, {"items": [audit("a", "2026-12-20T11:59:30Z")]})
    _, cursor = collector.poll(None)
    clock.now = NOW + 120
    transport.add(200, {"items": [audit("b", "2026-12-20T12:01:00Z"),
                                  audit("a", "2026-12-20T11:59:30Z")]})
    events, _ = collector.poll(roundtrip(cursor))
    assert [event["auditId"] for event in events] == ["b"]
    assert transport.query()["since"] == "2026-12-20T11:57:30.000Z"


def test_audit_token_is_renewed_before_it_expires_and_after_a_401(build, transport, clock):
    collector = build(JamfAuditCollector, AUDIT)
    transport.add(200, token("first")).add(200, {"items": []})
    collector.poll(None)
    clock.now = NOW + 850  # inside the last minute of a 15 minute token
    transport.add(200, token("second")).add(200, {"items": []})
    collector.poll(None)
    assert transport.requests[3].headers["Authorization"] == "Bearer second"

    transport.add(401)  # revoked early
    transport.add(200, token("third")).add(200, {"items": [audit("a", "2026-12-20T12:10:00Z")]})
    events, _ = collector.poll(None)
    assert len(events) == 1
    assert transport.requests[-1].headers["Authorization"] == "Bearer third"


def test_audit_bad_credentials_and_fresh_token_refused(build, transport):
    transport.add(401, {"error": "invalid_client"})
    with pytest.raises(AuthError) as err:
        build(JamfAuditCollector, AUDIT).poll(None)
    assert "example-jamf-secret" not in str(err.value)

    transport.add(400, {"error": "invalid_client", "error_description": "bad secret"})
    with pytest.raises(AuthError):
        build(JamfAuditCollector, AUDIT).poll(None)

    transport.add(200, {"token_type": "Bearer"})
    with pytest.raises(AuthError):
        build(JamfAuditCollector, AUDIT).poll(None)

    # A token from another region is refused; a brand-new token is not fetched twice.
    transport.add(200, token()).add(401)
    with pytest.raises(AuthError):
        build(JamfAuditCollector, AUDIT).poll(None)
    assert transport.queue == []


def test_audit_gateway_and_service_rate_limits(build, transport, sleeps):
    transport.add(200, token())
    transport.add(429, {"error": "Rate Limit Exceeded"},
                  headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(NOW) + 3)})
    transport.add(429, {"httpStatus": 429, "errors": [{"code": "TOO_MANY_REQUESTS"}]},
                  headers={"x-ratelimit-remaining": "199", "x-ratelimit-reset": str(int(NOW))})
    transport.add(200, {"items": [audit("a", "2026-12-20T11:00:00Z")]})
    events, _ = build(JamfAuditCollector, AUDIT).poll(None)
    assert len(events) == 1 and sleeps == [3.0, 4.0]  # the reset time, then a growing pause

    transport.add(200, token())
    transport.add(429, headers={"x-ratelimit-remaining": "0",
                                "x-ratelimit-reset": str(int(NOW) + 600)})
    with pytest.raises(RateLimited) as err:
        build(JamfAuditCollector, AUDIT).poll(None)
    assert err.value.retry_after == 600.0


def test_audit_server_error_part_way_returns_what_it_has(build, transport):
    collector = build(JamfAuditCollector, AUDIT)
    transport.add(200, token())
    transport.add(200, {"items": [audit("b", "2026-12-20T11:40:00Z")], "nextCursor": "cur2"})
    for _ in range(4):
        transport.add(502, raw=b"bad gateway")
    events, cursor = collector.poll(None)
    assert [event["auditId"] for event in events] == ["b"]
    assert isinstance(collector.errors[0], HttpError) and collector.errors[0].status == 502
    assert cursor["streams"]["events"]["resume"]["page"] == "cur2"


def test_audit_malformed_responses_and_samples(build, transport):
    transport.add(200, token()).add(200, [1, 2])
    assert build(JamfAuditCollector, AUDIT).poll(None)[0] == []
    transport.add(200, token()).add(200, {"items": {"not": "a list"}, "nextCursor": None})
    assert build(JamfAuditCollector, AUDIT).poll(None)[0] == []
    transport.add(200, token()).add(200, raw=b"not json")
    with pytest.raises(CollectorError):
        build(JamfAuditCollector, AUDIT).poll(None)
    transport.add(200, raw=b"<html>login</html>")
    with pytest.raises(CollectorError):
        build(JamfAuditCollector, AUDIT).poll(None)

    samples = list(get_source("jamf:audit").samples)
    transport.add(200, token()).add(200, {"items": samples})
    events, _ = build(JamfAuditCollector, AUDIT).poll(None)
    assert events == samples


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(JamfAuditCollector, AUDIT)
    transport.add(200, token("example-jamf-token"))
    transport.add(200, {"items": [audit("b", "2026-12-20T11:40:00Z")], "nextCursor": "cur2"})
    transport.add(403, raw=b"client example-jamf-secret with token example-jamf-token: denied")
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "example-jamf-secret" not in text and "example-jamf-token" not in text
    assert "[redacted]" in text
    assert JamfAuditCollector.secret_fields() == ["client_secret"]
    assert JamfInventoryCollector.secret_fields() == ["client_secret"]


@pytest.mark.parametrize("config", [
    dict(AUDIT, region="mars"),
    dict(AUDIT, environment_id="not-a-uuid"),
    dict(AUDIT, audit_sources="a b"),
    dict(AUDIT, audit_sources=",".join("s%d" % n for n in range(51))),
    {"environment_id": ENV, "client_id": "x"},
])
def test_audit_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(JamfAuditCollector, config)


# -- computer inventory --------------------------------------------------------------------


def test_inventory_first_poll_request(build, transport):
    transport.add(200, token(expires_in=60)).add(200, {"totalCount": 0, "results": []})
    events, cursor = build(JamfInventoryCollector, INVENTORY).poll(None)
    oauth, listing = transport.requests
    assert oauth.url == "https://example.jamfcloud.com/api/v1/oauth/token"
    assert transport.path(1) == "/api/v4/computers-inventory"
    query = parse_qs(urlsplit(listing.url).query)
    assert query == {
        "section": ["GENERAL", "HARDWARE", "OPERATING_SYSTEM", "SECURITY", "USER_AND_LOCATION"],
        "page": ["0"], "page-size": ["100"], "sort": ["general.reportDate:asc"],
        "filter": ['general.reportDate>="2026-12-19T12:00:00.000Z"']}
    assert listing.headers["Authorization"] == "Bearer example-jamf-token"
    assert events == [] and cursor["streams"]["events"]["since"] == "2026-12-19T12:00:00.000Z"


def test_inventory_walks_by_report_date_not_by_page_number(build, transport, roundtrip):
    collector = build(JamfInventoryCollector, dict(INVENTORY, sections="general"))
    collector.page_size = 2
    transport.add(200, token())
    transport.add(200, {"results": [computer("1", "2026-12-20T10:00:00Z"),
                                    computer("2", "2026-12-20T10:05:00Z")]})
    # The second request starts at the last report date, so it repeats computer 2.
    transport.add(200, {"results": [computer("2", "2026-12-20T10:05:00Z"),
                                    computer("3", "2026-12-20T10:07:00Z")]})
    transport.add(200, {"results": [computer("3", "2026-12-20T10:07:00Z")]})
    events, cursor = collector.poll(None)
    assert [event["id"] for event in events] == ["1", "2", "3"]
    filters = [parse_qs(urlsplit(request.url).query)["filter"][0]
               for request in transport.requests[1:]]
    assert filters == ['general.reportDate>="2026-12-19T12:00:00.000Z"',
                       'general.reportDate>="2026-12-20T10:05:00.000Z"',
                       'general.reportDate>="2026-12-20T10:07:00.000Z"']
    assert all(transport.query(index)["page"] == "0" for index in (1, 2, 3))
    assert cursor["streams"]["events"]["since"] == "2026-12-20T10:05:00.000Z"
    assert roundtrip(cursor) == cursor


def test_inventory_uses_page_numbers_when_a_page_shares_one_date(build, transport):
    collector = build(JamfInventoryCollector, INVENTORY)
    collector.page_size = 2
    same = "2026-12-20T10:00:00Z"
    transport.add(200, token())
    transport.add(200, {"results": [computer("1", same), computer("2", same)]})
    transport.add(200, {"results": [computer("1", same), computer("2", same)]})
    transport.add(200, {"results": [computer("3", same)]})
    events, _ = collector.poll(None)
    assert [event["id"] for event in events] == ["1", "2", "3"]
    assert [transport.query(index)["page"] for index in (1, 2, 3)] == ["0", "0", "1"]


def test_inventory_new_report_of_a_known_computer_is_a_new_event(build, transport, clock,
                                                                 roundtrip):
    collector = build(JamfInventoryCollector, INVENTORY)
    transport.add(200, token())
    transport.add(200, {"results": [computer("1", "2026-12-20T11:59:00Z")]})
    _, cursor = collector.poll(None)
    clock.now = NOW + 600
    transport.add(200, {"results": [computer("1", "2026-12-20T11:59:00Z"),
                                    computer("1", "2026-12-20T12:08:00Z")]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["general"]["reportDate"] for event in events] == ["2026-12-20T12:08:00Z"]
    assert transport.query()["filter"] == 'general.reportDate>="2026-12-20T11:57:00.000Z"'


def test_inventory_resume_after_a_failure_and_a_tampered_position(build, transport, roundtrip):
    collector = build(JamfInventoryCollector, INVENTORY)
    collector.page_size = 1
    transport.add(200, token())
    transport.add(200, {"results": [computer("1", "2026-12-20T10:00:00Z")]})
    for _ in range(4):
        transport.add(500, raw=b"oops")
    events, cursor = collector.poll(None)
    assert [event["id"] for event in events] == ["1"]
    assert cursor["streams"]["events"]["resume"]["page"] == {
        "from": "2026-12-20T10:00:00.000Z", "page": 0}

    cursor = roundtrip(cursor)
    cursor["streams"]["events"]["resume"]["page"] = {"from": "garbage", "page": -4}
    transport.add(200, {"results": []})
    events, cursor = collector.poll(cursor)
    assert events == [] and "resume" not in cursor["streams"]["events"]
    assert transport.query()["filter"] == 'general.reportDate>="2026-12-20T09:58:00.000Z"'


def test_inventory_malformed_bodies_and_samples(build, transport):
    transport.add(200, token()).add(200, {"results": None})
    assert build(JamfInventoryCollector, INVENTORY).poll(None)[0] == []
    transport.add(200, token()).add(200, {"results": [5, {"id": "9"}, computer("1", "nonsense")]})
    events, cursor = build(JamfInventoryCollector, INVENTORY).poll(None)
    # A report date that cannot be read leaves the cursor where it was.
    assert len(events) == 2
    assert cursor["streams"]["events"]["since"] == "2026-12-19T12:00:00.000Z"

    samples = list(get_source("jamf:inventory").samples)
    transport.add(200, token()).add(200, {"totalCount": 2, "results": samples})
    events, cursor = build(JamfInventoryCollector, INVENTORY).poll(None)
    assert events == samples
    assert cursor["streams"]["events"]["since"] == "2026-12-20T09:45:03.000Z"


@pytest.mark.parametrize("config", [
    dict(INVENTORY, server="https://example.jamfcloud.com/api"),
    dict(INVENTORY, sections="GENERAL;DROP"),
    {"server": "example.jamfcloud.com", "client_secret": "s"},
])
def test_inventory_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(JamfInventoryCollector, config)
