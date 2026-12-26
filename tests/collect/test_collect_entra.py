"""Microsoft Entra ID sign-in and audit log collectors against a fake transport."""

import logging
from urllib.parse import parse_qs

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.entra import EntraAuditCollector, EntraSignInCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
TENANT = "00001111-aaaa-2222-bbbb-3333cccc4444"
CONFIG = {"tenant_id": TENANT, "client_id": "11112222-bbbb-3333-cccc-4444dddd5555",
          "client_secret": "example-entra-secret"}
SIGNINS = "https://graph.microsoft.com/v1.0/auditLogs/signIns"
NEXT = SIGNINS + "?$top=1000&$skiptoken=9177f2e3532fcd4c4d225f68f7b9bdf7_1000"


def token(value="example-graph-token", expires=3599):
    return {"token_type": "Bearer", "expires_in": expires, "access_token": value}


def signin(ident, created):
    return {"id": ident, "createdDateTime": created, "userPrincipalName": "alice@example.com",
            "status": {"errorCode": 0}}


def page(items, more=None):
    body = {"value": items}
    if more:
        body["@odata.nextLink"] = more
    return body


def test_first_poll_signs_in_with_client_credentials(build, transport):
    transport.add(200, token()).add(200, page([]))
    events, cursor = build(EntraSignInCollector, CONFIG).poll(None)
    access, listing = transport.requests
    assert access.method == "POST"
    assert access.url == "https://login.microsoftonline.com/%s/oauth2/v2.0/token" % TENANT
    form = {name: values[0] for name, values in parse_qs(access.body.decode()).items()}
    assert form == {"grant_type": "client_credentials",
                    "client_id": "11112222-bbbb-3333-cccc-4444dddd5555",
                    "client_secret": "example-entra-secret",
                    "scope": "https://graph.microsoft.com/.default"}
    assert listing.method == "GET" and transport.path(1) == "/v1.0/auditLogs/signIns"
    assert transport.query(1) == {
        "$filter": "createdDateTime ge 2026-12-19T12:00:00Z and "
                   "createdDateTime le 2026-12-20T12:00:00Z",
        "$top": "1000"}
    assert "%20ge%20" in listing.url and "+" not in listing.url
    assert listing.headers["Authorization"] == "Bearer example-graph-token"
    assert "example-entra-secret" not in listing.url + repr(listing.headers)
    assert events == []
    assert cursor["streams"]["events"]["since"] == "2026-12-19T12:00:00.000Z"


def test_follows_next_links_and_keeps_one_token(build, transport):
    transport.add(200, token())
    transport.add(200, page([signin("s3", "2026-12-20T11:50:00Z")], NEXT))
    transport.add(200, page([signin("s2", "2026-12-20T11:40:00Z"),
                             signin("s1", "2026-12-20T11:30:00Z")]))
    events, cursor = build(EntraSignInCollector, CONFIG).poll(None)
    assert [event["id"] for event in events] == ["s3", "s2", "s1"]
    assert transport.requests[2].url == NEXT
    assert len(transport.requests) == 3  # one token for both pages
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:20:00.000Z"  # newest minus 30 minutes
    assert "resume" not in state


def test_overlap_is_read_again_without_repeats(build, transport, clock, roundtrip):
    collector = build(EntraSignInCollector, CONFIG)
    transport.add(200, token())
    transport.add(200, page([signin("s2", "2026-12-20T11:50:00Z"),
                             signin("s1", "2026-12-20T11:45:00Z")]))
    _, cursor = collector.poll(None)
    clock.now = NOW + 300
    # "late" happened before s2 but was published after the first poll.
    transport.add(200, page([signin("s3", "2026-12-20T12:02:00Z"),
                             signin("s2", "2026-12-20T11:50:00Z"),
                             signin("late", "2026-12-20T11:48:00Z"),
                             signin("s1", "2026-12-20T11:45:00Z")]))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["id"] for event in events] == ["s3", "late"]
    assert transport.query()["$filter"].startswith("createdDateTime ge 2026-12-20T11:20:00Z")
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:32:00.000Z"


def test_interrupted_query_resumes_from_its_next_link(build, transport, clock, roundtrip):
    collector = build(EntraSignInCollector, CONFIG)
    transport.add(200, token())
    transport.add(200, page([signin("s3", "2026-12-20T11:50:00Z")], NEXT))
    for _ in range(4):
        transport.add(503, {"error": {"code": "serviceNotAvailable"}})
    events, cursor = collector.poll(None)
    assert [event["id"] for event in events] == ["s3"]
    assert isinstance(collector.errors[0], HttpError) and collector.errors[0].status == 503
    state = cursor["streams"]["events"]
    # Newest first: the older pages are unread, so the lower bound has not moved.
    assert state["since"] == "2026-12-19T12:00:00.000Z"
    assert state["resume"]["page"] == NEXT

    clock.now = NOW + 300
    restarted = build(EntraSignInCollector, CONFIG)
    transport.add(200, token())
    transport.add(200, page([signin("s1", "2026-12-20T09:00:00Z")]))
    events, cursor = restarted.poll(roundtrip(cursor))
    assert [event["id"] for event in events] == ["s1"]
    assert transport.requests[-1].url == NEXT
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:20:00.000Z" and "resume" not in state


def test_expired_skip_token_restarts_the_window(build, transport, roundtrip):
    saved = {"version": 1, "streams": {"events": {
        "since": "2026-12-20T10:00:00.000Z", "seen": [[1797765000000, "s3"]],
        "resume": {"page": NEXT, "until": "2026-12-20T11:55:00.000Z",
                   "newest": "2026-12-20T11:50:00.000Z"}}}}
    transport.add(200, token())
    transport.add(400, {"error": {"code": "BadRequest", "message": "Invalid skip token"}})
    transport.add(200, page([signin("s4", "2026-12-20T11:58:00Z"),
                             signin("s3", "2026-12-20T11:50:00Z")]))
    events, cursor = build(EntraSignInCollector, CONFIG).poll(roundtrip(saved))
    assert [event["id"] for event in events] == ["s4"]
    assert transport.query()["$filter"] == ("createdDateTime ge 2026-12-20T10:00:00Z and "
                                            "createdDateTime le 2026-12-20T12:00:00Z")


def test_next_link_to_another_host_is_refused(build, transport):
    transport.add(200, token())
    transport.add(200, page([signin("s1", "2026-12-20T11:00:00Z")],
                            "https://graph.example.net/v1.0/auditLogs/signIns?$skiptoken=x"))
    with pytest.raises(CollectorError) as err:
        build(EntraSignInCollector, CONFIG).poll(None)
    assert "another host" in str(err.value)
    assert len(transport.requests) == 2


def test_token_is_cached_renewed_and_replaced_on_401(build, transport, clock):
    collector = build(EntraSignInCollector, CONFIG)
    transport.add(200, token("first")).add(200, page([]))
    collector.poll(None)
    clock.now = NOW + 1800
    transport.add(200, page([]))
    collector.poll(None)  # still the cached token
    assert transport.requests[-1].headers["Authorization"] == "Bearer first"
    clock.now = NOW + 3550  # inside the last minute of the token
    transport.add(200, token("second")).add(200, page([]))
    collector.poll(None)
    assert transport.requests[-1].headers["Authorization"] == "Bearer second"

    transport.add(401, {"error": {"code": "InvalidAuthenticationToken"}})
    transport.add(200, token("third"))
    transport.add(200, page([signin("s1", "2026-12-20T12:50:00Z")]))
    events, _ = collector.poll(None)
    assert len(events) == 1
    assert transport.requests[-1].headers["Authorization"] == "Bearer third"


def test_refused_credentials_and_missing_consent(build, transport):
    transport.add(401, {"error": "invalid_client",
                        "error_description": "AADSTS7000215: Invalid client secret provided."})
    with pytest.raises(AuthError) as err:
        build(EntraSignInCollector, CONFIG).poll(None)
    assert "AADSTS7000215" in str(err.value)
    transport.add(200, {"token_type": "Bearer"})
    with pytest.raises(AuthError):
        build(EntraSignInCollector, CONFIG).poll(None)
    # A good token without admin consent for AuditLog.Read.All.
    transport.add(200, token()).add(403, {"error": {"code": "Authorization_RequestDenied"}})
    with pytest.raises(AuthError) as err:
        build(EntraSignInCollector, CONFIG).poll(None)
    assert err.value.status == 403 and len(transport.requests) == 4


def test_throttling_waits_for_retry_after(build, transport, sleeps):
    transport.add(200, token())
    transport.add(429, {"error": {"code": "TooManyRequests"}}, headers={"Retry-After": "7"})
    transport.add(200, page([signin("s1", "2026-12-20T11:00:00Z")]))
    events, _ = build(EntraSignInCollector, CONFIG).poll(None)
    assert len(events) == 1 and sleeps == [7.0]

    del sleeps[:]
    transport.add(200, token()).add(429).add(429).add(200, page([]))
    build(EntraSignInCollector, CONFIG).poll(None)
    assert sleeps == [2.0, 4.0]  # no Retry-After: growing pauses

    transport.add(200, token()).add(429, headers={"Retry-After": "600"})
    with pytest.raises(RateLimited) as err:
        build(EntraSignInCollector, CONFIG).poll(None)
    assert err.value.retry_after == 600.0


def test_malformed_responses_and_samples(build, transport):
    for body in (["x"], {"value": "x"}, {"value": None, "@odata.nextLink": None}):
        transport.add(200, token()).add(200, body)
        assert build(EntraSignInCollector, CONFIG).poll(None)[0] == []
    transport.add(200, token()).add(200, {"value": [None, 5, {"id": 7}, {"id": ""}]})
    assert build(EntraSignInCollector, CONFIG).poll(None)[0] == [{"id": 7}, {"id": ""}]
    transport.add(200, token()).add(200, raw=b"<html>gateway</html>")
    with pytest.raises(CollectorError):
        build(EntraSignInCollector, CONFIG).poll(None)
    transport.add(200, raw=b"not json")
    with pytest.raises(CollectorError):
        build(EntraSignInCollector, CONFIG).poll(None)
    for collector_class in (EntraSignInCollector, EntraAuditCollector):
        samples = list(get_source(collector_class.source_type).samples)
        transport.add(200, token()).add(200, page(samples))
        events, cursor = build(collector_class, CONFIG).poll(None)
        assert events == samples
        assert len(cursor["streams"]["events"]["seen"]) == len(samples)


def test_audit_log_uses_its_own_path_and_time_field(build, transport):
    transport.add(200, token())
    transport.add(200, page([{"id": "Directory_1", "activityDateTime":
                              "2026-12-20T11:30:00.1234567Z"}]))
    events, cursor = build(EntraAuditCollector, dict(CONFIG, lookback_hours=2)).poll(None)
    assert transport.path() == "/v1.0/auditLogs/directoryAudits"
    assert transport.query()["$filter"] == ("activityDateTime ge 2026-12-20T10:00:00Z and "
                                            "activityDateTime le 2026-12-20T12:00:00Z")
    assert len(events) == 1
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:00:00.123Z"


def test_national_cloud_urls(build, transport):
    config = dict(CONFIG, graph_url="https://graph.microsoft.us/",
                  login_url="https://login.microsoftonline.us")
    transport.add(200, token()).add(200, page([]))
    build(EntraSignInCollector, config).poll(None)
    assert transport.requests[0].url.startswith("https://login.microsoftonline.us/" + TENANT)
    assert b"scope=https%3A%2F%2Fgraph.microsoft.us%2F.default" in transport.requests[0].body
    assert transport.requests[1].url.startswith("https://graph.microsoft.us/v1.0/auditLogs/")


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(EntraSignInCollector, CONFIG)
    transport.add(200, token())
    transport.add(200, page([signin("s1", "2026-12-20T11:00:00Z")], NEXT))
    transport.add(403, raw=b"token example-graph-token of example-entra-secret was refused")
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "example-entra-secret" not in text and "example-graph-token" not in text
    assert "[redacted]" in text and "skiptoken" not in str(collector.errors[0])
    assert EntraSignInCollector.secret_fields() == ["client_secret"]

    transport.add(400, {"error_description": "secret example-entra-secret is not valid"})
    with pytest.raises(AuthError) as err:
        build(EntraAuditCollector, CONFIG).poll(None)
    assert "example-entra-secret" not in str(err.value)


@pytest.mark.parametrize("config", [
    {"tenant_id": TENANT, "client_id": "x"},
    dict(CONFIG, tenant_id="example.onmicrosoft.com"),
    dict(CONFIG, tenant_id="../common"),
    dict(CONFIG, graph_url="graph.microsoft.com"),
    dict(CONFIG, lookback_hours="soon"),
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(EntraSignInCollector, config)
