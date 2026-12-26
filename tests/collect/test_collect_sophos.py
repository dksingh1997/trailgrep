"""Sophos Central SIEM collectors against a fake transport."""

import logging
from urllib.parse import parse_qs

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.sophos import SophosAlertsCollector, SophosEventsCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"client_id": "example-client-id", "client_secret": "example-sophos-secret"}
TENANT = "57ca9a6b-885f-4e36-95ec-290548c26059"
REGION = "https://api-us03.central.sophos.com"


def token(value="example-sophos-jwt", expires_in=3600):
    return {"access_token": value, "errorCode": "success", "expires_in": expires_in,
            "message": "OK", "token_type": "bearer"}


def whoami(kind="tenant", region=REGION):
    return {"id": TENANT, "idType": kind,
            "apiHosts": {"global": "https://api.central.sophos.com", "dataRegion": region}}


def event(ident, created):
    return {"id": ident, "type": "Event::Endpoint::UpdateSuccess", "when": created,
            "created_at": created, "location": "host-1", "severity": "LOW"}


def page(items, more=False, cursor="cur-next"):
    return {"has_more": more, "items": items, "next_cursor": cursor}


def ready(transport):
    """Queue the two answers every new collector needs first."""
    return transport.add(200, token()).add(200, whoami())


def test_first_poll_authenticates_finds_the_tenant_and_reads(build, transport):
    ready(transport).add(200, page([]))
    events, cursor = build(SophosEventsCollector, CONFIG).poll(None)
    oauth, who, listing = transport.requests
    assert oauth.method == "POST" and oauth.url == "https://id.sophos.com/api/v2/oauth2/token"
    assert parse_qs(oauth.body.decode()) == {
        "grant_type": ["client_credentials"], "client_id": ["example-client-id"],
        "client_secret": ["example-sophos-secret"], "scope": ["token"]}
    assert who.url == "https://api.central.sophos.com/whoami/v1"
    assert who.headers["Authorization"] == "Bearer example-sophos-jwt"
    assert listing.url.startswith(REGION + "/siem/v1/events?")
    # Sophos serves 24 hours at most; the first poll stays five minutes inside that.
    assert transport.query(2) == {"limit": "1000", "from_date": str(int(NOW) - 86400 + 300)}
    assert listing.headers["X-Tenant-ID"] == TENANT
    assert listing.headers["Authorization"] == "Bearer example-sophos-jwt"
    assert events == [] and cursor["streams"]["events"]["since"] == "2026-12-19T12:05:00.000Z"


def test_alerts_use_their_own_path_and_a_shorter_lookback(build, transport):
    ready(transport).add(200, page([]))
    build(SophosAlertsCollector, dict(CONFIG, lookback_hours=1)).poll(None)
    assert transport.path(2) == "/siem/v1/alerts"
    assert transport.query(2)["from_date"] == str(int(NOW) - 3600)


def test_pages_with_the_cursor_while_has_more(build, transport, roundtrip):
    ready(transport)
    transport.add(200, page([event("a", "2026-12-20T11:00:00.000Z")], more=True, cursor="c2"))
    transport.add(200, page([event("b", "2026-12-20T11:20:00.000Z")], more=False, cursor="c3"))
    collector = build(SophosEventsCollector, dict(CONFIG, exclude_types="Event::A, Event::B"))
    events, cursor = collector.poll(None)
    assert [item["id"] for item in events] == ["a", "b"]
    assert transport.query(2)["exclude_types"] == "Event::A,Event::B"
    assert transport.query(3)["cursor"] == "c2" and "from_date" not in transport.query(3)
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:15:00.000Z" and "resume" not in state
    assert roundtrip(cursor) == cursor


def test_next_poll_reuses_token_and_tenant_and_drops_overlap_repeats(build, transport, clock,
                                                                    roundtrip):
    collector = build(SophosEventsCollector, CONFIG)
    ready(transport).add(200, page([event("a", "2026-12-20T11:58:00.000Z")]))
    _, cursor = collector.poll(None)
    clock.now = NOW + 300
    transport.add(200, page([event("a", "2026-12-20T11:58:00.000Z"),
                             event("b", "2026-12-20T12:02:00.000Z")]))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [item["id"] for item in events] == ["b"]
    assert len(transport.requests) == 4  # no second token or whoami request
    assert transport.query()["from_date"] == str(int(NOW) - 120 - 300)


def test_restart_after_more_than_a_day_asks_for_the_last_24_hours_only(build, transport):
    old = {"version": 1, "streams": {"events": {"since": "2026-12-10T00:00:00.000Z",
                                                "seen": []}}}
    ready(transport).add(200, page([]))
    build(SophosEventsCollector, CONFIG).poll(old)
    assert transport.query()["from_date"] == str(int(NOW) - 86400 + 300)


def test_unfinished_poll_resumes_from_the_vendor_cursor(build, transport, roundtrip):
    collector = build(SophosEventsCollector, CONFIG)
    collector.max_pages = 1
    ready(transport)
    transport.add(200, page([event("a", "2026-12-20T11:00:00.000Z")], more=True, cursor="c2"))
    events, cursor = collector.poll(None)
    assert cursor["streams"]["events"]["resume"]["page"] == "c2"
    transport.add(200, page([event("b", "2026-12-20T11:10:00.000Z")]))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [item["id"] for item in events] == ["b"] and transport.query()["cursor"] == "c2"
    assert "resume" not in cursor["streams"]["events"]


def test_expired_token_is_replaced_once_on_401(build, transport):
    collector = build(SophosEventsCollector, CONFIG)
    ready(transport).add(200, page([]))
    collector.poll(None)
    transport.add(401, {"error": "Unauthorized", "message": "token expired"})
    transport.add(200, token("example-sophos-jwt-2"))
    transport.add(200, page([event("a", "2026-12-20T11:59:00.000Z")]))
    events, _ = collector.poll(None)
    assert len(events) == 1
    assert transport.requests[-1].headers["Authorization"] == "Bearer example-sophos-jwt-2"
    assert transport.requests[-2].url.endswith("/oauth2/token")


def test_token_is_renewed_shortly_before_it_expires(build, transport, clock):
    collector = build(SophosEventsCollector, CONFIG)
    ready(transport).add(200, page([]))
    collector.poll(None)
    clock.now = NOW + 3550
    transport.add(200, token("example-sophos-jwt-2")).add(200, page([]))
    collector.poll(None)
    assert transport.requests[-1].headers["Authorization"] == "Bearer example-sophos-jwt-2"


def test_bad_credentials(build, transport):
    transport.add(400, {"errorCode": "oauth.invalid_client_secret", "message": "Invalid secret"})
    with pytest.raises(AuthError) as err:
        build(SophosEventsCollector, CONFIG).poll(None)
    assert "example-sophos-secret" not in str(err.value)
    transport.add(200, token()).add(401, {"error": "Unauthorized"})
    with pytest.raises(AuthError):
        build(SophosEventsCollector, CONFIG).poll(None)
    assert transport.queue == []


@pytest.mark.parametrize("answer", [
    whoami("partner"), whoami("organization"),
    whoami(region="https://api-us03.central.sophos.com.evil.example.net"),
    whoami(region="http://api-us03.central.sophos.com"),
    {"id": TENANT, "idType": "tenant"}, {"idType": "tenant", "apiHosts": {"dataRegion": REGION}},
    ["not", "an", "object"],
])
def test_whoami_answers_that_cannot_be_used(build, transport, answer):
    transport.add(200, token()).add(200, answer)
    with pytest.raises(CollectorError):
        build(SophosEventsCollector, CONFIG).poll(None)
    assert len(transport.requests) == 2  # nothing was sent to a data region


def test_rate_limit_backoff(build, transport, sleeps):
    ready(transport)
    transport.add(429, {"error": "TooManyRequests"})
    transport.add(429, {"error": "TooManyRequests"}, headers={"Retry-After": "9"})
    transport.add(200, page([event("a", "2026-12-20T11:00:00.000Z")]))
    events, _ = build(SophosEventsCollector, CONFIG).poll(None)
    assert len(events) == 1 and sleeps == [2.0, 9.0]

    ready(transport)
    for _ in range(4):
        transport.add(429, {"error": "TooManyRequests"})
    with pytest.raises(RateLimited):
        build(SophosEventsCollector, CONFIG).poll(None)


def test_server_error_part_way_returns_the_first_page(build, transport, sleeps):
    collector = build(SophosEventsCollector, CONFIG)
    ready(transport)
    transport.add(200, page([event("a", "2026-12-20T11:00:00.000Z")], more=True, cursor="c2"))
    for _ in range(4):
        transport.add(500, {"error": "InternalServerError"})
    events, cursor = collector.poll(None)
    assert [item["id"] for item in events] == ["a"] and sleeps == [2.0, 4.0, 8.0]
    assert isinstance(collector.errors[0], HttpError)
    state = cursor["streams"]["events"]
    assert state["resume"]["page"] == "c2" and state["since"] == "2026-12-19T12:05:00.000Z"


def test_malformed_responses_and_samples(build, transport):
    ready(transport).add(200, {"items": "x", "has_more": True})
    assert build(SophosEventsCollector, CONFIG).poll(None)[0] == []
    ready(transport).add(200, page([None, 3, {"type": "no id"}], more="yes"))
    events, _ = build(SophosEventsCollector, CONFIG).poll(None)
    assert events == [{"type": "no id"}] and len(transport.requests) == 6
    ready(transport).add(200, raw=b"{not json")
    with pytest.raises(CollectorError):
        build(SophosEventsCollector, CONFIG).poll(None)

    for collector_class in (SophosEventsCollector, SophosAlertsCollector):
        samples = list(get_source(collector_class.source_type).samples)
        ready(transport).add(200, page(samples))
        events, cursor = build(collector_class, CONFIG).poll(None)
        assert events == samples
        assert cursor["streams"]["events"]["seen"][-1][1] == samples[-1]["id"]


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(SophosAlertsCollector, CONFIG)
    ready(transport)
    transport.add(200, page([event("a", "2026-12-20T11:00:00.000Z")], more=True, cursor="c2"))
    transport.add(403, raw=b"Bearer example-sophos-jwt (client secret example-sophos-secret)")
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "example-sophos-jwt" not in text and "example-sophos-secret" not in text
    assert "[redacted]" in text
    assert SophosEventsCollector.secret_fields() == ["client_secret"]
    assert [field["name"] for field in SophosAlertsCollector.config_schema()] == [
        "client_id", "client_secret", "lookback_hours"]


@pytest.mark.parametrize("config", [
    {"client_id": "x"}, {"client_secret": "y"}, dict(CONFIG, exclude_types="has space, b"),
    dict(CONFIG, lookback_hours="soon"),
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(SophosEventsCollector, config)
