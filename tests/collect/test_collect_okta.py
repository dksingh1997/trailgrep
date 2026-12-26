"""Okta System Log collector against a fake transport."""

from urllib.parse import urlsplit

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, RateLimited
from trailgrep.collect.okta import OktaSystemLogCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"domain": "example.okta.com", "api_token": "example-okta-token"}
NEXT = '<https://example.okta.com/api/v1/logs?after=%s&limit=2>; rel="next"'


def log(uuid, published):
    return {"uuid": uuid, "published": published, "eventType": "user.session.start"}


def test_first_poll_request(build, transport):
    transport.add(200, [])
    events, cursor = build(OktaSystemLogCollector, CONFIG).poll(None)
    request = transport.requests[0]
    assert request.method == "GET"
    assert urlsplit(request.url).netloc == "example.okta.com"
    assert transport.path(0) == "/api/v1/logs"
    assert transport.query(0) == {"since": "2026-12-19T12:00:00.000Z", "sortOrder": "ASCENDING",
                                  "limit": "1000"}
    assert request.headers["Authorization"] == "SSWS example-okta-token"
    assert events == []
    assert cursor["streams"]["events"]["since"] == "2026-12-19T12:00:00.000Z"


def test_follows_the_next_link_until_a_page_is_not_full(build, transport, roundtrip):
    collector = build(OktaSystemLogCollector, CONFIG)
    collector.page_size = 2
    transport.add(200, [log("a", "2026-12-20T11:00:00.000Z"), log("b", "2026-12-20T11:10:00.000Z")],
                  headers={"Link": NEXT % "tok1"})
    # Okta sends a next link even on the last page of a polling query.
    transport.add(200, [log("c", "2026-12-20T11:30:00.500Z")], headers={"Link": NEXT % "tok2"})
    events, cursor = collector.poll(None)
    assert [event["uuid"] for event in events] == ["a", "b", "c"]
    assert len(transport.requests) == 2
    assert transport.requests[1].url == "https://example.okta.com/api/v1/logs?after=tok1&limit=2"
    assert transport.requests[1].headers["Authorization"] == "SSWS example-okta-token"
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:28:00.500Z"  # newest event minus the overlap
    assert [ident for _, ident in state["seen"]] == ["c"]
    assert roundtrip(cursor) == cursor


def test_next_poll_resumes_from_the_cursor_and_drops_overlap_repeats(build, transport, clock,
                                                                    roundtrip):
    collector = build(OktaSystemLogCollector, CONFIG)
    transport.add(200, [log("a", "2026-12-20T11:59:00.000Z")])
    _, cursor = collector.poll(None)
    clock.now = NOW + 300
    transport.add(200, [log("a", "2026-12-20T11:59:00.000Z"), log("b", "2026-12-20T12:03:00.000Z")])
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["uuid"] for event in events] == ["b"]
    assert transport.query()["since"] == "2026-12-20T11:57:00.000Z"
    assert cursor["streams"]["events"]["since"] == "2026-12-20T12:01:00.000Z"


def test_real_sample_events_pass_through_untouched(build, transport):
    samples = list(get_source("okta:system").samples)
    transport.add(200, samples)
    events, cursor = build(OktaSystemLogCollector, CONFIG).poll(None)
    assert events == samples
    assert cursor["streams"]["events"]["since"] == "2026-12-20T10:09:05.002Z"


def test_rate_limit_waits_for_the_reset_header(build, transport, sleeps):
    transport.add(429, {"errorCode": "E0000047"}, headers={"X-Rate-Limit-Reset": str(int(NOW) + 5)})
    transport.add(200, [log("a", "2026-12-20T11:00:00.000Z")])
    events, _ = build(OktaSystemLogCollector, CONFIG).poll(None)
    assert len(events) == 1 and sleeps == [5.0]


def test_long_rate_limit_is_reported_not_slept(build, transport, sleeps):
    transport.add(429, headers={"X-Rate-Limit-Reset": str(int(NOW) + 600)})
    with pytest.raises(RateLimited) as err:
        build(OktaSystemLogCollector, CONFIG).poll(None)
    assert err.value.retry_after == 600.0 and sleeps == []


def test_rate_limit_between_pages_keeps_the_first_page(build, transport, roundtrip):
    collector = build(OktaSystemLogCollector, CONFIG)
    collector.page_size = 1
    transport.add(200, [log("a", "2026-12-20T11:00:00.000Z")], headers={"Link": NEXT % "tok1"})
    transport.add(429, headers={"X-Rate-Limit-Reset": str(int(NOW) + 600)})
    events, cursor = collector.poll(None)
    assert [event["uuid"] for event in events] == ["a"]
    assert isinstance(collector.errors[0], RateLimited)
    assert cursor["streams"]["events"]["resume"]["page"].endswith("after=tok1&limit=2")

    transport.add(200, [])
    events, cursor = collector.poll(roundtrip(cursor))
    assert events == [] and transport.requests[-1].url.endswith("after=tok1&limit=2")
    assert "resume" not in cursor["streams"]["events"]


def test_bad_token_is_an_auth_error(build, transport):
    transport.add(401, {"errorCode": "E0000011", "errorSummary": "Invalid token provided"})
    with pytest.raises(AuthError) as err:
        build(OktaSystemLogCollector, CONFIG).poll(None)
    assert "Invalid token provided" in str(err.value)
    assert "example-okta-token" not in str(err.value)


def test_next_link_to_another_host_is_never_followed(build, transport):
    collector = build(OktaSystemLogCollector, CONFIG)
    collector.page_size = 1
    transport.add(200, [log("a", "2026-12-20T11:00:00.000Z")],
                  headers={"Link": '<https://evil.example.net/api/v1/logs?after=x>; rel="next"'})
    with pytest.raises(CollectorError):
        collector.poll(None)
    assert len(transport.requests) == 1


def test_tampered_resume_link_is_dropped_and_the_window_restarts(build, transport):
    cursor = {"version": 1, "streams": {"events": {
        "since": "2026-12-20T11:00:00.000Z", "seen": [],
        "resume": {"page": "https://evil.example.net/steal", "until": "2026-12-20T11:30:00.000Z",
                   "newest": None}}}}
    transport.add(200, [log("a", "2026-12-20T11:10:00.000Z")])
    events, cursor = build(OktaSystemLogCollector, CONFIG).poll(cursor)
    assert [event["uuid"] for event in events] == ["a"]
    assert urlsplit(transport.requests[0].url).netloc == "example.okta.com"
    assert "resume" not in cursor["streams"]["events"]


def test_unexpected_body_shapes(build, transport):
    transport.add(200, {"not": "a list"})
    events, _ = build(OktaSystemLogCollector, CONFIG).poll(None)
    assert events == []
    transport.add(200, raw=b"<html>maintenance</html>")
    with pytest.raises(CollectorError):
        build(OktaSystemLogCollector, CONFIG).poll(None)


@pytest.mark.parametrize("config", [
    {"domain": "example.okta.com"},
    {"api_token": "t"},
    {"domain": "example.okta.com/path", "api_token": "t"},
    {"domain": "http://example.okta.com", "api_token": "t"},
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(OktaSystemLogCollector, config)


def test_config_schema_marks_the_token_secret():
    assert OktaSystemLogCollector.secret_fields() == ["api_token"]
    assert [field["name"] for field in OktaSystemLogCollector.config_schema()] == [
        "domain", "api_token", "lookback_hours"]
