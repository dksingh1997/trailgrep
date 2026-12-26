"""OpenAI organization audit log collector against a fake transport."""

import logging

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.openai import OpenAIAuditCollector, duration_seconds
from trailgrep.sources import get_source

NOW = 1797768000  # 2026-12-20T12:00:00Z
CONFIG = {"admin_key": "sk-admin-example-0001"}


def event(ident, when, kind="project.created"):
    return {"id": ident, "type": kind, "effective_at": when,
            "actor": {"type": "session", "session": {"user": {"email": "alice@example.com"}}}}


def page(items, more=False):
    return {"object": "list", "data": items, "first_id": items[0]["id"] if items else None,
            "last_id": items[-1]["id"] if items else None, "has_more": more}


def test_first_poll(build, transport):
    transport.add(200, page([]))
    events, cursor = build(OpenAIAuditCollector, CONFIG).poll(None)
    request = transport.requests[0]
    assert request.method == "GET" and transport.path(0) == "/v1/organization/audit_logs"
    assert request.url.startswith("https://api.openai.com/")
    assert transport.query(0) == {"effective_at[gte]": str(NOW - 86400),
                                  "effective_at[lte]": str(NOW), "limit": "100"}
    assert request.headers["Authorization"] == "Bearer sk-admin-example-0001"
    assert "sk-admin" not in request.url and request.timeout == 30.0
    assert events == []
    assert cursor == {"version": 1, "streams": {"events": {
        "since": "2026-12-19T12:00:00.000Z", "seen": []}}}


def test_pages_are_followed_with_the_last_id(build, transport):
    transport.add(200, page([event("audit_log-c", NOW - 60), event("audit_log-b", NOW - 120)],
                            more=True))
    transport.add(200, page([event("audit_log-a", NOW - 900)]))
    events, cursor = build(OpenAIAuditCollector, CONFIG).poll(None)
    assert [item["id"] for item in events] == ["audit_log-c", "audit_log-b", "audit_log-a"]
    assert transport.query(1) == {"effective_at[gte]": str(NOW - 86400),
                                  "effective_at[lte]": str(NOW), "limit": "100",
                                  "after": "audit_log-b"}
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:54:00.000Z"  # newest minus five minutes
    assert [ident for _, ident in state["seen"]] == ["audit_log-b", "audit_log-c"]


def test_order_of_events_does_not_matter(build, transport):
    transport.add(200, page([event("audit_log-a", NOW - 900), event("audit_log-c", NOW - 60)],
                            more=True))
    transport.add(200, page([event("audit_log-b", NOW - 120)]))
    _, cursor = build(OpenAIAuditCollector, CONFIG).poll(None)
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:54:00.000Z"


def test_next_poll_overlaps_without_repeats(build, transport, clock, roundtrip):
    collector = build(OpenAIAuditCollector, CONFIG)
    transport.add(200, page([event("audit_log-b", NOW - 30), event("audit_log-a", NOW - 200)]))
    _, cursor = collector.poll(None)
    clock.now = NOW + 300
    transport.add(200, page([event("audit_log-d", NOW + 200), event("audit_log-b", NOW - 30),
                             event("audit_log-late", NOW - 100),
                             event("audit_log-a", NOW - 200)]))
    events, _ = collector.poll(roundtrip(cursor))
    assert [item["id"] for item in events] == ["audit_log-d", "audit_log-late"]
    assert transport.query()["effective_at[gte]"] == str(NOW - 330)
    assert transport.query()["effective_at[lte]"] == str(NOW + 300)


def test_interrupted_query_resumes_with_the_same_range(build, transport, clock, roundtrip):
    collector = build(OpenAIAuditCollector, CONFIG)
    transport.add(200, page([event("audit_log-c", NOW - 60)], more=True))
    for _ in range(4):
        transport.add(500, {"error": {"message": "The server had an error", "type": "server"}})
    events, cursor = collector.poll(None)
    assert len(events) == 1 and collector.errors[0].status == 500
    state = cursor["streams"]["events"]
    assert state["resume"]["page"] == "audit_log-c"
    assert state["since"] == "2026-12-19T12:00:00.000Z"

    clock.now = NOW + 600
    transport.add(200, page([event("audit_log-a", NOW - 900)]))
    events, cursor = build(OpenAIAuditCollector, CONFIG).poll(roundtrip(cursor))
    assert [item["id"] for item in events] == ["audit_log-a"]
    assert transport.query() == {"effective_at[gte]": str(NOW - 86400),
                                 "effective_at[lte]": str(NOW), "limit": "100",
                                 "after": "audit_log-c"}
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:54:00.000Z" and "resume" not in state


def test_unknown_page_id_restarts_the_query(build, transport):
    saved = {"version": 1, "streams": {"events": {
        "since": "2026-12-20T10:00:00.000Z", "seen": [[(NOW - 60) * 1000, "audit_log-c"]],
        "resume": {"page": "audit_log-gone", "until": "2026-12-20T11:59:00.000Z",
                   "newest": "2026-12-20T11:59:00.000Z"}}}}
    transport.add(400, {"error": {"message": "Invalid 'after': no such object"}})
    transport.add(200, page([event("audit_log-d", NOW - 10), event("audit_log-c", NOW - 60)]))
    events, _ = build(OpenAIAuditCollector, CONFIG).poll(saved)
    assert [item["id"] for item in events] == ["audit_log-d"]
    assert "after" not in transport.query()


def test_wrong_kind_of_key_is_an_auth_error(build, transport):
    transport.add(401, {"error": {"message": "Incorrect API key provided: sk-admin-********"}})
    with pytest.raises(AuthError) as err:
        build(OpenAIAuditCollector, CONFIG).poll(None)
    assert err.value.status == 401 and len(transport.requests) == 1
    transport.add(403, {"error": {"message": "This endpoint requires an admin key"}})
    with pytest.raises(AuthError):
        build(OpenAIAuditCollector, CONFIG).poll(None)


def test_rate_limit_headers(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "3"}).add(200, page([]))
    transport.add(429, headers={"retry-after-ms": "1500"}).add(200, page([]))
    transport.add(429, headers={"x-ratelimit-reset-requests": "6s"}).add(200, page([]))
    transport.add(429).add(200, page([]))
    for _ in range(4):
        build(OpenAIAuditCollector, CONFIG).poll(None)
    assert sleeps == [3.0, 1.5, 6.0, 2.0]

    transport.add(429, headers={"x-ratelimit-reset-requests": "6m0s"})
    with pytest.raises(RateLimited) as err:
        build(OpenAIAuditCollector, CONFIG).poll(None)
    assert err.value.retry_after == 360.0
    transport.add(429, headers={"Retry-After": "2", "x-should-retry": "false"})
    with pytest.raises(RateLimited) as err:
        build(OpenAIAuditCollector, CONFIG).poll(None)
    assert err.value.retry_after == 61.0 and len(sleeps) == 4  # no pause, no second try
    assert duration_seconds("1h2m3s") == 3723.0 and duration_seconds("250ms") == 0.25
    assert duration_seconds("soon") is None and duration_seconds(7) is None


def test_malformed_responses_and_samples(build, transport):
    for body in (["x"], {"data": "x", "has_more": True}, {"data": [], "has_more": True},
                 {"data": None, "last_id": 5, "has_more": True}):
        transport.add(200, body)
        assert build(OpenAIAuditCollector, CONFIG).poll(None)[0] == []
    transport.add(200, {"data": [None, "x", {"id": 9, "effective_at": "soon"}]})
    events, cursor = build(OpenAIAuditCollector, CONFIG).poll(None)
    assert events == [{"id": 9, "effective_at": "soon"}]
    assert cursor["streams"]["events"]["seen"] == []
    transport.add(200, raw=b"<html>challenge</html>")
    with pytest.raises(CollectorError):
        build(OpenAIAuditCollector, CONFIG).poll(None)
    samples = list(get_source("openai:audit").samples)
    transport.add(200, page(samples))
    events, cursor = build(OpenAIAuditCollector, CONFIG).poll(None)
    assert events == samples
    assert cursor["streams"]["events"]["since"] == "2026-12-20T10:55:12.000Z"


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(OpenAIAuditCollector, CONFIG)
    transport.add(200, page([event("audit_log-c", NOW - 60)], more=True))
    transport.add(403, raw=b"key sk-admin-example-0001 may not list audit logs")
    events, cursor = collector.poll(None)
    assert len(events) == 1 and isinstance(collector.errors[0], AuthError)
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "sk-admin-example-0001" not in text and "[redacted]" in text
    assert "effective_at" not in str(collector.errors[0])  # no query string in errors
    assert OpenAIAuditCollector.secret_fields() == ["admin_key"]

    for _ in range(4):
        transport.fail()
    with pytest.raises(CollectorError) as err:
        build(OpenAIAuditCollector, CONFIG).poll(None)
    assert not isinstance(err.value, HttpError) and "sk-admin" not in str(err.value)


@pytest.mark.parametrize("config", [{}, {"admin_key": ""},
                                    dict(CONFIG, base_url="ftp://api.openai.com"),
                                    dict(CONFIG, lookback_hours=[1])])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(OpenAIAuditCollector, config)
