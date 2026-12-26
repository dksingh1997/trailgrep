"""Slack audit log and Atlassian organisation event collectors against a fake transport."""

import pytest

from trailgrep.collect import AuthError, ConfigError, HttpError, RateLimited
from trailgrep.collect.atlassian import AtlassianAuditCollector
from trailgrep.collect.slack import SlackAuditCollector

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
SLACK = {"token": "xoxp-example-not-a-real-token"}
ATLASSIAN = {"org_id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "api_key": "example-atlassian-key"}


def entry(ident, date_create, action="user_login"):
    return {"id": ident, "date_create": date_create, "action": action}


def org_event(ident, time, action="user_added_to_group"):
    return {"id": ident, "type": "events", "attributes": {"time": time, "action": action}}


# -- Slack ---------------------------------------------------------------------------------


def test_slack_request(build, transport):
    transport.add(200, {"entries": [], "response_metadata": {"next_cursor": ""}})
    events, cursor = build(SlackAuditCollector, SLACK).poll(None)
    request = transport.requests[0]
    assert request.url.startswith("https://api.slack.com/audit/v1/logs?")
    assert transport.query(0) == {"oldest": str(int(NOW - 86400)), "latest": str(int(NOW)),
                                  "limit": "1000"}
    assert request.headers["Authorization"] == "Bearer xoxp-example-not-a-real-token"
    assert events == [] and "resume" not in cursor["streams"]["events"]


def test_slack_pages_newest_first_then_advances(build, transport, clock, roundtrip):
    collector = build(SlackAuditCollector, SLACK)
    transport.add(200, {"entries": [entry("e3", 1797767400), entry("e2", 1797767000)],
                        "response_metadata": {"next_cursor": "c2"}})
    transport.add(200, {"entries": [entry("e1", 1797760000)],
                        "response_metadata": {"next_cursor": ""}})
    events, cursor = collector.poll(None)
    assert [event["id"] for event in events] == ["e3", "e2", "e1"]
    assert transport.query(1)["cursor"] == "c2"
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:48:00.000Z"

    clock.now = NOW + 300
    transport.add(200, {"entries": [entry("e4", 1797768100), entry("e3", 1797767400)]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["id"] for event in events] == ["e4"]
    assert transport.query()["oldest"] == str(1797767400 - 120)
    assert transport.query()["latest"] == str(int(NOW + 300))


def test_slack_interrupted_backlog_resumes_before_moving_on(build, transport, roundtrip):
    collector = build(SlackAuditCollector, SLACK)
    transport.add(200, {"entries": [entry("e3", 1797767400)],
                        "response_metadata": {"next_cursor": "c2"}})
    transport.add(429, headers={"Retry-After": "120"})
    events, cursor = collector.poll(None)
    assert [event["id"] for event in events] == ["e3"]
    assert collector.errors[0].retry_after == 120.0
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-19T12:00:00.000Z"  # older pages are still unread
    assert state["resume"]["page"] == "c2"

    transport.add(200, {"entries": [entry("e1", 1797760000)]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["id"] for event in events] == ["e1"]
    assert transport.query()["cursor"] == "c2"
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:48:00.000Z"


def test_slack_rate_limit_and_errors(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "5"})
    transport.add(200, {"entries": [entry("e1", 1797767400)]})
    events, _ = build(SlackAuditCollector, SLACK).poll(None)
    assert len(events) == 1 and sleeps == [5.0]

    transport.add(429, headers={"Retry-After": "600"})
    with pytest.raises(RateLimited):
        build(SlackAuditCollector, SLACK).poll(None)

    transport.add(401, {"ok": False, "error": "invalid_auth"})
    with pytest.raises(AuthError) as err:
        build(SlackAuditCollector, SLACK).poll(None)
    assert "invalid_auth" in str(err.value) and "xoxp" not in str(err.value)

    transport.add(200, ["unexpected"])
    events, _ = build(SlackAuditCollector, SLACK).poll(None)
    assert events == []


def test_slack_config(build):
    with pytest.raises(ConfigError):
        build(SlackAuditCollector, {})
    with pytest.raises(ConfigError):
        build(SlackAuditCollector, {"token": "t", "base_url": "api.slack.com"})
    assert SlackAuditCollector.secret_fields() == ["token"]


# -- Atlassian -----------------------------------------------------------------------------


def test_atlassian_request(build, transport):
    transport.add(200, {"data": [], "meta": {"page_size": 0}})
    events, _ = build(AtlassianAuditCollector, ATLASSIAN).poll(None)
    request = transport.requests[0]
    assert request.url.startswith(
        "https://api.atlassian.com/admin/v1/orgs/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/events?")
    assert transport.query(0) == {"from": str(int((NOW - 86400) * 1000)),
                                  "to": str(int(NOW * 1000))}
    assert request.headers["Authorization"] == "Bearer example-atlassian-key"
    assert events == []


def test_atlassian_org_id_is_escaped(build, transport):
    transport.add(200, {"data": []})
    build(AtlassianAuditCollector, {"org_id": "a/../b", "api_key": "k"}).poll(None)
    assert transport.path(0) == "/admin/v1/orgs/a%2F..%2Fb/events"


def test_atlassian_pagination_by_meta_cursor_and_by_next_link(build, transport, clock, roundtrip):
    collector = build(AtlassianAuditCollector, ATLASSIAN)
    transport.add(200, {"data": [org_event("e3", "2026-12-20T11:50:00.512Z")],
                        "meta": {"next": "cursor-2", "page_size": 1}})
    transport.add(200, {"data": [org_event("e2", "2026-12-20T11:20:00.000Z")], "meta": {},
                        "links": {"next": "https://api.atlassian.com/admin/v1/orgs/x/events"
                                          "?cursor=cursor-3&from=1"}})
    transport.add(200, {"data": [org_event("e1", "2026-12-20T09:00:00.000Z")],
                        "links": {"self": "https://api.atlassian.com/admin/v1/orgs/x/events"}})
    events, cursor = collector.poll(None)
    assert [event["id"] for event in events] == ["e3", "e2", "e1"]
    assert transport.query(1)["cursor"] == "cursor-2"
    assert transport.query(2)["cursor"] == "cursor-3"
    # Every page is requested from the configured organisation, not from the link's URL.
    assert all("/orgs/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/" in r.url for r in transport.requests)
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:48:00.512Z"

    clock.now = NOW + 300
    transport.add(200, {"data": [org_event("e3", "2026-12-20T11:50:00.512Z")]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert events == []
    assert transport.query()["from"] == str(1797767400512 - 120000)


def test_atlassian_rate_limit_and_errors(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "2"}).add(200, {"data": []})
    build(AtlassianAuditCollector, ATLASSIAN).poll(None)
    assert sleeps == [2.0]

    transport.add(401, {"errors": [{"code": "ADMIN-401-1", "title": "Unauthorized"}]})
    with pytest.raises(AuthError):
        build(AtlassianAuditCollector, ATLASSIAN).poll(None)

    transport.add(404, {"errors": [{"code": "ADMIN-404-1", "title": "Org not found"}]})
    with pytest.raises(HttpError) as err:
        build(AtlassianAuditCollector, ATLASSIAN).poll(None)
    assert err.value.status == 404 and "example-atlassian-key" not in str(err.value)

    transport.add(200, "text")
    events, _ = build(AtlassianAuditCollector, ATLASSIAN).poll(None)
    assert events == []


def test_atlassian_config(build):
    for config in ({"org_id": "x"}, {"api_key": "k"}, {}):
        with pytest.raises(ConfigError):
            build(AtlassianAuditCollector, config)
    assert AtlassianAuditCollector.secret_fields() == ["api_key"]
