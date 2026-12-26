"""SentinelOne activity and threat collectors against a fake transport."""

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, RateLimited
from trailgrep.collect.sentinelone import SentinelOneActivitiesCollector, SentinelOneThreatsCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"console_host": "example.sentinelone.net", "api_token": "example-s1-token"}


def activity(ident, created):
    return {"id": ident, "activityType": 27, "createdAt": created}


def answer(items, next_cursor=None):
    return {"data": items, "pagination": {"nextCursor": next_cursor, "totalItems": len(items)}}


def test_activities_request(build, transport):
    transport.add(200, answer([]))
    events, _ = build(SentinelOneActivitiesCollector, CONFIG).poll(None)
    request = transport.requests[0]
    assert request.url.startswith("https://example.sentinelone.net/web/api/v2.1/activities?")
    assert transport.query(0) == {"createdAt__gte": "2026-12-19T12:00:00.000Z",
                                  "sortBy": "createdAt", "sortOrder": "asc", "limit": "1000"}
    assert request.headers["Authorization"] == "ApiToken example-s1-token"
    assert events == []


def test_activities_pagination_and_cursor(build, transport, clock, roundtrip):
    collector = build(SentinelOneActivitiesCollector, CONFIG)
    transport.add(200, answer([activity("1890000000000000001", "2026-12-20T10:35:00.123456Z"),
                               activity("1890000000000000002", "2026-12-20T10:37:42.650112Z")],
                              "ZXhhbXBsZS1jdXJzb3I="))
    transport.add(200, answer([activity("1890000000000000003", "2026-12-20T10:44:09.004300Z")]))
    events, cursor = collector.poll(None)
    assert [event["id"] for event in events] == ["1890000000000000001", "1890000000000000002",
                                                 "1890000000000000003"]
    assert transport.query(1)["cursor"] == "ZXhhbXBsZS1jdXJzb3I="
    assert cursor["streams"]["events"]["since"] == "2026-12-20T10:42:09.004Z"

    clock.now = NOW + 300
    transport.add(200, answer([activity("1890000000000000003", "2026-12-20T10:44:09.004300Z"),
                               activity("1890000000000000004", "2026-12-20T12:01:00Z")]))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["id"] for event in events] == ["1890000000000000004"]
    assert transport.query()["createdAt__gte"] == "2026-12-20T10:42:09.004Z"


def test_threats_use_the_nested_creation_time_and_numeric_ids(build, transport):
    samples = list(get_source("sentinelone:threats").samples)
    transport.add(200, answer(samples + [{"id": 77, "createdAt": "2026-12-20T11:00:00Z"}]))
    events, cursor = build(SentinelOneThreatsCollector, CONFIG).poll(None)
    assert len(events) == 3
    assert transport.path(0) == "/web/api/v2.1/threats"
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T10:58:00.000Z"
    assert [ident for _, ident in state["seen"]] == ["77"]


def test_rate_limit_and_errors(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "6"}).add(200, answer([]))
    build(SentinelOneActivitiesCollector, CONFIG).poll(None)
    assert sleeps == [6.0]

    for _ in range(4):
        transport.add(429)
    with pytest.raises(RateLimited):
        build(SentinelOneActivitiesCollector, CONFIG).poll(None)

    transport.add(401, {"errors": [{"code": 4010010, "title": "Authentication Failed"}]})
    with pytest.raises(AuthError) as err:
        build(SentinelOneThreatsCollector, CONFIG).poll(None)
    assert "example-s1-token" not in str(err.value)

    transport.add(200, raw=b"<html>login</html>")
    with pytest.raises(CollectorError):
        build(SentinelOneThreatsCollector, CONFIG).poll(None)

    transport.add(200, {"data": None, "pagination": None})
    events, _ = build(SentinelOneThreatsCollector, CONFIG).poll(None)
    assert events == []


def test_error_on_a_later_page_resumes_with_the_vendor_cursor(build, transport, roundtrip):
    collector = build(SentinelOneActivitiesCollector, CONFIG)
    transport.add(200, answer([activity("1", "2026-12-20T10:35:00Z")], "next-1"))
    transport.fail().fail().fail().fail()
    events, cursor = collector.poll(None)
    assert [event["id"] for event in events] == ["1"]
    assert cursor["streams"]["events"]["resume"]["page"] == "next-1"

    # The stored vendor cursor has expired by the next poll: restart from the time cursor.
    transport.add(400, {"errors": [{"title": "Invalid cursor"}]})
    transport.add(200, answer([activity("1", "2026-12-20T10:35:00Z"),
                               activity("2", "2026-12-20T10:40:00Z")]))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["id"] for event in events] == ["2"]
    assert "cursor" not in transport.query()
    assert transport.query()["createdAt__gte"] == "2026-12-20T10:33:00.000Z"


@pytest.mark.parametrize("config", [
    {"console_host": "example.sentinelone.net"},
    {"api_token": "t"},
    {"console_host": "example.sentinelone.net/web", "api_token": "t"},
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(SentinelOneActivitiesCollector, config)
    assert SentinelOneActivitiesCollector.secret_fields() == ["api_token"]
