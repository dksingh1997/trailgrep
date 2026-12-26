"""1Password Events API collector against a fake transport."""

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, RateLimited
from trailgrep.collect.onepassword import OnePasswordEventsCollector

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"token": "example-1p-token", "feeds": "signinattempts"}


def page(items, cursor, has_more=False):
    return {"cursor": cursor, "has_more": has_more, "items": items}


def attempt(uuid, timestamp):
    return {"uuid": uuid, "timestamp": timestamp, "category": "success", "type": "credentials_ok"}


def test_first_poll_asks_each_feed_from_the_lookback_time(build, transport):
    for name in ("c-signin", "c-items", "c-audit"):
        transport.add(200, page([], name))
    collector = build(OnePasswordEventsCollector, {"token": "example-1p-token"})
    events, cursor = collector.poll(None)
    assert events == []
    assert [transport.path(index) for index in range(3)] == [
        "/api/v2/signinattempts", "/api/v2/itemusages", "/api/v2/auditevents"]
    for index in range(3):
        request = transport.requests[index]
        assert request.method == "POST"
        assert request.url.startswith("https://events.1password.com/")
        assert request.headers["Authorization"] == "Bearer example-1p-token"
        assert request.headers["Content-Type"] == "application/json"
        assert transport.json(index) == {"limit": 1000, "start_time": "2026-12-19T12:00:00.000Z"}
    assert cursor == {"version": 1, "streams": {"signinattempts": {"cursor": "c-signin"},
                                                "itemusages": {"cursor": "c-items"},
                                                "auditevents": {"cursor": "c-audit"}}}


def test_follows_has_more_then_stores_the_vendor_cursor(build, transport, roundtrip):
    collector = build(OnePasswordEventsCollector, CONFIG)
    transport.add(200, page([attempt("u1", "2026-12-20T11:00:00.119308321Z")], "c1", True))
    transport.add(200, page([attempt("u2", "2026-12-20T11:05:00.5Z")], "c2", False))
    events, cursor = collector.poll(None)
    assert [event["uuid"] for event in events] == ["u1", "u2"]
    assert transport.json(1) == {"cursor": "c1"}
    assert cursor["streams"]["signinattempts"] == {"cursor": "c2",
                                                   "last": "2026-12-20T11:05:00.500Z"}

    # The next poll sends only the stored cursor: no time window, so nothing is re-read.
    transport.add(200, page([attempt("u3", "2026-12-20T12:01:00Z")], "c3"))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["uuid"] for event in events] == ["u3"]
    assert transport.json() == {"cursor": "c2"}
    assert cursor["streams"]["signinattempts"]["cursor"] == "c3"


def test_empty_poll_keeps_position(build, transport, roundtrip):
    collector = build(OnePasswordEventsCollector, CONFIG)
    state = {"version": 1, "streams": {"signinattempts": {"cursor": "c2",
                                                          "last": "2026-12-20T11:05:00.500Z"}}}
    transport.add(200, page([], "c2"))
    events, cursor = collector.poll(roundtrip(state))
    assert events == [] and cursor == state


def test_rejected_cursor_restarts_from_the_last_event_with_overlap(build, transport):
    collector = build(OnePasswordEventsCollector, CONFIG)
    state = {"version": 1, "streams": {"signinattempts": {"cursor": "expired",
                                                          "last": "2026-12-20T11:05:00.500Z"}}}
    transport.add(400, {"Error": {"Message": "invalid cursor"}})
    transport.add(200, page([attempt("u2", "2026-12-20T11:05:00.5Z"),
                             attempt("u3", "2026-12-20T11:30:00Z")], "fresh"))
    events, cursor = collector.poll(state)
    assert transport.json(0) == {"cursor": "expired"}
    assert transport.json(1) == {"limit": 1000, "start_time": "2026-12-20T11:03:00.500Z"}
    # At-least-once: the event at the boundary is delivered again rather than risk a gap.
    assert [event["uuid"] for event in events] == ["u2", "u3"]
    assert cursor["streams"]["signinattempts"] == {"cursor": "fresh",
                                                   "last": "2026-12-20T11:30:00.000Z"}
    assert collector.errors == []


def test_page_limit_leaves_the_rest_for_the_next_poll(build, transport):
    collector = build(OnePasswordEventsCollector, CONFIG)
    collector.max_pages = 2
    transport.add(200, page([attempt("u1", "2026-12-20T11:00:00Z")], "c1", True))
    transport.add(200, page([attempt("u2", "2026-12-20T11:01:00Z")], "c2", True))
    events, cursor = collector.poll(None)
    assert len(events) == 2 and len(transport.requests) == 2
    assert cursor["streams"]["signinattempts"]["cursor"] == "c2"


def test_rate_limit_and_auth_errors(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "3"}).add(200, page([], "c1"))
    build(OnePasswordEventsCollector, CONFIG).poll(None)
    assert sleeps == [3.0]

    transport.add(429, headers={"Retry-After": "600"})
    with pytest.raises(RateLimited) as err:
        build(OnePasswordEventsCollector, CONFIG).poll(None)
    assert err.value.retry_after == 600.0

    transport.add(401, {"Error": {"Message": "Unauthorized access"}})
    with pytest.raises(AuthError) as err:
        build(OnePasswordEventsCollector, CONFIG).poll(None)
    assert "example-1p-token" not in str(err.value)


def test_auth_failure_stops_before_the_other_feeds(build, transport):
    transport.add(401, {"Error": {"Message": "Unauthorized access"}})
    with pytest.raises(AuthError):
        build(OnePasswordEventsCollector, {"token": "t"}).poll(None)
    assert len(transport.requests) == 1


def test_failure_on_a_later_page_keeps_the_position_reached(build, transport, roundtrip):
    collector = build(OnePasswordEventsCollector, CONFIG)
    transport.add(200, page([attempt("u1", "2026-12-20T11:00:00Z")], "c1", True))
    for _ in range(4):
        transport.add(503, raw=b"unavailable")
    events, cursor = collector.poll(None)
    assert [event["uuid"] for event in events] == ["u1"]
    assert collector.errors[0].status == 503
    assert cursor["streams"]["signinattempts"]["cursor"] == "c1"


def test_failing_feed_does_not_hide_events_from_another(build, transport):
    collector = build(OnePasswordEventsCollector,
                      {"token": "t", "feeds": "signinattempts,auditevents"})
    transport.add(200, page([attempt("u1", "2026-12-20T11:00:00Z")], "c1"))
    transport.add(200, raw=b"not json")
    events, cursor = collector.poll(None)
    assert len(events) == 1 and len(collector.errors) == 1
    assert cursor["streams"]["auditevents"] == {}


def test_unexpected_response_shapes(build, transport):
    transport.add(200, ["a", "list"])
    with pytest.raises(CollectorError):
        build(OnePasswordEventsCollector, CONFIG).poll(None)
    transport.add(200, {"items": ["text", {"uuid": "u1"}], "cursor": 7, "has_more": False})
    events, cursor = build(OnePasswordEventsCollector, CONFIG).poll(None)
    assert events == [{"uuid": "u1"}]
    assert cursor["streams"]["signinattempts"] == {}


def test_regional_base_url_and_feed_selection(build, transport):
    transport.add(200, page([], "c1"))
    collector = build(OnePasswordEventsCollector, {
        "token": "t", "base_url": "https://events.1password.eu/", "feeds": ["auditevents"]})
    collector.poll(None)
    assert transport.requests[0].url == "https://events.1password.eu/api/v2/auditevents"


@pytest.mark.parametrize("config", [
    {"token": "t", "feeds": "signinattempts,everything"},
    {"token": "t", "feeds": " , "},
    {"token": "t", "base_url": "events.1password.com"},
    {"feeds": "auditevents"},
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(OnePasswordEventsCollector, config)
