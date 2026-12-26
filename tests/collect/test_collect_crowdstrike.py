"""CrowdStrike Event Streams collector against a fake transport."""

import json
from urllib.parse import parse_qs

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, RateLimited
from trailgrep.collect.crowdstrike import CrowdStrikeEventStreamsCollector

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"client_id": "example-client-id", "client_secret": "example-client-secret"}
FEED = "https://firehose.crowdstrike.com/sensors/entities/datafeed/v1/%d?appId=trailgrep"


def token(value="example-bearer", expires_in=1799):
    return {"access_token": value, "expires_in": expires_in, "token_type": "bearer"}


def discovery(*partitions):
    return {"resources": [
        {"dataFeedURL": FEED % number, "sessionToken": {"token": "session-%d" % number,
                                                        "expiration": "2026-12-20T12:30:00Z"},
         "refreshActiveSessionURL": "https://api.crowdstrike.com/sensors/entities/"
                                    "datafeed-actions/v1/%d?appId=trailgrep&action_name="
                                    "refresh_active_stream_session" % number,
         "refreshActiveSessionInterval": 1800}
        for number in partitions], "errors": [], "meta": {}}


def stream_event(offset, kind="AuthActivityAuditEvent"):
    return {"metadata": {"offset": offset, "eventType": kind, "eventCreationTime": 1797763200000},
            "event": {"UserId": "alice@example.com"}}


def lines(*events):
    return b"".join(json.dumps(event).encode() + b"\r\n" for event in events)


def test_first_poll_authenticates_discovers_and_reads_the_stream(build, transport, roundtrip):
    transport.add(201, token())
    transport.add(200, discovery(0))
    transport.add(200, raw=lines(stream_event(101), stream_event(102)))
    collector = build(CrowdStrikeEventStreamsCollector, CONFIG)
    events, cursor = collector.poll(None)
    assert [event["metadata"]["offset"] for event in events] == [101, 102]
    assert cursor == {"version": 1, "partitions": {"0": 102}}
    assert roundtrip(cursor) == cursor

    oauth, listing, stream = transport.requests
    assert oauth.method == "POST" and oauth.url == "https://api.crowdstrike.com/oauth2/token"
    assert parse_qs(oauth.body.decode()) == {"client_id": ["example-client-id"],
                                             "client_secret": ["example-client-secret"]}
    assert oauth.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert transport.path(1) == "/sensors/entities/datafeed/v2"
    assert transport.query(1) == {"appId": "trailgrep", "format": "json"}
    assert listing.headers["Authorization"] == "Bearer example-bearer"
    # The first read has no offset; the session token, not the bearer token, opens the feed.
    assert stream.url == FEED % 0
    assert stream.headers["Authorization"] == "Token session-0"
    assert stream.stream_seconds == 20.0
    for request in transport.requests:
        assert "example-client-secret" not in request.url


def test_next_poll_reuses_the_token_and_resumes_from_the_offset(build, transport, roundtrip):
    collector = build(CrowdStrikeEventStreamsCollector, CONFIG)
    transport.add(201, token()).add(200, discovery(0))
    transport.add(200, raw=lines(stream_event(101), stream_event(102)))
    _, cursor = collector.poll(None)

    transport.add(200, discovery(0))
    # The vendor may send the event at the offset again; it must not be delivered twice.
    transport.add(200, raw=lines(stream_event(102), stream_event(103)))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["metadata"]["offset"] for event in events] == [103]
    assert cursor["partitions"] == {"0": 103}
    assert len(transport.requests) == 5  # no second token request
    assert transport.requests[-1].url == (FEED % 0) + "&offset=102"


def test_token_is_renewed_when_it_is_about_to_expire(build, transport, clock):
    collector = build(CrowdStrikeEventStreamsCollector, CONFIG)
    transport.add(201, token("first", 1799)).add(200, discovery(0)).add(200, raw=b"")
    collector.poll(None)
    clock.now = NOW + 1750
    transport.add(201, token("second")).add(200, discovery(0)).add(200, raw=b"")
    collector.poll(None)
    assert transport.requests[3].url.endswith("/oauth2/token")
    assert transport.requests[4].headers["Authorization"] == "Bearer second"


def test_revoked_cached_token_is_replaced_once(build, transport):
    collector = build(CrowdStrikeEventStreamsCollector, CONFIG)
    transport.add(201, token("first")).add(200, discovery(0)).add(200, raw=b"")
    collector.poll(None)
    transport.add(401, {"errors": [{"code": 401,
                                    "message": "access denied, invalid bearer token"}]})
    transport.add(201, token("second")).add(200, discovery(0))
    transport.add(200, raw=lines(stream_event(7)))
    events, _ = collector.poll(None)
    assert len(events) == 1
    assert transport.requests[-2].headers["Authorization"] == "Bearer second"


def test_bad_credentials(build, transport):
    transport.add(401, {"errors": [{"code": 401, "message": "access denied, invalid client"}]})
    with pytest.raises(AuthError) as err:
        build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)
    assert "example-client-secret" not in str(err.value)

    transport.add(201, {"token_type": "bearer"})
    with pytest.raises(AuthError):
        build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)

    # A fresh token that is refused for the stream listing is not retried.
    transport.add(201, token()).add(403, {"errors": [{"code": 403, "message": "access denied"}]})
    with pytest.raises(AuthError):
        build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)


def test_rate_limit_header_is_an_epoch_time(build, transport, sleeps):
    transport.add(429, headers={"X-RateLimit-RetryAfter": str(int(NOW) + 9)})
    transport.add(201, token()).add(200, discovery(0)).add(200, raw=b"")
    build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)
    assert sleeps == [9.0]

    transport.add(429, headers={"X-RateLimit-RetryAfter": str(int(NOW) + 900)})
    with pytest.raises(RateLimited) as err:
        build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)
    assert err.value.retry_after == 900.0


def test_cut_off_last_line_and_keepalives_are_ignored(build, transport):
    body = (b"\r\n" + lines(stream_event(1)) + b"\r\n\r\n" + lines(stream_event(2))
            + b'{"metadata": {"offs')
    transport.add(201, token()).add(200, discovery(0)).add(200, raw=body)
    events, cursor = build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)
    assert [event["metadata"]["offset"] for event in events] == [1, 2]
    assert cursor["partitions"] == {"0": 2}


def test_quiet_stream_keeps_the_cursor(build, transport):
    transport.add(201, token()).add(200, discovery(0)).add(200, raw=b"")
    events, cursor = build(CrowdStrikeEventStreamsCollector, CONFIG).poll(
        {"version": 1, "partitions": {"0": 55}})
    assert events == [] and cursor == {"version": 1, "partitions": {"0": 55}}
    assert transport.requests[-1].url.endswith("&offset=55")


def test_partitions_have_separate_offsets_and_failures(build, transport):
    collector = build(CrowdStrikeEventStreamsCollector, CONFIG)
    transport.add(201, token()).add(200, discovery(0, 1))
    transport.add(200, raw=lines(stream_event(10)))
    transport.add(404, {"errors": [{"code": 404, "message": "stream not found"}]})
    events, cursor = collector.poll({"version": 1, "partitions": {"0": 9, "1": 500}})
    assert [event["metadata"]["offset"] for event in events] == [10]
    assert cursor["partitions"] == {"0": 10, "1": 500}  # the failed partition did not move
    assert len(collector.errors) == 1 and collector.errors[0].status == 404
    assert transport.requests[-1].url == (FEED % 1) + "&offset=500"


def test_all_partitions_failing_raises(build, transport):
    transport.add(201, token()).add(200, discovery(0))
    transport.add(404, {"errors": [{"code": 404, "message": "stream not found"}]})
    with pytest.raises(CollectorError):
        build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)


def test_feed_url_on_another_domain_never_gets_the_session_token(build, transport):
    listing = discovery(0)
    listing["resources"][0]["dataFeedURL"] = "https://firehose.evil.example.net/v1/0?appId=trailgrep"
    transport.add(201, token()).add(200, listing)
    with pytest.raises(CollectorError):
        build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)
    assert len(transport.requests) == 2

    listing["resources"][0] = {"dataFeedURL": FEED % 0}  # no session token
    transport.add(201, token()).add(200, listing)
    with pytest.raises(CollectorError):
        build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None)


def test_no_streams_and_odd_events(build, transport):
    transport.add(201, token()).add(200, {"resources": None})
    assert build(CrowdStrikeEventStreamsCollector, CONFIG).poll(None) == (
        [], {"version": 1, "partitions": {}})

    body = lines({"event": {"note": "no metadata"}}) + b"[1, 2]\n" + lines(stream_event(5))
    transport.add(201, token()).add(200, discovery(0)).add(200, raw=body)
    events, cursor = build(CrowdStrikeEventStreamsCollector, CONFIG).poll(
        {"partitions": {"0": "garbage", "1": True}})
    assert len(events) == 2 and cursor["partitions"] == {"0": 5}
    assert transport.requests[-1].url == FEED % 0  # the garbage offset was not sent


def test_regional_base_url_and_custom_app_id(build, transport):
    transport.add(201, token())
    transport.add(200, {"resources": [{
        "dataFeedURL": "https://firehose.eu-1.crowdstrike.com/sensors/entities/datafeed/v1/0"
                       "?appId=siem-2",
        "sessionToken": {"token": "s"}}]})
    transport.add(200, raw=b"")
    build(CrowdStrikeEventStreamsCollector, dict(
        CONFIG, base_url="https://api.eu-1.crowdstrike.com", app_id="siem-2",
        stream_seconds="5")).poll(None)
    assert transport.requests[0].url == "https://api.eu-1.crowdstrike.com/oauth2/token"
    assert transport.query(1)["appId"] == "siem-2"
    assert transport.requests[2].stream_seconds == 5.0


@pytest.mark.parametrize("config", [
    {"client_id": "x"},
    {"client_secret": "y"},
    dict(CONFIG, app_id="has spaces"),
    dict(CONFIG, app_id="x" * 33),
    dict(CONFIG, stream_seconds="long"),
    dict(CONFIG, stream_seconds=0),
    dict(CONFIG, stream_seconds=3600),
    dict(CONFIG, base_url="api.crowdstrike.com"),
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(CrowdStrikeEventStreamsCollector, config)
    assert CrowdStrikeEventStreamsCollector.secret_fields() == ["client_secret"]
