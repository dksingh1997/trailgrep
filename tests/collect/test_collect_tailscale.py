"""Tailscale configuration audit and network flow log collectors against a fake transport."""

import logging
from urllib.parse import parse_qs

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.tailscale import TailscaleAuditCollector, TailscaleNetworkCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"client_id": "k123456CNTRL", "client_secret": "tskey-client-k123456CNTRL-example"}
KEY = {"api_key": "tskey-api-k123456CNTRL-example"}


def token(value="tskey-example-access-token"):
    return {"access_token": value, "token_type": "Bearer", "expires_in": 3600,
            "scope": "logs:configuration:read"}


def entry(when, target="node1.example.ts.net", action="UPDATE"):
    return {"action": action, "actor": {"id": "uZKk3KSfrH11DEVEL",
                                        "loginName": "alice@example.com", "type": "USER"},
            "eventGroupID": "0378d8f57300d172ef7ae3826e097ef0", "eventTime": when,
            "origin": "ADMIN_CONSOLE", "target": {"name": target, "type": "NODE"},
            "type": "CONFIG"}


def flow(logged, node="nBLYviWLGB21DEVEL"):
    return {"logged": logged, "nodeId": node, "start": logged, "end": logged,
            "virtualTraffic": [{"proto": 6, "src": "10.64.10.21:52343",
                                "dst": "10.64.10.40:443", "txPkts": 1, "txBytes": 60}]}


def logs(*items):
    return {"version": "1.1", "tailnet": "example.com", "logs": list(items)}


def test_first_poll_with_an_oauth_client(build, transport):
    transport.add(200, token()).add(200, logs())
    events, cursor = build(TailscaleAuditCollector, CONFIG).poll(None)
    access, listing = transport.requests
    assert access.method == "POST"
    assert access.url == "https://api.tailscale.com/api/v2/oauth/token"
    form = {name: values[0] for name, values in parse_qs(access.body.decode()).items()}
    assert form == {"grant_type": "client_credentials", "client_id": "k123456CNTRL",
                    "client_secret": "tskey-client-k123456CNTRL-example",
                    "scope": "logs:configuration:read"}
    assert transport.path(1) == "/api/v2/tailnet/-/logging/configuration"
    assert transport.query(1) == {"start": "2026-12-19T12:00:00.000Z",
                                  "end": "2026-12-20T12:00:00.000Z"}
    assert listing.headers["Authorization"] == "Bearer tskey-example-access-token"
    assert "tskey-client" not in listing.url + repr(listing.headers)
    assert events == []
    assert cursor["streams"]["events"]["since"] == "2026-12-19T12:00:00.000Z"


def test_api_access_token_needs_no_token_request(build, transport):
    transport.add(200, logs(entry("2026-12-20T11:00:00.136022207Z")))
    events, _ = build(TailscaleAuditCollector, dict(KEY, tailnet="example.com")).poll(None)
    assert len(transport.requests) == 1 and len(events) == 1
    assert transport.path(0) == "/api/v2/tailnet/example.com/logging/configuration"
    assert transport.requests[0].headers["Authorization"] == (
        "Bearer tskey-api-k123456CNTRL-example")
    # A refused key is not retried: there is nothing to renew it with.
    transport.add(401, {"message": "API token invalid"})
    with pytest.raises(AuthError):
        build(TailscaleAuditCollector, KEY).poll(None)
    assert len(transport.requests) == 2


def test_overlap_drops_entries_already_delivered(build, transport, clock, roundtrip):
    collector = build(TailscaleAuditCollector, KEY)
    first = entry("2026-12-20T11:58:00.100Z")
    twin = entry("2026-12-20T11:59:00.200Z", "node2.example.ts.net")
    transport.add(200, logs(first, twin, dict(twin)))  # two identical entries are both kept
    events, cursor = collector.poll(None)
    assert len(events) == 3
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:54:00.200Z"  # newest minus five minutes
    assert len(state["seen"]) == 3

    clock.now = NOW + 300
    late = entry("2026-12-20T11:58:30.000Z", "node3.example.ts.net")  # appeared afterwards
    newer = entry("2026-12-20T12:03:00.000Z", "node4.example.ts.net")
    transport.add(200, logs(first, late, twin, dict(twin), newer))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [item["target"]["name"] for item in events] == ["node3.example.ts.net",
                                                           "node4.example.ts.net"]
    assert transport.query() == {"start": "2026-12-20T11:54:00.200Z",
                                 "end": "2026-12-20T12:05:00.000Z"}

    # A new process with the stored cursor does not repeat anything either.
    transport.add(200, logs(first, late, twin, dict(twin), newer))
    events, _ = build(TailscaleAuditCollector, KEY).poll(roundtrip(cursor))
    assert events == []


def test_network_logs_are_read_fifteen_minutes_at_a_time(build, transport, roundtrip):
    config = dict(KEY, lookback_hours=0.5)
    transport.add(200, logs(flow("2026-12-20T11:35:00.583893Z")))
    transport.add(200, logs(flow("2026-12-20T11:42:00.000000Z", "nQ4rS7tU1v21DEVEL")))
    transport.add(200, logs(flow("2026-12-20T11:42:00.000000Z", "nQ4rS7tU1v21DEVEL")))
    collector = build(TailscaleNetworkCollector, config)
    events, cursor = collector.poll(None)
    windows = [(transport.query(index)["start"], transport.query(index)["end"])
               for index in range(3)]
    assert windows == [("2026-12-20T11:30:00.000Z", "2026-12-20T11:45:00.000Z"),
                       ("2026-12-20T11:40:00.000Z", "2026-12-20T11:55:00.000Z"),
                       ("2026-12-20T11:50:00.000Z", "2026-12-20T12:00:00.000Z")]
    assert transport.path(0) == "/api/v2/tailnet/-/logging/network"
    # The flow at 11:42 lies in two windows and was read twice, but delivered once.
    assert [item["nodeId"] for item in events] == ["nBLYviWLGB21DEVEL", "nQ4rS7tU1v21DEVEL"]
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:50:00.000Z"


def test_backlog_stops_at_the_page_limit_and_continues(build, transport, clock, roundtrip):
    collector = build(TailscaleNetworkCollector, dict(KEY, lookback_hours=2))
    collector.max_pages = 3
    for _ in range(3):
        transport.add(200, logs())
    _, cursor = collector.poll(None)
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T10:30:00.000Z" and "resume" not in state
    transport.add(200, logs())
    collector.max_pages = 1
    collector.poll(roundtrip(cursor))
    assert transport.query()["start"] == "2026-12-20T10:30:00.000Z"


def test_logs_older_than_tailscale_keeps_them_are_not_requested(build, transport):
    old = {"version": 1, "streams": {"events": {"since": "2026-06-01T00:00:00.000Z"}}}
    collector = build(TailscaleNetworkCollector, KEY)
    collector.max_pages = 1
    transport.add(200, logs())
    collector.poll(old)
    assert transport.query()["start"] == "2026-11-20T12:00:00.000Z"  # 30 days
    collector = build(TailscaleAuditCollector, KEY)
    collector.max_pages = 1
    transport.add(200, logs())
    collector.poll(old)
    assert transport.query()["start"] == "2026-09-21T12:00:00.000Z"  # 90 days


def test_oauth_token_is_renewed_and_replaced_on_401(build, transport, clock):
    collector = build(TailscaleAuditCollector, CONFIG)
    transport.add(200, token("first")).add(200, logs())
    collector.poll(None)
    clock.now = NOW + 3545  # the token has under a minute left
    transport.add(200, token("second")).add(200, logs())
    collector.poll(None)
    assert transport.requests[-1].headers["Authorization"] == "Bearer second"
    transport.add(401, {"message": "invalid token"}).add(200, token("third"))
    transport.add(200, logs(entry("2026-12-20T12:58:00Z")))
    events, _ = collector.poll(None)
    assert len(events) == 1
    assert transport.requests[-1].headers["Authorization"] == "Bearer third"

    transport.add(401, {"message": "invalid client secret"})
    with pytest.raises(AuthError):
        build(TailscaleAuditCollector, CONFIG).poll(None)
    transport.add(200, token()).add(403, {"message": "calling actor does not have enough "
                                                      "permissions to perform this function"})
    with pytest.raises(AuthError) as err:
        build(TailscaleNetworkCollector, CONFIG).poll(None)
    assert err.value.status == 403


def test_rate_limit_and_logging_server_errors(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "4"}).add(200, logs())
    build(TailscaleAuditCollector, KEY).poll(None)
    assert sleeps == [4.0]
    del sleeps[:]
    transport.add(502, {"message": "unable to communicate with logging server"})
    transport.add(200, logs(flow("2026-12-20T11:50:00Z")))
    events, _ = build(TailscaleNetworkCollector, dict(KEY, lookback_hours=0.2)).poll(None)
    assert len(events) == 1 and sleeps == [2.0]
    transport.add(429, headers={"Retry-After": "120"})
    with pytest.raises(RateLimited) as err:
        build(TailscaleAuditCollector, KEY).poll(None)
    assert err.value.retry_after == 120.0


def test_failure_part_way_keeps_what_was_read(build, transport):
    collector = build(TailscaleNetworkCollector, dict(KEY, lookback_hours=0.5))
    transport.add(200, logs(flow("2026-12-20T11:35:00Z")))
    for _ in range(4):
        transport.add(502, {"message": "unable to communicate with logging server"})
    events, cursor = collector.poll(None)
    assert len(events) == 1
    assert isinstance(collector.errors[0], HttpError) and collector.errors[0].status == 502
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:40:00.000Z" and "resume" not in state


def test_malformed_responses_and_samples(build, transport):
    for body in ([], {"logs": "x"}, {"logs": None}, {"message": "x"}):
        transport.add(200, body)
        assert build(TailscaleAuditCollector, KEY).poll(None)[0] == []
    transport.add(200, {"logs": [None, 3, {"eventTime": "never"}, {}]})
    events, cursor = build(TailscaleAuditCollector, KEY).poll(None)
    assert events == [{"eventTime": "never"}, {}]
    transport.add(200, raw=b"upstream timeout")
    with pytest.raises(CollectorError):
        build(TailscaleAuditCollector, KEY).poll(None)
    transport.add(404, {"message": "Logging is not supported on this deployment"})
    with pytest.raises(HttpError) as err:
        build(TailscaleAuditCollector, KEY).poll(None)
    assert err.value.status == 404
    for collector_class in (TailscaleAuditCollector, TailscaleNetworkCollector):
        samples = list(get_source(collector_class.source_type).samples)
        transport.add(200, {"logs": samples})
        collector = build(collector_class, KEY)
        collector.max_window_seconds = None
        assert collector.poll(None)[0] == samples


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(TailscaleNetworkCollector, dict(CONFIG, lookback_hours=0.5))
    transport.add(200, token())
    transport.add(200, logs(flow("2026-12-20T11:35:00Z")))
    transport.add(403, raw=b"tskey-example-access-token of tskey-client-k123456CNTRL-example")
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "tskey-client-k123456CNTRL-example" not in text
    assert "tskey-example-access-token" not in text and "[redacted]" in text

    transport.add(500, raw=b"key tskey-api-k123456CNTRL-example").add(500).add(500).add(500)
    with pytest.raises(HttpError) as err:
        build(TailscaleAuditCollector, KEY).poll(None)
    assert "tskey-api" not in str(err.value)
    assert TailscaleAuditCollector.secret_fields() == ["client_secret", "api_key"]


@pytest.mark.parametrize("config", [
    {}, {"client_id": "k123456CNTRL"}, {"client_secret": "tskey-client-x"},
    dict(CONFIG, api_key="tskey-api-x"),
    dict(KEY, tailnet="example.com/../x"), dict(KEY, tailnet="a b"),
    dict(KEY, base_url="api.tailscale.com"),
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(TailscaleAuditCollector, config)
