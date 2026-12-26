"""Duo authentication and administrator activity collectors against a fake transport."""

import base64
import hashlib
import hmac

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, RateLimited
from trailgrep.collect.duo import DuoAdminCollector, DuoAuthCollector, canonical_params, sign

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"api_host": "api-0a1b2c3d.duosecurity.com", "integration_key": "DIEXAMPLEKEY000000001",
          "secret_key": "example-duo-secret-key"}


def ok(key, items, next_offset=None):
    return {"stat": "OK", "response": {key: items, "metadata": {"next_offset": next_offset,
                                                                "total_objects": len(items)}}}


def auth_log(txid, timestamp):
    return {"txid": txid, "timestamp": timestamp, "result": "success",
            "event_type": "authentication"}


def test_signature_covers_date_method_host_path_and_sorted_parameters():
    date = "Sun, 20 Dec 2026 12:00:00 -0000"
    signature = sign("example-duo-secret-key", date, "post", "API-0A1B2C3D.duosecurity.com",
                     "/admin/v1/example", {"user": "alice", "name": "Alice Example"})
    # The method is upper-cased, the host lower-cased and the parameters sorted and encoded.
    canonical = "\n".join([date, "POST", "api-0a1b2c3d.duosecurity.com", "/admin/v1/example",
                           "name=Alice%20Example&user=alice"])
    expected = hmac.new(b"example-duo-secret-key", canonical.encode(), hashlib.sha1).hexdigest()
    assert signature == expected
    assert signature != sign("another-secret", date, "post", "API-0A1B2C3D.duosecurity.com",
                             "/admin/v1/example", {"user": "alice", "name": "Alice Example"})


def test_canonical_params_are_sorted_and_percent_encoded():
    assert canonical_params({"b": "x y", "a": "1,2", "c~": "ü/"}) == "a=1%2C2&b=x%20y&c~=%C3%BC%2F"
    assert canonical_params({}) == ""


def test_auth_request_is_signed_and_lags_two_minutes(build, transport):
    transport.add(200, ok("authlogs", []))
    build(DuoAuthCollector, CONFIG).poll(None)
    request = transport.requests[0]
    assert request.url.startswith(
        "https://api-0a1b2c3d.duosecurity.com/admin/v2/logs/authentication?")
    query = transport.query(0)
    assert query == {"mintime": str(int((NOW - 86400) * 1000)),
                     "maxtime": str(int((NOW - 120) * 1000)), "limit": "1000", "sort": "ts:asc"}
    assert request.headers["Date"] == "Sun, 20 Dec 2026 12:00:00 -0000"

    # Recompute the signature independently from what was sent.
    canonical = "\n".join([request.headers["Date"], "GET", "api-0a1b2c3d.duosecurity.com",
                           "/admin/v2/logs/authentication", request.url.split("?", 1)[1]])
    expected = hmac.new(b"example-duo-secret-key", canonical.encode(), hashlib.sha1).hexdigest()
    scheme, encoded = request.headers["Authorization"].split(" ")
    assert scheme == "Basic"
    assert base64.b64decode(encoded).decode() == "DIEXAMPLEKEY000000001:%s" % expected
    assert "example-duo-secret-key" not in request.url
    assert "example-duo-secret-key" not in str(request.headers)


def test_auth_pagination_joins_the_offset_pair(build, transport, clock, roundtrip):
    collector = build(DuoAuthCollector, CONFIG)
    transport.add(200, ok("authlogs", [auth_log("t1", 1797762000), auth_log("t2", 1797762065)],
                          ["1797762065000", "t2"]))
    transport.add(200, ok("authlogs", [auth_log("t3", 1797763200)], None))
    events, cursor = collector.poll(None)
    assert [event["txid"] for event in events] == ["t1", "t2", "t3"]
    assert transport.query(1)["next_offset"] == "1797762065000,t2"
    assert transport.query(1)["maxtime"] == transport.query(0)["maxtime"]
    assert cursor["streams"]["events"]["since"] == "2026-12-20T10:38:00.000Z"

    clock.now = NOW + 300
    transport.add(200, ok("authlogs", [auth_log("t3", 1797763200), auth_log("t4", 1797768050)]))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["txid"] for event in events] == ["t4"]
    assert transport.query()["mintime"] == str(1797763200000 - 120000)
    assert transport.query()["maxtime"] == str(int((NOW + 300 - 120) * 1000))


def test_admin_activity_request_and_string_offset(build, transport):
    collector = build(DuoAdminCollector, CONFIG)
    first = {"activity_id": "a1", "ts": "2026-12-20T10:31:45.304000+00:00",
             "action": {"name": "user_update"}}
    second = {"activity_id": "a2", "ts": "2026-12-20T10:33:02.118000+00:00",
              "action": {"name": "admin_login_error"}}
    transport.add(200, ok("items", [first], "1797762705304,a1"))
    transport.add(200, ok("items", [second], ""))
    events, cursor = collector.poll(None)
    assert events == [first, second]
    assert transport.path(0) == "/admin/v2/logs/activity"
    assert transport.query(1)["next_offset"] == "1797762705304,a1"
    assert cursor["streams"]["events"]["since"] == "2026-12-20T10:31:02.118Z"


def test_rate_limit_without_a_hint_backs_off(build, transport, sleeps):
    limited = {"stat": "FAIL", "code": 42901, "message": "Too Many Requests"}
    transport.add(429, limited).add(429, limited)
    transport.add(200, ok("authlogs", [auth_log("t1", 1797762000)]))
    events, _ = build(DuoAuthCollector, CONFIG).poll(None)
    assert len(events) == 1 and sleeps == [2.0, 4.0]

    for _ in range(4):
        transport.add(429, limited)
    with pytest.raises(RateLimited) as err:
        build(DuoAuthCollector, CONFIG).poll(None)
    assert err.value.retry_after is None


def test_every_retry_is_signed_again_with_the_same_parameters(build, transport):
    transport.add(500).add(200, ok("authlogs", []))
    build(DuoAuthCollector, CONFIG).poll(None)
    assert transport.requests[0].url == transport.requests[1].url
    assert transport.requests[0].headers == transport.requests[1].headers


def test_bad_signature_and_fail_stat(build, transport):
    transport.add(401, {"stat": "FAIL", "code": 40103,
                        "message": "Invalid signature in request credentials"})
    with pytest.raises(AuthError) as err:
        build(DuoAuthCollector, CONFIG).poll(None)
    assert "Invalid signature" in str(err.value)

    transport.add(200, {"stat": "FAIL", "code": 40002, "message": "Invalid request parameters"})
    with pytest.raises(CollectorError) as err:
        build(DuoAuthCollector, CONFIG).poll(None)
    assert "Invalid request parameters" in str(err.value)

    transport.add(200, ["unexpected"])
    with pytest.raises(CollectorError):
        build(DuoAdminCollector, CONFIG).poll(None)


def test_missing_response_fields_give_no_events(build, transport):
    transport.add(200, {"stat": "OK"})
    events, cursor = build(DuoAuthCollector, CONFIG).poll(None)
    assert events == [] and "resume" not in cursor["streams"]["events"]


@pytest.mark.parametrize("config", [
    dict(CONFIG, api_host="api-0a1b2c3d.duosecurity.com/admin"),
    {"api_host": "api-0a1b2c3d.duosecurity.com", "integration_key": "DI"},
    {},
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(DuoAuthCollector, config)
    assert DuoAuthCollector.secret_fields() == ["secret_key"]
    assert DuoAdminCollector.secret_fields() == ["secret_key"]
