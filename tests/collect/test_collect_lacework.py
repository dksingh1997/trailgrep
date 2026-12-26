"""Lacework alert and audit log collectors against a fake transport."""

import json
import logging

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.lacework import LaceworkAlertsCollector, LaceworkAuditCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"account": "example.lacework.net", "key_id": "EXAMPLE_KEYID",
          "secret": "example-lacework-secret"}
NEXT = "https://example.lacework.net/api/v2/Alerts/AbcdEfgh123"


def token(value="example-lacework-token", expires="2026-12-20T13:00:00.000Z"):
    return {"token": value, "expiresAt": expires}


def alert(ident, start):
    return {"alertId": ident, "startTime": start, "alertType": "MaliciousFile", "status": "Open"}


def record(user, created):
    return {"accountName": "EXAMPLE", "createdTime": created, "eventName": "User Login",
            "userAction": "Login with OAuth Succeeded", "userName": user}


def test_first_poll_gets_a_token_with_the_secret_in_a_header(build, transport):
    transport.add(201, token()).add(204)
    events, cursor = build(LaceworkAlertsCollector, CONFIG).poll(None)
    access, listing = transport.requests
    assert access.method == "POST"
    assert access.url == "https://example.lacework.net/api/v2/access/tokens"
    assert access.headers["X-LW-UAKS"] == "example-lacework-secret"
    assert json.loads(access.body) == {"keyId": "EXAMPLE_KEYID", "expiryTime": 3600}
    assert "example-lacework-secret" not in access.url
    assert transport.path(1) == "/api/v2/Alerts"
    assert transport.query(1) == {"startTime": "2026-12-19T12:00:00.000Z",
                                  "endTime": "2026-12-20T12:00:00.000Z"}
    assert listing.headers["Authorization"] == "Bearer example-lacework-token"
    assert events == []  # 204 "No Data" is an empty page, not an error
    assert cursor["streams"]["events"]["since"] == "2026-12-19T12:00:00.000Z"


def test_follows_next_page_urls_and_re_reads_three_hours(build, transport, clock, roundtrip):
    collector = build(LaceworkAlertsCollector, CONFIG)
    transport.add(201, token())
    transport.add(200, {"paging": {"rows": 1, "totalRows": 2, "urls": {"nextPage": NEXT}},
                        "data": [alert(1, "2026-12-20T09:00:00.000Z")]})
    transport.add(200, {"data": [alert(2, "2026-12-20T10:00:00.000Z")]})
    events, cursor = collector.poll(None)
    assert [event["alertId"] for event in events] == [1, 2]
    assert transport.requests[2].url == NEXT
    assert transport.requests[2].headers["Authorization"] == "Bearer example-lacework-token"
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T07:00:00.000Z"  # newest alert minus three hours
    assert [ident for _, ident in state["seen"]] == ["1", "2"]

    clock.now = NOW + 1800
    # The alert for 10:00-11:00 is published late; the overlap picks it up.
    transport.add(200, {"data": [alert(1, "2026-12-20T09:00:00.000Z"),
                                 alert(2, "2026-12-20T10:00:00.000Z"),
                                 alert(3, "2026-12-20T10:00:00.000Z")]})
    events, _ = collector.poll(roundtrip(cursor))
    assert [event["alertId"] for event in events] == [3]
    assert transport.query()["startTime"] == "2026-12-20T07:00:00.000Z"


def test_long_gap_is_read_in_windows_of_seven_days(build, transport, roundtrip):
    old = {"version": 1, "streams": {"events": {"since": "2026-12-01T12:00:00.000Z",
                                                "seen": []}}}
    transport.add(201, token())
    transport.add(200, {"data": [alert(1, "2026-12-03T00:00:00.000Z")]})
    transport.add(204).add(204)
    events, cursor = build(LaceworkAlertsCollector, CONFIG).poll(old)
    windows = [(transport.query(index)["startTime"], transport.query(index)["endTime"])
               for index in (1, 2, 3)]
    assert windows == [("2026-12-01T12:00:00.000Z", "2026-12-08T12:00:00.000Z"),
                       ("2026-12-08T09:00:00.000Z", "2026-12-15T09:00:00.000Z"),
                       ("2026-12-15T06:00:00.000Z", "2026-12-20T12:00:00.000Z")]
    assert len(events) == 1 and "resume" not in cursor["streams"]["events"]
    assert cursor["streams"]["events"]["since"] == "2026-12-15T06:00:00.000Z"


def test_next_page_on_another_host_is_refused(build, transport):
    transport.add(201, token())
    transport.add(200, {"paging": {"urls": {"nextPage": "https://evil.example.net/api/v2/x"}},
                        "data": [alert(1, "2026-12-20T09:00:00.000Z")]})
    with pytest.raises(CollectorError):
        build(LaceworkAlertsCollector, CONFIG).poll(None)
    assert len(transport.requests) == 2


def test_token_lifetime_and_refresh_on_401(build, transport, clock):
    collector = build(LaceworkAuditCollector, CONFIG)
    transport.add(201, token("first")).add(204)
    collector.poll(None)
    clock.now = NOW + 3590  # ten seconds before `expiresAt`
    transport.add(201, token("second", "2026-12-20T14:00:00.000Z")).add(204)
    collector.poll(None)
    assert transport.requests[-1].headers["Authorization"] == "Bearer second"

    transport.add(401, {"message": "Unauthorized"})
    transport.add(201, token("third", "2026-12-20T15:00:00.000Z"))
    transport.add(200, {"data": [record("alice@example.com", "2026-12-20T12:50:00Z")]})
    events, _ = collector.poll(None)
    assert len(events) == 1
    assert transport.requests[-1].headers["Authorization"] == "Bearer third"


def test_bad_key_is_an_auth_error_without_the_secret(build, transport):
    transport.add(400, {"message": "Invalid key example-lacework-secret"})
    with pytest.raises(AuthError) as err:
        build(LaceworkAlertsCollector, CONFIG).poll(None)
    assert "example-lacework-secret" not in str(err.value)
    transport.add(201, {"expiresAt": "2026-12-20T13:00:00.000Z"})
    with pytest.raises(AuthError):
        build(LaceworkAlertsCollector, CONFIG).poll(None)


def test_rate_limit_reset_is_a_number_of_seconds(build, transport, sleeps):
    transport.add(201, token())
    transport.add(429, headers={"RateLimit-Limit": "480", "RateLimit-Remaining": "0",
                                "RateLimit-Reset": "8"})
    transport.add(204)
    build(LaceworkAlertsCollector, CONFIG).poll(None)
    assert sleeps == [8.0]

    transport.add(201, token()).add(429, headers={"RateLimit-Reset": "1200"})
    with pytest.raises(RateLimited) as err:
        build(LaceworkAlertsCollector, CONFIG).poll(None)
    assert err.value.retry_after == 1200.0


def test_server_error_part_way_returns_the_first_page(build, transport):
    collector = build(LaceworkAlertsCollector, CONFIG)
    transport.add(201, token())
    transport.add(200, {"paging": {"urls": {"nextPage": NEXT}},
                        "data": [alert(1, "2026-12-20T09:00:00.000Z")]})
    for _ in range(4):
        transport.add(500, {"message": "Internal error"})
    events, cursor = collector.poll(None)
    assert [event["alertId"] for event in events] == [1]
    assert isinstance(collector.errors[0], HttpError)
    assert cursor["streams"]["events"]["resume"]["page"] == NEXT


def test_audit_records_without_ids_are_told_apart_by_content(build, transport, clock, roundtrip):
    collector = build(LaceworkAuditCollector, CONFIG)
    same = record("alice@example.com", "2026-12-20T11:58:00Z")
    transport.add(201, token())
    transport.add(200, {"data": [same, dict(same), record("bob@example.com",
                                                            "2026-12-20T11:59:00Z")]})
    events, cursor = collector.poll(None)
    assert len(events) == 3  # two identical records in one answer are both kept
    assert transport.path(1) == "/api/v2/AuditLogs"

    clock.now = NOW + 120
    transport.add(200, {"data": [same, dict(same), record("bob@example.com",
                                                            "2026-12-20T11:59:00Z"),
                                 record("carol@example.com", "2026-12-20T12:01:00Z")]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["userName"] for event in events] == ["carol@example.com"]
    assert transport.query()["startTime"] == "2026-12-20T11:54:00.000Z"


def test_malformed_responses_and_samples(build, transport):
    transport.add(201, token()).add(200, ["x"])
    assert build(LaceworkAlertsCollector, CONFIG).poll(None)[0] == []
    transport.add(201, token()).add(200, {"data": "x", "paging": "y"})
    assert build(LaceworkAlertsCollector, CONFIG).poll(None)[0] == []
    transport.add(201, token()).add(200, {"data": [None, {"alertId": True}], "paging": {}})
    assert build(LaceworkAlertsCollector, CONFIG).poll(None)[0] == [{"alertId": True}]
    transport.add(201, token()).add(200, raw=b"<html>")
    with pytest.raises(CollectorError):
        build(LaceworkAlertsCollector, CONFIG).poll(None)
    for collector_class in (LaceworkAlertsCollector, LaceworkAuditCollector):
        samples = list(get_source(collector_class.source_type).samples)
        transport.add(201, token()).add(200, {"data": samples})
        assert build(collector_class, CONFIG).poll(None)[0] == samples


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(LaceworkAlertsCollector, CONFIG)
    transport.add(201, token())
    transport.add(200, {"paging": {"urls": {"nextPage": NEXT}},
                        "data": [alert(1, "2026-12-20T09:00:00.000Z")]})
    transport.add(403, raw=b"example-lacework-token / example-lacework-secret not allowed")
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "example-lacework-secret" not in text and "example-lacework-token" not in text
    assert "[redacted]" in text
    assert LaceworkAuditCollector.secret_fields() == ["secret"]


@pytest.mark.parametrize("config", [
    {"account": "example.lacework.net", "key_id": "k"},
    dict(CONFIG, account="example.lacework.net/api"), dict(CONFIG, account="http://x.example.com"),
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(LaceworkAlertsCollector, config)


def test_audit_records_in_two_overlapping_windows_are_delivered_once(build, transport):
    old = {"version": 1, "streams": {"events": {"since": "2026-12-10T12:00:00.000Z",
                                                "seen": []}}}
    edge = record("alice@example.com", "2026-12-17T11:58:00Z")  # inside both windows
    transport.add(201, token())
    transport.add(200, {"data": [edge]}).add(200, {"data": [dict(edge)]})
    events, cursor = build(LaceworkAuditCollector, CONFIG).poll(old)
    assert len(transport.requests) == 3 and events == [edge]
