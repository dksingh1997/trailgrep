"""Sublime Security audit log and message group collectors against a fake transport."""

import logging

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.sublime import SublimeAuditCollector, SublimeMessagesCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"api_key": "example-sublime-key"}


def entry(ident, created):
    return {"id": ident, "type": "message.view_contents", "created_at": created}


def group(ident, last_seen):
    return {"id": ident, "last_seen": last_seen, "first_seen": last_seen, "message_count": 1}


def groups(items, cursor=None, truncated=False):
    return {"message_groups": items, "cursor": cursor, "truncated": truncated,
            "total": {"count": len(items), "truncated": False}}


# -- audit log -----------------------------------------------------------------------------


def test_audit_first_poll_request(build, transport):
    transport.add(200, {"events": None, "count": 0, "total": 0})
    events, cursor = build(SublimeAuditCollector, CONFIG).poll(None)
    request = transport.requests[0]
    assert request.url.startswith("https://platform.sublime.security/v0/audit-log/events?")
    assert transport.query(0) == {"created_at[gte]": "2026-12-19T12:00:00.000Z",
                                  "created_at[lt]": "2026-12-20T12:00:00.000Z",
                                  "limit": "500", "offset": "0"}
    assert request.headers["Authorization"] == "Bearer example-sublime-key"
    assert events == [] and "resume" not in cursor["streams"]["events"]


def test_audit_pages_by_offset_inside_one_window(build, transport, roundtrip):
    collector = build(SublimeAuditCollector, dict(CONFIG, base_url="https://sublime.example.com/"))
    collector.page_size = 2
    transport.add(200, {"events": [entry("c", "2026-12-20T11:50:00Z"),
                                   entry("b", "2026-12-20T11:40:00Z")], "count": 2, "total": 3})
    transport.add(200, {"events": [entry("a", "2026-12-20T11:30:00Z")], "count": 1, "total": 3})
    events, cursor = collector.poll(None)
    assert [item["id"] for item in events] == ["c", "b", "a"]
    assert transport.requests[1].url.startswith("https://sublime.example.com/v0/audit-log/")
    assert transport.query(1)["offset"] == "2"
    assert transport.query(1)["created_at[lt]"] == transport.query(0)["created_at[lt]"]
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:48:00.000Z" and roundtrip(cursor) == cursor


def test_audit_resume_and_overlap_deduplication(build, transport, clock, roundtrip):
    collector = build(SublimeAuditCollector, CONFIG)
    collector.page_size = 1
    collector.max_pages = 1
    transport.add(200, {"events": [entry("b", "2026-12-20T11:59:00Z")]})
    events, cursor = collector.poll(None)
    assert cursor["streams"]["events"]["resume"]["page"] == 1

    collector.max_pages = 20
    transport.add(200, {"events": []})
    events, cursor = collector.poll(roundtrip(cursor))
    assert events == [] and transport.query()["offset"] == "1"
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:57:00.000Z"

    clock.now = NOW + 60
    collector.page_size = 500
    transport.add(200, {"events": [entry("c", "2026-12-20T12:00:30Z"),
                                   entry("b", "2026-12-20T11:59:00Z")]})
    events, _ = collector.poll(roundtrip(cursor))
    assert [item["id"] for item in events] == ["c"]
    assert transport.query()["created_at[gte]"] == "2026-12-20T11:57:00.000Z"


def test_audit_tampered_offset_restarts_the_window(build, transport):
    cursor = {"version": 1, "streams": {"events": {
        "since": "2026-12-20T11:00:00.000Z", "seen": [],
        "resume": {"page": "42; DROP", "until": "2026-12-20T11:30:00.000Z", "newest": None}}}}
    transport.add(200, {"events": [entry("a", "2026-12-20T11:10:00Z")]})
    events, cursor = build(SublimeAuditCollector, CONFIG).poll(cursor)
    assert len(events) == 1 and transport.query()["offset"] == "0"


def test_bad_key_rate_limit_and_server_errors(build, transport, sleeps):
    transport.add(401, {"error": {"message": "invalid API key"}})
    with pytest.raises(AuthError) as err:
        build(SublimeAuditCollector, CONFIG).poll(None)
    assert "example-sublime-key" not in str(err.value) and len(transport.requests) == 1

    transport.add(429, headers={"Retry-After": "3"}).add(200, {"events": []})
    build(SublimeAuditCollector, CONFIG).poll(None)
    assert sleeps == [3.0]
    transport.add(429, headers={"Retry-After": "3600"})
    with pytest.raises(RateLimited) as err:
        build(SublimeAuditCollector, CONFIG).poll(None)
    assert err.value.retry_after == 3600.0

    collector = build(SublimeAuditCollector, CONFIG)
    collector.page_size = 1
    transport.add(200, {"events": [entry("a", "2026-12-20T11:00:00Z")]})
    for _ in range(4):
        transport.add(500, raw=b"boom")
    events, cursor = collector.poll(None)
    assert [item["id"] for item in events] == ["a"]
    assert isinstance(collector.errors[0], HttpError) and collector.errors[0].status == 500
    assert cursor["streams"]["events"]["resume"]["page"] == 1


def test_audit_malformed_bodies_and_samples(build, transport):
    transport.add(200, [])
    assert build(SublimeAuditCollector, CONFIG).poll(None)[0] == []
    transport.add(200, {"events": {"a": 1}})
    assert build(SublimeAuditCollector, CONFIG).poll(None)[0] == []
    transport.add(200, raw=b"\x00\x01")
    with pytest.raises(CollectorError):
        build(SublimeAuditCollector, CONFIG).poll(None)
    samples = list(get_source("sublime:audit").samples)
    transport.add(200, {"events": samples, "count": 3, "total": 3})
    assert build(SublimeAuditCollector, CONFIG).poll(None)[0] == samples


# -- flagged message groups ----------------------------------------------------------------


def test_messages_first_poll_and_cursor_paging(build, transport, roundtrip):
    transport.add(200, groups([group("g3", "2026-12-20T11:50:00Z")], cursor="cur2"))
    transport.add(200, groups([group("g2", "2026-12-20T11:20:00Z")]))
    events, cursor = build(SublimeMessagesCollector, CONFIG).poll(None)
    assert [item["id"] for item in events] == ["g3", "g2"]
    assert transport.path(0) == "/v0/message-groups/siem-summary"
    assert transport.query(0) == {"type": "flagged", "timestamp__gte": "2026-12-19T12:00:00.000Z",
                                  "timestamp__lt": "2026-12-20T12:00:00.000Z", "limit": "1000"}
    assert transport.query(1) == dict(transport.query(0), cursor="cur2")
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:48:00.000Z" and roundtrip(cursor) == cursor


def test_messages_truncated_answer_continues_below_the_oldest_time(build, transport):
    transport.add(200, groups([group("g3", "2026-12-20T11:50:00Z"),
                               group("g2", "2026-12-20T11:20:00.500Z")], truncated=True))
    transport.add(200, groups([group("g2", "2026-12-20T11:20:00.500Z"),
                               group("g1", "2026-12-20T10:00:00Z")], truncated=True))
    transport.add(200, groups([group("g1", "2026-12-20T10:00:00Z")], truncated=False))
    events, cursor = build(SublimeMessagesCollector, CONFIG).poll(None)
    assert [item["id"] for item in events] == ["g3", "g2", "g1"]
    assert transport.query(1)["timestamp__lt"] == "2026-12-20T11:20:00.501Z"
    assert transport.query(2)["timestamp__lt"] == "2026-12-20T10:00:00.001Z"
    assert "cursor" not in transport.query(1)
    assert "resume" not in cursor["streams"]["events"]


def test_messages_truncated_without_progress_stops(build, transport):
    transport.add(200, groups([group("g1", "2026-12-20T10:00:00Z")], truncated=True))
    transport.add(200, groups([group("g1", "2026-12-20T10:00:00Z")], truncated=True))
    events, _ = build(SublimeMessagesCollector, CONFIG).poll(None)
    assert len(events) == 1 and len(transport.requests) == 2


def test_messages_group_with_a_new_message_is_delivered_again(build, transport, clock,
                                                              roundtrip):
    collector = build(SublimeMessagesCollector, CONFIG)
    transport.add(200, groups([group("g1", "2026-12-20T11:59:00Z")]))
    _, cursor = collector.poll(None)
    clock.now = NOW + 300
    transport.add(200, groups([group("g1", "2026-12-20T12:03:00Z")]))
    events, cursor = collector.poll(roundtrip(cursor))
    assert [item["last_seen"] for item in events] == ["2026-12-20T12:03:00Z"]
    transport.add(200, groups([group("g1", "2026-12-20T12:03:00Z")]))
    assert collector.poll(roundtrip(cursor))[0] == []  # the same state is not repeated


def test_messages_resume_keeps_cursor_and_upper_bound(build, transport, roundtrip):
    collector = build(SublimeMessagesCollector, CONFIG)
    collector.max_pages = 1
    transport.add(200, groups([group("g3", "2026-12-20T11:50:00Z")], cursor="cur2"))
    _, cursor = collector.poll(None)
    assert cursor["streams"]["events"]["resume"]["page"] == {
        "cursor": "cur2", "before": "2026-12-20T12:00:00.000Z"}
    transport.add(200, groups([]))
    collector.poll(roundtrip(cursor))
    assert transport.query()["cursor"] == "cur2"
    assert transport.query()["timestamp__lt"] == "2026-12-20T12:00:00.000Z"

    bad = roundtrip(cursor)
    bad["streams"]["events"]["resume"] = {"page": {"cursor": 7}, "until": None, "newest": None}
    transport.add(200, groups([]))
    collector.poll(bad)
    assert "cursor" not in transport.query()


def test_messages_malformed_bodies_and_samples(build, transport):
    transport.add(200, "nope")
    assert build(SublimeMessagesCollector, CONFIG).poll(None)[0] == []
    transport.add(200, {"message_groups": None, "cursor": "", "truncated": True})
    assert build(SublimeMessagesCollector, CONFIG).poll(None)[0] == []
    transport.add(200, raw=b"<html>")
    with pytest.raises(CollectorError):
        build(SublimeMessagesCollector, CONFIG).poll(None)
    samples = list(get_source("sublime:messages").samples)
    transport.add(200, groups(samples))
    assert build(SublimeMessagesCollector, CONFIG).poll(None)[0] == samples


def test_key_never_reaches_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(SublimeMessagesCollector, CONFIG)
    transport.add(200, groups([group("g3", "2026-12-20T11:50:00Z")], cursor="cur2"))
    transport.add(403, raw=b"key example-sublime-key may not read message groups")
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "example-sublime-key" not in text and "[redacted]" in text
    assert SublimeAuditCollector.secret_fields() == ["api_key"]


@pytest.mark.parametrize("config", [{}, {"api_key": "k", "base_url": "platform.sublime.security"},
                                    {"api_key": "k", "base_url": "ftp://sublime.example.com"}])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(SublimeAuditCollector, config)
