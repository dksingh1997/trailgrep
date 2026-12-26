"""GitLab audit event collector against a fake transport."""

import logging

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.gitlab import GitLabAuditCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
CONFIG = {"token": "glpat-example-token-0001", "groups": "example-org"}
INSTANCE = {"token": "glpat-example-token-0001", "base_url": "https://gitlab.example.com"}
NEXT = ("https://gitlab.com/api/v4/groups/example-org/audit_events?created_after="
        "2026-12-19T12%3A00%3A00Z&cursor=eyJpZCI6IjEwNDIifQ&order_by=id&pagination=keyset"
        "&per_page=100&sort=desc")


def event(ident, created):
    return {"id": ident, "author_id": 17, "entity_id": 60, "entity_type": "Group",
            "event_name": "member_created", "details": {"author_name": "Alice Example"},
            "created_at": created}


def link(url):
    return {"Link": '<%s>; rel="next"' % url}


def test_first_poll_of_a_group(build, transport):
    transport.add(200, [])
    events, cursor = build(GitLabAuditCollector, CONFIG).poll(None)
    request = transport.requests[0]
    assert request.method == "GET"
    assert transport.path(0) == "/api/v4/groups/example-org/audit_events"
    assert transport.query(0) == {"created_after": "2026-12-19T12:00:00Z",
                                  "created_before": "2026-12-20T12:00:00Z",
                                  "pagination": "keyset", "per_page": "100",
                                  "order_by": "id", "sort": "desc"}
    assert request.headers["PRIVATE-TOKEN"] == "glpat-example-token-0001"
    assert "glpat" not in request.url and "Authorization" not in request.headers
    assert request.timeout == 30.0
    assert events == []
    assert cursor == {"version": 1, "streams": {"group:example-org": {
        "since": "2026-12-19T12:00:00.000Z", "seen": []}}}


def test_instance_events_and_group_paths(build, transport):
    transport.add(200, [])
    build(GitLabAuditCollector, INSTANCE).poll(None)
    assert transport.requests[0].url.startswith("https://gitlab.example.com/api/v4/audit_events?")

    config = dict(CONFIG, groups=" example-org/platform , 60,example-org/platform ")
    transport.add(200, [event(5, "2026-12-20T11:00:00.000Z")]).add(200, [])
    events, cursor = build(GitLabAuditCollector, config).poll(None)
    assert "/api/v4/groups/example-org%2Fplatform/audit_events?" in transport.requests[1].url
    assert transport.path(2) == "/api/v4/groups/60/audit_events"
    assert sorted(cursor["streams"]) == ["group:60", "group:example-org/platform"]
    assert len(events) == 1


def test_follows_the_link_header_newest_first(build, transport):
    transport.add(200, [event(1043, "2026-12-20T11:50:00.000Z"),
                        event(1042, "2026-12-20T11:40:00.000Z")], headers=link(NEXT))
    transport.add(200, [event(1041, "2026-12-20T11:30:00.000Z")])
    events, cursor = build(GitLabAuditCollector, CONFIG).poll(None)
    assert [item["id"] for item in events] == [1043, 1042, 1041]
    assert transport.requests[1].url == NEXT
    assert transport.requests[1].headers["PRIVATE-TOKEN"] == "glpat-example-token-0001"
    state = cursor["streams"]["group:example-org"]
    assert state["since"] == "2026-12-20T11:48:00.000Z"  # newest minus two minutes
    assert [ident for _, ident in state["seen"]] == ["1043"]


def test_next_poll_overlaps_without_repeats(build, transport, clock, roundtrip):
    collector = build(GitLabAuditCollector, CONFIG)
    transport.add(200, [event(2, "2026-12-20T11:59:30.000Z"),
                        event(1, "2026-12-20T11:59:00.000Z")])
    _, cursor = collector.poll(None)
    clock.now = NOW + 300
    transport.add(200, [event(3, "2026-12-20T12:03:00.000Z"),
                        event(2, "2026-12-20T11:59:30.000Z"),
                        event(1, "2026-12-20T11:59:00.000Z")])
    events, cursor = collector.poll(roundtrip(cursor))
    assert [item["id"] for item in events] == [3]
    assert transport.query()["created_after"] == "2026-12-20T11:57:30Z"
    assert transport.query()["created_before"] == "2026-12-20T12:05:00Z"


def test_page_limit_then_resume_after_restart(build, transport, clock, roundtrip):
    collector = build(GitLabAuditCollector, CONFIG)
    collector.max_pages = 1
    transport.add(200, [event(9, "2026-12-20T11:50:00.000Z")], headers=link(NEXT))
    events, cursor = collector.poll(None)
    state = cursor["streams"]["group:example-org"]
    assert len(events) == 1 and state["resume"]["page"] == NEXT
    assert state["since"] == "2026-12-19T12:00:00.000Z"  # older pages are still unread

    clock.now = NOW + 60
    transport.add(200, [event(8, "2026-12-20T09:00:00.000Z")])
    transport.add(200, [])  # then the minute that has passed since the saved query
    events, cursor = build(GitLabAuditCollector, CONFIG).poll(roundtrip(cursor))
    assert [item["id"] for item in events] == [8]
    assert transport.requests[-2].url == NEXT
    assert transport.query()["created_after"] == "2026-12-20T11:58:00Z"
    assert transport.query()["created_before"] == "2026-12-20T12:01:00Z"
    state = cursor["streams"]["group:example-org"]
    assert state["since"] == "2026-12-20T11:58:00.000Z" and "resume" not in state


def test_instance_gap_longer_than_thirty_days_is_split(build, transport):
    old = {"version": 1, "streams": {"instance": {"since": "2026-11-01T00:00:00.000Z",
                                                  "seen": []}}}
    transport.add(200, [event(1, "2026-11-02T00:00:00.000Z")]).add(200, [])
    events, cursor = build(GitLabAuditCollector, INSTANCE).poll(old)
    assert len(events) == 1
    assert (transport.query(0)["created_after"], transport.query(0)["created_before"]) == (
        "2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z")
    assert (transport.query(1)["created_after"], transport.query(1)["created_before"]) == (
        "2026-11-30T23:58:00Z", "2026-12-20T12:00:00Z")


def test_next_link_on_another_host_is_refused(build, transport):
    transport.add(200, [event(1, "2026-12-20T11:00:00.000Z")],
                  headers=link("https://gitlab.example.net/api/v4/audit_events?cursor=x"))
    with pytest.raises(CollectorError) as err:
        build(GitLabAuditCollector, CONFIG).poll(None)
    assert "another host" in str(err.value) and len(transport.requests) == 1


def test_bad_token_and_missing_scope(build, transport):
    transport.add(401, {"message": "401 Unauthorized"})
    with pytest.raises(AuthError) as err:
        build(GitLabAuditCollector, CONFIG).poll(None)
    assert err.value.status == 401 and len(transport.requests) == 1  # no retry, no refresh
    transport.add(403, {"error": "insufficient_scope", "scope": "api read_api"})
    with pytest.raises(AuthError) as err:
        build(GitLabAuditCollector, CONFIG).poll(None)
    assert "insufficient_scope" in str(err.value)


def test_rate_limit_headers(build, transport, sleeps):
    transport.add(429, {"message": "Retry later"}, headers={"Retry-After": "30"})
    transport.add(200, [])
    build(GitLabAuditCollector, CONFIG).poll(None)
    assert sleeps == [30.0]

    del sleeps[:]
    transport.add(429, headers={"RateLimit-Reset": str(int(NOW) + 12), "RateLimit-Remaining": "0"})
    transport.add(200, [])
    build(GitLabAuditCollector, CONFIG).poll(None)
    assert sleeps == [12.0]

    transport.add(429, headers={"Retry-After": "3000"})
    with pytest.raises(RateLimited) as err:
        build(GitLabAuditCollector, CONFIG).poll(None)
    assert err.value.retry_after == 3000.0


def test_server_error_part_way_keeps_the_first_page(build, transport, sleeps):
    collector = build(GitLabAuditCollector, CONFIG)
    transport.add(200, [event(3, "2026-12-20T11:50:00.000Z")], headers=link(NEXT))
    transport.add(502, raw=b"Bad Gateway").add(502).fail().add(500)
    events, cursor = collector.poll(None)
    assert [item["id"] for item in events] == [3]
    assert isinstance(collector.errors[0], HttpError) and collector.errors[0].status == 500
    assert sleeps == [2.0, 4.0, 8.0]
    assert cursor["streams"]["group:example-org"]["resume"]["page"] == NEXT


def test_one_group_failing_does_not_stop_the_next(build, transport):
    collector = build(GitLabAuditCollector, dict(CONFIG, groups="gone,example-org"))
    transport.add(404, {"message": "404 Group Not Found"})
    transport.add(200, [event(1, "2026-12-20T11:00:00.000Z")])
    events, cursor = collector.poll(None)
    assert len(events) == 1 and collector.errors[0].status == 404
    assert cursor["streams"]["group:gone"]["since"] == "2026-12-19T12:00:00.000Z"


def test_malformed_responses_and_samples(build, transport):
    transport.add(200, {"message": "x"})
    assert build(GitLabAuditCollector, CONFIG).poll(None)[0] == []
    transport.add(200, [None, 4, {"id": True}, {"id": "", "created_at": "never"}])
    events, cursor = build(GitLabAuditCollector, CONFIG).poll(None)
    assert events == [{"id": True}, {"id": "", "created_at": "never"}]
    assert cursor["streams"]["group:example-org"]["seen"] == []
    transport.add(200, raw=b"<html>Sign in</html>")
    with pytest.raises(CollectorError):
        build(GitLabAuditCollector, CONFIG).poll(None)
    samples = list(get_source("gitlab:audit").samples)
    transport.add(200, samples)
    events, cursor = build(GitLabAuditCollector, CONFIG).poll(None)
    assert events == samples
    assert len(cursor["streams"]["group:example-org"]["seen"]) == 1  # within two minutes


def test_secrets_never_reach_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = build(GitLabAuditCollector, CONFIG)
    transport.add(200, [event(3, "2026-12-20T11:50:00.000Z")], headers=link(NEXT))
    transport.add(403, raw=b"token glpat-example-token-0001 lacks scope")
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "glpat-example-token-0001" not in text and "[redacted]" in text
    assert "cursor=" not in str(collector.errors[0])  # error text carries no query string
    assert GitLabAuditCollector.secret_fields() == ["token"]


@pytest.mark.parametrize("config", [
    {"groups": "example-org"},
    dict(CONFIG, groups="example org"), dict(CONFIG, groups="../admin"),
    dict(CONFIG, groups="a?b=c"), dict(CONFIG, base_url="gitlab.example.com"),
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(GitLabAuditCollector, config)
