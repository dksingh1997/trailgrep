"""GitHub audit log collector against a fake transport."""

from urllib.parse import urlsplit

import pytest

from trailgrep.collect import AuthError, ConfigError, HttpError, RateLimited
from trailgrep.collect.github import GitHubAuditCollector

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
ENTERPRISE = {"scope": "enterprise", "name": "example-enterprise", "token": "example-gh-token"}
NEXT = ('<https://api.github.com/enterprises/example-enterprise/audit-log'
        '?after=%s&per_page=100>; rel="next"')


def entry(ident, millis, action="repo.create"):
    return {"_document_id": ident, "@timestamp": millis, "action": action, "actor": "alice-example"}


def test_enterprise_request(build, transport):
    transport.add(200, [])
    build(GitHubAuditCollector, ENTERPRISE).poll(None)
    request = transport.requests[0]
    assert urlsplit(request.url).netloc == "api.github.com"
    assert transport.path(0) == "/enterprises/example-enterprise/audit-log"
    assert transport.query(0) == {"phrase": "created:>=2026-12-19T12:00:00Z", "include": "all",
                                  "order": "asc", "per_page": "100"}
    assert request.headers == {"Authorization": "Bearer example-gh-token",
                               "Accept": "application/vnd.github+json",
                               "X-GitHub-Api-Version": "2022-11-28"}


@pytest.mark.parametrize("scope", ["organization", "organisation", "org", "Organization"])
def test_organisation_request(build, transport, scope):
    transport.add(200, [])
    build(GitHubAuditCollector, {"scope": scope, "name": "example-org", "token": "t",
                                 "include": "git"}).poll(None)
    assert transport.path(0) == "/orgs/example-org/audit-log"
    assert transport.query(0)["include"] == "git"


def test_enterprise_server_base_url_and_slug_escaping(build, transport):
    transport.add(200, [])
    build(GitHubAuditCollector, {"name": "odd/name", "token": "t",
                                 "base_url": "https://github.example.com/api/v3/"}).poll(None)
    assert transport.requests[0].url.startswith(
        "https://github.example.com/api/v3/enterprises/odd%2Fname/audit-log?")


def test_pagination_and_cursor_from_millisecond_timestamps(build, transport, clock, roundtrip):
    collector = build(GitHubAuditCollector, ENTERPRISE)
    transport.add(200, [entry("d1", 1797760905123), entry("d2", 1797761212456)],
                  headers={"Link": NEXT % "cursor1"})
    transport.add(200, [entry("d3", 1797761550789)])
    events, cursor = collector.poll(None)
    assert [event["_document_id"] for event in events] == ["d1", "d2", "d3"]
    assert transport.requests[1].url == (NEXT % "cursor1").split(">")[0][1:]
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T10:10:30.789Z"

    clock.now = NOW + 300
    transport.add(200, [entry("d3", 1797761550789), entry("d4", 1797768100000)])
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["_document_id"] for event in events] == ["d4"]
    assert transport.query()["phrase"] == "created:>=2026-12-20T10:10:30Z"


def test_falls_back_to_created_at_for_the_event_time(build, transport):
    transport.add(200, [{"_document_id": "d1", "created_at": 1797761550789, "action": "x"}])
    _, cursor = build(GitHubAuditCollector, ENTERPRISE).poll(None)
    assert cursor["streams"]["events"]["since"] == "2026-12-20T10:10:30.789Z"


def test_primary_rate_limit_arrives_as_403_with_a_reset_time(build, transport, sleeps):
    transport.add(403, {"message": "API rate limit exceeded"},
                  headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(NOW) + 30)})
    transport.add(200, [entry("d1", 1797761550789)])
    events, _ = build(GitHubAuditCollector, ENTERPRISE).poll(None)
    assert len(events) == 1 and sleeps == [30.0]


def test_secondary_rate_limit_uses_retry_after(build, transport, sleeps):
    transport.add(403, {"message": "You have exceeded a secondary rate limit"},
                  headers={"Retry-After": "45"})
    transport.add(429, headers={"Retry-After": "3600"})
    with pytest.raises(RateLimited) as err:
        build(GitHubAuditCollector, ENTERPRISE).poll(None)
    assert sleeps == [45.0] and err.value.retry_after == 3600.0


def test_plain_403_is_an_auth_error_not_a_rate_limit(build, transport, sleeps):
    transport.add(403, {"message": "Must have admin rights to Repository."},
                  headers={"X-RateLimit-Remaining": "4999"})
    with pytest.raises(AuthError):
        build(GitHubAuditCollector, ENTERPRISE).poll(None)
    assert sleeps == []


def test_not_found_and_server_errors(build, transport, sleeps):
    transport.add(404, {"message": "Not Found"})
    with pytest.raises(HttpError) as err:
        build(GitHubAuditCollector, ENTERPRISE).poll(None)
    assert err.value.status == 404
    for _ in range(4):
        transport.add(502, raw=b"bad gateway")
    with pytest.raises(HttpError) as err:
        build(GitHubAuditCollector, ENTERPRISE).poll(None)
    assert err.value.status == 502 and sleeps == [2.0, 4.0, 8.0]


def test_error_on_a_later_page_keeps_earlier_events_and_resumes(build, transport, roundtrip):
    collector = build(GitHubAuditCollector, ENTERPRISE)
    transport.add(200, [entry("d1", 1797760905123)], headers={"Link": NEXT % "cursor1"})
    transport.add(404, {"message": "Not Found"})
    events, cursor = collector.poll(None)
    assert [event["_document_id"] for event in events] == ["d1"]
    assert collector.errors[0].status == 404
    assert cursor["streams"]["events"]["resume"]["page"].endswith("after=cursor1&per_page=100")


@pytest.mark.parametrize("config", [
    {"scope": "team", "name": "x", "token": "t"},
    {"name": "x", "token": "t", "include": "everything"},
    {"name": "x", "token": "t", "base_url": "api.github.com"},
    {"name": "x"},
    {"token": "t"},
])
def test_bad_config(build, config):
    with pytest.raises(ConfigError):
        build(GitHubAuditCollector, config)
