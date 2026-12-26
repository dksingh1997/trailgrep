"""Wiz audit and issue collectors against a fake transport: sign-in, GraphQL paging,
status changes as new events, and refused queries said in words."""

import json
from urllib.parse import parse_qs

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, get_collector_class
from trailgrep.collect.wiz import WizAuditCollector, WizIssuesCollector
from trailgrep.sources import get_source

CONFIG = {"api_url": "https://api.us17.app.wiz.io/graphql",
          "client_id": "example-client-id", "client_secret": "example-client-secret-0001"}
TOKEN = {"access_token": "wiz-token-EXAMPLE", "expires_in": 86400, "token_type": "Bearer"}


def page(field, nodes, cursor=None):
    return {"data": {field: {"nodes": nodes,
                             "pageInfo": {"hasNextPage": cursor is not None,
                                          "endCursor": cursor}}}}


def entry(ident, when, action="Login"):
    return {"id": ident, "action": action, "status": "SUCCESS", "timestamp": when,
            "user": {"id": "u1", "name": "alice@example.com"}, "sourceIP": "198.51.100.23"}


def test_both_collectors_are_registered_for_their_source_types():
    assert get_collector_class("wiz:audit") is WizAuditCollector
    assert get_collector_class("wiz:issues") is WizIssuesCollector
    assert get_source("wiz:audit") is not None and get_source("wiz:issues") is not None
    assert WizAuditCollector.secret_fields() == ["client_secret"]


def test_audit_signs_in_then_pages_with_the_end_cursor(build, transport):
    transport.add(200, TOKEN)
    transport.add(200, page("auditLogEntries", [entry("a2", "2026-12-20T11:50:00Z"),
                                                entry("a1", "2026-12-20T11:40:00Z")], "c1"))
    transport.add(200, page("auditLogEntries", [entry("a0", "2026-12-20T11:30:00Z")]))
    events, cursor = build(WizAuditCollector, CONFIG).poll(None)
    asked = transport.requests[0]
    assert (asked.method, asked.url) == ("POST", "https://auth.app.wiz.io/oauth/token")
    form = parse_qs(asked.body.decode("utf-8"))
    assert form["grant_type"] == ["client_credentials"] and form["audience"] == ["wiz-api"]
    first = transport.requests[1]
    assert (first.method, first.url) == ("POST", CONFIG["api_url"])
    assert first.headers["Authorization"] == "Bearer wiz-token-EXAMPLE"
    sent = transport.json(1)
    assert "auditLogEntries" in sent["query"]
    assert sent["variables"] == {"first": 500, "filterBy": {
        "timestamp": {"after": "2026-12-19T12:00:00.000Z"}}}
    assert transport.json(2)["variables"]["after"] == "c1"
    assert [event["id"] for event in events] == ["a2", "a1", "a0"]
    # Read to the end: the next poll starts five minutes before the newest entry.
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:45:00.000Z"
    assert "example-client-secret" not in json.dumps(cursor)


def test_an_issue_is_delivered_again_when_its_status_changes(build, transport, roundtrip):
    opened = {"id": "i1", "status": "OPEN", "severity": "HIGH",
              "createdAt": "2026-12-20T11:00:00Z", "statusChangedAt": "2026-12-20T11:00:00Z"}
    transport.add(200, TOKEN)
    transport.add(200, page("issuesV2", [opened]))
    collector = build(WizIssuesCollector, CONFIG)
    events, cursor = collector.poll(None)
    assert [event["status"] for event in events] == ["OPEN"]
    assert transport.json(1)["variables"]["filterBy"] == {
        "statusChangedAt": {"after": "2026-12-19T12:00:00.000Z"}}
    # The overlap returns the same state again (dropped) and the resolved state (kept).
    resolved = dict(opened, status="RESOLVED", statusChangedAt="2026-12-20T11:30:00Z")
    transport.add(200, page("issuesV2", [resolved, opened]))
    events, _ = collector.poll(roundtrip(cursor))
    assert [event["status"] for event in events] == ["RESOLVED"]


def test_a_missing_scope_is_an_auth_error_that_names_the_scope(build, transport):
    transport.add(200, TOKEN)
    transport.add(200, {"errors": [{"message": "access denied, at least one of the "
                                               "permissions are required: admin:audit",
                                    "extensions": {"code": "UNAUTHORIZED"}}], "data": None})
    with pytest.raises(AuthError) as err:
        build(WizAuditCollector, CONFIG).poll(None)
    assert err.value.status == 403 and "admin:audit" in str(err.value)
    assert "example-client-secret" not in str(err.value)


def test_a_refused_query_and_bad_credentials(build, transport):
    transport.add(200, TOKEN)
    transport.add(200, {"errors": [{"message": "Cannot query field \"nope\""}]})
    with pytest.raises(CollectorError) as err:
        build(WizAuditCollector, CONFIG).poll(None)
    assert "the query was refused" in str(err.value)
    transport.add(401, {"error": "access_denied", "error_description": "Unauthorized"})
    with pytest.raises(AuthError):
        build(WizIssuesCollector, CONFIG).poll(None)


@pytest.mark.parametrize("change", [{"api_url": None}, {"api_url": "api.us17.app.wiz.io"},
                                    {"api_url": "http://api.us17.app.wiz.io/graphql"},
                                    {"client_secret": ""}],
                         ids=["no-url", "no-scheme", "not-https", "no-secret"])
def test_bad_config_is_refused_before_any_request(build, transport, change):
    with pytest.raises(ConfigError):
        build(WizAuditCollector, dict(CONFIG, **change))
    assert transport.requests == []


def test_unexpected_bodies_yield_nothing(build, transport):
    transport.add(200, TOKEN)
    transport.add(200, ["not", "an", "object"])
    events, _ = build(WizAuditCollector, CONFIG).poll(None)
    assert events == []
    transport.add(200, TOKEN)
    transport.add(200, {"data": {"auditLogEntries": None}})
    events, _ = build(WizAuditCollector, CONFIG).poll(None)
    assert events == []
