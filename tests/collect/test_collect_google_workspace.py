"""Google Workspace Reports collector against a fake transport and a fake token provider."""

import pytest

from trailgrep.collect import AuthError, ConfigError, RateLimited
from trailgrep.collect.google_workspace import GoogleWorkspaceCollector

NOW = 1797768000.0  # 2026-12-20T12:00:00Z


class Tokens:
    """A token provider that hands out a new token on each call."""

    def __init__(self):
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return "example-access-token-%d" % self.calls


def activity(qualifier, time, application="login"):
    return {"kind": "admin#reports#activity",
            "id": {"time": time, "uniqueQualifier": qualifier, "applicationName": application,
                   "customerId": "C01exmpl2"},
            "actor": {"email": "alice@example.com"},
            "events": [{"type": "login", "name": "login_success"}]}


def make(build, applications="login", **kwargs):
    return build(GoogleWorkspaceCollector, {"applications": applications},
                 token_provider=kwargs.pop("token_provider", Tokens()), **kwargs)


def test_request_per_application_with_a_fresh_token(build, transport):
    tokens = Tokens()
    transport.add(200, {"kind": "admin#reports#activities"})
    transport.add(200, {"kind": "admin#reports#activities", "items": []})
    collector = make(build, "login, admin", token_provider=tokens)
    events, cursor = collector.poll(None)
    assert events == [] and tokens.calls == 2
    assert transport.path(0) == "/admin/reports/v1/activity/users/all/applications/login"
    assert transport.path(1) == "/admin/reports/v1/activity/users/all/applications/admin"
    assert transport.requests[0].url.startswith("https://admin.googleapis.com/")
    assert transport.query(0) == {"startTime": "2026-12-19T12:00:00.000Z",
                                  "endTime": "2026-12-20T12:00:00.000Z", "maxResults": "1000"}
    assert transport.requests[0].headers["Authorization"] == "Bearer example-access-token-1"
    assert transport.requests[1].headers["Authorization"] == "Bearer example-access-token-2"
    assert sorted(cursor["streams"]) == ["admin", "login"]


def test_default_applications_and_list_config(build):
    assert make(build, None).streams() == ["login", "admin", "token", "drive", "user_accounts",
                                           "groups", "saml"]
    assert make(build, ["drive", " token "]).streams() == ["drive", "token"]


def test_pages_newest_first_and_advances_only_when_complete(build, transport, clock, roundtrip):
    collector = make(build)
    transport.add(200, {"items": [activity("q3", "2026-12-20T11:50:00.000Z"),
                                  activity("q2", "2026-12-20T11:40:00.000Z")],
                        "nextPageToken": "page-2"})
    transport.add(200, {"items": [activity("q1", "2026-12-20T09:00:00.000Z")]})
    events, cursor = collector.poll(None)
    assert [event["id"]["uniqueQualifier"] for event in events] == ["q3", "q2", "q1"]
    assert transport.query(1)["pageToken"] == "page-2"
    assert transport.query(1)["startTime"] == transport.query(0)["startTime"]
    state = cursor["streams"]["login"]
    assert state["since"] == "2026-12-20T11:40:00.000Z"  # newest minus the ten-minute overlap
    assert "resume" not in state

    clock.now = NOW + 300
    transport.add(200, {"items": [activity("q4", "2026-12-20T12:02:00.000Z"),
                                  activity("q3", "2026-12-20T11:50:00.000Z"),
                                  activity("late", "2026-12-20T11:45:00.000Z")]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["id"]["uniqueQualifier"] for event in events] == ["q4", "late"]
    assert transport.query()["startTime"] == "2026-12-20T11:40:00.000Z"
    assert transport.query()["endTime"] == "2026-12-20T12:05:00.000Z"


def test_page_limit_resumes_the_same_window(build, transport, clock, roundtrip):
    collector = make(build)
    collector.max_pages = 1
    transport.add(200, {"items": [activity("q2", "2026-12-20T11:50:00.000Z")],
                        "nextPageToken": "page-2"})
    events, cursor = collector.poll(None)
    state = cursor["streams"]["login"]
    assert len(events) == 1
    assert state["since"] == "2026-12-19T12:00:00.000Z"
    assert state["resume"]["page"] == "page-2"

    clock.now = NOW + 300
    transport.add(200, {"items": [activity("q1", "2026-12-20T08:00:00.000Z")]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["id"]["uniqueQualifier"] for event in events] == ["q1"]
    assert transport.query() == {"startTime": "2026-12-19T12:00:00.000Z",
                                 "endTime": "2026-12-20T12:00:00.000Z", "maxResults": "1000",
                                 "pageToken": "page-2"}
    assert cursor["streams"]["login"]["since"] == "2026-12-20T11:40:00.000Z"


def test_same_qualifier_in_two_applications_is_not_a_duplicate(build, transport):
    transport.add(200, {"items": [activity("q1", "2026-12-20T11:00:00.000Z", "login")]})
    transport.add(200, {"items": [activity("q1", "2026-12-20T11:00:00.000Z", "admin")]})
    events, _ = make(build, "login,admin").poll(None)
    assert len(events) == 2


def test_quota_errors_are_rate_limits(build, transport, sleeps):
    quota = {"error": {"code": 403, "errors": [{"reason": "userRateLimitExceeded"}]}}
    transport.add(403, quota).add(429, headers={"Retry-After": "4"})
    transport.add(200, {"items": [activity("q1", "2026-12-20T11:00:00.000Z")]})
    events, _ = make(build).poll(None)
    assert len(events) == 1 and sleeps == [2.0, 4.0]

    for _ in range(4):
        transport.add(403, quota)
    with pytest.raises(RateLimited):
        make(build).poll(None)


def test_permission_errors_are_auth_errors(build, transport, sleeps):
    transport.add(403, {"error": {"code": 403, "errors": [{"reason": "forbidden"}],
                                  "message": "Not Authorized to access this resource/api"}})
    with pytest.raises(AuthError):
        make(build).poll(None)
    transport.add(401, {"error": {"code": 401, "message": "Invalid Credentials"}})
    with pytest.raises(AuthError):
        make(build).poll(None)
    assert sleeps == []


def test_one_failing_application_does_not_hide_the_others(build, transport):
    transport.add(200, {"items": [activity("q1", "2026-12-20T11:00:00.000Z")]})
    transport.add(400, {"error": {"code": 400, "message": "Invalid application name"}})
    transport.add(200, {"items": [activity("q9", "2026-12-20T11:05:00.000Z", "admin")]})
    collector = make(build, "login,nonsense,admin")
    events, cursor = collector.poll(None)
    assert [event["id"]["uniqueQualifier"] for event in events] == ["q1", "q9"]
    assert len(collector.errors) == 1 and collector.errors[0].status == 400
    assert cursor["streams"]["nonsense"]["since"] == "2026-12-19T12:00:00.000Z"


def test_token_provider_failures(build, transport):
    def broken():
        raise RuntimeError("metadata server unreachable with secret detail")

    with pytest.raises(AuthError) as err:
        make(build, token_provider=broken).poll(None)
    assert "secret detail" not in str(err.value) and "RuntimeError" in str(err.value)
    for bad in ("", None, 42):
        with pytest.raises(AuthError):
            make(build, token_provider=lambda value=bad: value).poll(None)
    assert transport.requests == []


def test_needs_a_token_provider_and_applications(build):
    with pytest.raises(ConfigError):
        build(GoogleWorkspaceCollector, {"applications": "login"})
    with pytest.raises(ConfigError):
        make(build, " , ")
    assert GoogleWorkspaceCollector.secret_fields() == ["service_account_json"]


def test_unexpected_bodies(build, transport):
    transport.add(200, ["not", "an", "object"])
    events, _ = make(build).poll(None)
    assert events == []
    transport.add(200, {"items": "nope", "nextPageToken": ""})
    events, cursor = make(build).poll(None)
    assert events == [] and "resume" not in cursor["streams"]["login"]
