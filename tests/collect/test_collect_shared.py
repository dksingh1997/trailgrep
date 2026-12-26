"""Pieces shared by the second batch of collectors: window limits, packages of events,
content ids, redaction and access-token handling. All against a fake transport."""

from urllib.parse import parse_qs

import pytest

from trailgrep.collect import AuthError, CollectorError, HttpError, RateLimited
from trailgrep.collect.base import (LOOKBACK, ConfigField, ContentIds, WindowCollector, json_body,
                                 to_datetime)
from trailgrep.collect.oauth import BearerAuth, ProvidedToken, lifetime_of
from trailgrep.collect.transport import Request
from trailgrep.core.timeutil import to_rfc3339

NOW = 1797768000.0  # 2026-12-20T12:00:00Z
BASE = "https://api.example.com"


class Feed(WindowCollector):
    """A minimal `since`/`until` API with numbered pages."""

    source_type = "test:shared"
    config_fields = (ConfigField("key", "API key", secret=True), LOOKBACK)

    def build_request(self, stream, since, until, page):
        url = "%s/events?since=%s&until=%s" % (BASE, to_rfc3339(since, "s"),
                                               to_rfc3339(until, "s"))
        if page is not None:
            url += "&page=%s" % page
        return Request("GET", url, {"X-Key": self.config["key"]})

    def parse_page(self, stream, response):
        body = json_body(response)
        return body.get("items", []), body.get("next")

    def event_id(self, event):
        return event.get("id")

    def event_time(self, event):
        return to_datetime(event.get("at"))


def item(ident, at):
    return {"id": ident, "at": at}


def windows(transport):
    return [(transport.query(index)["since"], transport.query(index)["until"])
            for index in range(len(transport.requests))]


# -- max_window_seconds and max_age_seconds ----------------------------------------------


def test_window_limit_walks_from_the_cursor_to_now(build, transport):
    feed = build(Feed, {"key": "k3y-example", "lookback_hours": 3})
    feed.max_window_seconds = 3600.0
    transport.add(200, {"items": [item("a", "2026-12-20T09:30:00Z")]})
    transport.add(200, {"items": []}).add(200, {"items": [item("b", "2026-12-20T11:30:00Z")]})
    transport.add(200, {"items": []})
    events, cursor = feed.poll(None)
    assert [event["id"] for event in events] == ["a", "b"]
    # Each window starts one overlap (two minutes) before the end of the one before.
    assert windows(transport) == [("2026-12-20T09:00:00Z", "2026-12-20T10:00:00Z"),
                                  ("2026-12-20T09:58:00Z", "2026-12-20T10:58:00Z"),
                                  ("2026-12-20T10:56:00Z", "2026-12-20T11:56:00Z"),
                                  ("2026-12-20T11:54:00Z", "2026-12-20T12:00:00Z")]
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:54:00.000Z" and "resume" not in state


def test_window_limit_keeps_paging_inside_a_window(build, transport, roundtrip):
    feed = build(Feed, {"key": "k3y-example", "lookback_hours": 2})
    feed.max_window_seconds = 3600.0
    feed.max_pages = 2
    transport.add(200, {"items": [item("a", "2026-12-20T10:10:00Z")], "next": 2})
    transport.add(200, {"items": [item("b", "2026-12-20T10:20:00Z")], "next": 3})
    events, cursor = feed.poll(None)
    state = cursor["streams"]["events"]
    assert len(events) == 2 and state["resume"]["page"] == 3
    assert state["resume"]["until"] == "2026-12-20T11:00:00.000Z"
    # The next poll finishes the saved window first, then reads up to now.
    transport.add(200, {"items": [item("c", "2026-12-20T10:30:00Z")]})
    transport.add(200, {"items": []}).add(200, {"items": []})
    restarted = build(Feed, {"key": "k3y-example"})
    restarted.max_window_seconds = 3600.0
    events, cursor = restarted.poll(roundtrip(cursor))
    assert [event["id"] for event in events] == ["c"]
    assert transport.query(2)["page"] == "3" and transport.query(2)["until"].endswith("11:00:00Z")
    assert "page" not in transport.query(3)
    assert windows(transport)[3:] == [("2026-12-20T10:58:00Z", "2026-12-20T11:58:00Z"),
                                      ("2026-12-20T11:56:00Z", "2026-12-20T12:00:00Z")]
    assert "resume" not in cursor["streams"]["events"]


def test_window_without_limit_is_one_query(build, transport):
    feed = build(Feed, {"key": "k3y-example", "lookback_hours": 72})
    transport.add(200, {"items": []})
    feed.poll(None)
    assert windows(transport) == [("2026-12-17T12:00:00Z", "2026-12-20T12:00:00Z")]


def test_age_limit_never_asks_for_more_than_the_vendor_keeps(build, transport):
    feed = build(Feed, {"key": "k3y-example", "lookback_hours": 240})
    feed.max_age_seconds = 86400.0
    transport.add(200, {"items": []}).add(200, {"items": []})
    feed.poll(None)
    old = {"version": 1, "streams": {"events": {"since": "2026-01-01T00:00:00.000Z"}}}
    feed.poll(old)
    assert windows(transport) == [("2026-12-19T12:00:00Z", "2026-12-20T12:00:00Z")] * 2


# -- expand: items that stand for a package of events --------------------------------------


class Packages(Feed):
    """Lists packages; each is fetched for its events."""

    source_type = "test:packages"

    def expand(self, stream, package):
        body = json_body(self.send(Request("GET", "%s/package/%s" % (BASE, package["id"]),
                                           {"X-Key": self.config["key"]})))
        return body["events"]


def test_packages_are_fetched_once_and_marked_seen(build, transport, clock, roundtrip):
    feed = build(Packages, {"key": "k3y-example"})
    transport.add(200, {"items": [item("p1", "2026-12-20T11:00:00Z"),
                                  item("p2", "2026-12-20T11:30:00Z")]})
    transport.add(200, {"events": [{"n": 1}, {"n": 2}]}).add(200, {"events": [{"n": 3}]})
    events, cursor = feed.poll(None)
    assert events == [{"n": 1}, {"n": 2}, {"n": 3}]
    assert [ident for _, ident in cursor["streams"]["events"]["seen"]] == ["p2"]
    clock.now = NOW + 60
    transport.add(200, {"items": [item("p2", "2026-12-20T11:30:00Z")]})
    events, _ = feed.poll(roundtrip(cursor))
    assert events == [] and len(transport.requests) == 4  # p2 was not fetched again


def test_package_that_fails_holds_the_cursor(build, transport, clock, roundtrip):
    feed = build(Packages, {"key": "k3y-example"})
    transport.add(200, {"items": [item("p1", "2026-12-20T11:00:00Z"),
                                  item("p2", "2026-12-20T11:30:00Z"),
                                  item("p3", "2026-12-20T11:40:00Z")], "next": 2})
    transport.add(200, {"events": [{"n": 1}]}).add(404, {"error": "not ready"})
    events, cursor = feed.poll(None)
    assert events == [{"n": 1}] and feed.errors[0].status == 404
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-19T12:00:00.000Z" and "resume" not in state
    assert [ident for _, ident in state["seen"]] == ["p1"]
    assert len(transport.requests) == 3  # p3 and the second page were left for later

    transport.add(200, {"items": [item("p1", "2026-12-20T11:00:00Z"),
                                  item("p2", "2026-12-20T11:30:00Z")]})
    transport.add(200, {"events": [{"n": 2}]})
    events, cursor = feed.poll(roundtrip(cursor))
    assert events == [{"n": 2}] and feed.errors == []
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:28:00.000Z"


def test_package_failure_with_nothing_read_raises(build, transport):
    feed = build(Packages, {"key": "k3y-example"})
    transport.add(200, {"items": [item("p1", "2026-12-20T11:00:00Z")]})
    transport.add(429, headers={"Retry-After": "300"})
    with pytest.raises(RateLimited):
        feed.poll(None)


# -- ids for records that have none ------------------------------------------------------


def test_content_ids_number_identical_records_and_repeat_after_reset():
    ids = ContentIds()
    first, second = ids.of({"a": 1, "b": [2]}), ids.of({"b": [2], "a": 1})
    assert first.endswith("#0") and second.endswith("#1") and first[:-2] == second[:-2]
    assert ids.of({"a": 2}) != first
    ids.reset()
    assert ids.of({"a": 1, "b": [2]}) == first
    assert ids.of({"when": object()}) is not None  # odd values are written as text
    assert ids.of({1: "x", "1": "y"}) is None       # cannot be ordered: always delivered


# -- redaction -----------------------------------------------------------------------------


def test_error_text_never_repeats_a_credential(build, transport):
    feed = build(Feed, {"key": "k3y-example"})
    transport.add(400, raw=b"unknown key k3y-example for this tenant")
    with pytest.raises(HttpError) as err:
        feed.poll(None)
    assert "k3y-example" not in str(err.value) and "[redacted]" in str(err.value)
    assert feed.redact("a k3y-example b") == "a [redacted] b"
    assert build(Feed, {"key": "abc"}).redact("abc abcd") == "abc abcd"  # too short to be safe


# -- access tokens ---------------------------------------------------------------------------


class TokenFeed(BearerAuth, Feed):
    source_type = "test:token"
    config_fields = (ConfigField("client_id", "Client ID"),
                     ConfigField("client_secret", "Client secret", secret=True))

    def fetch_token(self):
        return self.client_credentials(BASE + "/oauth/token", self.config["client_id"],
                                       self.config["client_secret"], {"scope": "logs.read"})

    def build_request(self, stream, since, until, page):
        return Request("GET", BASE + "/events", self.bearer())


CREDS = {"client_id": "client-1", "client_secret": "example-client-secret"}


def grant(token="token-one", expires=3600):
    return {"access_token": token, "token_type": "Bearer", "expires_in": expires}


def test_client_credentials_request_and_caching(build, transport, clock):
    feed = build(TokenFeed, CREDS)
    transport.add(200, grant()).add(200, {"items": []}).add(200, {"items": []})
    feed.poll(None)
    feed.poll(None)
    token_request = transport.requests[0]
    assert token_request.method == "POST" and token_request.url == BASE + "/oauth/token"
    assert token_request.headers["Content-Type"] == "application/x-www-form-urlencoded"
    form = {name: values[0] for name, values in parse_qs(token_request.body.decode()).items()}
    assert form == {"grant_type": "client_credentials", "client_id": "client-1",
                    "client_secret": "example-client-secret", "scope": "logs.read"}
    assert len(transport.requests) == 3  # one token for two polls
    clock.now = NOW + 3541              # inside the last minute
    transport.add(200, grant("token-two")).add(200, {"items": []})
    feed.poll(None)
    assert transport.requests[-1].headers["Authorization"] == "Bearer token-two"


def test_short_lived_token_is_renewed_after_three_quarters(build, transport, clock):
    feed = build(TokenFeed, CREDS)
    transport.add(200, grant(expires=60)).add(200, {"items": []})
    feed.poll(None)
    clock.now = NOW + 44
    transport.add(200, {"items": []})
    feed.poll(None)
    clock.now = NOW + 46
    transport.add(200, grant("token-two", 60)).add(200, {"items": []})
    feed.poll(None)
    assert len(transport.requests) == 5


def test_revoked_token_is_replaced_once(build, transport):
    feed = build(TokenFeed, CREDS)
    transport.add(200, grant()).add(200, {"items": []})
    feed.poll(None)
    transport.add(401, {"error": "invalid_token"}).add(200, grant("token-two"))
    transport.add(200, {"items": [item("a", "2026-12-20T11:00:00Z")]})
    events, _ = feed.poll(None)
    assert len(events) == 1
    # A second refusal, of the new token, is final.
    transport.add(401, {"error": "invalid_token"}).add(200, grant("token-two"))
    with pytest.raises(AuthError):
        feed.poll(None)
    # 403 means "not allowed", not "token expired": no new token is fetched.
    feed = build(TokenFeed, CREDS)
    transport.add(200, grant()).add(200, {"items": []}).add(403, {"error": "forbidden"})
    feed.poll(None)
    with pytest.raises(AuthError):
        feed.poll(None)
    assert transport.requests[-1].url == BASE + "/events"


def test_brand_new_token_refused_is_not_retried(build, transport):
    transport.add(200, grant()).add(401, {"error": "invalid_token"})
    with pytest.raises(AuthError):
        build(TokenFeed, CREDS).poll(None)
    assert len(transport.requests) == 2


@pytest.mark.parametrize("status,body", [
    (400, {"error": "invalid_client", "error_description": "bad example-client-secret"}),
    (401, {"error": "invalid_client"}),
    (200, ["not", "an", "object"]),
    (200, {"token_type": "Bearer"}),
    (200, {"access_token": ""}),
])
def test_token_endpoint_refusals_are_auth_errors_without_the_secret(build, transport, status,
                                                                    body):
    transport.add(status, body)
    with pytest.raises(AuthError) as err:
        build(TokenFeed, CREDS).poll(None)
    assert "example-client-secret" not in str(err.value)


def test_token_endpoint_rate_limit_and_outage_keep_their_type(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "600"})
    with pytest.raises(RateLimited):
        build(TokenFeed, CREDS).poll(None)
    for _ in range(4):
        transport.add(503)
    with pytest.raises(HttpError) as err:
        build(TokenFeed, CREDS).poll(None)
    assert err.value.status == 503 and not isinstance(err.value, AuthError)


def test_token_counts_as_a_secret(build, transport):
    feed = build(TokenFeed, CREDS)
    transport.add(200, grant("token-secret-value")).add(500, raw=b"token-secret-value x")
    transport.add(500).add(500).add(500)
    with pytest.raises(HttpError) as err:
        feed.poll(None)
    assert "token-secret-value" not in str(err.value)
    assert sorted(feed.secret_values()) == ["example-client-secret", "token-secret-value"]


class Provided(ProvidedToken, Feed):
    source_type = "test:provided"
    config_fields = ()

    def build_request(self, stream, since, until, page):
        return Request("GET", BASE + "/events", self.bearer())


def test_token_provider_errors_name_only_the_exception_type(build, transport):
    def broken():
        raise RuntimeError("could not read /etc/example/secret-material")

    with pytest.raises(AuthError) as err:
        build(Provided, {}, token_provider=broken).poll(None)
    assert "RuntimeError" in str(err.value) and "secret-material" not in str(err.value)
    with pytest.raises(AuthError):
        build(Provided, {}).poll(None)
    with pytest.raises(AuthError):
        build(Provided, {}, token_provider=lambda: None).poll(None)

    def refused():
        raise CollectorError("vault is sealed")

    with pytest.raises(CollectorError) as err:
        build(Provided, {}, token_provider=refused).poll(None)
    assert "sealed" in str(err.value)


def test_lifetime_of():
    assert lifetime_of(3600) == 3600.0 and lifetime_of("90") == 90.0
    assert lifetime_of(None) is None and lifetime_of("soon") is None
    assert lifetime_of(0) is None and lifetime_of(-5) is None and lifetime_of(True) is None
