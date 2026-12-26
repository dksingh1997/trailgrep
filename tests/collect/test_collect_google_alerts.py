"""Google Workspace Alert Center collector against a fake transport and token provider."""

import logging

import pytest

from trailgrep.collect import AuthError, CollectorError, ConfigError, HttpError, RateLimited
from trailgrep.collect.google_alerts import GoogleAlertCenterCollector
from trailgrep.sources import get_source

NOW = 1797768000.0  # 2026-12-20T12:00:00Z


class Tokens:
    """A token provider that caches one token until `rotate()` is called."""

    def __init__(self):
        self.calls = 0
        self.generation = 1

    def rotate_after_next_call(self):
        self.rotating = True

    def __call__(self):
        self.calls += 1
        token = "example-google-token-%d" % self.generation
        if getattr(self, "rotating", False):
            self.rotating = False
            self.generation += 1
        return token


def alert(ident, created):
    return {"alertId": ident, "createTime": created, "type": "Suspicious login",
            "source": "Google identity", "data": {"email": "alice@example.com"}}


def make(build, tokens=None, **config):
    return build(GoogleAlertCenterCollector, config, token_provider=tokens or Tokens())


def test_first_poll_request(build, transport):
    transport.add(200, {})
    events, cursor = make(build).poll(None)
    request = transport.requests[0]
    assert request.method == "GET"
    assert request.url.startswith("https://alertcenter.googleapis.com/v1beta1/alerts?")
    assert transport.query(0) == {"filter": 'createTime >= "2026-12-19T12:00:00.000Z"',
                                  "orderBy": "createTime asc", "pageSize": "100"}
    assert request.headers["Authorization"] == "Bearer example-google-token-1"
    assert events == []
    assert cursor["streams"]["events"]["since"] == "2026-12-19T12:00:00.000Z"


def test_customer_id_drops_the_leading_c(build, transport):
    transport.add(200, {"alerts": []})
    make(build, customer_id="C01exmpl2").poll(None)
    assert transport.query(0)["customerId"] == "01exmpl2"


def test_pages_until_the_token_runs_out(build, transport, roundtrip):
    transport.add(200, {"alerts": [alert("a", "2026-12-20T11:00:00Z"),
                                   alert("b", "2026-12-20T11:10:00Z")], "nextPageToken": "p2"})
    transport.add(200, {"alerts": [alert("c", "2026-12-20T11:30:00.500Z")]})
    events, cursor = make(build).poll(None)
    assert [event["alertId"] for event in events] == ["a", "b", "c"]
    assert transport.query(1)["pageToken"] == "p2"
    assert transport.query(1)["filter"] == transport.query(0)["filter"]
    state = cursor["streams"]["events"]
    assert state["since"] == "2026-12-20T11:20:00.500Z"  # newest alert minus the overlap
    assert [ident for _, ident in state["seen"]] == ["c"]
    assert roundtrip(cursor) == cursor


def test_next_poll_resumes_and_drops_alerts_from_the_overlap(build, transport, clock, roundtrip):
    collector = make(build)
    transport.add(200, {"alerts": [alert("a", "2026-12-20T11:59:00Z")]})
    _, cursor = collector.poll(None)
    clock.now = NOW + 300
    transport.add(200, {"alerts": [alert("a", "2026-12-20T11:59:00Z"),
                                   alert("b", "2026-12-20T12:03:00Z")]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["alertId"] for event in events] == ["b"]
    assert transport.query()["filter"] == 'createTime >= "2026-12-20T11:49:00.000Z"'
    assert cursor["streams"]["events"]["since"] == "2026-12-20T11:53:00.000Z"


def test_sample_alerts_pass_through_untouched(build, transport):
    samples = list(get_source("google:alerts").samples)
    transport.add(200, {"alerts": samples})
    events, _ = make(build).poll(None)
    assert events == samples


def test_refused_token_is_replaced_once(build, transport):
    tokens = Tokens()
    collector = make(build, tokens)
    transport.add(200, {"alerts": []})
    collector.poll(None)  # the token has now worked once
    tokens.rotate_after_next_call()  # the provider's cached token has expired at Google
    transport.add(401, {"error": {"code": 401, "status": "UNAUTHENTICATED"}})
    transport.add(200, {"alerts": [alert("a", "2026-12-20T11:00:00Z")]})
    events, _ = collector.poll(None)
    assert [event["alertId"] for event in events] == ["a"]
    assert transport.requests[-2].headers["Authorization"] == "Bearer example-google-token-1"
    assert transport.requests[-1].headers["Authorization"] == "Bearer example-google-token-2"


def test_refused_token_that_does_not_change_is_an_auth_error(build, transport):
    collector = make(build)
    transport.add(200, {"alerts": []})
    collector.poll(None)
    transport.add(401, {"error": {"code": 401, "message": "Request had invalid credentials"}})
    with pytest.raises(AuthError) as err:
        collector.poll(None)
    assert len(transport.requests) == 2
    assert "example-google-token" not in str(err.value)


def test_rate_limit_backs_off_and_retries(build, transport, sleeps):
    transport.add(429, {"error": {"status": "RESOURCE_EXHAUSTED"}}, headers={"Retry-After": "7"})
    transport.add(403, {"error": {"errors": [{"reason": "rateLimitExceeded"}]}})
    transport.add(200, {"alerts": [alert("a", "2026-12-20T11:00:00Z")]})
    events, _ = make(build).poll(None)
    assert len(events) == 1 and sleeps == [7.0, 4.0]

    transport.add(429, headers={"Retry-After": "900"})
    with pytest.raises(RateLimited) as err:
        make(build).poll(None)
    assert err.value.retry_after == 900.0


def test_server_error_part_way_keeps_the_first_page(build, transport, roundtrip):
    collector = make(build)
    transport.add(200, {"alerts": [alert("a", "2026-12-20T11:00:00Z")], "nextPageToken": "p2"})
    for _ in range(4):
        transport.add(503, {"error": {"status": "UNAVAILABLE"}})
    events, cursor = collector.poll(None)
    assert [event["alertId"] for event in events] == ["a"]
    assert isinstance(collector.errors[0], HttpError) and collector.errors[0].status == 503
    assert cursor["streams"]["events"]["resume"]["page"] == "p2"

    transport.add(200, {"alerts": [alert("b", "2026-12-20T11:05:00Z")]})
    events, cursor = collector.poll(roundtrip(cursor))
    assert [event["alertId"] for event in events] == ["b"]
    assert transport.query()["pageToken"] == "p2"
    assert "resume" not in cursor["streams"]["events"]


def test_malformed_responses(build, transport):
    transport.add(200, ["not", "an", "object"])
    assert make(build).poll(None)[0] == []
    transport.add(200, {"alerts": "nope", "nextPageToken": ""})
    assert make(build).poll(None)[0] == []
    transport.add(200, {"alerts": [7, None, alert("a", "not a time"), {"no": "id"}]})
    events, cursor = make(build).poll(None)
    assert len(events) == 2 and cursor["streams"]["events"]["since"] == "2026-12-19T12:00:00.000Z"
    transport.add(200, raw=b"<html>Error</html>")
    with pytest.raises(CollectorError):
        make(build).poll(None)


def test_token_never_reaches_errors_cursor_or_logs(build, transport, caplog):
    caplog.set_level(logging.DEBUG)
    collector = make(build)
    transport.add(200, {"alerts": [alert("a", "2026-12-20T11:00:00Z")], "nextPageToken": "p2"})
    transport.add(403, {"error": {"message": "token example-google-token-1 lacks the scope"}})
    events, cursor = collector.poll(None)
    assert len(events) == 1
    text = " ".join(str(err) for err in collector.errors) + repr(cursor) + caplog.text
    assert "example-google-token" not in text and "[redacted]" in text
    assert GoogleAlertCenterCollector.secret_fields() == ["service_account_json"]


def test_token_provider_failures(build, transport):
    def broken():
        raise RuntimeError("key file example-private-key is unreadable")

    with pytest.raises(AuthError) as err:
        build(GoogleAlertCenterCollector, {}, token_provider=broken).poll(None)
    assert "example-private-key" not in str(err.value)
    with pytest.raises(AuthError):
        build(GoogleAlertCenterCollector, {}, token_provider=lambda: "").poll(None)
    with pytest.raises(ConfigError):
        build(GoogleAlertCenterCollector, {})
    assert transport.requests == []
