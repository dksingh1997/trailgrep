"""The collector base class: config, HTTP retries, rate limits and the window cursor."""

import inspect
import io
import json
import sys
import urllib.error
from datetime import datetime, timezone
from urllib.parse import urlencode

import pytest

from trailgrep.collect import (COLLECTORS, AuthError, Collector, CollectorError, ConfigError,
                            ConfigField, HttpError, RateLimited, Request, Response,
                            TransportError, WindowCollector, collector_source_types,
                            get_collector_class)
from trailgrep.collect import transport as transport_module
from trailgrep.collect.base import (LOOKBACK, clean_base_url, clean_host, json_body, millis,
                                 next_link, to_datetime)
from trailgrep.sources import get_source

UTC = timezone.utc
NOW = 1797768000.0  # 2026-12-20T12:00:00Z, the time on the fake clock in conftest.py


def iso(seconds_before_now):
    """RFC 3339 time, with milliseconds, a number of seconds before the fake clock's now."""
    when = datetime.fromtimestamp(NOW - seconds_before_now, UTC)
    return when.strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Feed(WindowCollector):
    """A minimal time-window collector over an imaginary API."""

    source_type = "test:feed"
    config_fields = (ConfigField("token", "Token", secret=True),
                     ConfigField("region", "Region", required=False, default="eu"), LOOKBACK)
    max_pages = 3

    def build_request(self, stream, since, until, page):
        query = {"since": str(millis(since)), "until": str(millis(until))}
        if page is not None:
            query["page"] = page
        return Request("GET", "https://api.example.com/%s?%s" % (stream, urlencode(query)),
                       {"Authorization": "Bearer %s" % self.config["token"]})

    def parse_page(self, stream, response):
        body = json_body(response)
        return body["items"], body.get("next")

    def event_id(self, event):
        return event.get("id")

    def event_time(self, event):
        return to_datetime(event.get("time"))


class NewestFirstFeed(Feed):
    ascending = False


class TwoStreams(Feed):
    def streams(self):
        return ["a", "b"]


def event(ident, seconds_before_now):
    return {"id": ident, "time": iso(seconds_before_now)}


# -- configuration -------------------------------------------------------------------------


def test_config_defaults_required_fields_and_schema(build):
    feed = build(Feed, {"token": "  example-token  ", "extra": "ignored"})
    assert feed.config == {"token": "example-token", "region": "eu", "lookback_hours": 24}
    assert Feed.secret_fields() == ["token"]
    schema = Feed.config_schema()
    assert [field["name"] for field in schema] == ["token", "region", "lookback_hours"]
    assert schema[0]["secret"] is True and schema[0]["required"] is True
    assert schema[1] == {"name": "region", "label": "Region", "secret": False,
                         "required": False, "default": "eu", "help": ""}


@pytest.mark.parametrize("config", [{}, {"token": ""}, {"token": None}, {"region": "us"}])
def test_missing_required_config_names_the_field(build, config):
    with pytest.raises(ConfigError) as err:
        build(Feed, config)
    assert "token" in str(err.value)


def test_config_must_be_an_object_and_lookback_a_number(build):
    with pytest.raises(ConfigError):
        build(Feed, ["token"])
    with pytest.raises(ConfigError):
        build(Feed, {"token": "t", "lookback_hours": "soon"})


def test_host_and_base_url_cleaning():
    assert clean_host("https://Example.Okta.com/", "domain") == "example.okta.com"
    assert clean_host("example.okta.com", "domain") == "example.okta.com"
    for bad in ("example.com/path", "http://example.com", "a b", "", "user@example.com",
                "example.com?x=1"):
        with pytest.raises(ConfigError):
            clean_host(bad, "domain")
    assert clean_base_url("https://api.example.com/v3/", "base_url") == "https://api.example.com/v3"
    for bad in ("api.example.com", "ftp://api.example.com", "https://api.example.com?x=1", ""):
        with pytest.raises(ConfigError):
            clean_base_url(bad, "base_url")


# -- small helpers -------------------------------------------------------------------------


def test_to_datetime_accepts_strings_and_epochs():
    expected = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)
    assert to_datetime("2026-12-20T10:00:00Z") == expected
    assert to_datetime("2026-12-20T10:00:00.000000+00:00") == expected
    assert to_datetime(1797760800) == expected
    assert to_datetime(1797760800000) == expected
    assert to_datetime("1797760800") == expected
    for bad in (None, True, "", "soon", "now", "-15m", [], {}, float("nan")):
        assert to_datetime(bad) is None


def test_next_link_header():
    response = Response(200, {"link": '<https://api.example.com/a?after=1>; rel="self", '
                                      '<https://api.example.com/a?after=2>; rel="next"'})
    assert next_link(response) == "https://api.example.com/a?after=2"
    assert next_link(Response(200, {"link": '<https://api.example.com/a>; rel="prev"'})) is None
    assert next_link(Response(200, {})) is None


def test_response_helpers():
    response = Response(200, {"content-type": "application/json"}, b'{"a": 1}')
    assert response.header("Content-Type") == "application/json"
    assert response.json() == {"a": 1} and response.text() == '{"a": 1}'
    with pytest.raises(CollectorError):
        json_body(Response(200, {}, b"<html>"))


# -- send: retries, rate limits, errors ----------------------------------------------------


def request():
    return Request("GET", "https://api.example.com/events?secret=1")


def test_send_returns_a_successful_response(build, transport, sleeps):
    transport.add(200, {"ok": True})
    assert build(Feed, {"token": "t"}).send(request()).json() == {"ok": True}
    assert sleeps == []


def test_send_waits_for_retry_after_then_retries(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "7"}).add(200, {"ok": True})
    assert build(Feed, {"token": "t"}).send(request()).status == 200
    assert sleeps == [7.0]
    assert len(transport.requests) == 2


def test_send_reads_http_date_and_reset_headers(build, transport, sleeps, clock):
    feed = build(Feed, {"token": "t"})
    feed.rate_limit_reset_headers = ("x-rate-limit-reset",)
    transport.add(429, headers={"Retry-After": "Sun, 20 Dec 2026 12:00:20 GMT"})
    transport.add(429, headers={"X-Rate-Limit-Reset": str(int(NOW) + 12)})
    transport.add(200, {})
    feed.send(request())
    assert sleeps == [20.0, 12.0]


def test_send_backs_off_when_the_vendor_gives_no_hint(build, transport, sleeps):
    transport.add(429).add(429, headers={"Retry-After": "soon"}).add(200, {})
    build(Feed, {"token": "t"}).send(request())
    assert sleeps == [2.0, 4.0]


def test_send_does_not_sit_out_a_long_rate_limit(build, transport, sleeps):
    transport.add(429, headers={"Retry-After": "900"})
    with pytest.raises(RateLimited) as err:
        build(Feed, {"token": "t"}).send(request())
    assert err.value.retry_after == 900.0 and err.value.status == 429
    assert sleeps == []
    assert "secret" not in str(err.value)  # the query string stays out of messages


def test_send_gives_up_after_repeated_rate_limits(build, transport, sleeps):
    for _ in range(4):
        transport.add(429, headers={"Retry-After": "1"})
    with pytest.raises(RateLimited):
        build(Feed, {"token": "t"}).send(request())
    assert sleeps == [1.0, 1.0, 1.0]
    assert len(transport.requests) == 4


def test_send_retries_server_errors_and_network_failures(build, transport, sleeps):
    transport.add(503, raw=b"busy").fail("timed out").add(200, {})
    assert build(Feed, {"token": "t"}).send(request()).status == 200
    assert sleeps == [2.0, 4.0]


def test_send_raises_after_persistent_failures(build, transport, sleeps):
    for _ in range(4):
        transport.add(500, raw=b"internal error")
    with pytest.raises(HttpError) as err:
        build(Feed, {"token": "t"}).send(request())
    assert err.value.status == 500 and "internal error" in str(err.value)
    assert not isinstance(err.value, (AuthError, RateLimited))

    for _ in range(4):
        transport.fail("connection refused")
    with pytest.raises(TransportError):
        build(Feed, {"token": "t"}).send(request())


@pytest.mark.parametrize("status,error", [(401, AuthError), (403, AuthError), (404, HttpError),
                                         (400, HttpError), (302, HttpError)])
def test_send_does_not_retry_client_errors(build, transport, sleeps, status, error):
    transport.add(status, {"message": "nope"})
    with pytest.raises(error) as err:
        build(Feed, {"token": "t"}).send(request())
    assert err.value.status == status
    assert sleeps == [] and len(transport.requests) == 1


@pytest.mark.parametrize("url", ["http://api.example.com/x", "ftp://api.example.com/x",
                                 "https:///x", "file:///etc/hosts"])
def test_send_refuses_plain_http_and_odd_urls(build, transport, url):
    with pytest.raises(CollectorError):
        build(Feed, {"token": "t"}).send(Request("GET", url))
    assert transport.requests == []


def test_send_reaches_a_local_mock_only_when_the_connection_allows_it(build, transport):
    with pytest.raises(CollectorError):
        build(Feed, {"token": "t"}).send(Request("GET", "http://127.0.0.1:8080/x"))
    with pytest.raises(CollectorError):
        build(Feed, {"token": "t", "allow_http": True}).send(
            Request("GET", "http://127.0.0.1:8080/x"))
    assert transport.requests == []
    transport.add(200, {})
    build(Feed, {"token": "t", "allow_http": True, "allow_private": True}).send(
        Request("GET", "http://127.0.0.1:8080/x"))
    assert len(transport.requests) == 1
    assert transport.requests[0].allow_private and transport.requests[0].allow_http


def test_same_site_guard(build):
    feed = build(Feed, {"token": "t"})
    base = "https://api.example.com"
    assert feed.same_site("https://API.example.com/next?p=2", base).endswith("p=2")
    for bad in ("https://evil.example.net/next", "https://api.example.com.evil.test/x", None, 5):
        with pytest.raises(CollectorError):
            feed.same_site(bad, base)


# -- window cursor -------------------------------------------------------------------------


def test_first_poll_looks_back_and_follows_pages(build, transport, roundtrip):
    transport.add(200, {"items": [event("a", 300), event("b", 200)], "next": "p2"})
    transport.add(200, {"items": [event("c", 100)]})
    feed = build(Feed, {"token": "t", "lookback_hours": 2})
    events, cursor = feed.poll(None)
    assert [e["id"] for e in events] == ["a", "b", "c"]
    assert transport.query(0) == {"since": str(int((NOW - 7200) * 1000)),
                                  "until": str(int(NOW * 1000))}
    assert transport.query(1)["page"] == "p2"
    assert transport.requests[0].headers["Authorization"] == "Bearer t"
    state = cursor["streams"]["events"]
    # The cursor sits one overlap window before the newest event.
    assert state["since"] == iso(100 + 120)
    assert [ident for _, ident in state["seen"]] == ["b", "c"]
    assert "resume" not in state
    assert roundtrip(cursor) == cursor


def test_cursor_holds_no_secrets(build, transport, clock):
    assert clock() == NOW
    transport.add(200, {"items": [event("a", 300)], "next": "p2"})
    transport.add(500).add(500).add(500).add(500)
    feed = build(Feed, {"token": "example-secret-token"})
    _, cursor = feed.poll(None)
    assert "resume" in cursor["streams"]["events"]
    assert "example-secret-token" not in json.dumps(cursor)
    assert "example-secret-token" not in str(feed.errors[0])


def test_second_poll_starts_from_the_cursor_and_drops_repeats(build, transport, clock, roundtrip):
    transport.add(200, {"items": [event("a", 300), event("b", 100)]})
    feed = build(Feed, {"token": "t"})
    _, cursor = feed.poll(None)

    clock.now = NOW + 300
    # The vendor returns `b` again (it is inside the overlap) plus a late event and a new one.
    transport.add(200, {"items": [event("b", 100), event("late", 150), event("c", -200)]})
    events, cursor2 = feed.poll(roundtrip(cursor))
    assert [e["id"] for e in events] == ["late", "c"]
    assert transport.query()["since"] == str(int((NOW - 100 - 120) * 1000))
    assert cursor2["streams"]["events"]["since"] == iso(-200 + 120)


def test_poll_with_no_new_events_keeps_the_cursor(build, transport, roundtrip):
    transport.add(200, {"items": [event("a", 60)]})
    feed = build(Feed, {"token": "t"})
    _, cursor = feed.poll(None)
    transport.add(200, {"items": [event("a", 60)]})
    events, again = feed.poll(roundtrip(cursor))
    assert events == [] and again == cursor


def test_cursor_never_moves_backwards(build, transport, roundtrip):
    transport.add(200, {"items": [event("a", 60)]})
    feed = build(Feed, {"token": "t"})
    _, cursor = feed.poll(None)
    transport.add(200, {"items": [event("old", 5000)]})
    events, again = feed.poll(roundtrip(cursor))
    assert [e["id"] for e in events] == ["old"]
    assert again["streams"]["events"]["since"] == cursor["streams"]["events"]["since"]


def test_idle_feed_does_not_look_back_forever(build, transport, clock, roundtrip):
    transport.add(200, {"items": []})
    feed = build(Feed, {"token": "t"})
    _, cursor = feed.poll(None)
    assert cursor["streams"]["events"]["since"] == iso(86400)
    clock.now = NOW + 30 * 86400
    transport.add(200, {"items": []})
    _, cursor = feed.poll(roundtrip(cursor))
    assert cursor["streams"]["events"]["since"] == iso(-30 * 86400 + 7 * 86400)


def test_page_limit_saves_a_resume_point(build, transport, roundtrip):
    for number in range(3):
        transport.add(200, {"items": [event("e%d" % number, 500 - number)],
                            "next": "p%d" % (number + 2)})
    feed = build(Feed, {"token": "t"})
    events, cursor = feed.poll(None)
    assert len(events) == 3 and len(transport.requests) == 3
    state = cursor["streams"]["events"]
    assert state["resume"]["page"] == "p4"
    assert state["resume"]["until"] == iso(0)
    assert state["since"] == iso(498 + 120)  # an oldest-first feed may advance mid-query

    transport.add(200, {"items": [event("e3", 400)]})
    events, cursor = feed.poll(roundtrip(cursor))
    assert [e["id"] for e in events] == ["e3"]
    assert transport.query()["page"] == "p4"
    assert "resume" not in cursor["streams"]["events"]


def test_newest_first_feed_only_advances_when_the_query_is_complete(build, transport, clock,
                                                                    roundtrip):
    feed = build(NewestFirstFeed, {"token": "t"})
    feed.max_pages = 1
    transport.add(200, {"items": [event("new", 10)], "next": "older"})
    events, cursor = feed.poll(None)
    state = cursor["streams"]["events"]
    assert [e["id"] for e in events] == ["new"]
    assert state["since"] == iso(86400)  # unchanged: the older pages are still unread
    assert state["resume"] == {"page": "older", "until": iso(0), "newest": iso(10)}

    clock.now = NOW + 60
    transport.add(200, {"items": [event("old", 4000)]})
    events, cursor = feed.poll(roundtrip(cursor))
    assert [e["id"] for e in events] == ["old"]
    # The resumed request repeats the original window, not a new one.
    assert transport.query() == {"since": str(int((NOW - 86400) * 1000)),
                                 "until": str(int(NOW * 1000)), "page": "older"}
    state = cursor["streams"]["events"]
    assert state["since"] == iso(10 + 120) and "resume" not in state


def test_stale_resume_token_restarts_the_window_without_repeats(build, transport, roundtrip):
    feed = build(NewestFirstFeed, {"token": "t"})
    feed.max_pages = 1
    transport.add(200, {"items": [event("new", 10)], "next": "older"})
    _, cursor = feed.poll(None)

    feed.max_pages = 5
    transport.add(410, {"error": "cursor expired"})
    transport.add(200, {"items": [event("new", 10)], "next": "older2"})
    transport.add(200, {"items": [event("old", 4000)]})
    events, cursor = feed.poll(roundtrip(cursor))
    assert [e["id"] for e in events] == ["old"]
    assert "page" not in transport.query(2) and transport.query(3)["page"] == "older2"
    assert feed.errors == []
    assert "resume" not in cursor["streams"]["events"]


def test_failure_before_any_page_raises_and_leaves_no_cursor(build, transport):
    transport.add(401, {"error": "bad token"})
    feed = build(Feed, {"token": "t"})
    with pytest.raises(AuthError):
        feed.poll(None)
    assert len(feed.errors) == 1


def test_failure_part_way_returns_what_was_read(build, transport, sleeps, roundtrip):
    transport.add(200, {"items": [event("a", 300)], "next": "p2"})
    transport.add(429, headers={"Retry-After": "3600"})
    feed = build(Feed, {"token": "t"})
    events, cursor = feed.poll(None)
    assert [e["id"] for e in events] == ["a"]
    assert isinstance(feed.errors[0], RateLimited) and feed.errors[0].retry_after == 3600.0
    state = cursor["streams"]["events"]
    assert state["resume"]["page"] == "p2"

    # The next poll picks up at the page that failed and clears the error list.
    transport.add(200, {"items": [event("b", 200)]})
    events, cursor = feed.poll(roundtrip(cursor))
    assert [e["id"] for e in events] == ["b"] and feed.errors == []
    assert transport.query()["page"] == "p2"


def test_bad_json_and_unexpected_shapes_are_collector_errors(build, transport):
    transport.add(200, raw=b"<html>gateway</html>")
    with pytest.raises(CollectorError):
        build(Feed, {"token": "t"}).poll(None)


def test_events_without_id_or_time_are_delivered_but_do_not_move_the_cursor(build, transport):
    transport.add(200, {"items": [{"note": "no id"}, "not an object", {"id": "x"}]})
    feed = build(Feed, {"token": "t"})
    events, cursor = feed.poll(None)
    assert events == [{"note": "no id"}, {"id": "x"}]
    assert cursor["streams"]["events"]["since"] == iso(86400)


def test_streams_keep_separate_cursors_and_errors_do_not_hide_events(build, transport, roundtrip):
    feed = build(TwoStreams, {"token": "t"})
    transport.add(200, {"items": [event("a1", 50)]})
    transport.add(404, {"error": "no such feed"})
    events, cursor = feed.poll(None)
    assert [e["id"] for e in events] == ["a1"]
    assert transport.path(0) == "/a" and transport.path(1) == "/b"
    assert len(feed.errors) == 1 and feed.errors[0].status == 404
    assert cursor["streams"]["a"]["since"] == iso(50 + 120)
    assert cursor["streams"]["b"]["seen"] == []


def test_rate_limit_on_one_stream_stops_the_poll(build, transport):
    feed = build(TwoStreams, {"token": "t"})
    transport.add(429, headers={"Retry-After": "600"})
    with pytest.raises(RateLimited):
        feed.poll(None)
    assert len(transport.requests) == 1  # stream b was not tried


@pytest.mark.parametrize("cursor", [None, {}, [], "text", 5, {"streams": "x"},
                                    {"streams": {"events": "x"}},
                                    {"streams": {"events": {"since": 5, "seen": "x",
                                                            "resume": {"page": None}}}},
                                    {"streams": {"events": {"since": "garbage",
                                                            "seen": [[1], ["a", "b"], None]}}}])
def test_garbage_cursors_are_treated_as_a_first_poll(build, transport, cursor):
    transport.add(200, {"items": [event("a", 60)]})
    events, new_cursor = build(Feed, {"token": "t"}).poll(cursor)
    assert [e["id"] for e in events] == ["a"]
    assert transport.query()["since"] == str(int((NOW - 86400) * 1000))
    assert new_cursor["version"] == 1


def test_seen_list_is_capped(build, transport):
    feed = build(Feed, {"token": "t"})
    feed.max_seen = 3
    transport.add(200, {"items": [event("e%d" % n, 100 - n) for n in range(10)]})
    events, cursor = feed.poll(None)
    assert len(events) == 10
    assert [ident for _, ident in cursor["streams"]["events"]["seen"]] == ["e7", "e8", "e9"]


def test_base_collector_poll_is_abstract(build):
    class Bare(Collector):
        source_type = "test:bare"

    with pytest.raises(NotImplementedError):
        build(Bare, {}).poll(None)


# -- registry ------------------------------------------------------------------------------


def test_registry_maps_source_types_to_collectors():
    assert collector_source_types() == [
        "1password:events", "atlassian:audit", "crowdstrike:events", "duo:admin", "duo:auth",
        "entra:audit", "entra:signin", "github:audit", "gitlab:audit", "google:alerts",
        "google:workspace", "jamf:audit", "jamf:inventory", "lacework:alerts",
        "lacework:audit", "m365:audit", "okta:system", "openai:audit",
        "sentinelone:activities", "sentinelone:threats", "slack:audit", "snowflake:access",
        "snowflake:login", "snowflake:query", "sophos:alerts", "sophos:events",
        "sublime:audit", "sublime:messages", "tailscale:audit", "tailscale:network",
        "wiz:audit", "wiz:issues",
    ]
    assert get_collector_class("okta:system").__name__ == "OktaSystemLogCollector"
    assert get_collector_class("aws:cloudtrail") is None


@pytest.mark.parametrize("source_type", sorted(COLLECTORS))
def test_every_collector_is_wired_and_labelled_beta(source_type):
    collector = COLLECTORS[source_type]
    assert issubclass(collector, Collector)
    assert collector.source_type == source_type and collector.title
    source = get_source(source_type)
    assert source is not None and "pull" in source.connection
    names = [field.name for field in collector.config_fields]
    assert len(names) == len(set(names))
    assert set(collector.secret_fields()) <= set(names)
    doc = " ".join(sys.modules[collector.__module__].__doc__.split())
    assert "BETA:" in doc
    assert "tested only against a fake transport" in doc
    assert "run against a live" in doc
    assert inspect.getdoc(collector)


def test_every_pull_source_has_a_collector():
    from trailgrep.sources import list_sources
    pulled = sorted(source.id for source in list_sources() if "pull" in source.connection)
    assert pulled == collector_source_types()


# -- default transport ---------------------------------------------------------------------


class FakeHttpResponse(io.BytesIO):
    def __init__(self, status, headers, body):
        io.BytesIO.__init__(self, body)
        self.status = status
        self.headers = headers


class FakeOpener:
    def __init__(self, result):
        self.result = result
        self.seen = None

    def open(self, outgoing, timeout=None):
        self.seen = (outgoing, timeout)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def test_urllib_transport_success(monkeypatch):
    opener = FakeOpener(FakeHttpResponse(200, {"Content-Type": "application/json"}, b'{"a": 1}'))
    monkeypatch.setattr(transport_module, "_OPENER", opener)
    response = transport_module.urllib_transport(
        Request("POST", "https://api.example.com/x", {"Authorization": "Bearer t"}, b"{}",
                timeout=5))
    assert response.status == 200 and response.json() == {"a": 1}
    assert response.header("content-type") == "application/json"
    outgoing, timeout = opener.seen
    assert outgoing.get_method() == "POST" and outgoing.data == b"{}" and timeout == 5
    assert outgoing.get_header("Authorization") == "Bearer t"


def test_urllib_transport_returns_error_statuses_as_responses(monkeypatch):
    error = urllib.error.HTTPError("https://api.example.com/x", 429, "Too Many Requests",
                                   {"Retry-After": "30"}, io.BytesIO(b'{"error": "slow down"}'))
    monkeypatch.setattr(transport_module, "_OPENER", FakeOpener(error))
    response = transport_module.urllib_transport(Request("GET", "https://api.example.com/x"))
    assert response.status == 429 and response.header("retry-after") == "30"
    assert response.json() == {"error": "slow down"}


def test_urllib_transport_wraps_network_failures(monkeypatch):
    monkeypatch.setattr(transport_module, "_OPENER",
                        FakeOpener(urllib.error.URLError("name resolution failed")))
    with pytest.raises(TransportError) as err:
        transport_module.urllib_transport(Request("GET", "https://api.example.com/x?token=abc"))
    assert "name resolution failed" in str(err.value) and "abc" not in str(err.value)


def test_urllib_transport_reads_a_stream_for_a_bounded_time(monkeypatch):
    body = b'{"n": 1}\n{"n": 2}\n'
    monkeypatch.setattr(transport_module, "_OPENER", FakeOpener(FakeHttpResponse(200, {}, body)))
    response = transport_module.urllib_transport(
        Request("GET", "https://stream.example.com/x", stream_seconds=5))
    assert response.body == body


def test_urllib_transport_does_not_follow_redirects():
    handler = transport_module._NoRedirect()
    target = "https://elsewhere.example.net/"
    assert handler.redirect_request(None, None, 302, "Found", {}, target) is None
