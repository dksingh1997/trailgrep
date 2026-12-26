"""Push through the real server: `trailgrep.server.App` behind `Gateway.respond`, which is
everything the HTTP server does short of the socket. The server undoes
`Content-Encoding: gzip` itself and leaves the header on the request, so the receiver
must not try to inflate the body a second time. Fluent Bit, Vector and Splunk forwarders
compress by default or commonly."""

import gzip
import io
import json

import pytest

from trailgrep.connections.receivers import PushRejected, decode_body
from trailgrep.connections.senders import sender_settings
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import App
from trailgrep.server.httpd import Gateway

SECRET_KEY = "test-only-secret-key-0123456789abcdef"
PASSWORD = "walnut-tram-Signal-88"
NOW = 1797768000.0   # 2026-12-20T12:00:00Z


class Clock(object):
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
        return self.now


@pytest.fixture
def server(tmp_path):
    clock = Clock()
    made = App({"data_dir": str(tmp_path / "data"),
                "public_url": "https://trailgrep.example.com", "scheduler": False},
               engine=FakeEngine(), clock=clock, log=lambda line: None,
               route_modules=("core", "auth", "admin", "connections", "collect"),
               service_modules=("trailgrep.connections.service",),
               auth_overrides={"password_iterations": 1000},
               env={"TRAILGREP_SECRET_KEY": SECRET_KEY})
    made.clock = clock
    yield made
    made.stop_background()
    made.stop()


@pytest.fixture
def gateway(server):
    return Gateway(server)


@pytest.fixture
def receiver(gateway):
    """A push connection made by a signed-in admin: `(receiver id, token, index)`."""
    def send(target, body, cookies=None, csrf=None):
        raw = json.dumps(body).encode("utf-8")
        sent = {"content-type": "application/json", "content-length": str(len(raw))}
        if cookies:
            sent["cookie"] = "; ".join("%s=%s" % pair for pair in sorted(cookies.items()))
        if csrf:
            sent["x-csrf-token"] = csrf
        return gateway.respond("POST", target, sent, io.BytesIO(raw), "198.51.100.7")

    signed = send("/v1/auth/setup", {"username": "root@example.com", "password": PASSWORD})
    assert signed.status in (200, 201), signed.json_body()
    cookies = {}
    for name, value in signed.headers:
        if name.lower() == "set-cookie":
            cookie, _, content = value.split(";", 1)[0].partition("=")
            cookies[cookie.strip()] = content
    created = send("/v1/connections", {"source_type": "custom:json", "method": "push",
                                       "name": "App logs"},
                   cookies, signed.json_body().get("csrf_token"))
    assert created.status == 201, created.json_body()
    made = created.json_body()
    return made["receiver"]["id"], made["receiver"]["token"], made["index"]


def push(gateway, target, raw, **headers):
    """A forwarder: no cookies, no CSRF token, only what it was configured with."""
    sent = {name.replace("_", "-"): value for name, value in headers.items()}
    sent["content-length"] = str(len(raw))
    return gateway.respond("POST", target, sent, io.BytesIO(raw), "203.0.113.50")


def stored(server, index):
    server.services["connections"].tick(server.clock.advance(10))
    return sorted(server.engine.events(index), key=lambda event: event["n"])


def test_a_gzipped_json_push_is_accepted_through_the_server(server, gateway, receiver):
    receiver_id, token, index = receiver
    lines = "\n".join(json.dumps({"n": number, "message": "hello %d" % number,
                                  "timestamp": "2026-12-20T11:59:%02dZ" % number})
                      for number in range(5)).encode("utf-8")
    reply = push(gateway, "/v1/collect/http/%s" % receiver_id, gzip.compress(lines),
                 authorization="Bearer %s" % token, content_type="application/x-ndjson",
                 content_encoding="gzip")
    assert reply.status == 200, reply.json_body()
    assert reply.json_body()["accepted"] == 5
    # The same body without compression, and gzip without the header (a `.gz` file
    # posted as it is): all three arrive.
    plain = push(gateway, "/v1/collect/http/%s" % receiver_id,
                 b'{"n": 5, "message": "plain"}\n',
                 authorization="Bearer %s" % token, content_type="application/x-ndjson")
    assert plain.status == 200 and plain.json_body()["accepted"] == 1
    bare = push(gateway, "/v1/collect/http/%s" % receiver_id,
                gzip.compress(b'{"n": 6, "message": "a gz file"}\n'),
                authorization="Bearer %s" % token, content_type="application/x-ndjson")
    assert bare.status == 200 and bare.json_body()["accepted"] == 1
    assert [event["message"] for event in stored(server, index)] == [
        "hello 0", "hello 1", "hello 2", "hello 3", "hello 4", "plain", "a gz file"]


def test_a_gzip_body_of_two_members_stores_both_events_through_the_server(
        server, gateway, receiver):
    """Two gzip members in one request are one gzip stream. With the header the server
    inflates them (`trailgrep.server.httpd`), without it the receiver does (`decode_body`):
    both events arrive either way."""
    receiver_id, token, index = receiver
    members = [gzip.compress(json.dumps({"n": number, "message": "member %d" % number,
                                         "timestamp": "2026-12-20T11:59:%02dZ" % number}
                                        ).encode("utf-8") + b"\n") for number in range(4)]
    marked = push(gateway, "/v1/collect/http/%s" % receiver_id, members[0] + members[1],
                  authorization="Bearer %s" % token, content_type="application/x-ndjson",
                  content_encoding="gzip")
    assert marked.status == 200, marked.json_body()
    assert marked.json_body()["accepted"] == 2 and marked.json_body()["received"] == 2
    bare = push(gateway, "/v1/collect/http/%s" % receiver_id, members[2] + members[3],
                authorization="Bearer %s" % token, content_type="application/x-ndjson")
    assert bare.status == 200 and bare.json_body()["accepted"] == 2, bare.json_body()
    assert [event["message"] for event in stored(server, index)] == [
        "member 0", "member 1", "member 2", "member 3"]


def test_a_gzipped_hec_batch_is_accepted_through_the_server(server, gateway, receiver):
    _receiver_id, token, index = receiver
    batch = "".join(json.dumps({"time": 1797767990 + number,
                                "event": {"n": number, "message": "hec %d" % number}})
                    for number in range(4)).encode("utf-8")
    reply = push(gateway, "/services/collector/event", gzip.compress(batch),
                 authorization="Splunk %s" % token, content_encoding="gzip")
    assert reply.status == 200, reply.json_body()
    assert reply.json_body() == {"text": "Success", "code": 0}
    raw = push(gateway, "/services/collector/raw",
               gzip.compress(b'{"n": 4, "message": "raw line"}\n'),
               authorization="Splunk %s" % token, content_encoding="x-gzip")
    assert raw.status == 200, raw.json_body()
    server.services["connections"].tick(server.clock.advance(10))
    events = server.engine.events(index)
    # The line sent to the raw endpoint is a JSON object and the receiver's source type reads
    # JSON, so it is stored as fields like the four events, not as one string of text.
    assert sorted((event["n"], event["message"]) for event in events) == [
        (0, "hec 0"), (1, "hec 1"), (2, "hec 2"), (3, "hec 3"), (4, "raw line")]


def test_an_encoding_that_is_not_gzip_is_still_refused(gateway, receiver):
    receiver_id, token, _index = receiver
    other = push(gateway, "/v1/collect/http/%s" % receiver_id, b'{"n": 1}\n',
                 authorization="Bearer %s" % token, content_encoding="br")
    assert other.status == 415
    broken = push(gateway, "/v1/collect/http/%s" % receiver_id, b"\x1f\x8b not gzip at all",
                  authorization="Bearer %s" % token, content_encoding="gzip")
    assert broken.status == 400


def test_decode_body_goes_by_the_bytes_not_by_the_header():
    data = b'{"n": 1}\n'
    packed = gzip.compress(data)
    assert decode_body(packed, "gzip") == data            # the bytes as they were sent
    assert decode_body(data, "gzip") == data              # the server inflated them already
    assert decode_body(data, "x-gzip") == data
    assert decode_body(packed, None) == data              # gzip without the header
    assert decode_body(data, None) == data and decode_body(data, "identity") == data
    # gzip inside gzip: the server undoes the outer one, the receiver the inner one,
    # and a body that was inflated once is not inflated again because of the header.
    assert decode_body(gzip.compress(packed), "gzip") == packed
    assert decode_body(packed + gzip.compress(b'{"n": 2}\n'), "gzip") == data + b'{"n": 2}\n'
    with pytest.raises(PushRejected) as cut:
        decode_body(packed[:-6], "gzip")
    assert cut.value.status == 400
    with pytest.raises(PushRejected) as other:
        decode_body(data, "br")
    assert other.value.status == 415
    with pytest.raises(PushRejected) as large:
        decode_body(gzip.compress(b"x" * 5000), "gzip", limit=1000)
    assert large.value.status == 413


def test_the_sender_snippets_turn_compression_on():
    senders = sender_settings("https://trailgrep.example.com", "col_1", None)["senders"]
    assert "Compress         gzip" in senders["fluent_bit"]["text"]
    assert 'compression = "gzip"' in senders["vector"]["text"]


def test_a_paused_connection_answers_503_with_retry_after_through_the_server(
        server, gateway, receiver):
    """What a forwarder sees while the monthly budget holds a connection: 503 and the
    seconds to wait, on the JSON push and on Splunk HEC, gzipped or not."""
    from trailgrep.auth import Principal
    receiver_id, token, _index = receiver
    service = server.services["connections"]
    owner = service.store.list("connections", {}, limit=1).items[0]
    service.pause(owner.id, Principal.system())           # as the budget does

    def wait(reply):
        return [value for name, value in reply.headers if name.lower() == "retry-after"]

    for raw, extra in ((b'{"n": 1}\n', {}),
                       (gzip.compress(b'{"n": 1}\n'), {"content_encoding": "gzip"})):
        reply = push(gateway, "/v1/collect/http/%s" % receiver_id, raw,
                     authorization="Bearer %s" % token, content_type="application/x-ndjson",
                     **extra)
        assert reply.status == 503 and reply.json_body()["error"]["code"] == "paused"
        assert wait(reply) == ["5"]
    for target, raw in (("/services/collector/event", b'{"event": {"n": 1}}'),
                        ("/services/collector/raw", b"one line\n")):
        reply = push(gateway, target, raw, authorization="Splunk %s" % token)
        assert reply.status == 503 and reply.json_body() == {"text": "Server is busy",
                                                             "code": 9}
        assert wait(reply) == ["5"]
    service.resume(owner.id, Principal.system())
    reply = push(gateway, "/v1/collect/http/%s" % receiver_id, b'{"n": 1}\n',
                 authorization="Bearer %s" % token, content_type="application/x-ndjson")
    assert reply.status == 200 and wait(reply) == []

