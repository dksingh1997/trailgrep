"""A gzip request body: every member of it is inflated, one that was cut off on the way
is refused before any handler runs, the size limit counts the inflated bytes, and the
push receivers behind the server get plain bytes that they do not inflate again."""

import gzip
import io
import json
import zlib

import pytest
from server_testlib import Client, header, make_app

from trailgrep.api import ApiError
from trailgrep.connections import push, receivers
from trailgrep.engine.fake import FakeEngine
from trailgrep.server import httpd

LIMIT = 100000


def events(first, count):
    """`count` events as lines of JSON, numbered from `first`."""
    return b"".join(json.dumps({
        "n": number, "message": "hello %d" % number,
        "timestamp": "2026-12-24T09:%02d:00Z" % (number % 60)}).encode("utf-8") + b"\n"
        for number in range(first, first + count))


def read(raw, limit=LIMIT, **more):
    headers = {"content-length": str(len(raw)), "content-encoding": "gzip"}
    headers.update(more)
    return httpd.read_body(io.BytesIO(raw), headers, limit)


def refusal(raw, limit=LIMIT):
    with pytest.raises(ApiError) as caught:
        read(raw, limit)
    return caught.value


# --------------------------------------------------------------------------- members


def test_every_member_of_a_gzip_body_is_inflated():
    one, two, three = events(0, 3), events(3, 40), events(43, 2)
    raw = gzip.compress(one, 1) + gzip.compress(two, 9) + gzip.compress(b"") \
        + gzip.compress(three, 0)
    assert read(raw) == one + two + three == gzip.decompress(raw)
    assert read(gzip.compress(one)) == one                      # one member, as before
    assert read(raw, **{"content-encoding": "x-gzip"}) == one + two + three
    # The same body sent in chunks.
    chunked = b"".join(b"%x\r\n%s\r\n" % (len(part), part)
                       for part in (raw[:7], raw[7:90], raw[90:])) + b"0\r\n\r\n"
    assert httpd.read_body(io.BytesIO(chunked), {
        "transfer-encoding": "chunked", "content-encoding": "gzip"}, LIMIT) == \
        one + two + three


def test_a_member_may_end_anywhere_in_what_zlib_is_handed():
    """The body is fed in slices, so the end of a member, its trailer and the header of
    the next one fall on a slice border at one size or another."""
    tail = b"b" * 50
    for size in range(httpd._INFLATE_SLICE - 60, httpd._INFLATE_SLICE + 30):
        head = b"a" * size
        raw = gzip.compress(head, 0) + gzip.compress(tail, 0)   # stored: as long as given
        assert read(raw) == head + tail, size
    many = [bytes([65 + number % 26]) * (number * 37 % 900) for number in range(300)]
    assert read(b"".join(gzip.compress(part, 6) for part in many), 200000) == b"".join(many)


def test_an_empty_body_under_the_gzip_header_is_an_empty_body():
    assert read(b"") == b""
    assert httpd.read_body(io.BytesIO(b""), {"content-encoding": "gzip"}, LIMIT) == b""


# --------------------------------------------------------------------------- cut off


def test_a_gzip_body_that_was_cut_off_is_refused_wherever_it_ends():
    raw = gzip.compress(events(0, 3))
    for kept in range(1, len(raw)):
        refused = refusal(raw[:kept])
        assert refused.status == 400 and refused.code == "invalid_request", kept
        assert "cut off" in refused.message, kept
    assert refused.to_dict() == {"error": {
        "code": "invalid_request",
        "message": "The gzip request body ends before its data does, so it was cut off on "
                   "the way. Send the request again."}}


def test_a_body_cut_off_in_a_later_member_is_refused_too():
    first, second = gzip.compress(events(0, 3)), gzip.compress(events(3, 3))
    for kept in (1, 2, 10, len(second) // 2, len(second) - 8, len(second) - 1):
        refused = refusal(first + second[:kept])
        assert refused.status == 400 and "cut off" in refused.message, kept
    # A large body that lost its last bytes: nothing of it is returned.
    large = gzip.compress(events(0, 900), 0)
    assert len(large) > 3 * httpd._INFLATE_SLICE
    assert refusal(large[:-1]).status == 400 and read(large) == events(0, 900)


def test_what_follows_a_member_must_be_another_member():
    raw = gzip.compress(events(0, 3))
    for extra in (b"trailing words", b"\x00\x00\x00\x00", b'{"n": 9}\n'):
        refused = refusal(raw + extra)
        assert refused.status == 400, extra
        assert refused.message == "The gzip request body does not decompress."
    damaged = bytearray(raw)
    damaged[-6] ^= 0xFF                                         # the checksum of the data
    assert refusal(bytes(damaged)).message == "The gzip request body does not decompress."
    assert refusal(b"not gzip").status == 400


# ------------------------------------------------------------------------- the limit


def test_the_limit_counts_the_inflated_bytes_of_all_members():
    part = b"x" * 600
    raw = gzip.compress(part) + gzip.compress(part)
    assert read(raw, 1200) == part + part
    over = refusal(raw, 1199)
    assert over.status == 413 and over.code == "body_too_large"
    assert over.details["limit_bytes"] == 1199
    # A body that only becomes too large in its fiftieth member.
    bomb = gzip.compress(b"0" * 100000) * 50
    assert len(bomb) < 20000
    assert refusal(bomb, 1000000).status == 413
    assert len(read(bomb, 5000000)) == 5000000
    # Members that add nothing do not count against a limit that is already reached.
    assert read(gzip.compress(part) + gzip.compress(b"") * 3, 600) == part
    assert refusal(gzip.compress(part) + gzip.compress(b"y"), 600).status == 413


class Watched(object):
    """`zlib` as the server uses it, noting how much each call was handed."""

    MAX_WBITS = zlib.MAX_WBITS
    error = zlib.error

    def __init__(self):
        self.handed = []
        self.made = 0

    def decompressobj(self, wbits):
        watched, real = self, zlib.decompressobj(wbits)
        watched.made += 1

        class Inflater(object):
            eof = property(lambda self: real.eof)
            unused_data = property(lambda self: real.unused_data)

            def decompress(self, data, max_length=0):
                watched.handed.append(len(data))
                return real.decompress(data, max_length)
        return Inflater()


def test_a_body_of_very_many_members_is_handed_to_zlib_in_slices(monkeypatch):
    """zlib copies what follows a member each time a member ends. Handed the whole body,
    twenty thousand members would mean twenty thousand copies of it; this is read
    before the caller is known, so it must cost no more than the size of the body."""
    watched = Watched()
    monkeypatch.setattr(httpd, "zlib", watched)
    members = 20000
    raw = gzip.compress(b"") * members + gzip.compress(events(0, 2))
    assert len(raw) > 400000
    assert read(raw, len(raw)) == events(0, 2)
    assert watched.made == members + 1
    assert max(watched.handed) <= httpd._INFLATE_SLICE
    # At most a slice for each member, whatever the size of the body: far from the
    # members times half the body that handing over all of it would come to.
    slices = len(raw) // httpd._INFLATE_SLICE + 1
    assert sum(watched.handed) <= (members + slices) * httpd._INFLATE_SLICE
    assert sum(watched.handed) * 40 < members * len(raw) // 2


# ----------------------------------------------------------------- the two layers agree


CASES = {
    "one member": gzip.compress(events(0, 3)),
    "three members": gzip.compress(events(0, 3)) + gzip.compress(b"")
    + gzip.compress(events(3, 3)),
    "cut off": gzip.compress(events(0, 3))[:-5],
    "cut off in the second member": gzip.compress(events(0, 3))
    + gzip.compress(events(3, 3))[:12],
    "words after a member": gzip.compress(events(0, 3)) + b"and more",
    "too large": gzip.compress(b"0" * 5000),
    "too large in the second member": gzip.compress(b"0" * 1500) + gzip.compress(b"1" * 1500),
}


def outcome(call, *args):
    try:
        return call(*args)
    except (ApiError, receivers.PushRejected) as err:
        return err.status


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_server_and_the_receivers_judge_a_gzip_body_alike(name):
    """A receiver called without the HTTP server (in process) inflates the body itself.
    Both must accept the same bodies, give the same bytes and refuse with the same
    status."""
    raw = CASES[name]
    here = outcome(read, raw, 2000)
    there = outcome(receivers.decode_body, raw, "gzip", 2000)
    assert here == there, name
    assert (here in (400, 413)) == (name not in ("one member", "three members"))


# ------------------------------------------------------- through the server, to a store


@pytest.fixture
def server(tmp_path, logs, clock):
    made = make_app(tmp_path, logs, clock,
                    config={"public_url": "https://trailgrep.example.com", "scheduler": False},
                    engine=FakeEngine(),
                    route_modules=("core", "auth", "admin", "connections", "collect"),
                    service_modules=("trailgrep.connections.service",))
    yield made
    made.stop_background()
    made.stop()


@pytest.fixture
def receiver(server):
    """A push connection made by a signed-in admin: `(target, token, index)`."""
    admin = Client(server)
    assert admin.setup().status == 201
    created = admin.post("/v1/connections", {"source_type": "custom:json", "method": "push",
                                             "name": "App logs"})
    assert created.status == 201, created.json_body()
    made = created.json_body()
    return ("/v1/collect/http/%s" % made["receiver"]["id"], made["receiver"]["token"],
            made["index"])


@pytest.fixture
def handed(monkeypatch):
    """Every body the push receiver was asked to decode, as it got it."""
    seen = []
    real = push.decode_body

    def watching(body, *args, **kwargs):
        seen.append(bytes(body))
        return real(body, *args, **kwargs)
    monkeypatch.setattr(push, "decode_body", watching)
    return seen


def send(server, target, raw, token, **more):
    """A forwarder: no cookies, only the token it was configured with."""
    sent = {"authorization": "Bearer %s" % token, "content-type": "application/x-ndjson",
            "content-encoding": "gzip", "content-length": str(len(raw))}
    sent.update(more)
    return httpd.Gateway(server).respond("POST", target, sent, io.BytesIO(raw),
                                         "203.0.113.50")


def stored(server, clock, index):
    clock.advance(10)
    server.services["connections"].tick(clock.now)
    return sorted(event["n"] for event in server.engine.events(index))


def test_every_event_of_a_body_of_several_members_is_stored(server, clock, receiver, handed):
    target, token, index = receiver
    raw = gzip.compress(events(0, 4)) + gzip.compress(events(4, 3)) + gzip.compress(events(7, 1))
    reply = send(server, target, raw, token)
    assert reply.status == 200, reply.json_body()
    assert reply.json_body()["accepted"] == 8 and reply.json_body()["rejected"] == 0
    assert stored(server, clock, index) == list(range(8))
    # The receiver got the plain lines, once, and had nothing left to inflate.
    assert handed == [events(0, 8)]


def test_a_cut_off_body_is_answered_400_and_nothing_of_it_is_stored(server, clock, receiver,
                                                                   handed):
    target, token, index = receiver
    whole = gzip.compress(events(0, 6), 0)
    for raw in (whole[:-1], whole[:len(whole) // 2],
                gzip.compress(events(0, 3)) + gzip.compress(events(3, 3))[:-8]):
        reply = send(server, target, raw, token)
        assert reply.status == 400 and reply.content_type == "application/json"
        assert reply.json_body() == {"error": {
            "code": "invalid_request",
            "message": "The gzip request body ends before its data does, so it was cut off "
                       "on the way. Send the request again."}}
        assert header(reply, "connection") == "close"
    assert handed == []                              # no handler ran
    assert stored(server, clock, index) == []
    # The same request with all of its bytes is taken.
    assert send(server, target, whole, token).json_body()["accepted"] == 6
    assert stored(server, clock, index) == list(range(6))


def test_a_gz_file_sent_under_the_gzip_header_is_inflated_once_by_each_layer(
        server, clock, receiver, handed):
    """Compressed twice: a `.gz` file that the forwarder compressed again for the
    transfer. The server undoes the transfer's gzip and the receiver the file's."""
    target, token, index = receiver
    inner = gzip.compress(events(0, 2)) + gzip.compress(events(2, 2))
    reply = send(server, target, gzip.compress(inner), token)
    assert reply.status == 200 and reply.json_body()["accepted"] == 4
    assert handed == [inner]
    assert stored(server, clock, index) == [0, 1, 2, 3]
    # A file cut off before it was compressed for the transfer: the receiver refuses it.
    reply = send(server, target, gzip.compress(inner[:-3]), token)
    assert reply.status == 400 and "cut off" in reply.json_body()["error"]["message"]
    assert stored(server, clock, index) == [0, 1, 2, 3]


def test_a_cut_off_body_is_refused_on_any_route(server):
    body = gzip.compress(json.dumps({"username": "root@example.com",
                                     "password": "x" * 40}).encode("utf-8"))
    reply = httpd.Gateway(server).respond(
        "POST", "/v1/auth/login", {"content-type": "application/json",
                                   "content-encoding": "gzip",
                                   "content-length": str(len(body) - 4)},
        io.BytesIO(body[:-4]), "198.51.100.9")
    assert reply.status == 400 and reply.json_body()["error"]["code"] == "invalid_request"
    assert "cut off" in reply.json_body()["error"]["message"]
