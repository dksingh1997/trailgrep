"""What crosses between a search node and the process that plans: the wire format and
the signatures."""

import hashlib
import hmac
import json
import zlib

import pytest

from trailgrep.cluster import signing, wire

KEY = b"a-key-for-these-tests-only"


@pytest.mark.parametrize("value", [
    None, True, False, 0, -7, 2 ** 70, 1.5, -0.0, "", "text", "\u0001t looks like a mark",
    [], [1, [2, [3]]], (), (1, "two", 3.0, None), b"", b"\x00\x01\xff" * 40,
    {}, {"a": 1, "b": [1, 2]}, {1: "one", 2.5: "float", None: "none"},
    {("a", 1): {"nested": (b"bytes", {"k": "v"})}}, {"\u0001t": 1},
    set(), {1, 2, 3}, {"a", ("b", 1)},
    [(int, float, str, bool, type(None))], {"types": (int, str)},
    {"body": {"query": {"bool": {"must": [{"term": {"_type": "x"}}]}}, "size": 10,
              "sort": [{"_time": "desc"}], "search_after": [1797760800000, 5]}},
])
def test_a_value_comes_back_as_it_was(value):
    packed = wire.pack(value)
    json.dumps(packed)      # what is sent is plain JSON
    back = wire.unpack(packed)
    assert back == value and type(back) is type(value)
    assert wire.loads(wire.dumps(packed)) == packed


def test_floats_and_integers_stay_what_they_were():
    back = wire.unpack(wire.pack([1, 1.0, True, -0.0]))
    assert [type(item) for item in back] == [int, float, bool, float]
    assert str(back[3]) == "-0.0"


def test_what_cannot_be_sent_is_refused():
    with pytest.raises(wire.WireError):
        wire.pack(object())
    with pytest.raises(wire.WireError):
        wire.pack([complex])
    with pytest.raises(wire.WireError):
        wire.unpack({"\u0001y": "os.system"})


def test_a_long_message_is_compressed():
    value = wire.pack({"rows": [{"eventName": "GetObject", "n": number}
                                for number in range(500)]})
    data = wire.dumps(value)
    assert data[:1] == b"Z" and len(data) < len(json.dumps(value)) // 4
    assert wire.loads(data) == value
    assert wire.dumps([1])[:1] == b"J"


@pytest.mark.parametrize("data", [b"", b"X{}", b"J{not json", b"Znot zlib", b"J\xff\xfe",
                                  b"Z" + zlib.compress(b"{not json")])
def test_bytes_that_are_not_a_message(data):
    with pytest.raises(wire.WireError):
        wire.loads(data)


def test_a_message_that_unpacks_to_too_much_is_refused(monkeypatch):
    monkeypatch.setattr(wire, "MAX_BYTES", 1000)
    data = b"Z" + zlib.compress(b'"' + b"a" * 5000 + b'"')
    with pytest.raises(wire.WireError):
        wire.loads(data)


def test_the_answers_of_a_scan_come_back_as_they_were():
    results = [
        (0, None, None),
        (3, None, ([1, 2], [(1797760800000, 4), (1797760800001, 9)])),
        (2, ([(1797760800000000000, 5, (("GetObject",), (None,))),
              (1797760800000000001, 6, (("x", 1), (2.5, True)), (str, int, float, bool),
               ("2.5",))],
             b"\x00\x01\x02", [(17, 0), (18, 40)]), ([], [])),
    ]
    back = wire.unpack_scanned(wire.loads(wire.dumps(wire.pack_scanned(results))))
    assert back == results
    assert back[2][1][0][1][3] == (str, int, float, bool)
    assert type(back[2][1][1]) is bytes


def test_weighed_answers_of_a_scan_come_back_as_they_were():
    """A chunk whose documents were weighed has the weights as a fourth part; one that
    was not has three parts, as a node that runs older code sends them."""
    keys = [(None, None, (("GetObject",),)), (None, None, (("PutObject",),))]
    results = [
        (5, (keys, b"\x00\x00\x00\x00\x01\x00\x00\x00", [(17, 0)],
             b"\x03\x00\x00\x00\x02\x00\x00\x00"), None),
        (2, (keys, b"\x00\x00\x00\x00\x01\x00\x00\x00", [(17, 0)]), None),
    ]
    packed = wire.pack_scanned(results)
    assert len(packed[0][1]) == 4 and len(packed[1][1]) == 3
    back = wire.unpack_scanned(wire.loads(wire.dumps(packed)))
    assert back == results
    assert type(back[0][1][3]) is bytes
    with pytest.raises(wire.WireError):
        wire.unpack_scanned([[5, [[], "AAAA", [], "not base64 at all!"], None]])


def test_a_request_is_signed_for_what_it_is():
    headers = signing.sign(KEY, "POST", "/v1/scan", b"body", moment=1000)
    stamp, signature = headers[signing.TIME_HEADER], headers[signing.SIGNATURE_HEADER]
    assert stamp == "1000"
    good = dict(key=KEY, method="POST", path="/v1/scan", body=b"body", stamp=stamp,
                signature=signature, now=1000)
    assert signing.verify(**good)
    assert signing.verify(**dict(good, method="post"))
    for change in ({"key": b"another-key-for-the-tests"}, {"method": "GET"},
                   {"path": "/v1/page"}, {"body": b"bodY"}, {"stamp": "1001"},
                   {"signature": signature[:-1] + "0" if signature[-1] != "0" else "1"},
                   {"signature": None}, {"signature": "ø"}, {"stamp": None}, {"stamp": "soon"},
                   {"now": 1000 + signing.WINDOW_SECONDS + 1},
                   {"now": 1000 - signing.WINDOW_SECONDS - 1}):
        assert not signing.verify(**dict(good, **change)), change
    assert signing.verify(**dict(good, now=1000 + signing.WINDOW_SECONDS))


def test_signature_time_is_bounded_even_when_the_signature_itself_is_correct():
    stamp = 10**16
    headers = signing.sign(KEY, "POST", "/v1/scan", b"body", moment=stamp)
    assert not signing.verify(KEY, "POST", "/v1/scan", b"body", headers[signing.TIME_HEADER],
                              headers[signing.SIGNATURE_HEADER], now=stamp)


def test_an_answer_is_signed_for_its_request():
    signature = signing.sign_reply(KEY, "request-signature", 200, b"answer")
    assert signing.verify_reply(KEY, "request-signature", 200, b"answer", signature)
    assert not signing.verify_reply(KEY, "another-request", 200, b"answer", signature)
    assert not signing.verify_reply(KEY, "request-signature", 500, b"answer", signature)
    assert not signing.verify_reply(KEY, "request-signature", 200, b"other", signature)
    assert not signing.verify_reply(b"another-key-for-the-tests", "request-signature", 200,
                                    b"answer", signature)
    assert not signing.verify_reply(KEY, "request-signature", 200, b"answer", None)
    assert not signing.verify_reply(KEY, "request-signature", 200, b"answer", "ø")


def test_the_key_of_the_environment():
    assert signing.cluster_key({}) is None
    assert signing.cluster_key({signing.KEY_VARIABLE: "  "}) is None
    assert signing.cluster_key({signing.KEY_VARIABLE: " 0123456789abcdef "}) == \
        b"0123456789abcdef"
    with pytest.raises(ValueError):
        signing.cluster_key({signing.KEY_VARIABLE: "too-short"})


@pytest.mark.parametrize("digest", ["", "ab", "0" * 63, "0" * 65, "A" * 64, "g" * 64,
                                    "0" * 63 + " "])
def test_only_a_sha256_in_lowercase_hex_is_authenticated_as_a_digest(digest):
    """The signature covers whatever text the caller says the digest of the body is.
    A node compares that text with the digest it computes, so a text of another form
    must not be authenticated at all, however well it is signed."""
    def signed(value):
        text = "\n".join(("v1", "POST", "/v1/scan", "1000", value))
        return hmac.new(KEY, text.encode("utf-8"), hashlib.sha256).hexdigest()

    good = hashlib.sha256(b"body").hexdigest()
    assert signing.verify_digest(KEY, "POST", "/v1/scan", good, "1000", signed(good), now=1000)
    assert not signing.verify_digest(KEY, "POST", "/v1/scan", digest, "1000", signed(digest),
                                     now=1000)
