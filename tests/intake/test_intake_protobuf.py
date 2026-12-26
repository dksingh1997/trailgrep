"""The hand-written protobuf wire reader: what it reads, and what it refuses."""

import random

import pytest

from trailgrep.intake import protobuf as pb


def read(data):
    return list(pb.fields(data))


def test_varints_round_trip_at_the_edges():
    for value in (0, 1, 127, 128, 300, 2 ** 32 - 1, 2 ** 63 - 1, 2 ** 64 - 1):
        raw = pb.varint(value)
        assert pb.read_varint(raw, 0, len(raw)) == (value, len(raw))
    assert pb.varint(1) == b"\x01" and pb.varint(300) == b"\xac\x02"
    # A negative number is ten bytes: its 64-bit two's complement.
    minus_one = pb.varint(-1)
    assert minus_one == b"\xff" * 9 + b"\x01"
    value, _ = pb.read_varint(minus_one, 0, len(minus_one))
    assert pb.int64(value) == -1 and pb.int32(value) == -1
    assert pb.int64(2 ** 63) == -2 ** 63 and pb.int32(2 ** 31) == -2 ** 31


@pytest.mark.parametrize("raw, why", [
    (b"", "cut off"),
    (b"\x80", "cut off"),
    (b"\xff\xff\xff", "cut off"),
    (b"\x80" * 10 + b"\x01", "longer than ten bytes"),
    (b"\xff" * 9 + b"\x7f", "64 bits"),
])
def test_a_bad_varint_is_refused_with_the_reason(raw, why):
    with pytest.raises(pb.ProtobufError) as caught:
        pb.read_varint(raw, 0, len(raw))
    assert why in str(caught.value)


def test_each_wire_type_is_read():
    data = (pb.field_varint(1, 150) + pb.field_fixed64(2, 7) + pb.field_text(3, "h\u00e9")
            + pb.field_fixed32(4, 9) + pb.field_double(5, 1.5))
    found = read(data)
    assert [(number, wire) for number, wire, _ in found] == [
        (1, pb.VARINT), (2, pb.I64), (3, pb.LEN), (4, pb.I32), (5, pb.I64)]
    assert found[0][2] == 150 and found[1][2] == 7 and found[3][2] == 9
    assert pb.text(data, found[2][2], "the text") == "h\u00e9"
    assert pb.double(found[4][2]) == 1.5
    # The canonical example of the protobuf documentation: field 1, varint 150.
    assert pb.field_varint(1, 150) == b"\x08\x96\x01"
    assert pb.field_text(2, "testing") == b"\x12\x07testing"


def test_a_length_past_the_end_is_refused_and_nothing_is_allocated():
    data = pb.tag(1, pb.LEN) + pb.varint(2 ** 40) + b"abc"
    with pytest.raises(pb.ProtobufError) as caught:
        read(data)
    assert "only 3 are left" in str(caught.value)
    # The same inside a sub-message: the span of the outer field is the limit.
    outer = pb.field_bytes(1, pb.tag(2, pb.LEN) + pb.varint(50) + b"x")
    (number, wire, span), = read(outer)
    with pytest.raises(pb.ProtobufError):
        list(pb.fields(outer, span[0], span[1]))


@pytest.mark.parametrize("data, why", [
    (pb.tag(1, pb.I64) + b"\x00" * 7, "64-bit field 1"),
    (pb.tag(2, pb.I32) + b"\x00" * 3, "32-bit field 2"),
    (pb.tag(3, pb.START_GROUP), "group"),
    (pb.tag(3, pb.END_GROUP), "group"),
    (pb.tag(4, 6), "unknown wire type 6"),
    (pb.tag(4, 7), "unknown wire type 7"),
    (b"\x00", "field number 0"),
    (pb.tag(1, pb.VARINT), "cut off"),
])
def test_malformed_fields_are_refused(data, why):
    with pytest.raises(pb.ProtobufError) as caught:
        read(data)
    assert why in str(caught.value)


def test_a_string_that_is_not_utf8_is_refused():
    data = pb.field_bytes(1, b"\xff\xfe\xfd")
    (_, _, span), = read(data)
    with pytest.raises(pb.ProtobufError) as caught:
        pb.text(data, span, "the key")
    assert "the key" in str(caught.value) and "UTF-8" in str(caught.value)


def test_random_bytes_only_ever_raise_protobuf_errors():
    rng = random.Random(20261224)
    refused = 0
    for _ in range(5000):
        data = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 48)))
        try:
            for number, wire, value in pb.fields(data):
                if wire == pb.LEN:
                    assert 0 <= value[0] <= value[1] <= len(data)
        except pb.ProtobufError:
            refused += 1
    assert refused > 1000
