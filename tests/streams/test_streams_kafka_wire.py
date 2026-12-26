"""Kafka wire primitives, record batches and SASL messages, against known bytes."""

import base64
import pickle
import ssl
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
from fakes_kafka import crc32c_bitwise, encode_batch, i32, i64, uvarint, varint

from trailgrep.aws.sigv4 import Credentials, presign_url
from trailgrep.streams.kafka_conn import tls_context
from trailgrep.streams.kafka_records import (
    CorruptBatchError,
    UnsupportedCodecError,
    decode_record_set,
)
from trailgrep.streams.kafka_sasl import (
    KafkaSecurity,
    SaslError,
    ScramClient,
    msk_iam_token,
    oauthbearer_message,
    plain_message,
)
from trailgrep.streams.kafka_wire import KafkaProtocolError, Reader, Writer, crc32c

# -- CRC-32C -------------------------------------------------------------------------------


def test_crc32c_known_values():
    assert crc32c(b"123456789") == 0xE3069283          # the standard check value
    # RFC 3720 (iSCSI), appendix B.4.
    assert crc32c(b"\x00" * 32) == 0x8A9136AA
    assert crc32c(b"\xff" * 32) == 0x62A8AB43
    assert crc32c(bytes(range(32))) == 0x46DD794E
    assert crc32c(bytes(range(31, -1, -1))) == 0x113FDB5C
    assert crc32c(b"") == 0


def test_crc32c_table_matches_a_bit_by_bit_computation_and_can_continue():
    data = bytes((n * 37 + 11) % 256 for n in range(5000))
    assert crc32c(data) == crc32c_bitwise(data)
    assert crc32c(data[2000:], crc32c(data[:2000])) == crc32c(data)
    assert crc32c(memoryview(data)[10:20]) == crc32c_bitwise(data[10:20])


# -- primitives ----------------------------------------------------------------------------


def test_writer_bytes_are_big_endian_and_length_prefixed():
    body = (Writer().int8(-1).int16(258).int32(-2).int64(1 << 40).string("caf\u00e9")
            .string(None).bytes_(b"\x01\x02").bytes_(None)
            .array(["a", "b"], lambda w, item: w.string(item)).array(None, None).build())
    assert body == (b"\xff" b"\x01\x02" b"\xff\xff\xff\xfe" b"\x00\x00\x01\x00\x00\x00\x00\x00"
                    b"\x00\x05caf\xc3\xa9" b"\xff\xff" b"\x00\x00\x00\x02\x01\x02"
                    b"\xff\xff\xff\xff" b"\x00\x00\x00\x02\x00\x01a\x00\x01b" b"\xff\xff\xff\xff")
    reader = Reader(body)
    assert (reader.int8(), reader.int16(), reader.int32(), reader.int64()) == (-1, 258, -2, 1 << 40)
    assert (reader.string(), reader.string()) == ("caf\u00e9", None)
    assert (reader.bytes_(), reader.bytes_()) == (b"\x01\x02", None)
    assert reader.array(lambda r: r.string()) == ["a", "b"]
    assert reader.array(lambda r: r.string()) == [] and reader.remaining() == 0


@pytest.mark.parametrize("value, encoded", [
    (0, b"\x00"), (-1, b"\x01"), (1, b"\x02"), (-2, b"\x03"), (63, b"\x7e"), (-64, b"\x7f"),
    (64, b"\x80\x01"), (150, b"\xac\x02"), (-150, b"\xab\x02"),
    (2147483647, b"\xfe\xff\xff\xff\x0f"), (-2147483648, b"\xff\xff\xff\xff\x0f"),
    (1798113600000, None), (-(1 << 62), None),
])
def test_zigzag_varints(value, encoded):
    if encoded is not None:
        assert varint(value) == encoded  # the test encoder agrees with the known bytes
    reader = Reader(varint(value) + b"\x00")
    assert reader.varint() == value and reader.remaining() == 1
    assert Reader(uvarint(300)).uvarint() == 300


def test_reader_refuses_truncated_and_absurd_input():
    with pytest.raises(KafkaProtocolError, match="cut short"):
        Reader(b"\x00\x00\x00").int32()
    with pytest.raises(KafkaProtocolError, match="cut short"):
        Reader(b"\x00\x09abc").string()
    with pytest.raises(KafkaProtocolError, match="announces"):
        Reader(i32(1000000) + b"\x00").array(lambda r: r.int8())
    with pytest.raises(KafkaProtocolError, match="longer than 10 bytes"):
        Reader(b"\xff" * 11).uvarint()
    with pytest.raises(KafkaProtocolError):
        Reader(b"\x80").uvarint()


# -- record batches ------------------------------------------------------------------------


def test_uncompressed_batch_round_trip_with_keys_headers_and_tombstones():
    data = encode_batch(100, [b'{"n": 0}', None, b"third"], keys={0: b"k0", 2: b"k2"},
                        headers=[("trace", b"abc"), ("empty", None)])
    batches, leftover = decode_record_set(data)
    assert leftover == 0 and len(batches) == 1
    batch = batches[0]
    assert (batch.base_offset, batch.last_offset, batch.codec) == (100, 102, "none")
    assert not batch.is_control and not batch.is_transactional
    assert [(r.offset, r.key, r.value) for r in batch.records] == [
        (100, b"k0", b'{"n": 0}'), (101, None, None), (102, b"k2", b"third")]
    assert [r.timestamp for r in batch.records] == [1798113600000, 1798113600010, 1798113600020]
    assert batch.records[0].headers == [("trace", b"abc"), ("empty", None)]


def test_gzip_batch_and_log_append_time():
    values = [b'{"n": %d}' % n for n in range(50)]
    data = encode_batch(7, values, codec=1, log_append_time=True)
    assert len(data) < sum(len(v) for v in values)  # really compressed
    (batch,), _ = decode_record_set(data)
    assert batch.codec == "gzip" and [r.value for r in batch.records] == values
    assert [r.offset for r in batch.records] == list(range(7, 57))
    assert {r.timestamp for r in batch.records} == {1798113600000 + 495}  # the batch's max


def test_several_batches_and_a_tail_cut_by_the_fetch_limit():
    first, second, third = (encode_batch(0, [b"a", b"b"]), encode_batch(2, [b"c"], codec=1),
                            encode_batch(3, [b"d", b"e", b"f"]))
    batches, leftover = decode_record_set(first + second + third)
    assert [b.base_offset for b in batches] == [0, 2, 3] and leftover == 0
    for cut in (1, 5, 11, 12, 30, len(third) - 1):
        batches, leftover = decode_record_set(first + second + third[:cut])
        assert [b.last_offset for b in batches] == [1, 2] and leftover == cut
    assert decode_record_set(b"") == ([], 0)


def test_compacted_and_control_batches_keep_their_offsets():
    sparse = encode_batch(10, [b"a", b"b"], offset_step=5)  # offsets 10 and 15 survive
    marker = encode_batch(16, [b"\x00\x00\x00\x00"], control=True, transactional=True)
    (first, second), _ = decode_record_set(sparse + marker)
    assert [r.offset for r in first.records] == [10, 15] and first.last_offset == 15
    assert second.is_control and second.records == [] and second.last_offset == 16


def test_crc_mismatch_is_detected():
    data = bytearray(encode_batch(0, [b'{"user": "alice"}']))
    data[-3] ^= 0x01  # one flipped bit in the record value
    with pytest.raises(CorruptBatchError, match="offset 0 failed its CRC-32C check"):
        decode_record_set(bytes(data))
    (batch,), _ = decode_record_set(bytes(data), verify_crc=False)
    assert batch.records[0].value != b'{"user": "alice"}'
    header = bytearray(encode_batch(5, [b"x"]))
    header[22] ^= 0x10  # attributes are covered by the CRC too
    with pytest.raises(CorruptBatchError, match="offset 5"):
        decode_record_set(bytes(header))


@pytest.mark.parametrize("codec, name", [(2, "snappy"), (3, "lz4"), (4, "zstd")])
def test_unsupported_codecs_raise_a_clear_error(codec, name):
    data = encode_batch(0, [b"a"], codec=codec, compressor=lambda raw: b"\x00" + raw)
    with pytest.raises(UnsupportedCodecError) as caught:
        decode_record_set(data)
    message = str(caught.value)
    assert caught.value.codec == name and name in message
    assert "compression.type" in message and "gzip or none" in message
    assert "standard library" in message


def test_old_message_formats_and_damaged_batches_are_refused():
    with pytest.raises(CorruptBatchError, match="message format version 1 is not supported"):
        decode_record_set(encode_batch(0, [b"a"], magic=1))
    legacy = i64(0) + i32(22) + b"\x00\x00\x00\x00" + b"\x00" + b"\x00" * 17  # magic 0
    with pytest.raises(CorruptBatchError, match="version 0"):
        decode_record_set(legacy)
    with pytest.raises(CorruptBatchError, match="length -5"):
        decode_record_set(i64(0) + i32(-5) + b"\x00" * 20)
    damaged = bytearray(encode_batch(0, [b"a"], codec=1))
    damaged[-6] ^= 0xFF  # the gzip stream's own checksum no longer matches
    with pytest.raises(CorruptBatchError, match="gzip record batch at offset 0"):
        decode_record_set(bytes(damaged), verify_crc=False)
    lying = encode_batch(0, [b"a"])
    lying = lying[:57] + i32(3) + lying[61:]  # claims three records, holds one
    with pytest.raises(CorruptBatchError):
        decode_record_set(lying, verify_crc=False)


# -- SASL ----------------------------------------------------------------------------------


def test_plain_and_oauthbearer_messages():
    assert plain_message("alice", "p\u00e4ss") == b"\x00alice\x00p\xc3\xa4ss"
    assert oauthbearer_message("abc.def") == b"n,,\x01auth=Bearer abc.def\x01\x01"


def test_scram_sha_256_matches_the_rfc_7677_example():
    client = ScramClient("SCRAM-SHA-256", "user", "pencil", nonce="rOprNGfwEbeRWgbNEkqO")
    assert client.first() == b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
    server_first = (b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                    b"s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096")
    assert client.final(server_first) == (
        b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
        b"p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
    client.verify(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
    with pytest.raises(SaslError, match="does not know the password"):
        client.verify(b"v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
    with pytest.raises(SaslError, match="rejected the SCRAM exchange: invalid-proof"):
        client.verify(b"e=invalid-proof")


def test_scram_refuses_a_bad_challenge_and_escapes_the_user_name():
    client = ScramClient("SCRAM-SHA-512", "a=b,c", "pw", nonce="clientnonce")
    assert client.first() == b"n,,n=a=3Db=2Cc,r=clientnonce"
    for challenge, message in [
            (b"r=othernonceXYZ,s=c2FsdA==,i=4096", "does not extend"),
            (b"r=clientnonce,s=c2FsdA==,i=4096", "does not extend"),
            (b"r=clientnonceXYZ,s=c2FsdA==,i=1", "iterations"),
            (b"r=clientnonceXYZ,s=!!!,i=4096", "salt"),
            (b"garbage", "not valid")]:
        with pytest.raises(SaslError, match=message):
            ScramClient("SCRAM-SHA-512", "u", "pw", nonce="clientnonce").final(challenge)
    with pytest.raises(SaslError):
        ScramClient("SCRAM-SHA-1", "u", "pw")
    assert len(ScramClient("SCRAM-SHA-256", "u", "pw").first()) > len(b"n,,n=u,r=") + 20


def test_msk_iam_token_is_a_presigned_connect_url():
    keys = Credentials("ASIAEXAMPLEKEY", "secret-key-value", "session-token-value")
    now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
    token, expires = msk_iam_token("us-west-2", keys, now)
    assert "=" not in token and "+" not in token and "/" not in token  # base64url, unpadded
    url = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode()
    parts = urlsplit(url)
    assert (parts.scheme, parts.netloc, parts.path) == (
        "https", "kafka.us-west-2.amazonaws.com", "/")
    query = parse_qs(parts.query)
    assert query["Action"] == ["kafka-cluster:Connect"]
    assert query["X-Amz-Algorithm"] == ["AWS4-HMAC-SHA256"]
    assert query["X-Amz-Credential"] == [
        "ASIAEXAMPLEKEY/20261224/us-west-2/kafka-cluster/aws4_request"]
    assert query["X-Amz-Date"] == ["20261224T120000Z"] and query["X-Amz-Expires"] == ["900"]
    assert query["X-Amz-SignedHeaders"] == ["host"]
    assert query["X-Amz-Security-Token"] == ["session-token-value"]
    assert query["User-Agent"] == ["trailgrep"]
    assert expires == now.timestamp() + 900
    assert "secret-key-value" not in url
    # The signature is the one SigV4 presigning gives for the same request.
    expected = presign_url("GET", "https://kafka.us-west-2.amazonaws.com/?Action=kafka-cluster"
                           "%3AConnect", keys, "us-west-2", "kafka-cluster", 900, now)
    assert url == expected + "&User-Agent=trailgrep"
    assert len(query["X-Amz-Signature"][0]) == 64


def test_security_settings_are_validated_and_hide_secrets():
    security = KafkaSecurity(tls=True, mechanism="scram-sha-512", username="svc-trailgrep",
                             password="hunter2-secret")
    assert security.mechanism == "SCRAM-SHA-512" and security.wire_mechanism() == "SCRAM-SHA-512"
    assert "hunter2" not in repr(security) and "hunter2" not in str(security.__dict__.keys())
    with pytest.raises(TypeError):
        pickle.dumps(security)
    iam = KafkaSecurity(tls=True, mechanism="aws_msk_iam", region="eu-west-1",
                        credentials=Credentials("AKIAEXAMPLE", "secret"), clock=lambda: 1798113600.0)
    assert iam.mechanism == "AWS_MSK_IAM" and iam.wire_mechanism() == "OAUTHBEARER"
    decoded = base64.urlsafe_b64decode(iam.bearer_token() + "==").decode()
    assert decoded.startswith("https://kafka.eu-west-1.amazonaws.com/?Action=kafka-cluster%3AConnect")
    assert "X-Amz-Date=20261224T120000Z" in decoded
    for options, message in [
            (dict(mechanism="GSSAPI"), "unsupported SASL mechanism"),
            (dict(tls=True, mechanism="PLAIN", username="u"), "username and a password"),
            (dict(mechanism="PLAIN", username="u", password="p"), "refused without TLS"),
            (dict(tls=True, mechanism="OAUTHBEARER"), "token_provider"),
            (dict(tls=True, mechanism="AWS_MSK_IAM"), "region"),
            (dict(mechanism="AWS_MSK_IAM", region="us-east-1"), "refused without TLS")]:
        with pytest.raises(ValueError, match=message):
            KafkaSecurity(**options)
    KafkaSecurity(mechanism="SCRAM-SHA-256", username="u", password="p")  # allowed without TLS


def test_tls_context_checks_certificates_and_host_names_by_default():
    context = tls_context(KafkaSecurity(tls=True))
    assert context.check_hostname is True and context.verify_mode == ssl.CERT_REQUIRED
    floor = getattr(context, "minimum_version", None)
    assert floor == ssl.TLSVersion.TLSv1_2 or context.options & ssl.OP_NO_TLSv1_1
    relaxed = tls_context(KafkaSecurity(tls=True, verify=False))
    assert relaxed.check_hostname is False and relaxed.verify_mode == ssl.CERT_NONE
    with pytest.raises((OSError, ssl.SSLError)):
        tls_context(KafkaSecurity(tls=True, cafile="/nonexistent/ca.pem"))
