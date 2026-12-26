"""Checkpoint stores and the record decoder."""

import gzip
import zlib

import pytest

from trailgrep.streams.decode import DecodeError, decode_payload, gunzip
from trailgrep.streams.state import MemoryStreamState, SqliteStreamState, StreamBatch


@pytest.fixture(params=["memory", "sqlite"])
def state(request, tmp_path):
    if request.param == "memory":
        return MemoryStreamState()
    return SqliteStreamState(str(tmp_path / "deep" / "folder" / "streams.sqlite"))


def test_get_put_and_items(state):
    assert state.get("kafka/a/t/0") is None and list(state.items()) == []
    state.put("kafka/a/t/0", "5")
    state.put_many({"kafka/a/t/1": "7", "kafka/a/t/0": "6", "kinesis/s/shardId-0": "SHARD_END"})
    assert state.get("kafka/a/t/0") == "6"
    assert list(state.items("kafka/")) == [("kafka/a/t/0", "6"), ("kafka/a/t/1", "7")]
    assert len(list(state.items())) == 3
    state.put("n", 12)  # values are stored as text
    assert state.get("n") == "12"


def test_sqlite_state_survives_a_reopen_and_writes_all_or_nothing(tmp_path):
    path = str(tmp_path / "streams.sqlite")
    first = SqliteStreamState(path)
    first.put_many({"a": "1", "b": "2"})
    with pytest.raises(Exception):
        first.put_many({"c": "3", object(): "4"})  # SQLite cannot bind the second key
    assert first.get("c") is None  # the first row of the failed write was rolled back
    first.close()
    second = SqliteStreamState(path)
    assert dict(second.items()) == {"a": "1", "b": "2"}
    assert repr(second) == "SqliteStreamState(%r)" % path
    assert repr(StreamBatch([{"a": 1}], {"k": "v"})) == "StreamBatch(1 events, {'k': 'v'})"


def test_gunzip_handles_several_members_and_refuses_bombs_and_damage():
    assert gunzip(gzip.compress(b"one ") + gzip.compress(b"two")) == b"one two"
    bomb = gzip.compress(b"\x00" * (5 * 1024 * 1024))
    assert len(bomb) < 10000
    with pytest.raises(DecodeError, match="inflates to more than 1048576 bytes"):
        gunzip(bomb, limit=1 << 20)
    assert len(gunzip(bomb, limit=5 * 1024 * 1024)) == 5 * 1024 * 1024
    with pytest.raises(DecodeError, match="cut short"):
        gunzip(gzip.compress(b"hello world")[:-9])
    with pytest.raises(DecodeError, match="corrupt"):
        gunzip(b"\x1f\x8b" + b"\xff" * 20)
    with pytest.raises(DecodeError):
        decode_payload(b"\x1f\x8b\x08\x00garbage")
    assert zlib.crc32(b"") == 0


def test_decode_payload_keeps_non_utf8_bytes_as_replacement_text():
    assert decode_payload(b"caf\xe9 latin-1") == [{"message": "caf\ufffd latin-1"}]
    assert decode_payload(b'{"a": {"b": [1, 2]}}') == [{"a": {"b": [1, 2]}}]
    assert decode_payload(b'{"messageType": "DATA_MESSAGE"}') == [{"messageType": "DATA_MESSAGE"}]
