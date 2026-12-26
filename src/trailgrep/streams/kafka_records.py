"""Decode Kafka record batches (message format version 2, Kafka 0.11 and later).

A fetch reply carries, per partition, a run of record batches. Each batch has a fixed
header, a CRC-32C over everything after the CRC field, and its records, optionally
compressed as one block. Uncompressed and gzip batches are decoded here.

Snappy, LZ4 and Zstandard batches cannot be decoded: Python's standard library has no
decoder for them, and Trailgrep uses nothing else. Such a batch raises
UnsupportedCodecError, which names the codec and says what to change.
"""

from __future__ import annotations

from typing import List, NamedTuple, Optional, Tuple

from .decode import DecodeError, gunzip
from .kafka_wire import KafkaProtocolError, Reader, crc32c

CODECS = {0: "none", 1: "gzip", 2: "snappy", 3: "lz4", 4: "zstd"}
_HEADER_BYTES = 61          # from the base offset up to and including the record count
_LOG_OVERHEAD = 12          # base offset and batch length
_CRC_START = 21             # the CRC covers everything from the attributes on
_ATTR_CODEC = 0x07
_ATTR_LOG_APPEND_TIME = 0x08
_ATTR_TRANSACTIONAL = 0x10
_ATTR_CONTROL = 0x20


class UnsupportedCodecError(Exception):
    """A batch is compressed with a codec the standard library cannot decode."""

    def __init__(self, codec: str):
        Exception.__init__(
            self, "the topic's records are compressed with %s, which Trailgrep cannot decode "
            "because Python's standard library has no %s decoder; set compression.type "
            "to gzip or none on the topic (or on the producer), or deliver the topic to "
            "object storage with a sink connector" % (codec, codec))
        self.codec = codec


class CorruptBatchError(Exception):
    """A batch failed its CRC-32C check or is not laid out as the format requires."""


class Record(NamedTuple):
    """One Kafka record."""

    offset: int
    timestamp: int            # milliseconds since the epoch
    key: Optional[bytes]
    value: Optional[bytes]    # None for a tombstone
    headers: List[Tuple[str, Optional[bytes]]]


class RecordBatch(NamedTuple):
    """One decoded batch. Control batches (transaction markers) have no records here."""

    base_offset: int
    last_offset: int
    codec: str
    is_control: bool
    is_transactional: bool
    records: List[Record]


def _read_record(reader: Reader, base_offset: int, base_timestamp: int,
                 fixed_timestamp: Optional[int]) -> Record:
    length = reader.varint()
    end = reader.position + length
    reader.int8()  # record attributes, unused
    timestamp_delta = reader.varint()
    offset_delta = reader.varint()
    key_size = reader.varint()
    key = reader.raw(key_size) if key_size >= 0 else None
    value_size = reader.varint()
    value = reader.raw(value_size) if value_size >= 0 else None
    headers = []
    for _ in range(reader.varint()):
        name = reader.raw(reader.varint()).decode("utf-8", "replace")
        size = reader.varint()
        headers.append((name, reader.raw(size) if size >= 0 else None))
    if reader.position != end:
        raise CorruptBatchError("a record is %d bytes long but its fields take %d"
                                % (length, length + reader.position - end))
    timestamp = base_timestamp + timestamp_delta if fixed_timestamp is None else fixed_timestamp
    return Record(base_offset + offset_delta, timestamp, key, value, headers)


def decode_batch(data: memoryview, verify_crc: bool = True) -> RecordBatch:
    """Decode one complete batch, starting at its base offset field."""
    reader = Reader(data)
    base_offset = reader.int64()
    reader.int32()  # batch length, checked by the caller
    reader.int32()  # partition leader epoch
    magic = reader.int8()
    if magic != 2:
        raise CorruptBatchError(
            "message format version %d is not supported; only version 2 (Kafka 0.11 and "
            "later) is" % (magic,))
    stored_crc = reader.uint32()
    if verify_crc and crc32c(data[_CRC_START:]) != stored_crc:
        raise CorruptBatchError("record batch at offset %d failed its CRC-32C check"
                                % (base_offset,))
    attributes = reader.int16()
    last_offset_delta = reader.int32()
    base_timestamp = reader.int64()
    max_timestamp = reader.int64()
    reader.int64()  # producer id
    reader.int16()  # producer epoch
    reader.int32()  # base sequence
    count = reader.int32()
    codec = CODECS.get(attributes & _ATTR_CODEC, "codec %d" % (attributes & _ATTR_CODEC))
    is_control = bool(attributes & _ATTR_CONTROL)
    last_offset = base_offset + last_offset_delta
    batch = RecordBatch(base_offset, last_offset, codec, is_control,
                        bool(attributes & _ATTR_TRANSACTIONAL), [])
    if is_control:
        return batch
    if codec == "gzip":
        try:
            body = Reader(gunzip(bytes(data[_HEADER_BYTES:])))
        except DecodeError as err:
            raise CorruptBatchError("gzip record batch at offset %d: %s" % (base_offset, err))
    elif codec == "none":
        body = Reader(data, _HEADER_BYTES)
    else:
        raise UnsupportedCodecError(codec)
    fixed = max_timestamp if attributes & _ATTR_LOG_APPEND_TIME else None
    try:
        for _ in range(max(0, count)):
            batch.records.append(_read_record(body, base_offset, base_timestamp, fixed))
    except KafkaProtocolError as err:
        raise CorruptBatchError("record batch at offset %d: %s" % (base_offset, err))
    return batch


def decode_record_set(data: bytes, verify_crc: bool = True) -> Tuple[List[RecordBatch], int]:
    """Decode the record bytes of one partition in a fetch reply.

    Returns the complete batches and the number of bytes left over. A broker may cut the
    last batch short at the fetch size limit; that tail is not an error, it is fetched
    again. Raises CorruptBatchError or UnsupportedCodecError.
    """
    view = memoryview(data)
    batches = []
    position = 0
    while len(view) - position >= _LOG_OVERHEAD:
        reader = Reader(view, position)
        reader.int64()
        length = reader.int32()
        if length < _HEADER_BYTES - _LOG_OVERHEAD:
            if length <= 0:
                raise CorruptBatchError("record batch with length %d" % (length,))
            # Too short for a version 2 header: it can only be an old message format.
            if len(view) - position >= 17 and view[position + 16] != 2:
                raise CorruptBatchError(
                    "message format version %d is not supported; only version 2 (Kafka "
                    "0.11 and later) is" % (view[position + 16],))
            raise CorruptBatchError("record batch is shorter than its header")
        end = position + _LOG_OVERHEAD + length
        if end > len(view):
            break  # a batch cut short by the fetch size limit
        batches.append(decode_batch(view[position:end], verify_crc))
        position = end
    return batches, len(view) - position


__all__ = ["CODECS", "CorruptBatchError", "Record", "RecordBatch", "UnsupportedCodecError",
           "decode_batch", "decode_record_set"]
