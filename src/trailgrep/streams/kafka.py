"""A minimal Kafka consumer, written directly on the wire protocol.

It is enough to read topics from Apache Kafka, Amazon MSK, Confluent Cloud and Redpanda
into Trailgrep: ApiVersions, Metadata, ListOffsets and Fetch, record batches of message
format 2, TLS, and SASL PLAIN, SCRAM, OAUTHBEARER and Amazon MSK IAM.

What it does not do, stated plainly:

- No consumer-group protocol. Partitions are assigned by hand (all partitions of the
  topics, or the ones you list) and offsets are kept in Trailgrep's own `StreamState`, not
  in Kafka. The broker never sees a group, so nothing rebalances and consumer lag does
  not show up in Kafka's group tools. To share a topic between processes, give each
  process its own list of partitions.
- Gzip and uncompressed batches only. Snappy, LZ4 and Zstandard batches stop the source
  with an error that names the codec.
- Transactions are not interpreted: records of aborted transactions are delivered like
  any other (isolation level read_uncommitted). Transaction markers are skipped.
- Message formats 0 and 1 (before Kafka 0.11) are refused.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .decode import DecodeError, decode_payload
from .kafka_conn import (
    API_FETCH,
    API_LIST_OFFSETS,
    API_METADATA,
    VERSIONS,
    BrokerConnection,
    KafkaConnectionError,
    KafkaError,
    SocketFactory,
)
from .kafka_records import CorruptBatchError, UnsupportedCodecError, decode_record_set
from .kafka_sasl import KafkaSecurity
from .kafka_wire import KafkaProtocolError, Reader, Writer
from .state import StreamBatch

log = logging.getLogger("trailgrep.streams.kafka")

EARLIEST, LATEST = -2, -1
# Errors that mean "ask again who leads this partition".
_STALE_METADATA = frozenset([3, 5, 6, 9, 56, 74, 76, 78])
_OFFSET_OUT_OF_RANGE = 1
# Share of a sign-in's lifetime after which the connection is replaced.
_SESSION_SHARE = 0.8
Partition = Tuple[str, int]


def parse_bootstrap(servers: Any) -> List[Tuple[str, int]]:
    """`"host1:9092,host2:9092"` or a list of such strings, as (host, port) pairs."""
    if isinstance(servers, str):
        servers = servers.split(",")
    out = []
    for item in servers:
        item = item.strip()
        if not item:
            continue
        host, _, port = item.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError("a Kafka bootstrap server must look like host:port: %r" % (item,))
        out.append((host.strip("[]"), int(port)))
    if not out:
        raise ValueError("at least one Kafka bootstrap server is needed")
    return out


class KafkaSource(object):
    """Reads topics partition by partition and yields batches for `StreamRunner`.

    bootstrap: `host:port` pairs, as a list or a comma-separated string.
    topics: the topics to read.
    state: a `StreamState`; the next offset of each partition is stored under
        `kafka/<name>/<topic>/<partition>`.
    name: tells apart several consumers of the same topics that share one state store.
    partitions: `{topic: [partition, ...]}` to read only some partitions; every
        partition of a topic not named here is read.
    start: `earliest` or `latest`; where to begin a partition with no stored offset.
    security: a `KafkaSecurity`; plaintext without authentication when omitted.
    max_wait_ms: how long a broker may hold a fetch when there is nothing to read.
    max_bytes, partition_max_bytes: fetch size limits per request and per partition.
    verify_crc: check each batch's CRC-32C (about 14 MB of batch data per second on one
        core, in pure Python).
    socket_factory, clock, decode: replaceable in tests.

    Delivery is at-least-once: offsets are committed by `StreamRunner` only after the
    records were written to object storage.
    """

    def __init__(self, bootstrap: Any, topics: Sequence[str], state: Any,
                 name: str = "default", partitions: Optional[Dict[str, List[int]]] = None,
                 start: str = "earliest", security: Optional[KafkaSecurity] = None,
                 client_id: str = "trailgrep", max_wait_ms: int = 500,
                 max_bytes: int = 8 * 1024 * 1024, partition_max_bytes: int = 1024 * 1024,
                 timeout: float = 30.0, verify_crc: bool = True,
                 socket_factory: Optional[SocketFactory] = None,
                 clock: Callable[[], float] = time.time,
                 decode: Callable[[bytes], List[Dict[str, Any]]] = decode_payload):
        if start not in ("earliest", "latest"):
            raise ValueError("start must be earliest or latest: %r" % (start,))
        if not topics:
            raise ValueError("at least one topic is needed")
        self.bootstrap = parse_bootstrap(bootstrap)
        self.topics = list(topics)
        self.state = state
        self.name = name
        self.only = {topic: set(numbers) for topic, numbers in (partitions or {}).items()}
        self.start = start
        self.security = security or KafkaSecurity()
        self.client_id = client_id
        self.max_wait_ms = max_wait_ms
        self.max_bytes = max_bytes
        self.partition_max_bytes = partition_max_bytes
        self.timeout = timeout
        self.verify_crc = verify_crc
        self._factory = socket_factory
        self._clock = clock
        self._decode = decode
        self._brokers: Dict[int, Tuple[str, int]] = {}
        self._connections: Dict[Tuple[str, int], BrokerConnection] = {}
        self._opened: Dict[Tuple[str, int], float] = {}
        self._leaders: Dict[Partition, int] = {}
        self._offsets: Dict[Partition, int] = {}
        self._fetch_bytes: Dict[Partition, int] = {}
        self._stale = True
        self._round = 0
        self._deferred: Optional[Exception] = None
        self.undecodable = 0
        self.high_watermarks: Dict[Partition, int] = {}

    def __repr__(self) -> str:
        return "KafkaSource(%r, name=%r)" % (self.topics, self.name)

    def _key(self, partition: Partition) -> str:
        return "kafka/%s/%s/%d" % (self.name, partition[0], partition[1])

    # -- connections -----------------------------------------------------------------

    def _connection(self, address: Tuple[str, int]) -> BrokerConnection:
        connection = self._connections.get(address)
        if connection is not None and connection.session_lifetime_ms > 0:
            # A broker closes a connection that outlives its sign-in (a token that
            # expires, say). Sign in again on a new connection before that happens.
            age = self._clock() - self._opened.get(address, 0.0)
            if age >= _SESSION_SHARE * connection.session_lifetime_ms / 1000.0:
                log.debug("signing in to %s:%d again before the session ends",
                          address[0], address[1])
                self._drop(address)
                connection = None
        if connection is None:
            connection = BrokerConnection(address[0], address[1], self.security,
                                          self.client_id, self.timeout, self._factory)
            self._connections[address] = connection
            self._opened[address] = self._clock()
        connection.connect()
        return connection

    def _drop(self, address: Tuple[str, int]) -> None:
        self._opened.pop(address, None)
        connection = self._connections.pop(address, None)
        if connection is not None:
            connection.close()

    def close(self) -> None:
        """Close every broker connection."""
        for address in list(self._connections):
            self._drop(address)

    # -- metadata --------------------------------------------------------------------

    def _refresh_metadata(self) -> None:
        """Ask any reachable broker which broker leads each partition."""
        body = Writer().array(self.topics, lambda w, topic: w.string(topic)).int8(0).build()
        candidates = list(self._brokers.values()) + [
            address for address in self.bootstrap if address not in self._brokers.values()]
        problem: Optional[Exception] = None
        for address in candidates:
            try:
                reader = self._connection(address).request(
                    API_METADATA, VERSIONS[API_METADATA], body)
                self._read_metadata(reader)
                self._stale = False
                return
            except (KafkaConnectionError, KafkaProtocolError) as err:
                self._drop(address)
                problem = err
        raise KafkaConnectionError("no Kafka broker could be reached for metadata: %s"
                                   % (problem,))

    def _read_metadata(self, reader: Reader) -> None:
        reader.int32()  # throttle time
        brokers = {}
        for _ in range(reader.int32()):
            node, host, port = reader.int32(), reader.string(), reader.int32()
            reader.string()  # rack
            brokers[node] = (host or "", port)
        reader.string()  # cluster id
        reader.int32()   # controller id
        leaders: Dict[Partition, int] = {}
        for _ in range(reader.int32()):
            code, topic = reader.int16(), reader.string() or ""
            reader.int8()  # is internal
            entries = []
            for _ in range(reader.int32()):
                p_code, number, leader = reader.int16(), reader.int32(), reader.int32()
                reader.array(lambda r: r.int32())  # replicas
                reader.array(lambda r: r.int32())  # in-sync replicas
                entries.append((p_code, number, leader))
            if code and code not in _STALE_METADATA:
                raise KafkaError(code, "topic %s" % (topic,))
            if code == 3:
                raise KafkaError(code, "topic %s does not exist, or this identity may "
                                 "not see it" % (topic,))
            if code:
                self._stale = True  # for example a topic that is still being created
            wanted = self.only.get(topic)
            for p_code, number, leader in entries:
                if wanted is not None and number not in wanted:
                    continue
                if leader >= 0 and leader in brokers:
                    leaders[(topic, number)] = leader
                else:
                    self._stale = True  # a partition without a leader right now
                    log.info("partition %s/%d has no leader at the moment", topic, number)
        self._brokers = brokers
        self._leaders = leaders

    # -- offsets ---------------------------------------------------------------------

    def _list_offset(self, partition: Partition, timestamp: int) -> int:
        """The earliest (-2) or latest (-1) offset of a partition, from its leader."""
        body = Writer().int32(-1).array([partition], lambda w, p: w.string(p[0]).array(
            [p[1]], lambda w2, number: w2.int32(number).int64(timestamp))).build()
        address = self._brokers[self._leaders[partition]]
        reader = self._connection(address).request(API_LIST_OFFSETS,
                                                   VERSIONS[API_LIST_OFFSETS], body)
        reader.int32()  # topic count
        reader.string()
        reader.int32()  # partition count
        reader.int32()  # partition index
        code = reader.int16()
        reader.int64()  # timestamp
        offset = reader.int64()
        if code:
            raise KafkaError(code, "ListOffsets %s/%d" % partition)
        return offset

    def _position(self, partition: Partition) -> int:
        """The next offset to fetch: remembered, stored, or looked up from the broker."""
        if partition in self._offsets:
            return self._offsets[partition]
        saved = self.state.get(self._key(partition))
        if saved is not None:
            offset = int(saved)
        else:
            offset = self._list_offset(partition, LATEST if self.start == "latest"
                                       else EARLIEST)
            if self.start == "latest":
                # Pin it, so a restart before the first record does not skip records.
                self.state.put(self._key(partition), str(offset))
        self._offsets[partition] = offset
        return offset

    # -- fetching --------------------------------------------------------------------

    def _fetch(self, address: Tuple[str, int], partitions: List[Partition]
               ) -> Tuple[List[StreamBatch], Dict[Partition, int]]:
        """One Fetch request to one broker, for the partitions it leads.

        Returns the batches and the new positions together, so the caller applies both
        or, when this raises, neither.
        """
        advances: Dict[Partition, int] = {}
        wanted: List[Tuple[Partition, int]] = []
        for partition in partitions:
            try:
                wanted.append((partition, self._position(partition)))
            except KafkaError as err:
                if err.code not in _STALE_METADATA:
                    raise
                self._stale = True
        if not wanted:
            return [], advances
        topics: Dict[str, List[Tuple[Partition, int]]] = {}
        for partition, offset in wanted:
            topics.setdefault(partition[0], []).append((partition, offset))
        body = Writer().int32(-1).int32(self.max_wait_ms).int32(1).int32(self.max_bytes).int8(0)
        body.array(list(topics.items()), lambda w, item: w.string(item[0]).array(
            item[1], lambda w2, entry: w2.int32(entry[0][1]).int64(entry[1]).int32(
                self._fetch_bytes.get(entry[0], self.partition_max_bytes))))
        reader = self._connection(address).request(
            API_FETCH, VERSIONS[API_FETCH], body.build(),
            timeout=self.timeout + self.max_wait_ms / 1000.0)
        reader.int32()  # throttle time
        batches = []
        for _ in range(reader.int32()):
            topic = reader.string() or ""
            for _ in range(reader.int32()):
                number, code, high = reader.int32(), reader.int16(), reader.int64()
                reader.int64()  # last stable offset
                for _ in range(max(0, reader.int32())):  # aborted transactions
                    reader.int64()
                    reader.int64()
                size = reader.int32()
                records = reader.raw(size) if size > 0 else b""
                partition = (topic, number)
                try:
                    batch = self._handle(partition, code, high, records, advances)
                except (UnsupportedCodecError, CorruptBatchError, KafkaError) as err:
                    # Keep what the other partitions returned; report this at the next poll.
                    self._deferred = err
                    continue
                if batch is not None:
                    batches.append(batch)
        return batches, advances

    def _handle(self, partition: Partition, code: int, high_watermark: int, records: bytes,
                advances: Dict[Partition, int]) -> Optional[StreamBatch]:
        """Turn one partition's part of a fetch reply into a batch."""
        if code == _OFFSET_OUT_OF_RANGE:
            earliest = self._list_offset(partition, EARLIEST)
            log.warning("offset %d of %s/%d is no longer in the log; continuing from the "
                        "earliest offset %d", self._offsets.get(partition, -1), partition[0],
                        partition[1], earliest)
            advances[partition] = earliest
            return None
        if code in _STALE_METADATA:
            self._stale = True
            return None
        if code:
            raise KafkaError(code, "fetch from %s/%d" % partition)
        self.high_watermarks[partition] = high_watermark
        if not records:
            return None
        decoded, _ = decode_record_set(records, self.verify_crc)
        if not decoded:
            # Only part of a batch fitted: ask for more room next time.
            current = self._fetch_bytes.get(partition, self.partition_max_bytes)
            self._fetch_bytes[partition] = min(max(self.max_bytes, current), current * 2)
            return None
        position = self._offsets[partition]
        events: List[Dict[str, Any]] = []
        for batch in decoded:
            for record in batch.records:
                # A batch can begin before the offset asked for; a null value is a tombstone.
                if record.offset < position or record.value is None:
                    continue
                try:
                    events.extend(self._decode(record.value))
                except DecodeError as err:
                    self.undecodable += 1
                    log.warning("%s/%d offset %d skipped: %s", partition[0], partition[1],
                                record.offset, err)
        following = decoded[-1].last_offset + 1
        if following <= position:
            return None
        advances[partition] = following
        self._fetch_bytes.pop(partition, None)
        return StreamBatch(events, {self._key(partition): str(following)})

    def poll(self) -> List[StreamBatch]:
        """Fetch once from every broker that leads an assigned partition.

        Returns one batch per partition that had records. Raises KafkaConnectionError
        when no broker can be reached, and UnsupportedCodecError, CorruptBatchError or
        KafkaError for a partition that cannot be read; other partitions keep flowing
        and the failing one is tried again at each poll.
        """
        if self._deferred is not None:
            problem, self._deferred = self._deferred, None
            raise problem
        if self._stale:
            self._refresh_metadata()
        self._round += 1
        by_leader: Dict[int, List[Partition]] = {}
        for partition in sorted(self._leaders):
            by_leader.setdefault(self._leaders[partition], []).append(partition)
        batches: List[StreamBatch] = []
        advances: Dict[Partition, int] = {}
        failed: Optional[Exception] = None
        failures = 0
        for leader in sorted(by_leader):
            address = self._brokers[leader]
            assigned = by_leader[leader]
            shift = self._round % len(assigned)  # every partition takes a turn at the front
            try:
                found, moved = self._fetch(address, assigned[shift:] + assigned[:shift])
                batches.extend(found)
                advances.update(moved)
            except (KafkaConnectionError, KafkaProtocolError) as err:
                log.warning("fetch from %s:%d failed, refreshing metadata: %s",
                            address[0], address[1], err)
                self._drop(address)
                self._stale = True
                failed = err
                failures += 1
        if failed is not None and failures == len(by_leader):
            raise KafkaConnectionError(str(failed))
        # Positions move only now, so an error above never skips records.
        self._offsets.update(advances)
        return batches

    def commit(self, positions: Dict[str, str]) -> None:
        """Durably record offsets whose records are safely stored."""
        if positions:
            self.state.put_many(positions)


__all__ = ["EARLIEST", "KafkaSource", "LATEST", "parse_bootstrap"]
