"""A minimal Kafka consumer, written directly on the wire protocol.

It is enough to read topics from Apache Kafka, Amazon MSK, Confluent Cloud and Redpanda
into Trailgrep: ApiVersions, Metadata, ListOffsets and Fetch, record batches of message
format 2, TLS, and SASL PLAIN, SCRAM, OAUTHBEARER and Amazon MSK IAM.

What it does not do, stated plainly:

- No consumer-group protocol. Partitions are assigned by hand (all partitions of the
  topics, or the ones you list) and offsets are kept in Trailgrep's own `StreamState`, not
  in Kafka. The broker never sees a group, so nothing rebalances and consumer lag does
  not show up in Kafka's group tools. To share a topic between processes, give each
  process its own list of partitions. The brokers are asked for the partitions of the
  topics again every `METADATA_SECONDS`, so a partition that is added later is found.
- Gzip and uncompressed batches only. Snappy, LZ4 and Zstandard batches stop the source
  with an error that names the codec.
- Transactions are not interpreted: records of aborted transactions are delivered like
  any other (isolation level read_uncommitted). Transaction markers are skipped.
- Message formats 0 and 1 (before Kafka 0.11) are refused.
"""

from __future__ import annotations

import logging
import os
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
from .state import StreamBatch, gap_note

log = logging.getLogger("trailgrep.streams.kafka")

EARLIEST, LATEST = -2, -1
# Errors that mean "ask again who leads this partition".
_STALE_METADATA = frozenset([3, 5, 6, 9, 56, 74, 76, 78])
_OFFSET_OUT_OF_RANGE = 1
# Share of a sign-in's lifetime after which the connection is replaced.
_SESSION_SHARE = 0.8
Partition = Tuple[str, int]
#: Seconds after which a reader asks the brokers again which partitions its topics have
#: and who leads them, also when nothing failed. A partition that was added to a topic
#: is found that way, at the latest this long after it was made.
METADATA_VARIABLE = "TRAILGREP_KAFKA_METADATA_SECONDS"
DEFAULT_METADATA_SECONDS = 60.0
METADATA_SECONDS_LEAST, METADATA_SECONDS_MOST = 1.0, 3600.0


def _metadata_seconds() -> float:
    """`TRAILGREP_KAFKA_METADATA_SECONDS`, read once when the program starts: from 1
    second to one hour; the default when it is not set or is no number."""
    text = os.environ.get(METADATA_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_METADATA_SECONDS
    except ValueError:
        found = DEFAULT_METADATA_SECONDS
    if found != found:
        found = DEFAULT_METADATA_SECONDS
    return max(METADATA_SECONDS_LEAST, min(found, METADATA_SECONDS_MOST))


METADATA_SECONDS: float = _metadata_seconds()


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
    start: `earliest` or `latest`; where to begin a topic that was never read by this
        consumer. `latest` holds for the partitions the topic has at that first read:
        they are written down with the time, and each begins at its end (which is
        saved at once, so a restart does not move it). One of them that had no leader
        then has no end to ask for: when it has a leader it begins at the first
        record that was written from that time on, so what was written to it between
        the first read and the day it could be read is not skipped. A partition that
        is added to the topic later is read from its oldest record.
    metadata_seconds: how often the partitions of the topics are asked for again;
        `METADATA_SECONDS` when omitted.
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
                 decode: Callable[[bytes], List[Dict[str, Any]]] = decode_payload,
                 metadata_seconds: Optional[float] = None):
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
        #: The partitions of each topic in the last Metadata reply, with or without a
        #: leader.
        self._numbers: Dict[str, List[int]] = {}
        self._offsets: Dict[Partition, int] = {}
        self._fetch_bytes: Dict[Partition, int] = {}
        self.metadata_seconds = METADATA_SECONDS if metadata_seconds is None \
            else float(metadata_seconds)
        self._stale = True
        self._refreshed_at: Optional[float] = None
        self._round = 0
        self._deferred: Optional[Exception] = None
        #: Topics this source began (`_there_from_the_start`), with the read that did.
        self._begun_in: Dict[str, int] = {}
        #: Partitions of which a stretch is read a second time (`rewind`): the offset
        #: at which the stretch ends, and the one at which the partition goes on after
        #: it (None: where its saved offset says).
        self._replay: Dict[Partition, Tuple[int, Optional[int]]] = {}
        #: What the reads of this round found unread; moved to `gaps` with the offsets.
        self._found: Dict[Tuple[Partition, str], Dict[str, Any]] = {}
        self.undecodable = 0
        #: Records the topic dropped before they were read, since this source was made.
        self.skipped_records = 0
        #: One note for each time records were left unread (`gap_note`), until whoever
        #: runs the source takes them out.
        self.gaps: List[Dict[str, Any]] = []
        self.high_watermarks: Dict[Partition, int] = {}

    def __repr__(self) -> str:
        return "KafkaSource(%r, name=%r)" % (self.topics, self.name)

    def _key(self, partition: Partition) -> str:
        return "kafka/%s/%s/%d" % (self.name, partition[0], partition[1])

    def _begun_key(self, topic: str) -> str:
        return "kafka/%s/%s/_started" % (self.name, topic)

    def _partition(self, key: str) -> Optional[Partition]:
        """The partition a checkpoint key of this consumer stands for, or None."""
        prefix = "kafka/%s/" % (self.name,)
        topic, _, number = key[len(prefix):].rpartition("/")
        if not key.startswith(prefix) or not topic or not number.isdigit():
            return None
        return (topic, int(number))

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
                # Asked again at the next poll while something is not settled; it
                # used to be asked again only after an error.
                self._stale = self._read_metadata(reader)
                self._refreshed_at = self._clock()
                return
            except (KafkaConnectionError, KafkaProtocolError) as err:
                self._drop(address)
                problem = err
        raise KafkaConnectionError("no Kafka broker could be reached for metadata: %s"
                                   % (problem,))

    def _read_metadata(self, reader: Reader) -> bool:
        """Take the brokers and the leaders from a Metadata reply. True when a part of
        it is not settled (a topic that is being created, a partition without a
        leader), so that the brokers are asked again soon."""
        unsettled = False
        reader.int32()  # throttle time
        brokers = {}
        for _ in range(reader.int32()):
            node, host, port = reader.int32(), reader.string(), reader.int32()
            reader.string()  # rack
            brokers[node] = (host or "", port)
        reader.string()  # cluster id
        reader.int32()   # controller id
        leaders: Dict[Partition, int] = {}
        numbers: Dict[str, List[int]] = {}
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
                unsettled = True  # for example a topic that is still being created
            wanted = self.only.get(topic)
            for p_code, number, leader in entries:
                if wanted is not None and number not in wanted:
                    continue
                numbers.setdefault(topic, []).append(number)
                if leader >= 0 and leader in brokers:
                    leaders[(topic, number)] = leader
                else:
                    unsettled = True  # a partition without a leader right now
                    log.info("partition %s/%d has no leader at the moment", topic, number)
        self._brokers = brokers
        self._leaders = leaders
        self._numbers = numbers
        return unsettled

    # -- offsets ---------------------------------------------------------------------

    def _list_offset(self, partition: Partition, timestamp: int) -> int:
        """The earliest (-2) or latest (-1) offset of a partition, from its leader. With
        a time in milliseconds: the offset of the first record written at or after it,
        -1 when there is none."""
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
        elif self.start == "latest" and self._there_from_the_start(partition):
            offset = self._end_at_the_start(partition)
            # Pin it, so a restart before the first record does not skip records.
            self.state.put(self._key(partition), str(offset))
        else:
            # `earliest`, or a partition that was added to its topic after the topic
            # was begun: whatever was written to it meanwhile is read, not skipped.
            offset = self._list_offset(partition, EARLIEST)
        self._offsets[partition] = offset
        return offset

    def _there_from_the_start(self, partition: Partition) -> bool:
        """Whether its topic had this partition when this consumer first read it.

        At that first read the partitions the topic has are written down, with or
        without a leader, and the time (`0,1,2@<milliseconds>`). A partition that is
        not among them was added later. A topic an earlier version began has saved
        offsets and no such note: a partition of it without an offset counts as a
        later one, so nothing of it is skipped."""
        topic = partition[0]
        begun = self.state.get(self._begun_key(topic))
        if begun is None:
            if next(iter(self.state.items("kafka/%s/%s/" % (self.name, topic))), None):
                return False
            begun = "%s@%d" % (",".join(str(number) for number in sorted(
                self._numbers.get(topic) or [partition[1]])), int(self._clock() * 1000))
            self.state.put(self._begun_key(topic), begun)
            self._begun_in[topic] = self._round
        return str(partition[1]) in begun.partition("@")[0].split(",")

    def _end_at_the_start(self, partition: Partition) -> int:
        """Where a partition begins that its topic had at the first read, under
        `latest`: its end, as it was then.

        In the read that begins the topic that is its end now. Later (a partition that
        had no leader then, or whose end could not be asked for) it is the first
        record written at or after the time of that first read, and the end as it is
        now when there is no such record: nothing can be written to a partition
        without a leader, so everything before that record was there at the first
        read, and everything from it on came after."""
        topic = partition[0]
        _, _, since = (self.state.get(self._begun_key(topic)) or "").partition("@")
        if self._begun_in.get(topic) == self._round or not since.isdigit():
            return self._list_offset(partition, LATEST)
        offset = self._list_offset(partition, int(since))
        return offset if offset >= 0 else self._list_offset(partition, LATEST)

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
        key = self._key(partition)
        again = self._replay.get(partition)
        until = again[0] if again is not None else None
        if code == _OFFSET_OUT_OF_RANGE:
            position = self._offsets.get(partition, -1)
            earliest = self._list_offset(partition, EARLIEST)
            if until is not None:
                # A stretch that is read a second time is not in the log any more, or
                # not all of it: what is left of it is read, and then on as before.
                advances[partition] = earliest if position < earliest < until else until
                return None
            log.warning("offset %d of %s/%d is no longer in the log; continuing from the "
                        "earliest offset %d", position, partition[0], partition[1], earliest)
            self._found[(partition, "gap")] = self._jumped(partition, position, earliest)
            advances[partition] = earliest
            # The jump is saved like a batch that was read, so that a restart does not
            # find the same records missing a second time.
            return StreamBatch([], {key: str(earliest)})
        if code in _STALE_METADATA:
            self._stale = True
            return None
        if code:
            raise KafkaError(code, "fetch from %s/%d" % partition)
        self.high_watermarks[partition] = high_watermark
        if not records:
            if until is not None and high_watermark <= self._offsets[partition]:
                # The stretch that is read a second time goes past the end of the log
                # (a topic that was made again): there is no more of it.
                advances[partition] = until
            return None
        decoded, _ = decode_record_set(records, self.verify_crc)
        if not decoded:
            # Only part of a batch fitted: ask for more room next time.
            current = self._fetch_bytes.get(partition, self.partition_max_bytes)
            self._fetch_bytes[partition] = min(max(self.max_bytes, current), current * 2)
            return None
        position = self._offsets[partition]
        events: List[Dict[str, Any]] = []
        marks: List[Tuple[int, int]] = []
        unread: List[int] = []
        why = ""
        for batch in decoded:
            for record in batch.records:
                # A batch can begin before the offset asked for; a null value is a tombstone.
                if record.offset < position or record.value is None:
                    continue
                if until is not None and record.offset >= until:
                    continue  # past the stretch that is read again: read after it
                try:
                    found = self._decode(record.value)
                    events.extend(found)
                    marks.extend((record.offset, index) for index in range(len(found)))
                except DecodeError as err:
                    if until is None:  # counted and said when it was first read
                        self.undecodable += 1
                        unread.append(record.offset)
                        why = str(err)
                    log.warning("%s/%d offset %d skipped: %s", partition[0], partition[1],
                                record.offset, err)
        following = decoded[-1].last_offset + 1
        if until is not None:
            following = min(following, until)
        if following <= position:
            return None
        if unread:
            where = "%s/%d" % partition
            self._found[(partition, "undecodable")] = gap_note(
                "undecodable", where,
                "%d record%s of the partition %s could not be decoded and %s skipped "
                "(%s): %s. %s not indexed."
                % (len(unread), "" if len(unread) == 1 else "s", where,
                   "was" if len(unread) == 1 else "were", _span(unread[0], unread[-1]),
                   why.rstrip("."), "It is" if len(unread) == 1 else "They are"),
                records=len(unread), first=unread[0], last=unread[-1], key=key)
        advances[partition] = following
        self._fetch_bytes.pop(partition, None)
        return StreamBatch(events, {key: str(following)}, key=key, marks=marks,
                           replay=until is not None)

    def _jumped(self, partition: Partition, position: int, earliest: int) -> Dict[str, Any]:
        """The note about an offset that is not in the log any more."""
        where = "%s/%d" % partition
        if earliest > position >= 0:
            count = earliest - position
            return gap_note(
                "gap", where,
                "%d record%s of the partition %s (%s) %s removed from the topic before "
                "Trailgrep read %s, by the topic's retention, and %s never read. Reading "
                "went on at offset %d."
                % (count, "" if count == 1 else "s", where, _span(position, earliest - 1),
                   "was" if count == 1 else "were", "it" if count == 1 else "them",
                   "was" if count == 1 else "were", earliest),
                records=count, first=position, last=earliest - 1, key=self._key(partition))
        return gap_note(
            "reset", where,
            "The saved offset %d of the partition %s is past the end of its log, as it is "
            "when a topic was deleted and made again. Reading started again at its oldest "
            "record, offset %d. What the topic held after the saved offset was never read."
            % (position, where, earliest), first=position, key=self._key(partition))

    def poll(self) -> List[StreamBatch]:
        """Fetch once from every broker that leads an assigned partition.

        Returns one batch per partition that had records. Raises KafkaConnectionError
        when no broker can be reached, and UnsupportedCodecError, CorruptBatchError or
        KafkaError for a partition that cannot be read; other partitions keep flowing
        and the failing one is tried again at each poll. Such an error of one partition
        is raised by the poll after the one that met it, and carries `partial = True`:
        the poll that raises it read nothing, and the next one reads the others again.
        """
        if self._deferred is not None:
            problem, self._deferred = self._deferred, None
            try:
                problem.partial = True  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001 - an error that takes no mark is still raised
                pass
            raise problem
        if self._stale or self._refreshed_at is None \
                or self._clock() - self._refreshed_at >= self.metadata_seconds:
            self._refresh_metadata()
        for partition in [p for p in self._replay
                          if p[1] not in self._numbers.get(p[0], ())]:
            self._resume(partition)  # its topic has no such partition any more
        self._round += 1
        by_leader: Dict[int, List[Partition]] = {}
        for partition in sorted(self._leaders):
            by_leader.setdefault(self._leaders[partition], []).append(partition)
        batches: List[StreamBatch] = []
        advances: Dict[Partition, int] = {}
        failed: Optional[Exception] = None
        failures = 0
        self._found = {}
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
        # Positions move only now, so an error above never skips records. What was
        # left unread on the way is said only now too, so it is said once.
        self._offsets.update(advances)
        for (partition, _kind), note in sorted(self._found.items()):
            if partition in advances:
                self.skipped_records += int(note["records"] or 0) if note["kind"] == "gap" else 0
                self.gaps.append(note)
        self._found = {}
        for partition in [p for p, (until, _) in self._replay.items()
                          if self._offsets.get(p, until) >= until]:
            self._resume(partition)
        return batches

    def commit(self, positions: Dict[str, str]) -> None:
        """Durably record offsets whose records are safely stored."""
        if positions:
            self.state.put_many(positions)

    # -- reading a stretch a second time ---------------------------------------------

    @property
    def replaying(self) -> bool:
        """True while a stretch asked for with `rewind` is not read to its end."""
        return bool(self._replay)

    @property
    def failing(self) -> bool:
        """True while the error of one partition waits to be raised by the next `poll`."""
        return self._deferred is not None

    def rewind(self, spans: Dict[str, Any]) -> bool:
        """Read stretches a second time: for each partition (by its checkpoint key) the
        records from the offset `first` to the offset `last`, both of them
        (`spans[key] = (first, last)`, the positions of `StreamBatch.marks`), and then
        go on where reading was. The batches of a stretch come with `replay` set;
        nothing else is read from those partitions meanwhile, and nothing of it moves
        a saved offset. False, with nothing changed, when a key is not a partition
        this consumer reads, or the two do not name a stretch."""
        moves: Dict[Partition, Tuple[int, int]] = {}
        for key, span in spans.items():
            partition = self._partition(key)
            try:
                first, last = int(span[0]), int(span[1])
            except (TypeError, ValueError, IndexError):
                return False
            if partition is None or partition[0] not in self.topics \
                    or partition[1] not in self.only.get(partition[0], (partition[1],)) \
                    or first < 0 or first > last:
                return False
            moves[partition] = (first, last + 1)
        for partition, (back, end) in moves.items():
            reading = self._replay.get(partition)
            if reading is None:
                self._replay[partition] = (end, self._offsets.get(partition))
                self._offsets[partition] = back
            else:
                # A stretch of it is read again already: the earlier start of the two
                # and the later end.
                self._replay[partition] = (max(reading[0], end), reading[1])
                self._offsets[partition] = min(self._offsets[partition], back)
        return True

    def _resume(self, partition: Partition) -> None:
        """The stretch of this partition that was read again is over: go on where
        reading was."""
        _, at = self._replay.pop(partition)
        if at is None:
            self._offsets.pop(partition, None)  # looked up again from what is saved
        else:
            self._offsets[partition] = at

    def forward(self) -> None:
        """Stop reading again: every partition goes on where it was before `rewind`."""
        for partition in list(self._replay):
            self._resume(partition)


def _span(first: int, last: int) -> str:
    return "offset %d" % (first,) if first == last else "offsets %d to %d" % (first, last)


__all__ = ["EARLIEST", "KafkaSource", "LATEST", "parse_bootstrap"]
