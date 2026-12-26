"""Amazon Kinesis Data Streams: a client, and a source that reads every shard.

`KinesisClient` covers ListShards, GetShardIterator and GetRecords. `KinesisSource` runs
a GetRecords loop per shard, remembers how far each shard was read through a
`StreamState`, follows shard splits and merges (a child shard is read only after its
parents are finished, so the order per partition key is kept), and backs off when a
shard's read throughput is exceeded.

Limits, stated plainly:

- Records aggregated by the Kinesis Producer Library (KPL) are **not** de-aggregated.
  Such a record is detected by its header and, by default, stops the source with an
  error instead of being indexed as garbage.
- Polling only: enhanced fan-out (SubscribeToShard) is not used.
- One process per stream: there is no lease table to share shards between consumers.
"""

from __future__ import annotations

import base64
import binascii
import logging
import time
from typing import Any, Callable, Dict, List, Optional

from trailgrep.streams.decode import DecodeError, decode_payload
from trailgrep.streams.state import StreamBatch

from .jsonapi import AwsApiError, JsonClient

log = logging.getLogger("trailgrep.aws.kinesis")

KPL_MAGIC = b"\xf3\x89\x9a\xc2"
SHARD_END = "SHARD_END"
AT_TIMESTAMP = "AT_TIMESTAMP:"
MAX_BACKOFF = 30.0


class AggregatedRecordError(Exception):
    """A record was packed by the Kinesis Producer Library, which is not supported."""


class KinesisClient(object):
    """The three Kinesis Data Streams calls a consumer needs.

    Arguments as for `JsonClient`: region, credentials, endpoint, transport, ...
    """

    def __init__(self, region: Optional[str] = None, **options: Any):
        self._api = JsonClient("kinesis", "Kinesis_20131202", "1.1", region=region, **options)

    def __repr__(self) -> str:
        return "KinesisClient(region=%r)" % (self._api.region,)

    def list_shards(self, stream: str) -> List[Dict[str, Any]]:
        """Every shard of a stream, open and closed, across all pages."""
        shards: List[Dict[str, Any]] = []
        payload: Dict[str, Any] = {"StreamName": stream}
        while True:
            reply = self._api.call("ListShards", payload)
            shards.extend(reply.get("Shards") or [])
            token = reply.get("NextToken")
            if not token:
                return shards
            payload = {"NextToken": token}  # the stream name may not be repeated

    def get_shard_iterator(self, stream: str, shard_id: str, iterator_type: str,
                           sequence_number: Optional[str] = None,
                           timestamp: Optional[float] = None) -> str:
        """An iterator for one shard.

        iterator_type: `TRIM_HORIZON`, `LATEST`, `AT_SEQUENCE_NUMBER`,
            `AFTER_SEQUENCE_NUMBER` (both need `sequence_number`) or `AT_TIMESTAMP`
            (needs `timestamp`, epoch seconds).
        """
        payload: Dict[str, Any] = {"StreamName": stream, "ShardId": shard_id,
                                   "ShardIteratorType": iterator_type}
        if sequence_number is not None:
            payload["StartingSequenceNumber"] = sequence_number
        if timestamp is not None:
            payload["Timestamp"] = timestamp
        return self._api.call("GetShardIterator", payload)["ShardIterator"]

    def get_records(self, iterator: str, limit: int = 10000, retry: bool = True
                    ) -> Dict[str, Any]:
        """Records after an iterator.

        The reply has `Records` (each with `SequenceNumber`, `PartitionKey` and `Data`
        already base64-decoded to bytes), `NextShardIterator` (absent once a closed
        shard is read to its end), `MillisBehindLatest` and `ChildShards`.
        retry: pass False to get a throughput error at once and schedule the retry
            yourself.
        """
        reply = self._api.call("GetRecords", {"ShardIterator": iterator, "Limit": int(limit)},
                               retry=retry)
        for record in reply.get("Records") or []:
            try:
                record["Data"] = base64.b64decode(record.get("Data") or "")
            except (binascii.Error, ValueError):
                raise AwsApiError("InvalidReply", "a record's data is not base64", 200)
        return reply


def decode_record(data: bytes) -> List[Dict[str, Any]]:
    """The events in one Kinesis record: JSON, lines of JSON, or a CloudWatch Logs
    subscription payload, each optionally gzip-compressed.

    Raises AggregatedRecordError for a KPL-aggregated record.
    """
    if data[:4] == KPL_MAGIC:
        raise AggregatedRecordError(
            "the record is aggregated by the Kinesis Producer Library, which Trailgrep does "
            "not de-aggregate; turn aggregation off in the producer (AggregationEnabled="
            "false) or deliver the stream to S3 with Amazon Data Firehose")
    return decode_payload(data)


class _Shard(object):
    """Reading state of one shard."""

    __slots__ = ("shard_id", "parents", "iterator", "position", "not_before", "backoff",
                 "done")

    def __init__(self, shard_id: str, parents: List[str]):
        self.shard_id = shard_id
        self.parents = parents
        self.iterator: Optional[str] = None
        self.position: Optional[str] = None  # last value handed out in a batch
        self.not_before = 0.0
        self.backoff = 0.0
        self.done = False


class KinesisSource(object):
    """Reads every shard of one stream and yields batches for `StreamRunner`.

    state: a `StreamState`; positions are stored under `kinesis/<stream>/<shard id>`.
    start: where to begin a stream that has no stored position: `TRIM_HORIZON` (the
        oldest record still retained) or `LATEST` (only records that arrive from now
        on). Shards that appear later, after a split or merge, are always read from
        their beginning, so nothing is skipped.
    limit: records per GetRecords call (at most 10000).
    on_aggregated: `error` (stop with AggregatedRecordError) or `skip` (count the record
        in `skipped_aggregated` and move on) when a KPL-aggregated record turns up.
    idle_seconds: pause before polling a shard again after it returned nothing.
    busy_seconds: pause between calls while catching up (Kinesis allows five reads per
        second per shard).
    refresh_seconds: how often the shard list is read again.

    Delivery is at-least-once: after a restart the source resumes from the last
    committed position, so records read but not yet committed are read again.
    """

    def __init__(self, client: KinesisClient, stream: str, state: Any,
                 start: str = "TRIM_HORIZON", limit: int = 10000,
                 on_aggregated: str = "error", idle_seconds: float = 1.0,
                 busy_seconds: float = 0.2, refresh_seconds: float = 60.0,
                 clock: Callable[[], float] = time.time,
                 decode: Callable[[bytes], List[Dict[str, Any]]] = decode_record):
        if start not in ("TRIM_HORIZON", "LATEST"):
            raise ValueError("start must be TRIM_HORIZON or LATEST: %r" % (start,))
        if on_aggregated not in ("error", "skip"):
            raise ValueError("on_aggregated must be error or skip: %r" % (on_aggregated,))
        self.client = client
        self.stream = stream
        self.state = state
        self.start = start
        self.limit = max(1, min(10000, int(limit)))
        self.on_aggregated = on_aggregated
        self.idle_seconds = idle_seconds
        self.busy_seconds = busy_seconds
        self.refresh_seconds = refresh_seconds
        self._clock = clock
        self._decode = decode
        self._shards: Dict[str, _Shard] = {}
        self._listed_at: Optional[float] = None
        self._stale = True
        self._deferred: Optional[Exception] = None
        self.skipped_aggregated = 0
        self.undecodable = 0
        self.behind_ms: Dict[str, int] = {}

    def __repr__(self) -> str:
        return "KinesisSource(%r)" % (self.stream,)

    def _key(self, shard_id: str) -> str:
        return "kinesis/%s/%s" % (self.stream, shard_id)

    def _refresh(self, now: float) -> None:
        """Read the shard list and start tracking shards that are new."""
        listing = self.client.list_shards(self.stream)
        known = set(item["ShardId"] for item in listing)
        started_key = self._key("_started")
        first_run = self.state.get(started_key) is None
        initial: Dict[str, str] = {}
        for item in listing:
            shard_id = item["ShardId"]
            if shard_id in self._shards:
                continue
            # A parent that is no longer listed has aged out; nothing is left to wait for.
            parents = [parent for parent in (item.get("ParentShardId"),
                                             item.get("AdjacentParentShardId"))
                       if parent and parent in known]
            shard = _Shard(shard_id, parents)
            saved = self.state.get(self._key(shard_id))
            if saved is None and first_run and self.start == "LATEST":
                closed = (item.get("SequenceNumberRange") or {}).get("EndingSequenceNumber")
                # "Latest" is pinned to a time, so a restart before the first record
                # arrives resumes from the same point instead of the oldest record.
                saved = SHARD_END if closed else AT_TIMESTAMP + repr(now)
                initial[self._key(shard_id)] = saved
            shard.position = saved
            shard.done = saved == SHARD_END
            self._shards[shard_id] = shard
        if first_run:
            initial[started_key] = "1"
            self.state.put_many(initial)
        for shard_id in [s for s in self._shards if s not in known]:
            del self._shards[shard_id]  # aged out of the stream
            self.behind_ms.pop(shard_id, None)
        self._listed_at = now
        self._stale = False

    def _ready(self, shard: _Shard) -> bool:
        return all(self._shards[parent].done for parent in shard.parents
                   if parent in self._shards)

    def _open(self, shard: _Shard) -> str:
        position = shard.position
        if position is None:
            return self.client.get_shard_iterator(self.stream, shard.shard_id, "TRIM_HORIZON")
        if position.startswith(AT_TIMESTAMP):
            return self.client.get_shard_iterator(
                self.stream, shard.shard_id, "AT_TIMESTAMP",
                timestamp=float(position[len(AT_TIMESTAMP):]))
        try:
            return self.client.get_shard_iterator(
                self.stream, shard.shard_id, "AFTER_SEQUENCE_NUMBER", sequence_number=position)
        except AwsApiError as err:
            if err.code != "InvalidArgumentException":
                raise
            log.warning("stored position of shard %s is no longer valid (%s); reading the "
                        "shard from its oldest record", shard.shard_id, err.message)
            return self.client.get_shard_iterator(self.stream, shard.shard_id, "TRIM_HORIZON")

    def _slow_down(self, shard: _Shard, now: float, why: str) -> None:
        shard.backoff = min(MAX_BACKOFF, max(1.0, shard.backoff * 2))
        shard.not_before = now + shard.backoff
        log.info("shard %s: %s; next read in %.0fs", shard.shard_id, why, shard.backoff)

    def _read(self, shard: _Shard, now: float) -> Optional[StreamBatch]:
        from .http import TransportError
        try:
            if shard.iterator is None:
                shard.iterator = self._open(shard)
            reply = self.client.get_records(shard.iterator, self.limit, retry=False)
        except AwsApiError as err:
            if err.code == "ExpiredIteratorException":
                shard.iterator = None  # a new one is opened from the last position
                return None
            if err.throttled or err.status >= 500:
                self._slow_down(shard, now, err.code)
                return None
            raise
        except TransportError as err:
            self._slow_down(shard, now, str(err))
            return None
        shard.backoff = 0.0
        records = reply.get("Records") or []
        events: List[Dict[str, Any]] = []
        last = None
        for record in records:
            try:
                events.extend(self._decode(record["Data"]))
            except AggregatedRecordError:
                if self.on_aggregated == "error":
                    raise  # nothing was advanced: the same records are read again
                self.skipped_aggregated += 1
            except DecodeError as err:
                self.undecodable += 1
                log.warning("shard %s record %s skipped: %s", shard.shard_id,
                            record.get("SequenceNumber"), err)
            last = record.get("SequenceNumber")
        key = self._key(shard.shard_id)
        positions: Dict[str, str] = {}
        following = reply.get("NextShardIterator")
        self.behind_ms[shard.shard_id] = int(reply.get("MillisBehindLatest") or 0)
        if not following:
            # A closed shard read to its end: its children may start now.
            shard.done, shard.iterator, shard.position = True, None, SHARD_END
            positions[key] = SHARD_END
            self._stale = True
        else:
            shard.iterator = following
            if last:
                shard.position = last
                positions[key] = last
            catching_up = bool(records) and self.behind_ms[shard.shard_id] > 0
            shard.not_before = now + (self.busy_seconds if catching_up else self.idle_seconds)
        if not events and not positions:
            return None
        return StreamBatch(events, positions)

    def poll(self) -> List[StreamBatch]:
        """Read once from every shard that is due. Returns the batches, oldest shard first.

        When a shard fails after other shards were read, their batches are returned and
        the failure is raised by the next call, so no batch that was read is dropped.
        """
        if self._deferred is not None:
            problem, self._deferred = self._deferred, None
            raise problem
        now = self._clock()
        if (self._stale or self._listed_at is None
                or now - self._listed_at >= self.refresh_seconds):
            self._refresh(now)
        batches: List[StreamBatch] = []
        for shard_id in sorted(self._shards):
            shard = self._shards[shard_id]
            if shard.done or shard.not_before > now or not self._ready(shard):
                continue
            try:
                batch = self._read(shard, now)
            except Exception as err:
                if not batches:
                    raise
                # Shards read earlier in this round have already moved on. Hand their
                # batches over now and report this shard's failure at the next poll.
                self._deferred = err
                break
            if batch is not None:
                batches.append(batch)
        return batches

    def commit(self, positions: Dict[str, str]) -> None:
        """Durably record positions whose events are safely stored."""
        if positions:
            self.state.put_many(positions)

    def close(self) -> None:
        """Nothing to release: every call is its own HTTPS request."""


__all__ = ["AT_TIMESTAMP", "AggregatedRecordError", "KPL_MAGIC", "KinesisClient",
           "KinesisSource", "SHARD_END", "decode_record"]
