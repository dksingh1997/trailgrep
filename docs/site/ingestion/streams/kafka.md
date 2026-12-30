---
title: Kafka
description: Read Kafka topics into Trailgrep with the built-in consumer, configure TLS and SASL, and check its limits, such as no consumer groups and gzip-only compression.
order: 10
---

# Kafka

Trailgrep includes a small Kafka consumer, written on the Kafka wire protocol with the
Python standard library. It reads topics partition by partition and writes the events to
object storage. No Kafka client library is installed.

> **Note** Status on 24 December 2026. The consumer is built to the documented protocol
> and tested against recorded or constructed bytes, not against a live broker. The tests
> drive it with a broker simulated in memory: several batches, a gzip batch, a damaged
> checksum, a leader change, and SASL exchanges. No real network connection or TLS
> handshake was made.

Read [the limits](#limits) before you rely on it. The two that matter most: there is no
consumer-group protocol, and only uncompressed and gzip batches can be read.

## Shortest example

```python
from trailgrep.ingest.push import PushBuffer
from trailgrep.objstore import open_store
from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import SqliteStreamState

state = SqliteStreamState("trailgrep-data/streams.sqlite")
source = KafkaSource(
    "kafka-1.example.com:9092,kafka-2.example.com:9092",
    ["audit-logs"],
    state,
    name="audit",
)
buffer = PushBuffer(open_store("s3://example-trailgrep-data"), "collect", "kafka:audit")

runner = StreamRunner(source, buffer)
try:
    runner.run()
finally:
    runner.close()
```

This connects without TLS and without sign-in, reads every partition of `audit-logs`
from the oldest record, and writes files under `collect/kafka_audit/`. For what happens
to the files and what is guaranteed, see [Streams](index.md#how-a-direct-reader-works).

## Sign in and encrypt

Pass a `KafkaSecurity` object as `security`. This example uses SCRAM over TLS:

```python
import os

from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.kafka_sasl import KafkaSecurity
from trailgrep.streams.state import SqliteStreamState

security = KafkaSecurity(
    tls=True,
    mechanism="SCRAM-SHA-512",
    username="trailgrep-reader",
    password=os.environ["KAFKA_PASSWORD"],
)
source = KafkaSource(
    "kafka-1.example.com:9093",
    ["audit-logs"],
    SqliteStreamState("trailgrep-data/streams.sqlite"),
    security=security,
)
```

| Cluster setup | `KafkaSecurity` arguments |
|---|---|
| No encryption, no sign-in | Leave `security` out |
| TLS | `tls=True` |
| TLS with a private certificate authority | `tls=True, cafile="ca.pem"` |
| Mutual TLS | `tls=True, certfile="client.pem", keyfile="client.key"` |
| SASL PLAIN | `tls=True, mechanism="PLAIN", username=..., password=...` |
| SASL SCRAM | `tls=True, mechanism="SCRAM-SHA-256"` or `"SCRAM-SHA-512"`, with `username` and `password` |
| SASL OAUTHBEARER | `tls=True, mechanism="OAUTHBEARER", token_provider=...`, a function that returns the token |
| Amazon MSK with IAM | `tls=True, mechanism="AWS_MSK_IAM", region=...`. See [Amazon MSK](amazon-msk.md) |

- PLAIN, OAUTHBEARER and MSK IAM send a secret to the broker. They are refused unless
  `tls=True`.
- SCRAM proves the password without sending it, and checks the broker's proof in return.
  A broker that asks for fewer than 4096 iterations is refused.
- The broker's certificate and host name are verified. `verify=False` turns that off;
  do not use it outside a test.
- TLS 1.2 is the oldest version accepted.
- When the broker limits how long a sign-in is valid, Trailgrep opens a new connection and
  signs in again after four fifths of that time.

The account needs permission to describe and read the topics. It needs no permission on
a consumer group, because none is used.

## Options

| Argument | Default | Meaning |
|---|---|---|
| `bootstrap` | Required | `host:port` pairs, as a list or one comma-separated string. They are used to find the cluster; after that Trailgrep talks to each partition's leader |
| `topics` | Required | The topics to read |
| `state` | Required | Where offsets are stored. Use `SqliteStreamState` |
| `name` | `default` | Part of the offset key. Give each reader of the same topics its own name when they share a state file |
| `partitions` | All | A mapping such as `{"audit-logs": [0, 1]}` to read only some partitions of a topic |
| `start` | `earliest` | Where to begin a topic this reader never read: `earliest` or `latest`. A partition that is added to the topic later is read from its oldest record with both |
| `metadata_seconds` | `60` | How often the brokers are asked which partitions the topics have. See [Offsets](#offsets) |
| `security` | None | A `KafkaSecurity` |
| `max_wait_ms` | `500` | How long a broker may hold a fetch when there is nothing to read |
| `max_bytes` | 8 MiB | Most data per fetch request |
| `partition_max_bytes` | 1 MiB | Most data per partition per fetch. It grows by itself when one batch is larger |
| `timeout` | `30` | Seconds to wait for a broker |
| `verify_crc` | `True` | Check the CRC-32C of every record batch |

## Offsets

- The next offset of each partition is stored under
  `kafka/<name>/<topic>/<partition>` in the state. The broker is never told about it.
- An offset is stored only after the records before it were written to object storage.
- With `start="latest"`, the offset found at the first run is stored at once. A restart
  therefore continues from there and does not skip what arrived while the reader was
  down.
- The reader asks the brokers which partitions its topics have every 60 seconds, and
  not only after an error. A partition that was added to a topic is found at the latest
  that long after it was made, without a restart. It is read from its oldest record,
  also with `start="latest"`: `latest` holds for the partitions the topic had when the
  reader first read it, which are written down under `kafka/<name>/<topic>/_started`.
  A topic that an earlier version began has no such note; a partition of it without a
  stored offset is read from its oldest record.
- The environment variable `TRAILGREP_KAFKA_METADATA_SECONDS` sets the 60 seconds. It is
  a number from 1 to 3600, read when the program starts. A value outside that range is
  moved to the nearest end of it, and a value that is no number counts as 60.
- If a stored offset is no longer in the log, because retention removed it, the reader
  continues from the oldest offset that still exists and writes down what it jumped
  over: the partition, the offsets and how many records they are. The note is in
  `source.gaps`, and `source.skipped_records` counts the records. A stream connection
  shows the note in its health for 24 hours and writes it to the server's log; see
  `stream_gap` in [Source health](../source-health.md#data-that-is-wrong).
- If a stored offset is past the end of the log, as it is when the topic was deleted
  and created again, the reader starts at the oldest record of the new log and says so
  in the same places. How many records the old topic still held is not known.
- To read a topic again from the start, stop the reader and use a new `name`.

## What becomes an event

The record value is decoded as described in
[Record formats](index.md#record-formats). Records with no value, which compacted topics
use as delete markers, are skipped. So are transaction markers.

The record key, the headers, the timestamp, the topic name, the partition and the offset
are not added to the event. If you need one of them, have the producer put it in the
value.

## When things go wrong

| Situation | What the reader does |
|---|---|
| The leader of a partition moves to another broker | Reads the cluster metadata again and continues from the same offset |
| A broker cannot be reached | Reads from the other brokers and tries again. Fails only when no broker answers |
| A batch uses Snappy, LZ4 or Zstandard | Reports an error that names the codec. That partition makes no progress until the cause is fixed. The other partitions continue. With `run()` they continue more slowly, because the reader pauses after each error. A stream connection reads and indexes them in every run and runs again after 10 seconds |
| A batch fails its checksum | Reports an error and reads the same offset again at the next attempt |
| A record value cannot be decoded | Skips the record, logs its offset, counts it in `source.undecodable` and adds a note to `source.gaps`. A stream connection shows the note in its health for 24 hours |
| Records were removed from the topic before they were read | Continues after them and reports how many they were. See [Offsets](#offsets) |

Errors are logged under the logger name `trailgrep.streams` and kept in
`runner.stats.last_error`. Watch that value: a reader that is stuck on one partition
keeps running and does not exit. A stream connection with such a partition is
`failing`, and its health names the partition's error.

## Limits

- Not tested against a live broker. No real TLS handshake was made.
- **No consumer groups.** The group protocol is not built. Nothing rebalances, and the
  reader's lag does not appear in Kafka's consumer-group tools. To share the work, start
  several processes and give each its own `partitions` and its own state file.
- **Gzip and uncompressed batches only.** Snappy, LZ4 and Zstandard need code that the
  Python standard library does not have. Set `compression.type` to `gzip` or `none` on
  the producer or the topic, or land the topic in object storage with a sink connector
  and let Trailgrep read the files. See [Cloud storage](../storage/index.md).
- **Transactions are not interpreted.** The reader uses the `read_uncommitted` isolation
  level. Records from aborted transactions are delivered like any other.
- Message formats 0 and 1, from before Kafka 0.11, are refused.
- The reader uses request versions that Kafka 0.11 introduced and Kafka 4.0 still
  accepts. SASL needs Kafka 1.0 or later. No broker version was tried.
- A partition that is added to a topic is not read in the first seconds after it was
  made: the reader finds it when it next asks the brokers for the partitions, at most
  60 seconds later. Nothing of it is skipped.
- With `start="latest"`, a partition that had no leader when the reader first read the
  topic begins at its end once it has a leader. Records written to it in the seconds
  between are not read.
- Kerberos (GSSAPI) is not built.
- Checksums are verified in pure Python. One megabyte of batch data took 0.073 seconds
  on the development machine, about 14 MB per second on one core. `verify_crc=False`
  skips the check.
- Avro, Protobuf and schema-registry framing are not decoded.
