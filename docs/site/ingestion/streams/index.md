---
title: Streams
description: Bring events from Kafka, Amazon Kinesis, Amazon MSK, Confluent Cloud, Redpanda and Cribl into Trailgrep, and choose between reading the stream directly and landing it in object storage.
order: 1
---

# Streams

Some logs never touch a bucket. They travel through Kafka or Amazon Kinesis, or through
a pipeline tool such as Cribl. This section explains how to get them into Trailgrep, what
is guaranteed on the way, and where the direct readers stop working.

> **Note** Status on 24 December 2026. The Kafka and Kinesis readers are built to the
> documented protocols and tested against recorded or constructed bytes, not against a
> live broker or the live service. The server runs them as stream connections, made
> through the API or from a file the server reads; see
> [Run a reader on the server](#run-a-reader-on-the-server). The Python examples in this
> section show the same readers on their own.

## Three ways in

| Way | How it works | Choose it when |
|---|---|---|
| Read the stream directly | Trailgrep connects to the brokers or to Kinesis, reads records and writes them to object storage | You want no extra component, and the [limits](#limits) do not affect you |
| Land the stream in object storage | A sink that you already run writes files to a bucket, and Trailgrep reads the bucket | Topics use Snappy, LZ4 or Zstandard, producers use KPL aggregation, or you need consumer groups |
| Push over HTTP | The pipeline tool posts events to a Trailgrep receiver | The tool has an HTTP output, as Cribl does |

| Source | Page |
|---|---|
| Apache Kafka and anything that speaks its protocol | [Kafka](kafka.md) |
| Amazon Kinesis Data Streams, including CloudWatch Logs subscriptions | [Amazon Kinesis](amazon-kinesis.md) |
| Amazon MSK, with IAM or SCRAM sign-in | [Amazon MSK](amazon-msk.md) |
| Confluent Cloud | [Confluent Cloud](confluent-cloud.md) |
| Redpanda | [Redpanda](redpanda.md) |
| Cribl Stream and Cribl Edge | [Cribl](cribl.md) |

## Shortest example

Read one Kafka topic and write its events to a bucket:

```python
from trailgrep.ingest.push import PushBuffer
from trailgrep.objstore import open_store
from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import SqliteStreamState

state = SqliteStreamState("trailgrep-data/streams.sqlite")
source = KafkaSource("kafka-1.example.com:9092", ["audit-logs"], state, name="audit")
buffer = PushBuffer(open_store("s3://example-trailgrep-data"), "collect", "kafka:audit")

runner = StreamRunner(source, buffer)
try:
    runner.run()
finally:
    runner.close()
```

`run()` does not return. Stop it with Ctrl+C, or pass it a `threading.Event` as `stop`
and set the event from another thread.

The Python examples in this section are run by the test suite up to their first network
connection. What happens after that is covered by tests against simulated brokers and
services, not by the examples themselves.

## Run a reader on the server

A stream connection is a reader that the server keeps running. It is made like any
other [connection](../connections.md): `GET /v1/sources/{id}` lists the fields,
`POST /v1/connections/test` lists the shards of the stream or the partitions of each
topic, and `POST /v1/connections` saves it.

```json
{
  "source_type": "kubernetes:audit",
  "method": "stream",
  "name": "Cluster audit stream",
  "config": {
    "kind": "kinesis",
    "stream": "cluster-audit",
    "region": "us-east-1",
    "role_arn": "arn:aws:iam::111122223333:role/trailgrep-stream-read",
    "start": "latest"
  }
}
```

| `config` field | Applies to | Meaning |
|---|---|---|
| `kind` | all | `kinesis` or `kafka`. Required |
| `stream` | Kinesis | The name of the data stream. Required |
| `region` | Kinesis, MSK with IAM | The region of the stream |
| `role_arn` | Kinesis | A role Trailgrep may assume to read the stream |
| `external_id` | Kinesis | Only when the role's trust policy has a condition on `sts:ExternalId` |
| `bootstrap` | Kafka | `host:port` pairs separated by commas. Required |
| `topics` | Kafka | Topic names separated by commas. Required |
| `mechanism`, `username`, `password` | Kafka | `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512` or `AWS_MSK_IAM`, and the sign-in for the first three |
| `start` | all | Where a stream without a stored position begins: `latest` (records that arrive from now on, the default) or `earliest` (everything the stream still holds) |

The server can also keep readers going without an API call. Set the environment
variable `TRAILGREP_STREAMS_FILE` to the path of a YAML file:

```text
streams:
  - name: Firewall stream
    source_type: custom:json
    index: firewall
    kind: kinesis
    stream: firewall-logs
    region: us-east-1
    role_arn: arn:aws:iam::111122223333:role/trailgrep-stream-read
  - name: Audit topic
    kind: kafka
    bootstrap: kafka-1.example.com:9092
    topics: audit-logs
    mechanism: SCRAM-SHA-512
    username: trailgrep
    password_env: KAFKA_PASSWORD
```

- `name` identifies the entry. Once a minute the server creates a connection for an
  entry that has none and changes the connection when the entry changes.
- A field that ends in `_env` names an environment variable that holds the value, so a
  password stays out of the file.
- The connection appears in `GET /v1/connections` with `"managed_by": "configuration"`,
  with its health like any other.
- Removing an entry does not delete its connection. Delete it through the API, so that
  a line removed by mistake cannot drop a reader's position.
- An entry that cannot be used is logged once and tried again. The others keep running.

## How a direct reader works

1. A source reads records from the stream. `KafkaSource` reads Kafka partitions, and
   `KinesisSource` reads Kinesis shards.
2. Each record is decoded into one or more events. See
   [Record formats](#record-formats).
3. `StreamRunner` hands the events to a `PushBuffer`. The buffer writes a
   gzip-compressed file of newline-delimited JSON to the object store once it holds
   8 MiB of events or the oldest event is 5 seconds old.
4. After a file is written, the runner saves the stream positions that the file covers
   in a `StreamState`.
5. An index rule on that prefix indexes the files, like any other log files. Your logs
   are in object storage before they are in the index.

The files are named like this, with the time in UTC:

```text
collect/kafka_audit/2026/12/24/09/0b1c6a52-4f0e-4c58-9d8e-3c3f1a2b7d10.ndjson.gz
```

The first part is the prefix you gave the buffer. The second is the source name, with
characters other than letters, digits, `.`, `_` and `-` replaced by `_`.

## What is guaranteed

- **At least once.** A position is saved only after the file that holds its events was
  written. If the process stops in between, those events are read and written again
  after the restart. Nothing is skipped. Expect duplicates after a crash.
- **Back-pressure.** When the object store refuses a write, the runner stops reading the
  stream and tries the write again, waiting 2 seconds, then 4, and so on up to 60. What
  it holds in memory is limited to the buffer plus one round of reading.
- **Errors are retried, not fatal.** When the stream cannot be read, `run()` logs the
  error, keeps it in `runner.stats.last_error`, waits and tries again.
- **Order** is kept within one Kafka partition and within one Kinesis shard, not across
  them.

A reader that the server runs as a stream connection does more:

- **A normal stop stores nothing twice.** One read can hold more than a file takes, so
  a file is written in the middle of a read whose position cannot be saved yet.
  Trailgrep writes down which events of that read are in a file already. When the store
  refuses the next write and the server is stopped, the read comes again after the
  start, and those events are left out of it.
- **One partition that cannot be read does not hold up the others.** The files that
  wait are indexed in every run, also in a run that could not read the stream. The run
  still fails and names the partition, so the connection is not `healthy`. While the
  other partitions deliver events, the connection runs again after 10 seconds, however
  long the one partition stays unreadable.
- **Records that were never read are reported.** When the stream dropped records before
  Trailgrep read them, or a record could not be decoded, the connection is `warning`
  for 24 hours and the server's log has one line for each case. See `stream_gap` in
  [Source health](../source-health.md#data-that-is-wrong).
- **A file that is lost before it is indexed is read again** from a Kafka topic that
  still holds its records. See
  [Landed objects](../landed-objects.md#a-landed-object-that-is-lost-before-it-is-indexed).

The last three hold for Kafka. For Kinesis see the [limits](#limits).

## Positions

Positions are kept by Trailgrep, not by the stream service. `SqliteStreamState` stores them
in a SQLite file and commits each write to disk before it returns.

| Key | Value |
|---|---|
| `kafka/<name>/<topic>/<partition>` | The next offset to read |
| `kafka/<name>/<topic>/_started` | The partitions the topic had when a reader with `start="latest"` first read it |
| `kinesis/<stream>/<shard id>` | The last sequence number that was stored, or a marker that the shard was read to its end |
| `runner/ahead` | The events of a read that is not stored whole yet and that a file holds already |
| `runner/objects/<file>` | For a file that the server has not indexed yet: its events, and the positions before and after them in the stream |
| `runner/gaps` | Notes about records that were never read, until the health of the connection has them |

The three `runner` keys hold 16 characters for each event. A reader that the server
runs keeps all its keys under the id of its connection.

Keep the file. If you delete it, each source starts again from its configured starting
point. One process should own a given file. Two processes that read the same partitions
would overwrite each other's positions and both would ingest every event.

## Record formats

A record is a sequence of bytes. The readers accept these shapes:

| Record content | Result |
|---|---|
| One JSON object | One event |
| A JSON array | One event per element |
| JSON objects separated by newlines | One event per line |
| Any of the above, gzip-compressed | The same, after decompression |
| A CloudWatch Logs subscription payload | One event per log event. See [Amazon Kinesis](amazon-kinesis.md#cloudwatch-logs-subscriptions) |
| Other text | One event per line, with the text in `message` |

Bytes that are not valid UTF-8 are replaced by the Unicode replacement character. A
record that is damaged gzip, or that would decompress to more than 64 MiB, is skipped,
logged and counted in the source's `undecodable` attribute. For a Kafka reader that the
server runs, the health of the connection says so as well.

Avro, Protobuf and schema-registry framing are not decoded. Such a record becomes
unreadable text in `message`.

A JSON record can hold text that is not valid Unicode: half of a surrogate pair,
written as `"\ud83d"`, which is what is left of an emoji that was cut in two. Such an
event cannot be written to a file, now or on any later try. The runner leaves it out,
counts it in `runner.stats.not_writable`, and goes on: the other events of the read
are stored and the position moves past it. A reader that the server runs keeps the
event in the connection's [rejected records](../rejected-records.md) as
`record_not_writable`. Before, the runner took the failed write for a store that
refuses writes and tried the same event again for ever.

## Limits

| Limit | Affects | What to do |
|---|---|---|
| Not tested against a live broker or service | Everything here | Try it on a test topic first |
| The streams file is read from the environment variable only; the server's configuration file has no setting for it yet | Readers started by the server | Set the variable where the server starts |
| No consumer-group protocol. Partitions are assigned by hand and offsets live in Trailgrep | Kafka, MSK, Confluent Cloud, Redpanda | Run one process per set of partitions |
| Only uncompressed and gzip record batches. Snappy, LZ4 and Zstandard are refused with an error that names the codec | Kafka, MSK, Confluent Cloud, Redpanda | Set the topic or producer to gzip or none, or land the topic in object storage |
| Records aggregated by the Kinesis Producer Library are not split apart | Kinesis | Turn aggregation off, or deliver through Firehose to S3 |
| Transactions are not interpreted. Records of aborted transactions are delivered | Kafka | Avoid transactional producers on these topics |
| Kinesis is read by polling. Enhanced fan-out and lease tables are not built | Kinesis | Run one process per stream |
| A shard that cannot be read stops the shards that are read after it. A record that is skipped, and a stored position that Kinesis no longer accepts, are logged and not shown in the health of the connection. A lost file is not read again from the stream | Kinesis | Watch the server's log, and see [Landed objects](../landed-objects.md#a-landed-object-that-is-lost-before-it-is-indexed) |
| Record keys, headers and broker timestamps are not copied into events | Kafka | Put what you need into the record value |
| Batch checksums are verified in pure Python, at about 14 MB of batch data per second on one core, measured on a laptop | Kafka | Split partitions across processes, or set `verify_crc=False` |
| Kerberos (GSSAPI) sign-in is not built | Kafka | Use SCRAM, PLAIN over TLS, or mutual TLS |
