---
title: Amazon Kinesis
description: Read an Amazon Kinesis data stream into Trailgrep shard by shard, decode CloudWatch Logs subscriptions, and check the limits, such as no KPL de-aggregation.
order: 20
---

# Amazon Kinesis

Trailgrep reads Amazon Kinesis Data Streams directly. It lists the shards of a stream,
reads each one with `GetRecords`, and writes the events to object storage. It follows
shard splits and merges, and it understands the payloads that CloudWatch Logs
subscriptions deliver.

> **Note** Status on 24 December 2026. The Kinesis reader is built to the documented
> API and tested against recorded or constructed bytes, not against the live service.
> The tests use a simulated stream with paging, shard splits and merges, expired
> iterators and throttling answers. No request was sent to AWS.

> **Warning** Records that were aggregated by the Kinesis Producer Library (KPL) are
> not de-aggregated. By default the reader stops at such a record with an error. See
> [KPL aggregation](#kpl-aggregation).

## Shortest example

```python
from trailgrep.aws.kinesis import KinesisClient, KinesisSource
from trailgrep.ingest.push import PushBuffer
from trailgrep.objstore import open_store
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import SqliteStreamState

state = SqliteStreamState("trailgrep-data/streams.sqlite")
source = KinesisSource(KinesisClient("us-east-1"), "example-security-logs", state)
buffer = PushBuffer(open_store("s3://example-trailgrep-data"), "collect", "kinesis:security")

runner = StreamRunner(source, buffer)
try:
    runner.run()
finally:
    runner.close()
```

The reader signs in the same way as the S3 connection. See
[how Trailgrep signs in](../storage/amazon-s3.md#how-trailgrep-signs-in). For what happens to
the files and what is guaranteed, see [Streams](index.md#how-a-direct-reader-works).

## IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadSecurityLogStream",
      "Effect": "Allow",
      "Action": [
        "kinesis:ListShards",
        "kinesis:GetShardIterator",
        "kinesis:GetRecords"
      ],
      "Resource": "arn:aws:kinesis:us-east-1:111122223333:stream/example-security-logs"
    }
  ]
}
```

If the stream is encrypted with your own KMS key, also allow `kms:Decrypt` on that key.

> **Note** This policy lists the three API actions the reader calls. It was not applied
> to a live stream.

## Options

| Argument | Default | Meaning |
|---|---|---|
| `client` | Required | A `KinesisClient` for the stream's region |
| `stream` | Required | The stream name |
| `state` | Required | Where positions are stored. Use `SqliteStreamState` |
| `start` | `TRIM_HORIZON` | Where to begin a stream that has no stored position. `TRIM_HORIZON` is the oldest record still retained. `LATEST` is records that arrive from now on |
| `limit` | `10000` | Records per `GetRecords` call |
| `on_aggregated` | `error` | What to do with a KPL-aggregated record: `error` or `skip` |
| `idle_seconds` | `1.0` | Pause before reading a shard again after it returned nothing |
| `busy_seconds` | `0.2` | Pause between reads of a shard that is behind. Kinesis allows five reads per second per shard |
| `refresh_seconds` | `60` | How often the shard list is read again |

## Positions and shards

- The last sequence number that was stored is kept per shard, under
  `kinesis/<stream>/<shard id>`. It is saved only after the records up to it were written
  to object storage.
- With `start="LATEST"`, the starting time is saved at the first run. A restart before
  the first record arrives continues from that time, not from the oldest record.
- When a shard is split or two shards are merged, the new shards are read only after
  their parents were read to the end. Records with the same partition key therefore
  stay in order.
- Shards that appear later are always read from their beginning, whatever `start` says,
  so nothing is skipped.
- If a stored position is older than the stream's retention, the reader continues from
  the oldest record that still exists. The records in between are gone from the stream.

## Throttling and errors

- When Kinesis answers that a shard's read throughput is exceeded, or with a server
  error, the reader waits before reading that shard again: 1 second, then 2, up to 30.
  Other shards are not affected.
- An expired shard iterator is replaced by a new one that starts after the last record
  read.
- `source.behind_ms` holds, per shard, how many milliseconds the reader is behind the
  newest record, as Kinesis reports it.

## CloudWatch Logs subscriptions

A CloudWatch Logs subscription filter that targets a Kinesis stream delivers
gzip-compressed JSON documents, each with several log events. The reader recognizes
them and produces one event per log event.

- If the log line is a JSON object, that object is the event.
- Otherwise the line is stored in `message`.
- A `cloudwatch` field is added with `logGroup`, `logStream`, `owner`, `id` and
  `timestamp`.
- `timestamp`, in milliseconds, is set from the log event when the line has none of its
  own.
- Control messages, which CloudWatch sends to test the destination, produce no events.

For the other record shapes, see [Record formats](index.md#record-formats).

## KPL aggregation

The Kinesis Producer Library can pack many user records into one Kinesis record.
Trailgrep does not unpack them. It recognizes an aggregated record by its first four bytes
and then does one of two things:

| `on_aggregated` | Behavior |
|---|---|
| `error`, the default | Raises `AggregatedRecordError`. The shard does not advance and the error repeats at every attempt, so that nothing is silently lost. Other shards continue |
| `skip` | Drops the record, counts it in `source.skipped_aggregated`, and continues. The events inside it never reach Trailgrep |

To avoid the problem, turn aggregation off in the producer, or deliver the stream to S3
with Amazon Data Firehose and let Trailgrep read the bucket. See
[Amazon S3](../storage/amazon-s3.md).

## Limits

- Not tested against live Kinesis.
- KPL-aggregated records are not de-aggregated.
- The stream is read by polling with `GetRecords`. Enhanced fan-out is not used.
- One process per stream. There is no lease table, so two processes that read the same
  stream both ingest every record.
- All shards are read from one thread, one after another. A stream with many busy
  shards can fall behind; watch `source.behind_ms`.
- The partition key, the sequence number and the arrival time of a record are not added
  to the event.
- Amazon Data Firehose streams and DynamoDB streams are different services and are not
  read.
