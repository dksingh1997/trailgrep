---
title: How ingestion works
description: Follow a log from a bucket, a vendor API, an HTTP sender or a stream to a searchable event, and find the page for each step.
order: 1
---

# How ingestion works

Ingestion is everything between a log leaving its source and an event you can search.
Read this page to learn which component does each step, so that you know where to look
when you set up a source, tune it or debug it. The pages after it cover one step each.

## The path of a log

Every log takes the same path, whichever way it arrives. A log that is not already in
object storage is written there first, so what gets indexed can always be read again.

```text
  log files in a bucket          vendor API           HTTP sender        Kafka, Kinesis
  (S3, GCS, Azure, folder)       (32 collectors)      (JSON, HEC)        (stream reader)
           |                          |                    |                   |
           |                     poll + cursor        token check         read + checkpoint
           |                          |                    |                   |
           |                          v                    v                   v
           |                 buffer objects: collect/<collect rule id>/....ndjson.gz
           |                          |
           v                          v
  +------------------------------------------------------------------------------+
  | index rule: prefix + key pattern -> format, compression, transform steps     |
  +------------------------------------------------------------------------------+
           |
           v
  read object -> decompress -> parse records -> transform steps -> choose event time
           |
           v
  add _time, _type, _id, _file, _ingest_time, _all
           |
           +--> detection rules see the event (streaming rules match here)
           +--> the meter counts its bytes (the _usage index)
           |
           v
  engine request (up to 2,000 events or 2 MB) -> index trailgrep-<index> in the engine
           |
           v
  file state: done | partial | failed   (connections.db, table ingest_files)
```

## The steps, and where each is explained

| Step | What happens | Page |
|---|---|---|
| Choose | You pick how the source gets to Trailgrep: the vendor's own delivery or an open-source collector first, a built-in collector as the fallback | [Open-source collectors](open-source-collectors.md) |
| Connect | You create a connection. Trailgrep creates the storage account, the collect rule and the index rule behind it | [Connections and the guided setup](connections.md) |
| Arrive | Files land in a bucket, a collector polls a vendor, a sender posts, or a stream is read | [Cloud storage](storage/index.md), [API pull collectors](api-pull.md), [HTTP push](http-push.md), [Streams](streams/index.md) |
| Match | The index rule decides which objects are read and how | [Index rules](index-rules.md) |
| Parse | The object is decompressed and split into records | [Formats and compression](formats.md) |
| Transform | The rule's steps reshape, redact and enrich each record | [Transform and enrich](../transform/index.md) |
| Time | The event time is chosen | [Timestamps](timestamps.md) |
| Index | Events go to the engine in batches, and the outcome of each object is recorded | [Replay and exactly-once behavior](replay.md) |
| Detect | Detection rules read the events as they arrive and open alerts. History read by a backfill raises none | [Detections](../detections/index.md) |
| Keep | Events that did not come from a bucket of yours are kept as objects that Trailgrep writes, forever or for a number of days that you set | [Landed objects](landed-objects.md) |
| History | Objects that were in the bucket before the connection existed are read by a backfill | [Backfill](backfill.md) |
| Watch | Each connection has a status, a delay and a volume, and a warning when the data that arrives is wrong | [Source health](source-health.md) |
| Inspect | The last records a connection could not use are kept, with the reason and the start of each one | [Rejected records](rejected-records.md) |

The source type decides the defaults for parsing, time and normalization. There is one
page per source type under [Source types](sources/index.md). For logs that have no source
type of their own, see [Custom sources](custom-sources.md).

Lists of indicators that others publish are not events. They are fetched into lookup
tables on a schedule; see [Threat feeds](threat-feeds.md).

## The shortest example

This example connects a folder of CloudTrail files, reads the files that are already
there and searches them. It ran against the server code with an in-memory search engine
while this page was written. Requests are shown as the method, the path and the JSON body.

```text
POST /v1/connections
```

```json
{
  "source_type": "aws:cloudtrail",
  "method": "s3",
  "name": "Production CloudTrail",
  "storage_account": {"type": "local", "path": "/var/log/exports/bucket"},
  "prefix": "AWSLogs/"
}
```

The answer is the connection. Its status says what happens next:

```json
{
  "id": "con_01ma9n5cg0cws9y5v6wmjp4ad3",
  "name": "Production CloudTrail",
  "source_type": "aws:cloudtrail",
  "method": "s3",
  "status": "waiting",
  "reason": "Starting. Within a minute Trailgrep reads the newest file under the bucket, when one was written in the last 24 hours. Older files are read by a backfill.",
  "state": "active",
  "index": "aws-cloudtrail",
  "index_rule_id": "ir_01ma9n5cg0qb0e79mfj8cccd3a"
}
```

A new connection reads the newest file that is already there, when it is less than a
day old, and then every object that arrives. Start a backfill for the older files:

```text
POST /v1/backfills
```

```json
{"connection_id": "con_01ma9n5cg0cws9y5v6wmjp4ad3"}
```

After the next tick of the connections service the backfill is `done` and the events can
be searched:

```query
_type=aws:cloudtrail | table _time, _id, eventName, ecs.user.name
```

```text
_time                     _id               eventName        ecs.user.name
2026-12-20T11:51:30.000Z  e81f9c2e8f85f09d  ConsoleLogin     bob
2026-12-20T11:50:01.000Z  a559af216b7d03d2  CreateAccessKey  alice
```

## What every event gets

Ingest keeps the source fields as they are and adds the reserved fields below. The
[data model](../overview/data-model.md) page explains each one.

| Field | Set from |
|---|---|
| `_time` | The event time. See [Timestamps](timestamps.md) |
| `_type` | The source type of the index rule, such as `aws:cloudtrail` |
| `_id` | 16 hexadecimal characters from the object key and the event's position in the object. See [Replay](replay.md) |
| `_file` | The key of the object the event came from |
| `_ingest_time` | When ingest processed the event |
| `ecs` | The normalized fields the source type maps, added by the `normalize` step |

A source field whose name starts with `_` is renamed with a `src` prefix (`_raw` becomes
`src_raw`), so it cannot collide with a reserved field.

## Choosing how a source arrives

| Way in | Use it when | Delay you can expect |
|---|---|---|
| Object storage with a notification queue | The vendor or cloud writes log files to an Amazon S3 bucket | Seconds after the object is written, plus the time the vendor takes to write it |
| Object storage without a queue | You cannot add bucket notifications, or the files are in Google Cloud Storage or Azure Blob Storage, whose notifications are not read | The prefix is listed once a minute. An hourly blob of Azure Monitor is read ten minutes after its hour |
| API pull | The vendor has an audit or event API and no export to a bucket | The poll interval, one minute by default |
| HTTP push | You run a forwarder, or the vendor has a webhook | The receiver answers when the events are stored; they are indexed on the next tick, ten seconds by default |
| Stream | Logs already flow through Kafka or Kinesis | The read interval, ten seconds by default |

The delays above are the intervals in the code (`DEFAULT_INTERVAL` in
`trailgrep/connections/drafts.py`). They were not measured against live cloud services.

## Limits

- One engine request holds at most 2,000 events or 2 MB. A larger object fills several
  requests.
- An object that cannot be read to its end is retried up to three times, then left as
  `failed`. See [Troubleshooting](troubleshooting.md).
- Every API pull collector is beta: each was written from the vendor's public API
  reference and tested against a fake transport only.
- A connection creates a new index with the `lean` profile unless its draft names
  another in `profile`. The profile cannot be changed once the index exists. See
  [Index profiles](index-profiles.md).
