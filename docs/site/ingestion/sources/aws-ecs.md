---
title: "AWS ECS container logs"
description: "Connect AWS ECS container logs to Trailgrep as source type aws:ecs, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS ECS container logs

Amazon ECS container logs (`aws:ecs`).

Events of this source type are stored with `_type` set to `aws:ecs`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `json_concat`: JSON objects one after another, on one line or spread over many.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Envelope**: a file holds its events in an array under `logEvents`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: the first of `timestamp` and `date` that holds a time.
- **Default key pattern**: `(^|/)\d{4}/\d{2}/\d{2}/\d{2}/[^/]+-\d+-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(\.gz)?$`. Object keys that do not match are skipped.

## Set up

1. In the task definition give each container a log configuration with the `awslogs`
   driver and the options `awslogs-group`, `awslogs-region` and `awslogs-stream-prefix`.
   The stream prefix is what puts the container name and the task id into the log
   stream name.
2. Create an Amazon Data Firehose stream with **Direct PUT** as its source and your
   S3 bucket as its destination. Give it a prefix of its own, for example `ecs/`.
   Leave Firehose compression off: CloudWatch Logs already compresses every batch, and
   a second layer of gzip cannot be read.
3. In **CloudWatch > Log groups** select the log group, choose **Subscription filters >
   Create Amazon Data Firehose subscription filter**, pick the stream and leave the
   filter pattern empty to send everything. The filter needs an IAM role that
   CloudWatch Logs can assume with `firehose:PutRecord` on the stream.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:ecs` with the bucket and the prefix.
   Trailgrep splits each batch into its log events and keeps the log group and log
   stream on every event. If the Firehose stream has **decompression** and **message
   extraction** turned on, the objects hold only the messages, one per line; set the
   source's format to `text` in that case.
6. Tasks that use FireLens can skip CloudWatch: point the Fluent Bit `s3` or
   `kinesis_firehose` output at the same bucket and set the source's format to `jsonl`.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "37250000000000000000000000000000000000000000000000000021",
  "timestamp": 1797763500250,
  "message": "198.51.100.24 - - [20/Dec/2026:10:45:00 +0000] \"GET /cart HTTP/1.1\" 200 5120 \"-\" \"Mozilla/5.0 (X11; Linux x86_64)\"",
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "/ecs/storefront",
  "logStream": "web/nginx/0a1b2c3d4e5f60718293a4b5c6d7e8f9",
  "subscriptionFilters": [
    "trailgrep"
  ]
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `eu-west-1` |
| `ecs.event.provider` | `ecs.amazonaws.com` |
| `ecs.resource.name` | `0a1b2c3d4e5f60718293a4b5c6d7e8f9`, `9f8e7d6c5b4a39281706f5e4d3c2b1a0`, `arn:aws:ecs:eu-west-1:111122223333:task/storefront/0a1b2c...` |
| `ecs.resource.type` | `AWS::ECS::Task` |

## Example queries

Find the events about one resource.

```query
_type=aws:ecs ecs.resource.name=9f8e7d6c5b4a39281706f5e4d3c2b1a0
```

Count events by `messageType`.

```query
_type=aws:ecs | stats count() by messageType | sort -count
```

Find the events where `messageType` is `DATA_MESSAGE`.

```query
_type=aws:ecs messageType=DATA_MESSAGE
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
