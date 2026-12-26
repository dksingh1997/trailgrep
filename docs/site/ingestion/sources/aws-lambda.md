---
title: "AWS Lambda logs"
description: "Connect AWS Lambda logs to Trailgrep as source type aws:lambda, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS Lambda logs

AWS Lambda function logs, through CloudWatch Logs (`aws:lambda`).

Events of this source type are stored with `_type` set to `aws:lambda`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `json_concat`: JSON objects one after another, on one line or spread over many.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Envelope**: a file holds its events in an array under `logEvents`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: the first of `time` and `timestamp` that holds a time.
- **Default key pattern**: `(^|/)\d{4}/\d{2}/\d{2}/\d{2}/[^/]+-\d+-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(\.gz)?$`. Object keys that do not match are skipped.

## Set up

1. Lambda creates the log group `/aws/lambda/<function>` the first time a function
   runs. To get structured events, set the function's **Logging configuration > Log
   format** to **JSON**; the default text format works too.
2. Create an Amazon Data Firehose stream with **Direct PUT** as its source and your
   S3 bucket as its destination. Give it a prefix of its own, for example `lambda/`.
   Leave Firehose compression off: CloudWatch Logs already compresses every batch, and
   a second layer of gzip cannot be read.
3. In **CloudWatch > Log groups** select the log group, choose **Subscription filters >
   Create Amazon Data Firehose subscription filter**, pick the stream and leave the
   filter pattern empty to send everything. The filter needs an IAM role that
   CloudWatch Logs can assume with `firehose:PutRecord` on the stream.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:lambda` with the bucket and the prefix.
   Trailgrep splits each batch into its log events and keeps the log group and log
   stream on every event. If the Firehose stream has **decompression** and **message
   extraction** turned on, the objects hold only the messages, one per line; set the
   source's format to `text` in that case.
6. Add one subscription filter per function log group. Several functions can share the
   Firehose stream; the function name stays on every event in `logGroup`.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "37250000000000000000000000000000000000000000000000000011",
  "timestamp": 1797763200100,
  "message": "START RequestId: 8f507cfc-xmpl-4697-b07a-ac58fc914c95 Version: $LATEST\n",
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "/aws/lambda/process-orders",
  "logStream": "2026/12/20/[$LATEST]0a1b2c3d4e5f60718293a4b5c6d7e8f9",
  "subscriptionFilters": [
    "trailgrep"
  ]
}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "id": "37250000000000000000000000000000000000000000000000000011",
  "timestamp": 1797763200100,
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "/aws/lambda/process-orders",
  "logStream": "2026/12/20/[$LATEST]0a1b2c3d4e5f60718293a4b5c6d7e8f9",
  "subscriptionFilters": [
    "trailgrep"
  ],
  "type": "platform.start",
  "record": {
    "requestId": "8f507cfc-xmpl-4697-b07a-ac58fc914c95",
    "version": "$LATEST"
  },
  "message": "START RequestId: 8f507cfc-xmpl-4697-b07a-ac58fc914c95 Version: $LATEST"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.error.code` | `ReferenceError`, `timeout` |
| `ecs.error.message` | `order is not defined` |
| `ecs.event.action` | `platform.start`, `platform.report` |
| `ecs.event.outcome` | `failure`, `success` |
| `ecs.event.provider` | `lambda.amazonaws.com` |
| `ecs.resource.name` | `process-orders` |
| `ecs.resource.type` | `AWS::Lambda::Function` |

## Example queries

Count `platform.start` events by `ecs.resource.name`.

```query
_type=aws:lambda type=platform.start | stats count() by ecs.resource.name
```

Count failed events by `ecs.resource.name`, most frequent first.

```query
_type=aws:lambda ecs.event.outcome=failure | stats count() by ecs.resource.name | sort -count
```

See what happened to one resource, counted by action.

```query
_type=aws:lambda ecs.resource.name=process-orders | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
