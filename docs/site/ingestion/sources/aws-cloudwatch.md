---
title: "AWS CloudWatch Logs"
description: "Connect AWS CloudWatch Logs to Trailgrep as source type aws:cloudwatch, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS CloudWatch Logs

Any CloudWatch Logs log group, delivered through Firehose to S3 (`aws:cloudwatch`).

Events of this source type are stored with `_type` set to `aws:cloudwatch`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `json_concat`: JSON objects one after another, on one line or spread over many.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Envelope**: a file holds its events in an array under `logEvents`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: `(^|/)\d{4}/\d{2}/\d{2}/\d{2}/[^/]+-\d+-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(\.gz)?$`. Object keys that do not match are skipped.

## Set up

1. Decide which log groups to send. Each log group that should be searchable needs a
   subscription filter; several log groups can share one Firehose stream.
2. Create an Amazon Data Firehose stream with **Direct PUT** as its source and your
   S3 bucket as its destination. Give it a prefix of its own, for example `cloudwatch/`.
   Leave Firehose compression off: CloudWatch Logs already compresses every batch, and
   a second layer of gzip cannot be read.
3. In **CloudWatch > Log groups** select the log group, choose **Subscription filters >
   Create Amazon Data Firehose subscription filter**, pick the stream and leave the
   filter pattern empty to send everything. The filter needs an IAM role that
   CloudWatch Logs can assume with `firehose:PutRecord` on the stream.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:cloudwatch` with the bucket and the prefix.
   Trailgrep splits each batch into its log events and keeps the log group and log
   stream on every event. If the Firehose stream has **decompression** and **message
   extraction** turned on, the objects hold only the messages, one per line; set the
   source's format to `text` in that case.
6. Use a more specific source type when there is one: `aws:eksaudit` for EKS control
   plane logs, `aws:lambda` for Lambda functions, `aws:ecs` for ECS containers and
   `aws:rdsaudit` for database audit logs.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "31953106606966983378809025079804211143289615424298221568",
  "timestamp": 1432826855000,
  "message": "{\"eventVersion\":\"1.03\",\"userIdentity\":{\"type\":\"Root\",\"principalId\":\"111122223333\",\"arn\":\"arn:aws:iam::111122223333:root\",\"accountId\":\"111122223333\"},\"eventTime\":\"2015-05-28T15:27:35Z\",\"eventSource\":\"signin.amazonaws.com\",\"eventName\":\"ConsoleLogin\",\"awsRegion\":\"us-east-1\",\"sourceIPAddress\":\"203.0.113.80\",\"userAgent\":\"Mozilla/5.0\",\"errorMessage\":\"Failed authentication\",\"requestParameters\":null,\"responseElements\":{\"ConsoleLogin\":\"Failure\"},\"eventType\":\"AwsConsoleSignIn\",\"recipientAccountId\":\"111122223333\"}",
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "CloudTrail/logs",
  "logStream": "111122223333_CloudTrail/logs_us-east-1",
  "subscriptionFilters": [
    "trailgrep"
  ]
}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "id": "31953106606966983378809025079804211143289615424298221568",
  "timestamp": 1432826855000,
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "CloudTrail/logs",
  "logStream": "111122223333_CloudTrail/logs_us-east-1",
  "subscriptionFilters": [
    "trailgrep"
  ],
  "message": {
    "eventVersion": "1.03",
    "userIdentity": {
      "type": "Root",
      "principalId": "111122223333",
      "arn": "arn:aws:iam::111122223333:root",
      "accountId": "111122223333"
    },
    "eventTime": "2015-05-28T15:27:35Z",
    "eventSource": "signin.amazonaws.com",
    "eventName": "ConsoleLogin",
    "awsRegion": "us-east-1",
    "sourceIPAddress": "203.0.113.80",
    "userAgent": "Mozilla/5.0",
    "errorMessage": "Failed authentication",
    "requestParameters": null,
    "responseElements": {
      "ConsoleLogin": "Failure"
    },
    "eventType": "AwsConsoleSignIn",
    "recipientAccountId": "111122223333"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `us-east-1` |
| `ecs.error.message` | `Failed authentication` |
| `ecs.event.action` | `ConsoleLogin`, `CONTROL_MESSAGE` |
| `ecs.event.outcome` | `failure` |
| `ecs.event.provider` | `signin.amazonaws.com`, `logs.amazonaws.com` |
| `ecs.resource.name` | `/app/payments/api` |
| `ecs.resource.type` | `AWS::Logs::LogGroup` |
| `ecs.source.ip` | `203.0.113.80` |
| `ecs.user.id` | `arn:aws:iam::111122223333:root` |
| `ecs.user.name` | `root` |
| `ecs.user_agent.original` | `Mozilla/5.0` |

## Example queries

Count `ConsoleLogin` events by `message.sourceIPAddress`.

```query
_type=aws:cloudwatch message.eventName=ConsoleLogin | stats count() by message.sourceIPAddress
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=aws:cloudwatch ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=aws:cloudwatch ecs.user.name=root | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
