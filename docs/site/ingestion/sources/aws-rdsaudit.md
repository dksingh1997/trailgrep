---
title: "AWS Aurora and RDS audit logs"
description: "Connect AWS Aurora and RDS audit logs to Trailgrep as source type aws:rdsaudit, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS Aurora and RDS audit logs

Amazon Aurora and RDS database audit logs (`aws:rdsaudit`).

Events of this source type are stored with `_type` set to `aws:rdsaudit`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `json_concat`: JSON objects one after another, on one line or spread over many.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Envelope**: a file holds its events in an array under `logEvents`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: `(^|/)\d{4}/\d{2}/\d{2}/\d{2}/[^/]+-\d+-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(\.gz)?$`. Object keys that do not match are skipped.

## Set up

1. Turn auditing on. Aurora MySQL: set `server_audit_logging` to `1` and
   `server_audit_events` (for example `CONNECT,QUERY_DCL,QUERY_DDL`) in the cluster
   parameter group. RDS for MySQL or MariaDB: add the `MARIADB_AUDIT_PLUGIN` option to
   the option group. PostgreSQL: add `pgaudit` to `shared_preload_libraries`, set
   `pgaudit.log`, and run `CREATE EXTENSION pgaudit`.
2. Modify the cluster or instance and, under **Log exports**, publish the **Audit log**
   (the **PostgreSQL log** for pgAudit) to CloudWatch Logs. The log group is named
   `/aws/rds/cluster/<cluster>/audit` or `/aws/rds/instance/<instance>/audit`.
3. Create an Amazon Data Firehose stream with **Direct PUT** as its source and your
   S3 bucket as its destination. Give it a prefix of its own, for example `rds-audit/`.
   Leave Firehose compression off: CloudWatch Logs already compresses every batch, and
   a second layer of gzip cannot be read.
4. In **CloudWatch > Log groups** select the log group, choose **Subscription filters >
   Create Amazon Data Firehose subscription filter**, pick the stream and leave the
   filter pattern empty to send everything. The filter needs an IAM role that
   CloudWatch Logs can assume with `firehose:PutRecord` on the stream.
5. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
6. In Trailgrep add an S3 source of type `aws:rdsaudit` with the bucket and the prefix.
   Trailgrep splits each batch into its log events and keeps the log group and log
   stream on every event. If the Firehose stream has **decompression** and **message
   extraction** turned on, the objects hold only the messages, one per line; set the
   source's format to `text` in that case.
7. Logging every query is expensive on a busy database. Start with connections and
   schema or permission changes, then widen the event list if you need more.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "37250000000000000000000000000000000000000000000000000031",
  "timestamp": 1797763800123,
  "message": "1797763800123456,orders-instance-1,app_rw,198.51.100.24,4821,90122,QUERY,orders,'GRANT ALL PRIVILEGES ON orders.* TO \\'reporting\\'@\\'%\\'',0",
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "/aws/rds/cluster/orders-cluster/audit",
  "logStream": "orders-instance-1",
  "subscriptionFilters": [
    "trailgrep"
  ]
}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "id": "37250000000000000000000000000000000000000000000000000031",
  "timestamp": 1797763800123456,
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "/aws/rds/cluster/orders-cluster/audit",
  "logStream": "orders-instance-1",
  "subscriptionFilters": [
    "trailgrep"
  ],
  "serverhost": "orders-instance-1",
  "username": "app_rw",
  "host": "198.51.100.24",
  "connectionid": 4821,
  "queryid": 90122,
  "operation": "QUERY",
  "database": "orders",
  "object": "GRANT ALL PRIVILEGES ON orders.* TO 'reporting'@'%'",
  "retcode": 0
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.error.code` | `1045` |
| `ecs.event.action` | `QUERY`, `FAILED_CONNECT`, `GRANT` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `rds.amazonaws.com` |
| `ecs.resource.name` | `orders`, `orders-cluster`, `billing` |
| `ecs.resource.type` | `database`, `cluster`, `table` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.source.port` | `51822` |
| `ecs.user.name` | `app_rw`, `root`, `admin` |

## Example queries

Count `QUERY` events by `host`.

```query
_type=aws:rdsaudit operation=QUERY | stats count() by host
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=aws:rdsaudit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=aws:rdsaudit ecs.user.name=ledger_admin | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
