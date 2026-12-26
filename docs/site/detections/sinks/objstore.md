---
title: Object storage sink
description: Keep a copy of every alert as JSON lines in object storage for archiving, audits and downstream jobs.
order: 130
---

# Object storage sink

The object storage sink writes each alert as a line of JSON to a bucket. Use it to keep a
durable record of every alert outside the alert database, to feed a data lake, or to hand
alerts to a batch job. It writes through the same object store layer that Trailgrep uses for
log data.

> **Note** Status: tested here only against a local folder through Trailgrep's object store layer, not against a live bucket. Writing to Amazon S3, Google Cloud Storage and Azure Blob Storage through this sink was not run.

## Configure the sink

The shortest form writes into the object store the server already uses, under the prefix
`alerts`:

```yaml
name: alert-archive
type: objstore
config:
  prefix: alerts
```

To write to another bucket, give its URL:

```yaml
name: alert-archive-bucket
type: objstore
config:
  url: s3://example-security-archive/trailgrep
  prefix: alerts
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `url` | string | no | no | s3://bucket/prefix, gs://bucket/prefix or az://container/prefix. Leave empty to use the server's own object store (TRAILGREP_OBJSTORE_URL). |
| `prefix` | string | no | no | Key prefix inside the store. Default: `alerts`. |
| `layout` | enum | no | no | object writes one new object per delivery. hourly appends to one file per hour by reading and rewriting it, which is only safe with a single writer. Default: `object`. One of: `object`, `hourly`. |

- With no `url`, the sink uses the store named by the server's `TRAILGREP_OBJSTORE_URL`.
- `url` takes a bucket and an optional prefix and nothing else. A `file://` URL is
  refused, because a sink that could name a local folder could write anywhere the server
  can. Options after a `?`, such as an endpoint or a role, are refused for the same kind of
  reason: they would let a sink point the storage client at another host or at other
  credentials.
- Credentials, the region and the endpoint come from the server's environment, as
  described in the [storage](../../ingestion/storage/index.md) pages. A sink holds no
  storage credential.

## What is sent

This is the write for the sample alert on the
[alert formatting](../alert-formatting.md) page, with the first sink above. The request
line shows the object key. The object holds one line of JSON; it is unfolded here.

```text
PUT objstore://alerts/2026/12/20/10/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C-trigger.ndjson
Content-Type: application/x-ndjson

{
  "_time": "2026-12-20T10:05:00.000Z",
  "_type": "trailgrep:detection",
  "count": 1,
  "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
  "fields": [{"label": "Source IP", "value": "198.51.100.7"}],
  "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
  "latency_ms": 840,
  "mode": "stream",
  "rule_id": "aws.iam.access-key-created-for-another-user",
  "rule_name": "IAM access key created for another user",
  "samples": [
    {
      "_time": "2026-12-20T10:01:00.000Z",
      "_type": "aws:cloudtrail",
      "eventName": "CreateAccessKey",
      "requestParameters": {"userName": "deploy-bot"},
      "sourceIPAddress": "198.51.100.7",
      "userIdentity": {"arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"}
    }
  ],
  "severity": "high",
  "status": "active",
  "tags": ["attack.persistence", "attack.t1098.001"],
  "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
  "trailgrep": {
    "alert_url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
    "event": "alert.triggered",
    "runbook": "https://example.com/runbooks/iam-keys",
    "text": "A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.",
    "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
    "version": 1
  },
  "window_end": "2026-12-20T10:05:00.000Z",
  "window_start": "2026-12-20T10:00:00.000Z"
}
```

The line is the detection record with a `trailgrep` object added. The
[webhook sink](webhook.md) page describes that object.

## Object keys

| `layout` | Key | Behavior |
|---|---|---|
| `object` | `<prefix>/<yyyy>/<mm>/<dd>/<hh>/<detection id>-<action>.ndjson` | One new object per delivery. This is the default. |
| `hourly` | `<prefix>/<yyyy>/<mm>/<dd>/<hh>.ndjson` | One object per hour. Each delivery reads the object, adds its lines and writes it back. |

- The date and hour are those of the detection, in UTC.
- `<action>` is `trigger` or `resolve`. A resolve is written as its own line with
  `trailgrep.event` set to `alert.resolved`.
- A digest is written as one object with one line per alert.
- Characters in a detection ID that are not safe in a key become `_`.

Object stores have no append operation. With the `object` layout a retry writes the same
key again with the same content, so a repeated delivery does no harm. With the `hourly`
layout two writers that update the same hour at the same moment can lose a line, and a
retry after an unclear failure can add a line twice. Use `hourly` only when one Trailgrep
process delivers alerts, and prefer `object` otherwise.

```yaml
name: alert-archive-hourly
type: objstore
config:
  prefix: siem/alerts
  layout: hourly
```

## Responses and retries

- A failed write is retried with backoff.
- A missing store configuration, or a store that cannot be opened, fails at once. Retrying
  cannot fix it.

## Limits

- The sink writes JSON lines only. It does not write Parquet or compressed objects.
- It does not delete or expire objects. Set a lifecycle rule on the bucket.
- The `hourly` layout is safe with a single writer only.
