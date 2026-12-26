---
title: "Custom JSON logs"
description: "Connect Custom JSON logs to Trailgrep as source type custom:json, check a sample event and its normalized fields, and start from three example queries."
order: 70
---

# Custom JSON logs

Any JSON logs (`custom:json`). Events are stored as they are, with no normalization.

Events of this source type are stored with `_type` set to `custom:json`. It is listed under Custom in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `timestamp`, `time`, `@timestamp`, `ts`, `eventTime` and `date` that holds a time.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Put your logs where Trailgrep can read them: an S3 bucket or a local folder, as files
   of JSON. One object per line is best; a file holding one JSON array, or objects
   written back to back, also works when you choose that format. Or post JSON to a
   Trailgrep push receiver.
2. In Trailgrep add a source of type `custom:json`. For S3, give the bucket, a prefix and
   optionally a key pattern so that only the files you mean are read.
3. Tell Trailgrep which field holds the event time. It tries `timestamp`, `time`,
   `@timestamp`, `ts`, `eventTime` and `date` on its own; if none is found, the time of
   ingest is used.
4. No fields are normalized for custom sources. Every field is still searchable under
   its own name.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "timestamp": "2026-12-20T10:45:00.250Z",
  "level": "info",
  "service": "billing-api",
  "message": "invoice created",
  "request": {
    "method": "POST",
    "path": "/v1/invoices",
    "status": 201,
    "duration_ms": 48
  },
  "user": "alice@example.com",
  "client_ip": "198.51.100.24"
}
```

## Normalized fields

This source type adds no `ecs` fields to its sample events. Search it by the field names of the source.

## Example queries

Count events by `level`.

```query
_type=custom:json | stats count() by level | sort -count
```

Find the events where `level` is `info`.

```query
_type=custom:json level=info
```

Count events by `service`.

```query
_type=custom:json | stats count() by service | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
