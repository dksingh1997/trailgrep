---
title: "Custom CSV logs"
description: "Connect Custom CSV logs to Trailgrep as source type custom:csv, check a sample event and its normalized fields, and start from three example queries."
order: 70
---

# Custom CSV logs

Any CSV logs with a header row (`custom:csv`). No normalization.

Events of this source type are stored with `_type` set to `custom:csv`. It is listed under Custom in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `csv`: comma-separated values; the first row names the fields.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `timestamp`, `time`, `date` and `datetime` that holds a time.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Put your CSV files in an S3 bucket or a local folder that Trailgrep can read. The first
   row of each file must be the header; its column names become the field names.
2. In Trailgrep add a source of type `custom:csv` with the bucket, a prefix and optionally
   a key pattern.
3. Tell Trailgrep which column holds the event time. It tries `timestamp`, `time`, `date`
   and `datetime` on its own; if none is found, the time of ingest is used.
4. Every value is read as text. No fields are normalized for custom sources.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "timestamp": "2026-12-20T10:46:00Z",
  "badge_id": "B-10482",
  "door": "server-room-2",
  "result": "granted",
  "employee": "alice@example.com"
}
```

## Normalized fields

This source type adds no `ecs` fields to its sample events. Search it by the field names of the source.

## Example queries

Count events by `door`.

```query
_type=custom:csv | stats count() by door | sort -count
```

Find the events where `door` is `server-room-2`.

```query
_type=custom:csv door=server-room-2
```

Count events by `result`.

```query
_type=custom:csv | stats count() by result | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
