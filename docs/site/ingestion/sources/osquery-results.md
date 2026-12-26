---
title: "osquery results"
description: "Connect osquery results to Trailgrep as source type osquery:results, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# osquery results

osquery scheduled query results (`osquery:results`).

Events of this source type are stored with `_type` set to `osquery:results`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `unixTime`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Run `osqueryd` with the filesystem logger (`--logger_plugin=filesystem`) and a
   schedule of queries or query packs. Results are written to
   `/var/log/osquery/osqueryd.results.log`, one JSON object per line.
2. Ship that file to S3 with the log forwarder you already run. Alternatively set
   `--logger_plugin=aws_firehose` with `--aws_firehose_stream` to have `osqueryd` send
   results to an Amazon Data Firehose stream that writes to your bucket.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `osquery:results` with the bucket and the prefix.
5. Keep `--logger_event_type=true` (the default) so that each added or removed row is
   its own event. Snapshot and batch results are searchable too, but only their first
   row is normalized.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "action": "added",
  "columns": {
    "name": "osqueryd",
    "path": "/opt/osquery/bin/osqueryd",
    "pid": "97830"
  },
  "name": "processes",
  "hostIdentifier": "hostname.local",
  "calendarTime": "Wed Oct  1 00:37:30 2014 UTC",
  "unixTime": 1412123850,
  "epoch": 314159265,
  "counter": 1,
  "numerics": false
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.80` |
| `ecs.destination.port` | `443` |
| `ecs.event.action` | `added`, `snapshot`, `batch` |
| `ecs.event.provider` | `osquery` |
| `ecs.resource.name` | `hostname.local`, `web-01.example.com` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `10.0.1.25` |
| `ecs.source.port` | `51822` |
| `ecs.user.id` | `1000` |

## Example queries

Count `added` events by `hostIdentifier`.

```query
_type=osquery:results action=added | stats count() by hostIdentifier
```

See what one address connected to.

```query
_type=osquery:results ecs.source.ip=10.0.1.25 | stats count() by ecs.destination.ip, ecs.destination.port
```

List the destinations and ports with the most events.

```query
_type=osquery:results | stats count() by ecs.destination.ip, ecs.destination.port | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
