---
title: "Zeek connection log"
description: "Connect Zeek connection log to Trailgrep as source type zeek:conn, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Zeek connection log

Zeek connection log, `conn.log` (`zeek:conn`).

Events of this source type are stored with `_type` set to `zeek:conn`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`. A header line in a file, when there is one, names the fields for the rest of that file.
- **Event time**: read from `ts`.
- **Default key pattern**: `(^|/)conn(\.[^/]*)?\.log(\.gz|\.zst)?$`. Object keys that do not match are skipped.

## Set up

1. Zeek writes `conn.log` in its log directory and rotates it every hour into a
   dated folder as `conn.<from>-<to>.log.gz`. It is the largest Zeek log: every flow has a record.
2. Both log formats are read. For JSON set `redef LogAscii::use_json = T;` in
   `local.zeek`. The default tab-separated format works as it is, because Trailgrep reads
   the `#fields` and `#types` header of every file.
3. Copy the rotated files to S3, for example with `aws s3 sync` from a timer or with
   the log forwarder you already run. Keep the Zeek file names.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `zeek:conn` with the bucket and the prefix. The
   default key pattern picks the `conn` files out of a folder that holds every
   Zeek log, so the five Zeek source types can share one prefix.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
{"ts":1591367999.430166,"uid":"C5bLoe2Mvxqhawzqqd","id.orig_h":"192.168.4.76","id.orig_p":46378,"id.resp_h":"203.0.113.133","id.resp_p":80,"proto":"tcp","service":"http","duration":0.25411510467529297,"orig_bytes":77,"resp_bytes":295,"conn_state":"SF","missed_bytes":0,"history":"ShADadFf","orig_pkts":6,"orig_ip_bytes":397,"resp_pkts":4,"resp_ip_bytes":511,"ip_proto":6}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "ts": 1591367999.430166,
  "uid": "C5bLoe2Mvxqhawzqqd",
  "id.orig_h": "192.168.4.76",
  "id.orig_p": 46378,
  "id.resp_h": "203.0.113.133",
  "id.resp_p": 80,
  "proto": "tcp",
  "service": "http",
  "duration": 0.25411510467529297,
  "orig_bytes": 77,
  "resp_bytes": 295,
  "conn_state": "SF",
  "missed_bytes": 0,
  "history": "ShADadFf",
  "orig_pkts": 6,
  "orig_ip_bytes": 397,
  "resp_pkts": 4,
  "resp_ip_bytes": 511,
  "ip_proto": 6
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.133`, `203.0.113.212`, `10.0.1.25` |
| `ecs.destination.port` | `80`, `3389` |
| `ecs.error.code` | `REJ` |
| `ecs.event.action` | `http`, `connection` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `zeek` |
| `ecs.network.transport` | `tcp` |
| `ecs.source.ip` | `192.168.4.76`, `192.168.1.8`, `198.51.100.24` |
| `ecs.source.port` | `46378`, `52917`, `40112` |

## Example queries

Count `http` events by `ecs.source.ip`.

```query
_type=zeek:conn service=http | stats count() by ecs.source.ip
```

List the destinations and ports with the most events.

```query
_type=zeek:conn | stats count() by ecs.destination.ip, ecs.destination.port | sort -count | limit 20
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=zeek:conn ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
