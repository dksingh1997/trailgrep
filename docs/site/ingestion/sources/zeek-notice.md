---
title: "Zeek notices"
description: "Connect Zeek notices to Trailgrep as source type zeek:notice, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Zeek notices

Zeek notices, `notice.log` (`zeek:notice`).

Events of this source type are stored with `_type` set to `zeek:notice`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`. A header line in a file, when there is one, names the fields for the rest of that file.
- **Event time**: read from `ts`.
- **Default key pattern**: `(^|/)notice(\.[^/]*)?\.log(\.gz|\.zst)?$`. Object keys that do not match are skipped.

## Set up

1. Zeek writes `notice.log` in its log directory and rotates it every hour into a
   dated folder as `notice.<from>-<to>.log.gz`. It is small, and the Zeek log that is closest to an alert feed.
2. Both log formats are read. For JSON set `redef LogAscii::use_json = T;` in
   `local.zeek`. The default tab-separated format works as it is, because Trailgrep reads
   the `#fields` and `#types` header of every file.
3. Copy the rotated files to S3, for example with `aws s3 sync` from a timer or with
   the log forwarder you already run. Keep the Zeek file names.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `zeek:notice` with the bucket and the prefix. The
   default key pattern picks the `notice` files out of a folder that holds every
   Zeek log, so the five Zeek source types can share one prefix.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
1427726759.303199	-	-	-	-	-	-	-	-	-	SSH::Password_Guessing	192.168.56.1 appears to be guessing SSH passwords (seen in 10 connections).	Sampled servers:  192.168.56.103, 192.168.56.103, 192.168.56.103, 192.168.56.103, 192.168.56.103	192.168.56.1	-	-	-	-	Notice::ACTION_EMAIL,Notice::ACTION_LOG	ssh_alerts@example.net	3600.000000	F	-	-	-	-	-
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "ts": 1427726759.303199,
  "note": "SSH::Password_Guessing",
  "msg": "192.168.56.1 appears to be guessing SSH passwords (seen in 10 connections).",
  "sub": "Sampled servers:  192.168.56.103, 192.168.56.103, 192.168.56.103, 192.168.56.103, 192.168.56.103",
  "src": "192.168.56.1",
  "actions": [
    "Notice::ACTION_EMAIL",
    "Notice::ACTION_LOG"
  ],
  "email-dest": [
    "ssh_alerts@example.net"
  ],
  "suppress_for": 3600.0,
  "dropped": false,
  "src_path": "notice"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.80` |
| `ecs.destination.port` | `8443` |
| `ecs.event.action` | `SSH::Password_Guessing`, `SSL::Invalid_Server_Cert` |
| `ecs.event.provider` | `zeek` |
| `ecs.network.transport` | `tcp` |
| `ecs.source.ip` | `192.168.56.1`, `10.0.1.25` |
| `ecs.source.port` | `49812` |

## Example queries

Count `SSH::Password_Guessing` events by `src`.

```query
_type=zeek:notice note=SSH::Password_Guessing | stats count() by src
```

List the destinations and ports with the most events.

```query
_type=zeek:notice | stats count() by ecs.destination.ip, ecs.destination.port | sort -count | limit 20
```

See what one address connected to.

```query
_type=zeek:notice ecs.source.ip=10.0.1.25 | stats count() by ecs.destination.ip, ecs.destination.port
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
