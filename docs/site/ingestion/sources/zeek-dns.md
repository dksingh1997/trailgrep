---
title: "Zeek DNS log"
description: "Connect Zeek DNS log to Trailgrep as source type zeek:dns, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Zeek DNS log

Zeek DNS log, `dns.log` (`zeek:dns`).

Events of this source type are stored with `_type` set to `zeek:dns`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`. A header line in a file, when there is one, names the fields for the rest of that file.
- **Event time**: read from `ts`.
- **Default key pattern**: `(^|/)dns(\.[^/]*)?\.log(\.gz|\.zst)?$`. Object keys that do not match are skipped.

## Set up

1. Zeek writes `dns.log` in its log directory and rotates it every hour into a
   dated folder as `dns.<from>-<to>.log.gz`. It holds every DNS query and its response.
2. Both log formats are read. For JSON set `redef LogAscii::use_json = T;` in
   `local.zeek`. The default tab-separated format works as it is, because Trailgrep reads
   the `#fields` and `#types` header of every file.
3. Copy the rotated files to S3, for example with `aws s3 sync` from a timer or with
   the log forwarder you already run. Keep the Zeek file names.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `zeek:dns` with the bucket and the prefix. The
   default key pattern picks the `dns` files out of a folder that holds every
   Zeek log, so the five Zeek source types can share one prefix.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
{"ts":1774911641.78917,"uid":"CHhAvVGS1DHFjwGM9","id.orig_h":"172.17.0.2","id.orig_p":36844,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","trans_id":54060,"query":"example.org","qclass":1,"qclass_name":"C_INTERNET","qtype":28,"qtype_name":"AAAA","rcode":0,"rcode_name":"NOERROR","AA":false,"TC":false,"RD":true,"RA":false,"Z":2,"rejected":false,"opcode":0,"opcode_name":"query"}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "ts": 1774911641.78917,
  "uid": "CHhAvVGS1DHFjwGM9",
  "id.orig_h": "172.17.0.2",
  "id.orig_p": 36844,
  "id.resp_h": "198.51.100.53",
  "id.resp_p": 53,
  "proto": "udp",
  "trans_id": 54060,
  "query": "example.org",
  "qclass": 1,
  "qclass_name": "C_INTERNET",
  "qtype": 28,
  "qtype_name": "AAAA",
  "rcode": 0,
  "rcode_name": "NOERROR",
  "AA": false,
  "TC": false,
  "RD": true,
  "RA": false,
  "Z": 2,
  "rejected": false,
  "opcode": 0,
  "opcode_name": "query"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `198.51.100.53`, `10.0.0.2` |
| `ecs.destination.port` | `53` |
| `ecs.dns.question.name` | `example.org`, `x7f3k2q9.tunnel.example.com` |
| `ecs.dns.question.type` | `AAAA`, `A`, `TXT` |
| `ecs.dns.response_code` | `NOERROR`, `NXDOMAIN` |
| `ecs.error.code` | `NXDOMAIN` |
| `ecs.event.action` | `dns.query` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `zeek` |
| `ecs.network.transport` | `udp` |
| `ecs.resource.name` | `example.org`, `x7f3k2q9.tunnel.example.com` |
| `ecs.resource.type` | `domain` |
| `ecs.source.ip` | `172.17.0.2`, `10.0.1.25` |
| `ecs.source.port` | `36844`, `53211` |

## Example queries

List the names that are looked up most.

```query
_type=zeek:dns | stats count() by ecs.dns.question.name | sort -count | limit 20
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=zeek:dns ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

See what one address connected to.

```query
_type=zeek:dns ecs.source.ip=10.0.1.25 | stats count() by ecs.destination.ip, ecs.destination.port
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
