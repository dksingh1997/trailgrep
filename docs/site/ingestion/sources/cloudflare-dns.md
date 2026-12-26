---
title: "Cloudflare DNS logs"
description: "Connect Cloudflare DNS logs to Trailgrep as source type cloudflare:dns, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Cloudflare DNS logs

Cloudflare DNS logs from Logpush (`cloudflare:dns`).

Events of this source type are stored with `_type` set to `cloudflare:dns`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Event time**: the first of `Timestamp` and `Datetime` that holds a time.
- **Default key pattern**: `^(?!(?:.*/)?(?i:http|http[-_]requests|gateway[-_]http)/)(?:.*)(^|/)\d{8}T\d{6}Z_\d{8}T\d{6}Z_[0-9a-f]+\.log\.gz$`. Object keys that do not match are skipped.

## Set up

1. Logpush needs a Cloudflare Enterprise plan. In the dashboard open **Analytics & Logs
   > Logpush** and create a job for the **DNS logs** dataset of the zone. For Zero Trust
   resolver logs choose the account-level **Gateway DNS** dataset instead.
2. Choose **Amazon S3** as the destination, enter the bucket and a path, and complete
   the ownership challenge.
3. Select all fields. Keep the timestamp format as RFC 3339.
4. Give the job a path of its own, for example `cloudflare/dns/`. Every Logpush
   dataset uses the same file names, so the path is the only thing that tells DNS
   files from HTTP request files.
5. In Trailgrep add an S3 source of type `cloudflare:dns` with the bucket and that path
   as the prefix.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "ColoCode": "DUB",
  "EDNSSubnet": "198.51.100.0",
  "EDNSSubnetLength": 24,
  "QueryName": "app.example.com",
  "QueryType": 1,
  "ResponseCached": false,
  "ResponseCode": 0,
  "SourceIP": "198.51.100.24",
  "Timestamp": "2026-12-20T10:22:00Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.dns.question.name` | `app.example.com`, `x7f3k2q9.tunnel.example.com`, `malware-test.example.net` |
| `ecs.dns.question.type` | `A`, `TXT`, `AAAA` |
| `ecs.dns.response_code` | `NOERROR`, `NXDOMAIN` |
| `ecs.error.code` | `NXDOMAIN`, `blockedByCategory` |
| `ecs.event.action` | `dns.query` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `cloudflare` |
| `ecs.resource.name` | `app.example.com`, `x7f3k2q9.tunnel.example.com`, `malware-test.example.net` |
| `ecs.resource.type` | `domain` |
| `ecs.source.ip` | `198.51.100.24`, `2001:db8:1f0a::4c2`, `192.0.2.61` |
| `ecs.user.email` | `bob@example.com` |
| `ecs.user.id` | `2c3d4e5f-6071-4c8d-8e9f-0a1b2c3d4e5f` |
| `ecs.user.name` | `bob@example.com` |

## Example queries

List the names that are looked up most.

```query
_type=cloudflare:dns | stats count() by ecs.dns.question.name | sort -count | limit 20
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=cloudflare:dns ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

See what one user did, counted by action.

```query
_type=cloudflare:dns ecs.user.name="bob@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
