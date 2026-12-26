---
title: "Cloudflare HTTP requests"
description: "Connect Cloudflare HTTP requests to Trailgrep as source type cloudflare:http, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Cloudflare HTTP requests

Cloudflare HTTP request logs from Logpush, dataset `http_requests` (`cloudflare:http`).

Events of this source type are stored with `_type` set to `cloudflare:http`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Event time**: the first of `EdgeStartTimestamp` and `EdgeEndTimestamp` that holds a time.
- **Default key pattern**: `^(?!(?:.*/)?(?i:dns|dns[-_]logs|gateway[-_]dns|dns[-_]firewall[-_]logs)/)(?:.*)(^|/)\d{8}T\d{6}Z_\d{8}T\d{6}Z_[0-9a-f]+\.log\.gz$`. Object keys that do not match are skipped.

## Set up

1. Logpush needs a Cloudflare Enterprise plan. In the dashboard open **Analytics & Logs
   > Logpush** for the zone and create a job for the **HTTP requests** dataset.
2. Choose **Amazon S3** as the destination and enter the bucket and a path. Cloudflare
   asks you to add a bucket policy that lets its IAM user write, then proves ownership
   with a challenge file.
3. Select the fields to send. Include at least `ClientIP`, `ClientRequestHost`,
   `ClientRequestMethod`, `ClientRequestURI`, `ClientRequestUserAgent`, `ClientCountry`,
   `EdgeResponseStatus`, `EdgeStartTimestamp` and `RayID`.
4. Keep the timestamp format as RFC 3339. Unix seconds and nanoseconds also work.
5. Give the job a path of its own, for example `cloudflare/http/`. Every Logpush
   dataset uses the same file names, so the path is the only thing that tells HTTP
   request files from DNS files.
6. In Trailgrep add an S3 source of type `cloudflare:http` with the bucket and that path
   as the prefix. Logpush can also post to an HTTP endpoint; use a Trailgrep push
   receiver for that.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "CacheCacheStatus": "dynamic",
  "ClientASN": 64496,
  "ClientCountry": "ie",
  "ClientDeviceType": "desktop",
  "ClientIP": "198.51.100.24",
  "ClientRequestHost": "app.example.com",
  "ClientRequestMethod": "POST",
  "ClientRequestPath": "/api/v1/login",
  "ClientRequestProtocol": "HTTP/2",
  "ClientRequestReferer": "https://app.example.com/login",
  "ClientRequestScheme": "https",
  "ClientRequestURI": "/api/v1/login?next=%2Fdashboard",
  "ClientRequestUserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "ClientSSLProtocol": "TLSv1.3",
  "ClientSrcPort": 51822,
  "EdgeColoCode": "DUB",
  "EdgeEndTimestamp": "2026-12-20T10:20:00.214Z",
  "EdgeResponseBytes": 1843,
  "EdgeResponseStatus": 200,
  "EdgeStartTimestamp": "2026-12-20T10:20:00.102Z",
  "OriginIP": "192.0.2.10",
  "OriginResponseStatus": 200,
  "RayID": "8f2a1b3c4d5e6f70",
  "SecurityAction": "",
  "WAFAttackScore": 92,
  "ZoneName": "example.com"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `192.0.2.10` |
| `ecs.error.code` | `403` |
| `ecs.event.action` | `POST`, `GET` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `cloudflare` |
| `ecs.http.request.method` | `POST`, `GET` |
| `ecs.http.response.status_code` | `200`, `403` |
| `ecs.resource.name` | `app.example.com` |
| `ecs.resource.type` | `host` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.source.port` | `51822`, `44321` |
| `ecs.url.domain` | `app.example.com` |
| `ecs.url.path` | `/api/v1/login`, `/wp-admin/install.php` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...`, `python-requests/2.31.0` |

## Example queries

Count `POST` events by `ClientIP`.

```query
_type=cloudflare:http ClientRequestMethod=POST | stats count() by ClientIP
```

Count client and server errors by path.

```query
_type=cloudflare:http ecs.http.response.status_code>=400 | stats count() by ecs.url.path | sort -count
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=cloudflare:http ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
