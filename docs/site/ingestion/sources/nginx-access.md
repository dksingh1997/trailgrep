---
title: "nginx access logs"
description: "Connect nginx access logs to Trailgrep as source type nginx:access, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# nginx access logs

nginx access logs in the predefined `combined` format (`nginx:access`).

Events of this source type are stored with `_type` set to `nginx:access`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Keep nginx on its default access log format, or set it explicitly in the `http`
   block: `access_log /var/log/nginx/access.log combined;`.
2. Ship the access log to S3 with the log forwarder you already run (Fluent Bit,
   Vector, the CloudWatch agent with a Firehose subscription, or a `logrotate` hook that
   copies rotated files). Send the lines unchanged, one request per line.
3. In Trailgrep add an S3 source of type `nginx:access` with the bucket and the prefix the
   forwarder writes to.
4. Extra fields that you added to the end of the log format are kept in `extra`, in
   order. If you log JSON instead, use the `custom:json` source type.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
198.51.100.24 - alice [20/Dec/2026:11:10:00 +0000] "GET /admin/users?page=2 HTTP/1.1" 200 5120 "https://app.example.com/admin" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "remote_addr": "198.51.100.24",
  "remote_user": "alice",
  "time_local": "20/Dec/2026:11:10:00 +0000",
  "timestamp": "2026-12-20T11:10:00Z",
  "request": "GET /admin/users?page=2 HTTP/1.1",
  "request_method": "GET",
  "request_uri": "/admin/users?page=2",
  "server_protocol": "HTTP/1.1",
  "status": 200,
  "body_bytes_sent": 5120,
  "http_referer": "https://app.example.com/admin",
  "http_user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `404`, `400` |
| `ecs.event.action` | `GET`, `POST` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `nginx` |
| `ecs.http.request.method` | `GET`, `POST` |
| `ecs.http.response.status_code` | `200`, `404`, `400` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.url.path` | `/admin/users`, `/wp-login.php` |
| `ecs.user.name` | `alice` |
| `ecs.user_agent.original` | `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML...`, `python-requests/2.31.0` |

## Example queries

Count `GET` events by `remote_addr`.

```query
_type=nginx:access request_method=GET | stats count() by remote_addr
```

Count client and server errors by path.

```query
_type=nginx:access ecs.http.response.status_code>=400 | stats count() by ecs.url.path | sort -count
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=nginx:access ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
