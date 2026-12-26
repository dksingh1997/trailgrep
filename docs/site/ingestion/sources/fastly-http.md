---
title: "Fastly request logs"
description: "Connect Fastly request logs to Trailgrep as source type fastly:http, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Fastly request logs

Fastly CDN request logs from real-time log streaming (`fastly:http`).

Events of this source type are stored with `_type` set to `fastly:http`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. In the Fastly control panel open the service, choose **Logging > Create endpoint**
   and pick **Amazon S3**.
2. Paste the JSON format string from Fastly's Amazon S3 logging guide into **Log
   format**. It produces one JSON object per request with `timestamp`, `client_ip`,
   `host`, `url`, `request_method`, `response_status` and more. Add any other VCL
   variables you need as extra keys.
3. Enter the bucket name, a path such as `/fastly/`, and an IAM role (or access key)
   that may call `s3:PutObject` on that path. Set **Compression** to Gzip.
4. Activate the new service version. Fastly writes a file about once an hour by
   default; shorten **Period** for fresher logs.
5. In Trailgrep add an S3 source of type `fastly:http` with the bucket and the path.
6. If you keep Fastly's default log format, the lines are in Common Log Format and are
   parsed as such, without the host name or the user agent.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
{"timestamp":"2026-12-20T11:15:00+0000","client_ip":"198.51.100.24","geo_country":"ireland","geo_city":"dublin","host":"www.example.com","url":"/assets/app.js?v=412","request_method":"GET","request_protocol":"HTTP/2","request_referer":"https://www.example.com/","request_user_agent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)","response_state":"HIT","response_status":200,"response_reason":"OK","response_body_size":48213,"fastly_server":"cache-dub4332-DUB","fastly_is_edge":true}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "timestamp": "2026-12-20T11:15:00+0000",
  "client_ip": "198.51.100.24",
  "geo_country": "ireland",
  "geo_city": "dublin",
  "host": "www.example.com",
  "url": "/assets/app.js?v=412",
  "request_method": "GET",
  "request_protocol": "HTTP/2",
  "request_referer": "https://www.example.com/",
  "request_user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
  "response_state": "HIT",
  "response_status": 200,
  "response_reason": "OK",
  "response_body_size": 48213,
  "fastly_server": "cache-dub4332-DUB",
  "fastly_is_edge": true
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `ERROR`, `403` |
| `ecs.event.action` | `GET` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `fastly` |
| `ecs.http.request.method` | `GET` |
| `ecs.http.response.status_code` | `200`, `503`, `403` |
| `ecs.resource.name` | `www.example.com` |
| `ecs.resource.type` | `host` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.url.domain` | `www.example.com` |
| `ecs.url.path` | `/assets/app.js`, `/admin/config.php`, `/admin` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)`, `python-requests/2.31.0` |

## Example queries

Count `GET` events by `client_ip`.

```query
_type=fastly:http request_method=GET | stats count() by client_ip
```

Count client and server errors by path.

```query
_type=fastly:http ecs.http.response.status_code>=400 | stats count() by ecs.url.path | sort -count
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=fastly:http ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
