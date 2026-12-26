---
title: "Zeek HTTP log"
description: "Connect Zeek HTTP log to Trailgrep as source type zeek:http, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Zeek HTTP log

Zeek HTTP log, `http.log` (`zeek:http`).

Events of this source type are stored with `_type` set to `zeek:http`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`. A header line in a file, when there is one, names the fields for the rest of that file.
- **Event time**: read from `ts`.
- **Default key pattern**: `(^|/)http(\.[^/]*)?\.log(\.gz|\.zst)?$`. Object keys that do not match are skipped.

## Set up

1. Zeek writes `http.log` in its log directory and rotates it every hour into a
   dated folder as `http.<from>-<to>.log.gz`. It holds clear-text HTTP only. Requests inside TLS are in `ssl.log`.
2. Both log formats are read. For JSON set `redef LogAscii::use_json = T;` in
   `local.zeek`. The default tab-separated format works as it is, because Trailgrep reads
   the `#fields` and `#types` header of every file.
3. Copy the rotated files to S3, for example with `aws s3 sync` from a timer or with
   the log forwarder you already run. Keep the Zeek file names.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `zeek:http` with the bucket and the prefix. The
   default key pattern picks the `http` files out of a folder that holds every
   Zeek log, so the five Zeek source types can share one prefix.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
{"ts":1591367999.512593,"uid":"C5bLoe2Mvxqhawzqqd","id.orig_h":"192.168.4.76","id.orig_p":46378,"id.resp_h":"203.0.113.133","id.resp_p":80,"trans_depth":1,"method":"GET","host":"www.example.com","uri":"/","version":"1.1","user_agent":"curl/7.47.0","request_body_len":0,"response_body_len":39,"status_code":200,"status_msg":"OK","tags":[],"resp_fuids":["FEEsZS1w0Z0VJIb5x4"],"resp_mime_types":["text/plain"]}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "ts": 1591367999.512593,
  "uid": "C5bLoe2Mvxqhawzqqd",
  "id.orig_h": "192.168.4.76",
  "id.orig_p": 46378,
  "id.resp_h": "203.0.113.133",
  "id.resp_p": 80,
  "trans_depth": 1,
  "method": "GET",
  "host": "www.example.com",
  "uri": "/",
  "version": "1.1",
  "user_agent": "curl/7.47.0",
  "request_body_len": 0,
  "response_body_len": 39,
  "status_code": 200,
  "status_msg": "OK",
  "tags": [],
  "resp_fuids": [
    "FEEsZS1w0Z0VJIb5x4"
  ],
  "resp_mime_types": [
    "text/plain"
  ]
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.133`, `10.0.1.25` |
| `ecs.destination.port` | `80`, `8080` |
| `ecs.error.code` | `403` |
| `ecs.error.message` | `Forbidden` |
| `ecs.event.action` | `GET`, `POST` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `zeek` |
| `ecs.http.request.method` | `GET`, `POST` |
| `ecs.http.response.status_code` | `200`, `403` |
| `ecs.resource.name` | `www.example.com`, `intranet.example.com` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `192.168.4.76`, `198.51.100.24` |
| `ecs.source.port` | `46378`, `51822` |
| `ecs.url.domain` | `www.example.com`, `intranet.example.com` |
| `ecs.url.path` | `/`, `/admin/login` |
| `ecs.user.name` | `admin` |
| `ecs.user_agent.original` | `curl/7.47.0`, `python-requests/2.32.3` |

## Example queries

Count `GET` events by `ecs.source.ip`.

```query
_type=zeek:http method=GET | stats count() by ecs.source.ip
```

Count client and server errors by path.

```query
_type=zeek:http ecs.http.response.status_code>=400 | stats count() by ecs.url.path | sort -count
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=zeek:http ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
