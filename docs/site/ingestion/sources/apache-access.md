---
title: "Apache HTTP Server access logs"
description: "Connect Apache HTTP Server access logs to Trailgrep as source type apache:access, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Apache HTTP Server access logs

Apache HTTP Server access logs in the Combined Log Format (`apache:access`).

Events of this source type are stored with `_type` set to `apache:access`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Make sure the virtual host logs in the combined format:
   `CustomLog "logs/access_log" combined`. Debian and Ubuntu packages use
   `vhost_combined` for the default site, which also works.
2. Ship the access log to S3 with the log forwarder you already run (Fluent Bit,
   Vector, the CloudWatch agent with a Firehose subscription, or a `logrotate` hook that
   copies rotated files). Send the lines unchanged, one request per line.
3. In Trailgrep add an S3 source of type `apache:access` with the bucket and the prefix the
   forwarder writes to.
4. Extra fields that you added to the end of the log format are kept in `extra`, in
   order. If you log JSON instead, use the `custom:json` source type.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
198.51.100.24 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)"
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "remote_addr": "198.51.100.24",
  "remote_user": "frank",
  "time_local": "10/Oct/2000:13:55:36 -0700",
  "timestamp": "2000-10-10T20:55:36Z",
  "request": "GET /apache_pb.gif HTTP/1.0",
  "request_method": "GET",
  "request_uri": "/apache_pb.gif",
  "server_protocol": "HTTP/1.0",
  "status": 200,
  "body_bytes_sent": 2326,
  "http_referer": "http://www.example.com/start.html",
  "http_user_agent": "Mozilla/4.08 [en] (Win98; I ;Nav)"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `403` |
| `ecs.event.action` | `GET`, `POST` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `apache` |
| `ecs.http.request.method` | `GET`, `POST` |
| `ecs.http.response.status_code` | `200`, `403`, `302` |
| `ecs.resource.name` | `www.example.com` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.url.domain` | `www.example.com` |
| `ecs.url.path` | `/apache_pb.gif`, `/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh`, `/login` |
| `ecs.user.name` | `frank` |
| `ecs.user_agent.original` | `Mozilla/4.08 [en] (Win98; I ;Nav)`, `curl/8.4.0`, `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)` |

## Example queries

Count `GET` events by `remote_addr`.

```query
_type=apache:access request_method=GET | stats count() by remote_addr
```

Count client and server errors by path.

```query
_type=apache:access ecs.http.response.status_code>=400 | stats count() by ecs.url.path | sort -count
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=apache:access ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
