---
title: "Zeek TLS log"
description: "Connect Zeek TLS log to Trailgrep as source type zeek:ssl, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Zeek TLS log

Zeek TLS log, `ssl.log` (`zeek:ssl`).

Events of this source type are stored with `_type` set to `zeek:ssl`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`. A header line in a file, when there is one, names the fields for the rest of that file.
- **Event time**: read from `ts`.
- **Default key pattern**: `(^|/)ssl(\.[^/]*)?\.log(\.gz|\.zst)?$`. Object keys that do not match are skipped.

## Set up

1. Zeek writes `ssl.log` in its log directory and rotates it every hour into a
   dated folder as `ssl.<from>-<to>.log.gz`. It records TLS handshakes; the encrypted content is not visible to Zeek.
2. Both log formats are read. For JSON set `redef LogAscii::use_json = T;` in
   `local.zeek`. The default tab-separated format works as it is, because Trailgrep reads
   the `#fields` and `#types` header of every file.
3. Copy the rotated files to S3, for example with `aws s3 sync` from a timer or with
   the log forwarder you already run. Keep the Zeek file names.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `zeek:ssl` with the bucket and the prefix. The
   default key pattern picks the `ssl` files out of a folder that holds every
   Zeek log, so the five Zeek source types can share one prefix.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
{"ts":1598377391.921726,"uid":"CsukF91Bx9mrqdEaH9","id.orig_h":"192.168.4.49","id.orig_p":56718,"id.resp_h":"203.0.113.10","id.resp_p":443,"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","curve":"secp256r1","server_name":"www.example.com","resumed":false,"next_protocol":"h2","established":true,"cert_chain_fuids":["F2XEvj1CahhdhtfvT4","FZ7ygD3ERPfEVVohG9","F7vklpOKI4yX9wmvh","FAnbnR32nIIr2j9XV"],"client_cert_chain_fuids":[],"subject":"CN=www.example.com","issuer":"CN=Amazon,OU=Server CA 1B,O=Amazon,C=US"}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "ts": 1598377391.921726,
  "uid": "CsukF91Bx9mrqdEaH9",
  "id.orig_h": "192.168.4.49",
  "id.orig_p": 56718,
  "id.resp_h": "203.0.113.10",
  "id.resp_p": 443,
  "version": "TLSv12",
  "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
  "curve": "secp256r1",
  "server_name": "www.example.com",
  "resumed": false,
  "next_protocol": "h2",
  "established": true,
  "cert_chain_fuids": [
    "F2XEvj1CahhdhtfvT4",
    "FZ7ygD3ERPfEVVohG9",
    "F7vklpOKI4yX9wmvh",
    "FAnbnR32nIIr2j9XV"
  ],
  "client_cert_chain_fuids": [],
  "subject": "CN=www.example.com",
  "issuer": "CN=Amazon,OU=Server CA 1B,O=Amazon,C=US"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.10`, `203.0.113.80` |
| `ecs.destination.port` | `443`, `8443` |
| `ecs.event.action` | `tls.handshake` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `zeek` |
| `ecs.resource.name` | `www.example.com`, `c2.example.net` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `192.168.4.49`, `10.0.1.25` |
| `ecs.source.port` | `56718`, `49812` |
| `ecs.url.domain` | `www.example.com`, `c2.example.net` |

## Example queries

List the destinations and ports with the most events.

```query
_type=zeek:ssl | stats count() by ecs.destination.ip, ecs.destination.port | sort -count | limit 20
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=zeek:ssl ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

See what one address connected to.

```query
_type=zeek:ssl ecs.source.ip=10.0.1.25 | stats count() by ecs.destination.ip, ecs.destination.port
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
