---
title: "Suricata EVE"
description: "Connect Suricata EVE to Trailgrep as source type suricata:eve, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Suricata EVE

Suricata EVE JSON events (`suricata:eve`).

Events of this source type are stored with `_type` set to `suricata:eve`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `timestamp`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. In `suricata.yaml` enable the `eve-log` output with `filetype: regular` and list
   the event types you want under `types` (at least `alert`, `dns`, `http`, `tls` and
   `flow`). Suricata writes them to `/var/log/suricata/eve.json`, one JSON object per
   line.
2. Ship that file to S3 with the log forwarder you already run.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `suricata:eve` with the bucket and the prefix.
5. Flow and protocol records are far more numerous than alerts. If volume matters,
   start with `alert` only and add the other types once you know the daily size.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "timestamp": "2017-04-07T22:24:37.251547+0100",
  "flow_id": 586497171462735,
  "pcap_cnt": 53381,
  "event_type": "alert",
  "src_ip": "192.168.2.14",
  "src_port": 50096,
  "dest_ip": "203.0.113.5",
  "dest_port": 80,
  "proto": "TCP",
  "metadata": {
    "flowbits": [
      "http.dottedquadhost"
    ]
  },
  "tx_id": 4,
  "alert": {
    "action": "allowed",
    "gid": 1,
    "signature_id": 2018358,
    "rev": 10,
    "signature": "ET HUNTING GENERIC SUSPICIOUS POST to Dotted Quad with Fake Browser 1",
    "category": "Potentially Bad Traffic",
    "severity": 2
  },
  "app_proto": "http"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.5`, `203.0.113.191`, `10.0.0.2` |
| `ecs.destination.port` | `80`, `35361`, `53` |
| `ecs.dns.question.name` | `x7f3k2q9.tunnel.example.com` |
| `ecs.dns.question.type` | `TXT` |
| `ecs.dns.response_code` | `NXDOMAIN` |
| `ecs.error.code` | `NXDOMAIN` |
| `ecs.event.action` | `ET HUNTING GENERIC SUSPICIOUS POST to Dotted Quad with Fa...`, `POST`, `flow` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `suricata` |
| `ecs.http.request.method` | `POST` |
| `ecs.http.response.status_code` | `200` |
| `ecs.network.transport` | `tcp`, `udp` |
| `ecs.resource.name` | `203.0.113.191`, `x7f3k2q9.tunnel.example.com` |
| `ecs.resource.type` | `host`, `domain` |
| `ecs.source.ip` | `192.168.2.14`, `192.168.100.237`, `10.0.1.25` |
| `ecs.source.port` | `50096`, `49175`, `53211` |
| `ecs.url.domain` | `203.0.113.191` |
| `ecs.url.path` | `/` |

## Example queries

Count `POST` events by `src_ip`.

```query
_type=suricata:eve http.http_method=POST | stats count() by src_ip
```

List the names that are looked up most.

```query
_type=suricata:eve | stats count() by ecs.dns.question.name | sort -count | limit 20
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=suricata:eve ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
