---
title: "Amazon Route 53 Resolver query logs"
description: "Connect Amazon Route 53 Resolver query logs to Trailgrep as source type aws:route53resolver, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Amazon Route 53 Resolver query logs

Amazon Route 53 Resolver query logs (`aws:route53resolver`).

Events of this source type are stored with `_type` set to `aws:route53resolver`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Event time**: read from `query_timestamp`.
- **Default key pattern**: `(^|/)AWSLogs/\d{12}/vpcdnsquerylogs/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.log\.gz$`. Object keys that do not match are skipped.

## Set up

1. In the AWS console open **Route 53 > Resolver > Query logging** and create a query
   logging configuration with an S3 bucket as the destination.
2. Associate the configuration with every VPC whose DNS queries you want to see. Logs
   are regional, so repeat this in each region; the configurations can share a bucket.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `aws:route53resolver` with the bucket and the
   prefix that contains `AWSLogs/`.
5. If you use Route 53 Resolver DNS Firewall, its allow, alert and block decisions
   appear in the same records.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "version": "1.100000",
  "account_id": "111122223333",
  "region": "eu-west-1",
  "vpc_id": "vpc-0a1b2c3d4e5f60718",
  "query_timestamp": "2026-12-20T10:40:00Z",
  "query_name": "app.example.com.",
  "query_type": "A",
  "query_class": "IN",
  "rcode": "NOERROR",
  "answers": [
    {
      "Rdata": "192.0.2.10",
      "Type": "A",
      "Class": "IN"
    }
  ],
  "srcaddr": "10.0.1.25",
  "srcport": "52345",
  "transport": "UDP",
  "srcids": {
    "instance": "i-0a1b2c3d4e5f60718"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `eu-west-1` |
| `ecs.dns.question.name` | `app.example.com`, `x7f3k2q9.tunnel.example.net`, `malware-test.example.org` |
| `ecs.dns.question.type` | `A`, `TXT`, `AAAA` |
| `ecs.dns.response_code` | `NOERROR`, `NXDOMAIN`, `NODATA` |
| `ecs.error.code` | `NXDOMAIN`, `BLOCK` |
| `ecs.event.action` | `dns.query` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `route53resolver.amazonaws.com` |
| `ecs.network.transport` | `udp`, `tcp` |
| `ecs.resource.name` | `app.example.com`, `x7f3k2q9.tunnel.example.net`, `malware-test.example.org` |
| `ecs.resource.type` | `domain` |
| `ecs.source.ip` | `10.0.1.25`, `2001:db8:0:1::25` |
| `ecs.source.port` | `52345`, `40118`, `53977` |

## Example queries

List the names that are looked up most.

```query
_type=aws:route53resolver | stats count() by ecs.dns.question.name | sort -count | limit 20
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=aws:route53resolver ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

See what one address did, counted by action.

```query
_type=aws:route53resolver ecs.source.ip=2001:db8:0:1::25 | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
