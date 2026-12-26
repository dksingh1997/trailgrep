---
title: "AWS VPC Flow Logs"
description: "Connect AWS VPC Flow Logs to Trailgrep as source type aws:vpcflow, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# AWS VPC Flow Logs

AWS VPC Flow Logs in the version 2 default format (`aws:vpcflow`).

Events of this source type are stored with `_type` set to `aws:vpcflow`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`. A header line in a file, when there is one, names the fields for the rest of that file.
- **Event time**: the first of `start` and `end` that holds a time.
- **Default key pattern**: `(^|/)AWSLogs/\d{12}/vpcflowlogs/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.log\.gz$`. Object keys that do not match are skipped.

## Set up

1. In the AWS console open **VPC > Your VPCs** (or a subnet or a network interface),
   choose **Flow logs > Create flow log**.
2. Set the filter to **All**, the destination to **Amazon S3**, and enter the bucket
   ARN. The AWS default record format (version 2) is enough; a custom format also
   works, because Trailgrep reads the field names from the header line of each file.
3. Choose the text file format. Parquet with the same fields also works if you set the
   source's format to `parquet`.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:vpcflow` with the bucket and the prefix that
   contains `AWSLogs/`.
6. Flow logs are high volume. Start with one VPC and check the daily size before adding
   the rest.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
2 111122223333 eni-0a1b2c3d4e5f60718 10.0.1.25 198.51.100.24 443 51822 6 18 5120 1797760800 1797760860 ACCEPT OK
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "version": 2,
  "account-id": "111122223333",
  "interface-id": "eni-0a1b2c3d4e5f60718",
  "srcaddr": "10.0.1.25",
  "dstaddr": "198.51.100.24",
  "srcport": 443,
  "dstport": 51822,
  "protocol": 6,
  "packets": 18,
  "bytes": 5120,
  "start": 1797760800,
  "end": 1797760860,
  "action": "ACCEPT",
  "log-status": "OK"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.destination.ip` | `198.51.100.24`, `10.0.1.25`, `2001:db8:ffff::53` |
| `ecs.destination.port` | `51822`, `22`, `53` |
| `ecs.error.code` | `NODATA` |
| `ecs.event.action` | `ACCEPT`, `REJECT` |
| `ecs.event.outcome` | `success`, `failure`, `unknown` |
| `ecs.event.provider` | `vpc-flow-logs.amazonaws.com` |
| `ecs.network.transport` | `tcp`, `udp` |
| `ecs.resource.name` | `eni-0a1b2c3d4e5f60718`, `eni-0f9e8d7c6b5a40312` |
| `ecs.resource.type` | `AWS::EC2::NetworkInterface` |
| `ecs.source.ip` | `10.0.1.25`, `203.0.113.80`, `2001:db8:0:1::25` |
| `ecs.source.port` | `443`, `44321`, `53211` |

## Example queries

Count `ACCEPT` events by `srcaddr`.

```query
_type=aws:vpcflow action=ACCEPT | stats count() by srcaddr
```

List the destinations and ports with the most events.

```query
_type=aws:vpcflow | stats count() by ecs.destination.ip, ecs.destination.port | sort -count | limit 20
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=aws:vpcflow ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
