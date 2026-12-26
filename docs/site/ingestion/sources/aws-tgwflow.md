---
title: "AWS Transit Gateway Flow Logs"
description: "Connect AWS Transit Gateway Flow Logs to Trailgrep as source type aws:tgwflow, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# AWS Transit Gateway Flow Logs

AWS Transit Gateway Flow Logs in the default format (`aws:tgwflow`).

Events of this source type are stored with `_type` set to `aws:tgwflow`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`. A header line in a file, when there is one, names the fields for the rest of that file.
- **Event time**: the first of `start` and `end` that holds a time.
- **Default key pattern**: `(^|/)AWSLogs/\d{12}/vpcflowlogs/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.log\.gz$`. Object keys that do not match are skipped.

## Set up

1. In the AWS console open **VPC > Transit gateways**, select the gateway (or one
   attachment) and choose **Flow logs > Create flow log**.
2. Set the destination to **Amazon S3** and enter the bucket ARN with a folder that
   only transit gateway flow logs use, for example `arn:aws:s3:::example-logs/tgw/`.
   AWS stores them under `AWSLogs/<account>/vpcflowlogs/`, the same folder name as VPC
   flow logs, so a separate folder is the only way to tell the two apart.
3. Keep the default record format and the text file format. A custom format also
   works, because Trailgrep reads the field names from the header line of each file.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:tgwflow` with the bucket and that folder as
   the prefix.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
6 TransitGateway 111122223333 tgw-0a1b2c3d4e5f60718 tgw-attach-0a1b2c3d4e5f60718 111122223333 111122223333 vpc-0a1b2c3d4e5f60718 vpc-0f9e8d7c6b5a40312 subnet-0a1b2c3d4e5f60718 subnet-0f9e8d7c6b5a40312 eni-0a1b2c3d4e5f60718 eni-0f9e8d7c6b5a40312 use1-az1 use1-az2 tgw-attach-0f9e8d7c6b5a40312 10.0.1.25 10.2.0.14 51822 5432 6 12 3180 1797764400 1797764460 OK IPv4 0 0 0 0 18 us-east-1 ingress - -
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "version": 6,
  "resource-type": "TransitGateway",
  "account-id": "111122223333",
  "tgw-id": "tgw-0a1b2c3d4e5f60718",
  "tgw-attachment-id": "tgw-attach-0a1b2c3d4e5f60718",
  "tgw-src-vpc-account-id": "111122223333",
  "tgw-dst-vpc-account-id": "111122223333",
  "tgw-src-vpc-id": "vpc-0a1b2c3d4e5f60718",
  "tgw-dst-vpc-id": "vpc-0f9e8d7c6b5a40312",
  "tgw-src-subnet-id": "subnet-0a1b2c3d4e5f60718",
  "tgw-dst-subnet-id": "subnet-0f9e8d7c6b5a40312",
  "tgw-src-eni": "eni-0a1b2c3d4e5f60718",
  "tgw-dst-eni": "eni-0f9e8d7c6b5a40312",
  "tgw-src-az-id": "use1-az1",
  "tgw-dst-az-id": "use1-az2",
  "tgw-pair-attachment-id": "tgw-attach-0f9e8d7c6b5a40312",
  "srcaddr": "10.0.1.25",
  "dstaddr": "10.2.0.14",
  "srcport": 51822,
  "dstport": 5432,
  "protocol": 6,
  "packets": 12,
  "bytes": 3180,
  "start": 1797764400,
  "end": 1797764460,
  "log-status": "OK",
  "type": "IPv4",
  "packets-lost-no-route": 0,
  "packets-lost-blackhole": 0,
  "packets-lost-mtu-exceeded": 0,
  "packets-lost-ttl-expired": 0,
  "tcp-flags": 18,
  "region": "us-east-1",
  "flow-direction": "ingress"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `us-east-1` |
| `ecs.destination.ip` | `10.2.0.14`, `192.0.2.61` |
| `ecs.destination.port` | `5432`, `443` |
| `ecs.error.code` | `no-route`, `NODATA` |
| `ecs.event.action` | `ingress` |
| `ecs.event.outcome` | `success`, `failure`, `unknown` |
| `ecs.event.provider` | `transitgateway.amazonaws.com` |
| `ecs.network.transport` | `tcp` |
| `ecs.resource.name` | `tgw-0a1b2c3d4e5f60718` |
| `ecs.resource.type` | `AWS::EC2::TransitGateway` |
| `ecs.source.ip` | `10.0.1.25` |
| `ecs.source.port` | `51822`, `44321` |

## Example queries

Count `ingress` events by `srcaddr`.

```query
_type=aws:tgwflow flow-direction=ingress | stats count() by srcaddr
```

List the destinations and ports with the most events.

```query
_type=aws:tgwflow | stats count() by ecs.destination.ip, ecs.destination.port | sort -count | limit 20
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=aws:tgwflow ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
