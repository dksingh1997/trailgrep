---
title: "Google Cloud VPC Flow Logs"
description: "Connect Google Cloud VPC Flow Logs to Trailgrep as source type gcp:vpcflow, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Google Cloud VPC Flow Logs

Google Cloud VPC Flow Logs, exported by a Logging sink (`gcp:vpcflow`).

Events of this source type are stored with `_type` set to `gcp:vpcflow`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `jsonPayload.start_time`, `timestamp` and `receiveTimestamp` that holds a time.
- **Default key pattern**: `compute\.googleapis\.com/vpc_flows/\d{4}/\d{2}/\d{2}/[^/]+\.json$`. Object keys that do not match are skipped.

## Set up

1. Turn on flow logs for each subnet you want covered: **VPC network > VPC networks >
   (subnet) > Edit > Flow logs: On**. Choose the aggregation interval and the sample
   rate there. A rate of 0.5 logs half of the flows.
2. In **Logging > Log router** create a sink with the inclusion filter
   `log_id("compute.googleapis.com/vpc_flows")`.
3. Choose where the sink writes. Either a Cloud Storage bucket, which Trailgrep reads
   directly, or a Pub/Sub topic with a push subscription that points at a Trailgrep push
   receiver.
4. Grant the sink's writer identity permission on the destination (Storage Object
   Creator on the bucket, or Pub/Sub Publisher on the topic).
5. In Trailgrep add a connection of type `gcp:vpcflow`. For the bucket, choose Google
   Cloud Storage and enter the bucket and an HMAC key of a service account that may
   read it (Storage Object Viewer). For Pub/Sub, choose HTTP push.
6. Flow logs are samples, and they hold allowed traffic only. Connections that a
   firewall rule denied are in the firewall rules log, which this source does not
   read.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "insertId": "1b2c3d4e5f6a7",
  "jsonPayload": {
    "connection": {
      "src_ip": "10.128.0.12",
      "src_port": 51022,
      "dest_ip": "203.0.113.80",
      "dest_port": 443,
      "protocol": 6
    },
    "reporter": "SRC",
    "start_time": "2026-12-20T12:15:02.118204551Z",
    "end_time": "2026-12-20T12:15:02.911307442Z",
    "bytes_sent": "18422",
    "packets_sent": "31",
    "src_instance": {
      "project_id": "example-prod",
      "region": "us-central1",
      "vm_name": "web-01",
      "zone": "us-central1-a"
    },
    "src_vpc": {
      "project_id": "example-prod",
      "subnetwork_name": "prod-subnet",
      "vpc_name": "prod-vpc"
    },
    "dest_location": {
      "asn": 64496,
      "continent": "Europe",
      "country": "nld"
    }
  },
  "logName": "projects/example-prod/logs/compute.googleapis.com%2Fvpc_flows",
  "receiveTimestamp": "2026-12-20T12:15:11.330Z",
  "resource": {
    "type": "gce_subnetwork",
    "labels": {
      "location": "us-central1-a",
      "project_id": "example-prod",
      "subnetwork_id": "4821903355577788991",
      "subnetwork_name": "prod-subnet"
    }
  },
  "timestamp": "2026-12-20T12:15:11.330Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `example-prod` |
| `ecs.cloud.provider` | `gcp` |
| `ecs.cloud.region` | `us-central1-a` |
| `ecs.destination.ip` | `203.0.113.80`, `10.128.0.12`, `10.128.0.2` |
| `ecs.destination.port` | `443`, `22`, `53` |
| `ecs.event.action` | `flow` |
| `ecs.event.provider` | `compute.googleapis.com` |
| `ecs.network.transport` | `tcp`, `udp` |
| `ecs.resource.name` | `web-01` |
| `ecs.resource.type` | `gce_instance` |
| `ecs.source.geo.country_iso_code` | `US` |
| `ecs.source.ip` | `10.128.0.12`, `198.51.100.24` |
| `ecs.source.port` | `51022`, `40112`, `53211` |

## Example queries

List the destinations and ports with the most events.

```query
_type=gcp:vpcflow | stats count() by ecs.destination.ip, ecs.destination.port | sort -count | limit 20
```

See what one address connected to.

```query
_type=gcp:vpcflow ecs.source.ip=10.128.0.12 | stats count() by ecs.destination.ip, ecs.destination.port
```

Count events by action.

```query
_type=gcp:vpcflow | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
