---
title: "CrowdStrike Falcon Data Replicator"
description: "Connect CrowdStrike Falcon Data Replicator to Trailgrep as source type crowdstrike:fdr, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# CrowdStrike Falcon Data Replicator

CrowdStrike Falcon Data Replicator sensor events (`crowdstrike:fdr`).

Events of this source type are stored with `_type` set to `crowdstrike:fdr`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Event time**: the first of `timestamp` and `ContextTimeStamp` that holds a time.
- **Default key pattern**: `(^|/)data/[0-9a-fA-F-]+/part-\d+\.gz$`. Object keys that do not match are skipped.

## Set up

1. Falcon Data Replicator is a paid add-on. Ask CrowdStrike to enable it for your
   customer ID, then create an FDR feed in the Falcon console.
2. FDR writes batches to an S3 bucket that CrowdStrike owns and announces each batch on
   an SQS queue. Run CrowdStrike's replicator (or your own copy job) to copy the batches
   into a bucket in your account, keeping the `data/<batch>/part-*.gz` layout.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on your bucket.
4. In Trailgrep add an S3 source of type `crowdstrike:fdr` with the bucket and prefix.
5. FDR is very high volume. Limit the feed to the event types you need, or start with
   a few days and check the size.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "event_simpleName": "ProcessRollup2",
  "name": "ProcessRollup2V19",
  "aid": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
  "cid": "f9e8d7c6b5a4039281706f5e4d3c2b1a",
  "aip": "198.51.100.24",
  "timestamp": "1797762000412",
  "event_platform": "Win",
  "id": "3c4d5e6f-7a8b-11ef-9c0d-0a1b2c3d4e5f",
  "ConfigBuild": "1007.3.0018410.1",
  "TargetProcessId": "880123456789",
  "ParentProcessId": "880123400000",
  "SourceProcessId": "880123400000",
  "ImageFileName": "\\Device\\HarddiskVolume3\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "CommandLine": "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Temp\\collect.ps1",
  "ParentBaseFileName": "cmd.exe",
  "SHA256HashData": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "UserName": "alice",
  "UserSid": "S-1-5-21-1111111111-2222222222-3333333333-1105",
  "ProcessStartTime": "1797762000.301",
  "IntegrityLevel": "8192"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.200` |
| `ecs.destination.port` | `443` |
| `ecs.error.code` | `3221225578` |
| `ecs.event.action` | `ProcessRollup2`, `UserLogonFailed2`, `NetworkConnectIP4` |
| `ecs.event.outcome` | `failure` |
| `ecs.event.provider` | `crowdstrike` |
| `ecs.network.transport` | `tcp` |
| `ecs.resource.name` | `\Device\HarddiskVolume3\Windows\System32\WindowsPowerShel...`, `1b2c3d4e5f60718293a4b5c6d7e8f90a`, `0a1b2c3d4e5f60718293a4b5c6d7e8f9` |
| `ecs.resource.type` | `process`, `host` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80`, `10.0.4.17` |
| `ecs.source.port` | `51822` |
| `ecs.user.id` | `S-1-5-21-1111111111-2222222222-3333333333-1105` |
| `ecs.user.name` | `alice`, `administrator` |

## Example queries

Count `ProcessRollup2` events by `aip`.

```query
_type=crowdstrike:fdr event_simpleName=ProcessRollup2 | stats count() by aip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=crowdstrike:fdr ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=crowdstrike:fdr ecs.user.name=administrator | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
