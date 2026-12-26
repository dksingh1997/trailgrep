---
title: "Windows Security event log"
description: "Connect Windows Security event log to Trailgrep as source type windows:security, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Windows Security event log

Windows Security event log, as JSON from a forwarder (`windows:security`).

Events of this source type are stored with `_type` set to `windows:security`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `@timestamp`, `EventTime`, `TimeCreated`, `System.TimeCreated.SystemTime`, `Event.System.TimeCreated.SystemTime`, `System.TimeCreated.@SystemTime`, `Event.System.TimeCreated.@SystemTime` and `TimeGenerated` that holds a time.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Collect the `Security` channel with the forwarder you already run.
   Winlogbeat or Elastic Agent: add the channel under `winlogbeat.event_logs`. NXLog:
   read it with `im_msvistalog` and call `to_json()`. Both write one JSON object per
   event.
2. Send the output to S3: through Logstash or Amazon Data Firehose for Winlogbeat,
   through the `om_file` output and a sync job or an S3 output for NXLog. Events can
   also be posted to a Trailgrep push receiver.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source (or a push receiver) of type `windows:security`.
5. Each forwarder names the fields its own way, for example `winlog.event_id`
   (Winlogbeat) and `EventID` (NXLog). The `ecs` fields are the same for all of them,
   so write shared detection rules against `ecs`.
6. NXLog writes `EventTime` in the local time of the host unless it is told
   otherwise. Trailgrep reads a time without a zone as UTC, so run the forwarder in UTC
   or have it add the offset.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "EventTime": "2026-01-30T10:12:02.577206+01:00",
  "Hostname": "SRV-AD.domain.local",
  "Keywords": "9232379236109516800",
  "EventID": 4624,
  "SourceName": "Microsoft-Windows-Security-Auditing",
  "RecordNumber": 2593,
  "ActivityID": "{9F55F44E-A0CE-0003-C2F4-559FCEA0D801}",
  "ExecutionProcessID": 636,
  "ExecutionThreadID": 860,
  "Channel": "Security",
  "Category": "Logon",
  "SubjectUserSid": "S-1-0-0",
  "SubjectUserName": "-",
  "SubjectDomainName": "-",
  "SubjectLogonId": "0x0",
  "TargetUserSid": "S-1-5-21-1241979678-2462307911-3370647597-1103",
  "TargetUserName": "PC1$",
  "TargetDomainName": "DOMAIN.LOCAL",
  "TargetLogonId": "0x121334",
  "LogonType": "3",
  "LogonProcessName": "Kerberos",
  "AuthenticationPackageName": "Kerberos",
  "WorkstationName": "-",
  "LogonGuid": "{72e0f6ab-7332-5b0f-7ecb-96939bff476e}",
  "TransmittedServices": "-",
  "LmPackageName": "-",
  "KeyLength": "0",
  "ProcessId": "0x0",
  "ProcessName": "-",
  "IpAddress": "192.168.1.100",
  "IpPort": "49732",
  "ImpersonationLevel": "%%1840",
  "RestrictedAdminMode": "-",
  "TargetOutboundUserName": "-",
  "TargetOutboundDomainName": "-",
  "VirtualAccount": "%%1843",
  "TargetLinkedLogonId": "0x0",
  "ElevatedToken": "%%1842",
  "EventReceivedTime": "2026-01-30T10:12:51.919931+01:00"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `0xc0000234` |
| `ecs.event.action` | `logon`, `user-account-created` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `Microsoft-Windows-Security-Auditing` |
| `ecs.resource.name` | `SRV-AD.domain.local`, `DC01.contoso.local`, `dc01.example.com` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `192.168.1.100`, `127.0.0.1` |
| `ecs.source.port` | `49732` |
| `ecs.user.id` | `S-1-5-21-1241979678-2462307911-3370647597-1103`, `S-1-5-21-1111111111-2222222222-3333333333-1104` |
| `ecs.user.name` | `PC1$`, `Auditor`, `alice` |
| `ecs.user.target.name` | `svc-backup2` |

## Example queries

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=windows:security ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=windows:security ecs.user.name=alice | stats count() by ecs.event.action
```

Count events by action.

```query
_type=windows:security | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
