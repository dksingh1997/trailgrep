---
title: "Windows Sysmon"
description: "Connect Windows Sysmon to Trailgrep as source type windows:sysmon, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Windows Sysmon

Windows Sysmon events, as JSON from a forwarder (`windows:sysmon`).

Events of this source type are stored with `_type` set to `windows:sysmon`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `@timestamp`, `EventTime`, `TimeCreated`, `System.TimeCreated.SystemTime`, `Event.System.TimeCreated.SystemTime`, `System.TimeCreated.@SystemTime`, `Event.System.TimeCreated.@SystemTime` and `TimeGenerated` that holds a time.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Collect the `Microsoft-Windows-Sysmon/Operational` channel with the forwarder you already run.
   Winlogbeat or Elastic Agent: add the channel under `winlogbeat.event_logs`. NXLog:
   read it with `im_msvistalog` and call `to_json()`. Both write one JSON object per
   event.
2. Send the output to S3: through Logstash or Amazon Data Firehose for Winlogbeat,
   through the `om_file` output and a sync job or an S3 output for NXLog. Events can
   also be posted to a Trailgrep push receiver.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source (or a push receiver) of type `windows:sysmon`.
5. Each forwarder names the fields its own way, for example `winlog.event_id`
   (Winlogbeat) and `EventID` (NXLog). The `ecs` fields are the same for all of them,
   so write shared detection rules against `ecs`.
6. NXLog writes `EventTime` in the local time of the host unless it is told
   otherwise. Trailgrep reads a time without a zone as UTC, so run the forwarder in UTC
   or have it add the offset.
7. Sysmon records only what its configuration file asks for. Network connections
   (event 3) and DNS queries (event 22) are off until a rule turns them on.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "EventTime": "2015-04-27 15:23:46",
  "Hostname": "WIN-OUNNPISDHIG",
  "Keywords": -9223372036854776000,
  "EventType": "INFO",
  "SeverityValue": 2,
  "Severity": "INFO",
  "EventID": 1,
  "SourceName": "Microsoft-Windows-Sysmon",
  "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
  "Version": 3,
  "Task": 1,
  "OpcodeValue": 0,
  "RecordNumber": 2335906,
  "ProcessID": 1680,
  "ThreadID": 1728,
  "Channel": "Microsoft-Windows-Sysmon/Operational",
  "Domain": "NT AUTHORITY",
  "AccountName": "SYSTEM",
  "UserID": "SYSTEM",
  "AccountType": "Well Known Group",
  "Opcode": "Info",
  "UtcTime": "2015.04.27. 13:23",
  "ProcessGuid": "{00000000-3862-553E-0000-001051D40527}",
  "Image": "c:\\Program Files (x86)\\nxlog\\nxlog.exe",
  "CommandLine": "\"c:\\Program Files (x86)\\nxlog\\nxlog.exe\" -f",
  "User": "WIN-OUNNPISDHIG\\Administrator",
  "LogonGuid": "{00000000-568E-5453-0000-0020D5ED0400}",
  "LogonId": "0x4edd5",
  "TerminalSessionId": "2",
  "IntegrityLevel": "High",
  "HashType": "SHA1",
  "Hash": "1DCE4B0F24C40473CE7B2C57EB4F7E9E3E14BF94",
  "ParentProcessGuid": "{00000000-3862-553E-0000-001088D30527}",
  "ParentProcessId": "26544",
  "ParentImage": "C:\\msys\\1.0\\bin\\sh.exe",
  "ParentCommandLine": "C:\\msys\\1.0\\bin\\sh.exe",
  "EventReceivedTime": "2015-04-27 15:23:47",
  "SourceModuleName": "in",
  "SourceModuleType": "im_msvistalog"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.80` |
| `ecs.destination.port` | `8443` |
| `ecs.dns.question.name` | `x7f3k2q9.tunnel.example.com` |
| `ecs.dns.response_code` | `NXDOMAIN` |
| `ecs.error.code` | `NXDOMAIN` |
| `ecs.event.action` | `ProcessCreate`, `NetworkConnect`, `DnsQuery` |
| `ecs.event.outcome` | `failure` |
| `ecs.event.provider` | `Microsoft-Windows-Sysmon` |
| `ecs.network.transport` | `tcp` |
| `ecs.resource.name` | `c:\Program Files (x86)\nxlog\nxlog.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `x7f3k2q9.tunnel.example.com` |
| `ecs.resource.type` | `process`, `domain` |
| `ecs.source.ip` | `10.0.4.142` |
| `ecs.source.port` | `50412` |
| `ecs.user.name` | `Administrator`, `bob` |

## Example queries

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=windows:sysmon ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=windows:sysmon ecs.user.name=bob | stats count() by ecs.event.action
```

List the names that are looked up most.

```query
_type=windows:sysmon | stats count() by ecs.dns.question.name | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
