---
title: "Microsoft Defender Antivirus events"
description: "Connect Microsoft Defender Antivirus events to Trailgrep as source type windows:defender, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Microsoft Defender Antivirus events

Microsoft Defender Antivirus events, as JSON from a forwarder (`windows:defender`).

Events of this source type are stored with `_type` set to `windows:defender`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `@timestamp`, `EventTime`, `TimeCreated`, `System.TimeCreated.SystemTime`, `Event.System.TimeCreated.SystemTime`, `System.TimeCreated.@SystemTime`, `Event.System.TimeCreated.@SystemTime` and `TimeGenerated` that holds a time.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Collect the `Microsoft-Windows-Windows Defender/Operational` channel with the forwarder you already run.
   Winlogbeat or Elastic Agent: add the channel under `winlogbeat.event_logs`. NXLog:
   read it with `im_msvistalog` and call `to_json()`. Both write one JSON object per
   event.
2. Send the output to S3: through Logstash or Amazon Data Firehose for Winlogbeat,
   through the `om_file` output and a sync job or an S3 output for NXLog. Events can
   also be posted to a Trailgrep push receiver.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source (or a push receiver) of type `windows:defender`.
5. Each forwarder names the fields its own way, for example `winlog.event_id`
   (Winlogbeat) and `EventID` (NXLog). The `ecs` fields are the same for all of them,
   so write shared detection rules against `ecs`.
6. NXLog writes `EventTime` in the local time of the host unless it is told
   otherwise. Trailgrep reads a time without a zone as UTC, so run the forwarder in UTC
   or have it add the offset.
7. The event data names of this channel contain spaces (`Threat Name`,
   `Detection User`). Quote such a field with backticks in a query, for example
   `` `winlog.event_data.Threat Name`:EICAR ``.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "@timestamp": "2026-12-20T12:10:04.611Z",
  "host": {
    "name": "ws-0142.example.com"
  },
  "winlog": {
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "computer_name": "ws-0142.example.com",
    "event_id": "1116",
    "provider_name": "Microsoft-Windows-Windows Defender",
    "record_id": 4182,
    "event_data": {
      "Product Name": "Microsoft Defender Antivirus",
      "Detection ID": "{4E1C3B0A-6C1D-4E0B-9F3A-2B7D5A1C9E10}",
      "Detection Time": "2026-12-20T12:10:04.402Z",
      "Threat ID": "2147519003",
      "Threat Name": "Virus:DOS/EICAR_Test_File",
      "Severity Name": "Severe",
      "Category Name": "Virus",
      "Source Name": "Real-Time Protection",
      "Process Name": "C:\\Windows\\explorer.exe",
      "Detection User": "EXAMPLE\\bob",
      "Path": "file:_C:\\Users\\bob\\Downloads\\eicar.com",
      "Origin Name": "Local machine",
      "Type Name": "Concrete",
      "Action Name": "Not Applicable"
    }
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `0x80508023` |
| `ecs.error.message` | `The program could not find the malware and other potentia...` |
| `ecs.event.action` | `MALWAREPROTECTION_STATE_MALWARE_DETECTED`, `MALWAREPROTECTION_STATE_MALWARE_ACTION_FAILED`, `MALWAREPROTECTION_RTP_DISABLED` |
| `ecs.event.outcome` | `failure` |
| `ecs.event.provider` | `Microsoft-Windows-Windows Defender` |
| `ecs.resource.name` | `file:_C:\Users\bob\Downloads\eicar.com`, `ws-0142.example.com` |
| `ecs.resource.type` | `file`, `host` |
| `ecs.user.name` | `bob` |

## Example queries

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=windows:defender ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=windows:defender ecs.user.name=bob | stats count() by ecs.event.action
```

Count events by action.

```query
_type=windows:defender | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
