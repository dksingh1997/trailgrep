---
title: "Sophos Central alerts"
description: "Connect Sophos Central alerts to Trailgrep as source type sophos:alerts, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Sophos Central alerts

Sophos Central alerts from the SIEM Integration API (`sophos:alerts`).

Events of this source type are stored with `_type` set to `sophos:alerts`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `when` and `created_at` that holds a time.

## Set up

1. Sign in to Sophos Central as a super admin of the tenant whose alerts you want. Go
   to **Global Settings > API Credentials Management** and add a credential.
2. Give it the role **Service Principal ReadOnly**. That role can read events and
   alerts and cannot acknowledge alerts or change settings.
3. Copy the client ID and the client secret. The secret is shown once. The same
   credential can serve the `sophos:events` source.
4. In Trailgrep add a pull source of type `sophos:alerts` with the client ID and the
   client secret. Trailgrep finds the tenant ID and the data region by itself.
5. Credentials created in Sophos Central Partner or Sophos Central Enterprise are not
   accepted. Create the credential inside the tenant.
6. Sophos keeps only the last 24 hours in this API. If Trailgrep is stopped for more than
   24 hours, the alerts raised in between are not recoverable from Sophos.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "9b1f0c2d-1111-4a5b-8c6d-000000000001",
  "customer_id": "57ca9a6b-885f-4e36-95ec-000000000000",
  "type": "Event::Endpoint::Threat::CleanupFailed",
  "severity": "high",
  "source": "FINANCE-LAPTOP-07\\alice",
  "location": "FINANCE-LAPTOP-07",
  "threat": "Troj/Agent-EXMPL",
  "threat_cleanable": true,
  "description": "Manual cleanup required: 'Troj/Agent-EXMPL' at 'C:\\Users\\alice\\AppData\\Roaming\\svc.exe'",
  "event_service_event_id": "9b1f0c2d-1111-4a5b-8c6d-0000000000e1",
  "data": {
    "endpoint_id": "4f725e46-a174-45a7-a352-000000000001",
    "endpoint_java_id": "f427e564-471a-544a-7a53-000000000001",
    "endpoint_type": "computer",
    "endpoint_platform": "windows",
    "threat_id": "5c8f6e0000000000000000a1",
    "threat_status": "CLEANUP_FAILED",
    "source_info": {
      "ip": "10.1.39.32"
    },
    "user_match_uuid": "0e6b2f6c-2222-4d3e-9f4a-000000000001"
  },
  "info": {},
  "when": "2026-12-20T09:20:00.000Z",
  "created_at": "2026-12-20T09:20:02.411Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `CLEANUP_FAILED` |
| `ecs.error.message` | `Manual cleanup required: 'Troj/Agent-EXMPL' at 'C:\Users\...` |
| `ecs.event.action` | `Event::Endpoint::Threat::CleanupFailed`, `Event::Endpoint::NotProtected`, `Event::Endpoint::Threat::Detected` |
| `ecs.event.outcome` | `failure`, `unknown`, `success` |
| `ecs.event.provider` | `sophos` |
| `ecs.resource.name` | `FINANCE-LAPTOP-07`, `build-server-02`, `SALES-PC-11` |
| `ecs.resource.type` | `computer`, `server` |
| `ecs.source.ip` | `10.1.39.32`, `192.168.7.30`, `10.1.40.11` |
| `ecs.user.id` | `0e6b2f6c-2222-4d3e-9f4a-000000000001` |
| `ecs.user.name` | `FINANCE-LAPTOP-07\alice`, `Bob Example` |

## Example queries

Count `Event::Endpoint::Threat::CleanupFailed` events by `data.source_info.ip`.

```query
_type=sophos:alerts type=Event::Endpoint::Threat::CleanupFailed | stats count() by data.source_info.ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=sophos:alerts ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=sophos:alerts ecs.user.name="Bob Example" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
