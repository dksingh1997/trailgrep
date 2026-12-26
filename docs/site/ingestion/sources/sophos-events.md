---
title: "Sophos Central events"
description: "Connect Sophos Central events to Trailgrep as source type sophos:events, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Sophos Central events

Sophos Central events from the SIEM Integration API (`sophos:events`).

Events of this source type are stored with `_type` set to `sophos:events`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `when` and `created_at` that holds a time.

## Set up

1. Sign in to Sophos Central as a super admin of the tenant whose events you want. Go
   to **Global Settings > API Credentials Management** and add a credential.
2. Give it the role **Service Principal ReadOnly**. That role can read events and
   alerts and cannot change settings. Do not use Service Principal Super Admin.
3. Copy the client ID and the client secret. The secret is shown once.
4. In Trailgrep add a pull source of type `sophos:events` with the client ID and the
   client secret. Trailgrep finds the tenant ID and the data region by itself.
5. Credentials created in Sophos Central Partner or Sophos Central Enterprise are not
   accepted: they cover many tenants and Trailgrep reads one. Create the credential
   inside the tenant.
6. Sophos keeps only the last 24 hours in this API. The first poll reads at most that
   much, and if Trailgrep is stopped for more than 24 hours the events in between are
   not recoverable from Sophos.
7. To skip noisy event types, list them under event types to leave out, separated by
   commas.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "6d4a3c9e-73f1-4b3a-9b0e-000000000001",
  "customer_id": "57ca9a6b-885f-4e36-95ec-000000000000",
  "severity": "MEDIUM",
  "group": "MALWARE",
  "type": "Event::Endpoint::Threat::Detected",
  "name": "Malware detected: 'EICAR-AV-Test' at 'C:\\Users\\alice\\Downloads\\eicar.com'",
  "location": "FINANCE-LAPTOP-07",
  "source": "FINANCE-LAPTOP-07\\alice",
  "source_info": {
    "ip": "10.1.39.32"
  },
  "endpoint_type": "computer",
  "endpoint_id": "4f725e46-a174-45a7-a352-000000000001",
  "user_id": "5d9b4d1b6c2f3a0e9c000001",
  "threat": "EICAR-AV-Test",
  "when": "2026-12-20T09:12:44.000Z",
  "created_at": "2026-12-20T09:12:45.317Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.80` |
| `ecs.destination.port` | `8443` |
| `ecs.error.message` | `Failed to install sophos-endpoint: download of the update...` |
| `ecs.event.action` | `Event::Endpoint::Threat::Detected`, `Event::Endpoint::UpdateFailure`, `Event::Endpoint::Threat::IpsOutboundDetection` |
| `ecs.event.outcome` | `unknown`, `failure` |
| `ecs.event.provider` | `sophos` |
| `ecs.resource.name` | `FINANCE-LAPTOP-07`, `build-server-02`, `SALES-PC-11` |
| `ecs.resource.type` | `computer`, `server` |
| `ecs.source.ip` | `10.1.39.32`, `192.168.7.30`, `10.1.40.11` |
| `ecs.user.id` | `5d9b4d1b6c2f3a0e9c000001`, `5d9b4d1b6c2f3a0e9c000003` |
| `ecs.user.name` | `FINANCE-LAPTOP-07\alice`, `Bob Example` |

## Example queries

Count `Event::Endpoint::Threat::Detected` events by `source_info.ip`.

```query
_type=sophos:events type=Event::Endpoint::Threat::Detected | stats count() by source_info.ip
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=sophos:events ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

See what one user did, counted by action.

```query
_type=sophos:events ecs.user.name="Bob Example" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
