---
title: "CrowdStrike Falcon Event Streams"
description: "Connect CrowdStrike Falcon Event Streams to Trailgrep as source type crowdstrike:events, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# CrowdStrike Falcon Event Streams

CrowdStrike Falcon Event Streams: detections and console audit events (`crowdstrike:events`).

Events of this source type are stored with `_type` set to `crowdstrike:events`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: not for this source type. The files that the vendor writes to a bucket hold other records, the source type [`crowdstrike:fdr`](crowdstrike-fdr.md), and a bucket connection of this type is refused.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `metadata.eventCreationTime` and `event.UTCTimestamp` that holds a time.

## Set up

1. In the Falcon console open **Support and resources > API clients and keys** and
   create an API client with the **Event streams: Read** scope. Copy the client ID and
   the secret; the secret is shown once.
2. Note which Falcon cloud your tenant is on (US-1, US-2, EU-1 or a GovCloud region).
   The API base URL differs for each, for example `https://api.crowdstrike.com` for
   US-1 and `https://api.eu-1.crowdstrike.com` for EU-1.
3. In Trailgrep add a pull source of type `crowdstrike:events`. Enter the base URL, the
   client ID and the secret.
4. Each API client can hold one stream per application ID. If another tool already
   reads the stream, give Trailgrep its own application ID so the two do not disconnect
   each other.
5. Trailgrep remembers the last offset it read on each stream partition and resumes from
   it, so a restart does not lose events.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "metadata": {
    "customerIDString": "f9e8d7c6b5a4039281706f5e4d3c2b1a",
    "offset": 14947764,
    "eventType": "AuthActivityAuditEvent",
    "eventCreationTime": 1797763200000,
    "version": "1.0"
  },
  "event": {
    "UserId": "alice@example.com",
    "UserIp": "198.51.100.24",
    "OperationName": "twoFactorAuthenticate",
    "ServiceName": "CrowdStrike Authentication",
    "Success": true,
    "UTCTimestamp": 1797763200,
    "AuditKeyValues": [
      {
        "Key": "target_name",
        "ValueString": "alice@example.com"
      }
    ]
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `twoFactorAuthenticate`, `userAuthenticate`, `DetectionSummaryEvent` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `CrowdStrike Authentication`, `crowdstrike` |
| `ecs.resource.name` | `LAPTOP-EXAMPLE01` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com` |
| `ecs.user.id` | `alice@example.com`, `bob@example.com` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `alice` |

## Example queries

Count `twoFactorAuthenticate` events by `event.UserIp`.

```query
_type=crowdstrike:events event.OperationName=twoFactorAuthenticate | stats count() by event.UserIp
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=crowdstrike:events ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=crowdstrike:events ecs.user.name=alice | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
