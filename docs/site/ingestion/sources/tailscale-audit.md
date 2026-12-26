---
title: "Tailscale configuration audit logs"
description: "Connect Tailscale configuration audit logs to Trailgrep as source type tailscale:audit, check a sample event and its normalized fields, and start from three example queries."
order: 50
---

# Tailscale configuration audit logs

Tailscale configuration audit logs (`tailscale:audit`).

Events of this source type are stored with `_type` set to `tailscale:audit`. It is listed under Network in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `eventTime`.

## Set up

1. In the Tailscale admin console open the **Trust credentials** page, select
   **Credential**, then **OAuth**. Among the operations select only **Read** for the
   configuration logs, which is the scope `logs:configuration:read`, and generate the
   credential. Copy the client ID and the client secret; the secret is shown once.
   This takes an Owner, Admin, Network admin or IT admin. An OAuth client is not tied
   to a person, does not expire and, scoped like this, can read nothing but these logs.
2. In Trailgrep add a pull source of type `tailscale:audit` with the client ID and the
   client secret. Leave the tailnet as `-` to use the tailnet the client belongs to.
3. Alternative: an API access token from the **Keys** page. It carries every
   permission of the user who created it and expires after at most 90 days, so
   prefer the OAuth client.
4. Configuration audit logs are on for every tailnet and plan and are kept for 90
   days. Trailgrep polls every few minutes, re-reads the last five minutes each time and
   keeps its place between polls. The first poll reads the last 24 hours.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "action": "UPDATE",
  "actor": {
    "displayName": "Alice Architect",
    "id": "uZKk3KSfrH11DEVEL",
    "loginName": "alice@example.com",
    "type": "USER"
  },
  "deferredAt": "0001-01-01T00:00:00Z",
  "eventGroupID": "0378d8f57300d172ef7ae3826e097ef0",
  "eventTime": "2026-12-20T10:13:30.136022207Z",
  "new": "2027-06-18T10:13:30.134350003Z",
  "old": "0001-01-01T00:00:00Z",
  "origin": "ADMIN_CONSOLE",
  "target": {
    "id": "nBLYviWLGB21DEVEL",
    "name": "build-server.example.ts.net",
    "property": "KEY_EXPIRY_TIME",
    "type": "NODE"
  },
  "type": "CONFIG"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.message` | `user does not have permission to edit the tailnet policy ...` |
| `ecs.event.action` | `NODE.UPDATE.KEY_EXPIRY_TIME`, `API_KEY.CREATE`, `TAILNET.UPDATE.ACL` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `tailscale` |
| `ecs.resource.name` | `build-server.example.ts.net`, `Control API key`, `example.com` |
| `ecs.resource.type` | `NODE`, `API_KEY`, `TAILNET` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `carol@example.com` |
| `ecs.user.id` | `uZKk3KSfrH11DEVEL`, `uc4p8fRHvJ11DEVEL`, `uR5nW8yB3d11DEVEL` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `carol@example.com` |

## Example queries

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=tailscale:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=tailscale:audit ecs.user.name="carol@example.com" | stats count() by ecs.event.action
```

Count events by action.

```query
_type=tailscale:audit | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
