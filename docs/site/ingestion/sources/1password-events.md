---
title: "1Password events"
description: "Connect 1Password events to Trailgrep as source type 1password:events, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# 1Password events

1Password Events API records (`1password:events`).

Events of this source type are stored with `_type` set to `1password:events`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `timestamp`.

## Set up

1. The Events API needs a 1Password Business account. Sign in as an owner or
   administrator and open **Integrations > Directory**.
2. Under Events Reporting choose **Other**, give the integration a name, and issue a
   bearer token. Tick the three event types: sign-in attempts, item usage and audit
   events. Choose an expiry that matches your rotation policy.
3. Copy the token; it is shown once.
4. In Trailgrep add a pull source of type `1password:events`. Enter the token and the
   Events API URL for your region: `https://events.1password.com`,
   `https://events.1password.ca`, `https://events.1password.eu` or
   `https://events.ent.1password.com`.
5. 1Password never sends item contents, only that an item was used and by whom.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "uuid": "EXAMPLESIGNIN00000000000A1",
  "session_uuid": "EXAMPLESESSION0000000000A1",
  "timestamp": "2026-12-20T10:25:00.119308321Z",
  "country": "IE",
  "category": "success",
  "type": "credentials_ok",
  "details": null,
  "target_user": {
    "uuid": "EXAMPLEUSERALICE00000000A1",
    "name": "Alice Example",
    "email": "alice@example.com"
  },
  "client": {
    "app_name": "1Password Browser Extension",
    "app_version": "20290",
    "platform_name": "Chrome",
    "platform_version": "131.0.0.0",
    "os_name": "MacOSX",
    "os_version": "15.1",
    "ip_address": "198.51.100.24"
  },
  "location": {
    "country": "IE",
    "region": "Leinster",
    "city": "Dublin",
    "latitude": 53.3331,
    "longitude": -6.2489
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `password_secret_bad` |
| `ecs.event.action` | `credentials_ok`, `password_secret_bad`, `reveal` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `1password` |
| `ecs.resource.name` | `EXAMPLEITEM0000000000000C3`, `Owners` |
| `ecs.resource.type` | `item`, `gm` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80`, `198.51.100.77` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `admin@example.com` |
| `ecs.user.id` | `EXAMPLEUSERALICE00000000A1`, `EXAMPLEUSERBOB0000000000B2`, `EXAMPLEUSERERIN000000000D4` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `admin@example.com` |
| `ecs.user.target.name` | `bob@example.com` |

## Example queries

Count `credentials_ok` events by `client.ip_address`.

```query
_type=1password:events type=credentials_ok | stats count() by client.ip_address
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=1password:events ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=1password:events ecs.user.name="admin@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
