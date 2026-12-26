---
title: "Slack audit logs"
description: "Connect Slack audit logs to Trailgrep as source type slack:audit, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Slack audit logs

Slack Audit Logs API entries, Enterprise Grid only (`slack:audit`).

Events of this source type are stored with `_type` set to `slack:audit`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `date_create`.

## Set up

1. The Audit Logs API is available on Slack Enterprise Grid only.
2. Create a Slack app at api.slack.com, add the user token scope `auditlogs:read`, and
   make the app available for organization-wide installation.
3. Have the organization owner install the app on the **organization**, not on a single
   workspace. Slack issues a user token that starts with `xoxp-`.
4. In Trailgrep add a pull source of type `slack:audit` and enter that token.
5. Slack keeps the audit log for a limited time. Trailgrep reads the last 24 hours on the
   first poll and then keeps up from there.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
  "date_create": 1797763200,
  "action": "user_login",
  "actor": {
    "type": "user",
    "user": {
      "id": "W0EXAMPLE01",
      "name": "Alice Example",
      "email": "alice@example.com",
      "team": "T0EXAMPLE01"
    }
  },
  "entity": {
    "type": "user",
    "user": {
      "id": "W0EXAMPLE01",
      "name": "Alice Example",
      "email": "alice@example.com",
      "team": "T0EXAMPLE01"
    }
  },
  "context": {
    "location": {
      "type": "enterprise",
      "id": "E0EXAMPLE01",
      "name": "Example Corp",
      "domain": "example-corp"
    },
    "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "ip_address": "198.51.100.24",
    "session_id": 100000000042
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `user_login`, `user_login_failed`, `public_channel_converted_to_private` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `slack` |
| `ecs.resource.name` | `Alice Example`, `Bob Example`, `incident-2026-12` |
| `ecs.resource.type` | `user`, `channel` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80`, `2001:db8:1f0a::4c2` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `admin@example.com` |
| `ecs.user.id` | `W0EXAMPLE01`, `W0EXAMPLE02`, `W0EXAMPLE09` |
| `ecs.user.name` | `Alice Example`, `Bob Example`, `Erin Admin` |
| `ecs.user.target.name` | `alice@example.com`, `bob@example.com` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...`, `python-requests/2.31.0` |

## Example queries

Count `user_login` events by `context.ip_address`.

```query
_type=slack:audit action=user_login | stats count() by context.ip_address
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=slack:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=slack:audit ecs.user.name="Erin Admin" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
