---
title: "Cisco Duo administrator activity"
description: "Connect Cisco Duo administrator activity to Trailgrep as source type duo:admin, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Cisco Duo administrator activity

Cisco Duo administrator activity logs, Admin API v2 (`duo:admin`).

Events of this source type are stored with `_type` set to `duo:admin`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `ts`, `isotimestamp` and `timestamp` that holds a time.

## Set up

1. In the Duo Admin Panel open **Applications > Protect an Application** and add the
   **Admin API** application. Only an owner can do this.
2. Grant it the **Grant read log** permission and nothing else.
3. Copy the integration key, the secret key and the API host name
   (`api-XXXXXXXX.duosecurity.com`).
4. In Trailgrep add a pull source of type `duo:admin` and enter those three values. The
   same Admin API application can also feed a `duo:auth` source.
5. The activity log covers administrator sign-ins and changes to users, groups,
   policies, applications and devices.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "access_device": {
    "browser": "Chrome",
    "browser_version": "131.0.0.0",
    "ip": {
      "address": "198.51.100.77"
    },
    "location": {
      "city": "Dublin",
      "country": "Ireland",
      "state": "Leinster"
    },
    "os": "Mac OS X",
    "os_version": "15.1"
  },
  "action": {
    "details": null,
    "name": "user_update"
  },
  "activity_id": "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d01",
  "actor": {
    "details": "{\"created\": \"2025-03-04T09:00:00.000000+00:00\", \"last_login\": \"2026-12-20T10:01:12.000000+00:00\", \"status\": \"Active\"}",
    "key": "DEEXAMPLE0000000001",
    "name": "Erin Admin",
    "type": "admin"
  },
  "akey": "DAEXAMPLE0000000001",
  "application": null,
  "old_target": null,
  "outcome": {
    "result": "SUCCESS"
  },
  "target": {
    "details": "{\"status\": \"Bypass\"}",
    "key": "DUEXAMPLE0000000002",
    "name": "bob",
    "type": "user"
  },
  "ts": "2026-12-20T10:31:45.304000+00:00"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `user_update`, `admin_login_error`, `integration_create` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `duo` |
| `ecs.resource.name` | `bob`, `Example SSO` |
| `ecs.resource.type` | `user` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.77`, `203.0.113.80` |
| `ecs.user.email` | `admin@example.com` |
| `ecs.user.id` | `DEEXAMPLE0000000001` |
| `ecs.user.name` | `Erin Admin`, `admin@example.com` |
| `ecs.user.target.name` | `bob` |

## Example queries

Count `user_update` events by `access_device.ip.address`.

```query
_type=duo:admin action.name=user_update | stats count() by access_device.ip.address
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=duo:admin ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=duo:admin ecs.user.name="Erin Admin" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
