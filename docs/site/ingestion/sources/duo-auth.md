---
title: "Cisco Duo authentication logs"
description: "Connect Cisco Duo authentication logs to Trailgrep as source type duo:auth, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Cisco Duo authentication logs

Cisco Duo authentication logs, Admin API v2 (`duo:auth`).

Events of this source type are stored with `_type` set to `duo:auth`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `isotimestamp` and `timestamp` that holds a time.

## Set up

1. In the Duo Admin Panel open **Applications > Protect an Application** and add the
   **Admin API** application. Only an owner can do this.
2. Grant it the **Grant read log** permission and nothing else.
3. Copy the integration key, the secret key and the API host name
   (`api-XXXXXXXX.duosecurity.com`).
4. In Trailgrep add a pull source of type `duo:auth` and enter those three values. Add a
   second source of type `duo:admin` with the same values if you also want
   administrator and activity events.
5. Duo makes authentication records available about two minutes after the event, so
   Trailgrep reads up to two minutes behind the present.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "access_device": {
    "browser": "Chrome",
    "browser_version": "131.0.0.0",
    "flash_version": "uninstalled",
    "hostname": null,
    "ip": "198.51.100.24",
    "is_encryption_enabled": true,
    "is_firewall_enabled": true,
    "is_password_set": true,
    "java_version": "uninstalled",
    "location": {
      "city": "Dublin",
      "country": "Ireland",
      "state": "Leinster"
    },
    "os": "Mac OS X",
    "os_version": "15.1",
    "security_agents": []
  },
  "alias": "",
  "application": {
    "key": "DIEXAMPLE0000000001",
    "name": "Example VPN"
  },
  "auth_device": {
    "ip": "198.51.100.30",
    "key": "DPEXAMPLE0000000001",
    "location": {
      "city": "Dublin",
      "country": "Ireland",
      "state": "Leinster"
    },
    "name": "+12025550143"
  },
  "email": "alice@example.com",
  "event_type": "authentication",
  "factor": "duo_push",
  "isotimestamp": "2026-12-20T10:20:00.000000+00:00",
  "ood_software": null,
  "reason": "user_approved",
  "result": "success",
  "timestamp": 1797762000,
  "trusted_endpoint_status": "not trusted",
  "txid": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c01",
  "user": {
    "groups": [
      "Example Engineering"
    ],
    "key": "DUEXAMPLE0000000001",
    "name": "alice"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `user_marked_fraud` |
| `ecs.event.action` | `authentication` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `duo` |
| `ecs.resource.name` | `Example VPN` |
| `ecs.resource.type` | `application` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com` |
| `ecs.user.id` | `DUEXAMPLE0000000001`, `DUEXAMPLE0000000002` |
| `ecs.user.name` | `alice`, `bob` |

## Example queries

Count `authentication` events by `access_device.ip`.

```query
_type=duo:auth event_type=authentication | stats count() by access_device.ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=duo:auth ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=duo:auth ecs.user.name=bob | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
