---
title: "Wiz audit log"
description: "Connect Wiz audit log to Trailgrep as source type wiz:audit, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# Wiz audit log

Wiz audit log entries (`wiz:audit`).

Events of this source type are stored with `_type` set to `wiz:audit`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `timestamp`.

## Set up

1. In the Wiz portal open **Settings > Access management > Service accounts** and add a
   service account of type **Custom integration (GraphQL API)**.
2. Give it only the API scope `admin:audit`. Copy the client ID and the client secret;
   the secret is shown once.
3. Open your user menu and choose **Tenant info**. Copy the **API endpoint URL**, for
   example `https://api.us17.app.wiz.io/graphql`.
4. In Trailgrep add a pull source of type `wiz:audit` and enter the API endpoint URL, the
   client ID and the client secret.
5. Trailgrep polls every few minutes and keeps its place between polls. The first poll
   reads the last 24 hours.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "3f2a9c1e-7b64-4d0a-9e51-2c8d5f6a7b90",
  "action": "Login",
  "requestId": "b1946ac9-2d3e-4f5a-8b7c-6d5e4f3a2b1c",
  "status": "SUCCESS",
  "timestamp": "2026-12-20T11:58:02.412356Z",
  "actionParameters": {
    "clientID": "example-client",
    "name": "alice@example.com",
    "products": [
      "*"
    ],
    "role": "PROJECT_READER",
    "userEmail": "alice@example.com",
    "userID": "a1b2c3d4-0000-4000-8000-000000000001"
  },
  "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
  "sourceIP": "198.51.100.23",
  "serviceAccount": null,
  "user": {
    "id": "a1b2c3d4-0000-4000-8000-000000000001",
    "name": "alice@example.com"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `ACCESS_DENIED` |
| `ecs.event.action` | `Login`, `CreateServiceAccount`, `UpdateUserRole` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `wiz` |
| `ecs.resource.name` | `alice@example.com`, `ci-scanner`, `carol@example.com` |
| `ecs.source.ip` | `198.51.100.23`, `203.0.113.77`, `198.51.100.140` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com` |
| `ecs.user.id` | `a1b2c3d4-0000-4000-8000-000000000001`, `a1b2c3d4-0000-4000-8000-000000000002`, `svc-7f6e5d4c` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `terraform-ci` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...`, `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537...`, `example-automation/2.4` |

## Example queries

Count `Login` events by `sourceIP`.

```query
_type=wiz:audit action=Login | stats count() by sourceIP
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=wiz:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=wiz:audit ecs.user.name=terraform-ci | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
