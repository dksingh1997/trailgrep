---
title: "Notion audit log"
description: "Connect Notion audit log to Trailgrep as source type notion:audit, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Notion audit log

Notion audit log events (`notion:audit`).

Events of this source type are stored with `_type` set to `notion:audit`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `event.timestamp` and `timestamp` that holds a time.

## Set up

1. Audit events are available on the Notion Enterprise plan. Sign in as a workspace
   owner.
2. Create a push receiver of type `notion:audit` in Trailgrep and copy its HEC URL and
   its token.
3. In Notion open **Settings > Security & data** (in older workspaces **Settings &
   members > Security & identity**), find **Audit log** and choose to connect a SIEM.
   Pick **Splunk**, paste the receiver's HEC URL as the HTTP Event Collector URL and
   the token as the HEC token. Trailgrep accepts the HTTP Event Collector format.
4. Save. Notion sends events from now on; it does not send the events that happened
   before the connection was made.
5. Open a page in the workspace to cause an event, then search for
   `_type="notion:audit"` to confirm that it arrived.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "event": {
    "id": "7c1f0e2d-3b4a-4c5d-8e6f-7a8b9c0d1e2f",
    "timestamp": "2026-12-20T11:58:02.000Z",
    "workspace_id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
    "actor": {
      "id": "1d2e3f4a-5b6c-4d7e-8f9a-0b1c2d3e4f5a",
      "object": "user",
      "type": "person",
      "person": {
        "email": "alice@example.com"
      }
    },
    "ip_address": "198.51.100.23",
    "platform": "web",
    "type": "page.permissions.shared_to_web",
    "details": {
      "target": {
        "type": "page_id",
        "page_id": "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"
      },
      "page_name": "Q4 payroll plan"
    }
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `page.permissions.shared_to_web`, `workspace.content_exported`, `user.login_failed` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `notion` |
| `ecs.resource.name` | `9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f`, `0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d` |
| `ecs.resource.type` | `page`, `workspace` |
| `ecs.source.ip` | `198.51.100.23`, `203.0.113.77`, `198.51.100.140` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `carol@example.com` |
| `ecs.user.id` | `1d2e3f4a-5b6c-4d7e-8f9a-0b1c2d3e4f5a`, `4a5b6c7d-8e9f-4a0b-8c1d-2e3f4a5b6c7d`, `6c7d8e9f-0a1b-4c2d-8e3f-4a5b6c7d8e9f` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `carol@example.com` |

## Example queries

Count `page.permissions.shared_to_web` events by `event.ip_address`.

```query
_type=notion:audit event.type=page.permissions.shared_to_web | stats count() by event.ip_address
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=notion:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=notion:audit ecs.user.name="carol@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
