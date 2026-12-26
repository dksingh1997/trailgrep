---
title: "Sublime Security audit log"
description: "Connect Sublime Security audit log to Trailgrep as source type sublime:audit, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Sublime Security audit log

Sublime Security audit log events (`sublime:audit`).

Events of this source type are stored with `_type` set to `sublime:audit`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `created_at`.

## Set up

1. Sign in to Sublime as an Admin and open **Admin > Account**. Create a custom role
   that holds exactly two permissions: `read_audit_log` (to read the log) and
   `create_api_keys` (so the user can make its own key). Of the built-in roles only
   Admin can read the audit log, and Admin can change everything, so prefer the
   custom role.
2. Create a dedicated user for Trailgrep with that role and sign in as that user.
3. Open **Automate > API**, choose **New Key**, name it, and copy the key. Sublime
   shows it once. The key acts with the role of the user who created it.
4. In Trailgrep add a pull source of type `sublime:audit` with the API key. Keep the
   default URL `https://platform.sublime.security` for Sublime Cloud, or enter the
   base URL of your own deployment.
5. Trailgrep polls the audit log every few minutes and keeps its place between polls. The
   first poll reads the last 24 hours.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "beace168-2c8f-43ca-9e4b-000000000001",
  "type": "message.view_contents",
  "created_at": "2026-12-20T09:59:29.58391Z",
  "data": {
    "request": {
      "id": "c61dafcb-dfdd-41bb-acdc-000000000001",
      "path": "/v1/messages/groups/0c8e2ef2a2eb02fbbdafb74c8dc5e27ab1096527cc1d07483cf4519a5478dd5f",
      "method": "GET",
      "query": {},
      "body": "",
      "authentication_method": "user_session",
      "ip": "198.51.100.77/32",
      "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
  },
  "created_by": {
    "id": "8ccab895-d27f-4250-9d51-000000000001",
    "first_name": "Erin",
    "last_name": "Admin",
    "email_address": "admin@example.com",
    "phone_number": null,
    "created_at": "2025-06-21T18:09:27.66874Z",
    "updated_at": "2026-06-14T09:11:38.629119Z",
    "role": "admin",
    "is_enrolled": true,
    "google_oauth_user_id": "",
    "microsoft_oauth_user_id": ""
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `message.view_contents`, `message_group.trash`, `rule.update` |
| `ecs.event.outcome` | `unknown` |
| `ecs.event.provider` | `sublime` |
| `ecs.http.request.method` | `GET`, `POST`, `PATCH` |
| `ecs.resource.name` | `0c8e2ef2a2eb02fbbdafb74c8dc5e27ab1096527cc1d07483cf4519a5...` |
| `ecs.resource.type` | `message_group` |
| `ecs.source.ip` | `198.51.100.77`, `203.0.113.19` |
| `ecs.url.path` | `/v1/messages/groups/0c8e2ef2a2eb02fbbdafb74c8dc5e27ab1096...`, `/v1/rules/5b1f0c2d-0000-4a5b-8c6d-000000000003` |
| `ecs.user.email` | `admin@example.com` |
| `ecs.user.id` | `8ccab895-d27f-4250-9d51-000000000001`, `1f6d5c4b-1111-4222-8333-000000000003` |
| `ecs.user.name` | `admin@example.com`, `terraform` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...`, `example-automation/1.4` |

## Example queries

Count `message.view_contents` events by `ecs.source.ip`.

```query
_type=sublime:audit type=message.view_contents | stats count() by ecs.source.ip
```

See what one user did, counted by action.

```query
_type=sublime:audit ecs.user.name=terraform | stats count() by ecs.event.action
```

Count events by action.

```query
_type=sublime:audit | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
