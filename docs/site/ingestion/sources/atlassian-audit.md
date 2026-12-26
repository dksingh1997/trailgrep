---
title: "Atlassian organization audit log"
description: "Connect Atlassian organization audit log to Trailgrep as source type atlassian:audit, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Atlassian organization audit log

Atlassian organization audit events from the Admin API (`atlassian:audit`).

Events of this source type are stored with `_type` set to `atlassian:audit`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `attributes.time`.

## Set up

1. Organization audit events need Atlassian Guard (formerly Atlassian Access) on the
   organization.
2. Sign in to admin.atlassian.com as an organization admin, open **Settings > API keys**
   and create an API key. Set an expiry date that matches your rotation policy.
3. Copy the key and the organization ID shown beside it.
4. In Trailgrep add a pull source of type `atlassian:audit` and enter the organization ID
   and the API key.
5. The log covers organization-level activity: user and group changes, product access,
   authentication policies and API tokens. Product-level audit logs (Jira, Confluence)
   are separate and are not read by this source.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "7d8e9f0a-1b2c-4d3e-9f4a-5b6c7d8e9f01",
  "type": "events",
  "attributes": {
    "time": "2026-12-20T10:30:00.512Z",
    "action": "user_added_to_group",
    "actor": {
      "id": "557058:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
      "name": "Erin Admin",
      "email": "admin@example.com",
      "links": {
        "self": "https://api.atlassian.com/users/557058:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/manage/profile"
      }
    },
    "context": [
      {
        "id": "557058:1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e",
        "type": "users",
        "attributes": {
          "name": "Bob Example",
          "email": "bob@example.com"
        }
      },
      {
        "id": "2c3d4e5f-6071-4c8d-8e9f-0a1b2c3d4e5f",
        "type": "groups",
        "attributes": {
          "name": "site-admins"
        }
      }
    ],
    "container": [
      {
        "id": "3d4e5f60-7182-4d9e-9fa0-1b2c3d4e5f60",
        "type": "sites",
        "attributes": {
          "siteName": "example",
          "siteHostName": "https://example.atlassian.net"
        }
      }
    ],
    "location": {
      "ip": "198.51.100.77",
      "geo": "53.3331,-6.2489",
      "countryName": "Ireland",
      "regionName": "Leinster",
      "city": "Dublin"
    }
  },
  "links": {
    "self": "https://api.atlassian.com/admin/v1/orgs/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/events/7d8e9f0a-1b2c-4d3e-9f4a-5b6c7d8e9f01"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `user_added_to_group`, `user_login_failed` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `atlassian` |
| `ecs.resource.name` | `site-admins`, `Example Corp` |
| `ecs.resource.type` | `groups`, `organizations` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.77`, `203.0.113.80` |
| `ecs.user.email` | `admin@example.com`, `bob@example.com` |
| `ecs.user.id` | `557058:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d`, `557058:1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e` |
| `ecs.user.name` | `admin@example.com`, `bob@example.com` |
| `ecs.user.target.name` | `bob@example.com` |

## Example queries

Count `user_added_to_group` events by `attributes.location.ip`.

```query
_type=atlassian:audit attributes.action=user_added_to_group | stats count() by attributes.location.ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=atlassian:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=atlassian:audit ecs.user.name="bob@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
