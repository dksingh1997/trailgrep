---
title: "Sublime Security flagged message groups"
description: "Connect Sublime Security flagged message groups to Trailgrep as source type sublime:messages, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Sublime Security flagged message groups

Sublime Security flagged message groups (`sublime:messages`).

Events of this source type are stored with `_type` set to `sublime:messages`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `last_seen` and `first_seen` that holds a time.

## Set up

1. Sign in to Sublime as an Admin and open **Admin > Account**. Create a dedicated
   user for Trailgrep with the built-in **Analyst** role, the narrowest built-in role
   that can see flagged messages. Sublime's reference does not name the single
   permission this endpoint needs, so a custom role may need trial and error; if you
   build one, start from `create_api_keys` plus the flagged-message permissions and
   leave out every create, update and delete permission.
2. Sign in as that user, open **Automate > API**, choose **New Key**, name it, and copy
   the key. Sublime shows it once. The key acts with the role of its creator.
3. In Trailgrep add a pull source of type `sublime:messages` with the API key. Keep the
   default URL `https://platform.sublime.security` for Sublime Cloud, or enter the
   base URL of your own deployment.
4. Trailgrep reads Sublime's SIEM summary of flagged message groups: one record per group
   of similar messages, with its senders, recipients, subjects, detection rules and
   link clicks. A group is collected again each time a new message joins it.
5. This is not the per-message event feed. Sublime delivers that feed only as an export
   to an S3 bucket; to collect it, set up the export in Sublime and add the bucket to
   Trailgrep as an S3 source.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "0c8e2ef2a2eb02fbbdafb74c8dc5e27ab1096527cc1d07483cf4519a5478dd5f",
  "attack_score_verdict": "malicious",
  "detection_rule_names": [
    "Credential phishing: fake invoice",
    "Brand impersonation: file sharing"
  ],
  "first_seen": "2026-12-20T09:41:10Z",
  "last_seen": "2026-12-20T09:58:44Z",
  "first_reported_as_phish_at": null,
  "message_count": 3,
  "recipient_count": 3,
  "recipients": {
    "total": 3,
    "values": [
      "bob@example.com",
      "carol@example.com",
      "dave@example.com"
    ]
  },
  "senders": {
    "total": 1,
    "values": [
      "billing@example.net"
    ]
  },
  "sender_domains": {
    "total": 1,
    "values": [
      "example.net"
    ]
  },
  "subjects": {
    "total": 1,
    "values": [
      "Overdue invoice 4471"
    ]
  },
  "source_ips": {
    "total": 1,
    "truncated": false,
    "values": [
      "203.0.113.80"
    ]
  },
  "attachment_names": {
    "total": 1,
    "values": [
      "invoice-4471.html"
    ]
  },
  "attachment_hashes": {
    "total": 1,
    "values": [
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    ]
  },
  "link_clicks": {
    "total": 0,
    "truncated": false,
    "values": []
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `message_group.flagged`, `message_group.reported` |
| `ecs.event.outcome` | `unknown` |
| `ecs.event.provider` | `sublime` |
| `ecs.resource.name` | `0c8e2ef2a2eb02fbbdafb74c8dc5e27ab1096527cc1d07483cf4519a5...`, `7a1d44c0b9e84f6f0a3c2d55e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c...` |
| `ecs.resource.type` | `message_group` |
| `ecs.source.ip` | `203.0.113.80`, `198.51.100.200` |
| `ecs.url.domain` | `example.net`, `example.org` |
| `ecs.user.email` | `billing@example.net`, `it-helpdesk@example.org` |
| `ecs.user.name` | `billing@example.net`, `it-helpdesk@example.org` |
| `ecs.user.target.name` | `bob@example.com`, `alice@example.com` |

## Example queries

See what one user did, counted by action.

```query
_type=sublime:messages ecs.user.name="it-helpdesk@example.org" | stats count() by ecs.event.action
```

Count events by action.

```query
_type=sublime:messages | stats count() by ecs.event.action | sort -count | limit 20
```

Count events by `attack_score_verdict`.

```query
_type=sublime:messages | stats count() by attack_score_verdict | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
