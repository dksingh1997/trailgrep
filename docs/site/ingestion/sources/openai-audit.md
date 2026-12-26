---
title: "OpenAI audit logs"
description: "Connect OpenAI audit logs to Trailgrep as source type openai:audit, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# OpenAI audit logs

OpenAI organization audit logs (`openai:audit`).

Events of this source type are stored with `_type` set to `openai:audit`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `effective_at`.

## Set up

1. Sign in to the OpenAI API platform as an owner of the organization and create an
   **Admin API key** in the organization settings. Only Admin API keys are accepted by
   the audit log endpoint; project API keys and service account keys are refused.
2. OpenAI's documentation does not describe a way to limit an Admin API key to
   reading audit logs: the key can also manage users, projects and keys. Create one
   only for this source, store it nowhere else and delete it when the source is
   removed. Its use shows up in the audit log itself.
3. In Trailgrep add a pull source of type `openai:audit` and enter the key.
4. If no events arrive, check in the organization settings that audit logging is
   turned on; events are recorded only from then on.
5. Trailgrep polls every few minutes, re-reads the last five minutes each time and keeps
   its place between polls. The first poll reads the last 24 hours.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "audit_log-7Gh2kLm9PqRs__20261220",
  "type": "project.archived",
  "effective_at": 1797760046,
  "actor": {
    "type": "api_key",
    "api_key": {
      "id": "key_Zx81TtQ0aB",
      "type": "user",
      "user": {
        "id": "user-4vN8sKd2",
        "email": "alice@example.com"
      }
    }
  },
  "project": {
    "id": "proj_abc",
    "name": "billing-assistant"
  },
  "project.archived": {
    "id": "proj_abc"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `invalid_credentials` |
| `ecs.error.message` | `The sign-in attempt was rejected.` |
| `ecs.event.action` | `project.archived`, `api_key.updated`, `login.failed` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `openai` |
| `ecs.resource.name` | `proj_abc`, `key_Yh63MmP4cD` |
| `ecs.resource.type` | `project`, `api_key` |
| `ecs.source.geo.country_iso_code` | `US`, `DE` |
| `ecs.source.ip` | `198.51.100.88`, `203.0.113.140` |
| `ecs.user.access_key.id` | `key_Zx81TtQ0aB` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `carol@example.com` |
| `ecs.user.id` | `user-4vN8sKd2`, `user-9Qw3eRt6`, `user-1Zx4cVb7` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `carol@example.com` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537...`, `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...` |

## Example queries

Count `project.archived` events by `actor.api_key.user.email`.

```query
_type=openai:audit type=project.archived | stats count() by actor.api_key.user.email
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=openai:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=openai:audit ecs.user.name="carol@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
