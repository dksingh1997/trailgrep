---
title: "GitLab audit events"
description: "Connect GitLab audit events to Trailgrep as source type gitlab:audit, check a sample event and its normalized fields, and start from three example queries."
order: 30
---

# GitLab audit events

GitLab audit events (`gitlab:audit`).

Events of this source type are stored with `_type` set to `gitlab:audit`. It is listed under Code in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `created_at`.

## Set up

Audit events need GitLab Premium or Ultimate. Choose the scope that fits.

**Groups** (GitLab.com, GitLab Self-Managed, GitLab Dedicated).

1. In the top-level group open **Settings > Access tokens** and add a group access
   token with the role **Owner** and only the scope `read_api`. Set an expiry date and
   copy the token. The Owner role is what GitLab requires to see the audit events of
   all users; a lower role sees only its own actions. `read_api` is read-only.
2. In Trailgrep add a pull source of type `gitlab:audit` with the token and the group's
   full path or numeric ID in **Groups**. Several groups can be listed when one token
   can read each of them, for example a personal access token (scope `read_api`) of a
   user who is Owner of every listed group. GitLab has a separate endpoint for project
   audit events, which this source does not read.

**Instance** (GitLab Self-Managed and GitLab Dedicated only).

1. Sign in as an administrator, ideally a dedicated account, open **User settings >
   Access tokens** and add a personal access token with only the scope `read_api` and
   an expiry date. GitLab serves instance audit events to administrators only.
2. In Trailgrep add a pull source of type `gitlab:audit` with the token, the address of
   the instance as **GitLab URL**, and **Groups** left empty.

In both cases Trailgrep polls every few minutes and keeps its place between polls. The
first poll reads the last 24 hours. If GitLab answers 403 `insufficient_scope`, its
message lists the scopes it accepts. The source stops when the token expires.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": 1041,
  "author_id": 17,
  "entity_id": 6,
  "entity_type": "Project",
  "event_name": "project_archived",
  "details": {
    "custom_message": "Project archived",
    "author_name": "Alice Example",
    "author_email": "alice@example.com",
    "target_id": "example-org/billing",
    "target_type": "Project",
    "target_details": "example-org/billing",
    "ip_address": "198.51.100.42",
    "entity_path": "example-org/billing"
  },
  "created_at": "2026-12-20T07:00:41.885Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.message` | `Attempted to create group access token but failed with me...` |
| `ecs.event.action` | `project_archived`, `group_access_token_creation_failed`, `change email address` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `gitlab` |
| `ecs.resource.name` | `example-org/billing`, `example-org`, `Carol Example` |
| `ecs.resource.type` | `Project`, `Group`, `User` |
| `ecs.source.ip` | `198.51.100.42`, `203.0.113.9` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `carol@example.com` |
| `ecs.user.id` | `17`, `51` |
| `ecs.user.name` | `Alice Example`, `Bob Example`, `Carol Example` |
| `ecs.user.target.name` | `Carol Example` |

## Example queries

Count `project_archived` events by `details.ip_address`.

```query
_type=gitlab:audit event_name=project_archived | stats count() by details.ip_address
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=gitlab:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=gitlab:audit ecs.user.name="Carol Example" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
