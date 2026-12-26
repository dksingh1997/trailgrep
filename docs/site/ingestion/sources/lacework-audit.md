---
title: "Lacework audit logs"
description: "Connect Lacework audit logs to Trailgrep as source type lacework:audit, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# Lacework audit logs

Lacework FortiCNAPP audit logs (`lacework:audit`).

Events of this source type are stored with `_type` set to `lacework:audit`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `createdTime`.

## Set up

1. Sign in to the Lacework FortiCNAPP Console as an account admin and create a
   **service user** with read-only access, as the FortiCNAPP guide describes under
   Service Users. Give it permission to read audit logs and nothing else. A key of an
   ordinary user carries that user's full API access, so do not use one.
2. Under **Settings > Configuration > API keys** create an API key for the service
   user and download it. The file holds the key ID and the secret. The same key can
   serve the `lacework:alerts` source.
3. In Trailgrep add a pull source of type `lacework:audit` with the account host (for
   example `example.lacework.net`), the key ID and the secret.
4. API keys belong to one account. For an organisation with several accounts, add one
   source per account.
5. Trailgrep polls the audit log every few minutes and keeps its place between polls. The
   first poll reads the last 24 hours. Audit records have no id of their own, so two
   records with the same time, user and text count as one after a restart.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "accountName": "EXAMPLE",
  "createdTime": "2026-12-20T08:38:28Z",
  "eventDescription": "User alice@example.com logged in to FortiCNAPP account using OAuth credentials",
  "eventName": "User Login",
  "userAction": "Login with OAuth Succeeded",
  "userName": "alice@example.com"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.message` | `User bob@example.com failed to log in to FortiCNAPP accou...` |
| `ecs.event.action` | `Login with OAuth Succeeded`, `Login with Password Failed`, `Create API Key` |
| `ecs.event.outcome` | `success`, `failure`, `unknown` |
| `ecs.event.provider` | `lacework` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `admin@example.com` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `admin@example.com` |

## Example queries

Count `Login with OAuth Succeeded` events by `userName`.

```query
_type=lacework:audit userAction="Login with OAuth Succeeded" | stats count() by userName
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=lacework:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=lacework:audit ecs.user.name="admin@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
