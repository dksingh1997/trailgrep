---
title: "Google Workspace activity"
description: "Connect Google Workspace activity to Trailgrep as source type google:workspace, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Google Workspace activity

Google Workspace audit activities from the Admin SDK Reports API (`google:workspace`).

Events of this source type are stored with `_type` set to `google:workspace`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `id.time`.

## Set up

1. In the Google Cloud console create a project (or reuse one), enable the **Admin SDK
   API**, and create a service account. Under **Keys** add a key of type JSON and keep
   the downloaded file; it is entered into Trailgrep in step 4.
2. Copy the service account's **Unique ID** (its client ID). In the Workspace Admin
   console open **Security > Access and data control > API controls > Manage
   domain-wide delegation**, add that client ID and authorize exactly one scope:
   `https://www.googleapis.com/auth/admin.reports.audit.readonly`.
3. Pick a Workspace administrator that the service account will act as. A custom admin
   role with only the **Reports** privilege is enough; a super admin is not needed.
4. In Trailgrep add a pull source of type `google:workspace`. Paste the whole JSON key
   file, enter the administrator's email address and choose the applications to read,
   for example `login`, `admin`, `token`, `drive`, `user_accounts`, `groups` and `saml`.
5. Trailgrep signs the service account's requests itself and stores the key encrypted.
   Domain-wide delegation can take a few minutes to apply; until then the test says
   that it is missing.
6. Google publishes some activities with a delay of minutes to hours, so recent events
   can appear late. Trailgrep re-reads a short window on every poll to catch them.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "kind": "admin#reports#activity",
  "id": {
    "time": "2026-12-20T10:05:00.123Z",
    "uniqueQualifier": "-7310198214585092512",
    "applicationName": "login",
    "customerId": "C01exmpl2"
  },
  "etag": "\"ExampleEtag0001/abcdefghijklmnopqrstuvwxyz0\"",
  "actor": {
    "email": "alice@example.com",
    "profileId": "100000000000000000001"
  },
  "ipAddress": "198.51.100.24",
  "events": [
    {
      "type": "login",
      "name": "login_success",
      "parameters": [
        {
          "name": "login_type",
          "value": "google_password"
        },
        {
          "name": "login_challenge_method",
          "multiValue": [
            "password"
          ]
        },
        {
          "name": "is_suspicious",
          "boolValue": false
        }
      ]
    }
  ]
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `login_failure_invalid_password` |
| `ecs.event.action` | `login_success`, `login_failure`, `GRANT_ADMIN_PRIVILEGE` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `login`, `admin`, `drive` |
| `ecs.resource.name` | `Customer export Q4.xlsx` |
| `ecs.resource.type` | `spreadsheet` |
| `ecs.source.ip` | `198.51.100.24`, `2001:db8:1f0a::4c2`, `198.51.100.77` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com`, `admin@example.com` |
| `ecs.user.id` | `100000000000000000001`, `100000000000000000002`, `100000000000000000009` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com`, `admin@example.com` |
| `ecs.user.target.name` | `carol@example.com` |

## Example queries

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=google:workspace ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=google:workspace ecs.user.name="carol@example.com" | stats count() by ecs.event.action
```

Count events by action.

```query
_type=google:workspace | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
