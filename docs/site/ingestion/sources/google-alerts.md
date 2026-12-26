---
title: "Google Workspace Alert Center"
description: "Connect Google Workspace Alert Center to Trailgrep as source type google:alerts, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Google Workspace Alert Center

Google Workspace Alert Center alerts (`google:alerts`).

Events of this source type are stored with `_type` set to `google:alerts`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `createTime` and `startTime` that holds a time.

## Set up

1. In the Google Cloud console, create (or reuse) a project and enable the **Google
   Workspace Alert Center API** for it.
2. Create a service account in that project. Under **Keys** add a key of type JSON and
   keep the downloaded file; it is entered into Trailgrep in step 5.
3. Copy the service account's **Unique ID** (its client ID). In the Workspace Admin
   console go to **Security > Access and data control > API controls > Manage
   domain-wide delegation**. Add that client ID with exactly one scope:
   `https://www.googleapis.com/auth/apps.alerts`. Google offers no narrower or
   read-only scope for the Alert Center, so grant nothing else.
4. Choose the administrator the service account acts as. A custom admin role with only
   the **Alert Center > View access** privilege is enough; do not use a super admin.
5. In Trailgrep add a pull source of type `google:alerts`. Paste the whole JSON key file
   and enter the administrator's email address. Enter the customer ID only if the
   administrator belongs to a different customer than the alerts. Trailgrep signs the
   service account's requests itself and stores the key encrypted.
6. Trailgrep polls for alerts by creation time and keeps its place between polls. The first
   poll reads the last 24 hours. An alert is collected once, when it is created; later
   changes to its status or assignee are not collected again.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "customerId": "01exmpl2",
  "alertId": "a1b2c3d4-0001-4e5f-8a9b-000000000001",
  "createTime": "2026-12-20T09:14:33.511Z",
  "startTime": "2026-12-20T09:12:02Z",
  "endTime": "2026-12-20T09:12:02Z",
  "type": "Suspicious login",
  "source": "Google identity",
  "data": {
    "@type": "type.googleapis.com/google.apps.alertcenter.type.AccountWarning",
    "email": "alice@example.com",
    "loginDetails": {
      "loginTime": "2026-12-20T09:12:02Z",
      "ipAddress": "203.0.113.80"
    }
  },
  "securityInvestigationToolLink": "",
  "deleted": false,
  "metadata": {
    "customerId": "01exmpl2",
    "alertId": "a1b2c3d4-0001-4e5f-8a9b-000000000001",
    "status": "NOT_STARTED",
    "updateTime": "2026-12-20T09:14:33.511Z",
    "severity": "MEDIUM",
    "etag": "exampleEtag0001="
  },
  "updateTime": "2026-12-20T09:14:33.511Z",
  "etag": "exampleEtag0001="
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `Suspicious login`, `User reported phishing`, `Device compromised` |
| `ecs.event.outcome` | `unknown` |
| `ecs.event.provider` | `Google identity`, `Gmail phishing`, `Mobile device management` |
| `ecs.resource.name` | `example-device-0003` |
| `ecs.resource.type` | `device` |
| `ecs.source.ip` | `203.0.113.80` |
| `ecs.user.email` | `alice@example.com`, `billing@example.net`, `carol@example.com` |
| `ecs.user.name` | `alice@example.com`, `billing@example.net`, `carol@example.com` |
| `ecs.user.target.name` | `bob@example.com` |

## Example queries

Count `Suspicious login` events by `data.loginDetails.ipAddress`.

```query
_type=google:alerts type="Suspicious login" | stats count() by data.loginDetails.ipAddress
```

See what one user did, counted by action.

```query
_type=google:alerts ecs.user.name="carol@example.com" | stats count() by ecs.event.action
```

Count events by action.

```query
_type=google:alerts | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
