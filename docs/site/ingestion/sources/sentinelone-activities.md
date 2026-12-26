---
title: "SentinelOne activities"
description: "Connect SentinelOne activities to Trailgrep as source type sentinelone:activities, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# SentinelOne activities

SentinelOne management console activities (`sentinelone:activities`).

Events of this source type are stored with `_type` set to `sentinelone:activities`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `createdAt`.

## Set up

1. In the SentinelOne console create a **service user** under **Settings > Users >
   Service Users** with the Viewer role, scoped to the account or sites you want.
2. Generate an API token for that service user and copy it. Tokens expire, so note the
   date.
3. Note your console host name, for example `example.sentinelone.net`.
4. In Trailgrep add a pull source of type `sentinelone:activities` and enter the host name
   and the token. Add a second source of type `sentinelone:threats` with the same
   values to collect threats.
5. Activities cover console sign-ins, policy and exclusion changes, agent actions and
   mitigation steps.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "1890000000000000001",
  "activityType": 27,
  "primaryDescription": "The management user Alice Example logged in to the management console.",
  "secondaryDescription": null,
  "createdAt": "2026-12-20T10:35:00.123456Z",
  "updatedAt": "2026-12-20T10:35:00.120010Z",
  "accountId": "1700000000000000001",
  "accountName": "Example Corp",
  "siteId": null,
  "siteName": null,
  "groupId": null,
  "groupName": null,
  "agentId": null,
  "agentUpdatedVersion": null,
  "hash": null,
  "osFamily": null,
  "threatId": null,
  "userId": "1800000000000000001",
  "comments": null,
  "data": {
    "accountName": "Example Corp",
    "fullScopeDetails": "Account Example Corp",
    "role": "Admin",
    "scopeLevel": "Account",
    "scopeName": "Example Corp",
    "source": "mgmt",
    "userScope": "account",
    "username": "Alice Example",
    "ipAddress": "198.51.100.24"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.message` | `A user failed to log in to the management console from 20...` |
| `ecs.event.action` | `27`, `133`, `61` |
| `ecs.event.outcome` | `unknown`, `failure` |
| `ecs.event.provider` | `sentinelone` |
| `ecs.resource.name` | `LAPTOP-EXAMPLE01` |
| `ecs.resource.type` | `agent` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.email` | `bob@example.com` |
| `ecs.user.id` | `1800000000000000001`, `1800000000000000009` |
| `ecs.user.name` | `Alice Example`, `bob@example.com`, `Erin Admin` |

## Example queries

Count `133` events by `data.ipAddress`.

```query
_type=sentinelone:activities activityType=133 | stats count() by data.ipAddress
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=sentinelone:activities ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=sentinelone:activities ecs.user.name="Erin Admin" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
