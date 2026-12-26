---
title: "Lacework alerts"
description: "Connect Lacework alerts to Trailgrep as source type lacework:alerts, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# Lacework alerts

Lacework FortiCNAPP alerts (`lacework:alerts`).

Events of this source type are stored with `_type` set to `lacework:alerts`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `startTime`.

## Set up

1. Sign in to the Lacework FortiCNAPP Console as an account admin and create a
   **service user** with read-only access, as the FortiCNAPP guide describes under
   Service Users. Give it permission to read alerts and nothing else. A key of an
   ordinary user carries that user's full API access, so do not use one.
2. Under **Settings > Configuration > API keys** create an API key for the service
   user and download it. The file holds the key ID and the secret.
3. In Trailgrep add a pull source of type `lacework:alerts` with the account host (for
   example `example.lacework.net`), the key ID and the secret.
4. API keys belong to one account. For an organisation with several accounts, add one
   source per account.
5. Lacework raises an alert after the hour it covers has ended. Trailgrep therefore reads
   the last three hours again on every poll and drops the alerts it already has. The
   first poll reads the last 24 hours.
6. Lacework allows 480 requests an hour for each kind of request. Trailgrep waits when the
   limit is reached.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "alertId": 855628,
  "startTime": "2026-12-20T09:00:00.000Z",
  "endTime": "2026-12-20T10:00:00.000Z",
  "alertType": "MaliciousFile",
  "severity": "Critical",
  "internetExposure": "UnknownInternetExposure",
  "reachability": "UnknownReachability",
  "derivedFields": {
    "category": "Anomaly",
    "sub_category": "File",
    "source": "Agent"
  },
  "lastUserUpdatedTime": "",
  "status": "Open",
  "alertName": "Malicious file detected",
  "alertInfo": {
    "subject": "Malicious file detected: `/tmp/.x/kworker` on `web-01`",
    "description": "A file with a known malicious hash was found on web-01"
  },
  "policyId": "LW_HE_FILES_1"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `MaliciousFile`, `UnauthorizedAPICall` |
| `ecs.event.outcome` | `unknown` |
| `ecs.event.provider` | `Agent`, `AWS` |
| `ecs.resource.name` | `LW_HE_FILES_1`, `LW_AWS_CT_3` |
| `ecs.resource.type` | `policy` |

## Example queries

Count `MaliciousFile` events by `policyId`.

```query
_type=lacework:alerts alertType=MaliciousFile | stats count() by policyId
```

See what happened to one resource, counted by action.

```query
_type=lacework:alerts ecs.resource.name=LW_AWS_CT_3 | stats count() by ecs.event.action
```

Count events by action.

```query
_type=lacework:alerts | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
