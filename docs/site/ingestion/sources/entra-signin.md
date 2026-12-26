---
title: "Microsoft Entra ID sign-in logs"
description: "Connect Microsoft Entra ID sign-in logs to Trailgrep as source type entra:signin, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Microsoft Entra ID sign-in logs

Microsoft Entra ID sign-in logs (`entra:signin`).

Events of this source type are stored with `_type` set to `entra:signin`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: not for this source type. The files that the vendor writes to a bucket hold other records, the source type [`azure:signin`](azure-signin.md), and a bucket connection of this type is refused.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `createdDateTime`.

## Set up

1. Sign-in logs can be read through Microsoft Graph only in a tenant with a Microsoft
   Entra ID P1 or P2 licence. Without one, Microsoft answers 403.
2. In the Microsoft Entra admin center open **Entra ID > App registrations > New
   registration**. Name it, keep it single tenant and register it. Copy the
   **Application (client) ID** and the **Directory (tenant) ID** from its overview.
3. Open **API permissions > Add a permission > Microsoft Graph > Application
   permissions** and add `AuditLog.Read.All`. Remove the default `User.Read`. Then
   choose **Grant admin consent**. This needs a Privileged Role Administrator or a
   Global Administrator. `AuditLog.Read.All` is read-only and is the least privileged
   permission Microsoft lists for sign-in logs.
4. Optional: add `Policy.Read.ConditionalAccess` (also read-only) if the events should
   carry the Conditional Access policies that were applied. Without it Microsoft
   leaves that list out.
5. Open **Certificates & secrets > New client secret**, choose an expiry and copy the
   secret **Value** (not the secret ID). It is shown once. Note the expiry date: the
   source stops when the secret expires.
6. In Trailgrep add a pull source of type `entra:signin` with the tenant ID, the client ID
   and the client secret. The same app registration can serve `entra:audit`.
7. Trailgrep polls every few minutes, re-reads the last 30 minutes each time to catch
   records Microsoft publishes late, and keeps its place between polls. The first
   poll reads the last 24 hours. Only interactive sign-ins and successful federated
   sign-ins are in this log; non-interactive and service principal sign-ins are not.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "66ea54eb-6301-4ee5-be62-ff5a759b0100",
  "createdDateTime": "2026-12-20T09:14:13Z",
  "userDisplayName": "Alice Example",
  "userPrincipalName": "alice@example.com",
  "userId": "4c3b2a19-0f8e-4d7c-b6a5-0123456789ab",
  "appId": "de8bc8b5-d9f9-48b1-a8ad-b748da725064",
  "appDisplayName": "Graph Explorer",
  "ipAddress": "198.51.100.24",
  "clientAppUsed": "Browser",
  "correlationId": "d79f5bee-5860-4832-928f-3133e22ae912",
  "conditionalAccessStatus": "success",
  "isInteractive": true,
  "riskDetail": "none",
  "riskLevelAggregated": "none",
  "riskLevelDuringSignIn": "none",
  "riskState": "none",
  "riskEventTypes": [],
  "resourceDisplayName": "Microsoft Graph",
  "resourceId": "00000003-0000-0000-c000-000000000000",
  "status": {
    "errorCode": 0,
    "failureReason": "Other.",
    "additionalDetails": null
  },
  "deviceDetail": {
    "deviceId": "",
    "displayName": null,
    "operatingSystem": "Windows 10",
    "browser": "Edge 120.0.0",
    "isCompliant": false,
    "isManaged": false,
    "trustType": null
  },
  "location": {
    "city": "Redmond",
    "state": "Washington",
    "countryOrRegion": "US",
    "geoCoordinates": {
      "altitude": null,
      "latitude": 47.68,
      "longitude": -122.12
    }
  },
  "appliedConditionalAccessPolicies": []
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `50126` |
| `ecs.error.message` | `Error validating credentials due to invalid username or p...` |
| `ecs.event.action` | `sign-in` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `entra` |
| `ecs.resource.name` | `Microsoft Graph`, `Windows Azure Service Management API` |
| `ecs.resource.type` | `application` |
| `ecs.source.geo.country_iso_code` | `US`, `FR` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.77` |
| `ecs.user.email` | `alice@example.com`, `bob@example.com` |
| `ecs.user.id` | `4c3b2a19-0f8e-4d7c-b6a5-0123456789ab`, `9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d` |
| `ecs.user.name` | `alice@example.com`, `bob@example.com` |

## Example queries

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=entra:signin ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=entra:signin ecs.user.name="bob@example.com" | stats count() by ecs.event.action
```

Count events by action.

```query
_type=entra:signin | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
