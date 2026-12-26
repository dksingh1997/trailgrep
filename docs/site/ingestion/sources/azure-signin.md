---
title: "Microsoft Entra ID sign-in logs (storage export)"
description: "Connect Microsoft Entra ID sign-in logs (storage export) to Trailgrep as source type azure:signin, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Microsoft Entra ID sign-in logs (storage export)

Microsoft Entra ID sign-in logs, exported to a storage account (`azure:signin`).

Events of this source type are stored with `_type` set to `azure:signin`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Envelope**: a file holds its events in an array under `records`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Event time**: the first of `time` and `properties.createdDateTime` that holds a time.
- **Default key pattern**: `insights-logs-(noninteractiveuser|serviceprincipal|managedidentity)?signinlogs/.*\.json(\.gz)?$`. Object keys that do not match are skipped.

## Set up

1. In the Microsoft Entra admin center open **Monitoring & health > Diagnostic
   settings** and add a setting. Sign-in logs need a Microsoft Entra ID P1 or P2
   license on the tenant.
2. Tick `SignInLogs`. Add `NonInteractiveUserSignInLogs`,
   `ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs` if you want token
   refreshes and workload sign-ins as well; they are much larger.
3. Choose **Archive to a storage account**. Azure writes one container per category
   (`insights-logs-signinlogs`, `insights-logs-noninteractiveusersigninlogs`, ...)
   with one blob per hour, `tenantId=<id>/y=2026/m=12/d=20/h=11/m=00/PT1H.json`, that
   holds one JSON record per line.
4. Trailgrep reads the containers directly: each hourly blob once, ten minutes after its
   hour is over, so these events are searchable 10 to 70 minutes after Azure wrote
   them. For less delay stream to an event hub and forward its `{"records": [...]}`
   batches to a Trailgrep push receiver; Trailgrep unwraps `records` itself.
5. In Trailgrep add a connection of type `azure:signin`. For the storage account, choose
   Azure Blob Storage and enter the account, the container and a SAS token that may
   read and list it. For an event hub, choose HTTP push.
6. A non-zero `resultType` is reported as a failure. Some codes are interruptions,
   not refusals, for example a prompt for more information; filter on
   `ecs.error.code` to tell them apart.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "time": "2026-12-20T12:20:14.3312917Z",
  "resourceId": "/tenants/11111111-2222-3333-4444-555555555555/providers/Microsoft.aadiam",
  "operationName": "Sign-in activity",
  "operationVersion": "1.0",
  "category": "SignInLogs",
  "tenantId": "11111111-2222-3333-4444-555555555555",
  "resultType": "0",
  "resultSignature": "None",
  "durationMs": 0,
  "callerIpAddress": "198.51.100.24",
  "correlationId": "5d2f6a1c-8e3b-4c7d-9a10-2b3c4d5e6f70",
  "identity": "Alice Example",
  "Level": 4,
  "location": "US",
  "properties": {
    "id": "8a7b6c5d-4e3f-4a2b-9c1d-0e9f8a7b6c00",
    "createdDateTime": "2026-12-20T12:20:14.3312917+00:00",
    "userDisplayName": "Alice Example",
    "userPrincipalName": "alice@example.com",
    "userId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    "appId": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c",
    "appDisplayName": "Azure Portal",
    "ipAddress": "198.51.100.24",
    "status": {
      "errorCode": 0
    },
    "clientAppUsed": "Browser",
    "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "deviceDetail": {
      "deviceId": "",
      "operatingSystem": "Windows10",
      "browser": "Chrome 131.0.0"
    },
    "location": {
      "city": "Seattle",
      "state": "Washington",
      "countryOrRegion": "US"
    },
    "conditionalAccessStatus": "success",
    "isInteractive": true,
    "authenticationRequirement": "multiFactorAuthentication",
    "riskLevelAggregated": "none",
    "riskState": "none",
    "resourceDisplayName": "Windows Azure Service Management API",
    "resourceId": "797f4846-ba00-4fd7-ba43-dac1f8f63013"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `11111111-2222-3333-4444-555555555555` |
| `ecs.cloud.provider` | `azure` |
| `ecs.error.code` | `50126`, `7000215` |
| `ecs.error.message` | `Error validating credentials due to invalid username or p...`, `Invalid client secret provided.` |
| `ecs.event.action` | `Sign-in activity` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `Microsoft.aadiam` |
| `ecs.resource.name` | `Windows Azure Service Management API`, `Office 365 Exchange Online`, `Azure Key Vault` |
| `ecs.resource.type` | `application` |
| `ecs.source.geo.country_iso_code` | `US`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.email` | `alice@example.com` |
| `ecs.user.id` | `aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee`, `bbbbbbbb-cccc-4ddd-8eee-ffffffffffff` |
| `ecs.user.name` | `alice@example.com`, `ci-deployer` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`, `BAV2ROPC` |

## Example queries

Count `Sign-in activity` events by `callerIpAddress`.

```query
_type=azure:signin operationName="Sign-in activity" | stats count() by callerIpAddress
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=azure:signin ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=azure:signin ecs.user.name=ci-deployer | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
