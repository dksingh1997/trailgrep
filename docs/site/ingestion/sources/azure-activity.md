---
title: "Azure Activity Log"
description: "Connect Azure Activity Log to Trailgrep as source type azure:activity, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# Azure Activity Log

Azure Activity Log, the subscription control-plane log (`azure:activity`).

Events of this source type are stored with `_type` set to `azure:activity`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Envelope**: a file holds its events in an array under `records`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Event time**: the first of `time` and `eventTimestamp` that holds a time.
- **Default key pattern**: `insights-activity-logs/.*\.json(\.gz)?$`. Object keys that do not match are skipped.

## Set up

1. In the Azure portal open **Monitor > Activity log > Export Activity Logs** and add a
   diagnostic setting for each subscription. Select at least the Administrative,
   Security and Policy categories.
2. Send the logs to a storage account or an event hub. Trailgrep reads the container
   `insights-activity-logs` of the storage account directly. An event hub needs a
   small forwarder: an Azure Function triggered by the event hub that posts the
   records to a Trailgrep push receiver.
3. Event hubs deliver records wrapped as `{"records": [...]}`; storage blobs hold one
   record per line. Either shape can be sent on: Trailgrep unwraps the `records` array
   itself.
4. In Trailgrep add a connection of type `azure:activity`. For the storage account, choose
   Azure Blob Storage and enter the account, the container and a SAS token that may
   read and list it. For an event hub, choose HTTP push.
5. Expect a delay. Azure itself batches Activity Log delivery, and Trailgrep reads each
   hourly blob once, ten minutes after its hour is over, so events from a storage
   account are searchable 10 to 70 minutes after Azure wrote them.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "time": "2026-12-20T10:10:00.1234567Z",
  "resourceId": "/SUBSCRIPTIONS/00000000-1111-2222-3333-444444444444/RESOURCEGROUPS/RG-APP/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG-WEB/SECURITYRULES/ALLOW-SSH",
  "operationName": "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE",
  "category": "Administrative",
  "resultType": "Success",
  "resultSignature": "Succeeded.Created",
  "durationMs": "412",
  "callerIpAddress": "198.51.100.24",
  "correlationId": "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d",
  "identity": {
    "authorization": {
      "scope": "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/rg-app/providers/Microsoft.Network/networkSecurityGroups/nsg-web/securityRules/allow-ssh",
      "action": "Microsoft.Network/networkSecurityGroups/securityRules/write",
      "evidence": {
        "role": "Network Contributor",
        "roleAssignmentScope": "/subscriptions/00000000-1111-2222-3333-444444444444",
        "roleAssignmentId": "0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d",
        "roleDefinitionId": "5e6f7a8b9c0d4e1f8a2b3c4d5e6f7a8b",
        "principalId": "9f8e7d6c5b4a4f3e8d2c1b0a9f8e7d6c",
        "principalType": "User"
      }
    },
    "claims": {
      "aud": "https://management.core.windows.net/",
      "iss": "https://sts.windows.net/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/",
      "appid": "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e",
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "alice@example.com",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": "alice@example.com",
      "name": "Alice Example",
      "ipaddr": "198.51.100.24"
    }
  },
  "level": "Information",
  "location": "global",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": "7c8d9e0f-1a2b-4c3d-9e4f-5a6b7c8d9e0f",
    "eventCategory": "Administrative",
    "entity": "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/rg-app/providers/Microsoft.Network/networkSecurityGroups/nsg-web/securityRules/allow-ssh",
    "message": "Microsoft.Network/networkSecurityGroups/securityRules/write"
  },
  "tenantId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `00000000-1111-2222-3333-444444444444` |
| `ecs.cloud.provider` | `azure` |
| `ecs.cloud.region` | `global`, `westeurope` |
| `ecs.error.code` | `Failed.Forbidden` |
| `ecs.error.message` | `{"error":{"code":"AuthorizationFailed","message":"The cli...` |
| `ecs.event.action` | `MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE`, `MICROSOFT.KEYVAULT/VAULTS/DELETE` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `MICROSOFT.NETWORK`, `MICROSOFT.KEYVAULT` |
| `ecs.resource.name` | `/SUBSCRIPTIONS/00000000-1111-2222-3333-444444444444/RESOU...` |
| `ecs.resource.type` | `MICROSOFT.NETWORK/NETWORKSECURITYGROUPS`, `MICROSOFT.KEYVAULT/VAULTS` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.email` | `alice@example.com` |
| `ecs.user.id` | `9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c`, `1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d` |
| `ecs.user.name` | `alice@example.com`, `3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f` |

## Example queries

Count `MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE` events by `callerIpAddress`.

```query
_type=azure:activity operationName="MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE" | stats count() by callerIpAddress
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=azure:activity ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=azure:activity ecs.user.name=3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
