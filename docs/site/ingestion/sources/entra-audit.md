---
title: "Microsoft Entra ID audit logs"
description: "Connect Microsoft Entra ID audit logs to Trailgrep as source type entra:audit, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Microsoft Entra ID audit logs

Microsoft Entra ID directory audit logs (`entra:audit`).

Events of this source type are stored with `_type` set to `entra:audit`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `activityDateTime`.

## Set up

1. In the Microsoft Entra admin center open **Entra ID > App registrations > New
   registration**. Name it, keep it single tenant and register it. Copy the
   **Application (client) ID** and the **Directory (tenant) ID** from its overview.
2. Open **API permissions > Add a permission > Microsoft Graph > Application
   permissions** and add `AuditLog.Read.All`. Remove the default `User.Read`. Then
   choose **Grant admin consent**. This needs a Privileged Role Administrator or a
   Global Administrator. `AuditLog.Read.All` is read-only and is the least privileged
   permission Microsoft lists for directory audit logs; grant nothing else.
3. Open **Certificates & secrets > New client secret**, choose an expiry and copy the
   secret **Value** (not the secret ID). It is shown once. Note the expiry date: the
   source stops when the secret expires.
4. In Trailgrep add a pull source of type `entra:audit` with the tenant ID, the client ID
   and the client secret. The same app registration can serve `entra:signin`.
5. Trailgrep polls every few minutes, re-reads the last 30 minutes each time to catch
   records Microsoft publishes late, and keeps its place between polls. The first
   poll reads the last 24 hours.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "Directory_504a302a-8f2d-418d-b7df-bf77de6ed831_M1N6X_27777783",
  "category": "UserManagement",
  "correlationId": "504a302a-8f2d-418d-b7df-bf77de6ed831",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Update user",
  "activityDateTime": "2026-12-20T10:07:31.5385281Z",
  "loggedByService": "Core Directory",
  "operationType": "Update",
  "initiatedBy": {
    "app": null,
    "user": {
      "id": "2c940657-1026-4386-bcfd-3176637ba5e7",
      "displayName": null,
      "userPrincipalName": "admin@example.com",
      "ipAddress": "198.51.100.61",
      "userType": null,
      "homeTenantId": null,
      "homeTenantName": null
    }
  },
  "targetResources": [
    {
      "id": "2c940657-1026-4386-bcfd-3176637ba5e7",
      "displayName": null,
      "type": "User",
      "userPrincipalName": "carol@example.com",
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "StrongAuthenticationMethod",
          "oldValue": "[]",
          "newValue": "[{\"MethodType\":6}]"
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "UserType",
      "value": "Member"
    }
  ]
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.message` | `Microsoft.Online.Workflows.AuthorizationException` |
| `ecs.event.action` | `Update user`, `Add member to role` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `entra` |
| `ecs.resource.name` | `carol@example.com`, `dave@example.com` |
| `ecs.resource.type` | `User` |
| `ecs.source.ip` | `198.51.100.61` |
| `ecs.user.email` | `admin@example.com` |
| `ecs.user.id` | `2c940657-1026-4386-bcfd-3176637ba5e7`, `7f6e5d4c-3b2a-4190-8f7e-6d5c4b3a2910` |
| `ecs.user.name` | `admin@example.com`, `Example Provisioning Service` |
| `ecs.user.target.name` | `carol@example.com`, `dave@example.com` |

## Example queries

Count `Update user` events by `initiatedBy.user.ipAddress`.

```query
_type=entra:audit activityDisplayName="Update user" | stats count() by initiatedBy.user.ipAddress
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=entra:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=entra:audit ecs.user.name="Example Provisioning Service" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
