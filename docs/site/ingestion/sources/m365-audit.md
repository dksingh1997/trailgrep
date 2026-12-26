---
title: "Microsoft 365 unified audit log"
description: "Connect Microsoft 365 unified audit log to Trailgrep as source type m365:audit, check a sample event and its normalized fields, and start from three example queries."
order: 60
---

# Microsoft 365 unified audit log

Microsoft 365 unified audit log records (`m365:audit`).

Events of this source type are stored with `_type` set to `m365:audit`. It is listed under SaaS in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `CreationTime`.

## Set up

1. Make sure auditing is on: in the Microsoft Purview portal open **Audit**. If a
   banner offers **Start recording user and admin activity**, choose it. Without
   unified audit logging the API has nothing to return.
2. In the Microsoft Entra admin center open **Entra ID > App registrations > New
   registration**. Name it, keep it single tenant and register it. Copy the
   **Application (client) ID** and the **Directory (tenant) ID** from its overview.
3. Open **API permissions > Add a permission > Office 365 Management APIs >
   Application permissions** and add `ActivityFeed.Read` ("Read activity data for
   your organization"). Remove the default `User.Read`. Then choose **Grant admin
   consent**. This is the only permission the audit feed needs and it is read-only.
   Add `ActivityFeed.ReadDlp` only if you list the `DLP.All` content type: it exposes
   the sensitive text that matched a data loss prevention rule.
4. Open **Certificates & secrets > New client secret**, choose an expiry and copy the
   secret **Value**. It is shown once. The source stops when the secret expires.
5. In Trailgrep add a pull source of type `m365:audit` with the tenant ID, the client ID
   and the client secret. By default it reads `Audit.AzureActiveDirectory`,
   `Audit.Exchange`, `Audit.SharePoint` and `Audit.General`.
6. On its first poll Trailgrep starts a subscription for each content type that has none.
   Microsoft says it can take up to 12 hours before a new subscription has content.
   Starting a subscription changes a setting in the tenant, although the permission
   is named "Read"; to avoid that, start the subscriptions yourself and switch
   **Start missing subscriptions** off.
7. Trailgrep then lists and downloads new content every few minutes and keeps its place
   between polls. Microsoft keeps content for 7 days, so a source that is stopped for
   longer than that has a gap. Records can arrive out of order and, rarely, twice.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "CreationTime": "2026-12-20T09:03:19",
  "Id": "80c76bd2-9d81-4c57-a97a-accfc3443dca",
  "Operation": "UserLoginFailed",
  "OrganizationId": "41463f53-8812-40f4-890f-865bf6e35190",
  "RecordType": 15,
  "ResultStatus": "Succeeded",
  "UserKey": "1153977025279851686@example.com",
  "UserType": 0,
  "Version": 1,
  "Workload": "AzureActiveDirectory",
  "ClientIP": "198.51.100.221",
  "ObjectId": "00000002-0000-0ff1-ce00-000000000000",
  "UserId": "admin@example.com",
  "AzureActiveDirectoryEventType": 1,
  "ExtendedProperties": [
    {
      "Name": "RequestType",
      "Value": "OAuth2:Token"
    }
  ],
  "ApplicationId": "89bee1f7-5e6e-4d8a-9f3d-ecd601259da7",
  "Client": "Exchange",
  "DeviceProperties": [
    {
      "Name": "OS",
      "Value": "Windows 10"
    },
    {
      "Name": "BrowserType",
      "Value": "Edge"
    }
  ],
  "ErrorCode": "50126",
  "LogonError": "InvalidUserNameOrPassword"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `50126` |
| `ecs.error.message` | `InvalidUserNameOrPassword` |
| `ecs.event.action` | `UserLoginFailed`, `Add user.`, `FileDownloaded` |
| `ecs.event.outcome` | `failure`, `success`, `unknown` |
| `ecs.event.provider` | `m365` |
| `ecs.resource.name` | `00000002-0000-0ff1-ce00-000000000000`, `user001@example.com`, `https://sharepoint.example.com/sites/finance/Shared Docum...` |
| `ecs.resource.type` | `AzureActiveDirectory`, `File` |
| `ecs.source.ip` | `198.51.100.221`, `203.0.113.18` |
| `ecs.user.email` | `admin@example.com`, `bob@example.com` |
| `ecs.user.id` | `1153977025279851686@example.com`, `1003BFFD8EC47CA6@example.com`, `i:0h.f\|membership\|10032001a42b6f1c@example.com` |
| `ecs.user.name` | `admin@example.com`, `bob@example.com` |
| `ecs.user.target.name` | `user001@example.com` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...` |

## Example queries

Count `UserLoginFailed` events by `ClientIP`.

```query
_type=m365:audit Operation=UserLoginFailed | stats count() by ClientIP
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=m365:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=m365:audit ecs.user.name="bob@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
