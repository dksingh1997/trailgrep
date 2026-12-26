---
title: "Jamf Pro computer inventory"
description: "Connect Jamf Pro computer inventory to Trailgrep as source type jamf:inventory, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Jamf Pro computer inventory

Jamf Pro computer inventory reports (`jamf:inventory`).

Events of this source type are stored with `_type` set to `jamf:inventory`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `general.reportDate`.

## Set up

1. Sign in to Jamf Pro as an administrator and go to **Settings > System > API roles
   and clients**.
2. Create an API role that holds exactly one privilege: **Read Computers**. That
   privilege reads inventory records and cannot change or erase a computer.
3. Create an API client, assign it only that role, enable it, and generate a client
   secret. Copy the client ID and the secret; the secret is shown once.
4. In Trailgrep add a pull source of type `jamf:inventory` with the Jamf Pro server name
   (for example `example.jamfcloud.com`, without `https://`), the client ID and the
   client secret.
5. Jamf Pro has no feed of inventory events. Trailgrep reads each computer whose inventory
   report date is newer than its last poll and stores that record as one event, so a
   computer appears once for every report it sends.
6. By default Trailgrep reads the General, Hardware, Operating System, Security and User
   and Location sections. Add section names to collect more, for example
   `LOCAL_USER_ACCOUNTS` or `APPLICATIONS`; larger records make polls slower.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "101",
  "udid": "55900BDC-347C-58B1-D249-F32244B11D30",
  "general": {
    "name": "alice-mbp",
    "lastIpAddress": "198.51.100.24",
    "lastReportedIpV4": "10.20.4.17",
    "jamfBinaryVersion": "11.35.0-t1750000000",
    "platform": "Mac",
    "assetTag": "304822",
    "remoteManagement": {
      "managed": true
    },
    "supervised": true,
    "mdmCapable": {
      "capable": true,
      "capableUsers": [
        "alice"
      ]
    },
    "reportDate": "2026-12-20T08:15:42.118Z",
    "lastContact": "2026-12-20T08:15:40.000Z",
    "lastEnrolledDate": "2026-03-02T14:11:09.000Z",
    "enrolledViaAutomatedDeviceEnrollment": true,
    "userApprovedMdm": true,
    "managementId": "73226fb6-61df-4c10-9552-000000000101",
    "lastLoggedInUsernameBinary": "alice"
  },
  "userAndLocation": {
    "username": "alice",
    "realname": "Alice Example",
    "email": "alice@example.com",
    "position": "Engineer"
  },
  "hardware": {
    "make": "Apple",
    "model": "MacBook Pro (14-inch, 2024)",
    "modelIdentifier": "Mac16,6",
    "serialNumber": "EXAMPLESER0101",
    "appleSilicon": true
  },
  "operatingSystem": {
    "name": "macOS",
    "version": "15.2",
    "build": "24C101",
    "fileVault2Status": "ALL_ENCRYPTED"
  },
  "security": {
    "sipStatus": "ENABLED",
    "gatekeeperStatus": "APP_STORE_AND_IDENTIFIED_DEVELOPERS",
    "firewallEnabled": true,
    "autoLoginDisabled": true,
    "remoteDesktopEnabled": false,
    "secureBootLevel": "FULL_SECURITY",
    "bootstrapTokenEscrowedStatus": "ESCROWED"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `inventory_report` |
| `ecs.event.outcome` | `unknown` |
| `ecs.event.provider` | `jamf` |
| `ecs.resource.name` | `alice-mbp`, `build-mini-02` |
| `ecs.resource.type` | `computer` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.19` |
| `ecs.user.email` | `alice@example.com` |
| `ecs.user.name` | `alice` |

## Example queries

See what one user did, counted by action.

```query
_type=jamf:inventory ecs.user.name=alice | stats count() by ecs.event.action
```

Count events by action.

```query
_type=jamf:inventory | stats count() by ecs.event.action | sort -count | limit 20
```

Count events by `general.name`.

```query
_type=jamf:inventory | stats count() by general.name | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
