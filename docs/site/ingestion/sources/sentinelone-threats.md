---
title: "SentinelOne threats"
description: "Connect SentinelOne threats to Trailgrep as source type sentinelone:threats, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# SentinelOne threats

SentinelOne threats (`sentinelone:threats`).

Events of this source type are stored with `_type` set to `sentinelone:threats`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `threatInfo.createdAt` and `threatInfo.identifiedAt` that holds a time.

## Set up

1. In the SentinelOne console create a **service user** under **Settings > Users >
   Service Users** with the Viewer role, scoped to the account or sites you want.
2. Generate an API token for that service user and copy it. Tokens expire, so note the
   date.
3. Note your console host name, for example `example.sentinelone.net`.
4. In Trailgrep add a pull source of type `sentinelone:threats` and enter the host name
   and the token.
5. Trailgrep collects each threat once, when it is created. Later changes to a threat
   (mitigation, analyst verdict) arrive through the `sentinelone:activities` source.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "1900000000000000001",
  "agentDetectionInfo": {
    "accountId": "1700000000000000001",
    "accountName": "Example Corp",
    "agentDomain": "EXAMPLE",
    "agentIpV4": "10.0.4.17",
    "agentLastLoggedInUserName": "alice",
    "agentOsName": "Windows 11 Pro",
    "agentVersion": "24.1.4.257",
    "externalIp": "198.51.100.24",
    "groupName": "Laptops",
    "siteId": "1710000000000000001",
    "siteName": "Dublin office"
  },
  "agentRealtimeInfo": {
    "accountId": "1700000000000000001",
    "agentComputerName": "LAPTOP-EXAMPLE01",
    "agentId": "1730000000000000001",
    "agentIsActive": true,
    "agentMachineType": "laptop",
    "agentNetworkStatus": "connected",
    "agentOsType": "windows",
    "siteName": "Dublin office"
  },
  "threatInfo": {
    "threatId": "1900000000000000001",
    "threatName": "invoice_2026_12.pdf.exe",
    "classification": "Malware",
    "classificationSource": "Static",
    "confidenceLevel": "malicious",
    "analystVerdict": "undefined",
    "incidentStatus": "unresolved",
    "mitigationStatus": "mitigated",
    "mitigationStatusDescription": "Mitigated",
    "detectionType": "static",
    "engines": [
      "On-Write Static AI"
    ],
    "filePath": "\\Device\\HarddiskVolume3\\Users\\alice\\Downloads\\invoice_2026_12.pdf.exe",
    "fileSize": 482816,
    "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "sha256": null,
    "processUser": "EXAMPLE\\alice",
    "originatorProcess": "chrome.exe",
    "initiatedBy": "agent_policy",
    "createdAt": "2026-12-20T10:50:00.412000Z",
    "identifiedAt": "2026-12-20T10:49:58.900000Z",
    "updatedAt": "2026-12-20T10:50:03.118000Z",
    "storyline": "0A1B2C3D4E5F6071"
  },
  "indicators": [
    {
      "category": "General",
      "description": "This binary has a double extension.",
      "ids": [
        103
      ],
      "tactics": []
    }
  ],
  "mitigationStatus": [
    {
      "action": "kill",
      "status": "success",
      "actionsCounters": {
        "success": 1,
        "failed": 0
      }
    },
    {
      "action": "quarantine",
      "status": "success",
      "actionsCounters": {
        "success": 1,
        "failed": 0
      }
    }
  ]
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `Malware`, `Cryptominer` |
| `ecs.event.provider` | `sentinelone` |
| `ecs.resource.name` | `\Device\HarddiskVolume3\Users\alice\Downloads\invoice_202...`, `/tmp/.cache/xmrig` |
| `ecs.resource.type` | `file` |
| `ecs.source.ip` | `198.51.100.24`, `192.0.2.61` |
| `ecs.user.name` | `EXAMPLE\alice`, `svc-build` |

## Example queries

Count `Malware` events by `agentDetectionInfo.externalIp`.

```query
_type=sentinelone:threats threatInfo.classification=Malware | stats count() by agentDetectionInfo.externalIp
```

See what one user did, counted by action.

```query
_type=sentinelone:threats ecs.user.name=svc-build | stats count() by ecs.event.action
```

Count events by action.

```query
_type=sentinelone:threats | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
