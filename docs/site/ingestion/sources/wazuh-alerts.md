---
title: "Wazuh alerts"
description: "Connect Wazuh alerts to Trailgrep as source type wazuh:alerts, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Wazuh alerts

Wazuh alerts (`wazuh:alerts`).

Events of this source type are stored with `_type` set to `wazuh:alerts`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `timestamp`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Alerts are written by the Wazuh manager, not by the agents. On the manager check
   that `<jsonout_output>yes</jsonout_output>` is set in the `<global>` section of
   `/var/ossec/etc/ossec.conf` (it is by default).
2. Ship `/var/ossec/logs/alerts/alerts.json` to S3 with the log forwarder you already
   run. The file rotates daily into `/var/ossec/logs/alerts/<year>/<month>/`.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `wazuh:alerts` with the bucket and the prefix.
5. Only events that matched a rule at or above `log_alert_level` become alerts. To
   keep everything the agents send, also ship `archives.json` to a `custom:json` source.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "timestamp": "2026-12-20T11:30:12.345+0000",
  "rule": {
    "level": 5,
    "description": "sshd: authentication failed.",
    "id": "5716",
    "mitre": {
      "id": [
        "T1110.001",
        "T1021.004"
      ],
      "tactic": [
        "Credential Access",
        "Lateral Movement"
      ],
      "technique": [
        "Password Guessing",
        "SSH"
      ]
    },
    "firedtimes": 3,
    "mail": false,
    "groups": [
      "syslog",
      "sshd",
      "authentication_failed"
    ],
    "pci_dss": [
      "10.2.4",
      "10.2.5"
    ],
    "gdpr": [
      "IV_35.7.d",
      "IV_32.2"
    ]
  },
  "agent": {
    "id": "001",
    "name": "web-01",
    "ip": "10.0.1.25"
  },
  "manager": {
    "name": "wazuh-manager"
  },
  "id": "1797766212.123456",
  "full_log": "Dec 20 11:30:11 web-01 sshd[20431]: Failed password for root from 203.0.113.80 port 44321 ssh2",
  "predecoder": {
    "program_name": "sshd",
    "timestamp": "Dec 20 11:30:11",
    "hostname": "web-01"
  },
  "decoder": {
    "parent": "sshd",
    "name": "sshd"
  },
  "data": {
    "srcip": "203.0.113.80",
    "srcport": "44321",
    "dstuser": "root"
  },
  "location": "/var/log/auth.log"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `sshd: authentication failed.`, `Successful sudo to ROOT executed.`, `Integrity checksum changed.` |
| `ecs.event.outcome` | `failure` |
| `ecs.event.provider` | `wazuh` |
| `ecs.resource.name` | `web-01`, `db-01` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `203.0.113.80` |
| `ecs.source.port` | `44321` |
| `ecs.user.name` | `root`, `alice` |
| `ecs.user.target.name` | `root` |

## Example queries

Count `sshd: authentication failed.` events by `data.srcip`.

```query
_type=wazuh:alerts rule.description="sshd: authentication failed." | stats count() by data.srcip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=wazuh:alerts ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=wazuh:alerts ecs.user.name=alice | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
