---
title: "OSSEC alerts"
description: "Connect OSSEC alerts to Trailgrep as source type ossec:alerts, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# OSSEC alerts

OSSEC HIDS alerts in JSON (`ossec:alerts`).

Events of this source type are stored with `_type` set to `ossec:alerts`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `TimeStamp` and `timestamp` that holds a time.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. On the OSSEC manager add `<jsonout_output>yes</jsonout_output>` to the `<global>`
   section of `/var/ossec/etc/ossec.conf` and restart OSSEC. Alerts are then written
   to `/var/ossec/logs/alerts/alerts.json`, one JSON object per line.
2. Ship that file to S3 with the log forwarder you already run.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `ossec:alerts` with the bucket and the prefix.
5. For Wazuh, which grew out of OSSEC and writes a richer alert, use `wazuh:alerts`.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "rule": {
    "level": 5,
    "comment": "Syslogd restarted.",
    "sidid": 1005,
    "group": "syslog,errors,"
  },
  "id": "1510376401.0",
  "TimeStamp": 1510376401000,
  "location": "/var/log/messages",
  "full_log": "Nov 11 00:00:01 ix syslogd[72090]: restart",
  "hostname": "ix",
  "program_name": "syslogd"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `Syslogd restarted.`, `Server TLS certificate verification failed.`, `Successful sudo to ROOT executed` |
| `ecs.event.outcome` | `failure` |
| `ecs.event.provider` | `ossec` |
| `ecs.resource.name` | `ix`, `junction`, `ubnt` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `203.0.113.80` |
| `ecs.user.name` | `root`, `admin` |
| `ecs.user.target.name` | `root` |

## Example queries

Count `Successful sudo to ROOT executed` events by `dstuser`.

```query
_type=ossec:alerts rule.comment="Successful sudo to ROOT executed" | stats count() by dstuser
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=ossec:alerts ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=ossec:alerts ecs.user.name=admin | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
