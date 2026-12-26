---
title: "Syslog (RFC 3164)"
description: "Connect Syslog (RFC 3164) to Trailgrep as source type syslog:rfc3164, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Syslog (RFC 3164)

Syslog lines in the BSD format of RFC 3164 (`syslog:rfc3164`).

Events of this source type are stored with `_type` set to `syslog:rfc3164`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Find the file your syslog daemon writes, for example `/var/log/auth.log` or
   `/var/log/secure` for logins and `/var/log/messages` or `/var/log/syslog` for
   everything else. Network devices send the same format to a syslog collector, which
   writes it to a file.
2. The classic time, `Dec 20 11:58:02`, has no year and no time zone. Trailgrep reads it
   as UTC and picks the latest year that does not put the event in the future. If your
   hosts do not run in UTC, or you load files that are more than a year old, switch
   the daemon to RFC 3339 times first (rsyslog: `RSYSLOG_FileFormat`), which Trailgrep
   reads in the same position, or use `syslog:rfc5424`.
3. Ship the file to S3 with the log forwarder you already run, or have the forwarder
   post the lines to a Trailgrep push receiver. Keep one message per line.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source (or a push receiver) of type `syslog:rfc3164`.
6. Trailgrep fills `ecs` user, address and outcome fields for the login messages of
   `sshd`, `sudo`, `su` and PAM. Every other message keeps its text in `message` and
   is found with a full-text search.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "priority": 34,
  "facility": "auth",
  "severity": "crit",
  "timestamp": "2026-10-11T22:14:15Z",
  "hostname": "mymachine",
  "appname": "su",
  "message": "'su root' failed for lonvick on /dev/pts/8"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 5 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `Failed password` |
| `ecs.error.message` | `'su root' failed for lonvick on /dev/pts/8`, `Failed password for invalid user admin from 203.0.113.80 ...` |
| `ecs.event.action` | `su`, `ssh.login`, `sudo.command` |
| `ecs.event.outcome` | `failure`, `success` |
| `ecs.event.provider` | `syslog` |
| `ecs.resource.name` | `mymachine`, `10.0.0.99`, `bastion-01` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `203.0.113.80`, `198.51.100.24` |
| `ecs.source.port` | `51822`, `42146` |
| `ecs.user.name` | `lonvick`, `admin`, `alice` |
| `ecs.user.target.name` | `root` |

## Example queries

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=syslog:rfc3164 ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=syslog:rfc3164 ecs.user.name=alice | stats count() by ecs.event.action
```

Count events by action.

```query
_type=syslog:rfc3164 | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
