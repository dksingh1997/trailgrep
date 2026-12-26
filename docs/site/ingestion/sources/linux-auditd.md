---
title: "Linux auditd"
description: "Connect Linux auditd to Trailgrep as source type linux:auditd, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Linux auditd

Linux audit daemon records, `audit.log` (`linux:auditd`).

Events of this source type are stored with `_type` set to `linux:auditd`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Make sure `auditd` runs and that your rules are loaded (`auditctl -l`). Records go
   to `/var/log/audit/audit.log`.
2. In `/etc/audit/auditd.conf` set `log_format = ENRICHED` if you can. The records
   then carry user and system call names (`AUID`, `UID`, `SYSCALL`) next to the
   numbers, and Trailgrep uses them for `ecs.user.name` and `ecs.event.action`.
3. Ship the file to S3 with the log forwarder you already run, or post the lines to
   a Trailgrep push receiver. Keep one record per line, exactly as auditd wrote it.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source (or a push receiver) of type `linux:auditd`.
6. One action writes several records. To see all of them, search for the serial
   number of one, for example `_type=linux:auditd serial=5207`. Trailgrep does not
   merge them into one event.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
type=SYSCALL msg=audit(1234874638.599:5207): arch=c000003e syscall=2 success=yes exit=4 a0=62fb60 a1=0 a2=31 a3=0 items=1 ppid=25400 pid=25616 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts1 ses=1164 comm="less" exe="/usr/bin/less" key="doc_log"
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "type": "SYSCALL",
  "timestamp": "2009-02-17T12:43:58.599000Z",
  "serial": 5207,
  "arch": "c000003e",
  "syscall": 2,
  "success": "yes",
  "exit": 4,
  "a0": "62fb60",
  "a1": "0",
  "a2": "31",
  "a3": "0",
  "items": 1,
  "ppid": 25400,
  "pid": 25616,
  "auid": 0,
  "uid": 0,
  "gid": 0,
  "euid": 0,
  "suid": 0,
  "fsuid": 0,
  "egid": 0,
  "sgid": 0,
  "fsgid": 0,
  "tty": "pts1",
  "ses": 1164,
  "comm": "less",
  "exe": "/usr/bin/less",
  "key": "doc_log"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 5 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `-13` |
| `ecs.event.action` | `SYSCALL`, `CWD`, `PATH` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `auditd` |
| `ecs.resource.name` | `/usr/bin/less`, `/var/log/audit/audit.log`, `/usr/sbin/sshd` |
| `ecs.resource.type` | `process`, `file` |
| `ecs.source.ip` | `203.0.113.80` |
| `ecs.user.id` | `0`, `1000` |
| `ecs.user.name` | `admin`, `alice` |

## Example queries

Count `SYSCALL` events by `exe`.

```query
_type=linux:auditd type=SYSCALL | stats count() by exe
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=linux:auditd ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=linux:auditd ecs.user.name=alice | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
