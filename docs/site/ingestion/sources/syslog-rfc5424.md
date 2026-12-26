---
title: "Syslog (RFC 5424)"
description: "Connect Syslog (RFC 5424) to Trailgrep as source type syslog:rfc5424, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Syslog (RFC 5424)

Syslog lines in the format of RFC 5424 (`syslog:rfc5424`).

Events of this source type are stored with `_type` set to `syslog:rfc5424`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Make your syslog daemon write RFC 5424 lines to a file. rsyslog: use the template
   `RSYSLOG_SyslogProtocol23Format` on the file action. syslog-ng: add
   `flags(syslog-protocol)` to the destination.
2. Structured data, the part in square brackets, becomes the object
   `structured_data`, with one object per element and one field per parameter. An
   element id that contains `@` needs backticks in a query, for example
   `` `structured_data.exampleSDID@32473.eventID`=1011 ``.
3. Ship the file to S3 with the log forwarder you already run, or have the forwarder
   post the lines to a Trailgrep push receiver. Keep one message per line.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source (or a push receiver) of type `syslog:rfc5424`.
6. Trailgrep fills `ecs` user, address and outcome fields for the login messages of
   `sshd`, `sudo`, `su` and PAM. Every other message keeps its text in `message` and
   is found with a full-text search.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed for lonvick on /dev/pts/8
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "priority": 34,
  "facility": "auth",
  "severity": "crit",
  "version": 1,
  "timestamp": "2003-10-11T22:14:15.003Z",
  "hostname": "mymachine.example.com",
  "appname": "su",
  "msgid": "ID47",
  "message": "'su root' failed for lonvick on /dev/pts/8"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 4 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.message` | `'su root' failed for lonvick on /dev/pts/8` |
| `ecs.event.action` | `su`, `myproc`, `evntslog` |
| `ecs.event.outcome` | `failure`, `success` |
| `ecs.event.provider` | `syslog` |
| `ecs.resource.name` | `mymachine.example.com`, `192.0.2.1`, `bastion-01` |
| `ecs.resource.type` | `host` |
| `ecs.source.ip` | `198.51.100.24` |
| `ecs.source.port` | `42146` |
| `ecs.user.name` | `lonvick`, `alice` |
| `ecs.user.target.name` | `root` |

## Example queries

Count `myproc` events by `hostname`.

```query
_type=syslog:rfc5424 appname=myproc | stats count() by hostname
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=syslog:rfc5424 ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=syslog:rfc5424 ecs.user.name=alice | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
