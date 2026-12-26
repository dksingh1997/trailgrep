---
title: "Teleport audit events"
description: "Connect Teleport audit events to Trailgrep as source type teleport:audit, check a sample event and its normalized fields, and start from three example queries."
order: 20
---

# Teleport audit events

Teleport audit events (`teleport:audit`).

Events of this source type are stored with `_type` set to `teleport:audit`. It is listed under Identity in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `time`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Self-hosted clusters that use the default file audit log: ship
   `/var/lib/teleport/log/events.log` from the Auth Service host to S3 with the log
   forwarder you already run. It holds one JSON event per line.
2. Teleport Cloud, or clusters that store events in DynamoDB or Firestore: run the
   Teleport Event Handler plugin. It reads events through the Teleport API and
   forwards them to Fluentd, whose `s3` output writes them to your bucket, one JSON
   object per line.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `teleport:audit` with the bucket and the prefix.
5. Session recordings are a separate, binary format and are not ingested.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "event": "session.start",
  "uid": "59cf8d1b-7b36-4894-8e90-9d9713b6b9ef",
  "user": "alice@example.com",
  "login": "root",
  "namespace": "default",
  "server_id": "f84f7386-5e22-45ff-8f7d-b8079742e63f",
  "server_labels": {
    "datacenter": "us-east-1",
    "label-b": "x"
  },
  "sid": "8d3895b6-e9dd-11e6-94de-40167e68e931",
  "addr.local": "10.5.1.15:3022",
  "addr.remote": "198.51.100.24:42146",
  "size": "80:25",
  "time": "2017-02-03T06:54:05Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `10.5.1.15` |
| `ecs.destination.port` | `3022` |
| `ecs.error.code` | `T1000W`, `T3002E` |
| `ecs.error.message` | `invalid username, password or second factor` |
| `ecs.event.action` | `session.start`, `user.login`, `exec` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `teleport` |
| `ecs.resource.name` | `f84f7386-5e22-45ff-8f7d-b8079742e63f`, `db-01` |
| `ecs.resource.type` | `node` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.source.port` | `42146`, `44321`, `42190` |
| `ecs.user.email` | `alice@example.com`, `mallory@example.com` |
| `ecs.user.name` | `alice@example.com`, `mallory@example.com` |
| `ecs.user.target.name` | `root`, `deploy` |
| `ecs.user_agent.original` | `Mozilla/5.0 (X11; Linux x86_64)` |

## Example queries

Count `session.start` events by `ecs.source.ip`.

```query
_type=teleport:audit event=session.start | stats count() by ecs.source.ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=teleport:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=teleport:audit ecs.user.name="alice@example.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
