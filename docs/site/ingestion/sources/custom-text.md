---
title: "Custom text logs"
description: "Connect Custom text logs to Trailgrep as source type custom:text, check a sample event and its normalized fields, and start from three example queries."
order: 70
---

# Custom text logs

Any line-based text logs (`custom:text`). No normalization.

Events of this source type are stored with `_type` set to `custom:text`. It is listed under Custom in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: no field is read as the event time by default. Events read from a file take the time the file was last modified.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Put your log files in an S3 bucket or a local folder that Trailgrep can read. Each line
   becomes one event with the line in its `message` field.
2. In Trailgrep add a source of type `custom:text` with the bucket, a prefix and
   optionally a key pattern.
3. Text lines have no named time field, so events are stamped with the time of ingest
   unless you add a transformation that extracts a time from the line.
4. Every word in the line is searchable. No fields are normalized for custom sources.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
Dec 20 10:47:03 bastion-01 sshd[20417]: Accepted publickey for alice from 198.51.100.24 port 51822 ssh2: ED25519 SHA256:ExampleKeyFingerprintNotReal0000000000000000
```

## Normalized fields

This source type adds no `ecs` fields to its sample events. Search it by the field names of the source.

## Example queries

Find the events that contain the word `bastion`.

```query
_type=custom:text bastion
```

Find the events that contain the word `Accepted`.

```query
_type=custom:text Accepted
```

Find the events that contain the word `Failed`.

```query
_type=custom:text Failed
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
