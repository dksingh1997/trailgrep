---
title: "Falco alerts"
description: "Connect Falco alerts to Trailgrep as source type falco:alerts, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Falco alerts

Falco runtime security alerts in JSON (`falco:alerts`).

Events of this source type are stored with `_type` set to `falco:alerts`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `time`.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. In `falco.yaml` set `json_output: true`, and `json_include_output_property: true`
   to keep the rendered text beside the field values.
2. Send the alerts somewhere a forwarder can pick them up. Either enable `file_output`
   (one JSON object per line) and ship that file to S3, or run Falcosidekick with its
   AWS S3 or Amazon Data Firehose output. `http_output` can also post straight to a
   Trailgrep push receiver.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source (or a push receiver) of type `falco:alerts`.
5. Falcosidekick renames some keys when it writes to S3. If your objects hold its
   format, check a sample event in Trailgrep before you write detection rules.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "hostname": "falco-xczjd",
  "output": "13:44:05.478445995: Critical A shell was spawned in a container with an attached terminal (user=root user_loginuid=-1 k8s.ns=default k8s.pod=kubecon container=ee97d9c4186f shell=sh parent=runc cmdline=sh -c clear; (bash || ash || sh) terminal=34816 container_id=ee97d9c4186f image=docker.io/library/alpine)",
  "priority": "Critical",
  "rule": "Terminal shell in container",
  "source": "syscall",
  "tags": [
    "container",
    "mitre_execution",
    "shell"
  ],
  "time": "2023-05-25T13:44:05.478445995Z",
  "output_fields": {
    "container.id": "ee97d9c4186f",
    "container.image.repository": "docker.io/library/alpine",
    "evt.time": 1685022245478445995,
    "k8s.ns.name": "default",
    "k8s.pod.name": "kubecon",
    "proc.cmdline": "sh -c clear; (bash || ash || sh)",
    "proc.name": "sh",
    "proc.pname": "runc",
    "proc.tty": 34816,
    "user.loginuid": -1,
    "user.name": "root"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.destination.ip` | `203.0.113.80` |
| `ecs.destination.port` | `8080` |
| `ecs.error.code` | `ECONNREFUSED` |
| `ecs.event.action` | `Terminal shell in container`, `Unexpected outbound connection destination` |
| `ecs.event.outcome` | `failure` |
| `ecs.event.provider` | `falco` |
| `ecs.network.transport` | `tcp` |
| `ecs.resource.name` | `kubecon`, `worker-03` |
| `ecs.resource.type` | `pod`, `host` |
| `ecs.source.ip` | `10.0.1.25` |
| `ecs.source.port` | `51822` |
| `ecs.user.id` | `-1`, `33` |
| `ecs.user.name` | `root`, `www-data` |

## Example queries

Count `Terminal shell in container` events by `ecs.user.name`.

```query
_type=falco:alerts rule="Terminal shell in container" | stats count() by ecs.user.name
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=falco:alerts ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=falco:alerts ecs.user.name=www-data | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
