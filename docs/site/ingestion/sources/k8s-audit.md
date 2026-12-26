---
title: "Kubernetes audit log"
description: "Connect Kubernetes audit log to Trailgrep as source type k8s:audit, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# Kubernetes audit log

Kubernetes API server audit events, `audit.k8s.io/v1` (`k8s:audit`).

Events of this source type are stored with `_type` set to `k8s:audit`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `requestReceivedTimestamp` and `stageTimestamp` that holds a time.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Write an audit policy file. Log at `Metadata` level for most resources, and at
   `RequestResponse` only where you need request bodies; never log the bodies of
   Secrets or ConfigMaps.
2. Self-managed clusters: start the API server with `--audit-policy-file` and
   `--audit-log-path`, then ship the log file to an S3 bucket with the log forwarder
   you already run (one JSON event per line). Alternatively set
   `--audit-webhook-config-file` to post events to a Trailgrep push receiver.
3. Amazon EKS: turn on the **audit** log type under the cluster's logging settings,
   then deliver the CloudWatch log group to S3 with Amazon Data Firehose. Have the
   delivery stream extract the `message` field so each line is a plain audit event.
4. Google GKE: audit entries arrive through Cloud Audit Logs; use the `gcp:audit`
   source instead.
5. In Trailgrep add an S3 source (or a push receiver) of type `k8s:audit`.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "auditID": "3f1a9c52-7d0e-4b6a-9e2f-8c1d0a7b6e51",
  "stage": "ResponseComplete",
  "requestURI": "/api/v1/namespaces/payments/secrets/db-credentials",
  "verb": "get",
  "user": {
    "username": "alice@example.com",
    "uid": "aws-iam-authenticator:111122223333:AROACKCEVSQ6C2EXAMPLE",
    "groups": [
      "platform-admins",
      "system:authenticated"
    ],
    "extra": {
      "sessionName": [
        "alice@example.com"
      ]
    }
  },
  "sourceIPs": [
    "198.51.100.24"
  ],
  "userAgent": "kubectl/v1.31.2 (darwin/arm64) kubernetes/5864a46",
  "objectRef": {
    "resource": "secrets",
    "namespace": "payments",
    "name": "db-credentials",
    "apiVersion": "v1"
  },
  "responseStatus": {
    "metadata": {},
    "code": 200
  },
  "requestReceivedTimestamp": "2026-12-20T10:07:00.101220Z",
  "stageTimestamp": "2026-12-20T10:07:00.105871Z",
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by ClusterRoleBinding \"platform-admins\" of ClusterRole \"cluster-admin\" to Group \"platform-admins\""
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.error.code` | `Forbidden` |
| `ecs.error.message` | `pods "api-7c9d8b6f5-x2k4q" is forbidden: User "system:ser...` |
| `ecs.event.action` | `get`, `create`, `watch` |
| `ecs.event.outcome` | `success`, `failure`, `unknown` |
| `ecs.event.provider` | `kubernetes` |
| `ecs.related.ip` | `["198.51.100.24"]`, `["10.42.3.17", "203.0.113.80"]`, `["2001:db8:0:1::25"]` |
| `ecs.resource.name` | `payments/db-credentials`, `payments/api-7c9d8b6f5-x2k4q`, `default` |
| `ecs.resource.type` | `secrets`, `pods/exec`, `pods` |
| `ecs.source.ip` | `198.51.100.24`, `10.42.3.17`, `2001:db8:0:1::25` |
| `ecs.user.email` | `alice@example.com` |
| `ecs.user.id` | `aws-iam-authenticator:111122223333:AROACKCEVSQ6C2EXAMPLE`, `6d5c4b3a-2f1e-4d0c-9b8a-7f6e5d4c3b2a` |
| `ecs.user.name` | `alice@example.com`, `system:serviceaccount:ci:build-runner`, `system:anonymous` |
| `ecs.user.target.name` | `bob@example.com` |
| `ecs.user_agent.original` | `kubectl/v1.31.2 (darwin/arm64) kubernetes/5864a46`, `kubectl/v1.29.4 (linux/amd64) kubernetes/55019c8`, `curl/8.7.1` |

## Example queries

Count `get` events by `ecs.source.ip`.

```query
_type=k8s:audit verb=get | stats count() by ecs.source.ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=k8s:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=k8s:audit ecs.user.name=system:anonymous | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
