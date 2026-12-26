---
title: "AWS EKS audit logs"
description: "Connect AWS EKS audit logs to Trailgrep as source type aws:eksaudit, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS EKS audit logs

Amazon EKS control plane audit logs, through CloudWatch Logs (`aws:eksaudit`).

Events of this source type are stored with `_type` set to `aws:eksaudit`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `json_concat`: JSON objects one after another, on one line or spread over many.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Envelope**: a file holds its events in an array under `logEvents`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: the first of `requestReceivedTimestamp`, `stageTimestamp` and `timestamp` that holds a time.
- **Default key pattern**: `(^|/)\d{4}/\d{2}/\d{2}/\d{2}/[^/]+-\d+-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(\.gz)?$`. Object keys that do not match are skipped.

## Set up

1. In the EKS console open the cluster, choose **Observability > Manage logging** and
   turn on the **Audit** log type. EKS writes it to the CloudWatch log group
   `/aws/eks/<cluster>/cluster`.
2. Create an Amazon Data Firehose stream with **Direct PUT** as its source and your
   S3 bucket as its destination. Give it a prefix of its own, for example `eks-audit/`.
   Leave Firehose compression off: CloudWatch Logs already compresses every batch, and
   a second layer of gzip cannot be read.
3. In **CloudWatch > Log groups** select the log group, choose **Subscription filters >
   Create Amazon Data Firehose subscription filter**, pick the stream and leave the
   filter pattern empty to send everything. The filter needs an IAM role that
   CloudWatch Logs can assume with `firehose:PutRecord` on the stream.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:eksaudit` with the bucket and the prefix.
   Trailgrep splits each batch into its log events and keeps the log group and log
   stream on every event. If the Firehose stream has **decompression** and **message
   extraction** turned on, the objects hold only the messages, one per line; set the
   source's format to `text` in that case.
6. To send only the audit log, set the subscription filter's log stream prefix to
   `kube-apiserver-audit`. Without it the API server, authenticator, controller
   manager and scheduler logs arrive too, as text lines.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "37250000000000000000000000000000000000000000000000000001",
  "timestamp": 1797762600412,
  "message": "{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"level\":\"Metadata\",\"auditID\":\"5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d\",\"stage\":\"ResponseComplete\",\"requestURI\":\"/api/v1/namespaces/payments/secrets/db-credentials\",\"verb\":\"get\",\"user\":{\"username\":\"kubernetes-admin\",\"uid\":\"aws-iam-authenticator:111122223333:AROACKCEVSQ6C2EXAMPLE\",\"groups\":[\"system:masters\",\"system:authenticated\"],\"extra\":{\"accessKeyId\":[\"ASIAIOSFODNN7EXAMPLE\"],\"arn\":[\"arn:aws:sts::111122223333:assumed-role/Admin/alice@example.com\"],\"canonicalArn\":[\"arn:aws:iam::111122223333:role/Admin\"],\"sessionName\":[\"alice@example.com\"]}},\"sourceIPs\":[\"198.51.100.24\"],\"userAgent\":\"kubectl/v1.31.2 (darwin/arm64) kubernetes/5864a46\",\"objectRef\":{\"resource\":\"secrets\",\"namespace\":\"payments\",\"name\":\"db-credentials\",\"apiVersion\":\"v1\"},\"responseStatus\":{\"metadata\":{},\"code\":200},\"requestReceivedTimestamp\":\"2026-12-20T10:30:00.401123Z\",\"stageTimestamp\":\"2026-12-20T10:30:00.409871Z\",\"annotations\":{\"authorization.k8s.io/decision\":\"allow\",\"authorization.k8s.io/reason\":\"\"}}",
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "/aws/eks/prod-cluster/cluster",
  "logStream": "kube-apiserver-audit-0a1b2c3d4e5f60718293a4b5c6d7e8f9",
  "subscriptionFilters": [
    "trailgrep"
  ]
}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "id": "37250000000000000000000000000000000000000000000000000001",
  "timestamp": 1797762600412,
  "messageType": "DATA_MESSAGE",
  "owner": "111122223333",
  "logGroup": "/aws/eks/prod-cluster/cluster",
  "logStream": "kube-apiserver-audit-0a1b2c3d4e5f60718293a4b5c6d7e8f9",
  "subscriptionFilters": [
    "trailgrep"
  ],
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "auditID": "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d",
  "stage": "ResponseComplete",
  "requestURI": "/api/v1/namespaces/payments/secrets/db-credentials",
  "verb": "get",
  "user": {
    "username": "kubernetes-admin",
    "uid": "aws-iam-authenticator:111122223333:AROACKCEVSQ6C2EXAMPLE",
    "groups": [
      "system:masters",
      "system:authenticated"
    ],
    "extra": {
      "accessKeyId": [
        "ASIAIOSFODNN7EXAMPLE"
      ],
      "arn": [
        "arn:aws:sts::111122223333:assumed-role/Admin/alice@example.com"
      ],
      "canonicalArn": [
        "arn:aws:iam::111122223333:role/Admin"
      ],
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
  "requestReceivedTimestamp": "2026-12-20T10:30:00.401123Z",
  "stageTimestamp": "2026-12-20T10:30:00.409871Z",
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": ""
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.error.code` | `Forbidden` |
| `ecs.error.message` | `pods "api-7d9c5b6f4-x2k8p" is forbidden: User "system:ser...` |
| `ecs.event.action` | `get`, `create` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `kubernetes`, `eks.amazonaws.com` |
| `ecs.related.ip` | `["198.51.100.24"]`, `["203.0.113.80"]` |
| `ecs.resource.name` | `payments/db-credentials`, `payments/api-7d9c5b6f4-x2k8p`, `prod-cluster` |
| `ecs.resource.type` | `secrets`, `pods/exec`, `AWS::EKS::Cluster` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.access_key.id` | `ASIAIOSFODNN7EXAMPLE` |
| `ecs.user.id` | `arn:aws:sts::111122223333:assumed-role/Admin/alice@exampl...`, `0f1a2b3c-4d5e-4f6a-8b7c-9d0e1f2a3b4c` |
| `ecs.user.name` | `kubernetes-admin`, `system:serviceaccount:ci:deployer` |
| `ecs.user_agent.original` | `kubectl/v1.31.2 (darwin/arm64) kubernetes/5864a46`, `kubectl/v1.30.1 (linux/amd64) kubernetes/6911225` |

## Example queries

Count `get` events by `ecs.source.ip`.

```query
_type=aws:eksaudit verb=get | stats count() by ecs.source.ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=aws:eksaudit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=aws:eksaudit ecs.user.name=system:serviceaccount:ci:deployer | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
