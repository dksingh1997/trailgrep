---
title: "Google Cloud audit logs"
description: "Connect Google Cloud audit logs to Trailgrep as source type gcp:audit, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# Google Cloud audit logs

Google Cloud audit log entries, `cloudaudit.googleapis.com` (`gcp:audit`).

Events of this source type are stored with `_type` set to `gcp:audit`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `timestamp` and `receiveTimestamp` that holds a time.
- **Default key pattern**: `cloudaudit\.googleapis\.com/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.json$`. Object keys that do not match are skipped.

## Set up

1. In the Google Cloud console open **Logging > Log router** at the organization or
   folder level and create a sink. Turn on "include logs from child resources" so one
   sink covers every project.
2. Use the inclusion filter `logName:"cloudaudit.googleapis.com"`. Admin Activity logs
   are always written; enable Data Access logs under **IAM & Admin > Audit Logs** for
   the services you care about.
3. Choose where the sink writes. Either a Cloud Storage bucket, which Trailgrep reads
   directly, or a Pub/Sub topic with a push subscription that points at a Trailgrep push
   receiver.
4. Grant the sink's writer identity permission on the destination (Storage Object
   Creator on the bucket, or Pub/Sub Publisher on the topic).
5. In Trailgrep add a connection of type `gcp:audit`. For the bucket, choose Google Cloud
   Storage and enter the bucket and an HMAC key of a service account that may read it
   (Storage Object Viewer). For Pub/Sub, choose HTTP push.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "status": {},
    "authenticationInfo": {
      "principalEmail": "alice@example.com",
      "principalSubject": "user:alice@example.com"
    },
    "requestMetadata": {
      "callerIp": "198.51.100.24",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/502.0.0 command/gcloud.iam.service-accounts.keys.create",
      "requestAttributes": {
        "time": "2026-12-20T10:08:15.201Z",
        "auth": {}
      },
      "destinationAttributes": {}
    },
    "serviceName": "iam.googleapis.com",
    "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
    "authorizationInfo": [
      {
        "resource": "projects/-/serviceAccounts/100000000000000000101",
        "permission": "iam.serviceAccountKeys.create",
        "granted": true,
        "resourceAttributes": {}
      }
    ],
    "resourceName": "projects/-/serviceAccounts/100000000000000000101",
    "request": {
      "@type": "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountKeyRequest",
      "name": "projects/-/serviceAccounts/deployer@example-project.iam.gserviceaccount.com",
      "private_key_type": 2
    }
  },
  "insertId": "1a2b3c4dexample1",
  "resource": {
    "type": "service_account",
    "labels": {
      "project_id": "example-project",
      "email_id": "deployer@example-project.iam.gserviceaccount.com",
      "unique_id": "100000000000000000101"
    }
  },
  "timestamp": "2026-12-20T10:08:15.118Z",
  "severity": "NOTICE",
  "logName": "projects/example-project/logs/cloudaudit.googleapis.com%2Factivity",
  "receiveTimestamp": "2026-12-20T10:08:16.004Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `example-project` |
| `ecs.cloud.provider` | `gcp` |
| `ecs.cloud.region` | `europe-west1` |
| `ecs.error.code` | `7` |
| `ecs.error.message` | `Permission 'storage.buckets.setIamPolicy' denied on resou...` |
| `ecs.event.action` | `google.iam.admin.v1.CreateServiceAccountKey`, `storage.setIamPermissions` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `iam.googleapis.com`, `storage.googleapis.com` |
| `ecs.resource.name` | `projects/-/serviceAccounts/100000000000000000101`, `projects/_/buckets/example-billing-exports` |
| `ecs.resource.type` | `service_account`, `gcs_bucket` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.access_key.id` | `0a1b2c3d4e5f60718293a4b5c6d7e8f901234567` |
| `ecs.user.email` | `alice@example.com`, `ci-runner@example-project.iam.gserviceaccount.com` |
| `ecs.user.id` | `user:alice@example.com`, `ci-runner@example-project.iam.gserviceaccount.com` |
| `ecs.user.name` | `alice@example.com`, `ci-runner@example-project.iam.gserviceaccount.com` |
| `ecs.user_agent.original` | `google-cloud-sdk gcloud/502.0.0 command/gcloud.iam.servic...`, `Terraform/1.9.5 (+https://www.terraform.io) terraform-pro...` |

## Example queries

Count `google.iam.admin.v1.CreateServiceAccountKey` events by `protoPayload.requestMetadata.callerIp`.

```query
_type=gcp:audit protoPayload.methodName=google.iam.admin.v1.CreateServiceAccountKey | stats count() by protoPayload.requestMetadata.callerIp
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=gcp:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=gcp:audit ecs.user.name="ci-runner@example-project.iam.gserviceaccount.com" | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
