---
title: Google Cloud Storage
description: Read and write Google Cloud Storage buckets with an HMAC key through the S3-compatible XML API, and check what is not built, such as service-account JSON keys.
order: 30
---

# Google Cloud Storage

Connect a Google Cloud Storage bucket as a log source, or use a `gs://` URL to read and
store objects in one from Trailgrep's own tools. Either way Trailgrep talks to the bucket
through Google's S3-compatible XML API and signs requests with an HMAC key.

> **Note** Status on 24 December 2026. This connection is built to the documented
> protocol and tested against recorded or constructed bytes, not against the live
> service. It reuses the S3 client, whose request signing is checked against the examples
> AWS publishes. No request was sent to Google Cloud Storage, and the `gcloud` commands
> on this page were not run.

> **Warning** Signing in with a service-account JSON key file is not built. Neither are
> workload identity, the metadata server and OAuth tokens. An HMAC key is the only way
> to authenticate.

## Shortest example

Create an HMAC key for a service account that can read the bucket. Then set its two
parts:

```bash
export TRAILGREP_GCS_HMAC_ACCESS_ID="<access ID of the HMAC key>"
export TRAILGREP_GCS_HMAC_SECRET="<secret of the HMAC key>"
```

```python
from trailgrep.objstore import open_store

store = open_store("gs://example-logs/audit")
for item in store.list("2026/12/"):
    print(item.key, item.size)
```

If the two variables are missing, opening the store fails at once with a message that
names them.

## Connect a bucket as a log source

To collect logs from a bucket, create a [connection](../connections.md) with
`"method": "s3"` (files in a bucket) and a storage account of the type `gcs`. Trailgrep
lists the prefix once a minute and reads each new object. Objects that were there
before the connection are read by a [backfill](../backfill.md).

The fields of the storage account:

| Field | Required | Meaning |
|---|---|---|
| `type` | Yes | `gcs`. It must be named, because the other fields look like an S3 access key |
| `bucket` | Yes | The bucket's name, without `gs://` and without a folder. The folder is the `prefix` of the connection |
| `access_key_id` | Yes | The access ID of the HMAC key. It starts with `GOOG` |
| `secret_access_key` | Yes | The secret of the HMAC key. It is stored encrypted and never returned |
| `endpoint` | No | Leave it out. Set it only for a private endpoint that speaks the same XML API |

A field of another kind of storage (`role_arn`, `region`, `queue_url`, `sas_token`) is
refused with a message that names it. So is `service_account_json`: a service-account
JSON key file is not built.

### Create a read-only key

`POST /v1/storage-accounts/link` with `"type": "gcs"`, the bucket and the project
returns the commands below with your names filled in, the same as Terraform, and the
request that tests the key. Run them in the project that owns the bucket:

```bash
gcloud iam service-accounts create trailgrep-reader --project=example-project \
  --display-name='Trailgrep log reader'
gcloud storage buckets add-iam-policy-binding gs://example-org-audit-logs \
  --member=serviceAccount:trailgrep-reader@example-project.iam.gserviceaccount.com \
  --role=roles/storage.objectViewer
gcloud storage hmac create trailgrep-reader@example-project.iam.gserviceaccount.com \
  --project=example-project
```

The first command creates a service account. The second lets it list and read this
one bucket and nothing else. The third prints an HMAC key once: its `accessId` is
`access_key_id` and its `secret` is `secret_access_key`.

To withdraw the access, deactivate the key and delete it:

```bash
gcloud storage hmac update ACCESS_ID --deactivate
gcloud storage hmac delete ACCESS_ID
```

These commands were written from Google's documentation. They were not run.

### Test, then create

Send the draft to `POST /v1/connections/test`:

```json
{
  "source_type": "gcp:audit",
  "method": "s3",
  "name": "Google Cloud audit logs",
  "storage_account": {
    "type": "gcs",
    "bucket": "example-org-audit-logs",
    "access_key_id": "GOOG1EXAMPLEACCESSID",
    "secret_access_key": "example-hmac-secret"
  },
  "prefix": "cloudaudit.googleapis.com/"
}
```

The answer, from a run against a simulated Cloud Storage that holds one file:

```json
{
  "ok": true,
  "source_type": "gcp:audit",
  "method": "s3",
  "checks": [
    {"id": "assume_role", "name": "Check the HMAC key", "status": "pass", "cause": null,
     "detail": "Trailgrep signs requests to Google Cloud Storage with the HMAC key. Google checks the key when the bucket is listed.", "fix": null},
    {"id": "list_prefix", "name": "List the prefix", "status": "pass", "cause": null,
     "detail": "Found 1 object under gs://example-org-audit-logs/cloudaudit.googleapis.com/.", "fix": null},
    {"id": "read_object", "name": "Read one object", "status": "pass", "cause": null,
     "detail": "Read the start of cloudaudit.googleapis.com/activity/2026/12/20/11:00:00_11:59:59_S0.json.", "fix": null},
    {"id": "read_queue", "name": "Read the notification queue", "status": "skipped", "cause": null,
     "detail": "Trailgrep does not read Pub/Sub notifications for a Cloud Storage bucket. It lists the prefix once a minute.", "fix": null}
  ]
}
```

The same draft goes to `POST /v1/connections/discover`, `POST /v1/connections/preview`
and `POST /v1/connections/estimate`, and then to `POST /v1/connections` to save it. The
saved connection, shortened, from the same run. The secret comes back as a marker
only:

```json
{
  "id": "con_01maky2wt8a39hdes4t2rmf7pb",
  "name": "Google Cloud audit logs",
  "source_type": "gcp:audit",
  "method": "s3",
  "status": "waiting",
  "index": "gcp-audit",
  "storage_account": {
    "type": "gcs",
    "bucket": "example-org-audit-logs",
    "access_key_id": "GOOG1EXAMPLEACCESSID",
    "secret_access_key": {"redacted": "********", "has_secret": true, "source": "inline"},
    "name": "example-org-audit-logs"
  },
  "credential": {"kind": "hmac_key", "expires_at": null, "last_rotated_at": null}
}
```

`POST /v1/connections/{id}/rotate` with a new `access_key_id` and `secret_access_key`
replaces the key after the same checks pass.

### When a check fails

A failed check names its `cause` and says what to change. The service account without
the role on the bucket:

```json
{
  "id": "list_prefix",
  "name": "List the prefix",
  "status": "fail",
  "cause": "no_permission",
  "detail": "The service account of the HMAC key may not list gs://example-org-audit-logs/cloudaudit.googleapis.com/.",
  "fix": "Grant it the role Storage Object Viewer on the bucket, which allows listing and reading and nothing that writes: gcloud storage buckets add-iam-policy-binding gs://example-org-audit-logs --member=serviceAccount:SERVICE_ACCOUNT_EMAIL --role=roles/storage.objectViewer"
}
```

| The check says | `cause` | What to do |
|---|---|---|
| "Google rejected the HMAC key: ..." | `bad_credentials` | Check the access ID and the secret for a missing character. `gcloud storage hmac list` shows whether the key is still active. A deleted key cannot be restored, so create a new one |
| "The service account of the HMAC key may not list ..." | `no_permission` | Grant the service account `roles/storage.objectViewer` on the bucket. The fix carries the command |
| "... can list ... but may not read the objects." | `no_permission` | The same role. It holds both `storage.objects.list` and `storage.objects.get` |
| "There is no Cloud Storage bucket named ..." | `not_found` | Check the spelling. The name is the part after `gs://` |
| "Google refused the request because of its time: ..." | `clock_skew` | Correct the clock of the Trailgrep server. Requests are signed with the time, and Google refuses one that is more than 15 minutes off |
| Passes, with "Trailgrep can list ..., and nothing is stored there yet." | `empty_prefix` | If logs should be there, the prefix is wrong. Discover shows what the bucket holds |
| "Trailgrep could not reach Google Cloud Storage: ..." | `unreachable` | Allow outbound HTTPS from the Trailgrep server to `storage.googleapis.com` |
| "Google Cloud Storage asked Trailgrep to slow down ..." | `rate_limited` | Check again in a minute |
| "Google Cloud Storage is failing right now ..." | `vendor_down` | Check again in a few minutes |
| "The bucket ... has Requester Pays turned on, which Trailgrep cannot read." | `other` | Turn Requester Pays off, or route the logs to a bucket without it |

Google can answer a clock that is off the same way as a wrong secret. When a key is
rejected, Trailgrep asks Google for the time with one request that carries no credential,
and reports `clock_skew` when the server's clock is more than 15 minutes off.

## Create the HMAC key

An HMAC key belongs to a service account and has the permissions of that account.

1. Create a service account for Trailgrep, or choose an existing one.
2. Grant it a role on the bucket. `roles/storage.objectViewer` is enough to list and
   read. To let Trailgrep write and delete objects too, grant `roles/storage.objectAdmin`.
3. Create the key. In the console, open Cloud Storage, then Settings, then the
   Interoperability tab, and create a key for the service account.
4. Copy the access ID and the secret. The secret is shown once.

You can create the key from the command line instead:

```bash
gcloud storage hmac create trailgrep-reader@example-project.iam.gserviceaccount.com
```

Store the secret the way you store other credentials. Anyone who has it can act as the
service account on Cloud Storage.

## Settings

| Setting | Where | Meaning |
|---|---|---|
| `TRAILGREP_GCS_HMAC_ACCESS_ID` | Environment | Access ID of the HMAC key. Required |
| `TRAILGREP_GCS_HMAC_SECRET` | Environment | Secret of the HMAC key. Required |
| `TRAILGREP_GCS_ENDPOINT` | Environment | Replaces `https://storage.googleapis.com` |
| `endpoint` | URL option | Same, for one store: `gs://bucket/prefix?endpoint=...` |

The key cannot be put in the URL. A URL with an option that looks like a secret is
refused.

## How requests are sent

- Requests go to `https://storage.googleapis.com/<bucket>/<key>`.
- They are signed with Signature Version 4, with `auto` as the region, which is what
  Google's interoperability mode expects.
- Listing uses the S3 `ListObjectsV2` request and follows its paging.
- Retries, streaming reads and resumed downloads work as described in
  [Cloud storage](index.md#behavior-shared-by-all-cloud-stores).

## Limits

- Not tested against live Google Cloud Storage. The storage account type `gcs`, its
  checks and its failure causes were tested against a fake of the service: not run
  against a real GCS or Azure account.
- Service-account JSON keys, workload identity, the metadata server and OAuth tokens are
  not supported. An HMAC key is the only credential. An organization policy that
  forbids HMAC keys for Cloud Storage therefore rules this connection out.
- New-object notifications through Pub/Sub are not read. New objects are found by
  listing the prefix once a minute, so the cost of a run grows with the number of
  objects under the prefix.
- Uploads use one request. Resumable and multipart uploads are not built, so keep
  objects that Trailgrep writes below 5 GB.
- Object versions, customer-supplied encryption keys and requester-pays buckets are not
  built.
- Features that exist only in Google's JSON API are out of reach, because only the XML
  API is used.
