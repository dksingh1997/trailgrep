---
title: Cloud storage
description: Connect Trailgrep to Amazon S3, S3-compatible stores, Google Cloud Storage and Azure Blob Storage, and check what each connection can and cannot do.
order: 1
---

# Cloud storage

Trailgrep reads log files from object storage, and writes the events it collects itself
back to object storage. Each bucket, container or folder is named by one URL. This
section explains the URL for each kind of storage, how Trailgrep signs in, and the limits.

> **Note** Status on 24 December 2026. The S3, Google Cloud Storage and Azure
> connections are built to each service's documented protocol and tested against
> recorded or constructed bytes, not against the live service. The local folder store is
> tested against a real file system. Treat the first run against your own account as a
> test, and read [the limits](#limits) first.

## Shortest example

List the objects under a prefix of an S3 bucket. The keys come from the standard AWS
settings, such as `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, or from the role of
the machine that runs the code.

```python
from trailgrep.objstore import open_store

store = open_store("s3://example-logs/AWSLogs?region=us-east-1")
for item in store.list("111122223333/CloudTrail/"):
    print(item.key, item.size, item.last_modified)
```

Nothing is contacted when the store is opened. The first request is sent when you list,
read or write.

The Python examples in this section are run by the test suite up to their first network
request. What happens after that request is covered by tests against simulated
services, not by the examples themselves.

## Store URLs

| URL | Storage | Signs in with | Page |
|---|---|---|---|
| `file:///absolute/folder` | A folder on local disk | Nothing | This page |
| `s3://bucket/prefix` | Amazon S3 | AWS keys or a role | [Amazon S3](amazon-s3.md) |
| `s3://bucket/prefix?endpoint=...` | MinIO, Cloudflare R2, Wasabi and other stores that speak the S3 protocol | The store's access key | [S3-compatible storage](s3-compatible.md) |
| `gs://bucket/prefix` | Google Cloud Storage | An HMAC key | [Google Cloud Storage](google-cloud-storage.md) |
| `az://container/prefix` | Azure Blob Storage | The account key or a SAS token | [Azure Blob Storage](azure-blob-storage.md) |

The prefix is optional. Keys that a store returns, and keys that you pass to it, are
relative to the prefix.

Options follow a `?` in the URL, such as `?region=eu-west-1`. Only settings that are not
secret are accepted there. A URL that carries an option whose name looks like a secret
is refused with this message, because URLs end up in logs:

```text
credentials do not belong in a store URL, where they would be logged; use environment variables instead
```

An option that the store does not know is refused too, and the error lists the options
that are allowed.

## Storage accounts of a connection

A [connection](../connections.md) that reads log files does not use a store URL. It
names its storage as a storage account with a `type`, and keeps the credential
encrypted in Trailgrep:

| `type` | Storage | Signs in with | Page |
|---|---|---|---|
| `s3` | Amazon S3 and S3-compatible stores | A role with an external ID, or an access key | [Amazon S3](amazon-s3.md) |
| `gcs` | Google Cloud Storage | An HMAC key | [Google Cloud Storage](google-cloud-storage.md) |
| `azure` | Azure Blob Storage | A SAS token or the account key | [Azure Blob Storage](azure-blob-storage.md) |
| `local` | A folder on the Trailgrep server | Nothing | [Connections and the guided setup](../connections.md) |

`POST /v1/storage-accounts/link` with the `type` returns the commands that create a
read-only credential on your side: an AWS role, a Google HMAC key or an Azure SAS
token. `POST /v1/connections/test` then checks the access step by step. The pages for
Google Cloud Storage and Azure Blob Storage show both.

## What a store can do

Every store offers the same five operations. The rest of Trailgrep uses only these.

| Operation | What it does |
|---|---|
| `list(prefix)` | Yields each object under a prefix with its key, size, ETag and last-modified time. Follows the service's paging until the end |
| `open(key)` | Returns a binary stream over the object. Raises `FileNotFoundError` when it does not exist |
| `put(key, data)` | Stores bytes or a binary stream, replacing any object with that key |
| `exists(key)` | Returns whether the object exists |
| `delete(key)` | Removes the object. Removing a missing object is not an error |

The stores that ship with Trailgrep, for a local folder, S3, Google Cloud Storage and
Azure Blob Storage, can also hold a read to a listing:

| Operation | What it does |
|---|---|
| `open(key, etag)` | With the ETag a listing gave for the object: returns a stream over that object, or fails when another one is under the key by now. For a local folder the ETag is the size and the modification time of the file |
| `open_from(key, offset, etag)` | Returns a stream over the object from a byte offset to its end. With an ETag it is held to the listing in the same way. A backfill reads the pieces of a large file with it |

Ingest reads every object this way, so an object that was replaced or written to
after it was listed is left out and read at the next listing as what it is then. A
store from a plugin that has neither is read as it is, and the listing is asked again
after the read. [Replay and exactly-once](../replay.md) has what that means for
duplicates.

## How Trailgrep hears about new objects

- **Listing.** Works with every store. Trailgrep lists the prefix, compares each ETag with
  what it already ingested, and reads what is new. The cost grows with the number of
  objects under the prefix.
- **Notifications.** Built for Amazon S3 only. The bucket sends a message to an SQS queue
  for each new object, and Trailgrep reads the queue. See
  [Amazon S3](amazon-s3.md#hear-about-new-objects-through-sqs).

Google Cloud Storage and Azure Blob Storage notifications (Pub/Sub, Event Grid) are not
read. For those stores, new objects are found by listing.

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | `s3://` | Keys for Amazon S3 or an S3-compatible store |
| `AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_PROFILE` | `s3://` | Standard AWS settings |
| `TRAILGREP_S3_REGION` | `s3://` | Region of the bucket |
| `TRAILGREP_S3_ENDPOINT` | `s3://` | Base URL of an S3-compatible store |
| `TRAILGREP_S3_ADDRESSING_STYLE` | `s3://` | `auto`, `virtual` or `path` |
| `TRAILGREP_S3_ROLE_ARN`, `TRAILGREP_S3_EXTERNAL_ID` | `s3://` | A role to assume before reading, and its external ID |
| `TRAILGREP_GCS_HMAC_ACCESS_ID`, `TRAILGREP_GCS_HMAC_SECRET` | `gs://` | The HMAC key |
| `TRAILGREP_GCS_ENDPOINT` | `gs://` | Replaces `https://storage.googleapis.com` |
| `TRAILGREP_AZURE_STORAGE_ACCOUNT` | `az://` | The storage account name |
| `TRAILGREP_AZURE_STORAGE_KEY`, `TRAILGREP_AZURE_SAS_TOKEN` | `az://` | The account key, or a SAS token. The key wins when both are set |
| `TRAILGREP_AZURE_ENDPOINT` | `az://` | Replaces `https://<account>.blob.core.windows.net` |

An option in the URL wins over its environment variable.

## Behavior shared by all cloud stores

- **Standard library only.** No vendor SDK is installed or imported. Requests are signed
  and sent with Python's own modules.
- **Retries.** A request that times out, or that the service answers with a throttling or
  server error, is sent again up to five times in total. The wait doubles each time and
  includes a random part. On S3 stores, a `Retry-After` header is honored.
- **Streaming.** Objects are read as streams and are not loaded into memory. If a
  download stops early, the read resumes from the byte it reached, and only if the
  object did not change in between.
- **Secrets stay out of sight.** Keys and tokens are not written to logs or error
  messages, and the objects that hold them do not print them.
- **XML answers are parsed defensively.** Documents with a DTD or entity declarations are
  refused.

## Limits

| Limit | Applies to |
|---|---|
| Not tested against the live service | S3, S3-compatible stores, Google Cloud Storage, Azure |
| One request per upload. No multipart or block upload, so an object is at most 5 GB on S3 and 5000 MiB on Azure | S3, Google Cloud Storage, Azure |
| No object versions, snapshots, leases or server-side encryption headers | S3, Google Cloud Storage, Azure |
| New-object notifications are read from SQS only | Google Cloud Storage and Azure rely on listing |
| Service-account JSON keys, workload identity and the metadata server are not supported | Google Cloud Storage |
| Microsoft Entra ID and managed identities are not supported | Azure |
| `credential_process`, IAM Identity Center (SSO) profiles and `credential_source` are not supported. The instance metadata service is used in version 2 only | S3 |

For the limits of the whole product, see [Limits and status](../../overview/limits.md).
