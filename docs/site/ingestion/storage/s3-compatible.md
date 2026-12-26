---
title: S3-compatible storage
description: Point the S3 connection at MinIO, Cloudflare R2, Wasabi or another store that speaks the S3 protocol by setting an endpoint, a region and an addressing style.
order: 20
---

# S3-compatible storage

Many object stores speak the same protocol as Amazon S3. Trailgrep reads and writes them
with its S3 connection. You give it the store's base URL, called the endpoint, and the
store's own access key.

> **Note** Status on 24 December 2026. The S3 client is built to the documented S3
> protocol and tested against recorded or constructed bytes, not against the live
> service. It was not run against MinIO, Cloudflare R2, Wasabi or any other product.
> The settings in the table below come from each vendor's documentation and were not
> tried.

## Shortest example

Set the store's access key in the standard AWS variables:

```bash
export AWS_ACCESS_KEY_ID="<access key of the store>"
export AWS_SECRET_ACCESS_KEY="<secret key of the store>"
```

Then name the endpoint in the store URL:

```python
from trailgrep.objstore import open_store

store = open_store(
    "s3://example-logs/firewall"
    "?endpoint=https://minio.example.com:9000"
    "&region=us-east-1"
)
for item in store.list("2026/12/"):
    print(item.key, item.size)
```

You can set the endpoint once for every `s3://` URL instead:

```bash
export TRAILGREP_S3_ENDPOINT="https://minio.example.com:9000"
export TRAILGREP_S3_REGION="us-east-1"
```

## Settings

| URL option | Environment variable | Meaning |
|---|---|---|
| `endpoint` | `TRAILGREP_S3_ENDPOINT` | Base URL of the store: scheme, host and optional port. No bucket and no path |
| `region` | `TRAILGREP_S3_REGION` | The region name that goes into the request signature. It must be the one the store expects |
| `addressing_style` | `TRAILGREP_S3_ADDRESSING_STYLE` | `path` sends `https://host/bucket/key`. `virtual` sends `https://bucket.host/key`. `auto`, the default, uses `path` whenever an endpoint is set |

The keys come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, or from a profile in
the shared AWS files. See [how Trailgrep signs in](amazon-s3.md#how-trailgrep-signs-in).

> **Warning** `TRAILGREP_S3_ENDPOINT` applies to every `s3://` store in the process. If you
> read Amazon S3 and another store from the same process, leave the variable unset and
> put `endpoint` in the URL of the other store.

An `http://` endpoint is accepted, for a store on a private network. Your secret key is
never sent, but object data then travels without encryption.

## Common stores

| Store | Endpoint | Region | Addressing style |
|---|---|---|---|
| MinIO | The URL of your server, such as `https://minio.example.com:9000` | `us-east-1`, unless the server is configured with another name | `path` |
| Cloudflare R2 | `https://<account id>.r2.cloudflarestorage.com` | `auto` | `path` |
| Wasabi | `https://s3.<region>.wasabisys.com` | The region in the endpoint | `path` |
| Google Cloud Storage | Use the `gs://` URL instead. See [Google Cloud Storage](google-cloud-storage.md) | | |

## What the store must support

Trailgrep sends only these requests. A store that implements them should work.

- Signature Version 4 in the `Authorization` header, with the `x-amz-content-sha256`
  header.
- `ListObjectsV2`, with `prefix`, `continuation-token` and `encoding-type=url`.
- `GetObject`, with a `Range` header, and with `If-Match` when a download resumes.
- `HeadObject`.
- `PutObject` in one request.
- `DeleteObject`.

Keys in a listing are URL-decoded only when the store's answer says they were encoded.
A store that ignores `encoding-type=url` therefore still lists correctly.

## Differences from Amazon S3

- **No region correction.** With Amazon S3, Trailgrep learns a bucket's real region from the
  error answer and repeats the request. With an endpoint set, it does not. A wrong
  region fails with the store's signature error.
- **No new-object notifications.** Trailgrep reads S3 notifications from Amazon SQS only.
  Stores that publish their own bucket events are not listened to. New objects are found
  by listing.
- **No role to assume.** Roles are an AWS feature. Leave `role_arn` unset. With it,
  Trailgrep calls AWS STS with the store's keys, and that fails.

## Limits

- Not tested against any live S3-compatible store.
- Uploads use one `PutObject` request. Multipart upload is not built, so the largest
  object is whatever the store accepts in one request, 5 GB on Amazon S3.
- Object versions and server-side encryption request headers are not built.
- Stores that support only Signature Version 2, or only `ListObjects` version 1, do not
  work.
