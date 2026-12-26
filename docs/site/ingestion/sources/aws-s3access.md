---
title: "AWS S3 server access logs"
description: "Connect AWS S3 server access logs to Trailgrep as source type aws:s3access, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS S3 server access logs

Amazon S3 server access logs (`aws:s3access`).

Events of this source type are stored with `_type` set to `aws:s3access`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `text`: plain text, one event per line.
- **Compression** `none`: files are read as they are.
- **Parsing**: the text line of each event is split into named fields. Text that cannot be split stays whole in `message`.
- **Event time**: read from `timestamp`.
- **Default key pattern**: `\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-[0-9A-F]{16}$`. Object keys that do not match are skipped.

## Set up

1. In the S3 console open the bucket you want to watch, choose **Properties > Server
   access logging > Edit** and turn it on.
2. Choose a different bucket as the destination and a prefix such as `s3-access/`.
   Logging a bucket into itself makes every delivered log file produce more log
   records.
3. The destination bucket needs a bucket policy that lets the service principal
   `logging.s3.amazonaws.com` call `s3:PutObject` under that prefix. The console adds
   it for you.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the destination bucket.
5. In Trailgrep add an S3 source of type `aws:s3access` with the destination bucket and
   the prefix. The files are plain text and are not compressed.
6. Delivery is best effort and usually takes a few hours, so recent requests appear
   late and a few records may never arrive.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One line as it appears in the log:

```text
79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be amzn-s3-demo-bucket1 [06/Feb/2019:00:00:38 +0000] 192.0.2.3 79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be 3E57427F3EXAMPLE REST.GET.VERSIONING - "GET /amzn-s3-demo-bucket1?versioning HTTP/1.1" 200 - 113 - 7 - "-" "S3Console/0.4" - s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234= SigV4 ECDHE-RSA-AES128-GCM-SHA256 AuthHeader amzn-s3-demo-bucket1.s3.us-west-1.amazonaws.com TLSV1.2 arn:aws:s3:us-west-1:111122223333:accesspoint/example-AP Yes us-east-1
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "bucket_owner": "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be",
  "bucket": "amzn-s3-demo-bucket1",
  "time": "06/Feb/2019:00:00:38 +0000",
  "remote_ip": "192.0.2.3",
  "requester": "79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be",
  "request_id": "3E57427F3EXAMPLE",
  "operation": "REST.GET.VERSIONING",
  "request_uri": "GET /amzn-s3-demo-bucket1?versioning HTTP/1.1",
  "http_status": 200,
  "bytes_sent": 113,
  "total_time": 7,
  "user_agent": "S3Console/0.4",
  "host_id": "s9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234=",
  "signature_version": "SigV4",
  "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256",
  "authentication_type": "AuthHeader",
  "host_header": "amzn-s3-demo-bucket1.s3.us-west-1.amazonaws.com",
  "tls_version": "TLSV1.2",
  "access_point_arn": "arn:aws:s3:us-west-1:111122223333:accesspoint/example-AP",
  "acl_required": "Yes",
  "source_region": "us-east-1",
  "timestamp": "2019-02-06T00:00:38Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `us-west-1` |
| `ecs.error.code` | `NoSuchBucketPolicy` |
| `ecs.event.action` | `REST.GET.VERSIONING`, `REST.GET.BUCKETPOLICY`, `REST.PUT.OBJECT` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `s3.amazonaws.com` |
| `ecs.http.request.method` | `GET`, `PUT` |
| `ecs.http.response.status_code` | `200`, `404` |
| `ecs.resource.name` | `amzn-s3-demo-bucket1`, `amzn-s3-demo-bucket1/s3-dg.pdf` |
| `ecs.resource.type` | `AWS::S3::Bucket`, `AWS::S3::Object` |
| `ecs.source.ip` | `192.0.2.3` |
| `ecs.url.domain` | `amzn-s3-demo-bucket1.s3.us-west-1.amazonaws.com` |
| `ecs.url.path` | `/amzn-s3-demo-bucket1`, `/amzn-s3-demo-bucket1/s3-dg.pdf` |
| `ecs.user.id` | `79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd...`, `arn:aws:sts::111122223333:assumed-role/roleName/test-role` |
| `ecs.user.name` | `79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd...`, `test-role` |
| `ecs.user_agent.original` | `S3Console/0.4` |

## Example queries

Count `REST.GET.VERSIONING` events by `remote_ip`.

```query
_type=aws:s3access operation=REST.GET.VERSIONING | stats count() by remote_ip
```

Count failed events by `ecs.source.ip`, most frequent first.

```query
_type=aws:s3access ecs.event.outcome=failure | stats count() by ecs.source.ip | sort -count
```

See what one user did, counted by action.

```query
_type=aws:s3access ecs.user.name=test-role | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
