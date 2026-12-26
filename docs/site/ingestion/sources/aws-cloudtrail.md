---
title: "AWS CloudTrail"
description: "Connect AWS CloudTrail to Trailgrep as source type aws:cloudtrail, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS CloudTrail

AWS CloudTrail management, data and service events (`aws:cloudtrail`).

Events of this source type are stored with `_type` set to `aws:cloudtrail`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `cloudtrail`: a JSON object with a `Records` array, as CloudTrail writes it.
- **Compression** `gzip`: files are gzip-compressed.
- **Envelope**: a file holds its events in an array under `Records`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Event time**: read from `eventTime`.
- **Default key pattern**: `(^|/)AWSLogs/(o-[a-z0-9]+/)?\d{12}/CloudTrail/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.json\.gz$`. Object keys that do not match are skipped.

## Set up

1. In the AWS console open **CloudTrail > Trails** and create a trail that covers all
   regions. Use an organization trail if the account belongs to AWS Organizations, so
   every member account lands in one bucket.
2. Choose an S3 bucket for delivery. Management events are enough to start; add S3 or
   Lambda data events later if you need them.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject` on
   that bucket, and `kms:Decrypt` on the key if the trail encrypts with KMS.
4. In Trailgrep add an S3 source of type `aws:cloudtrail` with the bucket and the prefix
   that contains `AWSLogs/`. Digest and Insights files are skipped by the key pattern.
5. CloudTrail writes a file about every five minutes. Run a search for a recent
   `eventName` to confirm that events arrive.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "eventVersion": "1.09",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDACKCEVSQ6C2EXAMPLE",
    "arn": "arn:aws:iam::111122223333:user/alice",
    "accountId": "111122223333",
    "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
    "userName": "alice"
  },
  "eventTime": "2026-12-20T10:00:01Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateAccessKey",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "198.51.100.24",
  "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15.0 exe/x86_64",
  "requestParameters": {
    "userName": "deploy-bot"
  },
  "responseElements": {
    "accessKey": {
      "accessKeyId": "AKIAI44QH8DHBEXAMPLE",
      "status": "Active",
      "userName": "deploy-bot",
      "createDate": "Dec 20, 2026 10:00:01 AM"
    }
  },
  "requestID": "0d6f2c1e-7a4b-4e1f-9c3d-5b8a2e1f0c11",
  "eventID": "5e1c9a70-3b2d-4f6a-8e9b-1c2d3e4f5a61",
  "readOnly": false,
  "eventType": "AwsApiCall",
  "managementEvent": true,
  "recipientAccountId": "111122223333",
  "eventCategory": "Management"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 5 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `us-east-1`, `eu-west-1`, `ap-southeast-2` |
| `ecs.error.code` | `AccessDenied` |
| `ecs.error.message` | `User: arn:aws:sts::111122223333:assumed-role/Developer/bo...`, `Failed authentication` |
| `ecs.event.action` | `CreateAccessKey`, `DeleteBucket`, `ConsoleLogin` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `iam.amazonaws.com`, `s3.amazonaws.com`, `signin.amazonaws.com` |
| `ecs.resource.name` | `deploy-bot`, `arn:aws:s3:::example-audit-archive`, `arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd...` |
| `ecs.resource.type` | `AWS::IAM::User`, `AWS::S3::Bucket`, `AWS::KMS::Key` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80`, `2001:db8:85a3::8a2e:370:7334` |
| `ecs.user.access_key.id` | `AKIAIOSFODNN7EXAMPLE`, `ASIAIOSFODNN7EXAMPLE`, `ASIAI44QH8DHBEXAMPLE` |
| `ecs.user.email` | `bob@example.com` |
| `ecs.user.id` | `arn:aws:iam::111122223333:user/alice`, `arn:aws:sts::111122223333:assumed-role/Developer/bob@exam...`, `arn:aws:iam::111122223333:root` |
| `ecs.user.name` | `alice`, `bob@example.com`, `root` |
| `ecs.user.target.name` | `deploy-bot` |
| `ecs.user_agent.original` | `aws-cli/2.15.30 Python/3.11.8 Linux/5.15.0 exe/x86_64`, `Boto3/1.34.69 Python/3.12.2 Darwin/23.4.0 Botocore/1.34.69`, `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...` |

## Example queries

Count `CreateAccessKey` events by `sourceIPAddress`.

```query
_type=aws:cloudtrail eventName=CreateAccessKey | stats count() by sourceIPAddress
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=aws:cloudtrail ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=aws:cloudtrail ecs.user.name=carol | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
