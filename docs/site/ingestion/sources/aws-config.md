---
title: "AWS Config"
description: "Connect AWS Config to Trailgrep as source type aws:config, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS Config

AWS Config configuration items (`aws:config`).

Events of this source type are stored with `_type` set to `aws:config`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `json_concat`: JSON objects one after another, on one line or spread over many.
- **Compression** `gzip`: files are gzip-compressed.
- **Envelope**: a file holds its events in an array under `configurationItems`. Every element of the array becomes one event, and the fields next to the array are copied onto it.
- **Event time**: the first of `configurationItemCaptureTime`, `configurationItem.configurationItemCaptureTime` and `time` that holds a time.
- **Default key pattern**: `(^|/)AWSLogs/(o-[a-z0-9]+/)?\d{12}/Config/[^/]+/\d{4}/\d{1,2}/\d{1,2}/Config(History|Snapshot)/[^/]+\.json\.gz$`. Object keys that do not match are skipped.

## Set up

1. In the AWS Config console choose **Settings > Edit**, turn recording on for the
   resource types you want and set the delivery method to an S3 bucket. In AWS
   Organizations, point every account's delivery channel at one central bucket.
2. AWS Config needs a bucket policy that lets the service principal
   `config.amazonaws.com` call `s3:GetBucketAcl`, `s3:ListBucket` and `s3:PutObject`
   under `AWSLogs/<account>/Config/`. The console offers to add it.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `aws:config` with the bucket and the prefix that
   contains `AWSLogs/`. The key pattern takes configuration history and snapshot
   files and skips the `ConfigWritabilityCheckFile`.
5. History files arrive every six hours for resources that changed. Each item says
   what a resource looked like, not who changed it; join on `relatedEvents` or the
   resource ARN with `aws:cloudtrail` to find the caller.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "relatedEvents": [],
  "relationships": [
    {
      "resourceId": "i-344c463d",
      "resourceType": "AWS::EC2::Instance",
      "name": "Attached to Instance"
    }
  ],
  "configuration": {
    "volumeId": "vol-ce676ccc",
    "size": 1,
    "snapshotId": "",
    "availabilityZone": "us-west-2b",
    "state": "in-use",
    "createTime": "2014-02-27T21:43:53.0885+0000",
    "attachments": [
      {
        "volumeId": "vol-ce676ccc",
        "instanceId": "i-344c463d",
        "device": "/dev/sdf",
        "state": "attached",
        "attachTime": "2014-03-07T23:46:28.0000+0000",
        "deleteOnTermination": false
      }
    ],
    "tags": [],
    "volumeType": "standard"
  },
  "supplementaryConfiguration": {},
  "tags": {},
  "configurationItemVersion": "1.0",
  "configurationItemCaptureTime": "2014-03-07T23:47:08.918Z",
  "configurationStateId": 1394236028918,
  "awsAccountId": "111122223333",
  "configurationItemStatus": "OK",
  "resourceType": "AWS::EC2::Volume",
  "resourceId": "vol-ce676ccc",
  "ARN": "arn:aws:ec2:us-west-2:111122223333:volume/vol-ce676ccc",
  "awsRegion": "us-west-2",
  "availabilityZone": "us-west-2b",
  "resourceCreationTime": "2014-02-27T21:43:53.885Z"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `us-west-2`, `us-east-2` |
| `ecs.event.action` | `UPDATE`, `CREATE`, `DELETE` |
| `ecs.event.provider` | `config.amazonaws.com` |
| `ecs.resource.name` | `arn:aws:ec2:us-west-2:111122223333:volume/vol-ce676ccc`, `arn:aws:ec2:us-east-2:111122223333:security-group/sg-0a1b...`, `arn:aws:ec2:us-east-2:111122223333:instance/i-007d374c891...` |
| `ecs.resource.type` | `AWS::EC2::Volume`, `AWS::EC2::SecurityGroup`, `AWS::EC2::Instance` |

## Example queries

See what happened to one resource, counted by action.

```query
_type=aws:config ecs.resource.name="arn:aws:ec2:us-west-2:111122223333:volume/vol-ce676ccc" | stats count() by ecs.event.action
```

Count events by action.

```query
_type=aws:config | stats count() by ecs.event.action | sort -count | limit 20
```

Count events by `configuration.size`.

```query
_type=aws:config | stats count() by configuration.size | sort -count
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
