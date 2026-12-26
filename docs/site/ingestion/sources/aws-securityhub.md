---
title: "AWS Security Hub findings"
description: "Connect AWS Security Hub findings to Trailgrep as source type aws:securityhub, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# AWS Security Hub findings

AWS Security Hub findings (`aws:securityhub`).

Events of this source type are stored with `_type` set to `aws:securityhub`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `json_concat`: JSON objects one after another, on one line or spread over many.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `time`, `UpdatedAt` and `CreatedAt` that holds a time.
- **Default key pattern**: none, because these files have no fixed layout. Point the source at a prefix that holds only these logs, or set a key pattern on the source.

## Set up

1. Turn on Security Hub in every account and Region you use, and choose an aggregation
   Region so that findings from all Regions are copied to one place.
2. Create an Amazon Data Firehose stream with **Direct PUT** as its source and your S3
   bucket as its destination, with a prefix such as `securityhub/`. Turn on **New line
   delimiter** so that each event is on its own line.
3. In EventBridge, in the aggregation Region, create a rule with the event pattern
   `{"source": ["aws.securityhub"], "detail-type": ["Security Hub Findings - Imported"]}`
   and the Firehose stream as its target.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:securityhub` with the bucket and the prefix.
6. Security Hub sends a finding again whenever it is updated, so one finding `Id`
   appears many times. Use `dedup detail.findings.Id` to keep the newest of each.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "version": "0",
  "id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
  "detail-type": "Security Hub Findings - Imported",
  "source": "aws.securityhub",
  "account": "111122223333",
  "time": "2019-04-11T21:52:17Z",
  "region": "us-west-2",
  "resources": [
    "arn:aws:securityhub:us-west-2::product/aws/securityhub/arn:aws:securityhub:us-west-2:111122223333:subscription/aws-foundational-security-best-practices/v/1.0.0/S3.8/finding/1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e"
  ],
  "detail": {
    "findings": [
      {
        "SchemaVersion": "2018-10-08",
        "Id": "arn:aws:securityhub:us-west-2:111122223333:subscription/aws-foundational-security-best-practices/v/1.0.0/S3.8/finding/1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e",
        "ProductArn": "arn:aws:securityhub:us-west-2::product/aws/securityhub",
        "ProductName": "Security Hub",
        "CompanyName": "AWS",
        "Region": "us-west-2",
        "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/S3.8",
        "AwsAccountId": "111122223333",
        "Types": [
          "Software and Configuration Checks/Industry and Regulatory Standards/AWS-Foundational-Security-Best-Practices"
        ],
        "FirstObservedAt": "2019-04-10T08:12:44.000Z",
        "LastObservedAt": "2019-04-11T21:52:12.000Z",
        "CreatedAt": "2019-04-10T08:12:44.000Z",
        "UpdatedAt": "2019-04-11T21:52:12.000Z",
        "Severity": {
          "Label": "HIGH",
          "Normalized": 70
        },
        "Title": "S3.8 S3 general purpose buckets should block public access",
        "Description": "This control checks whether an Amazon S3 general purpose bucket blocks public access at the bucket level.",
        "Resources": [
          {
            "Type": "AwsS3Bucket",
            "Id": "arn:aws:s3:::example-public-assets",
            "Partition": "aws",
            "Region": "us-west-2"
          }
        ],
        "Compliance": {
          "Status": "FAILED",
          "SecurityControlId": "S3.8"
        },
        "WorkflowState": "NEW",
        "Workflow": {
          "Status": "NEW"
        },
        "RecordState": "ACTIVE"
      }
    ]
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `us-west-2` |
| `ecs.error.code` | `FAILED` |
| `ecs.event.action` | `S3.8 S3 general purpose buckets should block public access`, `203.0.113.80 is performing SSH brute force attacks agains...` |
| `ecs.event.outcome` | `failure`, `unknown` |
| `ecs.event.provider` | `Security Hub`, `GuardDuty` |
| `ecs.resource.name` | `arn:aws:s3:::example-public-assets`, `arn:aws:ec2:us-west-2:111122223333:instance/i-007d374c891...` |
| `ecs.resource.type` | `AwsS3Bucket`, `AwsEc2Instance` |

## Example queries

Count failed events by `ecs.resource.name`, most frequent first.

```query
_type=aws:securityhub ecs.event.outcome=failure | stats count() by ecs.resource.name | sort -count
```

See what happened to one resource, counted by action.

```query
_type=aws:securityhub ecs.resource.name=arn:aws:s3:::example-public-assets | stats count() by ecs.event.action
```

Count events by action.

```query
_type=aws:securityhub | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
