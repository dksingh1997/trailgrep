---
title: "How to investigate S3 downloads with AWS CloudTrail"
description: "Check CloudTrail coverage for S3 reads, count objects and bytes, and trace the access key that read a database backup."
order: 110
---

# How to investigate S3 downloads with AWS CloudTrail

To find who read a file from S3, search your SIEM for CloudTrail `GetObject` data events with the bucket name and object key. The event identifies the AWS principal and may report how many bytes S3 sent. For a bulk download, count requests, distinct keys and reported bytes separately. Retries and range reads can produce several requests for one key.

## Was CloudTrail recording reads?

Check the trail's data event selectors for the bucket, prefix and read operations during the incident. Management events such as `CreateAccessKey` can arrive even when the trail collects no S3 object reads. CloudTrail Event history lists management events. For `GetObject`, check the trail files or an event data store configured to record those data events.

If coverage is unclear, retrieve a harmless test object with an approved identity. Save the UTC time, bucket, key and S3 request ID. Find the corresponding `requestID` in the delivered CloudTrail file, then search your SIEM for its `eventID`. If the file contains the event but search misses it, check the [CloudTrail connection](../ingestion/sources/aws-cloudtrail.md), delivery prefix and search interval. A test today can verify current coverage. It cannot establish what the trail captured yesterday.

## Measure the download

In Trailgrep's [fictional demo](../getting-started/demo-data.md), select the last 14 days. This search covers one backup bucket and leaves out requests with a recorded error.

```query
_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-corp-db-backups not errorCode:*
| stats count() as calls, dc(requestParameters.key) as keys, count(additionalEventData.bytesTransferredOut) as with_bytes, sum(additionalEventData.bytesTransferredOut) as bytes by userIdentity.arn, sourceIPAddress
```

With the default demo seed, `svc-backup` made 48 calls from `203.0.113.66`. The records cover 48 distinct keys and all 48 report bytes, totaling 16,950,418,135. Open the events and look at the key names. They run from `full-backup.sql.gz.part-000` through `part-047` under the same prefix. Those are parts of one backup.

Before reporting a transfer volume, check three things.

- **Duplicate records.** Count each `eventID` once. A second delivery of a log entry inflates the total.
- **Missing byte counts.** Compare `with_bytes` with `calls` in each row. Where they differ, label the sum as the bytes reported for that subset of requests.
- **Repeated reads.** Separate requests can fetch overlapping ranges of one object. Even with every byte count present, a transfer total can't tell you how much unique data the client retained.

## Did the backup job make those requests?

Open one read and copy `userIdentity.accessKeyId`. Look for the event that issued that key to the service user.

```query
_type=aws:cloudtrail eventName=CreateAccessKey requestParameters.userName=svc-backup
| table _time, userIdentity.arn, sourceIPAddress, responseElements.accessKey.accessKeyId
```

Match the returned key ID to the one on the read. CloudTrail can omit the signing key ID. If it's missing, the principal alone cannot distinguish two active keys for the same user.

In the demo, the issuing session's ARN contains `AWSReservedSSO_AdministratorAccess`. It created the key shortly before the download. That gives you a second identity to investigate. Compare the key creation time with the rotation record and the reads with the backup job's execution log. If the job never used that key, follow the [session and approval trail](privileged-access-audit.md) for the administrator who issued it.
