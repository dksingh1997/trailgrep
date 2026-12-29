# Can your AWS SIEM account for an S3 download?

A backup identity made 48 read requests against one bucket. How many bytes left the service? How many different objects did it touch? Was the reader authorized? Each is a separate question, and a count of 48 alone answers none of them.

## Prove that reads are in scope

Choose a non-sensitive test object in a test bucket. Confirm your logging configuration covers the object-level read you intend to observe. A working trail with administrative changes can still leave this investigation empty.

Retrieve the object once using the approved test account. Save the time, bucket, key and request ID. Locate the matching record in the exported files before testing the SIEM. If that record is absent, a different dashboard cannot fix the collection gap.

## Count calls, objects and bytes separately

A request can read a range, repeat a previous read or fail. Group by principal and source address first, then inspect object keys and response details. Before summing a field, find out how many records actually supply it. A missing byte count is unknown.

Compare the timing with the backup schedule. Check whether the address belongs to the expected network and whether the same identity made recent configuration changes. Keep the evidence supporting an ordinary restore alongside the evidence supporting escalation.

## Reproduce the read pattern in Trailgrep

Load the [fictional demo](../../site/getting-started/demo-data.md) and select the last 14 days. This example needs no AWS account.

```query
_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-corp-db-backups | stats count() as objects, sum(additionalEventData.bytesTransferredOut) as bytes by userIdentity.arn, sourceIPAddress
```

The small demo run returned 48 matching calls and 16,950,418,135 reported bytes for the backup identity at `203.0.113.66`. The alias `objects` labels the count of matching events. To establish distinct objects, inspect the keys and count unique bucket and key pairs. See the [Trailgrep CloudTrail guide](../../site/ingestion/sources/aws-cloudtrail.md) before trying this on your own export.
