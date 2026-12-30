---
title: "How to verify log integrity during an investigation"
description: "Check an original log file, document each copy and explain what a successful integrity check can establish about a missing event."
order: 960
---

# How to verify log integrity during an investigation

Two analysts export the same hour of activity. One file contains 412 rows, the other 409. Has someone changed the logs? First establish what each person exported. An original file, a search result and a redacted case attachment are three different objects. They can legitimately have different contents.

Log integrity concerns whether a record changed after a known point. Completeness asks whether the expected records exist at all. You can have an intact file covering the wrong account or a complete set of rows with a field altered in transit.

## Establish which copy you have

For a disputed cloud event, identify the trail, account, region, storage location, object key and version where available. Record the delivery time separately from the event time. A file delivered after midnight can contain yesterday's activity.

Preserve the delivered file in its original form, including compression. Restrict who can replace or delete it and who can change retention. Keep any signed delivery record from the producer.

Calculate a checksum when you collect the file and verify it after each transfer. The first checksum gives you a baseline from collection onward. To check what the producer delivered last week, you need evidence from that delivery.

## Verify the delivery before inspecting the export

For an AWS CloudTrail trail with log file integrity validation enabled during the relevant period, check the digest files with the AWS CLI. An authorized operator can use the following example after substituting the trail ARN, region and UTC interval. Include the delivery period for the files in question.

```bash
aws cloudtrail validate-logs \
  --trail-arn arn:aws:cloudtrail:us-east-1:111122223333:trail/example \
  --region us-east-1 \
  --start-time 2026-06-10T00:00:00Z \
  --end-time 2026-06-11T00:00:00Z \
  --verbose
```

The CLI checks files referenced by digests at their original S3 locations. A downloaded copy or a CSV from the SIEM is outside that check. Enabling validation creates digest files for subsequent deliveries. You still have to run validation and check the output.

Find the specific object in the verbose results. Record the files checked, any unverified intervals and the command outcome. If a digest is missing, check the trail configuration history, location, permissions and retention before concluding that anyone altered a record.

Even a clean result leaves a separate question. Did the trail cover the operation? A trail can validate successfully while omitting [object reads](aws-siem-cloudtrail.md) that were never selected for logging.

## Explain the three extra rows

Suppose the verified originals contain 409 distinct event IDs for the hour. The longer export contains those same 409 IDs, with three appearing twice. Compare the repeated events field by field and inspect their input file references.

If both copies point to the same file and record position, check for a collector replay. If they point to different files, inspect each original to see whether the producer delivered the event twice. Preserve both copies until the distinction is clear.

In Trailgrep, use the account and the provider's `eventID` for this [comparison](siem-migration-reconciliation.md). Keep `_file` and `_id` as additional clues. Trailgrep derives its [internal ID](../ingestion/replay.md) from the object key and record position. An overwrite at the same position can retain that ID even when the contents change.

## Keep a record of each handoff

Give the original and each working copy separate identifiers. Log who obtained or transferred each one, when, where it went, how it was verified and which transformations produced it. Save the export query, time bounds, access scope and redaction settings with the derived file.

A reviewer should be able to start with a row in the [audit evidence](siem-audit-evidence.md), find its source record and explain every omitted field without needing write access to the original.
