---
title: "CloudTrail log tampering or a delivery failure?"
description: "Check who changed an AWS trail, identify which events remained covered and distinguish missing delivery from changes to stored log files."
order: 870
---

# CloudTrail log tampering or a delivery failure?

The security team receives a `StopLogging` alert, yet new CloudTrail events keep arriving. Both observations can be accurate. One AWS account can be covered by several trails, each recording a different set of actions.

Identify the trail by its full ARN. Then trace the gap from the configuration change to the bucket and finally to the search index. A denied stop, a delivery error and an altered log file leave different records.

## Find changes even if the trail went quiet

In the affected account and Region, open CloudTrail Event history. It keeps the last 90 days of management events independently of trail settings. Check the trail's home Region and any other relevant Regions. Event history won't recover S3 object reads that no trail or other data source collected.

Search your [CloudTrail export](../ingestion/sources/aws-cloudtrail.md) for changes around the gap. Include restarts and selector changes so that a brief interruption or a narrower filter is visible.

```query
_type=aws:cloudtrail eventSource=cloudtrail.amazonaws.com
eventName=(StopLogging StartLogging DeleteTrail UpdateTrail PutEventSelectors)
| sort _time
| table _time, recipientAccountId, awsRegion, eventName, userIdentity.arn, errorCode, eventID
```

Open each relevant record. Check `requestParameters` for the trail name or ARN and the settings submitted. A denied stop is an attempted change. For a successful change, compare it with the approved configuration and deployment history. Identify the session behind any unexpected edit.

## Find out what remained visible

In the last 14 days of [Trailgrep's demo](../getting-started/demo-data.md), the stop targets `prod-data-events` in `us-east-1`. An organization trail keeps recording. You can still find the [backup reads that followed](aws-siem-cloudtrail.md).

Now change one assumption. Suppose the organization trail recorded management writes and S3 writes but omitted S3 reads. Here is what an investigator could still recover during the gap.

| Activity | Account trail after the stop | Organization trail | What remains available |
| --- | --- | --- | --- |
| IAM changes | Stopped | All management writes | Check the organization trail and regional Event history. |
| Reads of the backup bucket | Stopped | Only S3 writes | Check [S3 server access logs for anonymous and signed reads](s3-public-access-audit.md), if enabled. |
| Writes to that bucket | Stopped | Matching S3 writes | Check the organization trail's delivered files. |

Reconstruct the selectors as they were during the gap. A current `GetEventSelectors` result can't show what was selected yesterday. A successful `PutEventSelectors` can remove coverage while logging stays on.

## Separate delivery trouble from altered files

Compare `IsLogging`, `LatestDeliveryTime` and `LatestDeliveryError` from `GetTrailStatus` with the objects at the configured bucket and prefix. Check each affected Region separately.

- **The event is in a delivered file.** Search for its `eventID` and inspect [ingestion health](../ingestion/source-health.md). A gap between the file and the index points to collection or search.
- **The trail reports a delivery error.** Check destination permissions and changes to the encryption key policy around the first failed delivery.
- **Files arrived but omit this operation.** Go back to the event selectors and verify the account, Region and resource covered at the time.

When log file integrity validation was enabled, preserve the original files and digest files and run CloudTrail validation for the affected interval. Enabling the feature produces signed hourly digests. It takes a separate validation step to check the files. If a referenced file is missing, verify the bucket, prefix and reader permissions before concluding someone deleted it. A valid result covers delivered files in scope and says nothing about operations excluded by a selector.

Restore approved coverage, contain unauthorized access and confirm a known management event and an authorized test data event arrive through the expected path. Report any remaining gap by account, Region, operation and time range.
