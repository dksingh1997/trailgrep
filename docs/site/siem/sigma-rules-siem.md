---
title: "How to test Sigma rules in your SIEM after conversion"
description: "Convert a Sigma rule for AWS CloudTrail changes and use five sample events to check field mappings, error handling and false positive notes."
order: 650
---

# How to test Sigma rules in your SIEM after conversion

A Sigma rule lists “Retirement of a redundant trail” under `falsepositives`. An engineer imports it into a SIEM, retires a test trail and gets an alert. The conversion may be exactly right.

Sigma is a YAML format for describing detections. Its `falsepositives` section tells the analyst which legitimate activities might explain a match. Only the detection logic and any filters applied by the receiving system decide which events match.

## Read the rule before you translate it

Read the condition as a sentence. A CloudTrail request to stop logging or delete a trail qualifies when the event carries no error code. The next question for the analyst is which accounts, Regions and activity the trail covered.

```yaml
title: CloudTrail trail stopped or deleted
id: 4cee0be3-b6c6-4691-8f94-50fa3b201ddd
status: test
logsource:
  product: aws
  service: cloudtrail
detection:
  change:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
  failed:
    errorCode|exists: true
  condition: change and not failed
falsepositives:
  - Retirement of a redundant trail
level: high
```

The fields under `change` must both match. Either value in the `eventName` list qualifies. The condition removes events where `errorCode` exists. If your collector drops that field on failed requests, the rule loses its ability to distinguish a denial.

Open a raw denial and the same event in the SIEM. Check the service, operation and error fields side by side. A system that stores the operation under `action` needs a field mapping even if it labels the source “CloudTrail.”

## Compare the query with the rule

Save the example as `trail-change.yml`. From an environment where Trailgrep is installed, print the conversion for review.

```bash
python3 -m trailgrep.translate sigma trail-change.yml
```

The [Sigma importer](../detections/sigma.md) produces this query by default.

```query
_type=aws:cloudtrail eventSource:"cloudtrail.amazonaws.com" eventName:("StopLogging" "DeleteTrail") not errorCode:*
| where lower(eventSource) == "cloudtrail.amazonaws.com" and in(lower(eventName), "stoplogging", "deletetrail")
```

The first line narrows the search. The second checks whole values without regard to case, as the Sigma text comparison requires here. Replacing the two lines with case-sensitive equality changes which records qualify.

## Make a five-event test

Start with one sanitized CloudTrail record for `StopLogging` with no error code. Give each copy its own event ID. Keep the same source type and service unless the row says otherwise.

| Change to the original | Should it match? | What it tests |
|---|---|---|
| None, with an approved retirement ticket | Yes | The false positive note has no filtering effect. |
| Change the operation to `DeleteTrail` | Yes | Either list entry qualifies. |
| Write `stoplogging` in lowercase | Yes | The default conversion preserves case handling. |
| Add `errorCode` with value `AccessDenied` | No | The failure exclusion survived conversion. |
| Keep `StopLogging` but change the service to `s3.amazonaws.com` | No | Both fields are required. |

Check the event IDs, even if the query returns exactly three rows. A conversion that drops the lowercase event and accepts the denial by mistake would still pass a count check. Keep those artificial edge cases and add a real denial from your collector to catch changes to the error field.

## Decide what the alert should say

In [Trailgrep's demo](../getting-started/demo-data.md), search the last 14 days. The stop request names an account trail. [Check the trail's scope](cloudtrail-log-tampering.md) before declaring a gap. An organization trail still recorded [subsequent S3 reads](aws-siem-cloudtrail.md). An alert that says “All logging stopped” would send the responder in the wrong direction.

Keep the rule in staging while you review known maintenance. If you need to exclude a planned change, [test a narrow exception](siem-false-positives.md) separately and keep the original conversion tests for the next import.
