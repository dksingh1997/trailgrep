---
title: "SIEM migration reconciliation before cutover"
description: "Compare two SIEM exports by account and event ID with a short Python script that catches missing records and duplicate copies."
order: 290
---

# SIEM migration reconciliation before cutover

Before switching SIEMs, compare the number of copies of each source event, verify the fields your detections use and replay the decisions an analyst would make. Keep the original alert route available until you can account for the differences.

Consider a migration in which both systems return 1,002 CloudTrail events. A comparison by event ID turns up two exceptions.

| Event ID, shortened | Operation | Original | Replacement |
| --- | --- | --- | --- |
| `a17` | `ListBuckets` | 1 | 2 |
| `b42` | `StopLogging` | 1 | 0 |

A repeated inventory call has hidden a missing change to audit logging. That missing event alone is reason to postpone the switch.

## Freeze the comparison window

Pick one account and one hour of event time. Include 09:00 UTC and exclude 10:00 UTC so the next hour starts exactly where this one ends. Wait for both collectors to catch up, record the export time and repeat the comparison after the source's normal late delivery period.

Check the original log files where possible. Both systems can miss the same file if they share a collector. Use the same account access on each side and keep the source IDs intact through any redaction.

For Trailgrep, send this body to the [query export endpoint](../query/saved-and-jobs.md#export-a-result), substituting your account and [time bounds](../query/time.md).

```json
{
  "query": "_type=aws:cloudtrail recipientAccountId=123456789012",
  "start": "2026-12-20T09:00:00Z",
  "end": "2026-12-20T10:00:00Z",
  "format": "jsonl",
  "fields": ["recipientAccountId", "eventID", "eventName", "_time", "_file"]
}
```

Check that the download finished before you use the file. When Trailgrep cannot read every matching event part way through an export, it breaks the transfer off instead of ending the file early, and the client reports an error: curl exits with status 18. Discard that file and export a smaller window.

Then read the `X-Trailgrep-More` response header. `false` means the file holds every matching event, however many share one timestamp. If it says `true`, split the hour into smaller windows and export again. When one second alone holds more events than the row cap, split that slice by a second field such as region. Include records without a region and check that each event belongs to exactly one slice. If it says `unknown`, check the final row count against `X-Trailgrep-Row-Cap` and split any file that reached the cap.

## Count the copies

Save both exports as JSON Lines with the same field names and account IDs stored as strings. This Python check prints every account and event ID whose count changed. It stops on a missing key so malformed rows cannot silently disappear from the comparison.

```python
import json
from collections import Counter

def counts(path):
    result = Counter()
    with open(path, encoding="utf-8") as records:
        for line, raw in enumerate(records, 1):
            row = json.loads(raw)
            if not isinstance(row, dict):
                raise ValueError(f"Expected an object in {path} on line {line}")
            key = (row.get("recipientAccountId"), row.get("eventID"))
            if not all(isinstance(value, str) and value.strip() for value in key):
                raise ValueError(f"Invalid account or event ID in {path} on line {line}")
            result[key] += 1
    return result

old = counts("original.jsonl")
new = counts("replacement.jsonl")
for key in sorted(old.keys() | new.keys()):
    if old[key] != new[key]:
        print(*key, old[key], new[key])
```

Read the final two columns as the original and replacement counts. In this example, `a17` ends in `1 2` and `b42` in `1 0`. An empty output says both files have the same IDs with the same counts. Two empty files also pass, so verify the original export contains a known event first.

Trace `a17` to its input files and check whether a replay overlapped live collection. For `b42`, look at the [rejected records](../ingestion/rejected-records.md) and search the neighboring hours for a timestamp error. Rerun the comparison after each fix.

## Test the alert path before retiring the old one

When [moving a Splunk search](splunk-search-migration.md) to Trailgrep, matching IDs still leave room for a parser to drop `eventName` or an exception to suppress the wrong account. Compare the parsed fields for `b42` and [backtest the rule](../detections/testing-rules.md) over the incident window. Verify that the right responder can see the trail, account and actor.

During parallel operation, put the Trailgrep rule in [staging](../detections/staging-and-promotion.md). The staged rule records detections without opening its own alerts. Check active correlation rules that consume those detections, since a parent rule can still page responders. Verify delivery with a separate test destination. Keep one system responsible for live pages at a time.

Name the person who can restore the original route and agree on a rollback trigger, such as a missing critical alert. Keep both configurations until the new route has handled a controlled page and the on-call analyst has acknowledged it.
