---
title: "SIEM logging guide for finding missing security events"
description: "Choose security logs for an account takeover investigation and find missing, duplicated or late events when dashboard totals look correct."
order: 30
---

# SIEM logging guide for finding missing security events

At noon the failed sign-in chart falls to zero. The help desk is still taking calls from people who are locked out. Which one do you believe?

Count *all* sign-in records for the same period, including successes and records with no outcome. If sign-ins are still arriving, open a failure from before noon and a recent record side by side. Did the provider move the result into a different field? If the entire feed went quiet, check delivery first.

## What should a SIEM log?

Choose a question you might have to answer on a bad day. For an account takeover, you need to connect an authentication attempt to a session and then to actions in an application. Here's a small collection plan for that investigation.

| Question | Records to keep | Detail that's easy to lose |
|---|---|---|
| Did the sign-in succeed? | Authentication, MFA and session events | Which step the outcome describes |
| Did access change? | Group membership, role grants and revocations | The person making the change and the affected account |
| What was read or changed? | Application and object access logs | Resource ID, operation and result |
| Could the SIEM see it in time? | Delivery receipts, parser errors and arrival times | Original event time alongside arrival time |

Keep the producer's event ID and account or tenant identifier where available. A unique ID in one account may be reused in another. [Remove passwords, bearer tokens and session cookies](sensitive-log-redaction.md) before the records reach the search index.

## Four records in, four records out, one still missing

An identity service exports events A, B, C and D between 11:00 and noon UTC. At 12:05 the SIEM returns A, B, B and C. Four rows on each side look reassuring until you compare the IDs. B appears twice and D is missing.

At 12:12, D arrives with an event time of 11:58. Your search for the original hour now finds all four IDs, plus the duplicate. A scheduled rule checking five minutes of activity every five minutes would miss D. It was absent at noon and too old for the next run.

Use a fixed time interval and compare IDs at each handoff. If D appears in the exported file, compare the file's delivery time with the [collector and index timestamps](log-ingestion-latency.md). If it reached the collector, look for a rejected record. If it's indexed, compare the parsed timestamp and the field names with the filter on the chart. Record the delay before deciding how far back a scheduled rule should look.

## Check an identity feed in Trailgrep

Try this on the last 14 days of the [demo data](../getting-started/demo-data.md). On a live feed, set the time picker to the interval you're investigating.

```query
_type=okta:system
| stats count() as events, dc(uuid) as ids by eventType
| sort -events
```

An event count above the distinct ID count can mean a repeated `uuid` or a missing one. Inspect both. Also run the first line alone to catch records without `eventType` that the grouping may omit. Even when every count matches, only a comparison with the producer's export can tell you whether D arrived.

For a larger gap, [compare both exports by event ID](siem-migration-reconciliation.md). If every event type stops together, inspect [connection health](../ingestion/source-health.md). If one type disappears, check the original payload and [rejected records](../ingestion/rejected-records.md) before arranging a replay. Once you find where the records stopped, [verify the backfill against the missing interval](siem-missing-logs.md).
