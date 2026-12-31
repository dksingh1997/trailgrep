---
title: "Why logs stopped arriving in your SIEM"
description: "Trace missing logs from a source to a search result. Use file times, event IDs and connection health to find a gap and check the backfill."
order: 1010
---

# Why logs stopped arriving in your SIEM

The last sign-in on the dashboard was at 09:12. At 09:40 the help desk confirms someone signed in at 09:32. Start with that person's sign-in record. Find its ID in the identity provider's audit log, then look for the same ID in the export and the SIEM. The first place it disappears tells you who can help.

A latency chart can look fine throughout an outage. It measures the events that arrived. A missing feed contributes no samples.

## Find the last good delivery

Suppose a service writes one file every five minutes, including an empty file when there are no events. The SIEM reads those files from a bucket. Here is what the on-call engineer finds.

| Check at 09:40 UTC | Observation | Next step |
|---|---|---|
| Original sign-in record | Event `s-381` occurred at 09:32 | Copy its ID, account and event time. |
| Export | The 09:35 file contains `s-381` | Save the object name and version. The exporter did its job. |
| Collector | The last file it opened was the 09:15 file | Check the delivery notification and the collector's read permissions. |
| Search | The newest sign-in is still the one at 09:12 | Leave the time range fixed so you can repeat the search after recovery. |

There are five expected files to account for after 09:15, from 09:20 through 09:40 inclusive. Give the final delivery its normal grace period. A source that writes only when activity occurs needs a different check. Ask its owner to generate one ordinary test event and keep the resulting ID.

## Read the clocks in Trailgrep

Open [source health](../ingestion/source-health.md) for the affected connection. The API also lists connections at `GET /v1/health/sources`. Compare the two timestamps before restarting anything.

* If `last_arrival_at` keeps moving but `last_event_at` stays at 09:12, inspect a recent file. A replay of yesterday's records can keep the collector busy all morning.
* If both stop, look at the connection's `reason`, its last error and the newest object in the bucket. A paused collector and an expired credential need different fixes.
* If both advance, check the account, index, time zone and search permissions. Another account may be supplying all the new events.

For a CloudTrail feed, set the time picker to the incident window and run this search across the accounts and regions you expect to see.

```query
_type=aws:cloudtrail
| stats count() as events, latest() as last_seen by recipientAccountId, awsRegion
| sort last_seen
```

Compare the result with your inventory. If the inventory has twelve account and region pairs and the search returns eleven, the missing pair has no row to sort. Also check events missing either grouping field. Resolve any partial-result warning before treating the list as complete.

## Verify the repair

In the example, a new file reaches the SIEM at 09:45. That settles the question of current delivery. You still need to find `s-381` and reconcile all five earlier files.

List which objects the collector already processed before starting a backfill. Compare the event IDs and their [number of copies](siem-migration-reconciliation.md) afterward. Check which [scheduled rules](../detections/streaming-and-scheduled.md) have already moved past the missing interval. Run those searches over the original event times and send any missed cases to the analyst on duty.

An empty file confirms delivery but adds no events. Trailgrep updates the live arrival clock when events arrive. An empty file or a historical backfill won't move it. Monitor file delivery separately. Set `expected_cadence` for a new feed only when you know how often to expect events. Keep a separate [delay check](log-ingestion-latency.md) for a feed that still delivers files but falls further behind each hour.
