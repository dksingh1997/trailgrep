---
title: "How to measure log ingestion latency and find the slow step"
description: "Separate source delay from indexing and alert delivery, measure the slowest events and test whether late records reach a scheduled rule."
order: 1000
---

# How to measure log ingestion latency and find the slow step

A cloud audit event is eight minutes old when an analyst first finds it. The ingestion dashboard reports twelve seconds. Both numbers can be right. If the source held the event for most of those eight minutes, adding another indexer will barely change the analyst's wait.

## Follow one event across five clocks

Send a harmless test event with a unique ID. Record the producer time, when the collector could first read it, when the SIEM processed it, the first search that returned it and when the notification arrived. Use UTC and check clock offsets on the systems you control.

| Observation | Time | Time since previous step |
| --- | --- | --- |
| Action recorded | 09:00:00 | Start |
| Export file becomes available | 09:07:30 | 7 minutes 30 seconds |
| Ingest processes the event | 09:07:42 | 12 seconds |
| Search first returns the ID | 09:08:00 | 18 seconds |
| Test destination receives an alert | 09:10:06 | 2 minutes 6 seconds |

The producer took seven and a half minutes to publish the file. The twelve seconds on the dashboard cover only the next step. The eighteen seconds until the first search hit are an upper bound on indexing delay. To narrow that bound, record the last search that missed the event and the first one that found it.

## Measure the events that arrived

In Trailgrep, choose a completed interval of event time on a live feed. Allow time for delayed batches to arrive. This query measures seconds from the event timestamp to ingest processing.

```query
_type=aws:cloudtrail
| eval lag_s = to_epoch(_ingest_time) - to_epoch(_time)
| stats count() as events, min(lag_s) as low, p50(lag_s) as median, p95(lag_s) as p95, max(lag_s) as high by recipientAccountId, awsRegion
| sort -p95
```

A high median across regions suggests a shared delay. A high 95th percentile in only one region gives you a smaller set of files to inspect. Sort the individual events by lag and compare their `_file` values. Check negative values against the [original timestamps](../ingestion/timestamps.md) and clock settings before treating the results as durations.

Count records missing an account or region separately. Keep historical backfills out of the live-feed percentiles.

Repeat the search over the same fixed interval once delayed batches arrive. If the event count rises, compare the two p95 values. Late arrivals can make the first measurement look better than the feed actually performed. Pair this chart with a freshness check because a silent feed contributes no latency samples.

## Why connection health shows a different number

For bucket connections, [Trailgrep source health](../ingestion/source-health.md) measures from object modification. For pushed events it starts at receipt. Neither includes time spent waiting upstream. The query above includes that wait when the producer timestamp is accurate. Neither measure includes notification delivery.

If the query shows long delays while connection health looks good, compare event times with the export schedule. If both rise together, inspect the [ingest backlog](../operations/health.md), throttling and [capacity during bursts](siem-eps-sizing.md).

## Will the rule still see it?

Consider a scheduled search every five minutes for individual events. At 09:05 the example event is unavailable. A five-minute window ending at 09:10 starts at 09:05 and excludes the 09:00 event.

If eight minutes is the delay you want to tolerate, try a 13-minute lookback to cover that delay plus one evaluation interval. Allow for scheduler jitter, then test events just inside and outside the boundary. Check that overlapping runs don't send the same page twice.

For a rule that counts three actions in five minutes, widening the counting window to 13 minutes would change the behavior you detect. Preserve the five-minute condition when rechecking late data. Check the [evaluation mode](../detections/streaming-and-scheduled.md) first. Trailgrep stream rules can revisit recent event-time buckets, while scheduled rules depend on what is searchable when they run.
