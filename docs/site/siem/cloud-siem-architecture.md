---
title: "Cloud SIEM architecture explained through a log recovery drill"
description: "Find out where a cloud SIEM stores logs, indexes and checkpoints, then test recovery and check for missed detections."
order: 60
---

# Cloud SIEM architecture explained through a log recovery drill

A cloud SIEM can keep the original logs, the searchable index and the record of what it has processed in different places. When yesterday's search comes back empty, first find out which of those survived. Restoring an index while leaving the collector a day behind can duplicate a day's events. Restoring the collector alone can leave an empty index that it thinks is up to date.

## Draw the path of one event

Pick a routine event with a stable ID, such as an S3 read. Follow it from the cloud account through delivery, indexing and the rule that examines it. For each step, record where the data lives, who can read it and who can recover it. A provider may operate the search service while your team controls how long the original files survive.

| State | What to locate | Recovery question |
| --- | --- | --- |
| Original records | Export bucket, archived files or the collector's saved API responses | How far back can we replay after the provider stops serving the records? |
| Search index | Indexed events, metadata and index names | Can a replacement reader find the same interval with the same permissions? |
| Processing history | Completed file list, API cursors and rule checkpoints | Where will collection and detection resume? |
| Workspace | Access policies, rule definitions, exceptions, lookups and cases | Which decisions or changes would disappear with the latest backup? |

An archive can preserve a year of events and still leave you unable to explain why a rule stayed silent last week. You also need the rule version, its inputs and the times it ran.

## Why a five-minute rule can miss an event

Suppose a request happens at 10:01 UTC, the file lands at 10:05 and the index first returns it at 10:08. A scheduled rule with a five-minute lookback runs at 10:05 and checks 10:00 up to 10:05 before the event is searchable. At 10:10 its window starts at 10:05. Both runs miss the request, even though an analyst can find it later.

Replay that example with a ten-minute lookback. The 10:10 run now covers 10:01. Include an on-time event in the test as well and count how many alerts it produces in overlapping windows. Use measured delivery delays to [choose the rule window and test repeats](siem-detection-engineering.md).

In Trailgrep, run this over a fixed interval to identify which event types appear to be behind.

```query
* | stats count() as events, latest() as last_event by _type | sort -events
```

`latest()` gives the newest event time in each group. A busy account can hide a quiet one of the same type. Check the individual connection's [source health](../ingestion/source-health.md) and compare `last_event_at` with `last_arrival_at`. For bucket connections, the delay measurement starts at the file's last modification. In the example above, the first four minutes of delay would be invisible to that measurement.

## Rehearse a restore with a known set of IDs

Use an isolated copy of a closed interval. Save a list of event IDs and the expected number of copies of each. Interrupt a test writer, keep a reader querying a completed interval and time how long it takes to make the missing records searchable again. [Compare the IDs and their counts](siem-migration-reconciliation.md) after recovery. One duplicate can hide one missing record in a total.

Trailgrep's [chunk engine](../operations/chunk-engine.md) keeps indexed events in a directory or an object store. The `trailgrep backup` command copies the SQLite databases. Protect the index, collected objects, lookup files and secret key separately. Keep the key apart from the backup.

If the index disappears but `connections.db` survives, a backfill using the same rule can report zero files because the database still lists them as processed. Follow the [index rebuild procedure](../operations/backup-and-restore.md) to start with fresh processing history. Backfilled events from the last hour can still trigger rules. For older records, [replay the affected interval](retroactive-threat-hunting.md) to look for missed detections. Include the member rules when you test a correlation across a gap in processing.
