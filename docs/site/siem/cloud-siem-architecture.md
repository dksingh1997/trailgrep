---
title: "Cloud SIEM architecture explained through a log recovery drill"
description: "Find out where a cloud SIEM stores logs, indexes and checkpoints, then test recovery and check for missed detections."
order: 60
---

# Cloud SIEM architecture explained through a log recovery drill

A cloud SIEM can show an empty index and a collector that says it's up to date. That happens when the collector remembers processing yesterday's files but the index containing those events is gone. Restore an older collector checkpoint against an intact index and you risk the opposite problem, a second copy of every event since the checkpoint.

## Draw the path of one event

Pick a routine event with a stable ID, such as an S3 read. Follow it from the cloud account through delivery, indexing and the rule that examines it. For each step, record where the data lives, who can read it and who can recover it. A provider may operate the search service while your team controls how long the original files survive.

| State | What to locate | Recovery question |
| --- | --- | --- |
| Original records | Export bucket, archived files or the collector's saved API responses | How far back can we replay after the provider stops serving the records? |
| Search index | Indexed events, metadata and index names | Can a replacement reader find the same interval with the same permissions? |
| Processing history | Completed file list, API cursors and rule checkpoints | Where will collection and detection resume? |
| Workspace | Access policies, rule definitions, exceptions, lookups and cases | Which decisions or changes would disappear with the latest backup? |

If a rule stayed silent last week, an archive of the original events answers only part of the question. Recover the rule version, the lookup entries and exceptions it used, and the times its evaluations actually ran.

## Why a five-minute rule can miss an event

Suppose a request happens at 10:01 UTC, the file lands at 10:05 and the index first returns it at 10:08. A scheduled rule with a five-minute lookback runs at 10:05 and checks 10:00 up to 10:05 before the event is searchable. At 10:10 its window starts at 10:05. Both runs miss the request, even though an analyst can find it later.

Replay that example with a ten-minute lookback. The 10:10 run now covers 10:01. Include an on-time event in the test as well and count how many alerts it produces in overlapping windows. Use measured delivery delays to [choose the rule window and test repeats](siem-detection-engineering.md).

In Trailgrep, run this over a fixed interval to identify which event types appear to be behind.

```query
* | stats count() as events, latest() as last_event by _type | sort -events
```

`latest()` gives the newest event time in each group. A busy account can hide a quiet one of the same type. Check the individual connection's [source health](../ingestion/source-health.md) and compare `last_event_at` with `last_arrival_at`.

Check the `basis` field on a live bucket feed. With `object_modified`, a file written at 10:05 and indexed at 10:08 contributes a three-minute delay sample. Seven minutes have passed since the request. With `notification`, the clock starts at the notification time. Backfills contribute no samples.

## Rehearse a restore with a known set of IDs

Use an isolated test system and a fixed batch of events. Save the expected event IDs and copy counts before starting the drill.

1. Keep a reader querying an interval that finished indexing before the drill. Record every error, incomplete result and change in count.
2. Interrupt a writer while it processes the new batch. Time how long it takes for the last expected event to become searchable.
3. [Compare the IDs and their counts](siem-migration-reconciliation.md) after recovery. A duplicate and a missing record can cancel each other out in the total.
4. Repeat the search with an analyst's account. A restore that changes which events the analyst can see needs investigation even if the administrator's totals match.

Trailgrep's [chunk engine](../operations/chunk-engine.md) keeps indexed events in a directory or an object store. The `trailgrep backup` command copies the SQLite databases. Protect the index, collected objects, lookup files and secret key separately. Keep the key apart from the backup.

If the index disappears but `connections.db` survives, a backfill using the same rule can report zero files because the database still lists them as processed. Follow the [index rebuild procedure](../operations/backup-and-restore.md) to start with fresh processing history.

Backfilled events from the last hour can still trigger rules. For older records, [replay the affected interval](retroactive-threat-hunting.md) to look for missed detections. Include the member rules when you test a correlation across a gap in processing.
