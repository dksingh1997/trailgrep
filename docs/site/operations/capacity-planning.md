---
title: Capacity planning
description: Turn gigabytes of logs per day into CPU and index storage with the measured figures, and know the point where one node is no longer enough.
order: 40
---

# Capacity planning

Capacity planning answers two questions before you add a source or extend retention:
how much CPU does ingest need, and how large does the index become. This page gives the
figures that were measured, the arithmetic to apply them to your volume, and the signs
that a deployment is too small.

[Sizing](../getting-started/sizing.md) has the table of node sizes for a first install.
This page starts where that one ends: with measured numbers and a running deployment.

## The shortest example

Your volume is the first number you need. Ask the deployment:

```bash
curl "http://127.0.0.1:8280/v1/usage/summary?by=index&start=-7d" \
  -H "Authorization: Bearer $API_KEY"
```

Divide `gb_ingested` of each index by 7 for gigabytes per day. Then:

```text
index size      = GB per day x retention days x index share of the profile
ingest vCPUs    = GB per day x CPU seconds per GB x 2.5 / 86,400 x peak factor / (1 - headroom)
```

The answer shape of the call is shown in [Usage and cost](usage-and-cost.md).

## What was measured

One run, recorded in `bench/results/measured.json` on 24 December 2026.

| | |
|---|---|
| Data | Public CloudTrail logs (the flaws.cloud set): 20 gzip files, 1,939,207 events, 2.39 GB uncompressed, about 1,230 bytes an event |
| Machine | A laptop: Apple M4 Pro, 14 cores, 48 GB RAM, local SSD |
| Setup | One Quickwit 0.9.3 node and a backfill with 8 worker processes, on the same machine |
| Result | 0 failed files, 0 rejected events |

| Profile | Ingest rate | CPU seconds per GB | Of which engine | Index size, share of raw |
|---|---|---|---|---|
| `full` | 42.2 MB/s | 151.8 | 93.1 | 57.6% |
| `lean` | 40.3 MB/s | 118.3 | 59.9 | 35.6% |
| `compact` | 45.0 MB/s | 111.8 | 54.2 | 27.8% |
| `slim` | Not recorded | 116.3 | 55.5 | 24.1% |

The `slim` row comes from a later run on the same data set and the same Quickwit
version. The file records no ingest rate for it.

The built-in [chunk engine](chunk-engine.md) was measured on the same data set and
laptop on 25 December 2026, with 8 worker processes and no engine process beside
them: 13.7 MB/s, 190.4 CPU seconds per GB and an index of 9.5% of raw. It trades
ingest CPU and search time for index size; the record is
`bench/results/chunk-engine.json`.

42.2 MB a second is about 150 GB an hour. CPU seconds include Trailgrep's workers
(reading, decompressing, parsing, normalizing) and the engine (indexing and merging,
until merges settled). The worker part is 58 to 61 seconds per GB for every profile;
the profiles differ in how much work they leave to the engine.

> **Warning** This is one data set on one laptop. It is not a cloud measurement and
> not a load test. CloudTrail events are deeply nested JSON, which is expensive to
> parse and to index. Flat text logs behave differently. Use these numbers to plan,
> then measure your own data.

Not measured: search latency, detection latency, freshness, behavior over days of
continuous ingest, and anything on cloud hardware. The targets for those are listed in
[Limits and status](../overview/limits.md).

## Index storage

```text
index size = GB per day x retention days x index share
```

With the measured shares:

| Raw logs per day | Retention | `full` | `lean` | `compact` | `slim` |
|---|---|---|---|---|---|
| 50 GB | 30 days | 863 GB | 534 GB | 416 GB | 362 GB |
| 50 GB | 365 days | 10,505 GB | 6,499 GB | 5,066 GB | 4,407 GB |
| 250 GB | 30 days | 4,317 GB | 2,671 GB | 2,082 GB | 1,811 GB |
| 250 GB | 90 days | 12,951 GB | 8,012 GB | 6,246 GB | 5,434 GB |
| 250 GB | 365 days | 52,524 GB | 32,494 GB | 25,331 GB | 22,037 GB |
| 1,000 GB | 30 days | 17,268 GB | 10,683 GB | 8,328 GB | 7,245 GB |
| 1,000 GB | 90 days | 51,804 GB | 32,049 GB | 24,984 GB | 21,735 GB |

"Raw" is the uncompressed size, which is also what is metered. A bucket of gzip files
is typically several times smaller than that; the test data was 9.5 times smaller.

The profile is the largest lever, and it is chosen for each index when the index is
created. See [Index profiles](../ingestion/index-profiles.md) for what each profile
gives up. Retention is the second lever; see
[Retention and deletion](retention-and-deletion.md).

With the index in object storage there is nothing to provision: you pay for what is
stored. On one machine the local disk must hold the whole index, plus working space
for merges.

## Ingest CPU

```text
vCPUs = GB per day x CPU seconds per GB x 2.5 / 86,400 x peak factor / (1 - headroom)
```

| Term | Value used below | Source |
|---|---|---|
| CPU seconds per GB | The table above | Measured |
| 2.5 | One laptop core counted as 2.5 cloud vCPUs | **Assumed**, on the cautious side; no cloud run was made |
| Peak factor | 2: the busiest hour is twice the average | **Assumed**. Use your own |
| Headroom | 0.5: half the capacity idle | **Assumed** |

| Raw logs per day | `full` average | `full` to provision | `lean` to provision | `compact` to provision | `slim` to provision |
|---|---|---|---|---|---|
| 10 GB | 0.04 vCPU | 0.2 vCPU | 0.1 vCPU | 0.1 vCPU | 0.1 vCPU |
| 50 GB | 0.22 vCPU | 0.9 vCPU | 0.7 vCPU | 0.6 vCPU | 0.7 vCPU |
| 100 GB | 0.44 vCPU | 1.8 vCPU | 1.4 vCPU | 1.3 vCPU | 1.3 vCPU |
| 250 GB | 1.10 vCPU | 4.4 vCPU | 3.4 vCPU | 3.2 vCPU | 3.4 vCPU |
| 500 GB | 2.20 vCPU | 8.8 vCPU | 6.8 vCPU | 6.5 vCPU | 6.7 vCPU |
| 1,000 GB | 4.39 vCPU | 17.6 vCPU | 13.7 vCPU | 12.9 vCPU | 13.5 vCPU |

This is ingest only. Searches, dashboards and scheduled rules need CPU on top. The
cost model assumes as much again; a deployment with many scheduled rules or heavy
dashboards needs more. Compare the result with the node sizes in
[Sizing](../getting-started/sizing.md), which are derived differently, and take the
larger.

A backfill is the peak that matters most. Loading a year of history uses every core
you give it for as long as it runs, and it competes with live ingest. Run large
backfills in ranges, outside your busiest hours. See
[Backfill](../ingestion/backfill.md).

## What else grows

| Thing | Grows with | Watch |
|---|---|---|
| The metadata database | Alerts, cases, audit backlog, usage counters | `store_bytes` in `GET /v1/health/storage` |
| `connections.db` | One row for each ingested file | The size of the data directory in the same check |
| Local disk of the engine | The ingest rate, not retention, when the index is in object storage | The engine's own disk metrics |
| Objects from API pull collectors | The volume the collectors fetch | The bucket or folder behind `objstore_url` |
| Scheduled rule load | The number of scheduled rules and their intervals | [Rule health](../detections/rule-health.md) |

Rules that run on the stream cost little for each rule, because they are evaluated as
events pass. Scheduled rules each run a query at every interval. A thousand rules on a
one-minute interval are a thousand queries a minute. See
[Streaming and scheduled evaluation](../detections/streaming-and-scheduled.md).

## Signs that you are too small

| Sign | Where | Do |
|---|---|---|
| Ingest lag rises during the busy hours and recovers at night | `GET /v1/health/ingest` | More CPU, or a leaner profile for the largest source |
| Sources turn `delayed` together | [Source health](../ingestion/source-health.md) | The same; one delayed source is a source problem, all of them is capacity |
| Scheduler jobs show `skipped` runs | `scheduler.jobs` in `GET /v1/status` | A tick took longer than its interval. Look at what that service was doing |
| Queries return `partial` results | `meta` of the query answer | Narrow the query, or raise `query_max_scan` knowing what it costs |
| The storage check warns | `GET /v1/health/storage` | Free space or move the data directory |

## Where one node ends

Trailgrep runs as one API server process and one engine node. The metadata database is a
SQLite file with one writer. This is a limit of the design today, not a setting; see
"Where one node ends" in [Sizing](../getting-started/sizing.md). By the table above, a
16 vCPU node is full at about 1 TB a day on the `full` profile.

The `scheduler` setting exists so that a process can serve the API without running the
background jobs. Running two server processes against one data directory was not
tested and is not a supported way to scale.

## Limits

- Every figure on this page comes from one benchmark run on a laptop, or from an
  assumption named as such.
- There is no built-in forecast of growth. Chart `_usage` over time with the
  `ingest-usage` dashboard and extend the line yourself.
- There is no ingest quota or back-pressure setting for a single source. A source that
  grows tenfold takes the capacity it needs from the others.
- High availability is fail-over on one host: a standby server process on the same
  data directory, and one engine node. See
  [Running more than one process](running-more-than-one.md).
