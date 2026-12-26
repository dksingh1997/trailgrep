---
title: Sizing
description: Estimate CPU, memory and storage for Trailgrep from the gigabytes of logs you ingest per day, and know which numbers are targets and which are measured.
order: 70
---

# Sizing

Size an install from one number: how many gigabytes of raw, uncompressed logs you
ingest per day. This page turns that into CPU, memory and storage. Use it before you
choose a task or instance size in the [AWS setup](aws-setup.md), and again before you
add a large source.

> **Note** Status on 24 December 2026. Two things on this page are measured: the index
> size and the ingest CPU time of each index profile, from one run on one laptop with
> one public data set. No measurement was run on cloud hardware, and no node size on
> this page was tried. Everything else is a planning estimate or one of the project's
> **targets**, and a target is not a measurement. The per-core indexing rate behind the
> node table is Quickwit's published guidance, not a measurement made here.
> The arithmetic is shown so that you can redo it with your own numbers. Measure on
> your own data before you commit to a size.

## The short answer

| Raw logs per day | Average rate | Peak rate (2x) | Engine cores busy at peak | Suggested single node |
|---|---|---|---|---|
| 10 GB | 0.12 MB/s | 0.24 MB/s | 0.03 | 2 vCPU, 8 GB |
| 50 GB | 0.59 MB/s | 1.19 MB/s | 0.16 | 2 vCPU, 8 GB |
| 100 GB | 1.19 MB/s | 2.37 MB/s | 0.32 | 2 vCPU, 8 GB |
| 250 GB | 2.96 MB/s | 5.93 MB/s | 0.79 | 4 vCPU, 16 GB |
| 500 GB | 5.93 MB/s | 11.85 MB/s | 1.58 | 8 vCPU, 32 GB |
| 1,000 GB | 11.85 MB/s | 23.70 MB/s | 3.16 | 16 vCPU, 64 GB |

The deployment templates default to 4 vCPU and 16 GB, the 250 GB row. Above about
1 TB per day, one node is not enough; see "Where one node ends".

The table sizes a node that runs Quickwit, as the deployment templates do; they name it
with `TRAILGREP_ENGINE=quickwit`. Trailgrep's built-in engine (`chunk`), the default when
no engine is named, was not sized this way.
[The chunk engine](../operations/chunk-engine.md) has what was measured for it.

## How the table is built

You can redo every number.

1. **Average rate.** GB per day times 1,024, divided by 86,400 seconds, gives MB per
   second. 250 GB a day is 2.96 MB/s.
2. **Peak rate.** Logs are not flat over the day. The table assumes that the busiest
   hour is twice the average. If you know your own peak, use it.
3. **Engine cores busy at peak.** Quickwit's sizing guidance is about 7.5 MB/s of
   indexing per core. Peak rate divided by 7.5 gives the cores the engine needs for
   indexing alone.
4. **Suggested node.** The smallest of 2, 4, 8 or 16 vCPU on which the engine's
   indexing uses at most a quarter of the cores at peak. The rest is for Trailgrep's own
   work (decompressing, parsing and normalizing events, and testing them against
   detection rules), for merging index files, and for search.
5. **Memory.** 4 GB per vCPU. Quickwit's guidance is 4 GB per core for indexing and
   8 GB per core for search; one node does both.

The quarter in step 4 is a planning assumption. The next section checks the result
against the CPU time that was measured.

### Check against the measured CPU time

One run measured how much CPU a gigabyte of raw logs costs to ingest, counting Trailgrep's
workers and the engine until its merges settled: 151.8 CPU seconds per GB on the `full`
profile, 118.3 on `lean` and 111.8 on `compact`. A later run on the same data measured
116.3 on `slim`. The data was public CloudTrail logs,
which are deeply nested JSON and expensive to parse. The run is described in
[Capacity planning](../operations/capacity-planning.md), with the formula that turns
it into vCPUs. That formula assumes that one laptop core does the work of 2.5 cloud
vCPUs, that the peak hour is twice the average, and that half the node stays free for
searches and detection rules.

| Raw logs per day | Ingest vCPUs, `lean` | Ingest vCPUs, `full` | Node in the table above |
|---|---|---|---|
| 10 GB | 0.1 | 0.2 | 2 vCPU |
| 50 GB | 0.7 | 0.9 | 2 vCPU |
| 100 GB | 1.4 | 1.8 | 2 vCPU |
| 250 GB | 3.4 | 4.4 | 4 vCPU |
| 500 GB | 6.8 | 8.8 | 8 vCPU |
| 1,000 GB | 13.7 | 17.6 | 16 vCPU |

New indexes use the `lean` profile unless you choose another, and for `lean` the two
methods agree on every row. For indexes on the `full` profile, plan one size up from
250 GB a day. No measurement was made on cloud hardware, so the factor of 2.5 is an
assumption on the cautious side.

## Storage

### The index

The index is the largest part of the bill in the long run. Its size is:

```text
index size = raw GB per day x retention days x index ratio
```

The **index ratio** is the size of the index as a share of the raw, uncompressed logs.
With Quickwit it depends on the index profile, which you choose when you create an
index. A new index gets `lean` unless you say otherwise. Measured on Quickwit after its
merges had settled:

| Profile | Index ratio | Index for 2.39 GB of raw logs |
|---|---|---|
| `full` | 57.6% | 1.38 GB |
| `lean`, the default for a new index | 35.6% | 0.85 GB |
| `compact` | 27.8% | 0.66 GB |
| `slim` | 24.1% | 0.58 GB |

These figures are recorded in `bench/results/measured.json` in the repository: the
public flaws.cloud CloudTrail data set, 1,939,207 events, on a laptop with a
single-node Quickwit 0.9.3. The `slim` row comes from a later run on the same data set.
The project's target is under 25%. Only `slim` is under it, and it gets there by
keeping value columns for the normalized `ecs.*` fields alone; the other three
profiles did not meet it.

The table is for Quickwit. With the built-in engine, the default
([The chunk engine](../operations/chunk-engine.md)), the index ratio does not depend on
the profile: it measured 9.5% on the same data set, which is 0.23 GB for 2.39 GB of raw
logs, and 4.5%, 10.9% and 3.4% on public Kubernetes audit, Zeek DNS and Zeek HTTP
logs. That engine keeps its index in a folder or in a bucket. With a bucket, plan a
local cache as well: the engine keeps up to 8 GiB of what it read unless you set
another size.
[Index profiles](../ingestion/index-profiles.md) says what each profile gives up, and
[Capacity planning](../operations/capacity-planning.md) has the storage table for the
four measured ratios.

CloudTrail is nested JSON with many field names. Flat logs such as flow logs can land
on another ratio, and nobody has measured them here. Until you have measured your own
data, plan with a range:

| Raw logs per day | Retention | Raw total | Index at 25% (the target) | Index at 50% | Index at 100% |
|---|---|---|---|---|---|
| 50 GB | 30 days | 1,500 GB | 375 GB | 750 GB | 1,500 GB |
| 50 GB | 365 days | 18,250 GB | 4,562 GB | 9,125 GB | 18,250 GB |
| 250 GB | 30 days | 7,500 GB | 1,875 GB | 3,750 GB | 7,500 GB |
| 250 GB | 90 days | 22,500 GB | 5,625 GB | 11,250 GB | 22,500 GB |
| 250 GB | 365 days | 91,250 GB | 22,812 GB | 45,625 GB | 91,250 GB |
| 1,000 GB | 30 days | 30,000 GB | 7,500 GB | 15,000 GB | 30,000 GB |
| 1,000 GB | 90 days | 90,000 GB | 22,500 GB | 45,000 GB | 90,000 GB |

With the measured ratios, 250 GB a day kept for 90 days is 8,012 GB of index on `lean`,
12,951 GB on `full`, 6,246 GB on `compact` and 5,434 GB on `slim`.

Measure your own ratio after a day of real ingest. `trailgrep index describe` shows the
size of an index, and the usage report shows the raw bytes ingested. Divide one by the
other, then choose the profile and the retention per index.

On AWS the index is in S3, so there is nothing to provision; you pay for what is
stored. On one machine the index is on the local disk, and the disk must hold all of
it.

### Local disk

With the index in S3, the local disk holds only working data:

| What | Where | Size |
|---|---|---|
| Quickwit's write-ahead log and its cache of recent index files | The task's scratch disk on Fargate (default 100 GiB), the data volume on EC2 (default 200 GiB) | Grows with the ingest rate, not with retention |
| `trailgrep.db` | EFS on Fargate, the data volume on EC2 | Small: rules, alerts, cases, users, settings |
| `connections.db` | The same directory | One row for each ingested file, the collectors' cursors and backfill progress. Grows with the number of files, not their size |
| `detect.db` | The same directory | When each rule last ran, rule versions, overrides, maintenance windows, what first-seen rules remember, and the per-minute buckets of streaming rules with up to five sample events each. The buckets grow with the number of streaming rules, the group values that match and the length of the rules' windows, not with retention. Measured once with synthetic events: 32.8 MB for 500 rules after one hour in which every event matched two rules on average. A rule set that matches few events stores less; that was not measured |
| `reports.db` | The same directory | The log of report runs |
| Collect buffers | The index bucket, under `collect/` | Events pulled from vendor APIs, kept as gzip files |

### The log buckets

Trailgrep reads your log buckets and never writes to them. Their size and retention stay
your decision. Keeping the raw logs means that an index can be rebuilt by a backfill.

## The targets

These are the project's performance targets. The status column says which of them have
a first measurement. The others have none.

| Target | Value | Status |
|---|---|---|
| Ingest speed, whole pipeline, on the development machine | 150 GB per hour | Target. Measured with 8 worker processes on the public CloudTrail set: 40.3 to 45.0 MB/s by profile, which is 145 to 162 GB per hour. A second run on a 20 GB synthetic set, with the laptop under load: 46.9 to 57.3 MB/s, which is 169 to 206 GB per hour. A backfill through the server uses one worker and is slower |
| Ingest compute cost, projected to AWS prices | Under $3 per TB | Target, not measured |
| Index size as a share of raw bytes | Under 25% | Target. Not met by three of the four profiles: measured 57.6% (`full`), 35.6% (`lean`), 27.8% (`compact`) on the public CloudTrail set, and 60.2%, 37.9% and 27.3% for the CloudTrail events of the synthetic set. `slim` measured 24.1% on the public CloudTrail set and was not run on the synthetic set. Those are Quickwit indexes. The built-in engine measured 9.5% on the public CloudTrail set |
| Freshness: file lands to first search hit, 95th percentile | Under 15 seconds | Target, not measured as a percentile. In the second run events were searchable 7 to 11 seconds after the ingest finished, with the commit timeout at 10 seconds |
| Search latency, warm, 95th percentile | Under 300 ms for lookups, under 1.5 s for aggregations | Target, not measured |
| Detection: event lands to alert delivered, 95th percentile | Under 10 seconds | Target, not measured |

The freshness and detection targets describe events that reach Trailgrep. They do not
include the delay at the source: CloudTrail, for example, delivers a file about every
five minutes. [Limits and status](../overview/limits.md) has the full list of targets
and what has been tested.

## Where one node ends

Every deployment file behind these pages runs one Trailgrep process and one Quickwit
node, which it names with `TRAILGREP_ENGINE=quickwit`.
That is a limit of the current design, not a setting:

- Trailgrep keeps its metadata in a SQLite file, which allows one writer.
- The default Quickwit metastore is a file in the index bucket, which supports exactly
  one node.
- A Fargate task has at most 16 vCPU and 120 GB.

By the arithmetic above, one node reaches its limit at roughly 1 TB of raw logs per
day, and a little earlier on the `full` profile. Running several engine nodes needs a
PostgreSQL metastore and a cluster layout that these templates do not create and that
has not been tried.

Search load matters too. The table assumes a handful of people and the detection
rules. Many concurrent heavy aggregations need more cores than ingest does; watch CPU
during your busiest search hour, not only during ingest.

## Check your size after a week

- **CPU.** If the node is above 70% during the peak hour, go one size up.
- **Ingest lag.** Compare `_ingest_time` with `_time` on recent events. A gap that
  grows during the day means ingest cannot keep up.
- **Queue depth.** On AWS, a notification queue that keeps growing means the same.
- **Index ratio.** Recompute it, and move sources that are searched by exact value to a
  smaller index profile.
