# Warm search on the 24 GB Docker fleet

27–28 December 2026 · [Aggregate measurements](warm-search-24gb.json) · [Previous results](single-tenant-reliability.md) · [Reader configuration](../../docs/site/operations/several-machines.md)

> **Which builds these are.** The commit ids in this report are those of the
> machine it was measured on, not of the public repository.
>
> - "Main `d6f9184`" is older than the public `main`: it lacks the value grouping
>   of filters and the DEFLATE setting that were merged with pull request 4.
> - "Pre-fix `2603426`" and "Fixed `146a1a4`" both carry the 14 changes that
>   [the previous report](single-tenant-reliability.md) measured (failover, recovery
>   snapshots, Compose scaling, retries of torn control reads, maintenance after the
>   answer). They came into this repository together with the change measured here.
> - What the reply cache does by itself is the step from "pre-fix" to "fixed", which
>   differ by it alone: 2.97 times the repeated-query throughput on the same two
>   indexes. The 3.43 times against main includes the rest.
> - Neither build had the chunk writer in Rust, which was written on another branch
>   at the same time. The tree with all of it together was measured on 24 GB
>   afterwards: [build by build](chunk-engine-24gb-branches.md).

Across two independently built 24 GB indexes, the fixed reader served **235.57 warm queries/s** against **68.76** on main. The p95 fell from **121.89 ms** to **27.61 ms**. This is a 3.43× throughput increase on the repeated four-query workload. The improvement depends on reuse. A new query or changing index can miss the cache.

| Reader on the same two indexes | Timed queries | Queries/s | p50 ms | p95 ms |
|---|---:|---:|---:|---:|
| Main `d6f9184` | 8,275 | 68.76 | 54.15 | 121.89 |
| Pre-fix `2603426` | 9,537 | 79.32 | 45.82 | 111.87 |
| Fixed `146a1a4` | 28,330 | 235.57 | 17.16 | 27.61 |

The smaller regression in the earlier report did not recur with an isolated host. Comparing the fixed branch with its immediate predecessor on the same data shows a 2.97× gain in repeated-query throughput.

## What changed

The previous reader reused scan results one chunk at a time. Repeating a request still meant decoding the batch, reconstructing many answers, retrieving page rows and encoding the reply. Commit `146a1a4` keeps the encoded reply for an identical scan or page request. It authenticates each request and signs each reply again. The planner discovers live segments for each search and still verifies the returned answers. A reader outage still exercises the normal retry path.

The cache key includes the route and a SHA-256 digest of the complete request bytes. Changed segment names, row lists, order, footer versions or scan predicates produce different keys. Each node retains at most 512 replies within 8 MiB. Individual replies larger than 512 KiB bypass the cache. These limits are additional to the existing 64 MiB scan cache. No wire format, index format or user setting changed.

## Fresh loads

| Run | Queries | Queries/s | p50 ms | p95 ms | Before cleanup, queries/s | During ingest, p95 ms |
|---|---:|---:|---:|---:|---:|---:|
| Main 1 | 3,781 | 62.81 | 60.51 | 131.65 | 45.94 | 1182.88 |
| Fixed 1 | 14,608 | 243.16 | 16.92 | 26.17 | 133.95 | 1228.15 |
| Fixed 2 | 13,303 | 221.04 | 17.45 | 30.86 | 135.40 | 1280.49 |

Each run began with an empty store. The first four numeric columns measure the four-client window **after cleanup**. The fifth measures the same mix before old objects were swept. The final column uses two paced clients while the six writers are active, including the two reader outages. Search p95 during ingestion was 3.8% and 8.3% higher in the two fixed runs than in the one accepted main run. The live segment list changes as writers publish, which reduces opportunities for exact reuse. With only one isolated main load, these runs cannot establish a consistent effect during writes.

| Build, all accepted fresh loads | Queries | Queries/s | p50 ms | p95 ms |
|---|---:|---:|---:|---:|
| Main `d6f9184` | 3,781 | 62.81 | 60.51 | 131.65 |
| Fixed `146a1a4` | 27,911 | 232.09 | 17.15 | 28.71 |

Throughput is completed queries divided by combined elapsed time. Latency percentiles use the individual requests in the accepted windows. Only one fresh main run remained fully isolated. Other attempts overlapped host test activity and were discarded. For the primary comparison I used two unchanged indexes, tested on all three reader builds. This supplies two isolated windows per reader and controls for differences between independently built indexes. Execution timing starts after parsing and ends before client-side output and hashing. The throughput measurement includes that client work.

| Query | Main p50 ms | Main p95 ms | Fixed p50 ms | Fixed p95 ms |
|---|---:|---:|---:|---:|
| Total events | 15.74 | 43.38 | 6.24 | 17.93 |
| One event by ID | 27.87 | 57.09 | 15.89 | 26.94 |
| Most recent 100 AccessDenied hits | 91.60 | 129.94 | 19.41 | 30.65 |
| Most recent 100 CreateKeyPair hits | 106.94 | 145.25 | 18.97 | 32.18 |

## Same-index comparisons

Each row used a new set of three reader containers on the indicated cleaned index. I reversed the order of the builds for the second comparison. Main, the pre-fix branch and the fix see identical files within each comparison. The two fresh-load results reused here count only once in the query totals.

| Index | Reader | Warm queries/s | Warm p50 ms | Warm p95 ms | First 10 p50 ms | Repeated 10 p50 ms |
|---|---|---:|---:|---:|---:|---:|
| Main 1 | Main `d6f9184` | 62.81 | 60.51 | 131.65 | 3256.84 | 106.15 |
| Main 1 | Pre-fix `2603426` | 70.53 | 54.27 | 121.66 | 2369.38 | 82.87 |
| Main 1 | Fixed `146a1a4` | 250.13 | 16.93 | 23.96 | 3047.53 | 89.36 |
| Fixed 2 | Fixed `146a1a4` | 221.04 | 17.45 | 30.86 | 2177.78 | 38.55 |
| Fixed 2 | Pre-fix `2603426` | 88.10 | 44.33 | 93.67 | 2729.89 | 93.89 |
| Fixed 2 | Main `d6f9184` | 74.72 | 51.54 | 104.89 | 3755.57 | 86.49 |

On these two identical-index comparisons, the pre-fix reader served 79.32 queries/s against 68.76 on main. The fixed reader served 235.57 queries/s, 2.97× the pre-fix result. The previous run shared its host with the regression suite, so it could not isolate the effect of the code.

The first ten pages use ten different event names on fresh reader processes. The same clients then repeat those ten pages. The filesystem cache is not flushed. These small samples give context for cache misses. They are separate from the 60-second timing windows.

Across the three fixed-reader windows the reply caches served 193,248 hits with 0 misses. The largest end-of-window cache held 213,754 bytes on one node. One query can make several requests, and metadata-only counts need no scan request. This workload deliberately measures repeated searches. The speedup should not be applied to cache misses, ad hoc queries or continuously changing data.

## Ingestion, recovery and storage

| Run | Load s | Events/s | Write p95 ms | Engine call errors | Additional GB | Checksummed chunks | Searches |
|---|---:|---:|---:|---:|---:|---:|---:|
| Main 1 | 563.12 | 34,437 | 2812.90 | 1 | 2.196 | 2,434 | 7,284 |
| Fixed 1 | 523.54 | 37,040 | 2360.67 | 0 | 2.206 | 2,435 | 23,372 |
| Fixed 2 | 547.86 | 35,396 | 2509.62 | 0 | 2.205 | 2,435 | 22,163 |

Load time includes the injected failures and writer shutdown. It excludes forced compaction and cleanup. The write percentile measures full 16,000-event engine calls, while storage includes every object under the index and job prefixes after the sweep. GB uses decimal units.

Main 1 logged a transient “reservation vanished” on a surviving writer. The load recovered. The fixed runs had no engine call errors. Earlier changes on the branch address interrupted reads and lost publication reservations. The new reader cache does not change the write path.

Each load killed a writer together with a reader inside a scan, twice. One writer was interrupted before publication acknowledgment, the other after publication and before recording progress. The test supervisor started replacement containers. Trailgrep recovered leases and checkpoints and rerouted work. All six writers were restarted again after the load and wrote zero new events. No manual repair was used.

All three accepted loads recovered 19,392,070 events across 200 source objects. A source-file audit checked the complete multiset of event IDs. A second pass verified the ordered tuple of `eventID`, `eventName`, `eventTime` and `errorCode` at each original source ordinal. No IDs were missing or extra, and no audited tuples changed. This does not compare every JSON field.

Across 81,981 retained searches, including 60,750 timed warm searches, no query failed or returned a partial or inexact response. All post-load counts, top groups and page sizes matched expectations. The ordered fingerprints of all 13 page types matched across the three reader builds on each shared index. Intermediate counts during ingestion depend on publication timing.

## Test conditions and limits

- One ARM64 host running Docker Desktop with 10 CPUs. No cloud service or physical multi-host cluster was used. The local repository S3 stand-in ran on an internal Docker network. The source was 23,892,234,520 raw bytes in 200 gzip files totaling 2,509,185,597 bytes.
- All builds used 8,000-row chunks, automatic compression and eight scan workers on each of three readers. Each used its own Rust library. Automatic codec choices can differ across revisions. The six writers used 64 partitions and 30-second leases.
- After compaction, integrity audits and the normal cleanup interval, a new set of readers ran the ten page checks twice and one warm-up sequence. Four closed-loop clients then rotated through the four queries for 60 seconds. The harness ran the integrity audits separately. The monitor detected no active test suite during the retained windows.
- The harness checked for other Docker containers and active host test commands before each trial and approximately every eight seconds during it. All 403 samples from the accepted trials were clear. It excluded 7 trials with flagged samples, including one stopped early. Sampling cannot detect every short-lived process. Sleeping day-old processes reporting zero CPU did not count as active tests.
- The local regression run passed 307 tests covering the cluster, fanout, cold reads and chunk slices. This included response authentication, stale data after writes and recreation, ordering, short replies, memory limits, concurrent fills and reader failure.
