# Trailgrep concurrent search and automatic recovery

26 December 2026 · local Docker Desktop · chunk engine `f3a8b11`

**The full load recovered automatically after two paired writer and reader crashes.** All 19,392,070 events were present exactly once at their expected file and position. All 685 searches during writes returned without errors or partial results, including the 6 that retried work on another reader.

On the same cleaned index, four concurrent clients completed **30.719 repeated queries/s**, up from 0.826. The p95 latency for that mix fell from 13,825.5 to 324.6 ms. First-time searches still took seconds. Their p95 improved, but their median rose by 5.5%.

Before cleanup, the four-client repeat workload reached **25.992 queries/s**, compared with 0.637 in the [previous full run](chunk-engine-fleet-recovery.md). The fresh-query comparison below separates new work from cache hits.

## Failure and integrity checks

| Check | Result |
|---|---|
| Fresh load | 200 files, 23.892 GB of JSON, 2.509 GB of gzip input |
| First paired kill, 105.83 s into ingestion | Writer 0 was stopped before its 40th receipt and reader 2 during a grouped search. Recovery cancelled the pending receipt and retried the batch. |
| Second paired kill, 247.69 s into ingestion | Writer 1 was stopped after its 90th successful engine call, before saving progress, with reader 3 in flight. The new lease holder resolved the existing publication. |
| Writer job | 200 done, 0 failed, 0 partial, 0 left, 0 rejected |
| Restart of six writers | Every writer returned success, zero objects processed, zero new events |
| Per-file event ID multiset | 0 missing, 0 extra, 0 unexpected files |
| Independent field audit | 19,392,070 checked, 0 missing positions, 0 duplicate or unexpected positions, 0 changed field tuples |
| Mixed traffic | 673 completed, 0 partial, 0 failed, 0 decreases in a client's repeated match counts |
| Additional fault probes | 12 completed, 0 partial, 0 failed |

The harness issued one Docker kill command per pair. Each targeted process exited with code 137. It started the replacement writer immediately and a replacement reader after eight seconds. The engine resolved both checkpoints through ordinary lease takeover. There was no operator reconciliation, manual state edit or replay script.

The ID verifier decoded every live chunk and compared complete per-file ID multisets against IDs derived from the original source ordinals. A separate pass decoded every gzip source file and compared a digest of **eventID, eventName, eventTime and errorCode** at each exact file and position with the indexed values. The first field-check pass could not map 44,000 rows because it read only the compressed source position. The corrected pass rechecked the full corpus and resolved 44,000 explicitly stored IDs from 2 files to the corresponding source positions. It does not compare every byte of each payload. Stable queries were checked against independent totals and top-ten groups. Returned pages were also fingerprinted to detect inconsistent IDs, values or ordering on repeats and between builds.

### Reader failovers

| Start after first writer, s | Search | Failed worker calls | Chunks reassigned | End-to-end ms | Exact |
|---:|---|---:|---:|---:|---|
| 105.70 | Top 10 event names | 1 | 161 | 865.2 | Yes |
| 106.98 | AccessDenied, latest 100 | 1 | 8 | 550.2 | Yes |
| 107.34 | AccessDenied, latest 100 | 1 | 8 | 181.5 | Yes |
| 247.55 | Top 10 event names | 1 | 360 | 1,939.0 | Yes |
| 249.22 | AccessDenied, latest 100 | 1 | 8 | 475.5 | Yes |
| 249.78 | CreateKeyPair, latest 100 | 1 | 8 | 1,586.3 | Yes |

In total the planner reassigned 553 chunks. During ingestion the exactness flag refers to each committed snapshot. The source was still growing, so there was no fixed expected total for every intermediate query.

## Four concurrent clients

All latencies in this section are **p50 / p95 in milliseconds**, followed by the number of samples in parentheses. The two builds ran the same four-query mix at one outstanding request per client for a 60-second issue window. Timing includes the final drain. The previous run completed 41 queries in 64.33 s. The new run completed 1568 in 60.33 s with 0 errors and 0 partial responses. Throughput increased by **40.78×** on this repeated workload.

| Search | Previous p50 / p95 | Current p50 / p95 | Previous / current p50 |
|---|---:|---:|---:|
| Count all | 17.0 / 24.5 (10) | 28.6 / 63.1 (392) | 0.59× |
| One event by ID | 45.6 / 84.5 (9) | 41.7 / 75.9 (392) | 1.09× |
| CreateKeyPair, latest 100 | 10,626.4 / 12,274.4 (11) | 299.3 / 411.9 (393) | 35.50× |
| AccessDenied, latest 100 | 12,012.9 / 20,377.0 (11) | 233.7 / 327.1 (391) | 51.39× |

The readers had already served the sequential query mix. Reader counters increased by 1,136,001 cache hits, 0 chunks joining in-flight scans and 0 fresh chunk scans during the pressure window. A cached count or candidate list still requires a current plan. The page contents are read separately.

### Fresh queries on the same completed index

For a separate comparison we started a fresh three-reader fleet for each revision, first the earlier code `d2a93c8` and then the new code. Four parallel clients issued ten distinct equality searches for the ten most frequent event names, asking for the latest 100 events and exact totals. Each set was repeated once. The completed index was mounted read-only. There were ten samples in each cell, so p95 is the largest observation. Host filesystem caches may have been warm. This smaller workload has a different mix from the four-query pressure test.

| Pass | Previous p50 / p95, ms | Current p50 / p95, ms | Previous queries/s | Current queries/s |
|---|---:|---:|---:|---:|
| First request for each term | 7,047.3 / 14,253.7 | 7,435.6 / 7,796.2 | 0.43 | 0.57 |
| Repeat on the same reader fleet | 6,450.9 / 15,487.1 | 219.9 / 701.8 | 0.48 | 9.17 |

Fresh-query throughput increased by 33.0% and p95 fell by 45.3%. The median increased by 5.5%. Broad first-time searches still take seconds. The biggest improvement is on repeated traffic, where readers can reuse immutable scan results.

### Same-index pressure test after cleanup

The earlier four-client comparison includes older measurements taken while different numbers of retired segments were still visible in the object listing. In that test, count-all latency increased from 17.0 to 28.6 ms at the median. To control for index layout, we also ran both builds against the **same cleaned index**, using a new reader fleet per revision and one warm-up pass over all six query types. Each version then ran the same four-client mix for 60 seconds plus drain. Values are p50 / p95 in milliseconds, with sample counts in parentheses.

| Search | Previous p50 / p95, ms | Current p50 / p95, ms |
|---|---:|---:|
| Count all | 7.6 / 28.4 (13) | 8.8 / 23.1 (462) |
| One event by ID | 23.2 / 47.9 (12) | 23.5 / 37.6 (461) |
| CreateKeyPair, latest 100 | 7,155.4 / 9,864.3 (14) | 257.2 / 344.3 (463) |
| AccessDenied, latest 100 | 9,253.4 / 15,906.6 (13) | 227.7 / 302.2 (463) |

The earlier build completed 52 requests at 0.826 queries/s. The new build completed 1,849 at 30.719 queries/s, a 37.21× increase. The p50 / p95 for the mix changed from 6,819.9 / 13,825.5 ms to 125.4 / 324.6 ms. All responses in both passes were exact. The two broad searches accounted for most of the gain. Count and ID lookup medians rose slightly, while their p95 latencies fell.

## Sequential reads and mixed traffic

| Search | Previous sequential p50 / p95 | Current sequential p50 / p95 | First pass with restarted readers, ms |
|---|---:|---:|---:|
| Count all | 9.8 / 10.8 (8) | 15.1 / 18.5 (8) | 18.5 |
| One event by ID | 25.0 / 44.2 (8) | 30.9 / 45.7 (8) | 44.8 |
| CreateKeyPair, latest 100 | 3,213.7 / 3,690.6 (8) | 183.3 / 210.3 (8) | 4,270.0 |
| AccessDenied, latest 100 | 2,928.2 / 3,088.1 (8) | 97.6 / 834.1 (8) | 1,668.9 |
| Count errorCode=AccessDenied | 684.0 / 777.4 (8) | 22.1 / 647.2 (8) | 785.3 |
| Top 10 event names | 3,899.8 / 4,636.9 (8) | 1,788.2 / 3,122.6 (8) | 4,999.5 |

All three initial cold-reader launches hit Docker name conflicts while the prior containers were being removed. The planner served all 12 queries locally, with no reader RPCs, errors or partial responses. Its first CreateKeyPair and AccessDenied queries took 8.53 and 6.86 seconds. These observations are kept separate from the cold-reader column. We repeated the check with distinct container names, verified three healthy readers with empty scan caches, and ran two rounds. The independent field audit overlapped the fresh-reader rerun.

The sequential test uses one client and eight samples per search. The first pass after a restart shows an individual observation per query, with later queries benefiting from any earlier reads. The ten additional distinct filtered-count queries returned the expected totals. A final six-query check after cleanup verified the same answers.

| Search during ingestion | Previous p50 / p95, ms | Current p50 / p95, ms |
|---|---:|---:|
| Count all | 103.5 / 642.1 (177) | 30.4 / 87.8 (252) |
| CreateKeyPair, latest 100 | 3,726.1 / 26,237.8 (117) | 546.7 / 1,571.1 (168) |
| AccessDenied, latest 100 | 3,515.1 / 18,993.0 (118) | 283.1 / 692.1 (169) |
| Count errorCode=AccessDenied | 852.6 / 6,692.2 (30) | 143.8 / 287.6 (42) |
| Top 10 event names | 2,834.3 / 18,266.1 (28) | 2,210.9 / 3,365.8 (42) |

Two clients paused 1.5 seconds between responses during ingestion. They completed 1.061 queries/s, compared with 0.366 previously. The previous mixed workload returned eight partial responses among 470 searches. A count of every event can use the segment footers without contacting a worker. The query timer covers engine execution, planner work, reader RPCs and merging. It excludes parsing, starting Docker and presentation to a caller.

## Write performance

| Metric | Previous full load | Current full load |
|---|---:|---:|
| End-to-end wall time | 23.01 min | 10.66 min |
| Events/s | 14,048 | 30,314 |
| Raw MB/s | 17.31 | 37.35 |
| 16,000-event call p50 / p95, ms | 3,863.9 / 8,828.4 | 2,097.2 / 3,130.4 |
| All successful calls p50 / p95, ms | 3,779.7 / 8,693.9 | 2,085.0 / 3,130.4 |

The new run recorded 1,230 successful engine calls, including 1,184 full batches, with 0 logged call errors. The interrupted call before publication has no completed latency sample. Engine-call latency includes checkpointing and synchronous maintenance. End-to-end throughput includes parsing, startup, stalls and automatic recovery. The older full run used `62942a1` and needed operator reconciliation. Host load, segment layout and fault timing varied between runs, so the differences cannot all be attributed to the code changes.

## Storage

| Object payload | Bytes | Decimal GB | Share of raw JSON |
|---|---:|---:|---:|
| Raw JSON | 23,892,234,520 | 23.892235 | 100.0000% |
| Gzip source | 2,509,185,597 | 2.509186 | 10.5021% |
| Encoded chunks | 1,876,232,140 | 1.876232 | 7.8529% |
| Token index | 317,166,638 | 0.317167 | 1.3275% |
| Segment framing and footers | 244,379 | 0.000244 | 0.0010% |
| Other index objects | 338,342 | 0.000338 | 0.0014% |
| Ingest job and state | 35,199 | 0.000035 | 0.0001% |
| Segment bytes outside the live set | 1,710,825 | 0.001711 | 0.0072% |
| **All additional bytes** | 2,195,727,523 | 2.195728 | 9.1901% |
| **Gzip source plus all additional bytes** | 4,704,913,120 | 4.704913 | 19.6922% |

The live set held 2,434 chunks in 18 segments. Forced compaction took 8.62 seconds. Physical additional storage was 4,087,516,406 bytes immediately afterward and 2,195,727,523 bytes after the 300-second grace period and cleanup. Samples taken every ten seconds reached 4,227,721,432 bytes during the run. This is a lower bound on temporary storage. The inventory includes 1,710,825 bytes for the cancelled pre-publication upload. Its void marker excludes it from search. It becomes eligible for cleanup after the one-hour stale-segment window, which is longer than the 300-second retirement grace period.

These are local S3-compatible object sizes. Real S3 network latency, billing minimums, versions, replication, request charges and local reader caches are excluded.

## Changes and test scope

- `e4eb07e` keeps exact counts while skipping page-key extraction for chunks that cannot enter the time-sorted page. It retains equal timestamps and falls back to a complete read if a batch fails.
- `eefbe9e` shares first-use worker pool creation. `248cc7f` shares in-flight scans, reuses immutable per-chunk results, keeps chunk placement stable when possible and retries incomplete reader replies. Each reader caches up to 64 MiB of encoded scan answers. This excludes active requests and Python object overhead.
- `f3a8b11` reserves receipts before segment visibility. Publication and cancellation compete on the same receipt version. Readers exclude pending writes from the committed snapshot. A missing receipt without other commit evidence still triggers a partial result. Stores without conditional replacement retain conservative behavior.
- The local regression selection passed 626 tests and the additional concurrency and bucket selection passed 65. The complete repository suite was outside this rerun. The separate tenant-layout draft was excluded from the test snapshot.
- The test ran one local Docker Desktop VM with 10 CPUs and 33,601,642,496 bytes of memory, the cached arm64 Trailgrep image, the native Rust decoder, and the repository S3 stand-in on an isolated network. Six single-worker writers shared 64 partitions with 30-second leases. Three reader containers used two worker processes each. A separate source audit and local tests overlapped parts of ingestion. The data consisted of ten rewritten copies of twenty FLaws CloudTrail files. Results apply to this local workload. A host outage, loss of the object store and cross-host network partitions were not simulated.

[Machine-readable measurements](chunk-engine-concurrent-recovery.json)
