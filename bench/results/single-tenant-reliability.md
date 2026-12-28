# Trailgrep single-tenant reliability and performance

27 December 2026 · [Aggregate measurements](single-tenant-reliability.json) · [Previous main and 16K runs](chunk-engine-24gb-deflate.md)

> **Which builds these are.** The commit ids in this report are those of the
> machine it was measured on, not of the public repository. "Main `d6f9184`" is older
> than the public `main`: it lacks the value grouping of filters and the DEFLATE
> setting that were merged with pull request 4. No build measured here had the chunk
> writer in Rust, which was written on another branch at the same time, and the reply
> cache of the search nodes came after ([Warm search](warm-search-24gb.md)). The tree
> with all of it together was measured on 24 GB afterwards
> ([build by build](chunk-engine-24gb-branches.md)). Since this report
> the thresholds of the Compose controller are options, a worker of an ingest node can
> be told to tidy before it answers (`TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE=0`), and
> the library makes index keys only where it writes the chunks.

**Both 24 GB loads recovered 19,392,070 events from 200 files.** Across 15,552 fleet queries there were no reported failures, partial results or inexact answers. Each run killed two writers and two readers. Every surviving writer and replacement exited successfully. A restart of all writers read no new objects and wrote no events.

**Recommendation.** Retain 8,000 rows and automatic compression for the general single-tenant configuration. The 16K layout saved 24.92 MB on this input and ingested 11.2% fewer events per second. It also needed more temporary storage. The branch improved the maximum write latency compared with the prior 16K run, but 16K p95 and overall load time both regressed. Rerun on the target storage and CPU limits before changing defaults.

## What changed

| Priority | Implementation | Evidence and boundary |
|---|---|---|
| P0 | Restart torn mutable checkpoint reads from byte zero. Re-read the complete body and tag together when a receipt read breaks. Reject inconsistent resume metadata. | Coverage includes changed versions, invalid ranges and permanent short bodies. The retry budget is two additional reads. Already-consumed source streams cannot switch versions. |
| P0 | After a successful exclusive reservation, retry a missing read twice. Keep the original conditional publication check. | A cancelled reservation stays cancelled. A persistently missing or unverified reservation still fails safely. |
| P0 | Dedicated writers queue housekeeping only after the durable receipt and index identity check. Coalesce work per index and drain it on normal shutdown. | The maximum observed maintenance times in the two runs were 16.73 s and 29.92 s, respectively. The maximum full 16K DEFLATE write was 12.44 s against 50.26 s previously. A process kill can interrupt maintenance. Later passes retry it. This does not establish the cause of every historical stall. |
| P1 | Batch ASCII tokenization and CRC-32 keys in Rust. Retain the Python path for Unicode, embedded NUL values and older native libraries. | Two alternating 12-pair microbenchmarks checked all 74,466 keys for equality. The Python medians were 60.3 and 63.8 ms. The native medians were 16.9 and 19.0 ms. These measure token work only. |
| P1 | Authorize an explicitly named index before probing it, reuse its listing throughout the query, and skip the root catalog listing. | Warm queries went from about two LISTs to one. Wildcards still enumerate permitted indexes. |
| P1 | Allow independent cold downloads to overlap while sharing in-flight chunk and token ranges. | Same-index comparisons below. A failed prefetch releases waiters. The normal demand read still checks the data. |
| P1 | Add a same-address waiting API process and periodic verified SQLite recovery copies. | Process failover and snapshot recovery were tested locally. Host or disk failure still requires restoring a copy. |
| P2 | Add a bounded Docker Compose scaling controller for one reader or writer service at a time. | An isolated Compose project scaled readers 1 → 2 → 1 and restored the writer minimum 1 → 2. The dry run left the fleet alone. |

## Comparison with historical controls

The 8K run used `7bc1e15`, including the Rust writer, background maintenance, resume checks and named-index optimization. The 16K run used `3b0b15d`, including the concurrent cold downloads and additional tagged-read retry. Both used the same native library. The historical controls were measured on this host in an earlier run. The numbers describe complete configurations. They cannot isolate the effect of changing a single setting.

| Metric | Main 8K auto, d6f9184 | New 8K auto | Earlier 16K DEFLATE, ba52b31 | New 16K DEFLATE |
|---|---:|---:|---:|---:|
| Full load with both failures, s | 548.48 | 553.96 | 537.06 | 623.48 |
| Events/s | 35,356 | 35,007 | 36,108 | 31,103 |
| Raw MB/s | 43.56 | 43.13 | 44.49 | 38.32 |
| 16,000-event write p50, ms | 1,710.91 | 1,677.71 | 1,640.51 | 1,862.64 |
| 16,000-event write p95, ms | 2,727.14 | 2,480.00 | 2,371.59 | 2,768.66 |
| Slowest full write, ms | 9,103.24 | 8,209.36 | 50,261.30 | 12,437.94 |
| Writes over 5 s, all sizes | 17 | 4 | 17 | 9 |
| Search p95 while ingesting, ms | 1,416.35 | 1,123.54 | 1,376.93 | 1,479.94 |
| Repeated queries/s after cleanup | 63.69 | 71.83 | 61.46 | 48.92 |
| Repeated p50, ms | 59.31 | 52.41 | 61.24 | 78.25 |
| Repeated p95, ms | 129.78 | 118.21 | 130.44 | 170.54 |
| Store LISTs per repeated query | 2.001 | 1.001 | 2.001 | 1.001 |
| Store GETs per repeated query | 0.062 | 0.041 | 0.028 | 0.035 |
| Additional bytes after sweep | 2,197,482,552 | 2,202,813,587 | 2,170,732,652 | 2,177,894,112 |

A separate forced compaction after the six-writer restart took 20.73 s for 8K and 86.43 s for 16K. This delay is excluded from the ingestion measurements.

Write latency covers the engine ingestion call. File reading, decoding before the call, waiting for partition ownership and final worker shutdown contribute to the overall load time. The write percentiles use full 16,000-event batches. Rates use decimal MB. The two mixed clients pause 1.5 seconds between searches. The repeated benchmark uses four clients sending another query as soon as each previous query completes, for 60 seconds. It benefits from cached scans.

| Repeated query | 8K p50 ms | 8K p95 ms | 16K p50 ms | 16K p95 ms |
|---|---:|---:|---:|---:|
| Total count | 11.73 | 32.50 | 14.50 | 43.21 |
| Event ID | 22.90 | 48.87 | 43.18 | 82.61 |
| Newest AccessDenied page | 80.33 | 119.91 | 121.87 | 178.23 |
| CreateKeyPair page | 93.63 | 131.05 | 130.06 | 185.07 |

## Same-build reader check

After both loads and sweeps, I ran the same reader build (`3b0b15d`) against each cleaned store, 16K first and 8K second. Each test started three fresh readers, checked ten distinct pages twice, warmed the four-query mix, then used four clients for 60 seconds. The timed requests below all returned exact counts and complete responses. Each query with a result page returned a stable ordered fingerprint within its layout. These extra requests are separate from the 15,552 fleet queries.

| Layout | Timed requests | Queries/s | p50 ms | p95 ms |
|---|---:|---:|---:|---:|
| 8K auto | 3,706 | 61.68 | 63.64 | 133.96 |
| 16K DEFLATE | 2,937 | 48.64 | 76.87 | 168.27 |

There was one timed repeat per layout. Use this table for a comparison at the same reader revision. The earlier fleet table records performance during the original test sequence.

The same-build 8K repeat was 3.2% below historical main in throughput and 3.2% higher in p95 latency. The first 8K run was faster than main. The additional check does not establish a sustained warm-throughput improvement. The host was also running the web test suite, and a local page check started near the end of the 8K window.

### What differed between the two indexes

I reproduced the ordered Docker page hashes locally for all 13 queries with rows on each layout. Each rank had the same event timestamp across both loads. For every ID appearing on both pages, all fields matched except for the expected difference in `_ingest_time`. The engine breaks timestamp ties using index sequence. Two independent parallel builds can assign those numbers differently. Nine of the twelve 100-row pages contained the same set of IDs. The other three shared 94, 92 and 58 IDs respectively. All membership differences were tied at the final timestamp on the page. Do not rely on the same order or page boundary for tied events across independent rebuilds. The separate ID audits covered the entire corpus.

## Crash and recovery evidence

The launcher waited until the writer reached the indicated publication boundary and a specific reader was inside a real scan. It killed that pair in one Docker command. The test supervisor started a replacement writer immediately and a replacement reader about eight seconds later. The two other readers stayed available. No manual replay, checkpoint edits or index repairs were used.

| Run | Writer state | Interrupted scans | Rerouted queries | Chunks reassigned | Slowest reroute, ms | Pending state cleared by, s |
|---|---|---:|---:|---:|---:|---:|
| 8K auto | Before receipt | 1 | 2 | 247 | 1,225 | 51.77 |
| 8K auto | Published before progress | 1 | 2 | 464 | 3,088 | 39.30 |
| 16K DEFLATE | Before receipt | 2 | 2 | 104 | 1,764 | 43.59 |
| 16K DEFLATE | Published before progress | 2 | 2 | 160 | 5,424 | 50.05 |

Checkpoint times are observation bounds measured from the kill command returning. The first observer follows the paused reservation. On the second kill it follows every pending segment in the snapshot, including other concurrent writers when present. Reroute counts include requests during the outage. Process replacement is the supervisor's responsibility. Lease takeover, receipt resolution, checkpoint recovery and reassignment of work happen in Trailgrep.

| Integrity check | 8K auto | 16K DEFLATE |
|---|---:|---:|
| Queries during ingestion, including drills | 633 | 661 |
| Queries after ingestion | 8,433 | 5,825 |
| Total queries | 9,066 | 6,486 |
| Failed queries | 0 | 0 |
| Partial queries | 0 | 0 |
| Inexact queries | 0 | 0 |
| Wrong stable match totals | 0 | 0 |
| Unstable result pages | 0 | 0 |
| Rows missing from ID audit | 0 | 0 |
| Extra rows in ID audit | 0 | 0 |
| Changed field tuples | 0 | 0 |
| Checksummed chunks | 2,434 | 1,227 |
| Events written by restarting all six writers | 0 | 0 |

All 200 input objects were rechecked against the independent SHA-256 manifest. Each audit compared the full multiset of expected event IDs by source file. A separate pass compared the SHA-256 digest of the ordered tuple of `eventID`, `eventName`, `eventTime` and `errorCode` for each source-file ordinal. These checks cover the row identity and four fields. They do not compare every field of each original JSON object.

During ingestion the checks covered failures, completeness flags and regressions of observed totals per client. The exact intermediate totals depend on concurrent publication. After ingestion the checks also compared known source counts, top groups, page lengths and stable page hashes.

## Storage above the input

The source is 23,892,234,520 raw bytes or 2,509,185,597 bytes in gzip files. The final additional storage is 9.22% and 9.12% of raw input respectively. The measured difference between the two layouts is 24.92 MB. During compaction the store can temporarily hold both old and replacement segments.

| Bytes | 8K auto | 16K DEFLATE |
|---|---:|---:|
| Compressed chunks | 1,894,202,991 | 1,896,514,105 |
| Token index | 306,554,294 | 279,744,739 |
| Live segment footers and framing | 222,523 | 125,361 |
| Unpublished segment still within the safety interval | 1,495,868 | 1,272,579 |
| Index metadata, receipts and other auxiliary objects | 302,719 | 202,127 |
| Writer job state | 35,192 | 35,201 |
| Total additional storage | 2,202,813,587 | 2,177,894,112 |
| Index plus original gzip files | 4,711,999,184 | 4,687,079,709 |
| Highest sampled additional storage | 4,717,621,470 | 5,238,109,606 |

Physical totals include every object under the index and job prefixes after a normal sweep at least 305 seconds after compaction. The sample peak is a lower bound from ten-second samples and explicit inventories. The totals exclude reader caches, filesystem block allocation, version history and replication.

The first paired kill left an unpublished segment inside the one-hour safety period. Separate copies of each index were used to simulate two hours of aging for only the abandoned segment and its cancellation receipt. The ordinary bucket sweep reclaimed 1,495,876 and 1,272,587 bytes on those copies. Live segment sizes, segment counts and the total event count were unchanged. No simulated cleanup was applied to the measured stores.

## Cold reader comparison

Three rounds of each reader build ran against the same read-only snapshot of the 8K index. The order was earlier, candidate, candidate, earlier, earlier, candidate. Each round started three fresh reader processes with empty application caches. Four clients shared ten distinct first-page searches on `eventName`, then immediately repeated them. Every returned page had the same ordered fingerprint across builds. The host filesystem cache stayed warm.

| Reader revision | Pass | Samples | p50 ms | p95 ms | Total GETs |
|---|---|---:|---:|---:|---:|
| 7bc1e15 | first | 30 | 4,820.41 | 9,569.33 | 9,119 |
| 7bc1e15 | repeat | 30 | 193.96 | 298.73 | 438 |
| 3b0b15d | first | 30 | 3,178.50 | 6,837.26 | 8,466 |
| 3b0b15d | repeat | 30 | 123.17 | 211.39 | 438 |

In this comparison the median fell 34%, p95 fell 29% and first-pass GETs fell 7%. The main table above uses warm sustained queries. The 8K fleet's first-page window overlapped the last preliminary reader comparison, so the cold table uses a separate series after both fleets stopped. The JSON includes the preliminary results for transparency. Cold latency varies with cache placement, storage speed and host contention. A lower median alone does not establish a universal improvement.

## Regression tests

The local pytest run covered **27,714 passing tests** and **24 skipped tests**. The run excluded 53 tests marked as integrations. The Rust suite passed all 36 tests.

The Python tests ran in parts. I split the remaining modules into three groups and counted the overlapping engine tests once. Three documentation checks initially failed because the command and option lists were stale. The updated checks and a new native-key benchmark test passed. The web test wrapper initially failed during concurrent benchmarks and test runs, with timeouts and an unexpected authentication refresh in the role test. Both web wrapper tests passed when run separately with the original timeouts and assertions.

## Local operation and limits

- [Process failover](../../docs/site/operations/running-more-than-one.md) uses `trailgrep serve --failover` on both peers with the same local POSIX directory and address. An isolated Linux test killed the active process and verified the same authenticated endpoint, a new lease holder, a saved database row and SQLite integrity. Recovery took 31.173 s with unstable host identity and 0.944 s using the Linux boot ID and PID namespace. These are individual observations. Open requests may need retrying.
- [Recovery snapshots](../../docs/site/operations/backup-and-restore.md) use `backup --every` with an explicitly replaceable target outside the data directory. A deliberately failed generation preserved the previous archive. The next verified snapshot restored the later database write. Keep the secret key and index separately. Restoring after host loss is manual, and recent metadata can be lost.
- [Compose scaling](../../deploy/docker/README.md) defaults to observation. With `--apply`, three hot samples add a replica, six quiet samples remove one, and a cooldown limits churn. Memory pressure and incomplete telemetry pause decisions. This does not provision machines.
- The test used Docker Desktop on one ARM64 host, a repository S3 stand-in, private internal bridge networks and separate container addresses. Six ingest nodes each ran one worker across 64 partitions with 30-second leases. Three readers each used eight scan workers. No public endpoint, cloud service, remote cluster or physical multi-host deployment was tested. Different machines, independent clocks, real S3 throttling and network partitions remain unverified.
- The local Python regression suite shared the machine during parts of the tests. Historical runs used a shared network namespace. Interpret small throughput differences cautiously. Re-run the token benchmark in a checkout with the native library built using `PYTHONPATH=src python3 -m bench.harness.chunk_tradeoffs writer-keys`.
