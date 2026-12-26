# Trailgrep chunk engine reliability and performance

Local test on 26 December 2026 · single tenant · Docker Desktop · repository S3 stand-in

**Decision.** The recovered index contained every expected event ID exactly as many times as it appeared in the source. The full-scale writer failure required a one-time reconciliation on the older build. The final engine automatically recovered two smaller fault-injected loads, one after repeated compaction and another during overlapping writer and reader failures. A fresh full-scale failure test of the final revision is still needed before promising unattended recovery to customers. Broad searches remain the main performance constraint.

| Result | Measured value |
|---|---:|
| Source | 19,392,070 events in 200 files, 23.892 GB JSON |
| Missing / extra event IDs on the recovered full load | 0 / 0 |
| Additional storage after cleanup | 2.190 GB, 9.17% of raw JSON |
| Full load, including interruption and recovery | 23.01 minutes, 14,048 events/s, 17.31 MB/s raw |
| Successful 16,000-event calls, p50 / p95 | 3.86 / 8.83 seconds |
| Main ingestion workload | 470 completed searches, 0 query errors, 8 partial responses |
| Steady reads, four concurrent clients | 41 completed, 0.637 queries/s, 0 partial, 0 errors |

## What happened in the full load

1. Six independent writers shared 64 partitions. Three search containers ran two workers each. Two clients issued mixed queries throughout ingestion. The committed source snapshot for this load was 62942a1. Later changes were tested separately.
2. The harness killed writer 0 after its ninth successful engine call, before normal progress was recorded. It launched a replacement. A reader was also killed in flight. Three affected searches reassigned work and produced exact answers.
3. The job reached 197 completed files with 19,120,070 events recorded in job state. All six surviving writers eventually exited with an unresolved receipt. The interrupted batch had been merged repeatedly. Its original segment, receipt and immediate replacement were gone. The old generation of chunk IDs could not establish publication. A separate transient false deletion warning occurred on one write and was retried.
4. Before resuming, a run-specific verifier checked the source ETag, index generation, absence of retention and deletion activity, then compared the complete multiset of stored IDs for that object against ordinals 0 through 43,999. Exactly 44,000 matched, including all 16,000 disputed events. Only that receipt was accepted on this evidence. The normal runner then wrote 256,000 remaining events across three files. Recovery added 79.99 seconds from the initial fleet stop. No raw state file was edited.
5. The final job reported 200 done, zero left, zero failed, zero partially ingested, zero rejected. The independent verifier decoded every live chunk and compared the stable event IDs per file, including multiplicities. The 200 source counts came from decoding all original gzip files independently. This detects duplicates even if a missing ID offsets them. It does not compare every payload field byte for byte.

## Storage budget

All GB and MB values are decimal. The segment subtotal already includes the three rows above it. The source gzip files remain in storage.

| Component | Bytes | GB | Share of raw JSON |
|---|---:|---:|---:|
| Original JSON, uncompressed | 23,892,234,520 | 23.892235 | 100.0000% |
| Stored gzip source, 200 files | 2,509,185,597 | 2.509186 | 10.5021% |
| Encoded event chunks | 1,876,659,515 | 1.876660 | 7.8547% |
| Token and word indexes | 312,762,535 | 0.312763 | 1.3091% |
| Segment headers, footers and framing | 190,781 | 0.000191 | 0.0008% |
| **Live segment subtotal** | 2,189,612,831 | 2.189613 | 9.1645% |
| Other index objects | 264,094 | 0.000264 | 0.0011% |
| Ingest job, leases and state | 35,190 | 0.000035 | 0.0001% |
| Additional segment bytes still present | 0 | 0.000000 | 0.0000% |
| **All additional stored bytes after sweep** | 2,189,912,115 | 2.189912 | 9.1658% |
| **Gzip source plus all additional storage** | 4,699,097,712 | 4.699098 | 19.6679% |

The live set contains 17 segments and 2,434 chunks. Immediately before forced compaction, 30 live segments used 2,190,797,265 bytes. Compaction took 3.76 seconds. Physical storage immediately afterward was 2,756,567,244 bytes because retired objects remain for readers during the 300-second grace period. The largest sampled physical footprint was 2,972,465,090 bytes. Sampling began partway through ingestion at ten-second intervals. This is a lower bound on peak storage.

For this exact corpus the additional stored footprint equals 87.28% of the original gzip bytes, or 112.9 bytes per event. It estimates object payload in S3 with the same engine settings. Version history, replication, minimum billable object sizes, request fees, network transfer and reader caches are outside this figure. The observed temporary peak is useful for budgeting compaction overhead. Real S3 behavior and pricing were not measured.

The full index was originally written using the earlier chunk identifiers. Reopening it with the final code preserved its size. As a cross-check, the new-format combined-failure run wrote 2,389,223,452 raw bytes into 218,265,223 live segment bytes across 252 chunks. Those segments contain 187,902,410 bytes of chunks, 30,340,212 bytes of token index and 22,601 bytes of framing and footer data. This smaller measurement excludes job metadata and retired objects.

## Read performance

Times are **milliseconds**. Parentheses give the sample count. Percentiles use nearest rank. With eight samples per query, p95 is the observed maximum. One-client runs used already running readers with warmed caches. Stable results were checked against the source counts, a known ID and the top ten event names.

| Search | Matches | One client p50 / p95 | Four clients p50 / p95 | During writes p50 / p95 |
|---|---:|---:|---:|---:|
| Count all events | 19,392,070 | 9.80 / 10.82 (8) | 17.03 / 24.54 (10) | 103 / 642 (177) |
| Known event ID | 1 | 24.99 / 44.18 (8) | 45.58 / 84.50 (9) | — |
| Count errorCode=AccessDenied | 1,209,880 | 684 / 777 (8) | — | 853 / 6,692 (30) |
| CreateKeyPair, latest 100 | 45,000 | 3,214 / 3,691 (8) | 10,626 / 12,274 (11) | 3,726 / 26,238 (117) |
| AccessDenied, latest 100 | 1,209,880 | 2,928 / 3,088 (8) | 12,013 / 20,377 (11) | 3,515 / 18,993 (118) |
| Top 10 event names by count | 19,392,070 | 3,900 / 4,637 (8) | — | 2,834 / 18,266 (28) |

- One planner sent 48 sequential searches in 87.81 seconds, or 0.547 queries/s. All 48 completed exactly. Four independent planners then ran without pacing for a 60-second issue window and drained outstanding work. Measured throughput includes the drain, 64.33 seconds overall. Each planner held one request in flight.
- During ingestion two clients slept 1.5 seconds between answers, delivering 0.366 queries/s. The pacing limits this workload. The four-client pressure test omitted grouped queries and filtered counts, so the two mixes cannot be compared directly. Counts and exact-ID queries are much faster than retrieving frequent terms. The main workload recorded eight partial responses during publication or compaction. The mixed results use the engine’s exactness flag because the corpus changed while queries ran. Partial responses must be surfaced and retried when exactness matters.
- Query time covers engine execution, planning inside execute, network traffic to search nodes and merging. It excludes starting Docker, parsing the query text, serialization to a user interface and client network transit. The engine requested up to 100 recent hits and calculated total matches. Metadata-only counts did not contact a worker.
- The exact ID came from a prior hit. The other queries used the index selector for flaws with count-all, CreateKeyPair, AccessDenied, errorCode=AccessDenied followed by count, and count by eventName sorted descending with the first ten groups. The leading group was RunInstances with 13,231,050 events. The 45,000 CreateKeyPair and 1,209,880 AccessDenied results also match the independently counted fields for these data.

### Full-index restart check on 4a47b74

Six fresh writers ran against the completed job while three fresh readers served queries. All 6 writers reported zero new events and no errors. The latest planner returned 12 exact answers out of 12 queries. These are two individual timings per shape. Reader processes were fresh for the first pass. The host and storage caches may still have been warm. A small isolated write workload overlapped these checks.

| Query | First pass, ms | Repeat, ms |
|---|---:|---:|
| Count all events | 8.53 | 7.37 |
| Known event ID | 60.16 | 20.35 |
| Count errorCode=AccessDenied | 891 | 968 |
| CreateKeyPair, latest 100 | 7,321 | 3,874 |
| AccessDenied, latest 100 | 4,490 | 3,706 |
| Top 10 event names by count | 7,372 | 4,643 |

## Write performance and recovery

| Run | Source events | Wall time | Events/s | Missing / extra IDs | Mixed searches completed / partial / errors |
|---|---:|---:|---:|---:|---:|
| Pilot, early fixes | 19,392,070 | 1,152.4 s | 16,828 | 0 / 0 | 478 / 0 / 0 |
| Main full load, 62942a1 | 19,392,070 | 1,380.4 s | 14,048 | 0 / 0 | 470 / 8 / 0 |
| Crash before receipt, 2fd2604 | 1,939,207 | 233.1 s | 8,319 | 0 / 0 | 57 / 37 / 0 |
| Crash before receipt, ea0e8ba | 1,939,207 | 344.1 s | 5,635 | 0 / 0 | 202 / 49 / 0 |
| Two publication crashes, 4a47b74 | 1,939,207 | 128.8 s | 15,060 | 0 / 0 | No mixed client |
| Writer and reader crash, 4a47b74 | 1,939,207 | 103.2 s | 18,787 | 0 / 0 | 107 / 38 / 0 |

The full job completed 1,230 successful calls, 1,184 of them full batches. Across successful calls of every size, p50 was 3.78 s, p95 was 8.69 s, p99 was 13.69 s and the maximum was 35.74 s. These are engine-call timings including synchronous maintenance and pre-publication checkpoints. They exclude input parsing and the later job-progress write. End-to-end ingestion throughput includes process startup, reading files, parsing, scheduling, retries and the verified recovery.

The pilot used a working snapshot before 62942a1. It encountered two transient false deletion messages but recovered automatically. The pilot planners were stopped at the end of ingestion. Only completed requests are counted. Test suites and smaller isolated fleets ran concurrently during portions of the full loads, so their rates are observations under contention. The runs are unsuitable for attributing rate differences to one code change.

### Reader failures

| Phase | Query | Failed worker calls | Chunks reassigned | End-to-end time | Exact |
|---|---|---:|---:|---:|---|
| During ingestion | CreateKeyPair, latest 100 | 1 | 189 | 5.493 s | True |
| During ingestion | AccessDenied, latest 100 | 1 | 92 | 3.996 s | True |
| During ingestion | Top 10 event names by count | 1 | 232 | 4.440 s | True |
| Stable corpus | Top 10 event names by count | 1 | 812 | 4.688 s | True |

A failed worker call is distinct from a failed client query. The planner retried on the surviving readers. The stable-corpus drill also compared the returned groups to independently computed counts. All services ran locally in isolation.

### Writer failures

- **Before receipt.** On 2fd2604 the job recovered all 1,939,207 events. Two grouped queries during the gap took 40.02 and 53.86 seconds. Two additional in-flight planners exceeded the 90-second shutdown allowance and were terminated. Their unanswered requests are excluded from completed-response statistics.
- **After the query and scheduling changes.** On ea0e8ba, the repeat before-receipt crash produced 49 explicit partial responses among 202 completions. The first exact result from a search started after the kill arrived 66.21 seconds after the kill. Two later partials appeared during ongoing publication. The three partial grouped searches took 1.21 to 1.89 seconds. All three restarted writers reported zero additional events. The recovery sample is small, with varying CPU contention.
- **After repeated compaction.** The final test on 4a47b74 killed two writers after publication, forced compaction after each kill and swept with a zero-second grace period to deliberately erase old objects. The first interrupted segment, its receipt and its direct replacement reference were all absent. The live chunk origins proved its publication. Four replacements used ordinary recovery without the special reconciliation script. The evidence includes both checkpoints, the lineage inspection and restart counts. All three writer restarts added zero records.
- **Combined failure on 4a47b74.** Four writers and three readers started a fresh 20-file load. Writer 0 was killed after checkpointing and before the receipt. A replacement started, then reader 2 was killed about two seconds later and restarted after ten seconds. Two affected searches reassigned 2 and 17 chunks. They returned partial results because the writer checkpoint was still unresolved. Both planners exited normally. Of 107 completed searches, 69 were exact, 38 partial and 0 errors. The first exact result from a search started after the kill arrived 33.84 seconds after the writer died. All 1,939,207 IDs matched. Three additional writers then reopened the job and added zero events. Full-batch p50 and p95 were 2.04 and 2.81 seconds.

The companion file [chunk-engine-fleet-recovery.json](chunk-engine-fleet-recovery.json) contains sample counts and aggregate results for all six runs. The tables identify separate engine revisions because the fixes were made during testing.

## What changed in the engine

| Failure point | Fix and remaining behavior | Local commit |
|---|---|---|
| Concurrent creation, deletion and repair | Serialize bucket creation with a lease and conditional generation checks. Validate publication evidence and preserve deletions and retention decisions through repair. An unresolved publication makes affected reads partial. | `43d4857` |
| Writer dies after publishing but before saving progress | Save a per-file checkpoint before issuing a receipt. A replacement resolves the pending batch before advancing or replaying. Cover worker synchronization and lease loss. | `62942a1` |
| A listing omits index settings | Check the object directly and retry an inconsistent listing before reporting that a successful write was lost. | `a966a2c` |
| Same-timestamp pagination skips hits when writers repeat chunk IDs | Include the immutable origin and chunk ordinal in new sort keys. Keep reading legacy cursors and mixed old and new chunks. | `a29be49` |
| The local test store presents inconsistent lists during mutation | Synchronize object publication with listing and propagate scan failures from the repository S3 stand-in. | `8006284` |
| Standalone, watch or spawned process dies around publication | Persist pending progress in SQLite before publication. Synchronize the worker and parent through a private pipe. Validate abrupt process termination on both sides of the receipt. | `2fd2604` |
| A missing receipt forces a slow grouped query | Run the aggregate over the visible snapshot in the engine. Keep the partial flag so a lower bound cannot be mistaken for the complete count. | `f6c3f9b` |
| Work on new partitions delays recovery of interrupted files | Prefer partitions carrying pending checkpoints when reclaiming work. Unexpired leases still impose a delay. | `ea0e8ba` |
| A merge retires a receipt while a reader is selecting work | Reuse the visible segment set for that request. Recheck publication separately if the original record was retired during the read. | `1b9886f` |
| Successive merges erase the direct record of an acknowledged batch | Recognize the original segment identity retained in surviving new-format chunk IDs from the same generation. If evidence is insufficient, stop and preserve the checkpoint. | `4a47b74` |

### Read-window regression

The larger chunk IDs also increased a 48-chunk test segment’s compressed footer to roughly 1,740 bytes. The old test assumed the footer, trailer and slice directory would fit in a 1,600-byte range. That path now needs two extra requests. Commit `3016e00` checks both the short range and a 2,304-byte range that still fits the directory. The production default remains 256 KiB. The 71-case focused footer rerun passed across the local, simulated S3 and simulated Azure backends. The three long-running exhaustive search comparisons also passed in a separate invocation that loaded the earlier test definitions. That invocation used the original short-range assertions, which failed in the six cases covered by this fix.

## Test scope and reproducibility

- Machine and software used here were a Mac16,7 host with 14 CPU cores and 48 GiB of memory, a Docker Desktop VM with 10 CPUs and 33,601,642,496 bytes of memory, Linux arm64, Python 3.12.16, the local Trailgrep image and the native Rust library. Readers and writers shared a private loopback network with the repository object store, with external networking disabled. No artificial S3 delays or rate limits were applied.
- The repository benchmark multiplier made ten copies of the 20 local FLaws CloudTrail gzip objects with rewritten identifiers and account numbers. The replicated workload has repeated event shapes and values, which may improve compression and cache reuse. It represents one tenant. The query source was the indexed CloudTrail data. The input oracle decoded the source files separately. The top-ten reference scales the counts in one complete copy by ten.
- Full-run settings were the lean chunk engine, an 8,000-event target, up to 256 chunks per merged segment, a 300-second grace period, 64 partitions, one worker per writer, 16,000 events per batch and a 30-second lease. The repeated-compaction test used a 60-second lease and a zero-second grace period specifically to force loss of stale evidence.
- Focused regression tests covered concurrent bucket creation, write failure and retry, receipt loss, interrupted SQLite and spawned workers, deletion and retention, stale listings, ID collisions, pagination, reader snapshots, distributed aggregation and repeated compaction. The final focused regression run passed 314 tests. Other overlapping runs included 337 query tests, 80 cluster and crash tests and 10 local store tests. These counts overlap and are not a combined total.
- The focused review rerun passed 34 cases and deselected two outdated probes. One replayed an entire partially accepted Quickwit request without honoring the accepted prefix. The other hooked an obsolete deletion path. Corresponding current tests check accepted-prefix handling and deletion on both sides of commit. No live Quickwit or OpenSearch service was queried. Two long broad-suite runs were stopped, so there is no complete repository-wide pass. The footer test suite now explicitly re-exports its shared parametrized fixture. Ruff checks for E4, E7, E9 and F pass on all Python files changed since the starting commit.
- The measurements use isolated code snapshots. The separate in-progress tenant layout changes in the shared checkout were excluded from the fleet. The machine-readable results include individual revision labels, sample sizes, exit codes, percentiles, audit totals, failovers, pending-state evidence and storage inventories.

## Remaining risks and release checks

1. **Unattended recovery at full scale needs another fresh load.** The full failure happened on an earlier implementation. The final version reopened the full store and was tested on new smaller loads. Historical data without surviving lineage can still require explicit reconciliation. When the outcome is unknown, preserve the checkpoint and verify the source identity, generation and event IDs before any replay. Absence of a segment alone cannot prove a successful write.
2. **Readers can report partial results.** Retries recovered the injected reader loss when peers were available. A writer interrupted between data publication and its receipt can leave visibility uncertain until takeover. An exact-results client should inspect the partial flag and retry with a bounded deadline. Track the partial rate, oldest pending checkpoint, expired leases and unanswered requests.
3. **Broad searches saturate this local setup.** Returning a small page while computing all matches still requires substantial work. Benchmark the real query mix with enough samples, define a latency target, and profile scan, decompression, merge and scheduling costs before sizing a service. Measure cold reads separately.
4. **One host limits the failure model.** This exercise covered abrupt process and container loss, reader reassignment, overlap with ingestion, restarts and forced compaction. It did not simulate loss of the only storage service, a network partition between hosts, a regional outage, object-store throttling, corruption of all publication evidence, or production access controls. No claim of zero remaining bugs, guaranteed availability or production S3 performance follows from this run.
