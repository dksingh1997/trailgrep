# 24 GB Docker test with paired writer and reader failures

27 December 2026 · [Aggregate measurements](chunk-engine-24gb-deflate.json) · [Earlier synthetic comparison](chunk-tradeoffs.md)

Both builds recovered all **19,392,070 events** after two paired kills per build. Across **19,047 queries**, including 3,730 extra control queries, there were no failed, partial or inexact responses. The tests used a host supervisor to replace killed containers. Normal lease recovery finished the data load without operator repair or a manual replay. **Main had an additional writer exit with code 1** despite the complete job state.

## Comparison with main

The branch used **16,000 rows, DEFLATE and eight scan workers per reader**. Main used 8,000 rows, automatic compression and the same eight workers per reader. Changes are relative to main. The two workloads ran once each on the same machine.

| Metric | Main `d6f9184` | Branch `ba52b31` | Change |
|---|---:|---:|---:|
| Load including failures, seconds | 548.48 | 537.06 | -2.1% |
| Events/s | 35,356 | 36,108 | +2.1% |
| Raw MB/s | 43.56 | 44.49 | +2.1% |
| 16k write p50, ms | 1,710.91 | 1,640.51 | -4.1% |
| 16k write p95, ms | 2,727.14 | 2,371.59 | -13.0% |
| 16k write maximum, ms | 9,103.24 | 50,261.30 | +452.1% |
| Search p95 during writes, ms | 1,416.35 | 1,376.93 | -2.8% |
| After cleanup, repeated queries/s | 63.69 | 61.46 | -3.5% |
| Repeated p50, ms | 59.31 | 61.24 | +3.3% |
| Repeated p95, ms | 129.78 | 130.44 | +0.5% |
| First ten page queries p95, ms | 4,848.58 | 6,755.77 | +39.3% |
| Additional storage after cleanup, MB | 2,197.48 | 2,170.73 | -1.2% |

**Recommendation.** Keep 8,000 rows and automatic compression as the default for search-heavy workloads. The 16k DEFLATE run saved 26.75 MB in total and reduced write p95 by 13%. It also processed 3.5% fewer warm queries per second and had two write calls over 39 seconds. The higher p95 for first-use searches is a warning from ten samples. Main readers on the identical 16k index reached 4.77 seconds for that p95, so these runs cannot attribute the slower first-use result to the layout. Keep 16k DEFLATE opt-in pending repeated tests of long writes and uncached queries.

Main already included the branch commits at test time. It also contained other changes to receipt handling, timestamp processing and query parsing. This comparison measures the two deployable combinations. It cannot isolate the effect of compression or chunk size alone. A same-index reader control follows below.

**Long writes.** Each build had 17 successful calls over five seconds. Only the branch crossed ten seconds. Writer 5 took 39.59 s and 50.26 s on two full batches, starting 212.6 s and 455.2 s into the run. Neither call was an injected writer pause. The cause was not isolated.

## Recovery and integrity

Each run started six independent writers and three readers. On the first fault, writer 0 paused before acknowledging its 40th write and reader 2 paused inside an active scan RPC. On the second, writer 1 paused after the 90th successful engine call, before the runner recorded progress, and reader 3 paused inside a scan RPC. The supervisor issued one Docker kill command for each pair. All eight targets exited with code 137. It started a replacement writer immediately and a replacement reader about eight seconds later. Two readers stayed up throughout each outage.

| Build | Time into load, s | Writer state | Interrupted RPCs | Rerouted searches | Chunks moved | Slowest rerouted search, ms | Checkpoints clear by, s |
|---|---:|---|---:|---:|---:|---:|---:|
| Main | 101.1 | Before receipt | 2 | 3 | 392 | 2,298.1 | 41.7 |
| Main | 219.8 | Published before progress | 2 | 2 | 361 | 3,419.0 | 54.5 |
| Branch | 89.3 | Before receipt | 2 | 3 | 224 | 1,056.7 | 33.8 |
| Branch | 215.5 | Published before progress | 2 | 2 | 206 | 3,574.3 | 41.4 |

The last column shows how long after the kill command returned the observer first saw all tracked pending entries clear. For the first kill the observer tracked the paused writer’s segment and saw the receipt voided. For the second it tracked every pending segment in the kill snapshot, which can include other writers. These are observation bounds. Reassigned chunks include retries by searches issued during the outage. Every affected search returned an exact result.

| Check | Main | Branch |
|---|---:|---:|
| Source objects completed | 200 / 200 | 200 / 200 |
| Job failures, partial objects, outstanding objects, held leases | 0 / 0 / 0 / 0 | 0 / 0 / 0 / 0 |
| Pending checkpoints after completion | 0 | 0 |
| Successful engine calls / full 16k calls | 1,230 / 1,184 | 1,230 / 1,184 |
| Engine call errors / rejected events | 1 / 0 | 0 / 0 |
| Unexpected writer exits | 1 | 0 |
| Events added on a six-writer restart | 0 | 0 |
| Missing / extra IDs across all files | 0 / 0 | 0 / 0 |
| Missing / duplicate or unexpected positions / changed four-field digests | 0 / 0 / 0 | 0 / 0 / 0 |
| Load-time searches including 12 fault probes | 613 | 599 |
| Total own-build queries including load | 8,145 | 7,172 |
| Failed / partial / inexact queries | 0 / 0 / 0 | 0 / 0 / 0 |
| Stable count, group, page size or repeat fingerprint mismatches | 0 | 0 |

**Write-call exceptions.** One replacement writer on main reported `reservation vanished` after 1.37 seconds. The branch recorded no write-call errors. The transient reservation exception arose while verifying a pending marker in `IndexBucket._reserve_receipt`. The writer continued and the job finished successfully. The raw log check in the JSON retains this exception. The evidence does not establish the cause or show that a different codec prevents it.

**Separate main process failure.** Writer 5 reported an incomplete object body, reading 538 of 1,043 bytes. Its range retry returned HTTP 416. The supervisor stopped the benchmark after checking writer exits. Before any further writer started, the persisted job held all 200 expected per-file totals and no pending entries. The resumed session checked status first, then all six writers processed zero new objects and events. The original nonzero exit remains an operational failure even though the data recovered. The logs do not identify the object or establish whether the stand-in, mount or client caused the short read.

The full audit ran after normal compaction. It compared every file’s complete multiset of stored or reconstructed event IDs with IDs from the source ordinals. A second check tracked each file position exactly once and compared SHA-256 digests of eventID, eventName, eventTime and errorCode against the source reference. All 200 decompressed files matched the reference SHA-256 values. The field audit covers those four fields only. All live chunk CRCs and row counts passed.

During ingestion, each response was checked for errors, exactness, partial flags, sensible row counts and nondecreasing match totals per client and query type. There was no independent count for each instantaneous snapshot. Once stable, the checks used source totals, 45,000 CreateKeyPair matches, 1,209,880 AccessDenied matches, the top ten event-name counts, and an internal ID selected from each index. The verifier fingerprinted returned pages across repeats on the same physical index.

## Concurrent search

Cells show median / p95 in milliseconds and sample count. The last column compares p95. The last four rows break down the warm mix after cleanup. Four closed-loop clients each issued one request at a time for 60 seconds. A cycle contained count all, CreateKeyPair, AccessDenied and an internal ID lookup. Both term searches returned the latest 100 rows. Timings include the final drain for throughput.

| Workload | Main | Branch | Change |
|---|---:|---:|---:|
| During ingestion, two paced clients | 138.7 / 1,416.3 (601) | 127.6 / 1,376.9 (587) | -2.8% |
| Additional fault probes | 309.2 / 2,859.5 (12) | 249.0 / 2,612.8 (12) | -8.6% |
| Before cleanup, repeated mix | 64.2 / 131.6 (3,598) | 81.1 / 149.3 (2,776) | +13.4% |
| After cleanup, new event-name pages | 3,534.9 / 4,848.6 (10) | 3,709.6 / 6,755.8 (10) | +39.3% |
| Same ten pages immediately repeated | 93.5 / 144.8 (10) | 87.1 / 156.8 (10) | +8.3% |
| After cleanup, repeated mix | 59.3 / 129.8 (3,830) | 61.2 / 130.4 (3,693) | +0.5% |
| Count all | 15.6 / 42.5 (958) | 14.0 / 41.4 (923) | -2.5% |
| Event by internal ID | 27.2 / 55.0 (957) | 37.8 / 64.0 (923) | +16.3% |
| CreateKeyPair, latest 100 | 104.5 / 144.8 (958) | 101.3 / 147.9 (923) | +2.2% |
| AccessDenied, latest 100 | 92.9 / 132.7 (957) | 92.0 / 136.9 (924) | +3.1% |

Before cleanup, main and branch completed 3,598 in 60.15 s and 2,776 in 60.20 s respectively, or 59.82 and 46.11 queries/s. After cleanup they completed 3,830 in 60.13 s and 3,693 in 60.09 s. The latter window recorded 2,772,543 hits, 0 misses and 0 shared scans on main and 1,502,240 hits, 0 misses and 0 shared scans on the branch. This repeated mix benefits from cached scans.

The stand-in still handled 2.00 LIST requests and 0.062 GET requests per warm search on main, versus 2.00 LIST and 0.028 GET on the branch. These are counter deltas over the entire steady window divided by completed searches. Network round trips could materially affect these figures on a remote object store.

For first-use pages, four clients split ten distinct eventName filters against new reader processes. The immediate repeat used the same terms. With ten samples the p95 is the maximum. No host filesystem cache was evicted. Main readers then ran against the branch’s exact cleaned index as a separate control.

| Same 16k DEFLATE index | Branch readers | Main readers |
|---|---:|---:|
| First ten pages, p50 / p95 ms | 3,709.6 / 6,755.8 | 3,039.0 / 4,766.6 |
| Same ten repeated, p50 / p95 ms | 87.1 / 156.8 | 80.8 / 98.7 |
| Warm repeated mix | 61.46 queries/s at 130.4 ms p95 | 61.67 queries/s at 131.4 ms p95 |

### Sequential queries before cleanup

Eight rounds per build. The JSON includes each first query after restarting the readers, plus per-query distributions under load. The main readers here were newly started after the writer exit. Branch readers had already served mixed traffic. Treat this phase as diagnostic.

| Search | Main p50 / p95 ms (n) | Branch p50 / p95 ms (n) | p95 change |
|---|---:|---:|---:|
| Count all | 7.9 / 10.0 (8) | 16.0 / 19.4 (8) | +93.2% |
| Event by internal ID | 15.9 / 29.7 (8) | 31.7 / 47.4 (8) | +59.9% |
| CreateKeyPair, latest 100 | 53.8 / 63.1 (8) | 62.6 / 67.8 (8) | +7.6% |
| AccessDenied, latest 100 | 42.6 / 1,995.3 (8) | 52.0 / 257.3 (8) | -87.1% |
| Filtered AccessDenied count | 15.2 / 754.5 (8) | 23.1 / 251.9 (8) | -66.6% |
| Top ten event names | 1,668.3 / 4,515.0 (8) | 1,532.2 / 2,519.8 (8) | -44.2% |

## Storage

The source occupied 23,892,234,520 bytes of JSON and 2,509,185,597 bytes as gzip. GB and MB use decimal units. The swept totals measure every file under the index and ingest prefixes. They exclude the source, local caches, replication, object versioning and filesystem allocation overhead.

| Component | Main | Branch | Change |
|---|---:|---:|---:|
| Live chunks, count | 2,434 | 1,226 | -49.6% |
| Chunk payloads | 1,877,122,545 | 1,895,772,758 | +1.0% |
| Token index | 317,946,898 | 272,507,407 | -14.3% |
| Footers and framing | 248,878 | 124,173 | -50.1% |
| Live segment bytes | 2,195,318,321 | 2,168,404,338 | -1.2% |
| Non-live segment bytes after sweep | 1,802,531 | 2,081,335 | |
| Job and auxiliary objects, bytes | 361,700 | 246,979 | |
| Additional bytes after cleanup | 2,197,482,552 | 2,170,732,652 | -1.2% |
| Additional as share of JSON | 9.197% | 9.086% | |
| Gzip plus searchable index | 4,706,668,149 | 4,679,918,249 | -0.6% |
| Highest sampled additional bytes | 4,605,519,502 | 6,255,906,637 | +35.8% |
| Final compaction time, s | 4.20 | 16.77 | +299.3% |

The byte counts include the uncommitted data file from the first kill where it remained on disk. That file accounted for 1,802,531 bytes on main and 2,081,335 bytes on the branch. The one-hour stale-file threshold had not elapsed. The temporary footprint includes replaced segments held for the reader grace period. Sampling roughly every ten seconds gives a lower bound on peak bytes. Main’s final compaction ended 238 seconds after writer exit, versus 25 seconds for the branch. The gap gave more old main segments time to age out, so peak and pre-cleanup comparisons have different timing. A normal sweep ran after at least 305 seconds from compaction. A post-sweep query pass and the clean-index benchmarks checked that results remained stable.

The branch wrote 14,050 raw DEFLATE streams and no LZMA2 streams. Chunk payloads also contain a separate uncompressed area. Of 1,226 chunks, 1,184 had exactly 16,000 events. One contained 16,035. The compactor joins whole tail chunks until it reaches the target, so the final chunk can exceed the 16,000-row target. Main used 10,287 LZMA2 and 7,995 raw DEFLATE streams. Main’s maximum was 9,621.

## Test conditions and limits

- Local Docker Desktop, Linux arm64, 10 CPUs, native decoder, local image, repository S3 stand-in, no external traffic. This run did not measure AWS S3 latency, charges, cross-host failover, storage loss or loss of every reader.
- Two new indexes, the same 200 gzip objects made from ten sets of 20 CloudTrail samples, 64 partitions, six single-worker writers, 30-second leases, 16,000-event batches, three readers with eight scan workers each. Engine code came from the named Git commits. Main’s unrelated working-tree changes were excluded.
- Write latency measures completed engine calls. Ingestion throughput includes startup, interruptions, recovery and drain through writer exit. Final compaction and verification are separate. Two background clients paused 1.5 seconds after each query. Their rate reflects the client pauses.
- Query latency measures execution including planning and search-node calls. It excludes parsing, result conversion, public API overhead and client startup. Percentiles use the median and nearest-rank p95. A single run per build cannot establish a repeatable small difference.
- The initial branch launcher timed out during the planned reader shutdown because it used the original container names. Both paired recoveries, the writer restart and the ID scan had already passed. The field audit completed before the launcher exited. The cold-reader and cleanup phases resumed on the same verified bucket after the main writers exited. Main’s post-load session used fresh readers because of the writer exit. For the closest comparison, use the after-cleanup windows where both builds started with fresh readers. No indexed data or checkpoints were repaired.
