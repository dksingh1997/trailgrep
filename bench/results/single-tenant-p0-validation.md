# Single-tenant P0 validation on 24 GB

Local branch `reliability/p0-production` based on `fix-ci`. The release comparison uses code from `aae775aebcc4` and baseline `1dd32782a481`. Later commits change the soak default, test coverage, documentation and evidence. See the [54-item checklist](single-tenant-p0-checklist.md), [per-run data](single-tenant-p0-validation.json), [local test instructions](../harness/regression.md) and [three-VM cloud runbook](../harness/three-vm-validation.md).

**Historical observations only.** These runs predate the stricter evidence gate.
The historical fleet reports lack the required revision and several fault checks.
The original soak jobs ended with failed status. These results cannot certify
a new revision. A current release verdict requires a new run of both monitored
plans and a completed soak. The comparison labels below describe the original
median-only gate.

Four failure runs completed 11,629 successful searches and 12 clean audits of 19,392,070 events each. In four paired crashes, both the reader and the writer returned to readiness automatically in 4.18–7.11 s from the first signal, or 4.71–7.81 s from the harness drill start. A separate TLS rehearsal on a local S3-compatible server passed 1,998 queries and both audits. Three native engine runs supplied eight-hour observation windows. The worst fault-window p95 reached 16.63 seconds. Real cloud and whole-VM behavior remain unverified.

## Performance against fix-ci

The main table uses pairs **4, 5, 6, 7, 8**, where the host monitor saw no other Docker containers on either side. It includes any brief host test or build activity flagged below. All changes are relative to the baseline. The comparison allows at most 5% degradation in each of the five metrics, with correctness required in every run. All four comparisons passed. Warm search improved across the subsets. The measured ingest change varies from −1.15% to +2.36%, so the data does not establish a consistent indexing speedup.

| Metric | fix-ci | P0 branch | Change |
|---|---:|---:|---:|
| Warm queries/s | 241.01 | 255.09 | +5.84% |
| Warm p95, ms | 27.33 | 26.29 | -3.81% |
| Ingest events/s | 36,020.28 | 36,869.68 | +2.36% |
| Full batch p95, ms | 2,230.59 | 2,167.76 | -2.82% |
| Stored index after sweep, GB | 2.2068 | 2.2045 | -0.10% |

### How host activity affected the comparison

The scheduled comparison alternated which revision ran first over seven pairs. An eighth pair increased the sample after unrelated containers stopped. Most of the first three baseline runs overlapped with 34 unrelated containers. Those containers exited during baseline run 3. The monitor counted other containers separately from test and build processes. Comparing a slow baseline during that transition with a quiet candidate can substantially overstate the ingest gain.

| Included pairs | Verdict | Warm rate | Warm p95 | Ingest rate | Batch p95 | Stored bytes |
|---|---|---:|---:|---:|---:|---:|
| Original seven | Pass | +4.22% | -3.87% | -1.15% | -1.40% | -0.10% |
| All eight | Pass | +5.40% | -4.87% | -0.43% | -1.51% | -0.10% |
| No other Docker containers | Pass | +5.84% | -3.81% | +2.36% | -2.82% | -0.10% |
| No detected overlap (6, 7) | Pass | +8.35% | -16.27% | +2.10% | -1.75% | -0.14% |

Each row compares the median of the per-run measurements. For latency this is the median of the per-run p95s. Positive is better for throughput and worse for latency or space. Each pair starts from a fresh index on each revision. The timing windows are serial across revisions. Sampling every eight seconds cannot exclude short background activity between samples. A host flag means the process sampler saw a test or active build, or failed to sample. The strict subset excludes the pair if either side had any such flag or another container. Small subsets should be treated as directional.

| Pair | Warm queries/s | Warm p95, ms | Ingest events/s | Batch p95, ms | Samples with other containers | Host flags |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 209.7 / 240.5 | 33.91 / 27.06 | 25,397 / 26,422 | 3,493 / 3,314 | 134 / 131 | 0 / 1 |
| 2 | 219.8 / 223.8 | 31.53 / 30.93 | 25,890 / 25,167 | 3,518 / 3,681 | 137 / 135 | 0 / 0 |
| 3 | 236.7 / 243.9 | 28.13 / 27.64 | 26,148 / 33,997 | 3,464 / 2,320 | 112 / 0 | 4 / 0 |
| 4 | 236.6 / 246.6 | 28.15 / 27.70 | 36,020 / 34,692 | 2,371 / 2,592 | 0 / 0 | 1 / 0 |
| 5 | 235.0 / 252.3 | 27.33 / 26.29 | 35,096 / 36,870 | 2,231 / 2,168 | 0 / 0 | 1 / 0 |
| 6 | 250.3 / 262.9 | 26.52 / 23.51 | 35,538 / 35,637 | 2,358 / 2,337 | 0 / 0 | 0 / 0 |
| 7 | 241.0 / 269.5 | 28.99 / 22.97 | 38,563 / 40,023 | 2,051 / 1,994 | 0 / 0 | 0 / 0 |
| 8 | 244.6 / 255.1 | 27.30 / 26.48 | 36,799 / 39,927 | 2,211 / 2,001 | 0 / 0 | 1 / 0 |

Cells show fix-ci / branch. Across the 8 branch runs, **192,832 queries** passed verification. The 8 baseline runs checked 181,422 more. Each timed run recorded two overlapping reader/writer kills and required exact reroutes and zero replay. All timed runs checked ID membership and the four selected event fields against the source. This includes both the quiet and contended runs.

### Branch latency and throughput with no other containers

| Search workload | Queries/s | p50, ms | p95, ms | p99, ms |
|---|---:|---:|---:|---:|
| Four warm clients after sweep | 255.09 | 16.85 | 26.29 | 34.95 |
| Four clients after compaction | 136.83 | 28.42 | 45.44 | 59.25 |
| Two paced clients during ingestion | 1.11 | 125.41 | 1,118.95 | 2,449.39 |
| First 12 queries after reader replacement | 0.96 | 31.86 | 5,314.39 | 5,314.39 |
| Sequential six-query mix | 6.29 | 22.83 | 774.73 | 1,106.90 |

The steady and pressure phases each run for at least 60 seconds. The warm workload rotates count, ID, recent and word queries. The sequential and initial mixes also include filtering and grouping. The initial p95 and p99 each select the maximum of 12 samples, and restarting readers does not flush the host's filesystem cache. The mixed clients pause between queries. Their rate describes observed traffic and cannot establish capacity.

The median full import took **526.0 seconds** including both interruptions, or **45.43 MB/s** of expanded input. Successful 16,000-event batch calls took **1,396 / 2,168 / 3,315 ms** at p50 / p95 / p99. These are writer-call measurements. The first full-count response on each client in the four fault runs arrived between 0.23 s and 6.58 s after the completion poll. That interval includes client pacing and differs from individual event freshness.

### Additional storage

The median post-sweep index was **2.2045 GB**, or **9.23%** of expanded input and **87.86%** of the gzip source. Keeping the original gzip files and the index takes about **4.714 GB** combined. Peak sampled index storage ranged from 4.678 to 5.200 GB across these runs. It was sampled every ten seconds, so an instantaneous peak can be higher.

One measured inventory near the median, from branch run 6, has 13 live segments and 2,434 chunks. The following rows add up without counting the containing segment twice.

| Index component | Bytes |
|---|---:|
| Compressed chunks | 1,894,269,293 |
| Word and token indexes | 308,554,215 |
| Segment footers | 222,594 |
| Retained segment bytes outside the live view | 1,143,873 |
| Other index metadata | 307,462 |
| Ingest job state and checkpoints | 35,185 |
| Total | 2,204,532,622 |

Compaction creates new segments while previous objects remain readable through the grace period. Budget for this temporary space in addition to the raw source. These measurements count logical object bytes and exclude replicas, cloud versions, incomplete uploads, provider overhead, API request charges, caches and local database backups. They are not a cloud cost estimate.

## What the tests exercised

Each full run read 200 verified gzip objects containing 19,392,070 events. The input expands to 23,892,234,520 bytes from 2,509,185,597 compressed bytes. The workload uses ten sets derived from 20 files, with identifiers rewritten in the additional sets. Its repetition and frequent event names affect compression and cache hit rates. The source oracle counted 1,209,880 AccessDenied events and 45,000 CreateKeyPair events.

The fleet used six writers, 64 partitions, 30-second leases, 16,000-event batches, three readers with eight scan workers each, two clients querying during ingestion, native chunk reads and writes, 8,000 rows per chunk and automatic compression. The standard plan also exercises a writer replacement and adds a third query client. The comparison used the same Linux native library on both revisions. A local Docker host provided ten logical CPUs and about 33.6 GB of memory. No provider account was used.

The source inventory and event ordinals detect omissions and duplicates even when event IDs repeat across input files. A second check covers eventID, eventName, eventTime and errorCode. Those checks do not certify byte-for-byte equality of every field. During ingestion, the tests check monotonicity and upper bounds. After ingestion they require convergence to known final counts and exercise ID, word, grouping and ordered-page queries. A partial, stale, unverified or failed answer fails the monitored checks. Final event counts are checked independently of successful search responses.

## Process failure and data integrity

| Latest-runtime Docker plan | Faults | Verified searches | Search p95 | Ingest time | Post-sweep index |
|---|---:|---:|---:|---:|---:|
| Automatic crash, first | 2 pairs | 2,010 | 2.23 s | 589.1 s | 2.204 GB |
| Automatic crash, repeat | 2 pairs | 2,082 | 2.68 s | 786.3 s | 2.202 GB |
| Standard, first | 33 | 3,646 | 2.45 s | 639.2 s | 2.210 GB |
| Standard, repeat | 33 | 3,891 | 2.71 s | 882.4 s | 2.208 GB |

All 11,629 measured answers were successful, exact and complete. There were no skipped drills, logged tracebacks or reprocessed events on idle restart. Four writer reports name an error, and each of those writers still ended with `ok: true`. In each automatic run one writer (`writer3` in the first, `writer4` in the repeat) reported `ValueError: the state of an ingest job cannot be read` for one part. In each standard run `writer4` reported a lost lease (`the lease of part N was lost`). The standard plan disconnects that writer for 50 seconds and pauses it for 55, longer than its 30-second lease. The historical verdicts passed with these reports in the logs. The current judge counts a lost-lease notice and fails a run on any other writer error, so it fails both automatic runs. Each run passed an independent audit of every event after ingestion, after compaction and after sweep. All 12 audits reported zero missing, extra or changed records in the checked fields. The standard runs interrupted two merges each. One extra verified request started after the first standard run's end marker. It is excluded from the table and timings.

The automatic plan killed the application processes in one reader and one writer together, then repeated on a different pair. Across the two runs all eight container restart counts advanced exactly once. From the first signal until both roles were ready took **4.48, 4.18, 7.11 and 6.92 seconds**. The largest gap between signals in a pair was 201 ms. Both planners returned verified results before, during and after each fault. These runs used Docker restart policies with no manual restart or editing of leases, receipts or checkpoints.

The standard runs exercised paused processes, disconnections, CPU starvation, memory constraints, worker death and stalls, simultaneous writer loss, reader loss including all readers together, store pauses and restarts, client interruption, rolling recovery and cleanup. Resource limits are not proof that the kernel killed a process for exceeding memory. When all readers were down, clients could use local fallback. A storage pause produced a 14.76 s search p95 in one run. Some requests outlast the pause. Deadlines longer than the tested interruptions help preserve availability. These runs did not isolate the store for an extended outage. A longer outage can return an explicit error.

The timed runs separately kill a writer before its receipt and another after publication but before progress is recorded. Each time they also kill a reader in a scan. They check exit 137, overlapping requests, interrupted work and exact reroutes. The controller launches replacement processes, with the replacement reader deliberately delayed about eight seconds. The separate automatic plan is the evidence for restart behavior.

## Local three-host rehearsal

The [three-VM runbook](../harness/three-vm-validation.md) was rehearsed using three groups of containers on one internal bridge. Private container IPs replaced host port forwarding. The rehearsal used a temporary CA, certificate validation, request signing and authenticated metrics. Metrics probes without the credential had to return 401. The local SeaweedFS endpoint used HTTP on that private bridge. It is a separate S3-compatible implementation from the Python store used for the timing and failure tables.

- All three conditional-write probes passed. Exactly one of four competing writers won each race. All 200 staged objects passed independent readback. No output was retained for the earlier MinIO attempt, so its outcome is unverified. Reject a store that fails this probe.
- While ingesting, the exercise killed one reader and two writers together on host B, then on C. All three processes on each host restarted once. Readiness checks took 4.50 s and 8.84 s including restart observation and authenticated probes.
- Both clients passed the checks before, during and after both faults. Across 1,998 answers the measured rate was 1.27 queries/s with pacing, p50 153 ms, p95 3.66 s and p99 8.29 s. The two 35-second fault observation windows contained 72 and 54 correct responses. The import took 1,061.75 s including startup and status polling.
- All files completed, no leases remained held, and idle replay wrote nothing. Both deep checks found 19,392,070 events and zero unresolved receipts. Compaction changed 26 live segments to 13 and 2,438 chunks to 2,436. The independent source audits both passed.

This rehearsal shares one kernel and Docker daemon. It does not validate a VM power loss, zone outage, provider-specific identity, network policy, request throttling or provider billing. Real Azure Blob, Amazon S3 and Google Cloud Storage runs remain deployment checks. The runbook provides separate instructions for each.

## Eight-hour native resource soak

The soak target changed from 24 to eight hours while these jobs were running. Each result below covers **the first continuous eight hours** through the first complete idle sample at or beyond 28,800 seconds. The checks used consecutive sample IDs, monotonic elapsed times, nonempty traffic in every cycle and exactly 128 acknowledged events per batch. The evaluator replayed all the rolling medians and checked the reported growth at each step. Each original 24-hour process was deliberately interrupted after its window was preserved. The original process reports record KeyboardInterrupt. The separate window verdicts and sample hashes in the JSON are the basis for this result.

| Engine snapshot | Pause per client | Duration | Idle samples | Events | Searches | Worst rolling RSS increase |
|---|---:|---:|---:|---:|---:|---:|
| Early integration | 0.5 s | 28,842 s | 464 | 13,625,856 | 110,466 | 13.03 MiB |
| d9196be | 2 s | 28,831 s | 464 | 3,682,304 | 28,768 | 33.17 MiB |
| c7cec1b | 1 s | 28,835 s | 464 | 7,109,888 | 56,607 | 41.95 MiB |

All three selected windows met the historical thresholds. None of the three original jobs completed successfully. With two writers and two readers in one persistent process, each cycle performed concurrent traffic, checked filtered and unfiltered counts before and after compaction, dropped the scratch index and measured after two idle seconds. The first three samples warm the process. Subsequent three-sample medians are compared with the first post-warmup median. Limits are 64 MiB RSS, two threads, four descriptors, four files and 4 MiB of scratch storage. All four non-RSS growth measures stayed at zero. The latest window ended at 32.14 MiB RSS with five threads and five open descriptors.

These are in-process native engine measurements on macOS. The latest window predates changes to network handling and scan-child supervision. Those paths require the process-level Docker tests above. This is limited evidence against sustained growth. It cannot establish the absence of leaks in a continuously running distributed service.

## Additional checks and issues found

| Local check | Result |
|---|---|
| Python-only core suite | 27,239 passed, 50 skipped |
| Native core suite | 28,733 passed, 27 skipped |
| Live chunk integration | 44 passed on each configuration, 12 skipped with Python and 9 with native |
| Web and site, each configuration | 145 Python, 662 web JavaScript and 11 site JavaScript tests passed |
| Native Rust | 60 tests passed |
| Revised soak configuration | All 10 focused tests passed, including the eight-hour default and override |
| Monitoring | Historical figures: Prometheus configuration, 17 main rules, three optional canary rules and alert test fixtures passed promtool. The monitoring directory now holds 20 main rules, four canary rules and 24 Grafana panels |
| Disk pressure | The historical 32 MiB drill did not measure ENOSPC inside a writer. Zero events while paused, 100 after space returned, 200 final, zero replay and zero held leases |
| Offline restore | Restored 96 snapshot events, resumed 47 pending and accepted 11 new events. Rejected injected damage to metadata, segment and checkpoint copies |

Core suites excluded the live tests, which ran separately. Both core runs reported a regex FutureWarning for a nested set in an enrichment test. The counts overlap across configurations. Quickwit was not exercised as a live service. This validation targets the built-in single-tenant engine.

Earlier stress runs found a shutdown race that released a connection slot twice and orphaned scan children writing to a dead parent. The fixes transfer ownership once and monitor the parent process. The final four failure runs were repeated after both fixes. Earlier three-pair timings also exceeded the budget, with one set showing warm throughput down 6.32% and warm p95 up 16.21%. Subsequent work reduced repeat discovery and polling, reused bounded reader connections, enforced private CA verification and kept response flushing inside admission. The matched comparison above uses the resulting runtime.

Before deployment, enable the intended TLS and credential configuration, verify the storage preconditions, run the provider-specific fault and restore steps, exercise real alert delivery, and supply an external supervisor for VM loss or an unresponsive whole process. A Docker health check alone cannot restart a hung host. Synchronous native work and already-started storage calls can run until the next cancellation boundary. The evidence here cannot guarantee uninterrupted service or rule out undiscovered bugs.
