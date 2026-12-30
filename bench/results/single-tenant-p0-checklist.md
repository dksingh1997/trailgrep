# Single-tenant P0 verification checklist

See the [measured local results](single-tenant-p0-validation.md) and [per-run evidence](single-tenant-p0-validation.json) for the implementation tested on this branch.

The baseline is `fix-ci` at `1dd32782`. This checklist maps each production requirement to a control and the evidence needed to accept it. A passing local test establishes the tested conditions only. The [three-VM procedure](../harness/three-vm-validation.md) covers the cloud steps that remain operator-run.

## Data and recovery

| P0 | Control | Acceptance evidence and limits |
|---|---|---|
| 01 | Avoid silent incomplete success | The API fails closed on an unresolved publication by default. It separately counts partial, limited and approximate answers. Check response metadata for user-requested scan limits. |
| 02 | Preserve acknowledged writes | Crash before publication and after a published batch. Confirm the receipt and checkpoint prefix yields the source inventory after resumption. Requires durable conditional object storage. |
| 03 | Avoid duplicates on replay | Run the idle fleet again. Require zero processed events, then check every source path and ordinal against the independent oracle. |
| 04 | Detect damaged segments, chunks and commits | Use `engine verify --deep` to traverse the live view, validate token bytes, decode chunks and check row counts. Corrupt or absent live data must fail verification. |
| 05 | Identify orphaned segments and unresolved receipts | Report the unresolved count in health, verification and the API. Do not auto-adopt unknown data. Recovery should establish producer intent before choosing repair. |
| 06 | Fence expired owners | Lease renewal checks expiration across delayed responses. Check that an expired owner cannot use late success as authority to publish. |
| 07 | Restore metadata and index | The offline restore drill checks a SQLite archive, copied index, pending checkpoints, resumed events and damage rejection. A coordinated stop is required. Cloud snapshot restore remains a separate exercise. |

## Resource bounds

| P0 | Control | Acceptance evidence and limits |
|---|---|---|
| 08 | Bound search concurrency | Planner and reader have separate FIFO admission gates. Check active and effective limits and 429 responses. |
| 09 | Bound search and ingest queues | Query waiting count, time and bytes are bounded. Ingest claimers share an input byte budget and stop claiming when pressured. No extra unbounded ingest queue is introduced. |
| 10 | Bound storage concurrency | Read and write permits remain held through consumption or closure. Lease renewal has reserved capacity. POSIX sharing applies to a common user and private temp directory. Account for separate containers separately. |
| 11 | Limit aggregation state | Charge retained arrays, nested query state and groups. Check rejection and budget release. These estimates do not bound every allocation in the process. |
| 12 | Act on memory pressure | Subtract inactive file pages from cgroup usage. Defer work on high working set or sustained CPU throttling. The container must expose meaningful limits. |
| 13 | Enforce query deadlines | Propagate a monotonic time budget across admission, discovery, node calls, warmup, worker waits and query stages. A synchronous native operation may complete before the next check. |
| 14 | Release abandoned work | Monitor disconnects without consuming pipelined requests. Cancel pending work, close remote calls and bound outstanding prefetch. TLS transport checks cannot detect every application-level half-close. |
| 15 | Protect disk space | Check data, state and scratch volumes before claiming or merging. The historical 32 MiB drill checked deferral, recovery and replay. Its writer ENOSPC flag was a constant. Rerun the updated drill for measured evidence. |
| 16 | Bound retries | Use timed admission, deadline-aware retry delays and bounded backoff. A watched job deliberately continues retrying recoverable failures. |
| 17 | Limit maintenance under load | Defer background merges under pressure, retain lease fencing and verify the live index through interrupted compaction and sweep. |

## Node failure and service continuity

| P0 | Control | Acceptance evidence and limits |
|---|---|---|
| 18 | Detect blocked readers | Probe stalled requests, reassign work and expire worker waits. Record cold and slow queries separately from liveness. |
| 19 | Detect writers that are alive but stalled | Supervise worker progress deadlines, including quiet polling intervals. Stop a worker with pending work and require recovery without manual checkpoint changes. |
| 20 | Check writer health in Docker | Compose probes the private writer listener. Docker health alone cannot restart an unhealthy running process. Use a supervisor for whole-process or VM stalls. |
| 21 | Distinguish liveness and readiness | Use separate health and readiness paths. Active pressure or a stalled worker should affect readiness while the process remains reachable. |
| 22 | Replace failed workers | Test killed workers, bounded restart attempts and concurrent cancellation during replacement. A stale request must not retire a healthy replacement pool. |
| 23 | Reduce load during overload | Reject queued requests after the limit, trim planner capacity and stop new writer claims before exhausting resources. |
| 24 | Preserve leases and release capacity | Check reserved renewals, contention counters, no leases held while paused and no stuck slots after timeout, failure or process exit. |
| 25 | Lose a reader and writer together | Use separate 35-second outages and automatic application-crash tests. The automatic test requires Docker restart counts, successful readiness and exact results. |
| 26 | Survive storage interruptions | Pause, restart and isolate the store in a disposable network. Outages longer than the deadline may cause explicit failure. Never treat incomplete data as a complete answer. |
| 27 | Drain on shutdown | Exercise graceful termination separately from SIGKILL. Stop claiming, close listeners and pools, then require an idle restart to do no work. |

## Observability

| P0 | Control | Acceptance evidence and limits |
|---|---|---|
| 28 | Protect reader and writer scrapes | A separate bearer credential protects metrics. Exercise missing, wrong and valid tokens, plus HTTPS on both roles. |
| 29 | Show per-node resources | Track CPU use, quotas and throttling, working set, memory limits, OOM events, disk and inodes, network and process descriptors. Missing kernel counters remain unavailable. |
| 30 | Report capacity and work | Scrape configured, effective, active, queued and rejected work. Check per-reader admission and per-writer configured, busy and stalled workers. |
| 31 | Quantify search latency and rate | Use outcome counts, queue and execution histograms plus per-query client timings. Separate initial cold queries, steady state and mixed workloads. |
| 32 | Quantify ingest latency and rate | Record committed events, bytes and batch timings. Report a batch latency separately from time to first searchable event. |
| 33 | Detect backlog and freshness loss | Track queued objects and bytes, oldest pending age and progress. The optional independent canary needs a dedicated source and scheduled execution. |
| 34 | Inventory index and chunks | Check verified counts, segments, chunks, live bytes, metadata and state. Report current object bytes separately from retained cloud versions. |
| 35 | Measure caching | Observe per-reader cache occupancy and activity. Compare warm and cold windows while checking correctness on both. |
| 36 | Measure storage | Record operations, outcomes, wait duration, transfer duration, retry and rejection counts. A remote call already in flight can finish after cancellation. |
| 37 | Observe durability | Watch lease renewal, contention, ownership loss, checkpoint failure and pending publication. Confirm failures on the node and in the audit. |
| 38 | Measure contention | Histogram planner and reader queue waits, storage permit waits, SQLite and local/bucket rewrite lock waits and hold times. |
| 39 | Measure recovery | Record uptime, replacement counts and recovery time for failed reader work and writer restarts. Use Docker or host monitoring for whole-node restarts. |
| 40 | Identify missing nodes | Preserve static target inventory. Use scrape success and per-role availability alerts. Do not delete failed nodes from discovery before diagnosing them. |
| 41 | Supply dashboards and alerts | The monitoring directory holds 24 Grafana panels, 20 main alert rules and four optional canary rules. The historical validation counted 18 panels, 17 main rules and three canary rules. Promtool exercises failure and healthy cases. External notification delivery needs deployment testing. |

## Security, leaks and validation

| P0 | Control | Acceptance evidence and limits |
|---|---|---|
| 42 | Monitor resource retention | Sample open handles, threads, RSS, scratch files and bytes at idle during the soak. Inspect drift over the whole run, including the tail. |
| 43 | Bound caches and scratch growth | Exercise bounded reader replies, cache eviction, stream closure, cancellation and cleanup. Compare temporary object growth before and after grace and sweep. |
| 44 | Avoid leaking secrets into telemetry | Bound metric labels and sanitize cloud URLs, handler errors and writer diagnostics. Never distribute raw environments or the test credentials. |
| 45 | Protect node traffic | Enable strict HTTPS with verified DNS/IP identities, separate request signing and independent scrape authentication. Internal TLS is opt-in for existing installations. |
| 46 | Validate configuration | Reject invalid queue and byte budgets, timeouts, watch limits, credentials and partial TLS settings. Verify that settings referenced in documentation exist in code. |
| 47 | Monitor the 24 GB benchmark | Require every expected reader and writer to be observed and verify three exact audits. Report missing scrapes and distinguish the stand-in from real S3. |
| 48 | Exercise mixed traffic | Keep two independent planners querying while writers ingest and ownership changes. Record observed throughput with client pacing. |
| 49 | Exercise resource and network faults | Test CPU quotas, CPU load, constrained memory, paused processes, disconnects, store restart and isolated disk pressure. A requested kill is not proof of an OOM. |
| 50 | Run at least 8 hours | Require a completed mixed resource soak with no threshold violations. Report elapsed time, scope and workload. A short clean sample cannot pass this gate. |
| 51 | Verify identities and counts | Independent source oracle, ordinal uniqueness and selected-field digests before and after maintenance. The field audit is narrower than a full payload comparison. |
| 52 | Check real S3 compatibility | Race conditional PUTs, verify tagged and range reads, reopen a small real index, stage and independently hash all 200 source files on a separate S3-compatible server. Real provider checks remain separate. |
| 53 | Validate critical failure signals | Compare observed interruption windows, authenticated node samples, status and audits. Exercise alert formulas with synthetic input. Confirm end-to-end paging separately in a deployed stack. |
| 54 | Enforce performance budgets | Compare matched runs against the exact base. The regression tool rejects missing correctness evidence and flags median performance changes outside the budget. Review isolation logs and individual results separately. |
