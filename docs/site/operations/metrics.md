---
title: Metrics
description: Scrape the counters and timings of a Trailgrep server in the Prometheus text format, with a credential, and know what each metric measures.
order: 12
---

# Metrics

`GET /metrics` answers with the server's counters, timings and current readings in
the Prometheus text format. Point the monitoring system you already run at it to graph
request rates and latency, ingest volume, queries, alerts, deliveries to alert
destinations, scheduler lag and whether the search engine answers. The
[health checks](health.md) say in words what is wrong; the metrics give the numbers
over time.

## The shortest example

Give the server a token, then scrape with it:

```bash
export TRAILGREP_METRICS_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

```bash
curl -s http://127.0.0.1:8280/metrics -H "Authorization: Bearer $TRAILGREP_METRICS_TOKEN"
```

Part of a real answer from the server code, after a few requests in a test:

```text
# HELP trailgrep_http_requests_total API and web app requests answered, by method, route pattern and status.
# TYPE trailgrep_http_requests_total counter
trailgrep_http_requests_total{method="GET",route="/v1/status",status="200"} 1
trailgrep_http_requests_total{method="GET",route="unmatched",status="404"} 3
trailgrep_http_requests_total{method="GET",route="unmatched",status="429"} 1
trailgrep_http_requests_total{method="POST",route="/v1/api-keys",status="201"} 2
trailgrep_http_requests_total{method="POST",route="/v1/api-keys",status="409"} 1
# HELP trailgrep_http_requests_rate_limited_total Requests answered 429 because a rate limit was reached, by bucket.
# TYPE trailgrep_http_requests_rate_limited_total counter
trailgrep_http_requests_rate_limited_total{bucket="anonymous"} 1
```

The whole answer in that test had 190 lines. The `curl` command was not run against a
listening server for this page; the tests call the same handler without a socket.

## Who may read it

The page is never open. A request needs one of two things:

| Credential | How | Good for |
|---|---|---|
| The metrics token | `Authorization: Bearer` and the value of `TRAILGREP_METRICS_TOKEN` | A scraper. The token opens this one page and nothing else |
| An API key or a session with `settings:read` | The usual `Authorization: Bearer tgk_...` header or the session cookie | A person, or a scraper when you prefer keys that expire and are audited by name |

A person who signs in also needs a [data scope](../admin/data-scope.md) that hides
nothing. The page is one for the whole server: it counts the alerts and the events of
every index. A role that reads a part of the data is refused with status 403 and
`"reason": "data_scope"`, whatever its permissions. The built-in indexes are a part of
the data: the page counts the alerts that the audit log made as well, so the role
needs `audit:read`, `usage:read` and `alerts:read` beside the index pattern `*`. The
metrics token is not tied to a role and reads the page as before.

Without either, the answer is the usual refusal:

```json
{
  "error": {
    "code": "unauthenticated",
    "message": "Sign in or send an API key."
  }
}
```

About the token:

- It comes from the environment only. The server refuses it in the configuration file,
  and `trailgrep config show` prints `(set)` in place of its value.
- It must have at least 16 characters. A shorter one stops the start.
- It is compared in constant time, and only as a bearer token on `GET /metrics`. Sent
  to any other path it is an unknown API key.
- Requests with the token count against the rate limit for callers without a
  credential, by address. The default of 120 requests a minute is far above what a
  scraper needs.
- To change it, set a new value and restart the server.

A scrape job for Prometheus, to show the shape. It was written for this page and not
run:

```yaml
scrape_configs:
  - job_name: trailgrep
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/trailgrep-metrics-token
    static_configs:
      - targets: ["trailgrep.example.com"]
```

## What is measured

Requests and limits:

| Metric | Type | Labels | Measures |
|---|---|---|---|
| `trailgrep_http_requests_total` | counter | `method`, `route`, `status` | Requests answered. `route` is the route pattern, such as `/v1/rules/{id}`, never the path with its ids. A request that matched no route is `unmatched` |
| `trailgrep_http_request_duration_seconds` | histogram | `method`, `route` | Seconds from reading a request to having its response |
| `trailgrep_http_requests_rate_limited_total` | counter | `bucket` | Requests answered 429; see [Request limits](request-limits.md) |
| `trailgrep_http_idempotent_replays_total` | counter | | POST requests answered from a stored response because their `Idempotency-Key` was seen before |
| `trailgrep_rate_limit_callers` | gauge | | Callers the rate limiter remembers |
| `trailgrep_idempotency_keys` | gauge | | Idempotency keys held in memory |

Ingest and queries:

| Metric | Type | Labels | Measures |
|---|---|---|---|
| `trailgrep_ingest_bytes_total`, `trailgrep_ingest_events_total` | counter | | Bytes and events parsed and written to an index |
| `trailgrep_collected_bytes_total`, `trailgrep_collected_events_total` | counter | | Bytes and events received by collectors and push receivers |
| `trailgrep_queries_total` | counter | `source`, `outcome` | Queries run. `outcome` is `success`, `error` or `denied` |
| `trailgrep_query_duration_seconds` | histogram | `source` | Seconds a query took |
| `trailgrep_query_events_scanned_total` | counter | | Events read by queries |
| `trailgrep_query_bytes_scanned_total` | counter | | Bytes read by queries, where known; see [Usage and cost](usage-and-cost.md) |

Detections:

| Metric | Type | Labels | Measures |
|---|---|---|---|
| `trailgrep_alerts_raised_total` | counter | | Alerts in the store, whatever their status |
| `trailgrep_alerts` | gauge | `status` | Alerts in the store, by status |
| `trailgrep_sink_deliveries_total` | counter | `status` | Deliveries of alerts to destinations recorded in the store |
| `trailgrep_sink_delivery_failures_total` | counter | | Deliveries that failed for good |
| `trailgrep_case_events_waiting`, `trailgrep_case_events_begun` | gauge | | Case messages that wait in the store to be sent to the destinations, and how many of them have a delivery that began and is not finished |
| `trailgrep_case_events_oldest_seconds` | gauge | | How long the oldest waiting case message has waited; 0 when none waits |
| `trailgrep_case_events_sent_total`, `trailgrep_case_events_failed_total` | counter | | Case messages this process sent, and case messages a destination did not get |
| `trailgrep_case_events_removed_total` | counter | | Case messages removed unsent because more than 10,000 waited. Read from the store, so it keeps its count across restarts |
| `trailgrep_alert_delivery_worker_running`, `trailgrep_alert_delivery_worker_expected` | gauge | | 1 when the thread that sends alerts to the destinations is alive, and 1 when this process is meant to send them: it holds the worker lease. A standby has both at 0 |
| `trailgrep_alert_delivery_worker_start_failures_total` | counter | | Starts of that thread that the system refused. The server asks again until it runs |

The server itself:

| Metric | Type | Labels | Measures |
|---|---|---|---|
| `trailgrep_engine_up` | gauge | | 1 when the search engine answered its last check, 0 when it did not |
| `trailgrep_scheduler_running` | gauge | | 1 when the scheduler thread is alive |
| `trailgrep_scheduler_expected` | gauge | | 1 when this process is meant to run the scheduler: it holds the worker lease and the scheduler is not turned off. 0 in a standby |
| `trailgrep_scheduler_start_failures_total` | counter | | Starts of the scheduler's thread that the system refused. The server asks again until the scheduler runs |
| `trailgrep_scheduler_lag_seconds` | gauge | | The longest any job has been due without starting, or has run past its interval |
| `trailgrep_scheduler_job_lag_seconds` | gauge | `job` | The same, for each job |
| `trailgrep_scheduler_job_runs_total`, `trailgrep_scheduler_job_failures_total`, `trailgrep_scheduler_job_skipped_total` | counter | `job` | Runs of each job, runs that raised, and times a job came due while its last run was still going |
| `trailgrep_scheduler_loop_errors_total` | counter | | Errors of the scheduler's own loop, apart from the jobs it runs. The loop goes on after each |
| `trailgrep_platform_watchdog_running` | gauge | | 1 when the thread of the [platform watchdog](health.md) is alive. Absent without the health service |
| `trailgrep_platform_watchdog_expected` | gauge | | 1 when this process is meant to run the platform watchdog: it holds the worker lease. 0 in a standby |
| `trailgrep_platform_watchdog_start_failures_total` | counter | | Starts of the watchdog's thread that the system refused. The server asks again until the watchdog runs |
| `trailgrep_query_job_workers`, `trailgrep_query_job_workers_missing` | gauge | | Worker threads of [query jobs](../query/saved-and-jobs.md) that are alive, and how many fewer that is than there should be |
| `trailgrep_query_job_worker_restarts_total`, `trailgrep_query_job_worker_errors_total` | counter | | Worker threads that had ended and were replaced, and query jobs that ended as failed because their worker met an error nobody foresaw |
| `trailgrep_query_job_store_errors_total` | counter | | Reads and writes of the state of a query job that failed |
| `trailgrep_query_jobs_unsettled` | gauge | | Query jobs that ended while their state could not be saved. It is saved once the database answers again |
| `trailgrep_intake_listener_listening` | gauge | `listener`, `protocol` | 1 while the port of a [syslog listener](../ingestion/forwarders/syslog.md) is open and a thread reads it, 0 while the listener is `failed` or its thread has ended. `listener` is the listener's id |
| `trailgrep_intake_listener_start_failures_total`, `trailgrep_intake_listener_restarts_total` | counter | `listener`, `protocol` | Tries to start a syslog listener that failed (its port could not be opened, its thread could not be started, or its connection was deleted), and times its thread had ended and was started again |
| `trailgrep_intake_flusher_running` | gauge | | 1 while the thread that stores the buffered syslog lines runs, 0 while it does not. The lines are then stored every five seconds and not every second |
| `trailgrep_intake_flusher_start_failures_total`, `trailgrep_intake_flusher_restarts_total` | counter | | Tries to start that thread that failed, and times it had ended and another one was started |
| `trailgrep_audit_events_total` | counter | `outcome` | Audit events recorded |
| `trailgrep_audit_write_failures_total` | counter | | Audit events that could not be saved |
| `trailgrep_audit_writer_consecutive_failures` | gauge | | Audit events lost in a row; 0 when the last one was saved |
| `trailgrep_audit_backlog_events` | gauge | | Audit events that wait to reach the `_audit` index |
| `trailgrep_usage_backlog_events` | gauge | | Usage events that wait in memory to be indexed |
| `trailgrep_sysindex_buffered_events` | gauge | `index` | Events of a built-in index (`audit`, `usage`, `detections`) that are not written yet: buffered, with the engine, or held |
| `trailgrep_sysindex_held_events` | gauge | `index` | Events of requests the engine cannot say the outcome of; they are held and not sent again |
| `trailgrep_sysindex_request_seconds` | gauge | `index` | How long the engine request of a built-in index that is out now has been out; 0 when none is |
| `trailgrep_sysindex_stalls_total` | counter | `index` | Times the writer stopped waiting for a request the engine did not answer within `TRAILGREP_SYSINDEX_REQUEST_SECONDS` |
| `trailgrep_sysindex_timeouts_total` | counter | `index` | Times a pass ran out of `TRAILGREP_SYSINDEX_FLUSH_SECONDS` before everything of a built-in index was written. The writing goes on behind the pass, and nothing is lost or written twice |
| `trailgrep_sysindex_dropped_events_total` | counter | `index` | Events dropped because the buffer of a built-in index was full |
| `trailgrep_usage_events_lost_total` | counter | | Usage events that could not be recorded |
| `trailgrep_data_dir_free_bytes`, `trailgrep_data_dir_total_bytes` | gauge | | The disk that holds the data directory |
| `trailgrep_services` | gauge | | Services that are loaded |
| `trailgrep_uptime_seconds` | gauge | | Seconds since the server started |
| `trailgrep_build_info` | gauge | `version` | Always 1; the version is the label |
| `trailgrep_metrics_collector_errors_total` | counter | `collector` | Readings left off the page because reading them failed |

Histograms use the buckets 5 ms, 10 ms, 25 ms, 50 ms, 100 ms, 250 ms, 500 ms, 1 s,
2.5 s, 5 s, 10 s and 30 s.

The `trailgrep_intake_` metrics are on the page of the server process that opens the
syslog ports. A process that opens none leaves them out, and so does a server on which
no listener is enabled, for the three that carry a `listener` label. They start at
zero when the server starts; a listener that is deleted takes its series with it.

## What to alert on

| Condition | Meaning |
|---|---|
| `trailgrep_engine_up == 0` | Searches, rules and ingest are failing |
| `trailgrep_scheduler_running == 0` where `trailgrep_scheduler_expected == 1`, or `trailgrep_scheduler_lag_seconds` above a few minutes | Rules are not evaluated and sources are not collected. A standby has both at 0: it is not meant to run the scheduler |
| `trailgrep_platform_watchdog_running == 0` where `trailgrep_platform_watchdog_expected == 1` | The server does not watch itself: a scheduler that stops is not reported. The server keeps asking for the watchdog's thread |
| `trailgrep_audit_writer_consecutive_failures > 0` | Actions are going unrecorded |
| `trailgrep_audit_backlog_events` that keeps growing | Audit events are saved but do not reach the index |
| `trailgrep_sysindex_request_seconds` above the request limit, or `trailgrep_sysindex_stalls_total` that grows | The engine does not answer the writer of the built-in indexes |
| `trailgrep_sysindex_timeouts_total` that grows | The engine answers, but too slowly for what waits to be written to a built-in index |
| `trailgrep_sysindex_held_events > 0` for long | The engine cannot say whether a batch of a built-in index is stored |
| `trailgrep_data_dir_free_bytes` below your threshold | The disk fills up |
| `trailgrep_query_job_workers_missing > 0` or `trailgrep_query_jobs_unsettled > 0` for more than a minute | Query jobs do not run, or how they ended is not being saved |
| `trailgrep_intake_listener_listening == 0` or `trailgrep_intake_flusher_running == 0` for more than a minute | A syslog listener takes nothing in, or syslog lines are stored late. The sources check of the [health answer](health.md) names the listener and says why |
| `trailgrep_sink_delivery_failures_total` rising | Alerts are not reaching a destination |
| `trailgrep_case_events_oldest_seconds` above a few minutes, or `trailgrep_case_events_removed_total` rising | Case messages are not being sent to the destinations, or were removed unsent. See "Case messages" in [Alert destinations](../detections/sinks.md) |
| `trailgrep_alert_delivery_worker_running == 0` where `trailgrep_alert_delivery_worker_expected == 1` | Alerts are accepted and none is sent: the system gave no thread for the delivery work. The alerts wait in the metadata store and are sent when the thread runs |
| A rising share of status `500` in `trailgrep_http_requests_total` | The server is failing requests |
| The scrape itself fails | The server is down or unreachable |

The first five also raise an alert inside Trailgrep, with thresholds of its own; see
[Health and self-monitoring](health.md). An outside monitor is still needed for the
last one.

## Fleet monitoring

The search listener on port 8291 and the optional ingest listener both support
`GET /metrics`, `GET /healthz` and `GET /readyz`. The last two are unauthenticated
probes. Readiness returns 503 when the process cannot accept work. It gives no
node diagnostics to an anonymous caller. The metrics endpoints on these two
roles accept only `Authorization: Bearer` with `TRAILGREP_METRICS_TOKEN`. A missing
token disables metric access on those nodes. Supply a separate random hex value
of at least 16 characters and restart the nodes to rotate it. Do not give
Prometheus the cluster signing key or an administrative API key.

On a plain host set `TRAILGREP_NODE_METRICS_LISTEN=127.0.0.1:8292` for each
long-running writer, choosing unique ports for multiple writers. Without this
setting the writer opens no port. The reader shares its existing listener.
Use [direct node TLS](tls.md) or a private TLS proxy that forwards the
Authorization header. Admit only the monitor to metrics endpoints. Keep the original reader ports and writer listeners off
the public network. Verify unauthenticated scrapes fail with 401 first.

Use these repository files to configure an independent monitoring host.

1. Copy `deploy/monitoring/prometheus.yml` and `deploy/monitoring/trailgrep.rules.yml`
   to the same Prometheus configuration directory. Adapt the static targets to
   your private TLS proxies. The example expects one planner plus a reader and a
   writer on each of three VMs. Use one address per process. Keep a failed node's
   target until it is intentionally decommissioned. A service address that
   balances across several nodes can mask a missing node.
2. Provide the raw token in `/etc/prometheus/trailgrep.token`, readable only by
   Prometheus. Install its CA bundle at `/etc/prometheus/trailgrep-ca.pem`
   and replace the sample Alertmanager address. Set the expected counts in
   `TrailgrepInventoryMissing` to match the intended inventory. The three-VM
   example expects one planner, three readers and three writers. For default
   Compose with ingestion active, set both replica counts to two in the rule
   and its summary, then list each replica separately in the scrape targets.
   A fleet that runs no ingest nodes removes the `trailgrep-writer` job and the
   writer clause of that rule. `TrailgrepRoleUnavailable` needs no change. It pages
   when every target of a scraped role is down, and when the planner job has no
   target. A role without a scrape job is not part of the fleet. Keep the
   `integrity_survey: enabled` label only on planners running the survey job. Merge the
   jobs and rule file reference into an existing installation if appropriate.
3. Check with `promtool check config prometheus.yml` and
   `promtool check rules trailgrep.rules.yml`. In the repository run
   `promtool test rules alerts.test.yml` from `deploy/monitoring` before
   customizing the thresholds. Reload and confirm all expected
   targets are up. Monitor Prometheus and alert delivery independently as well.
4. Import `deploy/monitoring/trailgrep.grafana.json` in Grafana and select the
   Prometheus data source. Confirm a new query increments planner outcomes and
   that a writer batch changes the batch histogram. In a test environment stop
   one reader, verify the missing-node alert, then restore and verify recovery.

The fleet dashboard separates the planner's logical search outcomes from reader
RPCs. A scan count can include cached work. Reader cache metrics distinguish
`scan` and `reply`. The writer batch histogram includes failed batches.
`writer_oldest_pending_seconds` measures time since the oldest pending object
in actively claimed partitions was last modified. It excludes unclaimed
partitions. Use a separate inventory for the entire source. `writer_index_bytes_total` counts publication traffic
and does not include historical retained index space. Counters from spawned
workers survive worker replacement while the parent lives. Worker rows are
sampled without stopping active processes. They are operational measurements,
never a substitute for auditing the durable receipts and index.

`trailgrep_storage_rejected_total` counts storage requests that got no slot in
time. The slots are `TRAILGREP_STORAGE_MAX_READS`, `TRAILGREP_STORAGE_MAX_WRITES`
and `TRAILGREP_STORAGE_MAX_CONTROL`. Every role reports it, from zero.

`trailgrep_writer_pending_receipts` counts the publications that the workers of a
node have sent and not yet settled. `trailgrep_writer_unsettled_publication_seconds`
says how long the worker that is worst off has had one pending and committed nothing
itself: since its count left zero, or since its own last commit if that is later. It
is zero when nothing is pending. The other figures of a node are sums over its
workers, and its commit time is the newest of any worker, so on a node with several
workers this is the figure that shows one worker stuck behind others that commit.
`TrailgrepPublicationStalled` fires when it stays above 300 seconds for five minutes,
and, as before, when receipts are pending and the node commits nothing for five
minutes.

`trailgrep_writer_checkpoint_rechecks_total` counts inconclusive checkpoint reads
before the writer takes a partition lease. The writer discards this read and must
obtain the lease and read fresh state before it can ingest. A busy partition
stays with its owner. Invalid state under lease increments
`trailgrep_writer_checkpoint_failures_total` and stops that attempt without
advancing the checkpoint. Investigate repeated rechecks even when a retry succeeds.

`trailgrep_writer_source_failures_total` counts reads of a file of the source that
failed because of the store: the file could not be opened, or its bytes stopped
coming. The writer reads such a file again after a wait that doubles up to
`TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS`, so the counter keeps rising, at least
once in that time, for as long as a file cannot be read. A writer that reads every
other file stays ready meanwhile. `trailgrep node status` counts the files that
wait under `to retry`. Reads that failed because a file is damaged are not counted
here; such a file is given up after three reads and stays under `failed`.

`trailgrep_writer_maintenance_failures_total` counts rounds of index maintenance that
failed after a request had stored its events: the merge of small segments, the
removal of replaced ones, the commit record or the footers object. The request
still answers with what it stored, so nothing is sent again and no event is stored
twice. The log names the index and the failure once for each kind of failure, and
says when a round has done its work again. The next round, after the next request
or at the hourly retention run, tries again. A count that keeps rising means small
segments gather and searches open more of them: look for a disk without room for a
merged segment or for a segment that cannot be read. A round that another writer
got in the way of, or that the store did not answer, is not counted. The lock and
storage counters show those. Ingest nodes and the server report the counter, from
zero. The dashboard charts it beside the chunks and segments made.

A timed-out writer probe can disconnect before the node sends its reply.
`trailgrep_node_scrape_disconnects_total` counts these broken or reset
connections. Compare the counter with scrape failures and node pressure.
Other listener exceptions still produce a traceback.

Linux cgroup v2 CPU and memory metrics include the node's children when the node
has a dedicated cgroup. CPU limits account for quotas and affinity. Memory
pressure excludes inactive file cache. With no finite cgroup memory limit
both `trailgrep_node_memory_current_bytes` and
`trailgrep_node_memory_working_set_bytes` report host usage calculated from
MemTotal minus MemAvailable. Other services on that VM can trigger memory
alerts and load shedding. Set a finite per-service memory limit for isolation. Network byte counters cover the network
namespace. Summed process RSS can double count shared pages. Each FD limit
applies per process, so the alert compares the busiest process to that limit.
Disk space is collected for local configured index, cache, temporary and API
metadata paths that can be inspected. Several paths can share a filesystem.
A missing reading means unknown. Hosts without cgroup v2 have fewer readings,
and the fallback CPU counter covers the parent only.

## Contention and recovery

Compare `trailgrep_lock_wait_seconds` with `trailgrep_lock_held_seconds`.
The `lock` label identifies the operation.

- `metadata` measures the outer SQLite write transaction. This includes
  waiting for the in-memory mutex or `BEGIN IMMEDIATE`. A nested savepoint
  adds no sample. Holding ends after commit or rollback.
- `folder` measures the local index file lock where advisory locks are available.
- `bucket` includes both the local file lock and the shared rewrite lease.
  Holding includes the refresh and the attempt to release the lease.

The wait histogram includes refusals. Check `trailgrep_lock_refusals_total`
for failed nonblocking acquisitions and busy timeouts. These can include
normal maintenance that yielded to another worker. Storage errors are tracked
separately. None of the lock labels contains an index name or a database path.

`TrailgrepPlannerReadsChunks` warns when
`trailgrep_search_local_fallback_chunks_total` rises. No reader took those chunks,
so the planner read them itself: every reader was down, at capacity or refused the
request. The answer is still complete. The planner spends its own memory and CPU
on work that belongs to the readers. A reader of this release refuses a planner
of an earlier one, so the warning also shows a planner that was upgraded after
its readers. See the upgrade order under Limits in
[Several machines](several-machines.md). The planner
reports this counter as zero from its start, so the first such chunk is visible.

`trailgrep_search_recovery_seconds` records a successful scan or page batch
that lost a reader. It starts at the first failure and ends after validating
the recovered answers. A refusal due to overload is counted separately. Inspect search outcome counters for failed recoveries.
`trailgrep_writer_recovery_seconds` measures from when the supervisor detects
an unexpected worker death to the replacement's first ready signal. This
includes restart backoff and repeated startup failures. It ends before the
worker necessarily commits data or a previous lease expires.

A writer that is short of a worker process reports
`trailgrep_writer_workers_alive` below `trailgrep_writer_workers_configured` and
is not ready. It is short while a worker that ended waits for its turn to be
started again (`TRAILGREP_INGEST_WORKER_RESTARTS` starts in
`TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS`), and for good after a worker
that the job refused. The writer says which on its standard error.
`trailgrep_writer_worker_restarts_total` counts the workers it started again. A
worker that cannot open its job because the bucket or the engine does not answer
counts as alive and is not ready until it can.

The recovery panel shows the mean of successful samples over an hour. Gaps
mean no observed recoveries. For full VM outages use the independent scrape
history and freshness probe. A dead node cannot measure its own downtime.

## Optional end-to-end freshness probe

The planner's `trailgrep_index_integrity_ok` can be zero even when the process
answers. Check `trailgrep_index_unverified` and
`trailgrep_index_unresolved_receipts`. A missing or stale
`trailgrep_index_last_check_timestamp_seconds` means the verification job
has not provided timely evidence. Investigate failed dependencies before repair.

A synthetic probe exercises the entire path from object publication through
indexing to a real API query, independently of the application health check.
It creates a **new object** on each attempt. Never point it at a customer
source, a shared index prefix, or an existing job. Reserve a dedicated,
empty source prefix such as `s3://example-bucket/monitoring/input`. The
equivalent schemes are `file:///srv/canary`, `az://container/monitoring/input`
and `gs://example-bucket/monitoring/input`. With a local folder both the
monitor and the writer must see the same files.

1. Start a dedicated writer with the same chunk engine and index location as
   the planner. Keep its source prefix and job separate from benchmark data.

   ```bash
   trailgrep node ingest "$PROBE_SOURCE" --source custom:json \
     --index trailgrep-canary --job freshness-probe --all-files \
     --workers 1 --partitions 1 --watch --interval 5
   ```

2. Create a query API key with **only** `query:run` on `trailgrep-canary`.
   Save it in a private file owned by the monitor, mode 0600. The separate
   storage credential needs create and delete access only under the probe prefix.
   The probe needs no permissions on the index store and no cluster signing
   key. Configure cloud credentials through the environment or identity of
   this process. Never embed credentials in URLs.
3. From the repository root, with Trailgrep installed in that environment,
   run the following from an independent monitor. Use a verified TLS origin
   or a loopback HTTP endpoint. Set the output to a dedicated file in the
   node_exporter textfile directory, writable by the monitor. Never reuse
   another application's output file.

   ```bash
   python3 deploy/monitoring/canary.py --source "$PROBE_SOURCE" \
     --api https://trailgrep.example.com --token-file /etc/trailgrep/probe.key \
     --output /var/lib/node_exporter/textfile_collector/trailgrep-canary.prom \
     --timeout 120
   ```

4. Exit 0 requires one exact result and a removed source object. Exit 1 means
   the probe failed, timed out or could not remove its object. Exit 2 means
   invalid arguments or output failure. Schedule every five
   minutes with a supervisor's hard timeout of three minutes to bound even
   a blocked upload. Do not overlap attempts. Start node_exporter with
   `--collector.textfile.directory=/var/lib/node_exporter/textfile_collector`
   and publish it through a private TLS proxy that checks the monitoring token.
   Add the item in `deploy/monitoring/canary.scrape.yml` under `scrape_configs`,
   replacing the target with that proxy. Verify the job is up and
   `trailgrep_canary_last_attempt_timestamp_seconds` advances. Then add
   `canary.rules.yml` to `rule_files`, check the configuration and reload.
   `TrailgrepCanaryCleanup` is a warning of its own: give it a route in
   Alertmanager, or it follows your default route.
   A failed source deletion after a successful check raises a cleanup warning.
   That run still writes `trailgrep_canary_ok 1` and the measured time, so the
   slow-search warning keeps working.
   Transport failures, including DNS and TLS errors, retry until the deadline.
   So does a 200 answer that ends before its declared length.
   Investigate an unavailable API separately from a successful query with zero matches.
   The result label distinguishes configuration, upload, API, availability,
   timeout, incomplete answers, duplicates and cleanup failures.
   The timing gauge measures the first exact match. A second observation
   confirms it up to one second later. Later redelivery remains possible.
   Each attempt removes its own input object after polling. Retain a lifecycle
   rule for abandoned uploads or interrupted probes.
5. In a test deployment pause the dedicated writer, confirm the next probe
   reports zero success and alerts, then resume it and check that a new
   marker succeeds. Apply a short retention policy to this index and to
   the input objects, allowing enough time for the longest expected outage.
   Keep this separate writer out of business volume and throughput totals.

## Limits

- Counters start at zero when the server starts. The counts of alerts and deliveries
  are read from the database, so they survive a restart; the others do not.
- The readings from the database and the engine check are cached for 15 seconds, so a
  scrape never costs more than one check in that time.
- At most 5,000 series are kept for one metric. Further label values are counted
  together in one series labelled `overflow="true"`. A normal deployment does not reach
  that, because routes are counted by pattern.
- Each endpoint reports one node, including its instrumented workers.
  Use your monitoring system to aggregate across nodes.
- No OpenTelemetry export, no push gateway, and no per-rule or per-source metrics on
  this page. Use the [health API](health.md) for those.
- The metrics token cannot be limited to an address. Restrict who can reach the page
  at the network or the proxy if the token is not enough.

### Readers the planner knows

A planner that is told of search nodes reports three gauges about them.

| Series | Meaning |
|---|---|
| `trailgrep_search_reader_addresses` | Addresses named in `TRAILGREP_CHUNK_SEARCH_NODES` |
| `trailgrep_search_readers_known{state="ready"}` | Readers that took work at the last look |
| `trailgrep_search_readers_known{state="busy"}` | Readers that answered the last look at capacity |
| `trailgrep_search_readers_look_age_seconds` | Seconds since that look |

A search makes the looks, at most one every 10 seconds. A scrape asks no reader.
An idle planner therefore keeps the count of its last look, and the age grows.
Before the first search both counts are zero and the age is absent. A plain HTTP
address can stand for several readers, one for each address behind its name. An
HTTPS address is one reader. A planner without search nodes reports none of these.

To check the readers now, run `trailgrep engine show` with the planner's
environment. It asks every named address and prints one line for each reader:
its worker count, `at capacity` or `does not answer`. The readers have 4.5 seconds
together; one that has not answered by then is listed as `does not answer`.

### Planner connections to readers

`trailgrep_search_reader_connections_total{kind="new"}` and
`trailgrep_search_reader_connections_total{kind="reused"}` count which
connection the planner selected for a scan or page request. They exclude
health and stats calls. Compare the rates with remote failures and
`trailgrep_search_recovery_seconds`. A high reuse rate counts transports,
including requests that subsequently failed. The reader reply cache measures
how much scan work was avoided.
