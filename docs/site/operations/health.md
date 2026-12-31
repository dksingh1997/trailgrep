---
title: Health and self-monitoring
description: Read the six health checks and the four alerts Trailgrep raises about itself, know the threshold behind each one, and connect them to your own monitoring system.
order: 10
---

# Health and self-monitoring

Trailgrep checks itself: the search engine, how long live data takes to arrive, every
source, every rule, every alert destination and the disk. Each check answers in words and says what
to do. Four faults of the server itself also raise an alert, so the destinations you
already configured hear about them. Use this page to understand what each check
measures and to poll the checks from the monitoring system you already have.

## The shortest example

```bash
curl http://127.0.0.1:8280/v1/health -H "Authorization: Bearer $API_KEY"
```

A real answer from the server code. The connection of the example was two hours behind
its vendor for two measured windows in a row, so the ingest check warns. Three of the
six components are left out here:

```json
{
  "id": "overall",
  "name": "System health",
  "status": "degraded",
  "level": "warn",
  "summary": "Data from 1 source is arriving 2 hours 11 minutes late",
  "reason": "Data from 1 source is arriving 2 hours 11 minutes late",
  "fix": "Data from \"Okta system log\" is indexed about 2 hours 11 minutes after it becomes available. Up to 15 minutes is normal for this source. Open the connection to see why it is behind.",
  "checked_at": "2026-12-20T12:01:15Z",
  "since": "2026-12-20T12:01:15Z",
  "components": [
    {
      "id": "engine",
      "name": "Search engine",
      "status": "ok",
      "level": "ok",
      "summary": "Reachable, 1 index",
      "fix": null,
      "since": "2026-12-20T12:01:15Z"
    },
    {
      "id": "ingest",
      "name": "Ingest",
      "status": "degraded",
      "level": "warn",
      "summary": "Delay p95 2 hours 11 minutes, median 1 hour 56 minutes at the slowest source (Okta system log); 1 source measured over 187 live events",
      "fix": "Data from \"Okta system log\" is indexed about 2 hours 11 minutes after it becomes available. Up to 15 minutes is normal for this source. Open the connection to see why it is behind.",
      "since": "2026-12-20T12:01:15Z"
    },
    {
      "id": "rules",
      "name": "Detection rules",
      "status": "ok",
      "level": "ok",
      "summary": "3 running",
      "fix": null,
      "since": "2026-12-20T12:01:15Z"
    }
  ]
}
```

The overall level is the worst level of the components.

## Levels

| `level` | `status` | Meaning |
|---|---|---|
| `ok` | `ok` | Working |
| `warn` | `degraded` | Working, with a problem that needs attention |
| `fail` | `down` | Not working |
| `unknown` | `unknown` | The check could not run, or the service behind it is not running |

Alert on `level`. `status` is the word the web app shows. A check that cannot run
answers `unknown` and never an error, so the health page always loads.

No check waits for ever. Each one runs on a thread of its own and is waited for up to
`TRAILGREP_HEALTH_CHECK_SECONDS` (30 seconds; from 0.05 to 600). A check that has not
finished by then answers `unknown` with `unfinished: true` and a summary that says how
long it has been running: something it asks does not answer, the engine, the disk of
the data directory or a database in it. The overall level is then `warn`, never `ok`,
and the reason names the check. While a check is still out it is not started a second
time, so a call that hangs holds one thread however often health is asked for. The
variable is read once, when the server starts.

## The six checks

| Check | Call | Warns when | Fails when |
|---|---|---|---|
| Search engine | `GET /v1/health/engine` | Never | The engine does not answer |
| Ingest | `GET /v1/health/ingest` | A source indexed its live data later than is normal for it in two measured windows in a row | Never |
| Sources | `GET /v1/health/sources` | A source is `delayed`, `quiet` or `failing`; a syslog listener is `failed`; or the thread that stores syslog lines is not running | Every source that is not paused is `failing` |
| Detection rules | `GET /v1/health/rules` | A rule has errors or is slow | Every rule has errors |
| Alert destinations | `GET /v1/health/sinks` | A destination lost more than 5% of its deliveries in 24 hours, or its last delivery failed, or a case message has waited longer than 15 minutes to be sent | Every destination that delivered anything is failing |
| Storage | `GET /v1/health/storage` | Less than 10% or 5 GB is free | Less than 3% or 1 GB is free |

A service that was to start and did not is not `unknown`: without the connections
service the sources check fails, and without the detect service the rules check fails,
each with the error that stopped the service. A detect service that runs without its
state file (`detect.db` could not be opened) makes the rules check `warn` and says that
the detection state is not being saved. `GET /v1/status` lists both kinds under
`services.failed` and `services.impaired`.

### Search engine

Asks the engine whether it is alive and lists its indexes. The answer also carries the
ingest check, because "is the engine up" and "is data reaching it in time" are asked
together:

```json
{
  "id": "engine",
  "status": "degraded",
  "level": "warn",
  "reachable": true,
  "url": "http://127.0.0.1:7280",
  "indexes": 1,
  "system_indexes": 0,
  "per_index": [{"name": "okta-system", "events": null, "size_bytes": null}],
  "indexes_listed": 1,
  "ingest_lag_seconds": 7900
}
```

`events` and `size_bytes` are null when the engine does not report them, as in this run
against the test engine.

The engine has `TRAILGREP_HEALTH_ENGINE_SECONDS` (5 seconds; from 0.05 to 120) to answer
its health call and to list its indexes. An engine that hangs, a network mount that
stopped answering for one, is `fail` like an engine that refuses: the summary reads
"cannot be used: it has not answered for 5 seconds". The same bound holds for the
engine part of `GET /v1/status`, of Home, of the metric `trailgrep_engine_up` and of
the engine alert below.

`indexes` counts every index. `per_index` has a row for the first 200 by name and no
more, with any engine. `indexes_listed` says how many rows that is, so when it is less
than `indexes` the engine holds indexes that have no row.

`events` and `size_bytes` at the top are sums over the indexes. With an engine that
describes its indexes one call at a time (Quickwit), the first 200 are the ones that
are asked about. When the sums do not cover every index, because there are more than
200 or because one could not be described, `partial` is `true`, `indexes_counted` says
how many indexes the sums cover, and the summary reads "at least 2,000 events, 200.0 kB
(counted in 200 of them)". The built-in engine sums every index, however many there
are.

`TRAILGREP_HEALTH_INDEXES_DESCRIBED` sets the 200 (from 1 to 10,000; read when the
server starts). With Quickwit each index that is asked about is one more call inside
the time a check may take. If the engine check then ends as `unknown`, raise
`TRAILGREP_HEALTH_CHECK_SECONDS` as well.

### Ingest

The delay of a source is the time between the moment its data became available and
the moment Trailgrep indexed it. Each connection measures it for the data it tails, in
windows of 15 minutes, and this check reads those figures. It does not read events.

```json
{
  "id": "ingest",
  "level": "warn",
  "lag_p50_seconds": 7000,
  "lag_p95_seconds": 7900,
  "measured_events": 187,
  "measured_sources": 1,
  "delayed_sources": 1,
  "window": "15m",
  "basis": "vendor_publish",
  "source": {"connection_id": "con_01ma9n7nqrfzknfn6xtwe7kdgh", "name": "Okta system log"},
  "window_seconds": 86400
}
```

| Field | Meaning |
|---|---|
| `lag_p95_seconds`, `lag_p50_seconds` | The 95th percentile and the median of the delay at the slowest source, in its newest measured window. `null` when nothing was measured |
| `source` | That source |
| `basis` | What "available" was measured from: `object_modified` (a file's last-modified time), `notification`, `vendor_publish` (the vendor's own publish time), `event_time` (the event time plus the vendor's usual delay) or `received` (push and streams) |
| `measured_sources`, `measured_events` | How many sources had a measured window in the last 24 hours, and the events those windows cover |
| `delayed_sources` | How many of them are late |
| `sources` | One row for each measured source, the slowest first: `connection_id`, `name`, `source_type`, `method`, `paused`, `delayed`, `p50_seconds`, `p95_seconds`, `measured_events`, `window`, `window_start`, `basis`, `expected_seconds` (the delay that is normal for it) and `sustained` |

A source is late when the 95th percentile of its delay was above what is normal for it
in its two newest measured windows, both within the last three hours. Normal is 15
minutes for most sources and longer for vendors that publish slowly. One slow window,
for example after a pause, shows in the figure and does not warn. A paused connection
is never late.

The connection decides that and reports it as `delayed`. This check repeats the
connection's answer and has no level of its own, so a delay of hours in a single window
is shown in the figures and the status stays `ok`.

The age of an event is not a delay. A backfill, a replay of old files, the first read of
a new connection and the demo data all bring old events that arrived on time; none of
them is measured, and none of them makes this check warn. With nothing measured the
check is `ok` and says so:

```text
No live data was measured in the last 24 hours. Backfills, replays and demo data are not measured: old events that arrive on time are not late.
```

A source that sends nothing is the business of the sources check, not of this one. The
check is `unknown` when the connections service is not running.

### Sources

One item for each connection, the troubled ones first. The statuses and their
thresholds are described in [Source health](../ingestion/source-health.md).

The check also says three things that no connection reports. A
[syslog listener](../ingestion/forwarders/syslog.md) that is `failed` takes nothing in:
its port is closed. When the server has no thread to store the lines the listeners
have buffered, they are stored every five seconds and not every second. And a file of
lines that were kept on disk when a listener stopped, and that could not be read at
its next start, was set aside with its lines not stored; the check names the file
until it is deleted or moved away. While any of them
lasts the check is at least `degraded`. Its summary counts the listeners and names the
first three, its `fix` carries the first one's own `status_reason`, and the summary of
the whole system says it in a few words:

```text
1 healthy; 1 syslog listener is not listening and takes nothing in: "edge" (tcp port 5514)
```

The server tries the listener and the thread again by itself, and the check goes back
when they are there. Every process of an install says the same: one that does not open
the ports goes by what the one that does last reported, as
`GET /v1/intake/listeners` does. The same two are counted on the
[metrics page](metrics.md) of the process that opens the ports.

### Detection rules

One item for each rule that runs. See [Rule health](../detections/rule-health.md).

What an item says of alerts (`alerts`, `alerts_per_day`, `false_positive_share`,
`noisy`, `last_fired_at`, `never_fired`) is counted over the alerts the caller may
see. For a caller whose [data scope](../admin/data-scope.md) is limited the check is
made again from those alerts when they ask, and a rule whose alerts are all hidden
from them reads as one that never fired. In `GET /v1/health` and in the history the
summary of this check then says how many rules run, fail, are slow, muted or waiting,
and not how many never fired or are noisy. A caller without `alerts:read` may see no
alert at all, so for them every rule reads as one whose alerts are all hidden. The
same holds for the alerts that a built-in index made (`_audit`, `_usage`) and a
caller without the permission of that index.

The items name the rules and quote their errors, as the rule list does. A caller
without `rules:read` (the built-in role `ingest`, for one) is told the state of the
check and how many rules run, fail and are slow, in `GET /v1/health/rules` and in
`GET /v1/health`. They get no items, and where the thing to do would name a rule it
says that someone who reads rules sees which. Home says the same under "needs
attention". A caller with `rules:read` gets one item for each failing rule, with its
name and its error. A caller with `health:read` and without `rules:read` gets one
item that says how many rules fail and links to this page:

```json
{
  "kind": "rule_error",
  "severity": "warning",
  "title": "2 rules are failing",
  "detail": "Someone whose role reads rules (`rules:read`) sees which rules these are and what to do about each.",
  "count": 2,
  "since": "2026-12-21T11:40:00Z",
  "link": {"path": "/settings/health", "query": {}},
  "action": "Open system health"
}
```

A rule that alerts on a combination it has not seen before keeps what it has seen, at
most 50,000 combinations for each rule. Its item says how much that is under `seen`
(`entries` of `cap`), and `notes` holds a sentence when the rule no longer knows all
of it: it reached the cap and dropped the combinations not seen for the longest, or
its history could not be listed whole. Such a rule still runs and keeps the status
`ok`, but it can raise an alert for something it had seen before. The check counts
these rules in its summary as "with an incomplete first-seen history" and, when no
rule fails or runs slowly, repeats the first note as the thing to do. A real note:

```text
This rule has seen more than 50000 combinations. The 120 not seen for the longest were dropped, and one of them will look new when it returns. Narrow the rule's filter, or use fewer or coarser fields.
```

### Alert destinations

Counts the deliveries of the last 24 hours for each destination: delivered, failed,
retried and skipped, with the last error. A destination is `failing` when its last
delivery failed and at least half of its deliveries failed. See
[Alert destinations](../detections/sinks.md).

The check also reads the case messages that wait to be sent. The answer has them under
`case_events`: how many wait, how long the oldest has waited, how many were sent, failed
or were removed. "Case messages" in [Alert destinations](../detections/sinks.md)
describes each figure. A case message normally leaves within seconds. When the oldest
has waited longer than 15 minutes, the check warns, and its summary ends like this:

```text
1 delivering; 2 case messages wait to be sent, the oldest for 23 minutes
```

`TRAILGREP_CASE_EVENTS_LATE_SECONDS` sets that time, from 30 to 86400 seconds. It is read
when the server starts. The check does not warn about messages that a server found
waiting when it started, until its first run of the job has ended. Case messages are sent
by the process that does the background work, in its job `housekeeping.cases`. See that
this process runs, and read the last error of the job in `GET /v1/status` and in the
server log.

### Storage

Free space on the disk that holds the data directory, and the size of the metadata
database:

```json
{
  "id": "storage",
  "level": "ok",
  "data_dir": "/var/lib/trailgrep",
  "free_bytes": 449766461440,
  "total_bytes": 994662584320,
  "free_fraction": 0.4522,
  "store_bytes": 1277016,
  "data_dir_bytes": 1470256,
  "data_dir_counted": true
}
```

The numbers are from a real run; the path is replaced. This check sees only the local
disk of the API server. It does not measure the bucket that holds the index or the
engine's own disk.

## History

`GET /v1/health/history` lists when each check changed level, newest first. Add
`?part=ingest` (or `overall`, `engine`, `sources`, `rules`, `sinks`, `storage`) for one
check.

```json
{
  "items": [
    {
      "id": "ingest",
      "name": "Ingest",
      "at": "2026-12-20T12:01:15Z",
      "level": "warn",
      "status": "degraded",
      "previous": "ok",
      "summary": "Delay p95 2 hours 11 minutes, median 1 hour 56 minutes at the slowest source (Okta system log); 1 source measured over 187 live events"
    }
  ],
  "total": 1,
  "next": null
}
```

History is kept in memory, at most 200 changes, and starts again when the server
restarts. For a lasting record, poll the API and store the result in your monitoring
system.

## Processes

`GET /v1/health` also says how many server processes share the data directory, under
`processes`. With one process, which is the normal case:

```json
{
  "processes": {
    "count": 1,
    "role": "primary",
    "per_process": ["rate_limits", "idempotency_keys", "health_history", "metrics"],
    "note": null
  }
}
```

The list of processes under `items` is left out here. `per_process` names what each
process keeps in its own memory. With a second process, `note` says in words what
that means: a caller is allowed each rate limit once per process, a repeated create
is recognised only by the process that answered the first one, and the history above
is the history of the process that answered. The level of the health answer does not
change. See [Running more than one process](running-more-than-one.md).

## The ingest budget and deletions

`GET /v1/health` lists under `lifecycle.items` what is not a fault of a part and
still wants a person: the monthly ingest budget is close or used up, a connection
reached its daily cap, a deletion of events does not finish, or the data directory
was restored from a backup and a part of the server has not settled since. With a
budget of 1 GB and 1.5 GB ingested, the answer held:

```json
{
  "lifecycle": {
    "items": [
      {
        "kind": "budget_exceeded",
        "severity": "critical",
        "title": "The monthly ingest budget is used up",
        "detail": "1.5 GB of 1.0 GB ingested in 2026-12",
        "count": 1,
        "since": null,
        "link": {"path": "/settings/usage", "query": {}},
        "action": "Open usage"
      }
    ]
  }
}
```

| `kind` | Meaning | Who sees it on Home without `health:read` |
|---|---|---|
| `budget_warning` | Ingest crossed a warning threshold of the monthly budget | `usage:read` |
| `budget_exceeded` | The monthly budget is used up. `detail` says how many connections were paused | `usage:read` |
| `connection_cap` | A connection reached its daily cap | `usage:read` or `connections:read` |
| `deletion_stuck` | Events of a deletion request are still in the index, or the search engine did not confirm the delete request 5 times in a row | `indexes:read` |
| `retention_restored` | The server was restored from a backup that asks for a shorter retention period for an index than the search engine held. The engine's period stayed in force; set the period again to settle it. See [Data lifecycle](../admin/data-lifecycle.md) | nobody |
| `deletion_waiting` | A deletion was pending in the backup the server was restored from. It is not sent again by itself: `detail` says what it would remove now and how to send or end it | nobody |
| `restore_unsettled` | The data directory was restored from a backup, and a part of the server has not yet compared the restored state with what happened since. `detail` names the backup and the open parts, `count` is how many are open. See "The note a restore leaves" in [Backup and restore](backup-and-restore.md) | nobody |

A `deletion_stuck` item names its index and says how many events are left, so beside
the permission it is listed, here and on Home, only for a caller whose
[data scope](../admin/data-scope.md) reads that whole index.

The same items are on Home under "needs attention". They do not change the status of
the health answer: with the budget used up and everything else in order, the status
stays `ok`. The list is empty when nothing is close, and it is read again every 15
seconds like the checks. The budget, the caps and deletions are described in
[Data lifecycle](../admin/data-lifecycle.md).

## Alerts about Trailgrep itself

Four faults raise an alert without a rule of yours. Each is a system rule, like the
`system.source.*` rules of [source health](../ingestion/source-health.md): the alert
opens when the fault begins, goes to every alert destination, and closes by itself when
the fault ends.

| Rule | Severity | Raised when | Cleared when |
|---|---|---|---|
| `system.platform.engine-unreachable` | critical | The search engine failed two checks in a row | It answers again |
| `system.platform.scheduler-stalled` | high | The scheduler thread stopped or could not be started, has not looked for due jobs for 2 minutes, or one job has run for more than 20 times its interval and at least 30 minutes | The scheduler runs its jobs again |
| `system.platform.disk-nearly-full` | high | The disk of the data directory has less than 3% or 1 GB free | At least 5% and 2 GB are free |
| `system.platform.audit-writer-failing` | high | Three audit events in a row could not be saved, or the oldest saved event has waited 15 minutes to reach the `_audit` index | Audit events are written again |

A watchdog thread checks every 30 seconds. It is not a scheduler job, so it still runs
when the scheduler has stopped. One alert is raised for each episode, however long it
lasts, and a restart of the server during an episode does not raise a second one.

Nothing the watchdog asks about the four conditions can stop it. It asks the engine
what the engine check asks, its health call and then the list of its indexes, and an
engine that has not come back from either after `TRAILGREP_HEALTH_ENGINE_SECONDS` has
failed that check. So an engine that hangs raises the alert after two checks, like one
that refuses, and so does one that says it is healthy and then does not list its
indexes; the alert says which of the two has not answered. The disk and the audit
checks are waited for up to `TRAILGREP_HEALTH_CHECK_SECONDS`; a condition whose check
did not finish stays as it was, has `checked: false` and says so in its `summary`, and
the other conditions are still checked. The same holds for a check that could not be
made because the server had no thread to spare for it: that says nothing about the
engine or the disk, so no alert is raised for it. `GET /v1/health` never waits for the
watchdog:
`platform.checking_since` is the time a check that is still under way began, and null
between checks.

An alert that is raised is written to the database of the data directory, and from
there it goes to the alert destinations and to the `_detections` index. None of that
waits for the engine, so the alert about an engine that answers nothing is raised all
the same. The watchdog does wait for the database, as every request of the server
does: `platform.checking_since` then shows since when.

The watchdog's own thread is started when the process takes the worker lease. When the
system has no thread for it at that moment, the process does not stay without a
watchdog until a restart: at every renewal of the lease it asks for the thread again,
no sooner than `TRAILGREP_HEALTH_WATCHDOG_RETRY_SECONDS` (5 seconds; from 0.1 to 3600)
after the last refusal, and the watchdog runs from the first thread it is given. A
watchdog thread that ended is started again the same way. Until it runs, the health
job of the scheduler still checks the four conditions once a minute, but nothing
reports a scheduler that stopped. The log says so at every refused start,
`GET /v1/status` answers `degraded` with the reason under `reasons.watchdog`, and the
metrics `trailgrep_platform_watchdog_expected`, `trailgrep_platform_watchdog_running`
and `trailgrep_platform_watchdog_start_failures_total` say the same. Giving up the
lease and stopping the server end the asking.

`GET /v1/health` says it as well. `platform.watchdog` has `expected` (this process
holds the worker lease, so the watchdog is meant to run in it), `running`, and
`start_failures`, the starts of its thread that the system has refused since the
process began. While the watchdog is expected and not running, the overall status is
`degraded` and never `ok`, whatever the six checks found: the summary reads "The
platform watchdog is not running", or ends with those words after the checks that
have a problem, and the change is in the history. The watchdog is looked at when the
answer is made, not with the checks, so the answer is `ok` again as soon as it runs.
A process that does not hold the lease has `expected: false` and is not degraded by
it.

A server that is starting is not `degraded` for the moment in which the thread is
being started: the watchdog counts as expected only once its start is over, whichever
way it went.

`GET /v1/health` reports the four conditions under `platform`. A real answer from the
server code, with a disk that had 2 GB of 100 GB free; three conditions that were not
active are left out, and the folder is replaced:

```json
{
  "checked_at": "2026-12-20T12:01:15Z",
  "active": 1,
  "items": [
    {
      "rule_id": "system.platform.disk-nearly-full",
      "component": "disk",
      "name": "Data directory disk nearly full",
      "severity": "high",
      "active": true,
      "since": "2026-12-20T12:01:15Z",
      "summary": "The disk that holds /var/lib/trailgrep has 2.0 GB free (2%). When it is full the server can no longer save changes or audit events. Free space, shorten retention or move the data directory.",
      "notified": true
    }
  ]
}
```

`notified` is `true` when the alert was handed to the detection service, which sends it
to the destinations. The alert in that run had the `summary` as its title, and closed
one check after the disk had 40 GB free.

The alerts appear with all others: `GET /v1/alerts?rule_id=system.platform.disk-nearly-full`
lists them, and they are in [the detections index](../system-indexes/detections.md)
with the tag `system.platform`.

> **Note** In tests, an engine outage reached a Slack destination through a stand-in
> transport once, and the alert closed on recovery. No real destination was called.
> An alert about an unreachable engine can be delivered because destinations do not
> need the engine. Writing it to the detections index does need the engine, so that
> alert may be missing from the index; it is always in the list of alerts.

## Connect your monitoring system

| Probe | Call | Use it for |
|---|---|---|
| Liveness | `GET /healthz` | Load balancers and container probes. No sign-in. It touches neither the engine nor the database, so it answers while they are slow |
| Readiness | `GET /readyz` | Deciding whether to send the server requests: a Kubernetes readiness probe, a load balancer's target check. No sign-in. It answers 200 with `{"status": "ready"}` when the database opens and the engine answers its health call, each within two seconds (`TRAILGREP_READY_DATABASE_SECONDS` and `TRAILGREP_READY_ENGINE_SECONDS`, from 0.05 to 30, read when the server starts; keep their sum below the timeout of the probe, which is 5 seconds in the Helm chart). Otherwise it answers 503 with `{"status": "not ready", "reason": "database"}` or `"engine"`, and says nothing else. A process that is out of threads and cannot make a check answers 503 with the reason `"threads"`, and the next probe tries again. An engine that hangs holds the answer for its bound and no longer. A process of every role answers it, a `worker` process too, so one probe fits every process |
| Health | `GET /v1/health` | Paging. Alert when `level` is `fail`, and open a ticket when it is `warn` for longer than you accept |
| Status | `GET /v1/status` | A dashboard: the version, uptime, counts of sources, rules and sinks, the schema version, and every scheduler job with its runs and failures |

`GET /healthz` returned:

```json
{"status": "ok", "time": "2026-12-20T12:01:15.000000Z"}
```

A caller without a credential gets these two keys and nothing else. A caller who
holds the `settings:read` permission also gets `process`, the same part as in
`GET /v1/status`: the role of the process that answered and the holder of the
worker lease.

Create an API key for the monitoring system with a role that holds only `health:read`.
See [API keys](../admin/api-keys.md).

The checks run once a minute. A reading younger than 15 seconds answers a request
without running the checks again, so polling every few seconds costs little and gains
nothing. Add `?refresh=true` to run the checks now.

### What `GET /v1/status` adds

| Part | Tells you |
|---|---|
| `store.schema_version` | The version of the metadata database, to compare before and after an upgrade |
| `store.audit_backlog` | Audit events not yet written to the `_audit` index. A number that keeps growing means the engine refuses them |
| `store.secret_key_set` | Whether a secret key is configured. Without one, inline secrets cannot be stored |
| `case_events` | The case messages that wait to be sent to the alert destinations: `waiting`, `begun`, `oldest_seconds`, `late`, `sent`, `failed` and `removed`. A `waiting` number that keeps growing means they are not being sent. See "Case messages" in [Alert destinations](../detections/sinks.md) |
| `store.secrets_unreadable` | Stored secrets that are encrypted with a key the server was not started with, so it cannot read them. More than 0 after a restore means the server runs with another secret key than the one the backup was made with |
| `services.missing` | Services that are not running in this process |
| `services.failed` | Services that were to start and did not, each with the error. What such a service does is not done: without `connections` nothing is ingested, without `reports` no report is sent |
| `services.impaired` | Services that run without something they need, each with the reason. The detect service is listed when it could not open `detect.db`: rules are evaluated, the state is kept in memory only, and a change to overrides or maintenance windows is refused with 503 `detect_state_unavailable` because it would be lost at the next restart |
| `routes.skipped` | Route modules that did not load |
| `scheduler.jobs` | Each background job: its interval, runs, failures, skipped runs and last error |
| `watchdog` | The platform watchdog of this process: `expected` (the process holds the worker lease, so the watchdog is meant to run), `running`, and `start_failures`, the starts of its thread that the system refused. Null without the health service |
| `process` | The role of the process that answered, and which process holds the worker lease and does the background work. See [Running more than one process](running-more-than-one.md) |

A job with a rising `failures` count or a `last_error` is the first thing to read when
ingestion or detection stops without an error in the web app.

`status` at the top is `ok` only when none of this is wrong. It is `down` when the
engine does not answer, and `degraded` when a route module was skipped, a job failed,
the scheduler or the platform watchdog is meant to run and does not, `services.failed`
or `services.impaired` names a service, `store.secrets_unreadable` is not 0, or the
keys, users and roles are as of a backup that was restored and no administrator has
acknowledged it. After a restore into a data directory without a store, the reason
`restore.access` says that the keys and users of the backup are held (none of them
signs in) and how an administrator releases them; `GET /v1/health` says the same on
the item `restore_unsettled`, and Home lists it.
`reasons` says which in words, under `scheduler`, `watchdog`, `services.<name>`,
`store.secrets` and `restore.access`, and `trailgrep status` prints them and exits with
status 1. For `restore.access` see
"Keys, users and sessions after a restore" in [Backup and restore](backup-and-restore.md).

## Watch Trailgrep with Trailgrep

The audit log and the usage counters are indexes, so queries, dashboards and rules work
on them.

- The built-in dashboards `ingest-usage` and `product-audit` show volume per source and
  what people and keys did. See [Dashboards](../dashboards/index.md).
- [The audit index](../system-indexes/audit.md) records every change and every refused
  request.
- [The detections index](../system-indexes/detections.md) records every rule match.

A rule over the audit index that fires when someone creates an API key:

```query
_index=_audit action=api_key.create | stats count() by actor.id
```

> **Note** This query was parsed and not run against audit data for this page. Check
> the action names of your deployment in [the audit log](../admin/audit.md) first.

## Limits

- **Only four faults notify.** The alerts above cover the engine, the scheduler, the
  disk and the audit writer. A change of the six health checks (late data, a failing
  source, a failing destination) sends nothing; an outside system must poll for those.
- **A stopped server sends nothing.** When the process is down or the machine is off,
  no alert leaves it. Poll `GET /healthz` from outside as well.
- The alert about a recovery is not sent as a second message: the open alert closes.
- The server log goes to standard error, with one line per request when `access_log`
  is on. Counters and timings are on `GET /metrics` in the Prometheus text format; see
  [Metrics](metrics.md). There is no OpenTelemetry export.
- Slow rules are not detected today: the rule runs carry no duration, so the `slow`
  status is never reached. See [Rule health](../detections/rule-health.md).
- The storage check sees the API server's disk only.
- The built-in engine can be reachable while its publication survey fails.
  The health check now reports a failure for an index that cannot be verified
  or has unresolved receipts. Check the survey time on the [metrics page](metrics.md).
  A routine survey does not decode every chunk. Use the read-only
  `trailgrep engine verify --deep` check described in
  [The chunk engine](chunk-engine.md) to investigate possible data damage.
- A used-up ingest budget and a deletion that does not finish are listed, not counted
  into the status. The top bar stays green; Home shows them.
- A first-seen rule at its cap of 50,000 combinations is noted on its item and stays
  `ok`. Nothing notifies when a rule reaches the cap.
- Health history is lost on restart.
