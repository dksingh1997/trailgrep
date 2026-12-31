---
title: Running more than one process
description: Know what happens when two Trailgrep server processes share one data directory, what the worker lease protects against, and what it does not make safe.
order: 9
---

# Running more than one process

Trailgrep is built to run as one server process on one data directory. That process
serves the API and does the background work: it collects data, runs detections and
reports, sends alerts and writes the audit and usage events.

A second process on the same data directory used to do all of that a second time. Now
the two agree, through one row in the store called the worker lease, which of them does
the background work. The other serves requests and waits. This protects you from a
second copy started by accident, and it gives you a standby that takes over when the
first process dies. It does not spread load over several processes; the limits at
the end of this page say why.

## The shortest example

Start a second server on a data directory that already has one. It starts, and says
what it is:

```text
  Role     standby. Another process (host siem-1, pid 4120) holds the worker lease of this data directory.
           This one serves requests and runs no background work. It takes over when that one has not renewed the lease for 30 seconds.
```

Either process says the same over the API:

```bash
curl http://127.0.0.1:8280/v1/status -H "Authorization: Bearer $API_KEY"
```

```json
{
  "process": {
    "id": "h_b1889f5651941634",
    "role": "standby",
    "mode": "auto",
    "holds_lease": false,
    "runs_background_work": false,
    "api_open": true,
    "lease": {
      "timeout_seconds": 30.0,
      "renew_seconds": 5.0,
      "holder": {
        "id": "h_119ea827f6c687ad",
        "host": "siem-1",
        "pid": 4120,
        "acquired_at": "2026-12-21T12:00:00.000000Z",
        "renewed_at": "2026-12-21T12:00:05.000000Z",
        "seconds_since_renewal": 0.0,
        "live": true,
        "this_process": false
      }
    },
    "processes": [
      {"id": "h_119ea827f6c687ad", "role": "primary", "host": "siem-1", "pid": 4120, "started_at": "2026-12-21T12:00:00.000000Z", "seen_at": "2026-12-21T12:00:05.000000Z", "this_process": false},
      {"id": "h_b1889f5651941634", "role": "standby", "host": "siem-2", "pid": 4733, "started_at": "2026-12-21T12:00:02.000000Z", "seen_at": "2026-12-21T12:00:02.000000Z", "this_process": true}
    ],
    "error": null
  }
}
```

This is the `process` part of a real answer from the server code; the other parts of
the status are left out. It was produced in a test by two server objects on one
directory with a clock the test controls. The host names and process ids were set by
hand, because both objects ran in one test process.

## Fail over on the same local address

To keep a single URL when a **process** dies, run this command under two
separate supervisors on the same POSIX host. Give both the same data directory,
engine address, credentials and listening address.

```bash
trailgrep serve --data-dir /srv/trailgrep --listen 127.0.0.1:8280 --failover
```

The first process to acquire the local file lock opens SQLite and serves requests.
The other waits before it opens the database or the socket. When the active process
exits, the kernel releases the lock and the waiting peer starts. A supervisor can
restart the failed process as the next waiting peer. Use the flag on both processes
and leave `.trailgrep-active.lock` in place. Do not mix this mode with an independently
started server on that address.

Allow for startup time and retry interrupted requests according to their idempotency.
A hung process retains its lock until it exits, so the waiting peer cannot tell a
process that hangs from one that works. Have the supervisor look at `GET /healthz` and
kill a process that no longer answers (the health check of the image, a liveness
probe): the kernel then releases the lock and the peer starts. Both processes depend
on one host and one disk. Keep [verified recovery copies](backup-and-restore.md) on another disk.
Never put an active SQLite WAL directory on a network file system.

## What the lease is

The lease is one row in `trailgrep.db`. It names the process that does the background
work: an id made when the process starts, its host, its process id, when it took the
lease and when it last renewed it.

| Moment | What happens |
|---|---|
| A process starts and the lease is free | It takes the lease and starts the background work |
| A process starts and another holds the lease | It serves requests only, and looks again every 5 seconds |
| Every 5 seconds | The holder renews the lease. The interval is a sixth of the timeout |
| The holder stops cleanly, on Ctrl-C or on the signal SIGTERM | It stops its background work and gives the lease up. A standby takes it the next time it looks, and a process that starts takes it at once |
| The holder is killed, and a process starts or looks in the same place | The row names a process that no longer exists, so the lease is taken at once. See "A restart" below |
| The holder hangs, or died where the others cannot look for its process | It stops renewing. A standby takes the lease once the last renewal is more than 30 seconds old |
| A holder that was suspended wakes up and finds the lease gone | It stops its background work at once and becomes a standby |
| The holder cannot write to the store | It keeps working until the timeout would let another process in, then stops |

Every one of these decisions is one write transaction in SQLite, so two processes that
try at the same moment cannot both win. The timeout is the setting `lease_timeout`
(`TRAILGREP_LEASE_TIMEOUT`), 30 seconds by default.

Renewals are not store records. They write no audit event and no version.

### A restart

A restart should not leave the server without background work for 30 seconds, and
two rules see to that.

**A stop is clean.** `systemctl stop`, `docker stop` and a deleted pod send SIGTERM.
The server treats it like Ctrl-C: it closes its listening socket, stops the services,
writes what is waiting and gives the lease up. The next process finds the lease free.
Background jobs that are in the middle of something are waited for: five seconds for
all of them together, not five for each (`TRAILGREP_SCHEDULER_STOP_SECONDS`). The
searches of [query jobs](../query/saved-and-jobs.md) are told to stop and are waited
for two seconds together (`TRAILGREP_QUERY_JOB_STOP_SECONDS`). What has not ended by
then ends with the process.

**A killed holder is recognised.** A process that was killed (`kill -9`, the kernel's
out-of-memory killer) leaves its row behind. A process that starts in the same place
looks up the process id in the row, and when no such process exists it takes the lease
without waiting. It logs that it did:

```text
role: this process (h_119ea827f6c687ad) holds the worker lease and runs the background work; the holder before it (h_b1889f5651941634, process 74520 on this host) no longer exists, so the timeout was not waited for
```

"The same place" means that a process id names the same process for both: the same
host name, the same machine and, on Linux, the same boot and the same process-id
namespace. When any of these differ, the timeout decides as before:

| The holder | Replaced |
|---|---|
| On this machine, in the same process-id namespace, and its process is gone | At once |
| On this machine, and its process exists, or its id was given to another process since | After the timeout |
| In another container, even with the same host name and the same volume | After the timeout |
| On another host | After the timeout |
| Written by a build from before this rule | After the timeout |
| Has the same process id as the one that looks, as two containers that both run the server as process 1 | After the timeout |

On Windows the question is never asked, and the timeout decides.

## Roles

The setting `role` (`TRAILGREP_ROLE`) says what a process may do. Leave it at `auto`
unless you have a reason.

| `role` | The process |
|---|---|
| `auto` | Takes the lease when it is free and then does the background work. Otherwise it serves requests and takes over when the holder stops renewing. This is the default |
| `api` | Serves requests and never takes the lease. If no other process holds the lease, nothing collects data or runs detections, and the process says so when it starts |
| `worker` | Takes the lease as `auto` does. Its HTTP API answers `/healthz`, `/readyz`, `/metrics`, `/v1/health` and `/v1/status` only. The sign-in routes are closed as well, so the last two need an API key |

What a process reports as its `role` in the status follows from that:

| Reported `role` | Meaning |
|---|---|
| `primary` | Holds the lease, does the background work and serves the API |
| `standby` | Does not hold the lease now and takes over when it can |
| `api` | Never takes the lease |
| `worker` | Holds the lease and does the background work; its API is closed |
| `inactive` | The process that answered is not a running server. A `trailgrep` command that works on the data directory reports this: it takes no part in the lease and never takes over. The holder of the lease is still named |

A `worker` process answers every other path with status 503. A real answer from the
server code for `GET /v1/rules`:

```json
{
  "error": {
    "code": "worker_only",
    "message": "This process runs the background work only (role worker). Send API requests to a process that serves the API."
  }
}
```

## What a process without the lease does

It does:

- Answer API requests, the web app and the MCP endpoint, reading and writing the same
  store as the holder.
- Write the `_usage` events of the requests it answered.
- Tell the store every 5 seconds that it is alive, so that each process can count the
  others.

It does not:

- Start the services' background threads: collectors, syslog listeners, the alert
  sender, the health watchdog.
- Run any scheduled job: detections, reports, lookup refreshes, retention, the
  housekeeping that writes audit events to the `_audit` index.

Most work that a request starts is saved in the store and done by the holder. A
backfill started through a standby is saved as pending, and the holder starts it the
next time it looks, within 10 seconds. A case notification waits in the store until
the holder sends it, and stays there until its delivery is recorded (see "Case
messages" in [Alert destinations](../detections/sinks.md)). A process begins to send a
case notification only while the store names it as the holder of the lease, so at a
hand-over only the one notification that was being sent at that moment can go out
twice. A test message to a destination is sent at once, by the process that answered.

Changes that two processes make to the same thing at the same moment take turns. For a
lookup table that is every change: an upload, added rows, a change of its options, a
rollback, a deletion, and the holder's scheduled refresh. Each waits for the one before
it and then works on what that one left, so rows added through two processes at once
are all in the table. A request waits for its turn for up to 30 seconds. Then it
answers 503 `lookup_table_busy`: nothing was changed, so send it again. Set
`TRAILGREP_LOOKUP_GATE_WAIT_SECONDS` (0 to 3600; 0 does not wait) where the upload of a
very large table takes longer than that.

409 `lookup_table_changed` means that the table's record was changed by something that
does not take turns, for example a server of an older version during an upgrade, while
the request was being carried out. Read the table again before you repeat the request. A
change of options that was refused this way has left nothing behind. Rows, an upload or
a rollback that had reached the table's files before the record was refused are in the
table that you then read, and rows that are sent again are added twice.

Adding rows answers the same when a threat feed replaced the table's file while the rows
were being added: the rows are not written over what the feed put. A rollback answers
the same when a threat feed has replaced the table's file and the table's record does
not show it yet, or replaces it while the rollback is being made: what the feed put is
not undone. The record follows the file as soon as the feed has written it, or at the
holder's next look at the table files, which it takes every 60 seconds.

The turns are kept with a lock file for each table in `lookups/.gates/` of the data
directory; the files are empty and stay there. Whatever writes a table's files, a threat
feed too, also holds `lookups/.lock` for the moment it switches the table (see
"Replacing a table" in [Lookup tables](../transform/lookup-tables.md)). The wait for
that lock has a limit of its own, which that page names. A request that runs into it is
answered with 503 `lookup_table_busy` as well, and has changed nothing.

Alert deliveries that a request asks for are sent by the holder as well. Today that
means the alerts opened from a backtest with `notify`. The process that answered writes
them to the store, and the holder looks there for alerts that no process is sending,
every 2 seconds (`TRAILGREP_DETECT_DELIVERY_LOOK_SECONDS`). No process has to be
restarted, and it does not matter whether the process that answered still runs. At a
hand-over of the lease two processes can send for a short time; each alert is held by
one of them, so none is sent by both. The section "With more than one process" of
[Sinks](../detections/sinks.md) has the details and the settings.

## A job runs once for each interval

A hand-over must not run a scheduled job twice. Every job carries a run key: its name
and the number of the interval it runs for. A job that runs every 60 seconds has one
key for each minute. The process that records a key first runs the job; one that comes
to the same key finds it taken.

In a test, the first process ran a job with a 60 second interval and died. The second
took over 31 seconds later, inside the same minute, and did not run the job again. It
ran it when the next minute began.

Two things follow:

- After a hand-over or a restart, a job waits for its next interval. That is at most 5
  minutes for the purge of old sessions, at most 60 seconds for reports and lookups and
  at most 15 seconds for detections.
- The key says that a job started, not that it finished. A job that was cut off when
  its process died is not run again for that interval. The next interval does the work.

`GET /v1/status` shows for each job, under `scheduler.jobs`, how often this process
found the interval already taken (`already_run`).

Each run of a job gets a thread of its own. When the system has no thread to give, the
job did not run: it is counted as failed, the log says that it could not be started,
and it is tried again soon and not a whole interval later. The environment variable
`TRAILGREP_SCHEDULER_START_RETRY_SECONDS` bounds that wait: 5 seconds, from 0.1 to
3600. A job with a shorter interval waits its interval.

The scheduler itself runs on one thread, started when the process takes the worker
lease. When the system has no thread for it at that moment, the process holds the lease
and runs no job. It does not stay that way until a restart: at every renewal of the
lease the process asks for the thread again, no sooner than
`TRAILGREP_SCHEDULER_START_RETRY_SECONDS` after the last refusal, and the scheduler
runs from the first thread it is given. A scheduler thread that ended is started again
the same way, at the next renewal. While the scheduler does not run, the log says so at
every refused start, `trailgrep_scheduler_expected` is 1 and
`trailgrep_scheduler_running` is 0, `trailgrep_scheduler_start_failures_total` counts
the refusals, `GET /v1/status` answers `degraded` and gives the reason under
`reasons.scheduler`, and the alert `system.platform.scheduler-stalled` says that the
thread could not be started. Giving up the lease, stopping the server and a scheduler
that is turned off end the asking.

The platform watchdog of the health service has a thread of its own, started at the
same moment, and it is asked for again in the same way when the system refused it.
While it does not run, `GET /v1/status` answers `degraded` and gives the reason under
`reasons.watchdog`. [Health](health.md) says what the watchdog does and names its
retry setting.

## Connections with more than one process

The position of every connection (its cursor, its counters, its error streak, the
progress of a backfill) is in `connections.db` in the data directory, and every process
opens that file. The process that holds the lease runs the connections. Any process
answers requests, and some requests write to the same state: rotating credentials and
resuming clear the error streak, a pushed request counts what it received, a cancel
marks a backfill. Each such change is one transaction that changes only its own fields,
so a request answered by one process does not undo the cursor that the other process
saved at the same moment, and no event is read from a vendor twice because of it.
The health of a connection is checked by the process that runs the connections and
by every request that pauses, resumes or rotates one. A system detection
(`system.source.*`) is raised once for each episode whichever of them looks, and
resolved once; see [Source health](../ingestion/source-health.md).

Two processes that start at the same moment on a new data directory, on one of an
earlier release that has to be brought up to date, or on one that a restore brought
back, both come up with their connections service, and both keep the state of their
detections in the data directory. They open the same database files, and the one that
comes second waits for the first, for up to 30 seconds. The same holds for two
`trailgrep collect` commands that start together.

When a process stops, or loses the lease, it starts no further run. Runs that were
waiting for a free thread are dropped; the process that runs the connections next does
them. Runs and backfills that are under way get 20 seconds in all to end, so that the
lease is given up in time. The environment variable `TRAILGREP_CONNECTIONS_STOP_SECONDS`
sets that time, from 0 (do not wait) to 600.

A run that is under way is told to stop, and ends at its next safe point instead of
going on beside the process that runs the connections by then:

- a storage connection takes no further file and asks its queue no more; a listing
  that was cut short is made again by the next run, from the same place;
- a pull connection asks the vendor for no further page, and a pause before another
  try ends at once; the pages of the poll that was cut short are not kept, so the next
  run asks for them again;
- a push connection takes no further buffer file;
- a stream connection reads no further; what it read is stored and its position kept;
- inside a file, the run stops after the events it has read, and the file is read on
  from there.

Such a run records neither a success nor a failure: the error count of the connection
and the time of its next run stay as they were. What a run cannot cut short is the one
request it is in (to a vendor, a queue or a store): a run that is still in it after
the stop time is left to end by itself, and the log says how many there were. Nothing
of it is lost: a run that is cut off continues from what it saved, as after a crash.

## What is kept by each process

Some state is in the memory of each process and is not shared:

| State | Effect with two processes |
|---|---|
| Rate limits | A caller is allowed each limit once per process |
| Idempotency keys | A repeated create is recognised only by the process that answered the first one |
| The history on the health page | Each process has its own |
| The figures on the metrics page | Each process counts its own requests. Scrape every process |

Sign-in lockouts are not in this list. Failed sign-ins are counted in the store, so
they hold for every process and survive a restart. A sign-in is acted on in one store
transaction that reads the account again, so a new password, a lockout or a disabled
account in one process holds for a sign-in that another process was checking at that
moment.

Processes may start together on an empty data directory. Each opens the new database,
waiting for the others where it has to, and with `TRAILGREP_ADMIN_API_KEY` set they
create the first key once; see [API keys](../admin/api-keys.md).

A deletion request is in the store as well, and the events it names are hidden from
every query at once in the process that took the request. Another process reads the
list of pending deletions again every five seconds, so for up to five seconds it can
still show those events.

The list of deletions is one stored value that every process changes: the one that
takes a request adds a deletion, and the holder of the worker lease ends a deletion
when the engine has removed its events. Each change reads the list and writes it in
one transaction of the store, which lets one writer work at a time among all the
processes. A request that comes in while another process is ending a deletion waits
for that change, a fraction of a second, and both are in the list afterwards. The
limit of 20 pending deletions per index counts what every process took. If two
processes check the deletions at the same moment, the deletion is ended once and
`events.delete_applied` is written once.

When more than one process shares the data directory, `GET /v1/health` says so in
words. From the same two server objects as above:

```json
{
  "processes": {
    "count": 2,
    "role": "standby",
    "per_process": ["rate_limits", "idempotency_keys", "health_history", "metrics"],
    "note": "2 server processes share this data directory. Rate limits, idempotency keys, the health history and the measurements on the metrics page are kept in memory by each process: a caller is allowed each limit once per process, and a repeated request is recognised only by the process that answered the first one. The background work runs in one process, the holder of the worker lease."
  }
}
```

The list of processes under `items` is left out here; it is the same list as in the
status. With one process `note` is `null`.

## Where to look

| Place | What it shows |
|---|---|
| The lines printed at start | The role, when it is not the usual one: `standby`, `api` or `worker` |
| `GET /v1/status` | `process`: the role of the process that answered, the holder of the lease and every process seen within the timeout |
| `GET /healthz` | The same `process` part, for a caller with the `settings:read` permission. Anyone else gets the status and the time only |
| `GET /v1/health` | `processes`: the count and what is kept by each process |
| The log | One line when a process takes the lease and one when it loses it |

The two log lines:

```text
role: this process (h_b1889f5651941634) holds the worker lease and runs the background work
role: this process (h_119ea827f6c687ad) lost the worker lease; its background work stops
```

## Where this is safe

The lease is as sound as the file locking under SQLite, and the store keeps its files
in SQLite's WAL mode. That sets the boundary.

| Deployment | Safe |
|---|---|
| Several processes on one host, data directory on a local disk | Yes |
| Several containers on one host that mount one volume from a local file system | Yes |
| Processes on different hosts that share the data directory over a network file system | No |
| Any network file system without working POSIX locks, which includes many NFS and SMB mounts | No |

The reason for the two "No" rows: in WAL mode SQLite keeps an index in memory that all
processes share through a file they map. Processes on different hosts cannot share it,
whatever locks the file system offers. On such a mount two processes can both believe
they hold the lease, and the database files themselves can be damaged. The lease does
not detect this.

The deployment files in `deploy/` keep one server on purpose:

- The Helm chart runs one pod with the strategy `Recreate`. The pod also holds the
  Quickwit container, and the default Quickwit metastore is a file that allows one
  writer, so a second pod is unsafe with or without the lease.
- The CloudFormation and Terraform stacks run one task on a network file system. Two
  tasks there are the unsafe case of the table.
- The Compose file and the systemd unit start one process.

In all of them the lease is protection against an accident on one host, for example a
second `trailgrep serve` started by hand on the data directory of a running one.

## Several deployments on one engine

This is the other way round: not two processes on one data directory, but two
deployments, each with its own data directory and its own secret key, that send their
events to the same engine, for example one Quickwit node. They stay apart by name.
Every index of a deployment
is `<prefix><name>` in the engine, the built-in audit, usage and detections indexes
included, and a deployment only lists, searches and deletes names that start with its
own prefix. The prefix is `trailgrep-` unless `TRAILGREP_ENGINE_INDEX_PREFIX` says otherwise:

```bash
export TRAILGREP_ENGINE_INDEX_PREFIX=qs3-
```

Rules for sharing:

- Give each deployment its own prefix, and let no prefix begin with another. A
  deployment with `acme-` also matches the names of one with `acme-prod-` and would
  list, search and delete its indexes. The default `trailgrep-` counts: next to a
  deployment that keeps the default, do not choose a prefix that starts with
  `trailgrep-`.
- Set the variable in the environment of the server and of every `trailgrep` command run
  for that deployment. It is refused in the configuration file for that reason; see
  [Server configuration](configuration.md).
- Choose it before the first event arrives. Changing it later hides the events stored
  under the old prefix until it is changed back.
- A backup records the prefix, and a restore under another one is refused unless you
  force it; see [Backup and restore](backup-and-restore.md).

`GET /v1/status` shows the prefix in effect under `engine.index_prefix`, and
`trailgrep doctor` prints it.

On 24 December 2026 this was tried with two deployments on one Quickwit node, one with
the default prefix and one with `qs3-`: both reported healthy in `GET /v1/health`, and
neither listed the other's indexes.

## Limits

- The index prefix keeps deployments apart by name, and only inside Trailgrep. The engine
  does not enforce it: whoever can reach the Quickwit node directly reads every
  deployment's indexes, and the deployments share its disk, memory and query capacity.
  Trailgrep does not check that no prefix begins with another.
- This is not a way to scale out. All background work runs in one process, so a
  second process adds nothing to collection or detection. Each service starts its own
  threads only in the process that holds the lease, and work a request hands to such
  a thread waits in a process without it, as described above. The services were
  written for one process, and only the paths named on this page were tried with
  two.
- There is no leader election beyond the lease, and no fencing: a holder that hangs
  for longer than the timeout in the middle of a job finishes what it was doing when it
  wakes, while the new holder already works. Its next renewal fails and it stops then.
- A take-over from a holder that hangs, or that died where the standby cannot look
  for its process, needs between 30 and 35 seconds after the last renewal with the
  default timeout. Data that a collector would have fetched in that time is fetched afterwards.
  The syslog listeners of the dead process are gone, and the new holder opens its own
  only when it takes over; what senders pushed in between is lost unless they retry.
  So is what the dead process held in the buffers of its listeners. The lines that
  were kept on disk at an earlier stop are stored by the new holder.
- Rate limits, idempotency keys, the health history and metrics are kept by each
  process, as listed above.
- The processes compare their own clocks. On one host that is one clock.
- `trailgrep status` prints the role, and `trailgrep status --json` the whole `process`
  part. Run against a data directory and not a server, the command itself is the
  process that answers, so its own role is `inactive`; read `process.lease.holder` for
  the server.
- A container that restarts usually runs the server as process 1 again, under the same
  host name. That is the last row of the table in "A restart": the lease is taken after
  the timeout unless the stop was clean. Give the container time to stop
  (`docker stop` waits 10 seconds by default) so that it is.
- A process id is given out again after a while. If the dead holder's id belongs to
  another process by the time someone looks, the holder counts as alive and the timeout
  decides.
- Everything on this page was exercised in tests with two server objects on one data
  directory and a clock the tests control: the stop on SIGTERM with a real signal sent
  to the test process, the killed holder with a stand-in for the question whether a
  process exists. A real restart was observed once, on 24 December 2026 and before
  the two rules of "A restart" existed: the new process was a standby for 30 seconds
  and then took the lease. A killed process under the new rules and a real shared
  volume were not tried.
