---
title: Run on several machines
description: Spread the chunk engine over several machines with search nodes that read for the server and ingest nodes that write one index together, and know what each setting does and what happens when a node stops.
order: 58
---

# Run on several machines

The chunk engine can be spread over several machines. **Ingest nodes** write one index
together, so more machines ingest more per second. **Search nodes** read chunks for
the searches of the server, so a search that reads a large part of the index gets the
processors of every node. Use them when one machine ingests or searches too slowly.
One server still plans every search and runs the detections.

The nodes share two things: the place of the index, which is a bucket or a folder that
every machine sees, and one key. Nothing else is set up between them.

## The shortest example

On every machine, name the engine and where the index is:

```bash
export TRAILGREP_ENGINE=chunk
export TRAILGREP_ENGINE_URL=s3://example-trailgrep/index
```

On each machine that ingests, start an ingest node. Every node that is started with
the same arguments works on the same files, and no file is read by two of them:

```bash
trailgrep node ingest s3://example-logs/AWSLogs --source aws:cloudtrail --index cloudtrail --workers 8
```

Make one key for the deployment. The server and every search node get it as
`TRAILGREP_CLUSTER_KEY`; ingest nodes do not need it:

```bash
openssl rand -hex 32
```

On each machine that reads for searches, start a search node:

```bash
trailgrep node search --listen 0.0.0.0:8291 --workers 8
```

On the server, name the search nodes, then start it as always:

```bash
export TRAILGREP_CHUNK_SEARCH_NODES=http://10.0.0.11:8291,http://10.0.0.12:8291
trailgrep serve
```

See how far the ingest has got from any machine:

```bash
trailgrep node status s3://example-logs/AWSLogs --source aws:cloudtrail --index cloudtrail
```

```text
job         cloudtrail-f851a8ea
files       6
done        6
in work     0
failed      0
left        0
events      6000
read        5.0 MB
parts       64
parts held  0
held by     nobody
```

> **Note** The status output is from a run on a folder of six small files. The bucket
> names and addresses above are examples. Every node on this page was run as a process
> of its own on one laptop, with the index in a local S3 stand-in; nothing here was run
> on separate machines or in a cloud.

## The three kinds of process

| Process | Command | How many | What it holds |
|---|---|---|---|
| Server | `trailgrep serve` | One | The data directory: users, rules, alerts, connections. It plans every search |
| Search node | `trailgrep node search` | Any number | Nothing but a cache of what it read |
| Ingest node | `trailgrep node ingest` | Any number | Nothing. Its progress is written next to the index |

Readers and writers are separate processes. A machine can run one of each. Neither
opens the data directory of the server, and neither talks to the other: writers put
segments into the bucket, and readers get them from there.

## Search nodes

A search first finds, from the word index, the chunks that can hold a match. A search
that has few chunks to read is answered by the server itself. A search that has at
least four chunks and 40,000 events to read is split: each search node gets a share of
the chunks in proportion to its worker processes, reads them, and sends back the
matching rows or the partial counts. The server puts the answers together. The result
is the same as without nodes.

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `TRAILGREP_CLUSTER_KEY` | Server and every search node | none | The key requests between them are signed with. At least 16 characters, the same everywhere |
| `TRAILGREP_CHUNK_SEARCH_NODES` | Server | none | Comma-separated reader URLs. Use a separate `https://host:port` URL for each TLS identity. Plain HTTP expands DNS to all addresses |
| `TRAILGREP_CLUSTER_REQUIRE_TLS` | Planner and node listeners | `0` | Set to 1 to refuse plaintext reader targets and require a certificate on node listeners. See [TLS](tls.md) |
| `TRAILGREP_SEARCH_MAX_CONCURRENT` | Server | 8 | Active API searches per process, 1 to 1,024. Sustained pressure halves capacity, rounded down to at least one |
| `TRAILGREP_SEARCH_QUEUE_SIZE` | Server | 32 | Additional waiting searches, 0 to 10,000. Zero disables queueing |
| `TRAILGREP_SEARCH_QUEUE_TIMEOUT_MS` | Server | 1000 | Maximum time to wait for an API slot, 1 to 600,000 milliseconds |
| `TRAILGREP_SEARCH_MAX_QUEUE_BYTES` | Server | 67108864 | Combined UTF-8 text bytes waiting for API slots, minimum 1 |
| `TRAILGREP_SEARCH_TIMEOUT_SECONDS` | Server | 30 | Finite, positive deadline in seconds including queueing, discovery, reads and aggregation |
| `TRAILGREP_SEARCH_MAX_AGGREGATION_BYTES` | Server | 268435456 | Estimated retained bytes per query including subqueries, minimum 1 |
| `TRAILGREP_SEARCH_MAX_BUCKETS` | Server | 50000 | Maximum charged groups per query, minimum 1 |
| `TRAILGREP_SEARCH_ALLOW_PARTIAL_RESULTS` | Server | false | Keep false to reject results with unresolved publication receipts. Check the partial flag separately for query scan limits |
| `TRAILGREP_STORAGE_MAX_READS` | Every storage client | 32 | Concurrent HTTP reads, 1 to 1,024, including streams until consumed or closed |
| `TRAILGREP_STORAGE_MAX_WRITES` | Every storage client | 8 | Concurrent writes, 1 to 1024 |
| `TRAILGREP_STORAGE_MAX_CONTROL` | Every storage client | 2 | Separate slots for lease operations, 1 to 256 |
| `TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT` | System queries | 2 | Scheduled searches that run at once per process, 1 to 256. Up to 64 more wait in arrival order for a permit |
| `TRAILGREP_SYSTEM_SEARCH_TIMEOUT_SECONDS` | System queries | 120 | Scheduled query deadline, 1 to 3600 seconds. It covers the wait for a permit and the search |
| `TRAILGREP_PRESSURE_MEMORY_PERCENT` | All nodes | 90 | Memory threshold, 10 to 100 percent |
| `TRAILGREP_PRESSURE_CPU_PERCENT` | All nodes | 80 | Throttled CPU periods, 1 to 100 percent |
| `TRAILGREP_PRESSURE_CPU_LOST_MS` | All nodes | 500 | Milliseconds throttled per second, 1 to 60000 |
| `TRAILGREP_PRESSURE_CPU_SECONDS` | All nodes | 10 | Sustained CPU pressure interval, 1 to 3600 seconds |
| `TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT` | Server | `120` | Seconds the server waits for one node before it gives its chunks to the others |
| `TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT` | Server | `3` | Seconds a node has to take a connection, never more than the timeout above. A node whose machine is gone is silent, it does not refuse |
| `TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS` | Server | `2` | Seconds between two looks of a search at the nodes it waits for. A node that does not answer `/healthz` twice in a row is given up at once; so is one that missed a single look, once another node has answered for it. `0`: never looked at |
| `TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS` | Server | `5` | Once a node has answered, or one was asked nothing: seconds without another answer before what the slower nodes still owe is also asked of such a node, and of a further one when that one is silent as long. What a node owes that missed a look is asked of one at once. `0`: never |
| `TRAILGREP_CHUNK_SCAN_WORKERS` | Server | The processors less one, at most 8 | Worker processes of the server itself. They read when no search node answers |
| `TRAILGREP_CHUNK_GROUP_VALUES` | Server and every search node | `2048` | The most different values of a filter's fields in a chunk that are checked one by one. A chunk with more is answered through the words of the filter. It changes no answer |
| `--listen` | Search node | `127.0.0.1:8291` | The address the node listens on |
| `--workers` | Search node | `TRAILGREP_CHUNK_SCAN_WORKERS` in the environment of the node, else one for each processor of its machine, at most 64 | Processes of the node that read chunks, from 0 to 64 |
| `TRAILGREP_CHUNK_CACHE_DIR`, `TRAILGREP_CHUNK_CACHE_BYTES` | Search node | A temporary folder, `8GiB` | Where a node keeps what it read from the bucket, and how much |
| `TRAILGREP_READER_MAX_INFLIGHT` | Search node | `8` | Active scan and page requests per reader, 1 to 256 |
| `TRAILGREP_READER_QUEUE_SIZE` | Search node | `32` | Additional requests that may wait, 0 to 1,024. Zero disables waiting |
| `TRAILGREP_READER_QUEUE_TIMEOUT_MS` | Search node | `1000` | Maximum queue wait in milliseconds, 1 to 60,000 |
| `TRAILGREP_READER_MAX_INFLIGHT_BYTES` | Search node | `134217728` | Total bytes of authenticated active and queued requests. Enter decimal bytes, from 1 byte to 16 GiB |
| `TRAILGREP_READER_TASK_TIMEOUT_SECONDS` | Search node | `120` | Cooperative deadline for one request, including time in the queue, 1 to 3,600 seconds |
| `TRAILGREP_METRICS_TOKEN` | Search node | unset | Separate read-only bearer credential for `GET /metrics`, at least 16 printable ASCII characters |
| `TRAILGREP_CHUNK_REPLY_CACHE_BYTES` | Search node | `8MiB` | How many bytes of whole replies a node keeps in memory for exact repeats of a request, as bytes or with a unit. `0` keeps none |

Reader admission counts authenticated work only. If every reader refuses a
request and the planner has no local scan pool, the API returns HTTP 429.
Honor the retry delay. An exhausted search deadline returns HTTP 504. Neither
response establishes that a reader has failed.

Store capacity is shared on POSIX by processes with the same user, temporary
directory and settings. Containers with separate temporary filesystems have
separate allowances. Other platforms limit each process. Use consistent limits
on every worker, and add the per-container budgets when sizing a host.
The query budget estimates retained data. Allow extra headroom for decoding,
request bodies, Python and native memory. A synchronous operation can run
until its next cooperative check. Monitor configured and effective API capacity,
queued bytes, timeouts and rejections while tuning these settings.

To add a search node, start it and add its address to `TRAILGREP_CHUNK_SEARCH_NODES`.
When the list holds one host name for all nodes, such as the name of a service in a
container platform, a new node is used within 10 seconds and the server is not
restarted. To take a node away, stop it.

Use `GET /healthz` for liveness and `GET /readyz` to decide whether to send
new work. Both probes are public on the internal listener. An unavailable
reader returns 503 on the readiness probe while it can still finish accepted
requests. Keep the listener private. Every `/v1/` request requires the
cluster signature. `GET /metrics` returns 401 unless you configure and send
its separate bearer credential. Never give the scraper the cluster key.

For bursts of scans and page requests, the planner can reuse a connection
after verifying the previous response signature and consuming the entire
body. Each request still has its own signature, deadline and admission check.
The planner keeps at most one spare connection per endpoint and eight in
total. It stops using a socket after 250 ms of inactivity or ten seconds of
age. The reader reserves at most eight connections for reuse, capped by its
active request limit, and waits up to one second for the next request. Health
probes use fresh connections. Older readers can serve one request per socket.

The reader reserves a slot and accounts for body bytes before reading a scan
or page request. A full queue, excess bytes, queue timeout or sustained
resource pressure can produce a 429. The planner can reassign that share in the
same search. Readiness returns when there is capacity. A busy reader retains
the work it has already accepted. The byte setting limits wire input. Leave
memory for expanded payloads, scan workers, aggregation state and caches.

The planner can shorten the task deadline. When it disconnects or the deadline
expires, a reader stops at the next cancellation check. A synchronous storage
call or native operation can take longer to return. Abandoned work in a
multiprocessing pool retires that pool. Another search sharing a scan has its
own deadline and can retry its outstanding work.

When many clients run the same search, a node shares work on identical immutable
chunks. Each search still checks which segments belong to the current index.
The signed `GET /v1/stats` response includes `scan_cache`. Its `hits` count
reused answers, `shared` counts requests that joined a scan already running, and
`misses` counts new scans, all measured in chunks. Check these alongside latency
for first-time queries. A high hit rate can hide the cost of a cold scan.
`hung_up` counts disconnected callers, including requests abandoned after
another node answered first. Compare this with queue wait, timeouts and
`worker_restarts_total`. The worker pool starts lazily, so zero live children
before the first scan is normal. Inspect `pool` for queued and active counts,
bytes, oldest ages and outcomes. Both caches report evictions and byte limits.

For an aggregation a node answers with the different values of each chunk and how
many events have each, not with one entry for each event, so the server's memory
does not grow with the number of events it counts. The exceptions are `percentiles`,
and a sum or an average of numbers with fractions: those need every event in the
order it came in, and the server then holds a number for each matching event while
it answers. Its memory grows with the size of such a search, so give the server
room for the largest one you expect to run.

The image and the unit files set `MALLOC_ARENA_MAX=4`. It is a setting of the C
library, not of Trailgrep: by itself the C library keeps a heap for each thread, up to
eight for every processor, and what a thread has freed stays with its heap. The server
reads the answers of the nodes on up to 64 threads. With eight searches at once on a
24 GB index and three nodes it held 840 to 930 MB with a heap for each thread and 450
to 580 MB with four heaps, and answered as many searches. Set another number in the
environment when you measure that it suits your machine better; `0` is the C library's
own choice.

Each node keeps up to 64 MiB of per-chunk scan answers. An additional 8 MiB
stores encoded replies for exact repeats of an entire scan or page request.
`TRAILGREP_CHUNK_REPLY_CACHE_BYTES` sets that size, and `0` turns this second
cache off. It holds up to 512 replies, each at most 512 KiB, so it never holds
more than 256 MiB whatever the setting. Its `reply_cache` counters measure
requests, while `scan_cache` counts chunks only when the full reply was
unavailable. Both report `entries` and `bytes`, and `reply_cache` reports its
`limit`.

The planner still discovers the live segments for each query. A change to the
requested segments, rows, order, query or footer version changes the cache key.
The node authenticates each request and signs each response. A restart clears
both in-memory caches. Allow separate space for the disk cache, Python objects,
active requests and workers.

## Ingest nodes

An ingest node works on a **job**: the files under one path, read as one source type
into one index. The files are spread over 64 parts by their names. A worker process
takes a part that nobody holds, ingests its files, lets go of it, and takes the next.
What is done is written next to the index, in `_ingest/<job>/`, so a node that is
started later goes on where the job stands.

| Option | Default | Meaning |
|---|---|---|
| `--workers` | `TRAILGREP_INGEST_WORKERS` in the environment of the node, else one for each processor of its machine, at most 64 | Worker processes of this node, from 1 to 64. Each ingests one part at a time |
| `--partitions` | `64` | Parts of the job. At most this many worker processes work at once, over all nodes |
| `--batch-events` | `16000` | Maximum events in a request. Engines without receipt checkpoints can repeat up to this many per interrupted worker |
| `--batch-bytes` | `67108864` | Input bytes before flushing a batch, limited by the worker's share of the node allowance. A record can cross the threshold |
| `--lease-seconds` | `60` | How long the parts of a node that went away stay held |
| `--watch`, `--interval` | off, `30` | Keep looking for new files, every so many seconds |
| `--job` | From the index, the path and the source type | The name of the job |
| `--state` | Next to the index | Another bucket or folder for the job. An engine other than the chunk engine needs it |
| `--profile` | `lean` | The profile of an index the job creates |
| `--all-files` | `TRAILGREP_INGEST_ALL_FILES` in the environment of the node (`1` or `0`), else off | Take every file under the path. Without it a node takes the files whose names look like the source type, which for `aws:cloudtrail` is a key such as `AWSLogs/111122223333/CloudTrail/us-east-1/...` |
| `--forget` | off | Ingest nothing. Forget what the job has written down as done, so that the nodes started next read every file again. For an index that was deleted. Stop every node of the job first |

### Writer readiness and resource limits

A watched writer supervises each worker, even with `--workers 1`. Only a single
one-shot worker can run inside the parent. The supervisor tracks each worker
independently. A successful lease renewal alone cannot hide a stuck batch.
Set the following environment variables before starting the writer.

| Variable | Default | Meaning |
|---|---:|---|
| `TRAILGREP_INGEST_STALL_SECONDS` | 600 | Maximum time between worker progress updates, from 3 to 86,400 seconds. Set this above the longest individual listing page, batch, publication check or cleanup. A child gets at least 30 seconds to start. Intentional idle and retry sleeps extend the deadline |
| `TRAILGREP_INGEST_MAX_INFLIGHT_BYTES` | 536870912 | Input budget in bytes divided among the workers, from 1 MiB to 1 TiB. Each worker builds a single batch. Parsed rows, compression buffers and native allocations need extra memory |
| `TRAILGREP_INGEST_PRESSURE_WAIT_SECONDS` | 60 | One-shot pressure wait from 0 to 3600 seconds |
| `TRAILGREP_INGEST_OBJECT_RETRY_SECONDS` | 5 | How long a file waits before it is read again after a read that failed because of the store, from 1 to 3,600 seconds. The wait doubles with each such failure in a row |
| `TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS` | 300 | The longest such wait, from 1 to 86,400 seconds and not less than the first. A file the store keeps failing on is read once in this time for as long as that lasts |
| `TRAILGREP_MERGE_FORCE_SEGMENTS` | 256 | Segment count for overriding pressure deferral from 2 to 1000000. Free space requirements still apply |
| `TRAILGREP_MERGE_MEMORY_FACTOR` | 6 | How many times the bytes it reads an automatic merge is taken to need in memory, from 0 to 1024. A merge reads no more segments than fit in what the writer may still use below `TRAILGREP_PRESSURE_MEMORY_PERCENT` of its memory limit, and several smaller merges are made where more have gathered. The segment count above does not override it. Zero sizes no merge by memory |
| `TRAILGREP_INGEST_MIN_FREE_BYTES` | 134217728 | Reserve on each local index, state, cache and temporary volume, 0 bytes to 1 PiB. New claims require the reserve plus room for all workers' batch input, and take it from the engine's cache of the bucket when that holds enough. Zero disables the fixed reserve only |
| `TRAILGREP_INGEST_CHECK_INDEX` | 1 | When a worker asks the index for events of the files of a part before it reads the first of them, if the job has nothing written down about that part. The node ingests nothing more when the index already holds such events. `0` never asks. `1` asks where the records a job keeps with its index cannot tell: on another engine than the built-in one, on an index without receipts, and for a job that an earlier release started. `2` asks always. Any other value stops the node when it starts. See "A part with nothing written down" below |
| `TRAILGREP_INGEST_CHECK_FILES` | 1000 | File names in one such question, from 1 to 10000 |
| `TRAILGREP_NODE_METRICS_LISTEN` | Unset | Optional writer monitoring address. The sample cluster listens privately on `0.0.0.0:8292` |
| `TRAILGREP_METRICS_TOKEN` | Unset | A dedicated bearer token of at least 16 printable ASCII characters. When unset, the writer refuses metrics requests |

The parent serves `GET /healthz` for liveness. `GET /readyz` returns 503 during
startup, shutdown, a stale worker, capacity pauses and unsuccessful passes.
It also returns 503 while the writer is short of a worker process:
`trailgrep_writer_workers_alive` is then below `trailgrep_writer_workers_configured`,
and the writer has said on its standard error which worker ended and why it is not
started again. A worker that cannot open its job because the bucket or the engine
does not answer is alive and not ready, and says so once.
An idle writer between successful polls is ready. For monitoring use the
[authenticated metrics endpoint](metrics.md). The pending-object, pending-byte
and pending-receipt gauges cover currently owned partitions. The pending bytes
count the listed sizes of unfinished objects, including any prefixes already
read. Check the whole job with `trailgrep node status` before declaring it done.
A file that waits for a store that failed is no reason for a writer to be not ready:
the writer goes on with every other file. `trailgrep node status` shows such files
under `to retry`, and `trailgrep_writer_source_failures_total` rises with every read
of them that fails.
A process crash can interrupt metric updates. The persisted receipts and
checkpoints are the authoritative record for recovery.

Under sustained memory pressure or CPU throttling the node stops claiming more
work. Two successive high memory samples trigger pressure. Memory must fall
five percentage points below the configured threshold before the high memory
state clears. Two clear samples allow normal admission to resume. Automatic compaction checks pressure and estimated disk requirements between
merge groups. Each merge it holds back adds one to
`trailgrep_writer_merges_deferred_total`, which the writer dashboard charts beside
the chunks and segments made. A count that keeps rising means the node is short of
memory or disk: segments gather until it has room, and searches open more of them.
Explicit compaction still runs when requested. A one-shot writer
waits up to its configured pressure budget before returning a capacity error. A watched writer polls
for recovery without claiming more partitions. Volumes can still fill during an
operation, so monitor free space separately.

A stalled child is killed and replaced within the job's restart allowance.
Its successor waits for lease expiry and resolves outstanding publication
receipts before replay. When the restart allowance is exhausted the readiness
probe stays unhealthy. An external supervisor must replace a frozen parent or
VM. Docker Compose's health check alone reports failures without restarting
a running container. Allow more than 120 seconds for graceful stops.

A node says on its standard error how many files it leaves alone because of their
names, once, and again when the number changes:

```text
note: 4 of the 4 files under file:///srv/logs have a name the source type aws:cloudtrail does not expect and are left alone. Start the nodes of the job with --all-files (TRAILGREP_INGEST_ALL_FILES=1) to ingest them too.
```

A job can be started again with `--all-files`: it goes on with the files it left
alone, and no file is ingested twice.

To add an ingest node, start the same command on another machine. To take one away,
stop it with Ctrl-C or `SIGTERM`: it writes down how far it got and lets go of its
parts, and another node goes on at once. A node that is told to stop while it still
starts has nothing to write down and leaves at once with status 143.

A worker process tidies an index on a thread of its own, after the request that
stored the events has answered: it merges small segments, removes the segments a
merge replaced, names new segments in the commit record and writes the footers
object. At most one further round waits for an index. A worker that is told to stop
starts no merge any more. It finishes the merge that is under way, and the round that
waits only names new segments in the commit record and writes the footers object. So
a node that is stopped takes as long as the rest of one merge to go, and the next
writer merges what it left. Over a slow store a node used to start one merge after
another on its way out and was killed when its time to stop was over. A worker that is
killed while it merges loses nothing: another writer merges what gathered once its
merge lease has ended. Set `TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE=0`
in the environment of a node to have its workers tidy before each request answers, as
the server does. A value other than `1` or `0` stops the node when it starts.

A round of this tidying that fails does not fail the request, on the thread of the
worker or before the request answers: the request has stored its events and says so,
and nothing is sent again. The round is counted in
`trailgrep_writer_maintenance_failures_total`, the log of the worker says it once, and
the next round tries again. See [Metrics](metrics.md).

Every node of a job has to be started with the same path, source type, index and
number of parts. A node that is started with other ones under the same job name stops
with a message that says which one differs. `--all-files` is not one of them: nodes
with and without it work on the same job.

A job belongs to one index. The job writes down which index it ingests into, and a
node compares that with the index when it starts and each time it takes a part. When
the index was deleted, or deleted and created again, although files are written down
as done, the node ingests nothing and says so: going on would leave those files out
of the new index. To ingest every file again, stop the nodes of the job, run the same
command once with `--forget`, and start the nodes again. `--forget` removes what the
job wrote down and does not touch the index.

A file is read as the listing described it: an object by its ETag, a local file by its
size and modification time. A file that was replaced or written to after it was
listed is left out. Nothing is written down for it, the node counts it as `changed`
in its report and says so on its standard error, and the next look at the source
ingests what is there then. A node that is not started with `--watch` ends without
the file and says to start it again. A file in a local folder that is still being
written is therefore not ingested until it stops changing.

Run every node of a job with the same release of Trailgrep. Since 30 December 2026
a job is of version 3: each part also keeps a witness of its newest checkpoint, and
a record inside the index of what it last published. A node of this release goes on
with a job that an earlier release started, and the job says 3 from that first start
on. A node of an earlier release that is started afterwards refuses the job and says
that it was `written by another release of Trailgrep`. So stop every node of a job
before you upgrade them, and do not start an earlier release on the job again.

The first start of this release also writes the record for every part that an
earlier release has ingested, before it ingests anything more. From then on a job
folder that is lost or put back from another copy stops the nodes instead of
ingesting every file again. A job folder that is lost before that first start has no
such record. The nodes are stopped by the index itself then, which holds events of
the files: "A part with nothing written down" below has what they say and the ways
on. A job folder that is put back from an older copy before that first start is only
seen for the parts the copy has nothing about, so upgrade while the job folder is
intact.

A node of an earlier release that was still running during the upgrade is not held
off: it read the job before. When such a node wrote to a part afterwards, the nodes
of this release stop at that part and say `missing established ingest checkpoint` or
`ingest checkpoint does not match the index`. Nothing was lost. Stop every node of
the job, and for the part the message names (`p0007` here) remove both kinds of
objects below. `<hex job name>` is the job name with every character as two
hexadecimal digits (`printf %s trail | xxd -p`).

```text
<where the job is kept>/_ingest/<job>/parts/p0007.g*.checkpoint.*
<where the index is kept>/<index id>/ingested.*.<hex job name>.p0007.g*
```

Then start the nodes of this release again. They go on after the files that are
written down, and no event is stored twice. Removing only one of the two kinds is
still refused. A node names one part at a time, so repeat this for each part it
names. Do this only when the job folder is complete and current. When the job
folder or the index was restored from a copy, restore both from the same snapshot
instead, as [Backup and restore](backup-and-restore.md) says. Do not use `--forget`
for this: the nodes would read every file again, and every event that is in the
index would be stored a second time.

### A part with nothing written down

A part that the job has nothing written down about is not taken for a new one on that
alone. What a job wrote down can be lost, or be put back from a copy that is older than
the index, and then nothing in the job says that its files are in the index already.
So before a worker reads the first file of such a part, it asks the index whether it
holds events of the part's files, `TRAILGREP_INGEST_CHECK_FILES` names in one search.
When it does, the node ingests nothing more, ends with status 1 and says:

```text
The node stopped: the index trail already holds 80 events of files of part 0 that the ingest job trail-job has nothing written down about (trail/2026/12/00/file-000.json.gz is one): what the job wrote down was lost or put back from a copy that is older than the index, or a job of another name has ingested these files. The node ingests nothing more, because every such event would be stored twice. To go on where the job stood, stop its nodes and put what it wrote down (_ingest/trail-job) back as it was when the index was last written; to start over instead, stop the nodes of the job, forget what it wrote down (`trailgrep node ingest` with the same arguments and --forget) and start them again: every file is then read again, and the events the index still holds of them are stored a second time unless the index is deleted first. To leave this question out, start the nodes with TRAILGREP_INGEST_CHECK_INDEX=0.
```

There are three ways on.

- Put the folder of the job back as it was when the index was last written. The nodes
  go on after the files that are written down, and no event is stored twice.
- Run the command once with `--forget` and start the nodes again. They read every
  file again. The events the index held when the job was forgotten do not stop them,
  and are in the index twice afterwards unless you delete the index first.
- Start the nodes with `TRAILGREP_INGEST_CHECK_INDEX=0`. No worker asks, and a part
  with nothing written down is read from its start. This is for a second job that is
  meant to ingest files which another job has ingested into the same index.

The question is asked only where nothing else can tell. A job that this release
started on an index of the built-in engine with receipts keeps a record of every part
with the index, and that record refuses a part whose state is gone: such a job is not
asked about, and a second job of another name over the same files ingests them. The
question is asked on another engine, on an index without receipts, and for a job that
an earlier release started or whose `job.json` was lost. It searches every segment of
the index for each name, about a third of a millisecond of processor time for one name
and one segment, which is hours for a new source of 100,000 files on an index of
several thousand segments. `TRAILGREP_INGEST_CHECK_INDEX=2` asks always, and then
also stops a second job over files the index holds. Use it for the first start after
the whole folder of a job of an earlier release was lost: nothing is left then that
says the job is an older one, and the default does not ask.

When the index holds nothing of the files, the worker writes the first checkpoint of
the part before it sends its first request. From then on the part has something
written down and is not asked about again, also not for the files that arrive later.
A job of this release on a chunk index with receipts does not depend on the question:
each of its parts keeps a record inside the index, as the paragraphs above say. The
question is what stops a job of an earlier release that lost its folder before this
release first opened it, a job on an index without receipts, and a job on an engine
other than the chunk engine.

One case looks the same and is none: a node of an earlier release that was killed
during the very first request of a part, after the engine stored the request and
before the node wrote anything down. The index then holds events of the part and the
job has nothing written down about it. Start the nodes once with
`TRAILGREP_INGEST_CHECK_INDEX=0`: they read the part from its start, and that one
request is in the index twice, as it would have been before.

## When a node fails

| What happens | What follows |
|---|---|
| A search node stops answering | It gets no chunks until it answers again. The server looks every 10 seconds |
| A search node fails in the middle of a search | Its chunks go to the other nodes in the same search. The search does not fail |
| A search node is frozen, or its machine hangs, while a search waits for it | The search asks it every `TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS` (2) whether it is there. Its chunks are asked of another node after the first look it misses, and it is given up when that node answers or it misses a second look |
| A search node is there and slow, or one request of it hangs | After `TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS` (5) its chunks are also asked of another node, and of a third when the second is as slow. The first answer is used. The node stays in the list |
| The store closes a connection that a node kept for its next request | A node looks at a kept connection before it writes to it, and opens a new one when the store has closed it. A read that was written at the same moment is sent once more; a write is tried again as after any failure. No search and no ingest call fails |
| The store is away for some seconds: it restarts, or the network to it is down | Every request to it is sent again, 5 times in all (`TRAILGREP_BUCKET_ATTEMPTS`), with waits that add up to 3.75 to 7.5 seconds. A store that is back within 3.75 seconds fails no search and no ingest call. One that is away for longer fails those that were under way: a search answers with an error, and a batch is sent again by whoever sent it. More attempts cover a longer time: 8 cover 25 seconds. [Chunk engine](chunk-engine.md) has the table under "When the store does not answer" |
| The connection to the bucket drops while a search reads a part of a segment | The rest of that part is asked for again, of the same version, three times at most (`TRAILGREP_BUCKET_BODY_RESUMES`). The search does not fail |
| A worker process of a search node is killed, as the system does to a process that takes too much memory | Under a search, the node reads the chunks of that request itself. The next search gets a new set of worker processes, also when the worker was killed between two searches |
| Every search node is gone | The worker processes of the server read the chunks. The search is slower and does not fail |
| An ingest node is stopped | It writes its progress and releases its parts. Another node goes on at once, in the middle of the file |
| An ingest node is killed, or its machine is lost | Its parts are free after `--lease-seconds`. Another node goes on after the last request that was written down |
| An ingest node is held up for longer than `--lease-seconds`: its container was frozen, its machine slept | It sends nothing more for the part and another node goes on after the last request that was written down. The node says that it lost the lease, takes another part, and leaves with status 0 when it is stopped |
| An ingest node is killed while it merges segments | The other nodes go on writing and do not merge until its merge lease ends, 95 seconds after it was last renewed. Then one of them merges what gathered |
| A node or the server is held up while it merges or removes events, for longer than its lease | Another machine takes the lease and rewrites the index. The commit record of the first one is refused with status 409, and what it wrote is removed. Run again, its merge or deletion starts from the index as it is now |
| The upload of a merged segment gets no answer and arrives later | No commit record names the segment. It is not read, and it is removed an hour later |
| The upload of a segment of new events gets no answer and arrives later | The ingest call failed and wrote a void receipt for it. The segment is not read, and it is removed an hour later. The events that were sent again are in the index once |
| The receipt of a segment gets no answer, and another machine names the segment in a commit record and removes the receipt before the writer has asked | The writer reads the commit record, finds the segment named, and the ingest call succeeds. Until 26 December 2026 the call failed and the events were in the index twice after they were sent again |
| A request to delete an index gets no answer and arrives after the index was deleted and created again | The bucket refuses it. The engine writes over the settings of a deleted index, on the settings it read, and never deletes them. Until 26 December 2026 the late request took the settings of the new index |
| The receipt of a segment is deleted from the bucket before a commit record names the segment | The segment is not read, and no search says so. It is kept for seven days. `trailgrep engine repair --index NAME` counts it, and `--unacknowledged adopt` takes it in |
| A request that changes the settings of an index, such as its retention period, gets no answer and arrives after someone else changed them | The bucket refuses it: the settings are written only on the ones that were read |
| The store does not answer when an ingest call checks its index or writes a receipt | The call fails and says that it cannot tell whether its events are stored. The node asks the engine again for up to `TRAILGREP_INGEST_RESOLVE_SECONDS` (300) and sends nothing meanwhile. When the events are stored it goes on after them. The node saves the pending request in the part's state before asking. After a timeout or takeover, the next holder checks that request before sending any of its events again |
| A segment is lost from the bucket or the disk | Searches of that index fail and name the segment. Put it back, or go on without it with `trailgrep engine repair --index NAME`. A segment of new events is missed from the moment its receipt is stored, which is before the ingest call returns. In an index without receipts, one that no commit record names yet is not missed |
| Events are deleted, or retention runs, while a search reads the index | The search sees the index before the deletion or after it. A deletion is one commit record, however many segments it rewrites. A search that was reading a segment the deletion removed is run again once and reads by the new record |
| The server stops in the middle of a deletion of events | Before the commit record of the deletion was written, nothing was removed. After it, every matching event is out of the index for every reader, and whoever rewrites the index next removes what is left of the old segments |
| The commit record of an index is lost, or the index was copied without it | Searches of that index fail and say so. Put the record back from a copy. `trailgrep engine repair --index NAME` stops and changes nothing; with `--without-record` it writes a record from the segments that are stored, which can bring back events that were deleted |
| An index is deleted and created again while a search node keeps its listing of it | The node asks for the commit record of its listing by name, finds it gone, and lists the new index |
| The index is deleted, or deleted and created again, while a job has files written down as done | The nodes of the job ingest nothing and say so. Stop them, run the command once with `--forget`, and start them again |
| What a job wrote down is lost while the index holds its events: the job folder, its `parts/` or its `job.json` | The nodes ingest nothing and end with status 1. A job of this release on a chunk index with receipts says `ingest checkpoint does not match the index` or `missing job for established ingest checkpoint`, by the record its parts keep inside the index. Any other job says that the index `already holds` events of files it has `nothing written down about`: a worker asks the index before it reads the first file of such a part (`TRAILGREP_INGEST_CHECK_INDEX`). Put the folder back as it was when the index was last written. `--forget` starts over, and stores the events the index still holds a second time |
| The job folder or the index is put back from a copy that is older than the other | The nodes ingest nothing for that part. The command prints `The node stopped: ingest checkpoint does not match the index for .../parts/p0001; restore the job and index from the same snapshot.` and ends with status 1. Under `Restart=on-failure` the unit starts again every 5 seconds and stops the same way, so stop it. Restore the job and the index from the same snapshot and start the nodes again. `--forget` is not the way back: the nodes would read every file again and every event in the index would be stored a second time |
| A merge or another part of the tidying fails after a request stored its events, for example on a disk without room for the merged segment | The request answers with what it stored, and nothing is sent again. The round is counted in `trailgrep_writer_maintenance_failures_total` and the log says it once. The next round tries again. Until one goes through, small segments gather and searches open more of them |
| A file is replaced or written to after it was listed | It is left out and counted as `changed`. The next look at the source ingests what is there then |
| The bucket cannot be reached by an ingest node | A one-shot worker retries every 5 seconds and gives up after five consecutive failures. A running watch backs off between 5 and 60 seconds with jitter, also when the bucket or the engine cannot be reached while a worker starts: the worker says so on the standard error, asks again until it can and is not ready meanwhile. A worker of a node without `--watch` that cannot start ends, and the node ends with status 1. A worker that the job refuses (other settings, another release, an index that is not the one the job ingested into) ends and is not started again: a node that watches says why, goes on with the workers it has, is not ready and ends with status 1 |
| A worker process of an ingest node is killed, as the system does to a process that takes too much memory, or a worker of a node that watches ends on its own with a failure (it leaves with status 75) | The node starts another in its place and says so on its standard error, at most `TRAILGREP_INGEST_WORKER_RESTARTS` times (5) in `TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS` (3,600) and 5 seconds apart. What the worker held is ingested by another when its lease runs out. A node that has started as many as it may says so, goes on with the workers it has and is not ready. It starts the missing worker when one of those starts is long enough ago, and ends with status 1 when it is still short of a worker at its end. A node none of whose workers runs, and that may start none, ends with status 1 |
| A file cannot be read because what it holds cannot be decoded | It is tried three times, marked failed and left. `trailgrep node status` counts it under `failed`, and the node ends with status 1 |
| A file cannot be read because the store failed: it could not be opened, or its bytes stopped coming | None of the three attempts is used up. A node that watches reads the file again after `TRAILGREP_INGEST_OBJECT_RETRY_SECONDS` (5), then after twice as long each time, up to `TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS` (300), and goes on from the events that were already sent. The wait is written down with the job, so another node and a node that was started again keep to it. Until the file is read, `trailgrep node status` counts it under `failed`, `to retry` and `left`, and the writer counts each such read in `trailgrep_writer_source_failures_total`. A node without `--watch` reads the file three times and ends with status 1; the next run reads it again |
| The server stops | Searches and detections stop until it runs again. Ingest nodes go on |

On a chunk index with receipts, the node saves each file’s position and the
pending segment identity together before publishing the receipt. This costs one
additional state write per segment. If the node dies before recording final
progress, its replacement checks the receipt. It skips an accepted segment,
retries a cancelled one and stops for an unresolved one. Keep the job state and
index together when restoring a backup.

Delivery is still at least once. Older indexes without receipts and other engines
can repeat the last request of each worker after a crash. Changing or forgetting
job state can also replay files.
[Chunk engine](chunk-engine.md) has the commit record and `trailgrep engine repair`.

## Choosing sizes

Three sizes decide how long a search takes and how much it asks of the bucket: the
worker processes of a node, the events in a chunk, and the chunks in a segment. The
defaults are the values that measured best on one laptop. The numbers are under
"Measured".

### Worker processes

A node starts as many worker processes as its machine has processors. A worker
process decodes and filters chunks, or parses and compresses events, and that keeps
one processor busy. It waits for the bucket in threads of its own, 16 unless
`TRAILGREP_CHUNK_FETCH_THREADS` says otherwise, so waiting needs no further process.
Each process keeps the connections of those threads open for the next request, up to
`TRAILGREP_BUCKET_IDLE_CONNECTIONS` (16) for 4 seconds
(`TRAILGREP_BUCKET_IDLE_SECONDS`), and opens no connection for a request while one is
kept.

More processes than processors add nothing. Twice the processors plus one is the usual
number for processes that mostly wait. It was measured: 29 processes on 14 processors
searched as fast as 14, to within 4%, and ingested as fast as 10.

| Setting | Default | Set it when |
|---|---|---|
| `--workers` of a search node, or `TRAILGREP_CHUNK_SCAN_WORKERS` in its environment | One for each processor, at most 64 | The machine has other work as well |
| `--workers` of an ingest node, or `TRAILGREP_INGEST_WORKERS` in its environment | One for each processor, at most 64 | The machine has other work as well, or the job is a handful of files |
| `TRAILGREP_INGEST_WORKER_RESTARTS` in the environment of an ingest node | `5`, from 0 to 1000 | Something else restarts the whole node when a worker is lost (`0`: a lost worker is not started again and the node ends with status 1), or workers are killed often and the node should keep starting them |
| `TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS` in the environment of an ingest node | `3600`, from 0 to 604800 | The seconds over which the node counts the workers it started again: a start that is longer ago is forgotten, so a node that runs for weeks is not left short for good by the few workers it lost. Set it lower when workers are lost more often than the node may start them, or to `0` to count every start for as long as the node runs, as every node did before 30 December 2026. A value that is no number of the range is refused when the node starts |
| `TRAILGREP_CHUNK_SCAN_WORKERS` of the server | The processors less one, at most 8 | The server reads chunks itself and its machine has more than 9 processors |

A search node that also has to hold other work, or a machine that runs a search node
and an ingest node, shares its processors between them.

Starting the processes takes time. A job of 6 small files took 2.3 seconds with 14
worker processes and 0.5 seconds with `--workers 1`, on the laptop of the
measurements.

### What a search asks of the bucket

A search node keeps what it read on its disk. A search over data that was read before
asks the bucket for the list of segments and for nothing else. The table is for an
empty cache: a node that was just started, or data that no search has read yet.

| Step | Requests | Bytes |
|---|---|---|
| List the segments, read the settings and the commit record of the index | 4; the settings and the record are asked for side by side | A few kilobytes, and about 17 bytes of record for each segment |
| Read the footers object: the footer of every segment and the list of the slices of its word index | 1 | 7 KB for each segment of 64 chunks, 18 KB for each of 256 |
| Read the end of a segment the footers object does not list: one that was written since, or a small one | One for each such segment | At most 256 KiB each |
| Read the slice of the word index that a word of the search is in, in every segment in the time range, when the search names a word, a value or an id | One for each segment, and one more for each further word in the segments that hold the first | About 50 KB a slice |
| Read the chunks that can hold a match | One for each run of neighbouring chunks, of at most 16 MiB | The chunks: about 97 bytes for each event |

A search for one event therefore sends 6 requests and one more for each segment. The
numbers on this page were measured before there were commit records, with one request
less: 5 and one more for each segment. In an index of 1.9 million events in 5 segments
the search sent 10 and fetched 0.9 MB: 0.7 MB is the chunk that holds the event, 33 KB
is the footers object, and the rest is five slices of word index. Fewer segments mean
fewer requests.

The footers object is written by a machine that ingests, at most once a minute, and
by the server after a deletion and on its hourly retention run. It is a copy: a search
node that finds none, or an old one, reads the ends of the segments it does not know.
[Chunk engine](chunk-engine.md) has its settings.

A search for several words that all have to be there asks every segment for the
longest word, and for the other words only the segments that hold it. A search that
names no word reads no word index.

Two things keep this table short. The word index of a segment is cut into slices when
the segment is written: before that was built, a search fetched the whole word index of
every segment in the time range, about 16 bytes for each event, 33.3 MB for the search
above. The footers object holds what a search needs of the end of every segment: before
it was built, a search read the last 256 KiB of each segment, and the search above sent
14 requests and fetched 2.2 MB. Both are under "Sizes" below.

### Events in a chunk and chunks in a segment

| Setting | Default | Meaning |
|---|---|---|
| `TRAILGREP_CHUNK_ROWS` | `8000` | Events in a chunk, from 100 to 1,000,000 |
| `TRAILGREP_CHUNK_COMPRESSION` | `auto` | Set on writers and compactors. `deflate` skips LZMA2 for faster compression and decompression. Measure the storage increase on your data. Readers accept both settings in the same index. |
| `TRAILGREP_CHUNK_DEFLATE_WITHIN` | `30` | Set on writers and compactors. With `auto`, a stream is written with DEFLATE when that is at most this many percent larger than LZMA2, from 0 to 1000. A larger number gives chunks that are larger and read faster. Readers accept any mix |
| `TRAILGREP_CHUNK_SEGMENT_CHUNKS` | `256` | The most chunks in a merged segment, from 2 to 4096. With `2` nothing is merged |
| `TRAILGREP_CHUNK_MERGE_AT` | `8` | Small segments of about one size are merged once this many have gathered, from 2 to 64 |

Set them the same on the server and on every ingest node. They apply to what is
written and merged from then on, and a search reads chunks and segments of any size.
A chunk holds no more events than one write request, and a merge fills up only chunks
that are less than half full. So raise `--batch-events` together with
`TRAILGREP_CHUNK_ROWS`.

**Events in a chunk: keep 8,000.** A chunk is fetched and decoded whole. A smaller
chunk makes the search for one event faster once the cache is filled: 14 ms with 1,000
events in a chunk, 24 ms with 8,000, 37 ms with 16,000. Everything else got worse with
smaller chunks. With 1,000 events the index was 10.0% of the raw logs instead of 9.2%,
a search for a word in 0.2% of the events sent 241 requests on an empty cache instead
of 41, and a count over all events took 496 ms instead of 335 ms. A word in 0.2% of
the events is still in most chunks, because its events are spread over time: in 208 of
252 chunks of 8,000 events and in 1,035 of 1,940 chunks of 1,000.

**Chunks in a segment: keep 256.** With a filled cache the number of segments made no
difference: a search for one event took 24 to 32 ms with 136 segments and with 2. With
an empty cache every segment in the time range costs a request for a slice of its word
index, so larger segments mean fewer round trips. In the index of 23.9 GB of logs a
search for one event by its `_id` sent 57 requests with 64 chunks in a segment and 16
with 256, fetched 3.9 MB and 1.3 MB, and behind a bucket with latency it took 0.29
seconds and 0.21. Larger segments are paid for when writing: while segments were merged
each byte of the index was written 2 to 3 times instead of once. Segments of more than
256 chunks were not measured. The size of a segment does not decide how much word index
a search reads: a slice is about 50 KB in a segment of 64 chunks and in one of 256.

An index that holds segments of less than half that size, written with a smaller value,
is merged as events arrive: such segments count as small. `trailgrep engine compact`
merges them at once.

**The cache of a search node.** Give it room for the chunks that are searched often
and for the word index, which is 1.3% of the raw logs when every slice of it has been
read. The default of `TRAILGREP_CHUNK_CACHE_BYTES` is `8GiB`.

## Measured

One laptop ran every node as a process of its own (Apple M4 Pro, 14 cores of which 10
are fast, 48 GB of memory), with the source files and the index in an S3 stand-in on
the loopback address. All nodes share the processors of that one machine. The numbers
show that the parts work together and what the coordination costs. They do not show
what more machines add.

The data is the public flaws.cloud CloudTrail set, copied ten times with the event ids
changed in each copy: 200 gzip files, 23.9 GB of JSON, 19,392,070 events. The record is
`bench/results/chunk-engine-cluster.json`, written with `bench/harness/cluster.py`.

### Ingest

| Run | Nodes × processes | Seconds | MB a second | CPU seconds per GB | Events in the index | Twice | Segments | Index, of raw |
|---|---|---|---|---|---|---|---|---|
| One node | 1 × 8 | 529 | 45.2 | 158 | 19,392,070 | 0 | 64 | 9.2% |
| Four nodes | 4 × 2 | 524 | 45.6 | 160 | 19,392,070 | 0 | 69 | 9.2% |
| Four nodes, more processes than fast cores | 4 × 3 | 459 | 52.1 | 191 | 19,392,070 | 0 | 61 | 9.2% |
| Four nodes, one killed after 150 seconds and replaced | 4 × 2 | 554 | 43.2 | 151 | 19,392,070 | 0 | 55 | 9.2% |

- Eight processes ingest as fast on four nodes as on one: 45.6 against 45.2 MB a
  second. Each of the four nodes read 49 to 51 of the 200 files.
- The node that was killed had finished 15 files. The node started in its place read 35,
  the other three 48 to 53, every file was finished and no event was lost.
- No event was in the index twice in that run. In an earlier run of the same drill,
  the events of one request (16,000) were: the node was killed between writing a
  segment and writing down that it had.
- That earlier run found a fault, which is fixed. The node that was killed held the
  lease that lets one node at a time merge segments, that lease lasted ten minutes,
  and nobody merged for the rest of the run: the index ended with 904 segments. The
  lease now lasts 90 seconds and is written again by its holder every 30. The run in
  the table is the drill on that code.

### Search

The index of the first run, 52 segments after merging, searched with the cache filled.
Each time is the better of two runs, and every column gave the same counts. The
queries are in the record.

| Search | Events matched | One process | 8 processes of the server | 2 nodes × 4 | 4 nodes × 2 | 4 nodes × 3 |
|---|---|---|---|---|---|---|
| A rare word | 45,000 | 18.25 s | 4.49 s | 4.84 s | 4.53 s | 3.61 s |
| An address | 13,219,190 | 31.15 s | 6.35 s | 7.18 s | 6.96 s | 5.77 s |
| Two field values | 6,407,670 | 19.54 s | 5.25 s | 6.23 s | 5.92 s | 5.28 s |
| A common word, newest 100 | 1,209,880 | 12.16 s | 3.27 s | 3.58 s | 3.48 s | 2.77 s |
| A phrase | 4,354,260 | 37.11 s | 9.66 s | 10.84 s | 10.49 s | 9.06 s |
| Count of a filter | 1,209,880 | 4.27 s | 0.55 s | 0.57 s | 0.55 s | 0.44 s |
| Top values of a filter | 1,209,880 | 7.56 s | 1.07 s | 1.33 s | 1.24 s | 1.10 s |
| Top values, all events | 19,392,070 | 21.84 s | 3.17 s | 4.08 s | 3.86 s | 3.44 s |
| Count by day, all events | 19,392,070 | 32.21 s | 5.05 s | 5.69 s | 5.23 s | 4.48 s |
| One event by its id | 1 | 0.04 s | 0.04 s | 0.05 s | 0.05 s | 0.05 s |

- Eight processes on search nodes took up to 29% longer than eight processes of the
  server itself, because the chunk lists and the answers travel over HTTP. Twelve
  processes on four nodes were faster than eight of the server in six of the nine
  searches that are spread.
- A search for one event is not spread. It took 0.04 to 0.05 seconds in every column.
- With empty caches the nine searches took 2.6 to 12.2 seconds with eight processes
  of the server and 2.9 to 14.4 seconds with four nodes of two processes: every node
  fetches its share of the index from the bucket.
- A search node was killed one second into a count over all events, with four nodes
  of two processes and two processes of the server. The search took 5.1 seconds
  instead of 3.8, the 610 chunks of the dead node went to the other three, and the
  answer was the same. With every node killed the two processes of the server gave
  the same answer in 14.4 seconds.

### Sizes

The runs below are in `bench/results/chunk-engine-sizing.json`, written with
`bench/harness/sizing.py`. "Empty cache" is a search by a process that has read nothing
yet. "Bucket with latency" is a second stand-in on the same files that adds 15 ms to
every request and sends 100 MB a second.

#### Worker processes of a search node

One search node on the index of 23.9 GB of logs, and a server with no worker processes
of its own. The cache is filled, except in the last column.

| Processes | Top values, all events | A field value, counted | A phrase | All events, empty cache, bucket with latency |
|---|---|---|---|---|
| 1 | 18.7 s | 3.70 s | 64.7 s | 24.8 s |
| 2 | 10.1 s | 1.89 s | 32.3 s | 16.5 s |
| 4 | 6.38 s | 1.02 s | 18.8 s | 12.8 s |
| 6 | 5.21 s | 706 ms | 14.3 s | 13.9 s |
| 8 | 4.57 s | 549 ms | 11.6 s | 11.2 s |
| 10 | 4.29 s | 485 ms | 10.7 s | 10.6 s |
| 12 | 4.15 s | 465 ms | 9.74 s | 10.3 s |
| 14 | 4.13 s | 424 ms | 9.17 s | 10.5 s |
| 20 | 4.10 s | 429 ms | 8.92 s | 10.5 s |
| 29 | 4.18 s | 440 ms | 8.95 s | 10.5 s |

- Every search got faster up to 10 processes, the number of fast processors, and by up
  to 14% more with 14.
- With 20 and with 29 processes the times were those of 14, to within 4%.
- The count over all events levels off near 4.1 seconds. Planning it and putting the
  answers together is done by one process.
- The table was measured before the word index was cut into slices and not again.
  The search of the last column names no word. With 8 processes of the server and an
  empty cache it fetched 2,204 MB then and fetches 1,879 MB now.

#### Worker processes of an ingest node

One ingest node and three copies of the data set: 60 files, 7.2 GB of JSON.

| Processes | Seconds | MB a second | CPU seconds per GB |
|---|---|---|---|
| 10 | 144 | 49.6 | 175 |
| 14 | 144 | 49.7 | 205 |
| 29 | 143 | 50.0 | 201 |

Ingest was as fast with 10 processes as with 14 and with 29: the machine has 10 fast
processors, and more processes used more CPU for the same work. On one copy of the
data set, 20 files, 4 processes ingested 23.2 MB a second and 8 processes 38.8.

#### Events in a chunk

One copy of the data set, 1,939,207 events, written with each size and with about
512,000 events in a merged segment each time. Searches ran with 8 worker processes.

| Events in a chunk | Chunks | Index, of raw | Word index | One event, filled cache | Chunks read for a word in 0.2% of the events | Requests for it, empty cache | The same search, filled cache | Top values, all events, filled cache |
|---|---|---|---|---|---|---|---|---|
| 1,000 | 1,940 | 10.03% | 41.2 MB | 14 ms | 1,035 of 1,940 | 241 | 306 ms | 496 ms |
| 2,000 | 970 | 9.58% | 36.6 MB | 15 ms | 645 of 970 | 114 | 283 ms | 407 ms |
| 4,000 | 485 | 9.32% | 33.7 MB | 18 ms | 363 of 485 | 71 | 255 ms | 387 ms |
| 8,000 | 252 | 9.17% | 31.3 MB | 24 ms | 208 of 252 | 41 | 247 ms | 335 ms |
| 16,000 | 122 | 9.02% | 28.3 MB | 37 ms | 108 of 122 | 33 | 256 ms | 319 ms |
| 32,000 | 75 | 8.95% | 27.0 MB | 51 ms | 72 of 75 | 28 | 292 ms | 312 ms |

The table was measured before the word index was cut into slices. The row of 8,000
events was measured again afterwards: 41 requests, 244 ms and 331 ms.

#### Chunks in a segment

The same events with 8,000 in a chunk. The search is for an identifier that is in one
event. The identifier is five words, and the segment that holds the event is asked
for the other four: up to 4 of the requests.

| Most chunks in a segment | Segments | Index, of raw | Requests, empty cache | MB fetched | Empty cache | Empty cache, bucket with latency | Filled cache | Bytes written for each byte of index |
|---|---|---|---|---|---|---|---|---|
| 2, nothing is merged | 136 | 9.39% | 142 | 24.2 | 620 ms | 868 ms | 34 ms | 1.0 |
| 8 | 34 | 9.24% | 40 | 3.3 | 99 ms | 274 ms | 28 ms | 2.0 |
| 32 | 13 | 9.20% | 22 | 1.5 | 51 ms | 186 ms | 26 ms | 2.5 |
| 64 | 5 | 9.16% | 14 | 1.1 | 48 ms | 180 ms | 27 ms | 2.9 |
| 256 | 2 | 9.13% | 11 | 0.9 | 45 ms | 195 ms | 29 ms | 2.5 |

The last column is from when the indexes were first written. The searches were run
twice, with the same requests and bytes both times; each time shown is the lower of
the two. The same search on the same indexes before the footers object, in one run:

| Most chunks in a segment | Requests, empty cache | MB fetched | Empty cache | Empty cache, bucket with latency | Filled cache |
|---|---|---|---|---|---|
| 2, nothing is merged | 217 | 48.2 | 666 ms | 1.09 s | 32 ms |
| 8 | 73 | 12.1 | 111 ms | 377 ms | 26 ms |
| 32 | 34 | 4.8 | 65 ms | 233 ms | 26 ms |
| 64 | 18 | 2.4 | 48 ms | 225 ms | 24 ms |
| 256 | 12 | 1.4 | 47 ms | 217 ms | 26 ms |

And before their word indexes were cut into slices:

| Most chunks in a segment | Requests, empty cache | MB fetched | Empty cache | Empty cache, bucket with latency | Filled cache |
|---|---|---|---|---|---|
| 2, nothing is merged | 216 | 61.3 | 776 ms | 1.23 s | 26 ms |
| 8 | 72 | 42.8 | 262 ms | 491 ms | 28 ms |
| 32 | 30 | 36.1 | 163 ms | 312 ms | 24 ms |
| 64 | 14 | 33.3 | 117 ms | 337 ms | 24 ms |
| 256 | 8 | 31.7 | 104 ms | 413 ms | 26 ms |

- With 2 chunks in a segment 40 of the 136 word indexes are large enough to be cut,
  and a search still reads the other 96 whole: most of the 24.2 MB.
- The footers object of the 136 segments is 160 KB and lists 135 of them: the last one
  is smaller than 256 KiB and is read whole in one request.
- The times with a filled cache are the same to within what one measurement varies.
  For the 136 segments, 25 searches run in turn on the copy from before and on the
  copy with slices had medians of 29.4 to 30.0 ms and of 28.6 to 30.7 ms.
- An index written with slices from the start was ingested at 37.0 MB a second where
  the one from before was ingested at 36.7, and is 218.9 MB where that one is 219.0.

The index of 23.9 GB of logs, as it was merged with 64 chunks in a segment, and a copy
of it merged again with 256. That merge took 80 seconds and wrote the 2.2 GB of the
index once more. Cutting the word indexes into slices wrote each copy one more time,
in 82 and 73 seconds.

| Most chunks in a segment | Segments | One event by its `_id`: requests, empty cache | MB fetched | Empty cache | Empty cache, bucket with latency | Filled cache | A word in 0.2% of the events: MB fetched, empty cache | Empty cache, bucket with latency |
|---|---|---|---|---|---|---|---|---|
| 64 | 52 | 57 | 3.9 | 122 ms | 292 ms | 34 ms | 1,520 | 4.39 s |
| 256 | 11 | 16 | 1.3 | 68 ms | 205 ms | 35 ms | 1,518 | 4.48 s |

Two runs again, and the lower time of the two. Before the footers object, in one run:

| Most chunks in a segment | Segments | One event by its `_id`: requests, empty cache | MB fetched | Empty cache | Empty cache, bucket with latency | Filled cache | A word in 0.2% of the events: MB fetched, empty cache | Empty cache, bucket with latency |
|---|---|---|---|---|---|---|---|---|
| 64 | 52 | 108 | 17.1 | 144 ms | 415 ms | 30 ms | 1,533 | 4.55 s |
| 256 | 11 | 26 | 4.0 | 137 ms | 219 ms | 33 ms | 1,521 | 4.31 s |

Before the word indexes were cut into slices:

| Most chunks in a segment | Segments | One event by its `_id`: requests, empty cache | MB fetched | Empty cache | Empty cache, bucket with latency | Filled cache | A word in 0.2% of the events: MB fetched, empty cache | Empty cache, bucket with latency |
|---|---|---|---|---|---|---|---|---|
| 64 | 52 | 108 | 330 | 686 ms | 1.02 s | 34 ms | 1,846 | 5.30 s |
| 256 | 11 | 26 | 304 | 541 ms | 798 ms | 31 ms | 1,820 | 4.97 s |

- A search for one event in the 52 segments fetches 3.9 MB where it fetched 330 MB
  at first and 17.1 MB with slices. Of the 17.1 MB, 13.6 MB were the ends of the 52
  segments; the footers object that stands for them is 0.35 MB, and 0.20 MB for the 11
  segments. The rest of the 3.9 MB is 52 slices of word index and the chunk.
- It sends 57 requests where it sent 108: one for the footers object in place of 52
  for the ends. Behind the bucket with latency that took 292 and 295 ms in the two
  runs, and 415 ms before. With 11 segments the times of before and after are as close
  as two runs of one: 219 ms, then 205 and 212 ms.
- A search that reads many chunks fetches the chunks as before, 300 to 313 MB less
  word index, and with 52 segments 13 MB less of their ends. The word in 0.2% of the events
  is in 2,028 of the 2,434 chunks. Its search sent 362 requests with 64 chunks in a
  segment and 283 with 256, where it sent 413 and 293. Its times did not change by
  more than one run differs from the next.
- The identifier of five words sent 89 and 40 requests, fetched 5.4 MB and 2.4 MB
  and took 330 ms and 240 ms behind the bucket with latency, where it sent 140 and 50,
  fetched 18.7 MB and 5.1 MB and took 475 ms and 269 ms. Its longest word is the same
  in the ten copies of the data set, so it is in 10 events, in 8 of the 52 segments
  and in 6 of the 11, and each of those segments was asked for the other four words.
- Writing the footers object took 0.04 seconds for the 52 segments and changed no
  segment.

## In containers

`deploy/docker/docker-compose.cluster.yml` starts one server, search nodes and ingest
nodes from one image. The number of each is a setting, and the search nodes are found
through the name of their service:

```bash
docker compose -f docker-compose.cluster.yml up -d --build --scale search=4
```

The Compose file was run on 26 December 2026 on one laptop, with one server, two
search nodes and two ingest nodes, and the measuring harness started the nodes as
containers of the same image, each with 2 processors, 4 GB and 2 worker processes.
The bucket was the stand-in on the same laptop. The data was the CloudTrail set:
2.39 GB, 1,939,207 events.

| Ingest nodes | First run | Second run | Events in the index twice, second run |
|---|---|---|---|
| 1 | 162 s, 14.7 MB a second | 316 s, 7.6 MB a second | 0 |
| 2 | not measured | 183 s, 13.1 MB a second | 0 |
| 4 | 78 s, 30.8 MB a second | 120 s, 19.9 MB a second | 32,000 |

The two runs took the same CPU time, 115 to 127 CPU seconds per GB. In the second the
worker processes waited for the bucket about half of the time, after the laptop had
slept and Docker had started its virtual machine again. With 4 nodes, one node waited
longer than its leases last and lost two files to another node; the request it was in
the middle of for each file (16,000 events) is in the index twice. That is what
"at least once" in the section "When a node fails" means, and it did not happen in
the first run.

Searches with every cache filled, on the index of the second run:

| Search | 4 nodes, Python reader | 4 nodes, native reader | 1 node, Python reader | 1 node, native reader |
|---|---|---|---|---|
| A rare word | 488 ms | 281 ms | 1.7 s | 1.0 s |
| An IP address | 599 ms | 389 ms | 2.1 s | 1.1 s |
| Two field values | 603 ms | 509 ms | 1.7 s | 1.5 s |
| A common word, newest 100 | 394 ms | 258 ms | 1.2 s | 758 ms |
| A phrase | 937 ms | 697 ms | 3.6 s | 2.5 s |
| Count of a filter | 71 ms | 72 ms | 195 ms | 161 ms |
| Top values, all events | 370 ms | 352 ms | 853 ms | 719 ms |
| Events per day, all events | 471 ms | 420 ms | 1.5 s | 1.2 s |
| One event by its id | 40 ms | 40 ms | 40 ms | 39 ms |

On empty caches, 33 of the 40 first runs of a search took 0.7 s to 1.6 s with 4
nodes and up to 3.9 s with 1 (one event by its id: under 0.1 s). The other seven took
8 s, 20 s or about 61 s, with either reader, and no node was counted as failed. With
the nodes as processes on the same laptop, none of 20 such searches took more than
1.9 s, so the waiting is between the containers and the laptop; where exactly was
not found. The figures are in `bench/results/chunk-engine-containers.json`.

## Limits

- Signing authenticates requests. Use HTTPS and strict cluster TLS for encryption.
- Upgrade the planner first and the readers after it. A reader of this release
  requires the signed body digest (`X-Trailgrep-Content-SHA256`) and refuses a
  planner of an earlier release. That planner then reads every chunk itself:
  answers stay complete, searches are slower and `TrailgrepPlannerReadsChunks`
  warns. A planner of this release works with earlier readers. To go back, take
  the readers back first and the planner last.
- A reader admits up to `TRAILGREP_READER_MAX_INFLIGHT` active requests and
  `TRAILGREP_READER_QUEUE_SIZE` waiting requests. A saturated reader may reject
  work before either count is reached if the byte allowance is exhausted.
- The server plans every search and reads the word index itself. Search nodes add
  reading capacity; they do not make a search that reads few chunks faster.
- For a `percentiles`, and for a `sum`, `avg` or `stats` over values with a fraction,
  a search node sends one number for each matching event and the server holds them
  until the search ends: four bytes an event. The other aggregations are answered
  from counts.
- A search lists the index in the bucket before it asks a search node. While the
  bucket does not answer, searches wait for it. In the failure drills the bucket was
  frozen for 12 and 15 seconds: the searches of that time took that long, and none
  failed or was wrong.
- Detection rules that look at each event as it arrives are fed the events the server
  ingests, not the events ingest nodes write. Once a minute the server compares, for
  each index such a rule reads and each minute, what the rules were fed with what the
  index holds. A window with a minute for which the index holds more events is
  evaluated by a search. The comparison covers the newest five minutes each time and
  the whole time a late event is still taken every ten minutes, so an event that an
  ingest node writes more than five minutes after its time is found up to ten minutes
  later. Each index costs one search without hits a minute, and the windows that are
  found cost a search each. Scheduled rules search the index and see everything.
- Ingest nodes read files from a path or a bucket. Sources that are pulled from an API
  or pushed to the server are ingested by the server.
- Search nodes are for the chunk engine. Quickwit spreads a search over its own nodes.
- The clocks of the machines have to agree to within five seconds, because a lease is
  a time written by one machine and read by another. A machine that merges or removes
  events after its lease ran out does not harm the index: its commit record is
  refused. Its operation fails and has to be run again.
- An index without receipts, which is one created on 26 December 2026 or earlier or
  with `TRAILGREP_CHUNK_RECEIPTS=0`, does not notice the loss of a segment of new
  events until a commit record names it. In a bucket that is up to 60 seconds after
  it was written, or what `TRAILGREP_CHUNK_SEAL_SECONDS` says, and later when no
  ingest call finds the lock of the index free. In such an index an upload of new
  events that arrives late is read as well.
- An ingest call can fail without knowing whether its events are stored. The node
  saves the pending request with the affected files in the part's state. If
  `TRAILGREP_INGEST_RESOLVE_SECONDS` expires, the next holder checks the same
  request. Files whose outcome remains unknown stay pending. A worker that dies
  before the state is saved can still leave a request that another worker repeats.
- A segment of new events whose receipt is deleted from the bucket before a commit
  record names it is missing from searches without an error. Only
  `trailgrep engine repair` reports it.
- The sizes were measured on one kind of log, CloudTrail, with at most 19.4 million
  events, and against a stand-in for a bucket. Other logs, a larger index and a real
  bucket can give other numbers.
- A search on an empty cache still sends one request for each segment in the time
  range, for a slice of its word index. The footers object lists the oldest 1,024
  segments of an index, or what `TRAILGREP_CHUNK_FOOTERS_SEGMENTS` says. A segment
  beyond those, or one written since the object was, costs a second request.
- A segment that was written before the word index was cut into slices keeps its word
  index in one piece, and a search reads it whole, until the segment is written again:
  by a merge, or by `trailgrep engine compact` for every such segment at once.
- Nothing on this page was run on separate machines. One laptop ran every node as a
  process of its own, so the measurements show what the coordination costs, not what
  more machines add.
