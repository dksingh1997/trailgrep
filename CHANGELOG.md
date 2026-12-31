# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Until 1.0.0, a minor version may change
behaviour; such changes are listed under "Changed" with what to do about them.

## [Unreleased]

First public version. Everything below is new.

### Sources and ingest

- Sources: object storage (S3, Google Cloud Storage, Azure Blob Storage) and local
  folders, API pull collectors, HTTP push, and streams.
- Forwarder endpoints for senders that already exist: Splunk HEC, OpenTelemetry logs over
  HTTP, the Elastic bulk API, and syslog listeners over UDP, TCP and TLS. Each endpoint
  shows settings to paste for common shippers.
- A source catalog with a connection wizard: test the connection, preview parsed events,
  estimate volume and cost, then backfill.
- Ingest pipeline: decode, parse, transform, normalise to a common schema, enrich, index.
  Records that cannot be parsed are kept per connection with the reason, for 7 days.
- Four index profiles (`full`, `lean`, `compact`, `slim`) that trade index size against
  which fields are searchable; `lean` is the default for a new index. `slim` keeps value
  columns for the normalized fields only and measured 24.1% of raw on Quickwit.
- Landed objects can expire: `landed_retention_days` removes the copies Trailgrep wrote
  for pushed and pulled logs after that many days, with an audit entry. Off by default.
- A source that delivers the wrong data shows as a warning, not as healthy: a file given
  up after three attempts, or more than 5% of recent events with a fallback time, no
  normalized fields or wrapped JSON.
- 29 source types that had only a built-in pull also accept files in a bucket, so an
  open-source collector can deliver them.
- `trailgrep node ingest` ties what a job has written down to the index it wrote into.
  With the built-in engine each part keeps a record inside the index of what it last
  published, next to its checkpoint in the job. A node compares the two when it takes
  a part. When the job folder or the index was put back from a copy that is older than
  the other, the node ingests nothing for that part. The command prints `The node
  stopped: ingest checkpoint does not match the index for .../parts/p0001; restore the
  job and index from the same snapshot.` and ends with status 1. Under
  `Restart=on-failure` the unit starts again every 5 seconds and stops the same way.
  Stop it, restore the job and the index from the same snapshot, and start the nodes
  again. `--forget` is not the way back: every event in the index would be stored a
  second time.
- Each holder of a part writes its own record in the index before its first
  checkpoint. A write of the holder before it that arrives late can no longer speak
  for the part.
- The writer state is version 3 since 30 December 2026. A node of this release goes on
  with a job that an earlier release started and makes it one of version 3. A node of
  an earlier release refuses such a job and says that it was written by another
  release of Trailgrep. Stop every node of a job before you upgrade them, and do not
  start an earlier release on the job again.
- A part that an earlier release has ingested is bound to its index the first time a
  node of this release opens it, before anything more is ingested.
- A job whose progress is lost is not taken for a new job. Before a node reads the
  first file of a part that the job has nothing written down about, it asks the index
  for events of the part's files, and ingests nothing more when the index holds some.
  That stops what no record inside the index stops: a job of an earlier release that
  lost its folder, its `parts/` or its `job.json` before this release first opened
  it, a job on an index without receipts, and a job on another engine. Such a job
  used to read every file again and store every event twice. The message names one
  of the files and the ways on: put the folder back, or start over with `--forget`.
  The question searches every segment for each name, so it is asked only where
  nothing else can tell: a job that this release started on an index with receipts
  is refused by its records with the index and is not asked about. With
  `TRAILGREP_INGEST_CHECK_INDEX=2` a node asks always, which also refuses a second
  job over files that another job has ingested into the same index and sees the
  one loss the default does not: the whole folder of a job of an earlier release
  on an index with receipts. `0` leaves the question out, and
  `TRAILGREP_INGEST_CHECK_FILES` (1000, from 1 to 10000) is how many file names
  one question holds. A value that cannot be read stops the node when it
  starts.
- A merge that fails no longer fails the request that set it off. The built-in engine
  tidies an index after a request has stored its events: it merges small segments,
  removes replaced ones, writes the commit record and the footers object. A tidy that
  failed with anything the engine did not expect (a disk without room for the merged
  segment, a chunk that cannot be read, a merge that ran out of memory) came out of
  the request, and whoever had sent the events sent them again: a file run, a pulled
  or pushed connection, a stream, a backfill and the built-in indexes stored them
  twice, and an ingest node that tidies before its requests answer stored one request
  five times and gave up. The request now answers with what it stored. The failed
  round is
  counted in `trailgrep_writer_maintenance_failures_total`, which ingest nodes and
  the server report from zero and the dashboard charts, the log says it once for each
  kind of failure and once when it is over, and the next round tries again.
- A node of an earlier release that was still running during the upgrade can write to
  a part afterwards. The nodes of this release then stop at that part, and nothing was
  lost. With the writers stopped, delete the part's `*.checkpoint.*` objects and the
  job's `ingested.*` records together. Either alone is still refused, and `--forget`
  would store every event twice.

### Search

- All callers of `app.query` now share a default of eight concurrent searches per API
  process and a 30-second deadline including queue time. This covers exports, dashboards,
  deletion checks, compliance evidence and audit-log searches. On HTTP 429, follow
  `Retry-After`. On HTTP 504, narrow the time range or raise `search_timeout_seconds`
  if the workload needs it. Tune capacity with `search_max_concurrent`.
- Deletion verification retries a refused or timed-out read once. It requires complete
  counts and never retries the deletion itself as part of that check.
- Scheduled detections have a separate pool. Configure
  `TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT` (default 2, range 1–256) and
  `TRAILGREP_SYSTEM_SEARCH_TIMEOUT_SECONDS` (default 120, range 1–3600).
  Scheduled rules, feed hunts and stream checks wait in arrival order for a
  permit. Up to 64 searches may wait. The deadline covers waiting and execution.
  A busy or timed-out scheduled window is retried on the next scheduler tick.
- Readers require the signed body digest. On a POST the planner sends the SHA-256 of
  the body as `X-Trailgrep-Content-SHA256`, covered by the signature. A reader checks
  the signature and the declared size before it reads the body, and refuses a POST
  without the header. Upgrade the planner first and the readers after it. A reader of
  this release refuses a planner of an earlier one, and that planner then reads every
  chunk itself: answers stay complete and searches are slower. To go back, take the
  readers back first and the planner last.
- A reader limits what a caller can hold before it is authenticated. The request line
  and the headers share 32 KiB and a deadline of three seconds, or the reader task
  timeout when that is shorter. A reused connection has one second for its next
  request. Connections that wait for TLS or for their first headers are capped for
  each source address and in total, and under pressure the oldest unfinished one is
  closed. Keep the reader port (8291) on a private network: allow only the planner and
  trusted probes and scrapers.
- `trailgrep engine show` lists every search node the planner is told of, asked at that
  moment: its worker count, `at capacity` or `does not answer`.

- A piped query language compiled to the engine, with aggregations pushed down where the
  engine can answer them and a row verifier where it cannot. Results say when they are
  approximate or partial, and `explain` says beforehand what a query will cost.
- Wildcard filters on one field (`eventName=*AccessKey*`) are narrowed inside the engine on
  every index profile and then checked row by row, so they stay exact and no longer read
  the whole index.
- Grouping by the index (`stats ... by @index`, `timechart ... by @index`) is answered by
  one engine aggregation per index, so a count per index over every index is exact and
  takes milliseconds.
- Live tail: follow the events that match a filter as they arrive.
- Built-in indexes for audit events, usage and detections (`_audit`, `_usage`,
  `_detections`), queried like any other index.
- Saved queries, sharing, export, and dashboards with variables.

### Detections, alerts and response

- Detection rules in YAML with ATT&CK mapping, shipped as rule packs per source.
- Rule types: query, threshold, correlation across rules, and first-seen (alert the first
  time a value appears for an entity after a learning period).
- Rules run as data arrives, with a scheduled fallback; backtests over history, one rule
  or whole packs at once, and a retro-hunt when a threat feed adds indicators.
- Alerts with a lifecycle, deduplication, exceptions, response-time targets per severity
  with metrics, and delivery to chat, paging, ticketing, email and webhook destinations.
- Entities with a risk score, cases with evidence and metrics, and response playbooks
  with approvals, including containment actions that can be undone.
- Scheduled reports and compliance control packs with evidence.

### Access and administration

- Roles and permissions, data scope by index and by row filter, and field masking. Nobody
  can grant a right they do not hold.
- Password sign-in with multi-factor authentication, single sign-on with OIDC and role
  mapping, SCIM provisioning, sessions, API keys with address limits, and service
  accounts.
- A first-run setup page that creates the first administrator.
- An audit trail of administrative and query actions.
- Data lifecycle: retention per index, legal hold, and deletion of matching events.
- Usage metering, a monthly budget with alerts, and a deterministic price quote
  (`GET /v1/usage/quote`). The proposed hosted list price is the Startup plan: $20 a
  month for a workspace, charged for every calendar month, plus $0.10 per GB ingested
  with the index in your bucket, or $0.105, $0.115 and $0.16 per GB when the service
  keeps the index for 30 days, 90 days and a year. The rate is the same for every index
  profile and no GB is free. Enterprise is by agreement; self-hosting is free. The
  estimate and the quote give the base fee (`base_amount`) beside the amount for the GB
  (`usage_amount`). `python3 -m bench.costmodel` prints what a GB costs to ingest,
  self-hosted and hosted, measured on the built-in engine, and the margin the price
  leaves.
- Backup and restore, health checks, metrics, structured logs, rate limits, TLS, rotation
  of the secrets key, and configuration as code (`config export`, `diff`, `apply`).
- Fleet alert rules in `deploy/monitoring`. `TrailgrepRoleUnavailable` pages when every
  target of a scraped role is down, and when the planner job has no target. A fleet
  that runs no ingest nodes is not paged for a writer role it does not have. The
  alert carries the `job` label.
- `TrailgrepPlannerReadsChunks` is a warning: the planner read chunks that no reader
  took. It also shows a planner that was upgraded after its readers.
- `TrailgrepCanaryCleanup` is a warning of its own for a probe object that could not
  be removed after a good search. Give it a route in Alertmanager. Such a run reports
  `trailgrep_canary_ok 1` and its timing, and exits 1. The canary reports a 200 answer
  that ends before its declared length as `unavailable` and asks again until its
  deadline.
- Series for a fleet monitor: `trailgrep_storage_rejected_total` counts storage
  requests that got no slot in time, on every role.
  `trailgrep_writer_checkpoint_rechecks_total` counts checkpoint reads a writer
  discarded before it took the lease. A planner with search nodes reports
  `trailgrep_search_reader_addresses`, `trailgrep_search_readers_known` by `state` and
  `trailgrep_search_readers_look_age_seconds`. The planner reports
  `trailgrep_search_local_fallback_chunks_total` as zero from its start.
- The health check of the container image reads its role from the container's
  command: `trailgrep node search` is a reader, `trailgrep node ingest` a writer and
  any other command the planner, or a writer when `TRAILGREP_NODE_METRICS_LISTEN` is
  set. A reader started from the image with the node
  certificate and key is probed over HTTPS. `healthcheck.py` also takes `planner`,
  `reader` or `writer` as its argument.
- A standby process on the same host takes over the background work when the primary
  stops.

### Interfaces

- REST API with an OpenAPI description, a Python SDK, a command line tool, and an MCP
  server for AI agents.
- A web app with no build step.

### Boundaries and plug points

- The search engine is a provider chosen by the `engine` setting (`TRAILGREP_ENGINE`,
  `--engine`). Everything that knows which engine is in use is in `trailgrep.engine`,
  behind a written contract. The built-in chunk engine is the default and is listed
  first. Quickwit is the second: it is kept for now as the engine the benchmarks compare
  the built-in one with, and as a stand-in for a deployment that wants a separate search
  service. With no engine named, the index is the folder `chunks` in the data directory.
  The address of a service (`http://` or `https://`) with no engine named is refused,
  with a message that says to set `TRAILGREP_ENGINE=quickwit`. A provider of your own is
  named as `package.module:Class`.
- A built-in engine, the chunk engine (`chunk`), which is the default: events stored
  once in compressed column chunks, with an index from each word to the chunks that
  hold it. No service to run. The index is a folder, or the same files as objects in
  a bucket (`s3://`, `gs://`, `az://`) with a local cache; a bucket has only ever been
  a stand-in on one laptop, and `gs://` was never run. Measured 9.5% of raw on a public
  CloudTrail set and 3.4 to 10.9% on three other public sets, against 24.1 to 57.6%
  for the Quickwit profiles. It passes the same live suite as Quickwit and
  is compared with the in-memory reference engine on every query form. Ingest takes
  about 1.6 times the CPU of Quickwit `lean`, and a search across all 1.9 million
  events of that set takes 0.1 s to 1.3 s with 8 worker processes where Quickwit takes
  under 0.1 s.
- The chunk engine on several machines. `trailgrep node ingest` runs on any number of
  machines that write one index together; the files are shared out through leases
  written next to the index, and a node that is killed is taken over after its lease,
  with delivery at least once. `trailgrep node search` runs on machines that read
  chunks for the searches of the server (`TRAILGREP_CHUNK_SEARCH_NODES`, signed with
  `TRAILGREP_CLUSTER_KEY`); the chunks of a node that fails go to the others in the
  same search. One server still plans every search. Merging is guarded by a lease that
  one writer takes with a conditional write, and what a merge or a deletion wrote
  counts only from the commit record that names it (below). Unit files and a Compose file for the
  nodes are in `deploy/`. Run only as processes on one laptop against an S3 stand-in,
  never on separate machines or in containers: 23.9 GB of CloudTrail, 19.4 million
  events, ingested at 43 to 52 MB a second by one node or by four into an index of
  9.2% of raw, also with a node killed and replaced, with no event lost and none
  twice; searches over all of it in 0.4 s to 9.1 s with twelve processes on four
  nodes.
- The sizes of the chunk engine are settings: `TRAILGREP_CHUNK_ROWS` (events in a
  chunk, 8,000), `TRAILGREP_CHUNK_SEGMENT_CHUNKS` (the most chunks in a merged
  segment, 256; it was 64 until 26 December 2026) and `TRAILGREP_CHUNK_MERGE_AT` (how
  many small segments of about one size gather before they are merged, 8). Measured
  with `bench/harness/sizing.py`: worker processes beyond the processors of a machine
  add nothing; 8,000 events in a chunk is the best all round; larger segments cut the
  requests of a search on an empty cache and change nothing on a filled one. One
  event in the 24 GB index with 256 chunks in a segment instead of 64: 16 requests
  instead of 57, 1.3 MB instead of 3.9 MB, 205 ms instead of 292 ms behind a bucket
  with 15 ms of latency. Larger segments are paid for when writing: while segments
  were merged, each byte of the index was written 2 to 3 times. Segments of more than
  256 chunks were not measured. `docs/site/operations/several-machines.md` has the
  tables.
- The word index of a chunk engine segment is cut into slices of about 50 KB
  (`TRAILGREP_CHUNK_SLICE_KEYS`), and a search of an index in a bucket fetches the
  slice a word is in instead of the whole word index. A search for several words that
  all have to be there asks every segment for the longest word and only the segments
  that hold it for the others. Measured on the S3 stand-in with an empty cache: a
  search for one event in the 24 GB index, in 52 segments, fetches 17 MB instead of
  330 MB and takes 144 ms instead of 686 ms, or 415 ms instead of 1.02 s behind a
  bucket with 15 ms of latency. Searches on a filled cache and ingest are as fast as
  before. A segment written before keeps its word index in one piece until a merge or
  `trailgrep engine compact` writes it again.
- A footers object for a chunk engine index in a bucket
  (`<index>/footers.<count>-<crc32>.tgf`): a copy of the footer of each segment larger
  than 256 KiB and of the list of the slices of its word index, so that a search on an
  empty cache reads them with one request and does not read the end of every segment.
  A search for one event sent 5 requests and one for each segment, where it sent 4
  and two for each; the commit record (below) has since added one. A machine that
  ingests writes the object at most once a minute
  (`TRAILGREP_CHUNK_FOOTERS_SECONDS`); a deletion, a retention run and
  `trailgrep engine compact` write it at once. It lists the oldest 1,024 segments
  (`TRAILGREP_CHUNK_FOOTERS_SEGMENTS`; `0` turns it off). It is a copy: a reader that
  finds none, a damaged one or an old one reads the ends of the segments it does not
  know. Measured on the S3 stand-in with an empty cache, one event by its `_id` in
  the 24 GB index: in 52 segments 57 requests instead of 108, 3.9 MB instead of
  17.1 MB, and 292 ms instead of 415 ms behind the bucket with latency; in 11
  segments 16 requests instead of 26, 1.3 MB instead of 4.0 MB, and 205 ms instead of
  219 ms. In an index of 1.9 million events in 5 segments: 10 requests instead of 14.
  The object is 351,514 bytes for the 52 segments and 197,757 for the 11, and writing
  it took 0.04 seconds. A search that reads many chunks gains little (362 requests
  instead of 413 for a word in 0.2% of the events), and a search on a filled cache
  nothing. All of it is one laptop, a local stand-in for the bucket and one data set,
  and with 11 segments or fewer the gain in time is within what one run differs from
  the next.
- `trailgrep engine compact` does at once what the built-in engine does by itself
  while events are ingested: it merges the segments of an index up to
  `TRAILGREP_CHUNK_SEGMENT_CHUNKS` chunks each, writes a segment again whose word
  index is in one piece, and writes the footers object. `--index` names the indexes.
  It is for after an upgrade or a change of the sizes. It was run on an index of
  6,000 events in a folder; on an index in a bucket it is tested against in-memory
  stand-ins.
- `trailgrep node search` and `trailgrep node ingest` start one worker process for
  each processor of their machine, at most 64, when `--workers` is not given and
  `TRAILGREP_CHUNK_SCAN_WORKERS` (search node) or `TRAILGREP_INGEST_WORKERS` (ingest
  node) is not set. The default was the processors less one and at most 8 for a
  search node, and 1 for an ingest node. The default of the server's own worker
  processes is as it was: the processors less one, at most 8. A job of 6 small files
  took 2.3 seconds with 14 worker processes and 0.5 seconds with `--workers 1`.
- How the chunk engine reads a bucket is set in the environment; these were numbers in
  the code: `TRAILGREP_CHUNK_TAIL_BYTES` (256 KiB, how much of the end of a segment is
  read when there is no footer of it), `TRAILGREP_CHUNK_RUN_GAP_BYTES` (64 KiB, parts
  of a segment this close are fetched with one request),
  `TRAILGREP_CHUNK_RUN_BYTES` (16 MiB, the most one request fetches),
  `TRAILGREP_CHUNK_FETCH_THREADS` (16, the requests one process sends at a time) and
  `TRAILGREP_CHUNK_REQUEST_BYTES` (1 MiB, what one request counts as in bytes when the
  engine chooses between one large read and several small ones).
  `docs/site/operations/chunk-engine.md` has the ranges.
- The chunk engine reads chunks with a library written in Rust (`native/`, loaded by
  `src/trailgrep/engine/chunk/native.py` with `ctypes`) when the library is there, and
  with its Python reader when it is not. Both give the same answers: the two were
  compared on every chunk of four real indexes (544 chunks, 4.5 million events) and
  differed nowhere. `TRAILGREP_CHUNK_NATIVE` is `auto` (the default), `off` or
  `require`; `TRAILGREP_NATIVE_LIB` names the library when it is not where the package
  looks; `trailgrep engine show` says which reader is in use. The Docker image builds
  the library in a stage of its own and uses it; a source checkout builds it with
  `native/build.sh`. Matches are checked by the same Python code with either. Measured on one laptop on 1.9 million CloudTrail events, a
  search took 1.2 to 3.8 times less time (a rare word 3.7 s and 1.3 s in one process,
  876 ms and 374 ms with 8 worker processes), and four threads of a server with 8
  worker processes finished 3.31 searches a second where they finished 1.94.
  `bench/results/chunk-engine-native.json` has the figures.
- The Rust reader groups the rows of a chunk by the values of the fields a filter
  reads and returns the times of a chunk as numbers (`tg_keys`, `tg_times`), so a
  search runs a filter once for every different value and no longer walks the rows in
  Python; `stats ... by` uses the same grouping. Opening a chunk builds the shape of a
  table of rows only when a row of it is read, and the rows a chunk keeps whole are
  checked and read in one pass. A filter on a field that differs in nearly every row is
  answered through its words, where it was checked against every row: a chunk with more
  than `TRAILGREP_CHUNK_GROUP_VALUES` different values (2048) is read that way. The
  answers are the same, and a library built before this change is used without the two
  calls.
  Measured on one laptop on 172,989 events in one process: a field search with 7,871
  matches 228 ms before and 147 ms after, a bare word 234 ms and 173 ms, a count by
  field 92 ms and 58 ms, a value that is in one event 33 ms and 16 ms.
  `bench/results/chunk-search-grouping.md` has the figures.
- `TRAILGREP_CHUNK_DEFLATE_WITHIN` (30, a percentage from 0 to 1000): a stream of a
  chunk is stored with DEFLATE, which is read several times faster, when that is at
  most this much larger than LZMA2. It was 5% in the code, and `5` writes chunks as
  before. On the same events 30 stored 3.2% more than 5 and took the field search from
  147 ms to 95 ms and the bare word from 173 ms to 99 ms. On samples of CloudTrail,
  Kubernetes audit and Zeek DNS logs it stored 0.7% to 3.9% more and searches took 13%
  to 38% less time. `TRAILGREP_CHUNK_COMPRESSION=deflate` stored 0.7% to 14.9% more on
  the four sets. An index may hold chunks written with different values.
- The chunk engine writes chunks with the library written in Rust as well, where it
  reads them with it. Python hands the rows of a chunk over as JSON text and the
  library writes the chunk the Python writer would have written: the two gave the same
  bytes for every chunk compared (28 chunks of six sets, 786 encodings of the test
  events), so machines with and without the library can write to one index. A chunk
  with a row that holds something JSON does not have is written by the Python writer
  as before. `TRAILGREP_CHUNK_NATIVE_WRITE` is `auto` (the default) or `off`;
  `TRAILGREP_CHUNK_WRITE_THREADS` is `auto` (up to 4 threads for a large chunk, and for
  a worker process of an ingest node its share of the processors) or a number from 1
  to 64, and changes no byte; `trailgrep engine show` has a row `chunk writer`.
  Measured on one laptop, one process ingesting 23,000 to 40,000 events of six sets: an
  ingest took 1.3 to 1.6 times less time with the library on one thread and 1.3 to 1.8
  times less on up to four (1.3 to 1.6 and 1.5 to 2.0 in a Linux container with four
  CPUs), and 23% to 36% less CPU time. `bench/results/chunk-writer-native.md` has the
  figures, and `python3 -m bench.harness.chunk_writer` takes them again.
- A search node keeps whole replies in memory: an exact repeat of a scan or page
  request is answered from them, after the request was authenticated and with a
  signature for that request. A reply is about segments, which never change; a
  deletion, a merge and new events write segments under new names, and the planner
  asks for those. On two 24 GB indexes in a local Docker fleet, a repeated mix of four
  searches went from 79.32 to 235.57 searches a second and its p95 from 111.87 ms to
  27.61 ms (`bench/results/warm-search-24gb.md`, which says which builds were
  compared). A search that is no repeat gains nothing from it.
  `TRAILGREP_CHUNK_REPLY_CACHE_BYTES` is its size (8 MiB; `0` keeps none), and
  `GET /v1/stats` of a node reports it as `reply_cache`.
- The built-in engine in a bucket gets past more failures of the store. A small object
  that changes (a lease, the state of an ingest job, a receipt, a commit record) whose
  read broke and could not be resumed is read again from its first byte, with its tag,
  two more times at most. A resumed read that answers with another version or another
  range is refused and never joined to what came before. The reservation of a receipt
  that the store does not show yet is looked for again, and never written twice.
- A worker process of an ingest node tidies an index (merges, the removal of replaced
  segments, the commit record, the footers object) on a thread of its own, after the
  request that stored the events has answered, and finishes what waits before it ends.
  `TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE=0` tidies before the request answers, as the
  server always does. On a 24 GB load with six writers and two of them killed, 4
  writes took longer than 5 s where 17 did in an earlier run without it, and the
  slowest full batch with 16,000-event chunks took 12.4 s where it had taken 50.3 s.
- Where the library writes chunks it also makes the keys of the word index for values
  that are all ASCII, in one call for each chunk. The Python tokenizer makes the same
  keys, and makes all of them where the library does not write the chunks. The 74,466
  keys of 8,000 generated events took 14 to 19 ms in the library and 45 to 64 ms in
  Python (`python3 -m bench.harness.chunk_tradeoffs writer-keys`).
- A search that names one index asks a bucket for one listing, not two: the index is
  looked up by its name, after the check that the caller may read it. A search with a
  pattern lists the indexes as before.
- A search node fetches the chunks of different searches side by side, and two
  searches that need the same part of a segment share one download. On empty caches,
  ten first-page searches on one 24 GB index went from a median of 4.82 s to 3.18 s
  and from a p95 of 9.57 s to 6.84 s.
- `trailgrep serve --failover`: a second server process on the same host waits for a
  lock in the data directory and takes over the same address when the first one
  exits. On Linux a process is now told from one on another machine by the boot id and
  the process-id namespace, which a host without a network interface has too: in one
  test another process had taken over 0.9 s after a kill, and 31 s without that.
- `trailgrep backup --every SECONDS --force`: a recovery copy that is written again
  every so many seconds. Each one is read back and checked before it replaces the
  last, which stays in place when a round fails.
- `deploy/docker/autoscale.py`: a controller for the Compose cluster that adds or
  removes one search or ingest container at a time, from CPU and memory samples and
  between a minimum and a maximum. It reports what it would do and changes nothing
  unless it is started with `--apply`. Its thresholds are options.
- `bench/results/single-tenant-reliability.md` has two loads of 24 GB in a local
  Docker fleet, each with a writer and a reader killed together twice: 19,392,070
  events went in and 19,392,070 were found, and none of 15,552 searches failed or
  came back partial. It says which builds it measured and what it did not test.
- A search does not wait for a search node that is gone or frozen. A connection has a
  timeout of its own (`TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT`, 3 s). While a
  search waits it asks the nodes it waits for whether they are there, every
  `TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS` (2 s) and all of them side by side; a
  node that misses two looks is given up and its chunks go to the others. Once a node
  has answered, or one was asked nothing, what a slower one still owes is also asked
  of such a node after `TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS` (5 s), and of a
  further one when that one is silent as long; a node that was waited for that long
  is the last to be asked for the chunks of another. The first answer is used. What
  a node owes that missed a look is asked of another at once, and when that one
  answers the silent node is given up: a search of several rounds waits for a frozen
  node in one of them, not in each. A search node whose worker process was killed
  reads the chunks of that request itself and starts new workers, also when the
  worker was killed between two searches.
- For an aggregation a search node answers with the distinct values of each chunk and
  the number of events of each, and the server holds counts, not an entry for each
  event. It applies to the aggregations counts answer exactly (`terms`,
  `date_histogram`, `cardinality`, `min`, `max`, and `sum`, `avg` and `stats` of whole
  numbers), in one process, with worker processes and with search nodes. A
  `percentiles`, and a sum or average in which a fraction turns up, are answered event
  by event as before; the second kind is run once more for that and remembered.
  Nodes and server can be updated in any order.
- An ingest node with several worker processes starts one again that was killed or
  crashed, at most `TRAILGREP_INGEST_WORKER_RESTARTS` times (5) and 5 seconds apart,
  and says so in its report.
- The image and the systemd units start every process with `MALLOC_ARENA_MAX=4`, a
  setting of the C library: its heap for each thread kept what the thread had freed,
  and a server that reads the answers of search nodes on many threads held about
  twice the memory it holds with four heaps.
- `SIGTERM` is what Ctrl-C is from the first moment of every command
  (`trailgrep.cli.entry:program`, which the `trailgrep` command and
  `python3 -m trailgrep` now start). A command that stops cleanly on Ctrl-C does so on
  `SIGTERM`; one with nothing to finish leaves with status 143.
- `bench/harness/fleet_drills.py` plays failures against a fleet in containers and
  checks every answer and, three times, every event of the index against the files
  it was made from. A node is killed, frozen, restarted, replaced, cut off the
  network, starved of processor, given too little memory, or loses or has frozen one
  worker process; all writers or several readers go at once; the bucket is frozen and
  restarted; a process that plans searches is killed. A search that fails, an event
  that is missing, doubled or changed, a wrong answer and a node that leaves with an
  error when it is told to stop each fail the round.
  `bench/results/failure-drills-24gb.md` has ten rounds on 24 GB.
- A connection to the bucket is kept after an answer, and the next request to that host
  uses it (`trailgrep.aws.pool`): for Amazon S3, for Google Cloud Storage through its
  S3 interface and for Azure Blob Storage. Every request used to open a connection of
  its own, with a handshake for each and two with TLS. A process keeps up to
  `TRAILGREP_BUCKET_IDLE_CONNECTIONS` (16) for a host, each for
  `TRAILGREP_BUCKET_IDLE_SECONDS` (4) without a request and until it is
  `TRAILGREP_BUCKET_CONNECTION_SECONDS` (300) old; 0 for the first keeps none and
  sends every request as before. A kept connection is looked at before it is used,
  and one that the store has closed is not used. A read that fails on a kept
  connection before a byte of its answer is sent once more, on a new connection; a
  write is not, and goes back to the client as a failure on a new connection does.
  On Linux a request on a kept connection asks for acknowledgements at once
  (`TCP_QUICKACK`): without that, an answer of some hundreds of bytes from a store
  that sends head and body apart took 45 ms. Every request asks once more when the
  head of its answer has arrived: on one Linux (a runner of GitHub Actions with Ubuntu
  24.04) the first question alone left every such answer at 36 ms, on a new connection
  too. From a laptop far from its bucket a read
  of 64 KiB from Amazon S3 took 1.2 to 1.7 seconds and takes 0.33
  (`bench/results/bucket-connections.md`). A search on empty caches and the ingest of
  24 GB against the stand-in on the same laptop take what they took.
- How often a request to the bucket is sent again, and how long a process waits in
  between, are settings (`trailgrep.aws.retries`), for Amazon S3, Google Cloud Storage
  and Azure Blob Storage alike: `TRAILGREP_BUCKET_ATTEMPTS` (5),
  `TRAILGREP_BUCKET_RETRY_SECONDS` (0.5), `TRAILGREP_BUCKET_RETRY_MAX_SECONDS` (20),
  `TRAILGREP_BUCKET_REQUEST_SECONDS` (60, the time one attempt waits for the store)
  and `TRAILGREP_BUCKET_BODY_RESUMES` (3). The defaults are the numbers that were
  fixed in the code, so a deployment that sets none behaves as before. With five
  attempts the waits of a call add up to 3.75 to 7.5 seconds, and a store that is away
  for longer fails the searches and ingest calls under way; with eight they add up to
  25.75 to 51.5 seconds. `docs/site/operations/chunk-engine.md` has the table under
  "When the store does not answer". In replays against the stand-in a store that was
  away for 5 seconds made the client as it comes give up 11 of 18,116 reads and 9 of
  8,635 writes, and none with six attempts; away for 20 seconds, 57 of 61,054 reads and
  36 of 28,507 writes, and none of 56,384 and 28,095 with eight. A store that went
  away again 10 seconds after it was back made 2 of 13,013 reads give up with eight
  attempts: the last attempt of a call can fall into the next absence. In 36 replays
  no read was wrong and no write that was acknowledged was lost. A fleet on 24 GB with
  eight attempts had its store killed for 20 seconds four times, and frozen and
  restarted: none of 2,386 answers was an error, and each of three audits found every
  event once. A search that met the store away took 21 to 26 seconds, and one took 71.
  The same round with the settings as they come: 29 of 2,384 answers were errors, all
  of them while the store was killed, and no event was missing or doubled either
  (`bench/results/bucket-retries.md`).
- `bench/harness/fleet_drills.py run` takes `--set NAME=VALUE`, a setting for every
  node and client of the fleet, and has a plan `store-away`: the store is killed and
  stays away for 20 seconds and for 5, is frozen and is restarted, while the files go
  in and again when they are in. `bench/results/bucket-retries.md` has two rounds of
  it on 24 GB, one with eight attempts and one with the settings as they come.
- `bench/results/chunk-engine-24gb-branches.md` has the 24 GB run of a fleet in
  containers for six builds, nine runs: this change before and after what the drills
  changed, the reliability changes alone, the base of this change and an older `main`.
  No run had an error, a partial or wrong answer, or an event missing, doubled or
  changed. With the writer in Rust the files went in in 437 to 506 seconds, against
  569 to 574 with the Python writer. Questions that were asked before are answered 232
  to 247 times a second, against 63 to 78. A count by group took 1,712 to 1,851 ms and
  takes 593 to 715 ms since nodes send counts. Runs of one build differ by up to 16%
  in their ingest time on that laptop; the page says how that was looked into.
- Stream rules keep the state of their windows in a roll-up tree with nodes of 1, 5, 15,
  60, 360 and 1,440 minutes, fed while events are ingested. A window of 24 hours is read
  from at most 18 nodes, and a rule that runs every minute does not search the index.
- `trailgrep engine show` and `trailgrep engine move --to <provider>`: copy every index
  to another engine, verify the totals, the count on each day, the events of each day,
  the profile and the retention, and print the two settings to change. The events of
  a day are compared by a sum over a SHA-256 hash of the `_id` and the second of the
  `_time` of each, read on both engines, because equal counts do not show that a copy
  holds the same events. An index that is on the new engine already is read in full
  on both before it is called verified (the plan says `compare, already there`). The
  engine in use is only read, so going back is the same two settings.
- A commit record for every index of the chunk engine (`commit.<number>-<identity>`,
  next to the segments, in a folder and in a bucket; the name carries the `uid` of
  the index): one object that names the segments that are
  part of the index, with their sizes. A segment that a merge, a deletion or a
  retention run wrote counts only when the newest record names it. The record is
  written by whoever holds the lock or the lease of the index, under the next number,
  with a write that succeeds only when no object has that name. A new index gets its
  first record before its settings; an index made before has none and is read as
  before until a record is first written for it. A record is about 17 bytes a segment
  (17 KB for 1,000 segments). A reader that is new to an index fetches it side by side
  with the settings, so a search for one event on an empty cache now sends 6 requests
  and one for each segment. A deletion of events and a retention run are one record
  each, whatever number of segments they rewrite. `docs/spec/chunk-engine.md`, section
  4.8, has the protocol.
- `trailgrep engine repair --index NAME` for an index of the chunk engine that lost a
  segment: it writes a record of the segments that are stored, says which segments
  it gave up, and the index is searched again without their events. Until then every
  search of that index fails and names the segment. For an index whose commit record
  is gone the command stops and changes nothing; `--without-record` makes it write a
  record from the segments that are stored, which can bring back events that were
  deleted.
- A receipt for every segment of new events of the chunk engine
  (`added.<segment>.<size>.<identity>`, an object without content that `ingest`
  writes after the segment, without the lock). A segment of new events is part of
  the index from its receipt on. A receipt whose segment is not stored fails the
  searches of the index, as a segment the commit record names does. The next record
  names the segment and the receipt is deleted. It costs one request more for each
  segment and one delete later: in a folder on one laptop an ingest call of 10
  events took 8.90 and 9.42 ms without receipts and 9.27 and 9.47 ms with them.
  `TRAILGREP_CHUNK_RECEIPTS=0` creates new indexes without them. An index keeps what
  it was created with (`"commits": 2` in its settings, `1` without receipts).
- `TRAILGREP_CHUNK_CHECK_SECONDS` (8, at most 600): how long an ingest call of the
  chunk engine goes on asking whether the index is still the one it wrote its events
  for, when the store does not answer.
- `trailgrep engine repair` counts the segments of new events that are stored without
  a receipt (the column `WITHOUT RECEIPT`, and `unacknowledged` in the JSON form).
  `--unacknowledged adopt` takes them into the index and `--unacknowledged drop`
  removes them. `TRAILGREP_CHUNK_UNACKED_SECONDS` (604,800, seven days) is how long
  the chunk engine keeps such a segment.
- An ingest error of the chunk engine that does not know whether its events are
  stored says what it did not know (`EngineError.pending`), and
  `ChunkEngine.resolve` finds out later. `trailgrep collect`, connections, ingest
  nodes and the writer of the built-in indexes ask before they send a batch again;
  `TRAILGREP_INGEST_RESOLVE_SECONDS` (300, at most 86,400) is how long the first
  three go on asking.
- `objstore.put_if_match` and `objstore.read_tagged`: a write that replaces one object
  and no other, for a folder, Amazon S3 and Azure (`If-Match`) and Google Cloud
  Storage (the generation of the object). The settings of an index of the chunk
  engine are written with it.
- `TRAILGREP_CHUNK_SEAL_SECONDS`: how old a segment of new events gets before the
  commit record names it, from 0 to 86,400 seconds. Not set, an index in a folder
  names it in the ingest call that stored it and an index in a bucket after 60
  seconds. In a folder on one laptop that took an ingest call of 10 events from 8.19
  to 9.03 ms and one of 2,000 events from 52.21 to 53.57 ms.
- `TRAILGREP_CHUNK_LIST_SECONDS` now trades only when new events are seen. A reader
  that keeps its listing asks before each search, with two small requests, whether
  the commit record of that listing is still the newest, so a deletion, a retention
  run or a merge on another machine is seen at once.
- An `EngineError` raised by `ingest` can say `unknown`: the events that are not
  settled may be stored all the same.
- The engine contract has 20 methods, 5 of them optional. `index_uid(name)` is new and
  optional: a text that is different for every creation of an index under a name. An
  `EngineError` raised by `ingest` can carry `accepted` and `rejected`: how many
  events of the call are settled, so that the caller sends only the rest again.
- Open-source collectors first: every source type lists the ways to bring it in, with a
  ready configuration for Vector, Fluent Bit, the OpenTelemetry Collector, Winlogbeat,
  rsyslog, rclone or Grove, or the vendor's own delivery to a bucket or an endpoint.
  `GET /v1/sources/{id}/recipes`, and a section in the connection wizard. The built-in
  pull is recommended only where nothing else can read the source.
- Plugins: a module named in `plugins` (`TRAILGREP_PLUGINS`) is loaded when the server,
  an ingest worker or the command line starts, and can add a source type, an API pull,
  an object store scheme, a transform step, an alert destination, a response action or
  a search engine through public register functions.
- Tests that hold the boundaries: one reads every import and fails when a foundation
  package reaches up or a new package starts to import the engine; one fails when code
  outside `trailgrep.engine` names an engine implementation.

### Changed

Answers that a script or a program written against an earlier state of this version may
depend on, with what to do about each. The fix each one belongs to is described under
"Fixed".

- SDK: `client.query`, `client.query_iter`, `client.query.histogram` and
  `client.query.export` raise `ApiError` with the code `incomplete_result` for a result
  the server made from part of the matching events, where they returned it. Pass
  `allow_partial=True` to get the result as it is, and read `.partial`.
- SDK: every `iter` of a list raises `incomplete_result` for a list that was cut, and
  `client.query.follow` for an answer that left events out, where they ended or went on
  without a word. Pass `allow_partial=True` to take what there is; reaching your own
  `limit` raises nothing.
- SDK: `client.audit.iter` raises `incomplete_result` for an audit trail that is cut;
  the code was `incomplete_response`. Change code that compares the code.
- `GET /v1/audit` can give a page without an event that still has a `next`, while it
  looks through events that wait to be indexed. Read until `next` is null, not until a
  page is empty.
- `GET /v1/alerts` refuses with 400 a cursor that an earlier state of the list gave
  out, a cursor of other filters and one the list did not give out, and `GET /v1/cases`
  refuses a cursor it did not give out. Start the list again without a cursor.
- For a caller with a limited data scope a page of `GET /v1/cases` can hold fewer cases
  than `limit`, or none, and still have a `next`. Read until `next` is null, not until
  a page is short.
- A request that decides about an index (a legal hold, a deletion, a change of its
  settings, a deletion of events, the removal of the demo) can answer 503 `index_busy`
  after `TRAILGREP_INDEX_GATE_WAIT_SECONDS` (30) or 409 `index_changed`, and a change
  of a lookup table 503 `lookup_table_busy` after `TRAILGREP_LOOKUP_GATE_WAIT_SECONDS`
  (30) or 409 `lookup_table_changed`. Nothing was changed, and a deletion of events
  that gave up this way is listed as failed and is not carried out later: repeat the
  request.
- Promoting a rule answers 409 `rule_changed` when the rule was changed while its tests
  ran, and `PUT /v1/settings/{name}` with a `version` that is no longer the stored one
  answers 409 `version_conflict`. Read the rule or the setting again and repeat the
  request if it is still wanted.
- A report run whose query did not read every matching event is failed and not
  delivered, where it was delivered as a success. Its output is kept and marked, and
  the run lists the parts in `incomplete`.
- An entry of the query history has `matched: null`, `more: true` and `at_least` when
  its run did not count every matching event. A program that prints `matched` has to
  expect null.
- MCP tools mark an answer made from part of the events or the records (`partial`,
  `complete: false`, `lower_bounds`, `matched_exact: false`, `matching_exact: false`
  and the others named under "Fixed"), and `list_alerts` gives a `next` to call it
  again with as `cursor`. A program that calls the tools has to read the marks before
  it takes an answer for the whole.
- `GET /readyz` is answered by a process with the worker role, where it answered 503
  `worker_only`. A readiness probe can be set on a worker now.
- Chunk engine: the operations of `IndexFolder` answer 404 for a folder without
  settings, where a look at such a folder came back empty. Code that uses the engine as
  a library and took the empty look for an empty index has to expect the 404.

- First-run setup without an admin API key is taken from the machine only when the
  request names the server: `localhost`, a loopback address, the host the server
  listens on, or the host of `public_url`. A page of another site that points a name of
  its own at `127.0.0.1` could otherwise create the first administrator through a
  browser on that machine. Open the page as `http://localhost:8280` or
  `http://127.0.0.1:8280`.
- `trailgrep mcp --http` now answers only requests whose `Host` names the bridge and
  whose `Origin`, if any, names it too, so a web page can no longer use the key the
  bridge was started with. It refuses to listen on an address that is not loopback
  unless `TRAILGREP_MCP_HTTP_FROM_ANYWHERE=true`; list extra names in
  `TRAILGREP_MCP_ALLOWED_HOSTS`.
- A `${NAME}` placeholder in a threat feed now reads only environment variables that a
  secret reference may read (`TRAILGREP_SECRET_*` by default, never the server's own
  keys). A saved feed that names another variable stops being fetched until the name is
  allowed with `TRAILGREP_SECRET_ENV_ALLOW`. A threat feed whose stored secret
  reference cannot be read is shown as `invalid` and skipped; the other feeds, the list
  and the delete keep working.
- `trailgrep restore` no longer lets back in what was taken away after the backup: over
  the workspace's own store, revoked keys, deleted or disabled users and narrowed roles
  stay so and are listed, and every session is ended. With
  `--credentials-as-of-backup` they are as of the backup, and the status is `degraded`
  until an administrator acknowledges it (`trailgrep admin acknowledge-restore`,
  `POST /v1/admin/restore/acknowledge`). Into a data directory without a store there
  is nothing to compare with, and the credentials of the backup are held until then
  (next entry). Each restore writes one audit event, `workspace.restored`.
- After a restore no event is removed on the word of the restored store. A legal hold
  placed after the backup is put back from a mark the built-in engine keeps with the
  index (Quickwit keeps none: place those holds again). A retention period that was
  made longer after the backup stays as the engine holds it, and the shorter one needs
  `confirm`. A deletion the backup holds as pending waits for an administrator, who
  sends it again or ends it. `GET /v1/health` names what is open (`restore_unsettled`,
  `retention_restored`, `deletion_waiting`). Releasing a hold now needs the engine to
  take the mark off; when it cannot, the release answers 503 `hold_unknown` and the
  hold stays.
- A kept report run, and the kept result of a check of past data, is read only by a
  caller who reads every built-in index (`_audit`, `_usage`, `_detections`) the account
  that made it could read, or by a caller with that very data scope. A role with `*`
  and without `audit:read` no longer reads a run an administrator made. A check the
  system starts after a feed refresh is kept under the built-in indexes its rules name,
  so analysts keep reading it.
- A caller whose data scope is limited gets 403 from `/metrics` and from the list of
  deletions of an index they do not read whole, and the rule figures of the health page
  are counted over the alerts they may see.
- An alert names every index its rule read (`provenance.indexes`), not only those of
  its sample events, and says what holds for the events it only counted
  (`provenance.events`). An alert stored before this release has neither: a reader
  whose role has a restriction filter no longer sees it. For a caller with masks, an
  object emptied by masking is left out instead of shown as `{}`, and a search for a
  bare word or `field=*` above a mask is evaluated by the server, so it reads more and
  reaches the scan limit sooner.
- A maintenance window records whether its maker held `rules:promote`. One made without
  it never mutes an active rule. Windows stored before this release keep muting as they
  did. A caller without `rules:promote` can no longer change `pack` or `tags` of an
  active rule, nor set a pack with active rules to staging: both answer 403.
- The store schema is version 7 (every stored alert has a `time`). A database this
  release has opened is not opened by an earlier build.
- A whole number of more than 309 digits in a request body is refused with 400, in JSON
  and in YAML, before it is read. In an ingested event such a number is still kept as
  null.
- A disabled owner who asks for their own API key gets 401, not 400. The budget, the
  playbook settings and the price table carry a `version` and are saved from the
  version that was read: a save over someone else's save answers 409.
- A look of the built-in engine asks by name for the commit record after the one it
  went by. When that record is stored and the listing leaves it out, search, verify,
  repair, merge, deletion and sweep fail and name the record, where verify said
  `unresolved` before. In a bucket this costs two requests by key for each look.
- After `trailgrep restore` into a data directory without a store, the API keys, the
  users, the single sign-on connections and the SCIM tokens of the backup are refused
  with 401 `credentials_held`, because nothing says what was revoked since the backup.
  Look through the keys and users on the machine, take away what should stay away, and
  release the rest with `trailgrep admin acknowledge-restore` or
  `POST /v1/admin/restore/acknowledge`. Not held: the administrator key of the
  environment, whatever is made after the restore, and the tokens of push receivers.
  A store the build before restored that way, and that nobody acknowledged, is held
  when this build opens it.
- An alert made from `_audit` or `_usage` is shown only to a caller who holds
  `audit:read` or `usage:read` and reads that index whole: in the alert list, by id,
  in cases, on entity pages, in playbook runs, compliance evidence, the MCP tools and
  in searches of `_detections`. `GET /metrics` now also needs `audit:read`,
  `usage:read` and `alerts:read`: give them to the role that scrapes it.
- Without `alerts:read` the figures beside a rule (alerts in seven days and per day,
  last fired, share of false positives) read as for a rule that has not fired, on the
  rule list, a rule's page, `GET /v1/rules/noise`, `GET /v1/rules/health` and
  `GET /v1/health/rules`. Home gives a caller without `rules:read` one item with the
  number of failing rules and no names.
- `meta.matched` of a search is null when a `head` stopped the read before the events
  were counted, and the new `meta.at_least` holds how many had matched by then. A
  program that reads `matched` as a total has to allow null. The query history shows
  such a run as `matched: null, more: true, at_least: N`; the `run_query` MCP tool
  keeps the number in `matched` and adds `matched_exact: false`; `trailgrep query`
  prints "at least N matched".
- A search of the built-in engine that finds a published receipt its look left out
  takes the look again, four looks at most, and then answers `partial`; a deletion
  then answers 503 and deletes nothing. `trailgrep engine move` fails an index whose
  answers say they are not whole, so an index with a segment without a receipt does
  not move: run `trailgrep engine verify` and `trailgrep engine repair`, then move.
- An HTTP push request keeps its buffer file under `arriving/` until the request is
  accepted and moves it to `collect/` as its last step. The credentials of the buffer
  store need permission to delete under its prefix. The answer of the retention sweep
  has `provisional`.
- A syslog listener keeps the lines it cannot store at a stop in
  `intake-spool/<listener id>.spool` of the data directory and stores them after the
  next start. `counters.kept` of a listener says how many wait there. The folder is
  not part of a backup.
- A run of `trailgrep ingest` renews its claims while it works, every fifth of
  `TRAILGREP_INGEST_CLAIM_SECONDS` or every `TRAILGREP_INGEST_CLAIM_BEAT_SECONDS`
  (new). A run that lost a claim, or whose claims could not be renewed for as long as
  a claim may get old, ends with status 1 and says so.
- A thread that still works on the metadata store when the store is closed ends what
  it does and is then told "store is closed"; it used to find its connection closed in
  the middle.
- A field name in a query has at most 64 parts between dots; a longer one is refused
  with 400 `invalid_query`. A prefix of digits on a field that holds numbers
  (`status=4*`) is checked row by row, so `exact` is false for it and it reads more.

### Fixed

Found by failure drills on a fleet in containers with 24 GB of logs on 28 December
2026 (`bench/results/failure-drills-24gb.md`). No event was lost, doubled or changed
and no answer was wrong in any round, before or after; what failed was how long a
search waited, how a node stopped, the memory of the server and, in one round, two
searches. The ninth round, on the tree with everything below, has no failure.

- A search waited for a search node that was killed, frozen or cut off the network
  until the node's whole timeout was over: the slowest answers of the drills took 36
  to 53 seconds. A node whose machine is gone does not refuse a connection, it is
  silent. See the settings above; the same drills now cost 4 to 9 seconds.
- A search of several rounds waited for a frozen search node in each of them: the
  newest 100 events with a word took 15.7 seconds with one of three nodes frozen. The
  node's chunks were asked of another after 5 seconds, the other answered before the
  frozen node had missed two looks, and the frozen node stayed in the list. It is now
  given up when another node has answered for it; the same search took 5.6 and 4.5
  seconds.
- A search node whose worker process was killed under a search did not answer that
  request: a pool of processes never hands the work of a dead worker to another. The
  search, and every repeat of it that joined the same scan, waited for the server's
  timeout.
- The process that plans searches for search nodes grew until the system killed it
  (3 GB in the drills, within 15 seconds with eight searches at once). For an
  aggregation every node sent one number for each matching event, 78 MB for a count of
  19.4 million events by a field, and each thread that read an answer kept that much
  free in a heap of its own. With the counts and four heaps (above) the same process
  holds less than 0.5 GB through a round of the drills.
- A search node whose worker process was killed between two searches never read a
  chunk in a worker process again, and went on saying it was there. A worker that
  waits for a task holds the lock the others take a task under; one that is killed
  then never gives it back, the pool starts a process in its place, and no task of
  that pool is taken again. Every search that no cache could answer waited 5 seconds
  for that node and was then answered by another: for 147 seconds in the drill that
  found it, until the node was restarted, and for up to 600 without one. The node
  now compares its worker processes with the ones it started and starts new ones.
- What a slow search node owed was asked of one more node, once, and that node was
  the first that had answered. In the same drill it was the node above, which answers
  what it has kept and reads nothing new: with a worker process of a second node
  frozen, two searches took 40 and 27 seconds, until the frozen process went on. A
  search now asks a third node when the second is silent for as long, asks a node
  last that it had to wait for, and can ask a node that got none of the chunks: a
  few chunks all go to one node, and when that one hung nobody else had answered.
- An ingest node with one worker that was told to stop (SIGTERM) left at once with
  status 1 and no report, in the middle of a request, and closed the engine under its
  background maintenance. Under Python 3.12 an interrupt inside `Thread.join` makes
  the thread look ended. Five of six writers of the first round stopped that way.
- An ingest node that lost a worker process went on with one worker fewer for as long
  as it ran.
- An ingest node gave a file up for good after three reads that failed, whatever had
  failed: also a store that was away for some seconds or a connection that broke off.
  No node read the file again, not after a restart, and `trailgrep node status` said
  nothing was left. A read that failed because of the store (the file could not be
  opened, or its bytes stopped coming) now uses up none of the three attempts. A node
  that watches reads the file again after 5 seconds, then after twice as long each
  time up to 300 (`TRAILGREP_INGEST_OBJECT_RETRY_SECONDS`,
  `TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS`), and goes on after the events that
  were sent; the wait is written down with the job, so another node and a node that
  was started again keep to it. A node without `--watch` reads the file three times
  and ends with status 1, and the next run reads it again. Until it is read the
  status counts the file under `failed`, `to retry` and `left`, and the writer counts
  the reads in `trailgrep_writer_source_failures_total`. A file whose bytes cannot be
  decoded is given up after three reads, as before.
- A worker process of an ingest node that watches ended when the bucket or the
  engine did not answer while it started, and left with status 0, as a worker that
  is done. The node starts a worker again that left with another status, so nothing
  took its place: it went on with one worker fewer for as long as it ran, and a node
  whose workers all started in such a moment ingested nothing until someone started
  it again. Such a worker now asks again with waits of 5 seconds to a minute, as it
  does when the bucket fails later, says so on the standard error and is not ready
  meanwhile. A worker that ends on its own for another reason leaves with status 75
  and is started again like one that was killed. A worker that the job refuses
  (other settings, another release, an index that is not the one the job ingested
  into) is not started again, and the node says why. A node without `--watch` is
  unchanged.
- An ingest node counted the worker processes it started again over its whole life,
  so the fifth worker a node lost in weeks left it short for good. It now counts the
  starts of the last hour (`TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS`, 3600;
  `0` counts as before). A node that has started as many as it may says so, is not
  ready, and starts the missing worker when a start is an hour ago.
- An ingest node that was told to stop left with status 1 and said it had failed when
  it had been held up for longer than its lease shortly before, and no pass had gone
  through since. The seventh round of the drills froze a writer for 55 seconds half a
  minute before the end: another writer took its file, every event was in the index
  once, and the frozen one reported the lease it had lost as a failure it had not got
  past. A lost lease is still said in the report (`errors`) and is no failure of the
  node. Five passes in a row that lost their lease or failed still end the worker
  process.
- A store that answered an error with `Retry-After: nan` made the S3 client wait its
  longest wait, 20 seconds. A `Retry-After` that is not a number of seconds is not
  followed.
- A process that made some hundreds of requests a second to the bucket ran out of
  local ports, and its requests failed with `Cannot assign requested address` after
  five attempts: each had opened a connection of its own, and a port stays taken for
  a time after its connection is closed. In a minute 32 threads lost 217 and 224 of
  38,000 reads that way. Over kept connections they made 5.7 times as many and lost
  none.
- A search failed when the connection to the bucket dropped in the middle of a chunk
  (`cannot read ...: object body ended after 147696 of 262144 bytes`). The S3 and
  Azure clients asked for the rest of a body that broke only when the whole object
  had been asked for; a part of a segment, which is what a search reads, was given
  up at once. The eighth round of the drills restarted the bucket under searches and
  2 of 3,657 answers were that error. The rest of a range is now asked for as the
  rest of a whole object is: of the same version (`If-Match`), three times at most,
  each request tried again as any other, and never joined to an answer for another
  range. A range whose answer does not say where it lies (`Content-Range`) is not
  asked for again.
- A node that was told to stop while it started did not stop. In a container the
  command is the first process, which gets no signal it has not asked for, and a node
  asked for `SIGTERM` only once it served. A search node and an ingest node stopped
  0.15 seconds after their start took the 20 seconds they were given and were killed
  (status 137); they now leave in 0.1 seconds with status 143. `trailgrep ingest
  --watch`, which sets no way of its own to stop, did not stop on `SIGTERM` in a
  container at any time: `docker stop` took the 15 seconds it was given and killed it.
  It now stops in 0.4 seconds with status 0 and says what it ingested.
- A search node printed a traceback each time the server closed a connection before
  the answer was written, which the server now does to a node it gives up. The node
  counts it (`hung_up` in `GET /v1/stats`) and prints nothing.
- `docs/site/operations/running-more-than-one.md` said a standby started with
  `serve --failover` takes over from a server that hangs. It takes over when the
  process exits; a liveness check on `GET /healthz` has to kill one that hangs.

Found on a run of the tests in a Linux container on 27 December 2026.

- A folder as the object store: a file written with `put_if_match` is now always later
  than the file it replaces. It was only made different from that file, so of three
  writes within one tick of the file system's clock the third could get the time, and
  with it the etag, of the first, and a late request that still held that etag
  replaced the newest file.

Found on a run of the quick start on 26 December 2026.

- The first `GET /v1/status` of a server that just started took 9.5 to 12 seconds,
  because it waited for the first run of the health checks. Home and the status now
  answer from what the store says while that first run is under way: 0.014 seconds.
- `trailgrep node ingest` on 6 small files took 6.3 seconds with 14 worker processes
  and 0.5 seconds with one. A worker process that finds a part held by another now
  leaves it alone for at most 5 seconds, and looks again as soon as the lease of the
  part changes: 2.3 seconds with 14 worker processes.
- `trailgrep doctor` left folders behind that its check of the engine had made. A
  folder that was made to find out whether it can be written is taken away again.

Found on the first build of the image and the first run of
`deploy/docker/docker-compose.cluster.yml`, on 26 December 2026.

- The image did not build: the package build names the folders `rules/` and `skills/`,
  and the Dockerfile did not copy them. It copies them now, and `tests/deploy` checks
  that the image copies every folder the package build names.
- The image named Quickwit as its engine, so a container started alone could not reach
  an engine. It names none now: alone, it uses the built-in engine with the index in
  its data volume. The Compose file for Quickwit names Quickwit itself, as before.
- An ingest node said nothing about files it left alone because their names do not look
  like the source type, and a node started with `--watch` on such files looked as if it
  had nothing to do. It now writes one note to its standard error with their number
  and what to do, its report has `files_seen` and `files_matching`, and
  `TRAILGREP_INGEST_ALL_FILES=1` (in the Compose file, `INGEST_ALL_FILES=1`) does what
  `--all-files` does. A job can be started again with `--all-files`: it goes on with
  the files it left alone, where it was refused before, and no file is ingested twice.
- A search that ended in `head` and a stage that keeps one row for each event, such as
  `... | head 2 | fields eventName, errorCode`, read every matching event to show two:
  66,796 events and 5.0 seconds on 400,000 events of a public CloudTrail set. Reading
  now stops where the stages stop looking: 2 events and 0.3 seconds. The same holds
  for `eval`, `rename`, `rex`, `lookup` and a left `join` before the `head`, and for
  such stages alone when the events stay events. A `where`, `dedup` or `sort` before
  the `head` still reads every matching event.
- The fixtures of the web app's tests for the status and the engine health named
  Quickwit as the engine of a new installation; they were written again.

Found in two reviews of the built-in engine and of what writes to it, on 26 December
2026.

- The upload of a merged segment that got no answer and arrived later replaced the
  segments it named: events that had been deleted since came back, and events were
  stored twice. No commit record names such a segment, so it is not read, and it is
  removed an hour later.
- A writer that was held up for longer than its lease while it merged or deleted could
  still put its rewrite into the index after another machine had rewritten it. Its
  commit record is now refused, the operation fails with status 409 and says to run it
  again, and what it wrote is removed.
- An index that had lost a segment answered with the events that were left and called
  its count exact. A search, a count, a merge, a deletion and a retention run of such
  an index now fail with a message that names the segment and
  `trailgrep engine repair`. So does an index whose commit record is gone.
- A reader that kept its listing of a bucket index (`TRAILGREP_CHUNK_LIST_SECONDS`)
  went on answering with deleted events until it listed again. It now sees a deletion
  at its next search.
- A reader that kept its listing went on reading an index that had been deleted and
  created again, because the first commit record of the new index had the name of
  the old one's. The name of a record now carries the identity of its index.
- A request that changed the settings of a bucket index (a retention period) and got
  no answer could be carried out after someone else had changed them, and put the
  old settings back. The settings are now written only on the settings that were
  read, and the store refuses the late request.
- `trailgrep engine repair` on an index whose commit record was gone wrote a record of
  every segment that was stored. A merged segment whose upload had arrived late was
  among them, and events that had been deleted were back. The command now stops,
  unless it is given `--without-record`.
- An ingest call of the chunk engine that could not look at its index after it had
  written answered `ingested`. For an index that had just been deleted and created
  again that was wrong: no search found the events. The call now asks for
  `TRAILGREP_CHUNK_CHECK_SECONDS` and then fails and says that it does not know.
- A segment of new events that was lost before a commit record named it was not
  missed: a count came back without its events and called itself exact. That was up
  to 60 seconds of events in a bucket, and in a folder a segment whose ingest call
  found the lock taken. Its receipt now says that it has to be there.
- The upload of a segment of new events that got no answer and arrived after the
  events had been sent again stored them twice. A segment without a receipt is now
  not read, and it is removed an hour later.
- A request that deleted the settings of a bucket index and got no answer could be
  carried out after the index had been deleted and created again. It took the
  settings of the new index: the index was gone, with its events still stored. The
  chunk engine no longer deletes the settings in a bucket. It writes over them, on
  the settings it read, 25 bytes that say the index is deleted, and the store
  refuses a late copy of that request.
- An ingest call whose receipt got no answer was reported as failed, "send them
  again", when another machine had named the segment in a commit record and removed
  the receipt in between. The events were then in the index twice. The call now
  reads the commit record before it calls the write failed.
- A segment of new events whose receipt was lost was removed after an hour with the
  uploads that never finished, and its events with it. It is now kept for seven
  days, and `trailgrep engine repair` counts it and can take it in.
- The ingest runner sent a batch again at once when the engine did not know whether
  it was stored, and every event of it was in the index twice when it was. The
  runner, and the writer of the built-in indexes, now ask the engine what became of
  the batch first. The meter of a connection counts such a batch when the engine
  says that it is stored, since it is not sent again.
- A deletion of events removed segment after segment, with a record for each. One that
  stopped had taken some events out and not others, and a search beside a deletion
  over many segments could fail with "the segment ... is gone" after four attempts:
  that happened in 5 of 6 runs of the concurrency test with the bucket layout, and in
  0 of 12 since. A deletion is one commit record now: a search sees the index before
  it or after it, a deletion that fails before its record takes nothing out, and a
  search that was reading a segment the deletion removed is run again once. The
  delete task is written down before the first event goes, as `"state": "started"`.
- An index that was deleted and created again under the same name could read segments
  the old index had left, and a writer that started before the deletion could store
  events in the new one. Every creation of an index has an identity (`uid`), each
  segment names the index it was written for, and a segment of another index is not
  read and is removed. An ingest call whose index went meanwhile fails with status 409
  and says to send the events again. A deletion of events and a change of the
  retention period that waited while the index was made again fail with status 409 and
  change nothing in the new index; a deletion of the index that waited leaves the new
  one alone.
- An ingest call that failed part way did not say how much of it was stored, and
  events it had taken and not written were written on the way out, so the second
  sending stored them twice. The error now carries `accepted` and `rejected`, what
  was not written is dropped, and the ingest runner sends again only what is not
  settled. The runner also checks every answer of the engine: `ingested` and
  `rejected` have to add up to the events that were sent, or the request counts as
  failed.
- A read of the settings that failed just after a write made the whole batch be sent
  twice. The look that follows a write is tried three times and then tolerated: the
  events are stored.
- Two processes that wrote in the same microsecond could give two chunks the same
  number, and a search read in pages then passed over an event. A chunk number has 63
  random bits behind the microsecond now.
- Retention read the period before it took the lock, so a period that was made longer
  or switched off in between did not count. It is read with the lock held.
- Ingest read whatever was under a key when it got to it and wrote the object down as
  done under the ETag of the listing. An object is now read only as the one the
  listing described: by its ETag, or by size and modification time for a file in a
  local folder. One that was replaced or written to since is left out, counted as
  `changed`, and read at the next listing. The same holds for each piece of a large
  file that a backfill reads in pieces.
- `trailgrep node ingest`: a job belongs to the index it was started for. When the
  index was deleted, or deleted and created again, the nodes ingest nothing and say
  so, where they took the files for done; `--forget` makes the job read every file
  again. The progress of a part is one object for each holder of its lease, so a
  holder that was held up cannot write over the progress of the one that took over.
  A node of an earlier release refuses a job this release has worked on: stop every
  node of a job before you upgrade.
- A deletion the engine did not confirm was stored as failed and its events were
  shown again, although some of them could be gone. `POST /v1/indexes/{name}/deletions`
  now answers 502 `deletion_unconfirmed`, the deletion stays `pending` and hidden, the
  server counts what is left once a minute and sends the request again, and after 5
  such requests the deletion is `stuck` and the health answer lists it as
  `deletion_stuck`. Only an engine that answers 400, 401, 403, 404 or 405 makes a
  deletion `failed`.
- A window of a scheduled rule whose search failed or was cut short was not evaluated
  again, so an outage of the engine could hide what happened in it. The window stays
  open and is evaluated again at the rule's next evaluation time; a catch-up that
  fails 5 times in a row is given up and says so in the health of the rule.
- A stream rule answered "nothing" for events that another process had written into
  the index, such as an ingest node. Once a minute the server compares what its stream
  rules were fed with what each index holds, and evaluates the windows that hold such
  events with a query.
- `trailgrep engine move` called an index verified when the counts of each day
  agreed. It now compares the events of each day as well.
- A bucket connection to a folder whose path is longer than 128 characters was
  refused with "name is not valid", about a name nobody had typed: a storage account
  that is given no name is named after its folder, and a name holds 128 characters.
  Such a name is now the last 117 characters of the path behind `...`; the path
  itself is kept whole.
- An ingest node on a disk smaller than its part cache stopped for good. The cache
  of the chunk engine may hold 8 GiB and nothing gave room back, so the node saw less
  free room than it wants for a batch and stayed not ready. The cache now leaves
  `TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES` (256 MiB) of its disk free, and a writer
  that lacks room for a batch asks the cache for it before it waits.
- An ingest node with a small memory limit was killed while it merged. Where many
  segments had gathered, one merge of all of them was started; in an ingest of 24 GB
  with a limit of 1.5 GiB three of six writers lost a worker that way and 912
  segments were left where 29 are with room. A merge that nobody asked for now reads
  no more than fits in the memory the node has left
  (`TRAILGREP_MERGE_MEMORY_FACTOR`, 6). A merge that is asked for is made as before.
- An ingest node that was told to stop went on merging. Over a store held to 8 MB a
  second a writer finished one merge, started the next and was killed when its time
  to stop was over. A node that is told to stop now starts no merge: it finishes the
  one under way and the next writer merges what is left. No event was lost either
  way.

Fixed on 30 December 2026. The entries are in this order: what could lose an event or
store it twice; legal holds; backup and restore; the audit trail; detections and what
they send; answers that gave a part of the data as the whole; sign-in and
administration; the engine and its files; several processes on one data directory; the
documentation search, the tests and CI. An entry names the setting its fix added, with
the default, and the code or the field an answer has now.

- A backfill whose process was killed after the engine had made a request part of the
  index sent the same events again when it went on: 20 events for 10 with one worker,
  12 for the 6 of a file read in byte ranges. With the built-in engine the position
  each file goes on from is now written down before the engine publishes, with one
  worker, with threads, with worker processes and for every byte range; an engine that
  gives no receipt is still at-least-once across a kill.
- The worker processes of a backfill whose own process was gone waited for work for
  ever. They end now, and a backfill whose positions cannot be written down fails
  instead of waiting.
- An API pull that had lost one of the buffer files of a poll indexed the files that
  were left and asked the vendor for the whole poll again, so the events of the files
  that were left were stored twice. A poll now writes down which events each buffer
  file holds, and only the events that are not indexed are taken from the vendor's
  answer.
- A buffer file of a poll that was cut short was given up after three readings, and the
  position moved past its events. A file that is cut short, empty or holds other
  content now counts as lost and its events are asked of the vendor again; how many
  runs look for a missing buffer file of a push or a stream is a setting,
  `TRAILGREP_CONNECTIONS_GONE_ATTEMPTS` (3).
- A push whose events were stored was answered as failed when the note on its
  connection could not be written afterwards (a disk that was full for that one
  statement): an HTTP sender got a 500 and sent again, a syslog listener stored its
  lines again, and every event of the batch was indexed twice. HTTP push, both Splunk
  HEC endpoints, OTLP, the Elastic bulk endpoint and the syslog listeners now answer
  such a batch as stored, and what could not be noted is noted with the connection's
  next batch.
- A syslog listener whose thread could not be started, on a server short of threads for
  a moment, kept its port open with nobody reading it and said `listening` until the
  server was restarted; one TCP or TLS connection whose thread could not be started
  ended the listener the same way. Such a listener is now `failed` with the reason, its
  port is closed and it is tried again after `TRAILGREP_INTAKE_LISTENER_RETRY_SECONDS`
  (30); such a connection is closed and counted under `dropped.connection_limit`.
- When the thread that stores what the syslog listeners buffer could not be started,
  lines were taken in and never stored. They are now stored every five seconds until
  the thread runs, and the server asks for it again every
  `TRAILGREP_INTAKE_FLUSHER_RETRY_SECONDS` (5).
- `trailgrep ingest` after `trailgrep index delete` created the index again, found
  every file recorded as done, ingested nothing and ended with status 0; with `--watch`
  only files that arrived later went in. What is recorded about the files now belongs
  to the index as the engine identifies it: an index that was deleted and created again
  gets every file again and the command says so (`"index_replaced": true` with
  `--json`), and with `--watch` an index that is gone stops the command with status 1.
- A legal hold placed while its index was being deleted answered 200, the deletion
  answered 200 too, and the index was gone. Placing and releasing a hold, deleting and
  creating the index, every change of its record, the deletion requests and the expiry
  now take turns for one index, also between server processes on one data directory; a
  hold for an index that is gone by its turn answers 404, and a request that waits
  longer than `TRAILGREP_INDEX_GATE_WAIT_SECONDS` (30) answers 503 `index_busy` with
  nothing changed.
- A change of the description or of the retention period of an index wrote its whole
  record back, so it wrote over a legal hold placed in between and put back one that
  was released in between; creating an index wrote its record over a hold placed
  meanwhile, and over one left under its name. The description is now changed alone, a
  whole record is written only while it still is what its writer read (otherwise 409
  `index_changed`), and a new index takes over the hold left under its name.
- Releasing a legal hold wrote back the retention period it had read: a period saved in
  between was lost with both requests answered 200, the record said 30 days where 365
  had just been saved, and the engine removed events by the shorter period. Both
  requests are still answered 200, and the record and the engine now hold the period
  that was saved.
- Removing the demo deleted the demo's indexes without a look at their legal hold, and
  so did loading the demo again after a load that stopped half way. The removal is now
  refused with 409 `legal_hold` while one of its indexes is held and with 503
  `index_busy` while one of them is being decided about for too long, and nothing of
  the demo is touched.
- With several server processes on one data directory a deletion of events could drop
  out of the list of deletions: its request was answered 201, its events were shown
  again and nothing followed it up, or a deletion that had ended became pending again.
  The list is now changed inside one store transaction, so both changes are kept, the
  limit of pending deletions for an index holds across processes, and a deletion that
  two processes end at once has one `events.delete_applied`.
- A server that stopped between its delete request to the engine and the audit event
  left a deletion that removed its events with no `events.delete`, so the audit log did
  not say who asked for it or why; an audit log that could not be written at that
  moment turned the answer into 500 with the events already hidden. The request is now
  answered 201, and the check that runs once a minute writes the event a deletion still
  owes, once, with the one who asked as its actor and `recovered` and `asked_at` in its
  detail.
- A backup left out a database whose header was damaged, passed its own check, which
  only looked at what had been copied, and took the place of the last backup that still
  held the database. A file with the name of a database anywhere in the data directory
  now has to be one, or the backup stops and names it; every backup is read back and
  checked before it gets its name, and a backup that is there already is replaced only
  by one that holds every database it holds.
- `trailgrep backup` passed links over: a database that was moved to another disk and
  linked back stopped it, and a database in a linked folder was left out without a
  word, of a backup that then passed its check. Links are followed now, and a linked
  database is in the backup under the name it has in the data directory; a link that
  leads nowhere, as when a disk is not mounted, stops the backup with the name in the
  message.
- The check of a backup and `trailgrep restore` took a file that did not agree with its
  manifest. The manifest now says which databases the data directory held
  (`databases_found`), and both refuse a file with a database the manifest does not
  name, one it names that the file lacks, and one that is there twice.
- What a killed backup left beside the backup file stayed there, and a backup written
  into the data directory copied its own work folders. The next backup removes what was
  left once nothing was put into it for a day (`TRAILGREP_BACKUP_LEFTOVER_SECONDS`,
  86400), and the work folders are not taken for databases.
- `trailgrep restore --force` moved aside only the databases the backup named: one
  first written after the backup, or added by a later release, stayed where it was, and
  the restored server opened it beside the restored ones, a state that never existed.
  Every database of the data directory is now moved aside with its `-wal`, `-shm` and
  `-journal` files, and the command names what it moved that the backup does not hold;
  before anything is moved, a forced restore refuses a data directory with a file or
  folder it cannot look at, a link that leads nowhere or a database on another file
  system.
- The folder for what a forced restore replaced was named to the second: a second
  restore in that second, or one run again after a restore that failed part way, wrote
  over the only copy of the state from before. The folder is a new one every time
  (`replaced-<time>`, then `replaced-<time>-2`), and a second restore at the same time
  in one data directory is refused.
- `trailgrep restore --check` exited 0 and said "complete" for a backup written by a
  newer Trailgrep and for a manifest that names no database, and the restore of the
  same file then refused it; a backup without `trailgrep.db` failed the check and was
  restored. The check and the restore now refuse the same files: no database, no store,
  a store schema newer than this build knows.
- A server that started after a stop or a kill, and a second server process, sent the
  audit events that still waited to the engine again, so each of them was in the
  `_audit` index twice. A request for waiting audit events is now written down in the
  store before the engine publishes it, and asked about before anything is sent again;
  with Quickwit, or the chunk engine with receipts off, a kill between the engine's
  answer and the acknowledgement can still leave two copies.
- When the engine had stored the report of lost system-index events and could not say
  so, the next report carried the later losses under the same id and was taken for a
  repeat: those losses were in no audit event. A report now keeps its id and its counts
  from the moment it is made, and what is lost after it goes into the next report.
- A server that stopped while the engine was away lost everything buffered for the
  usage and the detections index, and the count of losses not reported yet; a process
  without the worker lease lost its usage events the same way. What is not written at a
  stop is now handed to the store and taken back by the server that runs next, and the
  log says what could not be kept.
- A read of the audit log looked at the oldest 5,000 of the events that still waited to
  be indexed: with 5,001 waiting, a search for the newest answered no event,
  `truncated` false and no cursor. Waiting events are now read newest first, at most
  20,000 in one read (`TRAILGREP_AUDIT_OUTBOX_SCAN`); a read that stops there says
  `truncated`, and its `next` goes on from where it stopped, also from a page that
  holds no event.
- The compliance evidence tables of rule changes and of access changes left out a
  change whose audit event still waited to be indexed, and the changes their search did
  not reach before the scan limit, with `truncated` false and no note. The table is now
  marked `truncated` in these cases, and its note counts the changes that still wait.
- At its scan limit a rule did two things wrong: a window that held exactly as many
  matching events as the limit was taken to hold more, so the rule had an error at
  every evaluation time and its position did not move, and every read asked for a whole
  read's worth, so a limit of 6, read four at a time, evaluated 8 events. The last read
  now asks for what is left of the limit and the engine is asked whether the window
  goes on, and the size of one read, the scan limit and the events of a group kept
  between two sorts are settings: `TRAILGREP_DETECT_RULE_EVENTS` (10,000),
  `TRAILGREP_DETECT_RULE_SCAN` (200,000) and `TRAILGREP_DETECT_WHOLE_KEEP` (64).
- A backtest of a rule that is run through the engine failed in every window that held
  more matching events than one read returns. Through the two backtest routes of the
  API, whose search cannot read a window on, such a window is now evaluated on what was
  read and the report is `partial` with a warning that counts these evaluations; a
  range with exactly `max_events` matching events is no longer called partial.
- The check of past data that the server starts after a refresh of a
  threat-intelligence feed evaluated a window with more matching events than one read
  returns on its newest events only, and said partial although every event could be
  read. It reads such a window on to its end now, and a search that says nothing about
  further events is read on as well, where it was taken to have none and its window was
  reported whole with events missing.
- A backtest lost an evaluation that failed anywhere but at the end of its range (a
  search that failed or timed out): the report counted the window as evaluated and gave
  too few alerts, with `partial` false and no warning, and a failure of the last
  evaluation failed the whole backtest. The report is now `partial` with `alerts` as a
  lower bound, `evaluations_failed` and `failed_windows` say which evaluations failed,
  and the API, the command line and the MCP tool carry the warning.
- An open digest, the delivery queue and the alerts a rate limit held back for its
  summary were in the memory of the server: a process that was killed took them with
  it, and their alerts stayed "queued" and were never sent. They are rows of the
  metadata store now and are read back at every start; delivery is at least once, and a
  message can repeat only when the process is killed after the destination accepted it
  and before that was recorded.
- A stop that had no time to send every waiting alert recorded the rest as failed, and
  alerts held for a destination that had been removed stayed held. What a stop cannot
  send now stays stored for the next start, and alerts for a removed destination are
  recorded as failed with `unknown_sink`.
- A case event (a case was opened, its status changed, it got an owner) that found the
  delivery queue full was recorded as a failed delivery with the reason `queue_full`,
  every few seconds, and then delivered all the same; while alerts kept the queue full
  no case event went out. Case events are now sent from their outbox in the metadata
  store and taken out when their delivery is recorded, so none is recorded as dropped
  for want of room and none is lost by a kill; one run lasts at most
  `TRAILGREP_CASE_EVENTS_RUN_SECONDS` (60).
- A change, a deletion and a promotion of a rule each decided on a copy read earlier: a
  caller without `rules:promote` who deleted a staging rule while someone else promoted
  it deleted the active rule, and a rename that said nothing about the status wrote
  "paused" back over a promotion that had been answered. A change and a deletion now
  read the rule again inside the store transaction that writes and decide there, also
  between server processes on one data directory.
- A promotion wrote the rule it had tested over an edit that was saved while its tests
  ran. It now writes only when the rule still is the one its tests ran on, and
  otherwise answers 409 `rule_changed` and promotes nothing.
- An install or an upgrade of a rule pack replaced a rule that an engineer edited while
  it ran, deleted a dropped rule with the edit in it, made a rule active again that was
  paused meanwhile, and let a caller without `rules:promote` pause or delete a rule
  that had just been promoted. Every write now names the version of the rule it was
  decided on; a rule that changed is read again and sorted again, so an edit is kept
  and listed under `changed` or `kept_modified` and the status kept is the one the rule
  has.
- The MCP tool `propose_rule` replaced a rule that someone promoted or paused while the
  proposal's tests ran, put it back to staging, and wrote over an edit a person saved
  in that time. Its write now names the version it read before the tests; when the rule
  was created, changed or deleted meanwhile, the tool answers `conflict` and changes
  nothing.
- A check of past data, which can read up to 90 days, opened real alerts for a rule
  that was paused, sent back to staging or deleted while the check ran, and with
  `notify` they were sent. Whether the rule is active is now asked when its alerts are
  opened and again inside the transaction that opens each one; this also holds for the
  check after a refresh of a threat-intelligence feed.
- Two approvals of a playbook run by one person that arrived together (the same click
  sent twice, a session and an API key, two server processes) were both counted: a run
  that asks for several people was approved by one alone, and its high-risk step was
  sent to the vendor. The second is now refused with 403 `already_approved` and
  recorded in the audit trail as denied, and the run keeps waiting for someone else.
- A playbook step that was repeated after a timeout or a restart read the clock again:
  a repeat of `aws.iam.revoke_role_sessions` twenty minutes after a restart revoked
  every session started in those twenty minutes, which the first request had left
  working. The moment a step is first started is now written to the run
  (`first_started_at`) and given to every attempt.
- A change of an alert destination that said nothing about routing, such as a rename,
  removed a routing restriction that another administrator had saved a moment before,
  and the destination got the alerts it had just been told to leave out. The routing
  that is kept is now read inside the write, and a destination that was deleted
  meanwhile answers as one that is not there.
- The test of a correlation rule that gives raw events stopped after 5,000 evaluation
  times of its member rules without a word: with members that run every minute and an
  event older than 83 hours and 20 minutes, a test that expects no alert passed on a
  part of the time. A test that needs more than `TRAILGREP_DETECT_TEST_TICKS` (5,000)
  evaluation times now fails before anything is evaluated and says how many it needs.
- The events of a rule's test were ordered by the text of `_time`, so a whole second
  came after its own fractions (`...:05Z` after `...:05.9Z`) and a time with an offset
  went by its local clock. Both runners of a rule's tests order by the instant now, and
  the checker reads a YAML timestamp written without quotes as the engine's loader
  does, so the two see the same events.
- A query job that stopped before the start of its time range gave what its slices had
  reported as `result.meta.matched`, with `exact: true`: a job that kept the newest 50
  of 120 events said that 53 match. The job now counts what lies before the slice it
  stopped in, so `matched` is what matches in the whole range whenever `exact` is true;
  where that count is no count, `exact` is false.
- The query history gave the number of events a run had found when it stopped as the
  number that match, and the web app printed it beside the query: 50 events for a query
  that matches 3,000. An entry now has `matched` only when its run counted every
  matching event; otherwise `matched` is null, `more` is true and the number found so
  far is in `at_least`.
- `GET /v1/alerts` with `tag` skipped alerts when the list changed between two pages: a
  triage pass that acknowledged what it read ended with `next: null` after 4 of 6 open
  alerts. The list now pages by a position in the order the alerts were opened in, with
  every filter, so an alert that leaves the list or arrives moves no other, and `next`
  is null exactly when nothing is left.
- For a caller with a limited data scope, and with `sla`, the next page of
  `GET /v1/alerts` started again at the first alert when the alert of the cursor had
  left the list, and a cursor nobody gave out was taken for a first page. The same
  position is the cursor for every caller now; a cursor of other filters, a damaged
  one, one the list did not give out and the cursors of the two old kinds are refused
  with 400.
- For a caller with a limited data scope `GET /v1/cases` ended after 5,000 cases with
  `total: 5000` and `next: null`, started again at the first case when the case of the
  cursor was gone, and took any text for a cursor. One call now reads at most
  `TRAILGREP_CASES_SCOPE_SCAN` (5,000) cases to fill its page, so a page can be short
  or empty and still have a `next` that reaches every case; `total` counts within the
  newest that many, with `partial: true` and a `note` when more match, and a cursor the
  list did not give out is refused with 400.
- `GET /v1/cases/{id}/suggestions` looked through the newest 1,000 alerts only, so a
  case whose alerts were older got an empty list, and it took out the alerts a caller
  may not see after `limit` was applied, so they took the places of alerts the caller
  may see. The alerts are now picked by their time, at most
  `TRAILGREP_CASES_SUGGEST_SCAN` (10,000) of them, with `partial: true` and a `note`
  when there are more; the data scope is applied before `limit`, and the answer has
  `total`.
- The watchlist (`GET /v1/entities?watched=true`) and the entity list read one page of
  1,000 stored entity records: with more entities that have a note, a tag or the watch
  flag, the watched entities with an older record were missing from the watchlist and
  lost the flag and its score in the list. Every watched record is now read, and the
  list reads at most `TRAILGREP_ENTITIES_STORED_SCAN` (20,000) stored records and says
  `partial`, with an entry `stored` in `capped` and a note, when there are more.
- The figures beside a rule (`hits_7d`, `alerts_7d`, `alerts_per_day`, `last_fired_at`,
  `never_fired`, the share judged false positive) were counted over the newest 5,000
  alerts of all rules, so a rule whose alerts of the week were older showed fewer than
  it opened, or none and `never_fired`. They are now counted for each rule in the
  database over every alert of the time asked for, in `GET /v1/rules`,
  `GET /v1/rules/{id}` and `GET /v1/rules/health`.
- For a caller whose role reads some indexes only, Home stopped counting open alerts
  after 5,000 and did not say so: with three open critical alerts behind 5,000 newer
  ones on an index the caller may not read, Home said that none were open. The count
  now reads on, up to `TRAILGREP_HOME_OPEN_ALERT_SCAN` (100,000) alerts, and a count
  that stopped there says so: `alerts.open_truncated` is true and the "needs attention"
  item says "At least" with how many alerts were read.
- The SDK returned a result that the server had marked `partial` as the answer:
  `query_iter` with `max_rows=1` gave a count of 3 for 120 matching events and no
  error. `client.query`, `client.query_iter` and `client.query.histogram` now raise
  `incomplete_result` for such a result, before a row of it is yielded;
  `allow_partial=True` returns it as it is, and `.partial` says what it is.
- A file from `POST /v1/query/export` whose rows are made from part of the matching
  events did not say so. The answer now carries the header `X-Trailgrep-Partial: true`
  and `client.query.export` raises `incomplete_result` for it; the command line still
  writes the file and prints the server's note.
- An `iter` method of the SDK kept nothing of what the server said about a page, so a
  list that was cut passed for the whole one: `client.entities.iter` gave 1,000 of
  1,100 entities and `client.entities.iter_timeline` 3 of 20 events. Every `iter` of a
  list now follows `next` for as long as the server gives one, and raises `ApiError`
  with the code `incomplete_result` for a page marked `partial`, for a last page that
  sets `truncated`, `more`, `incomplete` or `cut`, and when the server gives a cursor a
  second time.
- `client.audit.iter` follows `next` whenever there is one, whatever `truncated` says,
  so it reads through the pages without an event that `GET /v1/audit` gives while it
  looks through waiting events. Where the trail is cut and cannot be read on it raises
  `incomplete_result`; the code was `incomplete_response`.
- `client.query.follow` went on as if no event had been left out when an answer said
  `skipped`, `reset` or `meta.partial`. It now raises `incomplete_result` before the
  events of such an answer, unless it is called with `allow_partial=True`.
- A report over eight matching events could hold two of them, record no failure and
  write a CSV without a notice, when its query had not read every matching event (the
  scan limit, a read that stopped early, a list of groups that was cut). Such a run is
  now failed and not delivered, its output is kept and marked in every format, and the
  run lists the parts in `incomplete` with the reason; a panel of a dashboard and an
  item of a compliance pack count as parts.
- A report section that kept its limit of rows while its query returned more did not
  say so. Such a run is still delivered, and the run record (`cut`, `complete`), the
  email, the page, the CSV archive, the JSON document and the summary say how many rows
  of how many it shows.
- A chart or a display option of a report section (`rows`, `limit`, `series_limit`)
  could show rows past the limit of the section. The limit is now applied once, to the
  result of the query, and the chart, the number and the tables are made from the rows
  that were kept.
- A dashboard panel with a single number over events showed `meta.matched`: 2,000 for
  3,000 matching events where the filter is checked row by row, and 3,000 for a query
  whose stages return 100. The number is now the events the query returns, counted by
  the query where nobody had counted them; when the scan limit stops that count, the
  panel says `partial` and the number carries `at_least`.
- A table panel that was cut at the 2,000 events a panel reads said `truncated: false`
  and gave the events read as `total_rows`. It now says `truncated`, with the number of
  matching events when the engine counted them and `at_least` when it could not, and
  `meta.more` reaches the web app.
- A number over a time chart added up the first 5,000 buckets, or showed the 5,000th
  bucket as the last, and `total_rows` of a table of more than 5,000 rows was 5,000.
  The number is made from every bucket now, `total_rows` is the number of rows, and a
  trend line says when it shows the newest 5,000 points only (`sparkline_cut`).
- A heat map that left out columns past its limit said `truncated: false`, and a
  dashboard variable listed the choices of a query stopped at the scan limit, or the
  first 500 of more, as all there are. The heat map says `truncated` now, the variable
  says `partial` with the notes and `truncated` with `total_options`, and the web app
  prints each of these beside the figure.
- The MCP tool `run_query` kept 1,000 of the matching events and said nothing when the
  server had not counted them, and `count_by` returned totals that had stopped at the
  scan limit as the totals. `run_query` now says `complete: false` with a note, gives
  `rows_left_out` only when the server counted the events and marks a `matched` that is
  the number read so far with `matched_exact: false`; `count_by` names the numbers that
  are lower bounds (`lower_bounds`, `partial`).
- `first_last_seen` added up the ten largest source types and called that the total, so
  a value seen in more than ten source types had too few events and `first_seen` could
  miss the source type that saw it first; `list_indexes` and `get_context` listed the
  largest source types of an index as all of them. Each adds up every source type now
  and says how many it does not list (`source_types_not_listed`).
- `first_last_seen.first_event` and the later side of `surrounding_events` were taken
  from what one read returned, which under the scan limit is the newest events, so
  "earliest" and "just after" came from those. The earliest event is now read from the
  second the engine's aggregate names, and the events after an anchor from a range
  narrowed until one read holds it; what still cannot be read in order is left out and
  said (`first_event_unknown`, `partial`).
- `fetch_results` searched only the first 4,000 characters of a row with
  `filter_regex`. It now searches up to `TRAILGREP_MCP_FILTER_ROW_CHARS` (1,000,000)
  characters, counts the longer rows that did not match (`rows_searched_in_part`,
  `filter_partial`), and says `partial` on every page of a result the scan limit
  stopped.
- `entity_timeline` gave the number and the first time of the events it kept as those
  of its range. It now asks the engine for the count and the first and last time of the
  range, and says when that count stopped early (`events_total_exact: false`,
  `partial`).
- `list_alerts` stopped after 5,000 alerts and answered "No alert matches these
  filters." when none of them passed the time range and the data scope. It now says
  `partial: true` and how many it read, and gives a `next` to call it again with as
  `cursor`; the bound is `TRAILGREP_MCP_ALERT_SCAN` (5,000), and a cursor the list did
  not give out is refused.
- `backtest_rule` applied the first 200 exceptions of a rule and took a failed read of
  them for "the rule has none", so it reported alerts that the live rule never raises.
  It now reads every exception and fails when it cannot read them, and a backtest made
  from part of the events carries `partial`, `lower_bound` and `complete_from`.
- `list_cases` read one page of cases for a caller with a limited data scope, and
  `list_rules` gave a count that had stopped at 20,000 as `matching`. `list_cases` now
  reads on up to `TRAILGREP_MCP_CASE_SCAN` (1,000) cases and says when it stopped
  there, `list_rules` counts up to `TRAILGREP_MCP_RULE_SCAN` (20,000) rules and says
  `matching_exact: false` for a count that stopped, and `get_alert` and `get_case` name
  the lists they show in part (`not_all_shown`).
- The MCP tools `surrounding_events`, `run_query` (its `event_span`) and
  `first_last_seen`, and the newest event time of a connection, compared event times as
  text: a whole second read later than its own fractions, a time with an offset went by
  its local clock, and a value that is no time read later than any year. They go by the
  instant now, and one `_time` that is no time no longer hides the others of its
  request.
- The web app drew the first page of a list as the list: 500 of 700 API keys, and in
  the same way the first 50 single sign-on connections, SCIM tokens and storage
  accounts, the first 200 dashboards, reports, playbooks, alert destinations and
  backfills, and the first 500 connections, indexes, service accounts and lookup
  tables. Every list is now read page after page; past 20,000 rows the page says "The
  first 20,000 of 31,400 API keys are shown." and offers Load more, and the lists of
  the newest runs and queries offer the page after.
- A password sign-in read the account, checked the password, which takes most of the
  time of a sign-in, and started the session without looking again: a sign-in checked
  against the old password got a working session after the password was changed, a
  sign-in that wrote the hash again put the replaced password back, and a password
  change checked against the old password replaced the new one, so whoever knew the old
  password ended up owning the account. What follows a right password is now one store
  transaction that reads the account again, and it goes on only if the account still
  has the password that was checked, is active and is not locked.
- Sign-ins sent together were all checked against the account as it was before it
  locked: the one with the right password was accepted during the lockout and cleared
  it, a late wrong password started a new count, which dropped the lockout, and the
  current password asked for before a password change and the code of the second step
  were accepted during a lockout too. Every attempt during a lockout is now answered
  429 and changes nothing.
- A session that was started while its user was being disabled or deleted could be
  written after that user's sessions were ended. Starting a session now reads the user
  and writes the session in one transaction.
- An API key that was requested while its owner was being disabled was written after
  the owner's keys were revoked, answered 201, and worked when the account was enabled
  again; one requested while its owner was deleted was left behind for an account that
  no longer existed. The owner is now read again inside the transaction that writes the
  key, and the request answers 400 for a disabled owner and 404 for a deleted one.
- Two deletions of users that were sent together each saw the other administrator still
  there and both answered 200: no administrator was left, and when the two
  administrators had deleted each other no user was left and first-run setup opened
  again. The look and the deletion are one store transaction now, and the second
  request answers 409 `last_admin`.
- A change of a role skipped the grant ceiling when what was sent gave the same as the
  role it had read, and then replaced whatever was stored, so a holder of the role
  could put back a permission that an administrator had taken out a moment earlier. The
  comparison is now made inside the write, and such a change answers 403.
- A change of the description of a service account turned an account on again that had
  just been turned off, so its keys worked again, and roles that had just been taken
  away went back in without the grant ceiling. The change now decides on the account as
  it is stored at the moment of the write.
- A role could be deleted in the moment it was given: a user or a service account kept
  the name of a role that was gone, and held any later role of that name. Deleting a
  role and giving one are each one store transaction now, and answer 409 `role_in_use`
  or 400 for a role that does not exist.
- `PUT /v1/settings/{name}` did not look at the `version` that `GET` hands out, so two
  administrators who each changed one field of the sign-in policy lost the first one's
  change, and nobody was told. A stale version now answers 409 `version_conflict` and
  stores nothing, also for a setting that was deleted since it was read; a version that
  is no whole number answers 400, the SDK's `settings.put` takes the version, and
  without one the value replaces what is there, as before.
- Signing out of the web app could leave the search history of the user in the browser
  for the next person, when a request of the Search page was answered 401 in the same
  moment as the sign-out. The user is now read before the server is asked, and that
  user's history is dropped.
- On a folder that is shared into a virtual machine (the shared folders of Docker
  Desktop, about once in 1,500 publications) the file system answered "no such file"
  for a reservation a writer had made a few milliseconds before: the writer cancelled
  its own publication, and an ingest whose events were stored failed with "cancelled
  during recovery". The writer now looks again for up to
  `TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS` (1; `0` looks once, as before), in a folder
  and in a bucket. The proof of a cancelled publication is kept for as long as the
  index is, in one record per index (`voided.<identity of the index>`), so a late
  writer is told that its publication was cancelled at any age.
- The listing of such a folder can leave out files that are there while others are
  added and removed, and a segment that was not listed twice in a row meant "the index
  is damaged": two searches of 17,240 beside four writers failed that way with every
  file in place. A look now asks for the segment and for the next commit record by
  their names and is repeated for `TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS` before the
  search fails; the error then names the files the folder does not list.
- When such a listing left out the receipt of a published segment, a merge removed the
  segment and left the receipt: every look after that found a published segment that is
  not stored, the index was called damaged for good and no merge ran any more, with
  every event stored in the merged segment. Whoever removes a segment now removes its
  receipt first, by its name.
- A commit record that was in place counted as not written when its temporary file
  could not be removed; after a merge, the merged segment was then taken away while the
  record still named it, and every search of the index ended with "the index is
  damaged". A temporary file that cannot be removed is now left for the sweep, and a
  link that is said to have found its name taken is looked at before it counts as
  failed.
- The chunk engine took one "no such file", or one I/O error, on the settings of an
  index for "there is no such index": a search and a count answered "0, exactly" over
  stored events, and a search over a pattern left out indexes and still called its
  count exact. For the settings, the folder of an index and the folder of the engine,
  "no such file" is now believed only when it is the answer
  `TRAILGREP_CHUNK_SETTINGS_LOOKS` times (3) and no listing shows the file; an error is
  asked again as often, after `TRAILGREP_CHUNK_SETTINGS_PAUSE` seconds (0.05), and a
  call whose looks do not agree fails with an error that is no 404.
- After such an answer the engine said of stored events that they are not stored and
  will not be, and the caller stored them a second time (6 events for 3); the commit of
  a merge or of a deletion wrote a record that named nothing and removed the segments,
  so the index was damaged while the ingest that set the merge off had answered ok. Now
  the engine says that it cannot tell, and a merge writes no record.
- After such an answer a deletion of events answered "done" and removed nothing, a
  deletion of the index answered ok and deleted nothing, and the creation of an index
  that exists created it again over itself, with a new identity and no events. Nothing
  is created or deleted now on an answer that is not settled.
- The writer of the built-in indexes made its engine requests on the thread of whoever
  called it and waited for as long as they took: a scheduler tick, the thread that
  keeps the worker lease, a thread that serves an API request, the stop of the server.
  A sending now runs on a thread of its own: one engine request is waited for
  `TRAILGREP_SYSINDEX_REQUEST_SECONDS` (30) at most, a flush
  `TRAILGREP_SYSINDEX_FLUSH_SECONDS` (60) in all, a request that adds an event
  `TRAILGREP_SYSINDEX_INLINE_SECONDS` (2) and the last writing of a stop
  `TRAILGREP_SYSINDEX_STOP_SECONDS` (10), and the events of a request that is not
  answered are neither lost nor sent twice.
- One batch that the engine could never tell of kept every later event out of its
  built-in index. Such a batch now stops its index for
  `TRAILGREP_SYSINDEX_UNSURE_SECONDS` (60) and is then held and asked about while newer
  events are written; `GET /metrics` says when a request is not answered and when a
  batch is held (`trailgrep_sysindex_stalls_total`, `trailgrep_sysindex_held_events`).
- A process with the worker role answered `GET /readyz` with 503 `worker_only`, so the
  readiness probe of a deployment never saw a worker as ready. Every role answers
  `/readyz` now, with the same two checks of the database and the engine; how long each
  may take is `TRAILGREP_READY_DATABASE_SECONDS` and `TRAILGREP_READY_ENGINE_SECONDS`
  (2 each).
- One read of a query job's record that failed ended the worker thread that made it,
  and nothing replaced the thread: with one worker, that job and every job after it
  stayed queued for as long as the process lived, and a write that failed at the end of
  a job left it running the same way. Nothing a job does ends its worker now: a read or
  a write that fails is tried again for `TRAILGREP_QUERY_JOB_STORE_PATIENCE_SECONDS`
  (2), and a worker thread that ends all the same is replaced and counted
  (`trailgrep_query_job_worker_restarts_total`).
- When the system had no thread to give, the manager of query jobs kept the worker
  thread it could not start as if it ran: two submissions answered 500 and stayed
  queued, and every job after them was accepted and never run. A thread that could not
  be started is now asked for again, by the next job or at the next beat.
- A query job in the hand of a worker thread that was gone stayed running. It now ends
  as failed within one beat, and a job whose turn in the queue was lost is queued again
  after two; the beat and the silence after which a job of a process that stopped
  answering is ended as lost are settings, `TRAILGREP_QUERY_JOB_BEAT_SECONDS` (15) and
  `TRAILGREP_QUERY_JOB_HOLDER_SILENT_SECONDS` (90).
- In the scheduler, one job that could not be looked at kept the jobs after it from
  starting, and a log that failed ended the loop. Neither does now: a loop that ended
  is started again by its thread, a job whose thread could not be started is tried
  again after `TRAILGREP_SCHEDULER_START_RETRY_SECONDS` (5), and
  `trailgrep_scheduler_loop_errors_total` counts what went wrong.
- Stopping the scheduler waited its timeout for the loop and then once more for every
  job that was still running, so the fourteen jobs of a server could hold its stop for
  more than a minute, longer than a server is given to stop; the manager of query jobs
  waited two seconds for every worker. Each now waits one time for all of them:
  `TRAILGREP_SCHEDULER_STOP_SECONDS` (5) and `TRAILGREP_QUERY_JOB_STOP_SECONDS` (2).
- A scheduler, a coordinator or a platform watchdog whose thread the system refused
  made the stop that followed raise: the services after the scheduler were not stopped,
  and after a failed start of the coordinator the background work went on and the
  worker lease was kept until it ran out. Each keeps its thread only once it runs, so
  the stop is quiet and the lease is given up.
- A process that took the worker lease in a moment when the system gave no thread for
  the scheduler logged the error once and never asked again: it held the lease,
  answered requests and ran no rule, no report, no retention and no digest for as long
  as it lived. It now asks again at every renewal of the lease, no sooner than
  `TRAILGREP_SCHEDULER_START_RETRY_SECONDS` (5) after the refused start; meanwhile
  `GET /v1/status` answers `degraded` with the reason under `reasons.scheduler`, and
  `trailgrep_scheduler_start_failures_total` counts the refused starts.
- Two server processes that started together on an empty data directory with
  `TRAILGREP_ADMIN_API_KEY` set both saw no key, and the second failed to start on the
  key the first had made; one step earlier, one of them could fail with "database is
  locked" when both asked for WAL mode. One process now creates the key and the others
  find it and start, and the store asks for WAL mode again until its busy timeout is
  over.
- Rows added to one lookup table through two server processes on one data directory at
  the same moment were each answered as added, and the rows of one request were gone;
  the same held for an upload, a change of options, a rollback, a deletion and the
  scheduled refresh. A change now holds the gate of its table, also between processes,
  and reads the record and the file again: a request waits up to
  `TRAILGREP_LOOKUP_GATE_WAIT_SECONDS` (30) and then answers 503 `lookup_table_busy`
  with nothing changed, and a record that changed all the same answers 409
  `lookup_table_changed`.
- The query history lost a run when one query ran twice at the same moment, from two
  tabs, from a dashboard and a script, or through two server processes, and two first
  runs of a new query each added an entry. A run is now remembered in one store
  transaction.
- The documentation search put a long title that contains the searched words before the
  page that is about them: "what is a SIEM" put the guide to SIEM augmentation first
  and the page "What is SIEM?" third, and "how do I create a service account" put an
  article before the page "Service accounts". A page now has one score, in which a
  title that is the question, or that mostly consists of the searched words, comes
  first; the tests hold the search to 146 questions whose answer must be the first
  result.
- The documentation search left out every name longer than 40 characters, so a search
  for `trailgrep_writer_unsettled_publication_seconds` found nothing, and it indexed
  two pages only up to 1,500 words. Names of up to 80 characters are kept now, and a
  page is indexed up to 3,000 words.
- The stdio bridge of the MCP server ran the handshake on a thread like any request, so
  a request written together with `initialize` could be sent on before the agreed
  revision was known, without the `MCP-Protocol-Version` header. `initialize` is now
  answered before the next line is read.
- The unit tests of CI passed in 44 minutes 40 seconds and the job was cancelled at its
  limit of 45. `tests/conftest.py` takes `--part I/N` and runs one of N groups of test
  files, and CI runs four parts on each Python with 30 minutes each.
- A failed run of the web app's JavaScript tests named no test, where Node wrote its
  report as TAP: the check failed and its log could not say why. The wrapper now starts
  its message with the names and the files of the failing tests, and CI runs these
  tests once, through the wrapper, where it ran them twice.
- Tests of the web app failed on a wait, never on a wrong answer, when a second suite
  ran beside them: ten waits for real work of the server (the demo load, a rule checked
  against days of events, the evidence of a pack) had 1.1 to 4.6 times the time they
  need, and one test slept 60 ms where it had to wait for a result. The ten now share
  one limit of two minutes, and that test waits for the result.

- A changed connection runs once, its cursor changes in one transaction, stop waits a
  set time and a state file opens beside another process.
- Dashboard panels draw or name every row, and four dashboard and home limits are
  settings.
- A stream stopped after a refused write stores nothing twice, a new Kafka partition is
  read from its start, and a gap or a lost file is said.
- A masked field stays masked after a rename and in subqueries, and an alert says how
  its samples were made.
- The audit page reads on from the cursor, report runs show what was cut, and pages say
  what the server calls partial.
- The caller is asked again inside the write, a role is deleted only when nobody holds
  it, and alert targets carry a version.
- The search page says how many events it shows without calling the filter's count the
  result's.
- Repair and verify ask the files before they believe a listing, and a segment stored
  again after a merge is not read twice.
- A first-seen rule keeps its alert when the record was refused, and backtests, the MCP
  tool, the CLI and the demo replay say what they did not evaluate.
- A report counts what its query returns behind a stage, and a run a reader may not
  open tells only an allowed list of fields.
- An alert opened just before a kill is sent, two deliverers never send one row, and
  the alerts of a deleted destination are recorded as failed.
- Doctor and the engine commands wait a set time for the engine, and the status text
  names failed services and the watchdog.
- A playbook run takes its steps and its approvals from one read, the timer starts one
  run for an alert, and a step has one runner.
- The logic of a rule covers its fields, scope, baseline and learning, a rule is
  removed in one step, and a pack rule is upgraded again.
- An event nested too deep or with a number too long is handled the same on every
  Python and silences no rule.
- A CSV heading that reads as a formula is made safe, context finds the closest events,
  a broken export can be told, and head N says no more than it has.
- Two ingest runs claim a file once, and input that was given up is not called
  ingested.
- An open syslog connection follows the allow list and a rotated token, a full buffer
  does not spin, and a line end split across two reads is one.
- An ingest after a move stores nothing twice, a replaced index stops the run, and a
  stopped service starts no listener.
- A write made from a stale copy is refused, and a case id set on an alert reaches the
  case.
- A stored whole number beyond a float is left out of a sum and said, not turned into
  an error.
- The second pass on alert and case lists that were cut without a word.
- A refused push leaves nothing half taken in, and buffered events are stored once.
- An audit event with half a surrogate pair is indexed, and only what was sent is taken
  out of the outbox.
- The last administrator who can act stays, and a SCIM write reads what it decides on
  inside its transaction.
- Deleting events and previewing a deletion need sight of the whole index.
- The retention of a built-in index is not changed through the API, and a deletion
  refused for a legal hold is in the audit log.
- A case event with long texts reaches the outbox, and merging two cases does not send
  the other case's past again.
- The claim of an ingest run holds beside the index identity change.
- One line that cannot be written stops no listener, and a JSON file is read past its
  first array.
- Closing an alert tells the destinations that were told of it, through the same
  journal an alert goes.
- The proof that a publication was cancelled is kept at any age, and a published
  segment whose receipt a listing leaves out stays in the index.
- Two creators of one index end with one index, and the lock file answers 404 only when
  the settings are gone.
- A merge or a deletion on an index without a commit record is not refused for its own
  new segment.
- The listener test takes no order of events from their times, and four more tests for
  a run that keeps rejected text.
- 57 tests that two administrators removed at the same moment leave one, by threads and
  by two processes.
- List_alerts reads an alert that has no time of its own again, and says when it
  stopped at its scan limit.
- A list of the command line says when it stopped at its limit.
- The console says when a history count, a context list or a report run is not whole,
  and acts on the query that gave the result on screen.
- A scheduled report is sent once, a reader who may not read a run gets none of its
  figures, and the audit event of a run names what failed as one word.
- A look at a bucket that a commit crossed is taken again, and what its listing lacks
  is asked for by key.
- A buffer file that was put back is read on, a failed store read is no attempt of a
  backfill, and a polled event that cannot be written is kept as rejected.
- A restore leaves a note in the store it restored, and health names the parts that
  have not settled since.
- A lookup table writer gives up after a bounded wait, a rollback undoes only the
  version it names, and the folder and the record of a table cannot stay apart.
- A playbook step says who holds it and is kept alive by a heartbeat, and a stored run
  is held to the approvals its version asks.
- A verified engine move hands the copy its origin and counts the source again at the
  end.
- An MCP tool finds the oldest events of a range wherever they lie in it.
- A pie or map table is made from every row and only of counts and sums, and a chart
  says whether its series add up.
- Health counts the engine as reachable only when its listing answered in time, and is
  never ok while the watchdog is expected and not running.
- An alert's close and its journal row are one write, and a resolve waits for a sink
  that cannot take it yet.
- Every alert of a digest that was not delivered has its own record, and a stop or a
  fault in one delivery loses no alert.
- A segment whose cancellation was cut short is not taken for a sealed one.
- A report run over the built-in indexes is read only by those who may read them.
- Lists, figures and metrics show a limited caller only what its scope holds.
- An alert names every index its rule read, not only those of its samples.
- A screened backtest leaves out no alert at a cut of its requests.
- The MCP bridge answers only requests that name it.
- A case change fails when its event cannot be written.
- SCIM and single sign-on cannot remove the last administrator.
- A threat feed placeholder reads only what a secret reference may read, and one
  unreadable feed stops no other.
- Case and entity figures say when they are cut, and every stored alert has a time.
- Administration writes ask the caller again, and settings are saved from the version
  read.
- A change made on a stale copy is refused.
- Stream connections lose and repeat nothing at their faults.
- The site search puts the how-to page first.
- Faults at the commit record of the engine.
- Repair refuses what it cannot decide and says what a copy stored again.
- Creating an index starts over at a deletion and writes on its own mark only.
- A segment is counted once whichever line a process dies at.
- A run under way at a stop ends at its next page.
- Masks and filters hold in aggregates, case pins and presence.
- After a restore an audit event is asked for in the index before it is sent.
- A restore lets back in nothing that was taken away after the backup.
- A pushed buffer file the restored database does not name is found and indexed once.
- No whole number of more than 309 digits is read from a request.
- A look that an older commit record or a late receipt crossed is taken again.
- After a restore no held event is removed and no finished deletion is sent again.
- Pack status, pack marks and mute windows hold for a rule promoted later.
- The audit log is read to its end, and a start that finds its database locked says so.
- First-run setup is taken from the machine itself only under a name of this server: a
  request that reaches the loopback address under another host name (a page in a
  browser on the same machine, by DNS rebinding) is refused with `setup_not_local`, and
  the status call says so. The names that count are `localhost`, a loopback address,
  the listen host when it is one address, and the host of `public_url`.
- A threat-intelligence check the system starts by itself after a feed refresh is kept
  under the built-in indexes its rules name, so its alerts are shown to the roles that
  may read those indexes and to no others.
- An alert made from the audit log or the usage index is shown only to who may read
  that index, at every door that reads alerts and in searches of `_detections`.
- After a restore into an empty data directory no key and no user of the backup signs
  in until an administrator has released them, so a key revoked after the backup stays
  out.
- A receipt that the store denies several times no longer leaves stored events out of
  an answer that is called exact, and no published segment is removed as abandoned.
- A run of `trailgrep ingest` keeps its claims however long an object takes, so a
  second run does not store the same file again.
- A run whose state cannot be written ends with that error, with claims and without,
  where a run with worker processes waited for ever.
- A syslog listener that stops loses no line it had taken in.
- A push request that was refused or killed leaves nothing that a restore indexes, so
  the sender's retry is stored once.
- A search behind a `head` no longer gives the rows it read as the number of events
  that match.
- A role without `alerts:read` is told no alert counts through the rule and health
  figures, and Home names no rule to a role without `rules:read`.
- Closing the metadata store under a thread that writes to it no longer ends the
  process where SQLite is built for one thread per connection.
- A search node uses its spare connections again in a process that holds more than
  1,024 files and sockets.
- `field=17978*` on a field that holds numbers finds whole numbers of 19 digits and
  floats written with an exponent, which an answer called exact left out.
- A field name of thousands of parts between dots no longer takes seconds and a
  gigabyte before the deadline of a search is looked at.
- After a start of the server, connections no longer store events without their source
  type (the time they arrived as `_time`, no normalised fields, syslog lines unparsed):
  the registry of source types counts as loaded only once every type is imported.
- The text of a rule's last error, what a first-seen rule has seen and the counts of
  its catch-up report are shown only to a caller who reads whole every index the rule
  names; others read that the rule failed, when and how often.
- A wildcard value with several stars (`msg=*w*w*w*w*w*z`, `msg:*w*w*w*w*w*z`, a bare
  `*w*w*w*w*w*z`) no longer holds a search and every other request of the server:
  globs are matched piece by piece, with the same answers as before.
- `create_index` no longer starts over an index whose `index.json` is missing while a
  commit record names stored segments; it refuses with 409 and names `trailgrep engine
  verify`. A folder's deletion leaves a mark, so a deletion that was cut off is still
  created anew.
- Half of a surrogate pair in a request body is refused with 400, and a stored one is
  written as its escape, so lists, the audit log, searches and exports that hold it no
  longer answer 500.

### Known limits

- The built-in engine is the default, and the files under `deploy/` for the server
  (Compose, Helm, systemd, Terraform, CloudFormation) still start Quickwit and name
  it with `TRAILGREP_ENGINE=quickwit`; the local installer still installs Quickwit.
  Files that run the server on the built-in engine are not written. The unit files
  and the Compose file for the nodes are for the built-in engine.
- The nodes of the chunk engine ran in containers on one laptop only, against the
  stand-in bucket on the same laptop (`bench/results/chunk-engine-containers.json`).
  In the second of two runs the nodes waited for the bucket about half of the time,
  one of four ingest nodes lost the lease of two files and 32,000 of 1,939,207 events
  were ingested twice, as at-least-once delivery allows; seven of 40 searches on empty
  caches took 8 to 62 seconds. With the nodes as processes on the same laptop none of
  20 did, so the waiting is between the containers and the laptop; where exactly was
  not found.
- Kept connections to the bucket were measured against Amazon S3 with unsigned reads
  of one public object only, from one laptop far from it, and against the stand-in on
  that laptop. No signed request and no write went to a cloud store over a kept
  connection, and Google Cloud Storage and Azure Blob Storage were not contacted.
  Through a proxy from the environment no connection is kept. The connections a
  process has in use at one time are not bounded, as they were not before.
- The retries of a request to the bucket were played against the stand-in for S3 on
  one laptop only. As it comes, a store that is away for longer than 3.75 to 7.5
  seconds fails the calls under way, as before. More attempts cover a longer absence
  and make a call that cannot succeed say so later. A request that the store had
  taken and not answered when it vanished waits `TRAILGREP_BUCKET_REQUEST_SECONDS`
  (60) before it is sent again, which the attempts do not shorten: one search of the
  fleet round took 71 seconds. How long a real store is away when it fails over was
  not looked at. Requests to STS, SQS and Kinesis keep the numbers they had.
- On one Linux (a runner of GitHub Actions with Ubuntu 24.04) a short answer whose
  head and body are written apart took 36 ms over a kept connection and over a new
  one, where it takes 0.3 ms in a Linux container on a laptop. Why was not found, and
  whether asking for the acknowledgement once more when the head has arrived removes
  it there was not measured on that system.
- `trailgrep serve --failover` covers a server process that dies on a host that
  stays up. It does not cover the loss of the host or of its disk: that needs a
  recovery copy restored by hand, and what changed since the copy is lost. A process
  that hangs keeps its lock.
- The loads with killed nodes ran in Docker on one laptop against the stand-in for
  S3. Several machines, clocks that differ, a real bucket and a network that splits
  were not tested. Two indexes built separately from the same files can order events
  with the same timestamp differently, so a page that ends inside such a group can
  hold other events of it.
- `deploy/docker/autoscale.py` scales containers on one Docker host and adds no
  machine. Its default thresholds were not tuned on a workload.
- Only the chunk reader, the chunk writer and the keys of ASCII values are native in
  the built-in engine. The rest of the preparation of an event, the word index that is
  built from the keys and the check of a match are Python, so the
  preparation is now the larger part of an ingest, and the threads of one process do
  not add searches a second. With the native writer six ingest nodes took in ten
  copies of the CloudTrail set 1.1 to 1.3 times as fast
  (`bench/results/chunk-engine-24gb-branches.md`); the CPU time of that and a node with
  several worker processes were not measured, so the cost figures are still those of
  the Python writer. The library was tested on macOS and in a Linux container, both
  for arm64.
- An index of the built-in engine without receipts does not notice the loss of a
  segment of new events until a commit record names the segment, and reads an upload
  of new events that arrives after its call failed. That is an index created before
  receipts or with `TRAILGREP_CHUNK_RECEIPTS=0`. In a bucket the record names a
  segment up to 60 seconds after it was written (`TRAILGREP_CHUNK_SEAL_SECONDS`), and
  later when no writer finds the lock of the index free. Nothing switches an
  existing index to receipts.
- An ingest call of the built-in engine can fail without knowing whether its events
  are stored (`unknown` on the error). Its callers ask again before they send the
  events a second time. What was not known is kept in memory only: a process that
  is stopped before it has its answer, or asks for
  `TRAILGREP_INGEST_RESOLVE_SECONDS` without one, sends the events again and stores
  them twice when they were stored. Delivery is at least once.
- A segment of new events whose receipt is deleted before a commit record names it
  is missing from searches without an error: a search cannot tell it from an upload
  that is being made. Only `trailgrep engine repair` reports it, and
  `--unacknowledged adopt` stores events twice when the segment was left by a
  writer whose caller sent them again.
- A deleted index of the built-in engine leaves an `index.json` of 25 bytes in a
  bucket until its name is used again. On a store that cannot write on a condition
  the settings are deleted as before, and a late delete request can still take the
  settings of an index made again.
- A receipt that a client sent twice and the store writes a second time after its
  segment was merged and removed (300 seconds after the merge at the default grace
  period) makes the index look damaged until `trailgrep engine repair` is run. The
  command gives up no events then. This was not seen in a test.
- An index of the built-in engine that lost a segment or its commit record answers
  nothing until someone puts it back or runs `trailgrep engine repair`. The events of
  a segment that is given up are gone, and what that segment had replaced is not
  taken back. For a lost commit record the command needs `--without-record`, and
  then guesses which merges and deletions were completed: Trailgrep keeps no copy of
  the record. The engine check of the health page does not report such an index.
- The conditional writes of the settings, the receipts and the commit record ran
  against a folder, the in-memory stand-ins and the S3 stand-in over HTTP, never
  against Amazon S3, Google Cloud Storage or Azure. The Cloud Storage form reads the
  generation of an object from the `x-goog-generation` header of a HEAD answer.
- A writer of the built-in engine that outlives its lease does not harm the index,
  but its merge, deletion or retention run fails with status 409 and has to be run
  again. Over the API that is 502 `engine_error`, or `deletion_unconfirmed` for a
  deletion, which the server sends again by itself.
- Ingest is at least once. A process that is killed after the engine took a request
  and before the progress was written down sends those events again, with the same
  `_id`. A file that is replaced while a backfill reads it in pieces leaves the pieces
  that were read in the index, and the new file is read in full.
- A stream rule finds events that another process wrote into its index by a
  comparison of counts once a minute. An event written more than 5 minutes after its
  time is found up to 10 minutes later.
- Moving to another search engine is one command and two settings, with a restart. There
  is no button for it in the web app, and the copy runs at a few hundred events a
  second: a large deployment is better filled again from the bucket. The comparison
  of the events takes an `_id` and a time that agree for the same event: a copy whose
  other fields were altered passes.
- 30 source types that only a vendor API offers still use the built-in pull. For 8 of
  them the open-source collector Grove has a connector, but its files are not accepted
  by those source types yet.
- A plugin is trusted code inside the server; there is no sandbox for it. Sign-in
  methods, stream readers, intake protocols, the metadata store and the model vendor of
  the AI analyst have one implementation each and are not plug points.
- Several deployments can share one engine only when each has its own index prefix
  (`TRAILGREP_ENGINE_INDEX_PREFIX`); there are no tenants inside one deployment.
- The standby process is for fail-over on one host. Processes on different hosts cannot
  share a data directory.
- On Quickwit, deleting matching events is accepted at once and hidden from results at
  once, but Quickwit removes the data only when the affected splits mature.
- SAML and WebAuthn sign-in are not offered.
- The GeoIP database is not shipped; point the server at your own copy.
- Collectors for vendor APIs and the containment actions are tested against recorded
  responses, not live tenants.
- OpenTelemetry intake is logs over HTTP only: no gRPC, traces or metrics.
- The metadata store takes one writer at a time. A change that waits ten seconds for
  another one is refused with 503 `busy` and `Retry-After`, and nothing is written; a
  demo load holds the store for a few seconds while it writes its alerts.
