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
