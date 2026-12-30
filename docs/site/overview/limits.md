---
title: Limits and status
description: Check what has been tested, what is only specified, what is not built, and the hard limits of search, ingest and detections before you depend on Trailgrep.
order: 9
---

# Limits and status

This page lists what Trailgrep cannot do, what it does slowly, and what has not been
tested. Read it before you decide to depend on Trailgrep for anything, and come back to it
when a result surprises you. It is kept deliberately blunt. Its source is the build
plan and the specifications, as they stood on 24 December 2026.

## The shortest check

Every query result tells you whether it is complete. Look at two fields in `meta`
before you trust a number.

```json
{"exact": false, "pushdown": false, "approximate": false, "partial": true, "scanned": 200000}
```

`partial: true` means the scan stopped at `max_scan` and the result covers only the
newest events. `approximate: true` means a distinct count or percentile is an estimate,
or a grouped result was cut short. Neither is an error, and neither is a complete
answer.

## What has been tested

Trailgrep is a new project. The plan describes its first release as a working local build
that will not be production-hardened. Everything that has run so far ran on one
machine, with no cloud account.

| Area | Tested how | Not tested |
|---|---|---|
| Built-in engine, the default | Trailgrep's built-in engine (`chunk`) passes the same live test suite as Quickwit and is compared with the in-memory reference engine on every query form. It ran on one laptop, on data sets of up to 2.4 GB. See [The chunk engine](../operations/chunk-engine.md) | More than one machine: its ingest nodes and search nodes ran as processes on that laptop. A bucket of a cloud provider: only stand-ins on that laptop |
| Second engine | Quickwit 0.9.3 run on one machine. Its search behavior was probed with a script against a live node | More than one engine node. S3-backed splits |
| Open-source collector configurations | The settings of each generated configuration were read against the collector's public documentation. The endpoints they send to (Splunk HEC, OpenTelemetry logs, the Elastic bulk API, syslog) are tested against a live engine | No generated configuration was run with its collector |
| Plugins | Unit tests, a worker process test, and one server started with a plugin that adds a source type | A plugin for each kind of part on a running server |
| Event model, flattening, tokens | Unit tests | |
| Ingest pipeline and formats | Unit tests with local files, integration tests against a local engine node, and two measured runs with 8 worker processes on a laptop: a public CloudTrail data set of 1,939,207 events at 40.3 to 45.0 MB/s, and a synthetic set of 13,836,286 events at 46.9 to 57.3 MB/s. Neither had a failed object or a rejected event | S3 at any volume. Other real data. Days of continuous ingest |
| Source types | Unit tests on sample events for each of about 80 source types | Real exports from most vendors |
| Pull collectors and containment actions | Recorded or stand-in responses of each vendor's API | Any live vendor tenant or account. Treat as beta |
| Object storage clients | The S3 and Azure Blob Storage clients have unit tests with a fake transport that gives stand-in responses. The Google Cloud Storage client reuses the S3 client through Google's S3-compatible interface and HMAC keys | The real services. No live Google Cloud Storage or Azure account has been used, and none of the three services has been contacted |
| Streams (Kafka, Kinesis) | Unit tests with a fake broker and recorded wire messages. The streams to read are listed in the file the `streams_file` setting names | A real broker or stream |
| Query language | Parser, matcher, expressions and pipeline stages: unit tests without a network. The engine compiler and the executor are tested against an in-memory stand-in for the engine, and by tests that run only when a local engine node is reachable | Large data sets, until the benchmarks run |
| Access control, single sign-on, SCIM | Unit tests, and tests through the server code. One check on a running server with public attack logs and a restricted role, described in [Data scope](../admin/data-scope.md) | A real identity provider. An independent review |
| Detections, sinks, cases, entities, reports, playbooks, API, MCP server | Unit tests, and tests that call the server code with an in-memory engine and a fake transport for outbound requests. The AWS rules were run over the public Stratus Red Team detonation logs: 36 of 36 techniques raised a detection, with the 221 rules of the `aws` pack (`bench/results/recall-stratus.md` in the repository) | Delivery to a real chat, ticket or paging service. Any vendor API a playbook action calls. Latency. False-alert rates on production data |
| Deployment templates (Docker Compose, Terraform, CloudFormation, Helm, systemd) | Written, and checked by tests that read the files | Applying any of them. Nothing has been deployed |
| Security | Nothing independent | A review of the API and ingest paths is scheduled |

The status log in `docs/PLAN.md` in the repository is the record that is kept current.

The examples in these pages are checked for syntax by a test that parses every query
and every rule. That proves an example is valid. It does not prove that it returns what
the text says on your data.

## Performance targets

Each of these is a target from the build plan, to be produced by scripts under `bench/`
on one machine with up to about 100 GB of raw logs. No benchmark number is published
unless the correctness gate, B0, passes on the same run. Outside that gate there
are first measurements from two runs on one laptop: ingest speed, ingest CPU, index
size, and how soon events are searchable. A few timings come from a running server.
The others have not been measured.

| ID | Measures | Target |
|---|---|---|
| B0 | Correctness: every benchmark query is also answered by a brute-force scan | Counts match on 100% of queries |
| B1 | Ingest speed and compute cost | 150 GB an hour, and under $3 per TB when projected to AWS prices |
| B2 | Index size, as a share of raw uncompressed bytes | Under 25% |
| B3 | Freshness: file lands to first search hit | 95th percentile under 15 seconds |
| B4 | Search latency, six query classes, cold and warm | Warm 95th percentile under 300 ms for lookups, under 1.5 s for aggregations |
| B5 | Baselines on the same machine | 50 times faster on lookups than DuckDB or ripgrep |
| B6 | Detection: event lands to alert delivered, recall, false alerts | 95th percentile under 10 seconds. Recall over 90% on covered techniques |
| B7 | Agent investigations: 20 questions with known answers through the MCP server | Over 85% correct |
| B8 | Cost model for 250 GB, 1 TB and 10 TB a day on AWS | Supports the list prices |
| B9 | Scale on AWS | Lookups under 2 s at 10 TB |

The first run, on the public flaws.cloud CloudTrail data set (1,939,207 events,
2.39 GB of raw JSON), on an Apple M4 Pro laptop with a single-node Quickwit 0.9.3:

| Measure | `full` | `lean` | `compact` | Target |
|---|---|---|---|---|
| Index size, share of raw JSON, after merges | 57.6% | 35.6% | 27.8% | B2: under 25%. Not met |
| Ingest speed, 8 worker processes | 42.2 MB/s | 40.3 MB/s | 45.0 MB/s | B1: 150 GB an hour. 145 to 162 GB an hour |
| Ingest CPU seconds per GB | 151.8 | 118.3 | 111.8 | None |

The record is `bench/results/measured.json` in the repository. Two more figures come
from development runs on the same data and are not in a result file: a backfill
through the server, which uses one worker, ran at 12.8 MB/s, and a group-by over all
events took 8 to 36 ms.

A later run on the same data set measured the fourth profile, `slim`: an index of 24.1%
of the raw JSON and 116.3 CPU seconds per GB. That is under the B2 target, for an index
that keeps value columns for the normalized `ecs.*` fields only. The result file
records no ingest speed for `slim`, and `slim` was not part of the second run below.

A third run, on 25 December 2026, measured the built-in
[chunk engine](../operations/chunk-engine.md) on the same data set and the same
laptop: an index of 9.5% of the raw JSON, 190.4 CPU seconds per GB and 13.7 MB/s with
8 worker processes. That is under the B2 target, with every query form answered from
the index. Three more public data sets came to 4.5% (Kubernetes audit logs), 10.9%
(Zeek DNS logs) and 3.4% (Zeek HTTP logs). The record is
`bench/results/chunk-engine.json`. The built-in engine has only run on one machine (its
[ingest nodes and search nodes](../operations/several-machines.md) for more machines
ran as processes on the same laptop),
takes about 1.6 times the ingest CPU of `lean` on Quickwit, and is slower to
search: a word search across all 1,939,207 events took 0.9 s with 8 worker processes,
where Quickwit `lean` took 62 ms on the same laptop. Its index can be in a bucket,
which was only ever a stand-in on the same laptop: no cloud bucket was contacted. Its
page has the other timings.

The second run was larger: a synthetic set of 20 GB, 13,836,286 events, of which 70%
are CloudTrail, 20% Okta and 10% GitHub events. It ran on the same laptop, on Quickwit
0.9.3, with 8 ingest worker processes, while the laptop was under load from other work:

| Measure | `full` | `lean` | `compact` | Target |
|---|---|---|---|---|
| Ingest speed, 8 worker processes | 52.1 MB/s | 57.3 MB/s | 46.9 MB/s | B1: 150 GB an hour. 169 to 206 GB an hour |
| CPU seconds per GB: ingest workers plus engine | 44.1 + 97.0 | 46.2 + 67.5 | 50.0 + 79.3 | None |
| Index size, share of raw, CloudTrail events | 60.2% | 37.9% | 27.3% | B2: under 25%. Not met |
| Index size, share of raw, GitHub events | 60.3% | 42.3% | 35.0% | B2: under 25%. Not met |

No object failed, and no record was rejected or bad. The events were searchable 7 to
11 seconds after the ingest finished, with the engine commit timeout at 10 seconds.
That is not the B3 measurement, which counts from the moment a file lands: a new file
was searchable 10.8 seconds after it was written at the median, 12.6 seconds at the 95th
percentile. On the `lean` indexes, 30 of 30 benchmark queries returned the count that a
brute-force scan of every raw file returns. One query at a time, the median was 60 ms
for a lookup of one field value, 9 ms for a rare token, 14 ms for a count by a field,
13 ms for a histogram over time, 20 ms for an entity timeline and 91 ms for a substring
of one field; the same searches with ripgrep over the gzip files took 6 to 14 seconds.
One substring query took 1.9 seconds, and its count 13 seconds, because the words of its
pattern occur in 178,396 events that then had to be checked row by row. The summary is
`bench/results/report-20gb.md` in the repository and the raw results are in
`bench/results/20gb/`.

On a running server over public data, on the same laptop:

| What ran | Took |
|---|---|
| One search in the entity search box | 0.24 seconds |
| `stats dc(), values(), count() by address` over 2,048,442 HTTP events | 0.13 seconds |
| A check of past data with the 66 rules of the `network` pack over those events | 11 seconds |
| A check of past data with the 221 rules of the `aws` pack over the logs of the 36 Stratus Red Team techniques | 1.3 seconds. 36 of 36 matched |

The plan named B2 as the expected weak spot, and both measurements agree. The engine's
index is larger than a purpose-built log format, and the catch-all field adds to it.
New indexes use the `lean` profile unless you choose another. See the index profiles in
[Why queries are fast](fast-queries.md). Nothing was measured on cloud hardware, and B9
cannot run until the project has an AWS account.

## Search

| Limit | Detail |
|---|---|
| Matching is by token | `:` and bare terms match whole tokens. `userAgent:aws-cl` does not match `aws-cli`. Use a trailing wildcard |
| Leading wildcards are slow | `f:*suffix` walks the term dictionary of every split in range |
| Long tokens | A token of 255 bytes or more cannot be found inside a named field. A bare-term search for its first part works, because ingest also writes long tokens to `_all` in 200-byte pieces |
| Long values | A value of 255 bytes or more is in no value column. `f=*` still finds the event. A prefix or a comparison on that field is checked row by row when the time range holds such a value |
| Timestamps in source fields | A string in full RFC 3339 form is stored as a date. A token search inside that field is checked row by row, and a group key shows the time in UTC |
| CIDR | Only IPv4 `/8`, `/16` and `/24` narrow the engine query. Other prefix lengths and IPv6 fetch every event that has the field, and check each one. A quoted value such as `ip="10.0.0.0/8"` is the literal text, not a network |
| Phrases and arrays | A phrase does not match across two entries of an array |
| Case | `=` is case-sensitive on the whole value. `:` ignores case but matches tokens. There is no case-insensitive whole-value match |
| Array fields | Two terms on the same array field are tested independently. They can match different entries |
| Estimates | `dc` and percentiles are engine estimates when pushed down. In the engine probe, a percentile over a two-value set was wrong |
| Grouped results | Approximate when the engine truncates. Very high-cardinality `by` fields are slow and can be cut short |
| Index profile | On the `lean` profile, the default for a new index, and on `compact`, the engine cannot answer `f:v` or wildcards inside a field value on its own, unless the field has at most 1,000 distinct values among the candidates. Otherwise the gateway checks rows, so counts and group-bys over such filters read rows up to the scan cap |
| The `slim` index profile | Keeps a value column for the normalized `ecs.*` fields only. A filter on any other field is checked row by row, and `stats`, `timechart` and `top` by such a field read events, up to the scan cap. The exception for fields with few distinct values does not apply, because the engine cannot list the values of such a field. A deletion of selected events by a filter on such a field is refused. See [Index profiles](../ingestion/index-profiles.md) |
| Suffix and infix globs | `f=*value*` is narrowed in the engine on every profile, and only the candidates are looked at. Whole tokens and token starts of the glob (three characters or more) are always sent to the engine. A run behind a leading `*` is sent only when the glob has nothing else, or when more than 2,000 events are candidates without it. With at most 1,000 distinct values among the candidates the engine answers alone. With more, the gateway checks the candidates row by row, and the row check always has the final word. A glob without such a run (`f=*ab*`, `f=a*b`), or one that could match a number or a boolean, is checked against every event that has the field, with the same exception for fields with few distinct values |
| Scan cap | A query that cannot be pushed down reads at most `max_scan` events, 200,000 by default, and sets `partial` |
| Result size | `limit` defaults to 100 and cannot exceed 10,000. The engine returns at most 10,000 hits per page |
| Time buckets | `timechart` spans are fixed lengths in seconds, minutes, hours, days or weeks. No calendar months |
| `values(f)` | Keeps up to 100 distinct values |
| Expressions and arrays | In `where` and `eval`, a multi-valued column yields its first value, except in the `mv` functions |
| Subqueries | At most 16 per query, nested 3 deep, 100,000 rows per subquery table, 10,000 values per set. Exceeding a limit is an error, never a silent cut |
| Joins | Against lookup tables and subquery results only. No SQL |
| Time range | Passed next to the query. `_time` comparisons in the query text take full RFC 3339 times only; a relative time such as `-1h` is an error there, except as the range of a subquery |
| Live tail | `trailgrep tail` and `POST /v1/query/tail` follow the events that match a filter. It is polling, not a stream: an event shows up once the search engine has made it searchable, measured 6 to 9 seconds after ingest with the commit timeout at 5 seconds. The tail looks back 30 seconds at that timeout and 40 seconds at the default of 10; an event that becomes searchable later than that is not shown, and the answer counts it in `skipped` when it can. The filter takes no pipeline stages |
| Dashboard panels | A panel keeps its answer for 30 seconds. A viewer with the same data scope who opens the dashboard within that time gets the stored answer, so a figure on a dashboard can be up to 30 seconds old |
| Engine correctness | An upstream Quickwit issue about dropped matches in some boolean queries is open. It did not reproduce in this project's checks. Benchmark B0 re-checks every run |

Why these shapes are slow is explained in [Why queries are fast](fast-queries.md).

## Ingest

| Limit | Detail |
|---|---|
| Object stores | Local folders are the tested path. A storage account can be of type `s3`, `gcs`, `azure` or `local`. Google Cloud Storage takes an HMAC key only, and Azure a SAS token or the account key. Both find new files by listing: they read no notifications. What the clients were tested against is in the table at the top of this page |
| OpenTelemetry | OTLP is taken as logs over HTTP only. There is no gRPC endpoint and no endpoint for traces or metrics |
| GeoIP | No GeoIP database is shipped. Download one and add it as a lookup table before a `geoip` step can add a country, and before a dashboard panel on a geo field shows anything. See [GeoIP](../transform/geoip.md) |
| Delivery | At least once. After a worker is killed, the first events of the object it was reading can be indexed twice. The copies share an `_id` |
| Speed | The parse and transform loops are Python. Moving the hot loops to a compiled language is planned, after profiling |
| Freshness | Bounded below by how often prefixes are listed, or by how quickly a bucket notification arrives, plus the engine commit timeout of 10 seconds |
| Events without a time | Take the time of the previous event in the object, or the object's last-modified time |
| Transforms | Declarative steps and Python functions. The Vector Remap Language is not supported |
| Optional packages | Reading zstd-compressed objects and Parquet files needs extra Python packages |
| Reserved names | A source field that starts with an underscore is renamed with a `src` prefix |
| Lookup tables | CSV, up to 200 MB |
| Changing an event | Not possible. An index is append-only. Re-ingest into a new index to change how events are parsed |
| Deleting selected events | `POST /v1/indexes/{name}/deletions` removes the events of one index that match a filter. They leave every search at once. The search engine removes them from its storage up to 48 hours later, and until then a copy of that storage still holds them. A legal hold blocks a deletion. See [Data lifecycle](../admin/data-lifecycle.md) |

## Detections

| Limit | Detail |
|---|---|
| Streaming shapes | Only a filter, an optional `where`, and one `stats` with `count`, `sum`, `min`, `max`, `dc` or `values`. Anything else runs on a schedule |
| Window and schedule | `every` cannot exceed `window`. `window` cannot exceed 30 days |
| Late events | Counted by streaming rules for one hour after their minute. Later than that, they are indexed but not counted |
| History | A streaming rule sees events from the moment it is loaded. Use a backtest for history |
| Samples | Up to five sample events per bucket |
| Restarts | The per-minute counts of a streaming rule are stored in `detect.db` and read back at the start. They are used only when they were written at most 30 minutes before the start; after a longer stop the rule starts empty. A crash can lose the matches counted after the last write, which happens every 15 seconds. In every case the rule goes on from now and cannot make up the evaluations it missed. Scheduled and correlation rules evaluate the windows they missed, up to a limit |
| Stored rule state | The stored counts hold up to five sample events for each rule, group value and minute, so `detect.db` and its backups contain event data and take disk space. Measured once with synthetic events: 32.8 MB for 500 rules after one hour in which every event matched two rules on average |
| Scheduled rules | See an event only after it is searchable. Their distinct counts and percentiles can be estimates |
| Delivery | Retried three times with backoff, and each attempt is recorded. An alert that still fails is not delivered to that sink |
| Sigma | Converted to Trailgrep rules by a converter in the standard library, with no extra package. Not every Sigma rule converts, and the converter says which parts it could not translate |
| Rules run as the system | A rule is not limited by its author's data scope. Limit who holds `rules:promote` |
| Response | A playbook runs by hand or when an alert matches its trigger. Low-risk steps, such as a notification or a case, then run without a person. A high-risk step, such as suspending a user or deactivating an access key, waits until someone other than the requester approves it. No vendor action has been run against a real tenant |

Details are in [The detection engine](detection-engine.md).

## Administration and operations

| Limit | Detail |
|---|---|
| Sign-in | Single sign-on is OIDC only. SAML is not offered. The second step of a password sign-in is an authenticator app. Security keys and passkeys (WebAuthn) are not offered |
| Tenancy | One organization per deployment. No workspaces for several tenants. Use one deployment per tenant, or roles scoped to indexes |
| Masked fields | A role that masks a field cannot use that field in a query at all. The query is rejected. A query from such a role that names a normalized `ecs.*` field is answered in memory, within the scan cap. A mask is a path glob: it does not cover the same value under another path, in an enrichment field or in free text. See [Data scope](../admin/data-scope.md) |
| Cases and masks | A case is hidden from a reader who does not see every linked alert in full. A mask on a field that every event of a source carries hides every case with an alert from that source |
| Inline secrets | Encrypted with a cipher built from the standard library that has not been reviewed. Use secret references |
| Metadata | SQLite files in the data directory: `trailgrep.db`, `connections.db`, `reports.db` and `detect.db`. Back them up yourself. `detect.db` holds sample events of streaming rules, so treat a backup of it as event data. See [Upgrade and backup](../getting-started/upgrade-and-backup.md) |
| High availability | Not across machines. Several server processes can share one data directory: one holds a lease and runs the background work, and another takes it over when the lease is not renewed for `lease_timeout` seconds (the `role` setting). The data directory is still one set of SQLite files on one disk and the engine is one node. It is fail-over on one host: a standby, not a way to spread load and not protection against losing the machine. The takeover has unit tests and was never rehearsed on a deployment. See [Running more than one process](../operations/running-more-than-one.md) |
| Sharing one engine | Several deployments can share one engine only when each has its own `TRAILGREP_ENGINE_INDEX_PREFIX`. One prefix must not be the beginning of another, such as `acme-` and `acme-prod-`: a deployment lists, searches and deletes every engine index whose name starts with its prefix, so the first would reach the indexes of the second. See [Running more than one process](../operations/running-more-than-one.md) |
| TLS | The server can serve HTTPS from a certificate and key file (`tls_cert`, `tls_key`): TLS 1.2 and 1.3, no client certificates, no automatic renewal. For anything else, terminate TLS in a reverse proxy |
| Engine access | A Quickwit node has no authentication. Keep it on a private address |
| Engine platform | Development is on macOS on Apple silicon, which the Quickwit project does not list as an officially supported platform |
| Engine upkeep | The built-in engine is part of Trailgrep. Quickwit is maintained by another organization. Both sit behind one contract, and `trailgrep engine move` copies the indexes from one to the other. See [Boundaries and plug points](boundaries.md) |
| Endpoint and network | No endpoint agent, no packet capture, no network sensors. Trailgrep reads what other products export |

## Not built yet

These are either later work in the plan, or outside this version by decision.

- A hosted service.
- A deployment on AWS that has actually been applied and run.
- Object storage clients, collectors and containment actions verified against live
  accounts. All were tested against recorded or stand-in responses.
- A published benchmark report.
- An independent security review.
- SAML single sign-on, and security keys or passkeys (WebAuthn) as a second step.
- Workspaces for several tenants in one deployment.
- The Vector Remap Language for transforms.
- A button in the web app that moves a deployment to another search engine. It is a
  command and two settings.
- Plug points for sign-in methods, stream readers, intake protocols, the metadata store
  and the model vendor of the AI analyst.
- Compiled hot loops for ingest.

## Reporting a limit that is not listed

If Trailgrep returns a wrong result without setting `partial` or `approximate`, that is a
correctness bug, and the most serious kind this project can have. Report the query, the
time range and a minimal set of events that shows it.
