# Trailgrep: build plan and benchmarks

Written 24 Dec 2026. The status log at the end is kept current.

Trailgrep is an open-source data lake for security events: search and detections on top
of logs that already sit in object storage. It serves people and AI agents in about a
second and runs detections as data arrives. The search engine is a provider behind one
contract: the built-in chunk engine (`docs/spec/chunk-engine.md`, 25 Dec 2026) is the
default since 26 Dec 2026 and Quickwit 0.9.3 (Apache-2.0) is the second, kept for now as
the engine the benchmarks compare with and as a stand-in. The OpenSearch provider was
removed on 26 Dec 2026.

The reference competitor is Scanner (scanner.dev). The full inventory of what it does is
in `research/scanner-product-inventory.md`; prices and published claims are in
`research/scanner-pricing-architecture.md`.

## 1. What "done" means after three days

A working local build of every product area below, tested on public and synthetic data,
with a benchmark report. It will not be production-hardened.

| In scope for the three days | Out of scope for the three days |
|---|---|
| Ingest, search, query language, detections, alerts, API, MCP server, web app, marketing site, docs, pricing page, Docker Compose, Terraform files | Running on AWS (needs an AWS account and a budget) |
| Benchmarks up to about 100 GB of raw logs on one Mac | A head-to-head against Scanner itself (no access; only its published numbers) |
| Collectors for vendor APIs, tested against recorded fixtures | Collectors tested against live Okta, GitHub or CrowdStrike tenants |
| Original name, logo and site design | A copy of Scanner's logo, theme or page text |

## 2. Architecture

```
 sources                 Trailgrep ingest (ours)          search engine              Trailgrep gateway (ours)
┌─────────────┐   ┌──────────────────────────────────┐   ┌──────────────┐   ┌─────────────────────────────┐
│ S3 / folder │──▶│ decode ▶ parse ▶ transform ▶     │──▶│ index, in a  │◀──│ query language ▶ compiler   │
│ API pollers │   │ normalise ▶ timestamp ▶ flatten  │   │ folder or in │   │ result verifier, cache,     │
│ HTTP push   │   │            │                     │   │ the user's   │   │ per-key limits, RBAC filter │
└─────────────┘   │            ▼                     │   │ bucket       │   └──────────┬──────────────────┘
                  │ streaming rule matcher ▶ rollups │   └──────────────┘              │
                  └────────────┬─────────────────────┘        REST API · MCP server · web app · CLI
                               ▼
                     alerts ▶ Slack, PagerDuty, webhook, Jira, Teams, email
```

The search engine in the middle is the built-in chunk engine unless another one is
named: Quickwit takes its place with `TRAILGREP_ENGINE`, and keeps the index itself.

Decisions that follow from the research:

1. **Detections run inside ingest.** Scanner evaluates each rule's filter at index time and
   stores partial aggregates in a rollup tree. Trailgrep does the same in its ingest workers,
   so an alert does not wait for the index commit. Rules too complex to stream fall back to
   scheduled queries.
2. **Quickwit is a candidate generator; Trailgrep owns the semantics.** Quickwit has no
   all-fields search, drops tokens of 255 bytes or more, has no CIDR, and 0.9.3 has an open bug
   (#7006) that silently drops matches on `(A OR B) AND (x OR y OR z)`. The compiler marks
   each query as exact or approximate. Approximate queries are re-checked row by row with
   the same matcher the detection engine uses.
3. **One catch-all text field** (`_all`) per event makes bare-token search work ("paste an
   IP, find it anywhere"). It costs index size, which benchmark B2 measures.
4. **The query language adds what Scanner's docs lack:** `sort`, `timechart`, `top`,
   `dedup`, and joins against lookup tables and earlier results.
5. **Sigma is native.** Rules are imported through a pySigma backend that emits Trailgrep
   queries. Scanner has no Sigma runtime.
6. **Python for the control and ingest path, plain JavaScript modules for the web app,
   Rust for the core of the built-in engine.** Since 26 December 2026 the chunk reader
   is a Rust library (`native/`) that Python loads, and since 27 December 2026 the
   chunk writer is too, with the keys of the word index for ASCII values; the product
   still runs without it, on the Python reader and writer. The preparation of an event
   and the check of a match are Python.

## 3. Parity map

Status key: **match** = same capability, **beat** = something Scanner's docs do not offer,
**later** = after day 3.

| Area | Scanner | Trailgrep target |
|---|---|---|
| Deployment | Managed, or BYOC run by Scanner with admin access | **beat**: self-hosted and open source; hosted later |
| Index in place | S3 only; GCS and Azure copied into S3 | match on S3 and local folders; GCS and Azure **later** |
| Formats | JSON, CSV, Parquet, plaintext, CloudTrail | match |
| Freshness | 2 to 5 minutes | **beat**: target under 15 seconds |
| Transformations | VRL, ECS normalisation, lookup and GeoIP enrichment | match with declarative steps and Python hooks; VRL **later** |
| Sources | About 45 pages; half need customer-run pipelines | match the top 15 by day 3 (section 6) |
| Query language | Token search, `:` and `=`, wildcards, CIDR, `stats`, `eval`, `where` | match, and **beat** with `sort`, `timechart`, `top`, `dedup`, joins |
| Detections | YAML rules, 1-minute checks, inline tests, GitHub sync, staging | match, and **beat** with detection in seconds, native Sigma and a correlation rule type |
| Rule packs | 400+ rules, Apache-2.0 | own pack plus Sigma; optional importer for Scanner-format YAML |
| Alert sinks | Slack, PagerDuty, webhook, Torq | match, and **beat** with Jira, Teams and email |
| API | Async and blocking query, rules, sinks, lookup tables | match, and add sources, index rules and backfills |
| MCP server | Five read-only tools | match, and **beat** with entity timeline, first and last seen, and staged rule writes |
| Web app | Search, context pivot, detections, collect, library | match, and **beat** with dashboards |
| Admin | RBAC with row filters, SSO, SCIM, audit and usage indexes | match RBAC, audit and usage; SSO and SCIM **later** |
| Query metering | Monthly cap on GB scanned, overage fees | **beat**: no query meter |

## 4. Price

Scanner publishes $50,000 to $95,000 a year for 250 to 500 GB a day, which is about
$0.52 to $0.55 per GB ingested, plus a monthly cap on query volume.

Proposed Trailgrep list price. It is defined in `docs/spec/pricing.md`, checked against the
measured cost (`bench/costmodel.py`), and provisional until a run on cloud hardware confirms
the cost:

| Plan | Price | 250 GB/day for a year |
|---|---|---|
| Self-hosted, open source | Free | $0 plus your own compute |
| Startup, hosted, index in your bucket | $20 a month for a workspace plus $0.10 per GB ingested, the same for every index profile; no free allowance; no query meter | $9,365 (Scanner: $50,000) |
| Startup, index kept by us | the same plus $0.005 per GB for each month of retention | kept a year: $14,840 |
| Enterprise | Talk to us: volume pricing, a dedicated deployment, single sign-on and support terms | by agreement |

Measured variable cost on the built-in engine with the index in the customer's bucket is
$0.029 to $0.102 per GB on four public data sets, so $0.10 leaves a gross margin of 71% on
CloudTrail, 67% on Kubernetes audit logs, 56% on Zeek HTTP and a loss of 2% on Zeek DNS. A
small dedicated deployment costs $98.11 a month before any GB, which the $20 base fee does
not cover, so the Startup plan works only on shared infrastructure. The bill is computed by
one function with fixed rules for the base fee and for rounding, so the same usage always
gives the same amount.

## 5. Benchmarks

Every figure is produced by `bench/` scripts and written to `bench/reports/`. No number
goes on the site unless the correctness gate passes on the same run.

| ID | Measures | Method | Target | Scanner's published figure |
|---|---|---|---|---|
| B0 | Correctness (gate) | Every benchmark query is also answered by a brute-force scan of the same events; counts must match | 100% | not published |
| B1 | Ingest speed and compute cost | GB an hour and CPU-seconds per GB on this Mac, projected to AWS prices | 150 GB an hour; under $3 per TB | 6.8 GiB/s on 1,200 workers |
| B2 | Index size | Index bytes divided by raw uncompressed bytes | under 25% (met by the chunk engine at 9.5% and by the Quickwit `slim` profile at 24.1%) | 10 to 15% |
| B3 | Freshness | File lands to first search hit, p50 and p95 | p95 under 15 s | 2 to 5 min |
| B4 | Search latency | 30 queries in six classes, at 10 GB and 100 GB, cold and warm, at 1, 10, 50 and 100 in parallel | warm p95 under 300 ms for lookups and under 1.5 s for aggregations | 1 to 10 s typical |
| B5 | Baselines on the same Mac | DuckDB on Parquet (stand-in for Athena), DuckDB on gzipped JSON, ripgrep on gzip | 50 times faster on lookups | "up to 700x faster than Athena" |
| B6 | Detection | Event lands to alert delivered; recall on injected, labelled attacks; false alerts on the benign baseline | p95 under 10 s; recall over 90% on covered techniques | 1-minute checks after indexing |
| B7 | Agent investigations | 20 questions with known answers, asked through the MCP server; accuracy, tool calls, bytes returned, wall time | over 85% correct | not published |
| B8 | Cost model | B1, B2 and B4 turned into dollars per GB for 250 GB, 1 TB and 10 TB a day on AWS | supports the prices in section 4 | $0.38 to $0.61 per GB |
| B9 | Scale on AWS (days 4 to 7) | 1 TB and 10 TB on S3 against Athena | lookups under 2 s at 10 TB | 250 TB lookup in 17 to 23 s |

Expected weak spot: B2. Quickwit's index is larger than Scanner's and the catch-all field
adds to it. The report will state the measured number either way.

Query classes for B4: lookup by IP, user or access key; rare token anywhere; substring;
count by field; time histogram; entity timeline across sources.

### Test data

No company data. Public sets seed the attacks; a seeded generator supplies volume.

- flaws.cloud CloudTrail: 1.9 million events, 252 MB. No licence, so it is fetched at run
  time and never committed.
- Splunk attack_data and Stratus Red Team detonation logs: labelled attacks, Apache-2.0.
- Panther panther-analysis test events: match and no-match cases for rules, Apache-2.0.
- Synthetic CloudTrail, Okta and GitHub events with varied entities, with the labelled
  attack sequences injected at known times. Plain duplication is avoided because it
  flatters compression.

## 6. Three-day schedule

Work runs in waves of parallel agents. Each agent owns one directory and writes unit tests
that need no network. Integration tests against the live Quickwit node are run centrally.

**Day 1: data plane.** Exit gate: one command ingests 10 GB, B0 passes, an MCP client
answers a question.
- Specs: event model, query language, rule format, API.
- Core library, Quickwit client, index template.
- Query language: parser, compiler, pipeline stages, row matcher, differential tests.
- Ingest: object store, formats, transforms, timestamp extraction, workers, backfill.
- Sources: CloudTrail, Okta, GitHub, VPC flow, Kubernetes audit, generic JSON and CSV.
- Data generator and dataset fetchers. Benchmark harness for B0 to B4.
- API and MCP server, first version.

**Day 2: detections and product surface.** Exit gate: an injected attack produces an alert
in the web app and in a webhook, and the 100 GB run of B1 to B5 completes.
- Streaming rule matcher, rollups, scheduler, dedup, alert templates, rule tests.
- Sigma backend, own rule pack with MITRE tags, importer for Scanner-format rules.
- Sinks: Slack, PagerDuty, webhook, Jira, Teams, email.
- Collectors: Okta, GitHub, Google Workspace, Duo, 1Password, Slack, Atlassian,
  CrowdStrike, SentinelOne, plus HTTP push and a Splunk HEC-compatible receiver.
- RBAC with row filters, API keys, audit and usage indexes, lookup tables.
- Web app: search, context pivot, detections, alerts, collect, library, dashboards.

**Day 3: proof and packaging.** Exit gate: a clean clone runs with Docker Compose and the
benchmark report is reproducible.
- B6, B7, B8 and the written report.
- Marketing site, pricing page, docs.
- Docker Compose, Dockerfiles, Terraform for AWS (written, not applied).
- Security review of the API and ingest paths, licence audit, README.

**Days 4 to 7:** AWS run for B9, publishing the repository, deploying the site,
first design-partner conversations.

## 7. Risks

| Risk | Handling |
|---|---|
| Quickwit returns wrong results on some boolean queries (#7006) | B0 gate; rewrite affected shapes; verify rows in the gateway |
| Index larger than Scanner's | Measure in B2; tune stored fields and compression; say so in the report |
| Quickwit is maintained by Datadog staff with low priority for outside requests | Keep the engine behind one client module so it can be replaced |
| Collectors untested against live vendors | Label them beta until a design partner runs them |
| Comparative claims about a competitor | Publish only our measured numbers beside their published ones, with sources |

## 8. Still needed

1. An AWS account and a budget, for the run on separate machines and real buckets
   (benchmark B9). Nothing here has run against a real cloud object store yet.
2. Optional: a model API key and a budget for benchmark B7.

## 9. Status log

- 24 Dec: Quickwit 0.9.3 verified locally. Engine behaviour probed
  (`bench/spikes/engine_semantics.py`). Specs written (`docs/spec/`). Core library and
  engine client written; 24 unit tests and 1 live integration test pass. First wave of
  agents started: query language, ingest pipeline, sources and collectors, benchmark data.
- 24 Dec: Name chosen: Trailgrep. Language decision: Python on the standard library plus
  PyYAML only, with Quickwit as the engine, so nothing needs installing.
- 24 Dec: First wave results. Sources and collectors: 26 source types, 9 API collectors,
  805 tests. Ingest and object storage: 313 tests, both live-engine tests pass; measured
  36 MB/s per core through parse and transform before the `_all` fix below. The first
  query-language agent produced nothing in 40 minutes and was stopped; the work was split
  into parser, in-memory semantics and engine side, with the syntax tree written first
  (`src/trailgrep/query/ast.py`).
- 24 Dec: `_all` builder rewritten (3.4 times faster, repeated values stored once).
  Query language extended for parity and beyond: field globs, sets, `let` bindings,
  subqueries with their own time range, `join` (left, inner, anti), `rex`, more
  aggregates and functions (spec section 7). CLI and documentation specs added.
- 24 Dec: Second wave started, one agent per documentation section: administration,
  alert sinks, transform and enrich, storage and streams, more file sources, more SaaS
  collectors, getting started and deployment, overview and use cases, website.
- 24 Dec: Measured on public data (flaws.cloud CloudTrail, 1,939,207 events, 2.39 GB raw):
  ingest 40–44 MB/s end to end with 8 workers on a laptop, no failed or rejected events.
  Index size against raw: 58.6% (`full`), 35.8% (`lean`), 27.8% (`compact`); index
  profiles added to the engine and the event-model spec (section 7).
- 24 Dec: Product spec written (`docs/spec/product.md`): navigation, Home, the four-step
  connection flow, role-based access with data scope and masked fields, the price
  formula, and a checklist of what a SIEM must do mapped to packages. Server contract
  written and tested (`docs/spec/server.md`, `src/trailgrep/api/`). Rule-file checker
  written (`src/trailgrep/rulepacks/check.py`).
- 24 Dec: Query language: parser, formatter, row matcher, expressions and stages done
  (2,027 tests). Engine compiler and executor in progress. Ingest batches small objects.
  Benchmark generator, 10 attack scenarios and a 30-query suite done.
- 24 Dec: Third wave started: API server core, query endpoints, detection engine,
  translators (Sigma, SPL, competitor syntax), three rule packs, built-in indexes and
  lookup tables, connections, cases, entities, health, dashboards, MCP server and AI
  analyst.
- 24 Dec: Fourth and fifth waves: web app, CLI, SDK, alert destinations, playbooks,
  reports, compliance packs, demo workspace, deployment assets, documentation for every
  section, marketing site with a price calculator checked against the server's formula.
- 24 Dec: First full walk through the product as a new user found that a fresh install
  could not be signed in to from the browser (there was no first user). Fixed with a
  first-run setup page and `trailgrep users create --admin`; verified in a browser against a
  fresh deployment on the real engine: setup, demo data, Home.
- 24 Dec: Gap audit against what a SIEM must do (57 capabilities). Built from it: syslog
  listeners, OpenTelemetry logs and Elastic bulk endpoints; Google Cloud Storage and Azure
  Blob accounts; first-seen rules; alert response targets and metrics; entity risk score;
  containment actions with undo; NIST 800-53, NIST CSF and CIS Kubernetes packs; service
  accounts; rotation of the secrets key; structured logs; a threat model; live tail;
  retention, legal hold and deletion of matching events; a monthly budget; configuration
  as code; a standby process for fail-over; a store of rejected records per connection.
  Left as known limits: SAML, WebAuthn, tenants inside one deployment, scale-out of the
  API server across hosts, investigation notebooks, on-call schedules.
- 24 Dec: `TRAILGREP_ENGINE_INDEX_PREFIX` added so that several deployments, live tests and
  benchmarks can share one engine without seeing each other. Verified with two
  deployments on one Quickwit node.
- 24 Dec: Measured on the live server after the query and detection work (public data:
  Zeek HTTP capture of 2,048,442 events, Zeek DNS 427,935, flaws.cloud CloudTrail
  1,939,207, Stratus Red Team detonation logs):
  - Entity search box: 0.24 s (was 8 s). Entity list: 0.13 s.
  - `stats dc(path), values(path), count() by source address` over the HTTP capture:
    0.13 s (was 30.7 s). A wildcard filter on a group-by key: 0.2 s (was 21 s).
  - Hunt with 4 web rules over the HTTP capture: 6 s. With the whole network pack
    (66 rules): 11 s; before the screening redesign it did not finish.
  - Hunt with the AWS pack (221 rules) over the 36 Stratus techniques: 1.3 s, 36 of 36
    techniques matched by a rule that fired.
  - Connections list: 0.27 s (was 3.7 s).
- 24 Dec: Found by the live checks and fixed or handed to an owner: an installed rule
  pack did not show that the shipped pack had newer rules (25 of 36 techniques until it
  was reinstalled); live tail lost events when the engine committed later than the commit
  timeout plus two seconds; one index change wrote three audit records without the
  changed values.
- 24 Dec: Benchmarks on 20.04 GB of generated CloudTrail, Okta and GitHub events
  (13,836,286 events, 54,720 files), one laptop, 8 ingest workers, other work running on
  the same machine. Raw results and the report are in `bench/results/20gb/`.
  - Ingest: `lean` 206 GB/h (57.3 MB/s), `full` 187 GB/h, `compact` 169 GB/h. No file
    failed and no event was rejected. Index size against raw: 35.9%, 55.9%, 26.6%.
  - CPU per GB (workers plus engine): 113.7 s, 141.1 s, 129.3 s. Cost floor per GB with
    the index in the customer's bucket: $0.0125, $0.0152, $0.0140, against $0.0129,
    $0.0163, $0.0123 on the first run. List prices are unchanged.
  - Freshness at a 10 s commit timeout: a new file is searchable after 10.8 s (median),
    12.6 s (95th percentile).
  - Correctness: 30 of 30 queries return the count a brute-force scan of every raw file
    returns.
  - Latency, one query at a time, median: `lean` lookup 60 ms, rare token 9 ms, count by
    field 14 ms, time histogram 13 ms, entity timeline 20 ms, substring 91 ms. The same
    text searched with ripgrep over the gzip files (8 at a time) takes 6.2 to 14.4 s.
  - Still slow: a substring whose words are common in other values of the same events
    (`errorMessage=*svc-snowflake-loader*`: 1.9 s for a page, 13 s for a count, 178,396
    candidates for 737 matches). The words are asked for one by one, not as a phrase.
- 24 Dec: The benchmark found that a wildcard filter on one field
  (`eventName=*AccessKey*`) was checked row by row on `lean` and `compact`: 16 s on the
  benchmark set, 34.5 s on the public CloudTrail set, and a count stopped at the scan
  limit with a partial answer. The compiler now narrows such filters in the engine with
  wildcard terms on the catch-all field and keeps the row check: 91 ms on the benchmark
  set; 0.6 s cold and 0.1 s warm on the public set, with an exact count of 1,189 that
  equals a full group-by. The live test compares the engine's candidates with the test
  engine's on all three profiles: none of 86 differ.
- 24 Dec: Browser walk of all 43 routes on the live data and on a fresh deployment. Found
  and fixed: seven places where an empty value was printed as the word "null" (the test
  DOM now refuses that), a backfilled connection shown as "Waiting for the first event",
  a stale test result left on the threat-feed form, one wrong badge tone. The sample rule
  id used in examples was renamed to the id of the shipped rule.

- 24 Dec: The product is renamed to Trailgrep across the tree (19,247 replacements in
  2,654 files; package `src/trailgrep`, environment variables `TRAILGREP_*`, API keys
  `tgk_`). Session, sign-in challenge and SCIM tokens keep their `pls_`, `plm_` and
  `pscim_` prefixes. Fallout fixed: API keys with the new prefix were not hidden in the
  server log (the pattern and its quick pre-check named the old prefix), two backup tests
  and eight documented sink requests depended on the alphabetical place of the old name.
- 24 Dec: Found on a fresh deployment after the rename, and older than it: the connection
  scheduler could read the demo's files before the demo loader did, so the default-size
  demo failed on a running server (or loaded with today's ingest time and no alerts).
  The demo's connections are now paused until the loader has read them. Also fixed: the
  "New report" form asked for the compliance packs with a parameter that route refuses,
  so its pack choice was empty.
- 24 Dec: After the rename: 21,840 unit tests, 643 web and 11 site tests pass; the 45
  integration tests pass against Quickwit 0.9.3; a fresh deployment was set up through the
  API, the demo loaded (200,176 events, 698 rules, 181 alerts in 87 s), the five public
  data sets connected and read (CloudTrail backfill: 1,939,207 events, the same count as
  before the rename), a scoped role checked (index list, row restriction and hidden fields
  hold; 1,939,207 events for the administrator, 1,842,411 for the scoped key), and every
  page walked in a browser with no error.
- 24 Dec: Grouping by the index is answered by the engine: `stats ... by @index` and
  `timechart ... by @index` run one aggregation per index and merge them (up to 64
  indexes; above that the rows are read as before, with a note). On 4.7 million events in
  nine indexes `* | stats count() by @index` went from 8 to 10 s with a partial answer to
  30 ms with an exact one, equal to the per-index counts; a scoped key gets the same
  answer over its own rows only. Not done: a caller whose roles restrict the query's
  indexes in different ways still gets the row path.
- 24 Dec: Smaller things found by using the app on the public data: a time axis over more
  than 300 days now shows month and year (16 years of events read as descending dates);
  the Backfills list says how many files the live reader had already taken instead of
  "100%, 0 files"; the checkout runs every command without an install
  (`PYTHONPATH=src python3 -m trailgrep ...`, said in the README and the quick start).
- 24 Dec: The installer was run with the real macOS arm64 engine archive (checksum
  verified against the pinned one, engine unpacked, launcher written). Its download step
  and the other three platforms were not run. The quick start was followed from an empty
  folder: `doctor`, `demo`, `serve`.
- 24 Dec: Found by walking the setup wizard in a browser on a new deployment: the demo
  loaded, but the wizard said it had failed. The stage that runs the rules held the
  store's write lock for 27 to 31 s; a status request waited ten seconds to note when the
  session was last seen and then answered 500. Three changes. The scheduled rules are
  evaluated before the store is taken (26 of those seconds wrote nothing), so the lock
  is held for about five seconds. Notes of when a session, an API key or a SCIM token
  was last seen are skipped while another writer has the store, never waited for. A
  writer that still cannot get the store after ten seconds is told so with 503 `busy`
  and `Retry-After` instead of an unexplained 500. The wizard keeps asking through a
  missed answer, and says "two weeks", which is what the demo holds. Walked again on a
  new deployment: 200,103 events, 698 rules, 188 alerts, "The workspace is ready", no
  failed and no slow request in the server log.
- 24 Dec: Made the parts replaceable, on the owner's instruction that moving to another
  search engine should be an option and that integrations should come from open-source
  collectors. (1) The engine is a provider behind a written contract (`engine/contract.py`,
  `registry.py`, `quickwit.py`, `opensearch.py`); `engine` and `engine_url` choose it.
  (2) An OpenSearch provider: events are stored whole under `e`, and each value goes to
  a typed, flat column (`str.user|username`), because OpenSearch allows one type per
  field and expands dots into objects. Run on OpenSearch 2.19.1: 1,038 generated filters
  per profile with no wrong answer, and the live suite at 44 passed, none failed (two
  tests that record Quickwit's own raw answers are skipped there). The first live run
  found one real fault, a field that is text in one event and an object in another;
  flat column names fixed it. (3) `trailgrep engine move`: six real indexes, 133,086
  events, Quickwit to OpenSearch, verified per day; 30 queries then gave the same
  answers on both. The first attempt, before the fix, was correctly reported as NOT
  VERIFIED with the rejected counts. (4) Collector recipes for all 81 source types; 51
  recommend a vendor delivery or an open-source collector, 30 pull-only types keep the
  built-in pull. No recipe was run against its tool. (5) A plugin loader and public
  register functions for seven kinds of part, loaded in the server, the workers and the
  command line. (6) Layering tests. Also: retention on OpenSearch is enforced hourly by
  the lifecycle service through an optional contract method, and `trailgrep serve` no
  longer hands the server an engine address the user did not give.
- 25 Dec: Decided by the owner: moving to another search engine stays a command
  (`trailgrep engine move`) and two settings. No button for it will be built in the web
  app.
- 25 Dec: The owner asked whether Trailgrep can answer the same queries from an index of
  10 to 15% of raw, as Scanner publishes, and whether the six fixed windows get it there.
  Answer: yes on size, with a cost in search time; the windows do not shrink the index by
  themselves. (1) A fourth Quickwit profile, `slim` (value columns for the normalized
  fields only): 24.1% on the public CloudTrail set, the floor for Quickwit. (2) A roll-up
  tree for stream rules (`detect/rollup.py`) with nodes of 1, 5, 15, 60, 360 and 1,440
  minutes: a 24-hour window in 0.55 ms from 18 nodes. It is detection state, not index;
  it takes the every-minute queries off the index, which is what lets the index be
  coarse. (3) A third engine provider, `chunk` (`engine/chunk/`, spec
  `docs/spec/chunk-engine.md`): events stored once in compressed column chunks in a local
  folder, a word-to-chunk index, exact answers checked by the query itself. Measured:
  9.3% of raw on CloudTrail (1,939,207 events), 4.3% on Kubernetes audit, 10.9% on Zeek
  DNS, 3.3% on Zeek HTTP; 199.2 CPU seconds per GB and 13.7 MB/s on CloudTrail (Quickwit
  `lean`: 118.3 and 40.3). Searches over all 1.9 million events: 0.7 to 3 s with 8 worker
  processes, 5 to 19 s with one, against 4 to 62 ms on Quickwit `lean`; the fourteen
  counts are equal on both. The record is `bench/results/chunk-engine.json`. Tested
  against the in-memory reference engine (about 2,100 cases, 4,152 compiled filters in
  each chunk format and with workers, 660 clauses from real events: no difference) and by
  the live suite: chunk 44 passed, Quickwit 46, OpenSearch 44. Not done: object storage
  for the chunk engine, more than one machine, columns compressed apart (the fix for the
  per-chunk cost), a price for `slim` and for the chunk engine.
- 25 Dec: The owner asked to position Trailgrep as a data lake for security events and to
  review how sources connect. Tagline and pages changed
  (`docs/site/overview/security-data-lake.md`). Three gaps of the review were closed:
  landed objects can expire (`landed_retention_days`), a source that delivers wrong data
  shows as a warning (`connections/quality.py`), and 29 pulled source types also accept
  files so an open-source collector can deliver them. Checked live on a server that runs
  on the chunk engine: ten demo connections healthy, three public data sets ingested
  from files, and 700 public Kubernetes audit events pushed over HTTP and HEC were
  searchable 6 seconds later. Still open: no collector recipe has been run against its
  tool (none could be installed here), no real cloud bucket has been read, files that
  grow are read twice, Parquet needs `pyarrow`, and there is no OCSF mapping.
- 25 Dec: The chunk engine's index can be in object storage, and its searches are
  faster. (1) `engine/chunk/remote.py`: the same files as objects under `s3://`, `gs://`
  or `az://`, with ranged reads, a local cache with checksums, a grace period for merged
  segments and a lease for merges and deletions. `trailgrep engine move --to chunk
  --to-url s3://...` moves a folder index into a bucket. Tested against in-memory
  stand-ins, with the folder read as a bucket in every chunk suite, and against an S3
  stand-in over HTTP on the loopback address (`bench/harness/s3_standin.py`). No cloud
  bucket was contacted, and `gs://` was never run. (2) Chunk format 2 compresses the
  columns of a chunk apart; aggregations run over distinct documents and their counts;
  the times of rows are read from stored numbers; a bare word or phrase is checked
  against values with a pattern; a pattern on a field no longer reads every row because
  of long values; the later pages of a long walk are read by the workers. Measured on
  the CloudTrail set: index 9.5% of raw (was 9.3%); searches over all 1.9 million
  events 0.1 s to 1.3 s with 8 worker processes (was 0.7 s to 3.0 s) and 0.9 s to
  8.6 s with one (was 4.9 s to 19.3 s); a pattern with a leading wildcard 1.1 s
  (was 45 s); a count under a pattern on a field with long values 110 s (was
  456 s). Behind a stand-in that adds 15 ms and 100 MB/s to every request: 45 to
  110 ms more on a filled cache, 0.1 s to 2.0 s on an empty one. Records:
  `bench/results/chunk-engine.json` and `chunk-engine-bucket.json`. Not done: a real
  bucket, more than one machine for one search, a token index read in parts, ranged
  reads of single streams, a native codec, a pattern on a field with long values
  answered by the engine alone, a price for `slim` and for the chunk engine. Checked on
  the final code: 25,479 unit tests and 672 Node tests passed; the chunk engine's suites
  passed in a folder, with the folder read as a bucket (with and without the grace
  period, and with workers) and with workers forced on; 4,152 compiled filters gave no
  difference in each of four modes; the live suite passed on the chunk engine in a
  folder (44) and in the S3 stand-in (44), on Quickwit (46) and on OpenSearch (44).
- 25 Dec: The chunk engine runs on several machines, and its sizes were measured. The
  owner asked for ingest and search spread over several pods or VMs with every number a
  setting, for a diagram and a settings file, and for experiments on processes per VM,
  events in a chunk and chunks in a segment. (1) `trailgrep node ingest` (writers that
  share a job through leases next to the index) and `trailgrep node search` (readers the
  server spreads a search over), `src/trailgrep/cluster/`, with leases as
  conditional-write objects in `objstore/lease.py`; the merge of an index is guarded by
  the same kind of lease. Diagrams and every setting: `docs/architecture/cluster.html`
  and `cluster-settings.json`; user page `docs/site/operations/several-machines.md`.
  (2) Measured as processes on one laptop against the S3 stand-in, on 23.9 GB of
  CloudTrail (ten copies, 19.4 million events): ingest 45.2 MB a second with one node
  of 8 processes, 45.6 with four nodes of 2, 52.1 with four nodes of 3, and 43.2 with a
  node killed after 150 s and replaced, each time with every event in the index once
  and an index of 9.2% of raw; searches over all events 0.4 s to 9.1 s with twelve
  processes on four nodes, up to 29% slower through nodes than with the same number of
  processes of the server; a reader killed in the middle of a search cost 1.3 s and
  changed no answer. The first kill drill found that a dead writer kept the merge lease
  for ten minutes (904 segments); fixed and repeated. A node whose pool had worked did
  not stop on a signal to its process group; fixed. (3) Sizes
  (`bench/harness/sizing.py`, `bench/results/chunk-engine-sizing.json`): searches get
  faster up to the processors of the machine and no further, so "twice the cores plus
  one" processes gain nothing (29 against 14 on 14 processors: within 4%; ingest as
  fast with 10 as with 29); 8,000 events in a chunk is the best all round (1,000:
  index 10.0% instead of 9.2% and 241 requests instead of 41 for a selective search
  on an empty cache; 16,000: one event in 37 ms instead of 24 ms); the number of
  segments decides the requests on an empty cache and nothing on a filled one (one
  event in the 24 GB index: 108 requests and 0.98 s with 64 chunks in a segment, 26
  requests and 0.75 s with 256, behind a bucket with latency). `TRAILGREP_CHUNK_ROWS`
  and `TRAILGREP_CHUNK_SEGMENT_CHUNKS` are settings now. Waiting for the owner: the
  default of `--workers` (the processors), the default of chunks in a segment (256), a
  word index that is read in parts (a search for one event on an empty cache fetches
  330 MB of word index from the 24 GB index), and a run in containers or on VMs, which
  needs a public base image or machines. Not done: nothing ran on separate machines or
  in containers, no real bucket, one data set.
  Checked on the final code: 25,671 unit tests and 672 Node tests passed; the chunk
  engine's suites passed in a folder, with the folder read as a bucket (with and
  without the grace period, and with workers) and with workers forced on; 4,152
  compiled filters gave no difference in each of four modes; the live suite passed on
  the chunk engine in a folder (44) and in the S3 stand-in (44), on Quickwit (46) and
  on OpenSearch (44); `trailgrep query` set up through the environment alone counted
  all 19,392,070 events through two search nodes. The full run found that the node
  command read the engine's settings while the command line was built, so a wrong
  index prefix gave a traceback instead of one line; fixed.
- 25 Dec: The owner asked to build the word index that is read in parts and to see
  whether it improves things. It is built and it does. The word index of a segment is
  cut into slices by the first bits of a word's hash, each slice an index of its own
  of about 50 KB with its own checksum, and the list of slices comes with the footer
  (`docs/spec/chunk-engine.md`, sections 4.2 and 4.7; `TRAILGREP_CHUNK_SLICE_KEYS`).
  A search fetches the slice a word is in. A search for several words that all have to
  be there asks every segment for the longest word and the segments that hold it for
  the others; fetching the slices of every word at once sent 30 requests for an
  identifier of five words where this sends 18. Measured on copies of the same
  indexes, written again by a forced merge (chunks copied as they are), with the same
  harness (`word_index_in_slices` in `bench/results/chunk-engine-sizing.json`). One
  event by its id in the 24 GB index, empty cache: 17.1 MB fetched instead of
  329.7 MB, 144 ms instead of 686 ms, 415 ms instead of 1,016 ms behind the stand-in
  with latency; with 256 chunks in a segment 4.0 MB, 137 ms and 219 ms. The requests
  are the same, 4 and 2 for each segment. Searches that read many chunks fetch 300 to
  313 MB less and were 0.55 to 0.75 s faster behind the latency. Filled cache: the same
  within what a measurement varies. Ingest: 37.0 MB a second against 36.7, and the
  index 0.03% smaller. The bucket benchmark was run again
  (`bench/results/chunk-engine-bucket.json`): one event 204 ms instead of 353 ms.
  What is left on an empty cache is the end of every segment, 256 KiB and one request
  each: 13.6 of the 17.1 MB. Not done: a segment from before keeps a whole word index
  until a merge writes it again, and no command does that; one object with the
  footers of all segments is the next step and is not built; one data set, a stand-in
  for a bucket, one laptop.
  Found on the way: the three local demo servers had used up the machine's open files,
  because the store kept the SQLite connection of every request thread for ever
  (`store/store.py`); it closes the connections of threads that have ended now, with
  tests. In the hour after they were started again each server held 37 to 40 handles
  on its database at three looks, where they had held 25,000 to 74,000.
  Checked on the final code: 25,752 unit tests and 672 Node tests passed; the chunk
  engine's suites passed in the five configurations of before, and with every word
  index cut into slices of 64 entries in a folder, as a bucket, and with workers; with
  the end of a segment also made 700 bytes, 9 tests that count on the 256 KiB failed
  and the rest passed; 4,152 compiled filters gave no difference in each of eight
  modes; the live suite passed on the chunk engine in a folder (44) and in the S3
  stand-in (44), on Quickwit (46) and on OpenSearch (44).
- 26 Dec: The built-in engine is the default, and the owner decided the six choices
  that waited. (1) `chunk` is the default engine and is listed first, Quickwit second,
  OpenSearch third (`src/trailgrep/engine/registry.py`). With no engine named the
  index is the folder `chunks` in the data directory, and the address of a service
  with no engine named is refused. The files under `deploy/` for the server still
  start Quickwit and name it with `TRAILGREP_ENGINE=quickwit`. (2) The six decisions
  (`docs/architecture/cluster.html`, section 6): the default of `--workers` of a node
  is one process for each processor, at most 64 (built); 8,000 events in a chunk stay
  (kept); 256 chunks in a segment by default, where it was 64, and
  `TRAILGREP_CHUNK_MERGE_AT` is new (built); one object with the footers of all
  segments (built and measured); a command that writes old segments again,
  `trailgrep engine compact` (built); a run of the nodes in containers on a public
  Python base image (decided and not run: no image was built and no container was
  started). (3) The footers object, `<index>/footers.<count>-<crc32>.tgf` in a bucket
  index (`docs/spec/chunk-engine.md`, section 4.7): a copy of the footer of each
  segment larger than 256 KiB and of the list of the slices of its word index, written
  by a writer at most once a minute and at once after a deletion, a retention run and
  `engine compact`. It is never what counts: a reader without it reads the ends of the
  segments as before. A search for one event on an empty cache sends 5 requests and
  one for each segment, where it sent 4 and two for each. Measured with the same
  harness on the same indexes (`footers_object` in
  `bench/results/chunk-engine-sizing.json`), one event by its id in the 24 GB index
  on an empty cache: in 52 segments 57 requests instead of 108, 3.9 MB instead of
  17.1 MB, 292 ms instead of 415 ms behind the stand-in with latency; in 11 segments
  16 requests instead of 26, 1.3 MB instead of 4.0 MB, 205 ms instead of 219 ms. The
  object is 0.35 MB for the 52 segments and was written in 0.04 s. With 11 segments
  or fewer the gain in time is within what one run differs from the next; a search
  that reads many chunks gains little (362 requests instead of 413); a filled cache
  gains nothing. The bucket benchmark was run again
  (`bench/results/chunk-engine-bucket.json`): one event 10 requests and 1.3 MB
  instead of 14 and 2.6 MB, 191 ms instead of 204 ms. (4) What was a number in the
  code and is a setting now: `TRAILGREP_CHUNK_TAIL_BYTES`,
  `TRAILGREP_CHUNK_RUN_GAP_BYTES`, `TRAILGREP_CHUNK_RUN_BYTES`,
  `TRAILGREP_CHUNK_FETCH_THREADS` and `TRAILGREP_CHUNK_REQUEST_BYTES`; the object has
  `TRAILGREP_CHUNK_FOOTERS_SECONDS` and `TRAILGREP_CHUNK_FOOTERS_SEGMENTS`. (5) A run
  of the quick start found three faults, which are fixed: the first `GET /v1/status`
  of a server that just started waited 9.5 to 12 s for the health checks and takes
  0.014 s; `trailgrep node ingest` on 6 small files took 6.3 s with 14 worker
  processes against 0.5 s with one, and takes 2.3 s; `trailgrep doctor` left the
  folders behind that its check had made. Not done: the run in containers; deploy
  files that run the server on the built-in engine; separate machines; a real
  bucket; a second data set; segments of more than 256 chunks.
- 26 Dec, night: the core in Rust, the run in containers, and the price. (1) The chunk
  reader of the built-in engine is a Rust library (`native/trailgrep-core`, 19
  functions behind a C interface, loaded with `ctypes` by
  `src/trailgrep/engine/chunk/native.py`). `store.Formats.decode` chooses between it
  and the Python reader by `TRAILGREP_CHUNK_NATIVE` (`auto`, `off`, `require`); the
  product runs without the library. The two readers gave the same answer to 59,504
  questions on all 544 chunks of four real indexes (4,509,871 events), and the engine
  suites pass with each. Measured on the CloudTrail index
  (`bench/results/chunk-engine-native.json`): a search takes 1.2 to 3.8 times less
  time (a rare word 3.7 s and 1.3 s in one process, 876 ms and 374 ms with 8 worker
  processes); four threads with 8 worker processes finish 3.31 searches a second
  where they finished 1.94; 8 threads that only read chunks get through 1,517 chunks
  a second where the Python reader gets through 115. Not ported: the writer of a
  chunk, the preparation of an event, the word index and the check of a match, so
  ingest costs what it cost and the threads of one process do not add searches a
  second. (2) The image builds the library in a stage of its own. The nodes were
  timed in containers (`bench/results/chunk-engine-containers.json`): 2.39 GB of
  CloudTrail in 162 s on 1 node and 78 s on 4 in the first run; in the second the
  nodes waited for the stand-in bucket, 4 nodes took 120 s, and 32,000 events were
  ingested twice after a node lost two leases; seven of 40 searches on empty caches
  took 8 to 62 s, and none of 20 with the nodes as processes. The first build and the
  first run of `docker-compose.cluster.yml` found five faults, which are fixed (the
  changelog lists them). (3) The proposed price is the Startup plan, $20 a month for
  a workspace plus $0.10 per GB ingested with the index in the customer's bucket, and
  $0.005 per GB for each month of retention when the service keeps the index;
  Enterprise is by agreement (section 4). The owner asked for that shape; the
  numbers are a proposal and wait for the owner's yes. Not done: the
  cause of the waits in containers; the writer in Rust; a thread fan-out of one
  search; deploy files that run the server on the built-in engine; separate
  machines; a real bucket; an image for linux/amd64.
- 26 Dec: OpenSearch dropped, decided by the owner: the built-in engine is the product,
  and Quickwit stays for now as the engine the benchmarks compare with and as a
  stand-in. Removed: the provider (`engine/opensearch.py`, 1,494 lines), its two test
  modules and their helper, its page in the documentation and its three settings
  (`TRAILGREP_ENGINE_USERNAME`, `TRAILGREP_ENGINE_PASSWORD`,
  `TRAILGREP_ENGINE_VERIFY_TLS`). The registry offers `chunk` and `quickwit`;
  `TRAILGREP_ENGINE=opensearch` is refused as a name nobody knows, and a test keeps it
  so. The tests of `engine move` use a provider registered for the test as their
  second service. The entries above that name OpenSearch say what was true on their
  day.
- 26 Dec: the segment commit protocol of the built-in engine is built, after two
  reviews of the engine and of what writes to it. One object, `commit.<number>`, says
  which segments are part of an index (`engine/chunk/commit.py`;
  `docs/spec/chunk-engine.md`, section 4.8). A segment that a merge, a deletion or a
  retention run wrote counts only when the newest record names it. The record is
  written by the holder of the lock or the lease, under the next number, with a write
  that succeeds only when no object has that name: a writer that outlived its lease
  is refused with status 409, and an upload that arrives late is not read. A new
  index gets its first record before its settings. A deletion is one record whatever
  it touches. A segment of new events is named by the ingest call that stored it in a
  folder and after 60 seconds in a bucket (`TRAILGREP_CHUNK_SEAL_SECONDS`). An index
  that lost a segment or its record fails its searches and names
  `trailgrep engine repair --index`, which writes a record of what is stored. A
  record is about 17 bytes a segment, and a reader fetches it side by side with the
  settings: one event on an empty cache is 6 requests and one for each segment, where
  it was 5. From the same reviews: the identity of an index (`uid`), `accepted` and
  `rejected` on an ingest that failed part way, chunk numbers with 63 random bits,
  source objects read only as they were listed, an ingest job bound to its index
  (`--forget`), deletions the engine does not confirm (`deletion_unconfirmed`,
  `stuck`), failed windows of scheduled rules evaluated again, stream rules compared
  with the index once a minute, and `engine move` comparing the events of each day.
  The tests are `tests/engine/test_chunk_faults.py` and the fault suites beside it
  (`tests/ingest`, `tests/cluster`, `tests/detect`); the changelog lists what was
  wrong. Not done: a real bucket, so the conditional write of the record ran against
  the stand-ins only; the request counts and timings in the documents were measured
  before the record and not again; the health page does not show a damaged index;
  `engine repair` does not take back what a lost segment had replaced; the loss of a
  segment of new events in a bucket goes unnoticed for up to 60 seconds.
- 26 Dec: six more faults of the built-in engine, from a third review, are closed
  (`docs/spec/chunk-engine.md`, section 4.8). The settings of an index are written
  only on the settings that were read (`objstore.put_if_match`: `If-Match` on S3 and
  Azure, the generation on Cloud Storage), so a request that arrives late does not
  put an old retention period back. `ingest` writes a receipt after each segment
  (`engine/chunk/receipt.py`, `"commits": 2`): a segment of new events is part of
  the index from its receipt on, a lost one is missed at once, and an upload that
  arrives after its call failed is not read. `ingest` says that it does not know
  (`EngineError.unknown`) when it cannot look at the index after it wrote
  (`TRAILGREP_CHUNK_CHECK_SECONDS`), where it said `ingested`. `engine repair` stops
  when the commit record is gone, unless it is given `--without-record`. The names
  of commit records carry the identity of the index, so a reader that keeps its
  listing does not read an index that was deleted and created again. Not done: a
  real bucket; an index created before this has no receipts and nothing gives it
  any; no copy of the commit record is kept; a receipt that a client sent twice and
  the store writes after its segment was merged away makes the index look damaged
  until `engine repair` is run.
- 26 Dec: four more faults, from a fourth review, are closed
  (`docs/spec/chunk-engine.md`, section 4.8). In a bucket the settings of an index
  are never deleted: `delete_index` writes a mark over them on the settings it read
  (`remote.gone_mark`), so a request that arrives late does not take an index made
  again. A receipt whose request failed is checked against the commit record before
  the call is called failed (`IndexBucket._committed`): a seal on another machine
  may have taken it. An error that does not know carries what it did not know
  (`EngineError.pending`), `ChunkEngine.resolve` finds out later, and the ingest
  runner and the writer of the built-in indexes ask before they send a batch again
  (`TRAILGREP_INGEST_RESOLVE_SECONDS`). A segment with neither a receipt nor a void
  one is kept seven days (`TRAILGREP_CHUNK_UNACKED_SECONDS`) and `engine repair`
  counts it and takes it in or removes it (`--unacknowledged`). Not done: a search
  does not notice a segment whose receipt was lost, and nothing but `engine repair`
  reports one; what was not known is not written down, so a process that stops
  before it has its answer sends the batch again; a real bucket.
- 27 Dec: the chunk writer in Rust, asked for by the owner if it paid. It did: the
  writer was 46% to 59% of an ingest in a profile. The library (`write.rs`, `pack.rs`,
  `deflate.rs` in `native/trailgrep-core`) is handed the rows of a chunk as JSON text
  and writes the chunk the Python writer writes, on up to four threads;
  `store.Formats.encode` chooses between the two (`TRAILGREP_CHUNK_NATIVE_WRITE`,
  `TRAILGREP_CHUNK_WRITE_THREADS`). Both gave the same bytes for 28 chunks of six sets
  and 786 encodings of the test events, on macOS and in a Linux container. One process
  ingests 1.2 to 1.5 times faster with the library on one thread and 1.3 to 1.7 times
  faster on up to four (1.3 to 1.6 and 1.5 to 2.0 in the container), on 21% to 38% less
  CPU time (`bench/results/chunk-writer-native.md`). Not done: the whole CloudTrail set
  and a node with several workers were not ingested again, so the cost model still
  has the CPU of the Python writer; the preparation of an event is Python and is now
  the larger part of an ingest; the rows cross as JSON text.
- 28 Dec: the review of the writer in Rust is closed (eleven findings) and its figures
  were taken again, with the harness that is checked in: an ingest is 1.3 to 1.6 times
  faster with the library on one thread and 1.3 to 1.8 times on up to four (1.3 to 1.6
  and 1.5 to 2.0 in the container), on 23% to 36% less CPU time. The figures of 27 Dec
  above were not taken with that harness. The reply cache of the search nodes and the
  14 reliability changes of the other branch were reviewed and taken in. A harness that
  plays failures against a fleet in containers (`bench/harness/fleet_drills.py`) ran
  ten plays on 24 GB: 325 failures, 30 audits of every event, 34,828 answers. No event
  was lost, doubled or changed and no answer was wrong, partial or stale. Thirteen
  things were found and fixed: a search waited up to 53 s for a node that was gone
  (now 4 to 9), the process that plans searches grew to 3 GB, writers left with an
  error when told to stop, a worker process that ended was not started again, a node
  told to stop while it started did not stop, a lost lease was called a failure, and a
  ranged read that broke failed two searches. The ninth round has no failure
  (`bench/results/failure-drills-24gb.md`). The 24 GB fleet run was made for six
  builds, nine runs (`bench/results/chunk-engine-24gb-branches.md`): the files go in in
  437 to 506 s with the writer in Rust against 569 to 574 with the Python writer,
  questions asked before are answered 232 to 247 times a second against 63 to 78, and a
  count by group takes 593 to 715 ms against 1,712 to 1,851. Not done: all of it is one
  laptop, arm64, with a stand-in for the bucket; a store that answers with errors or
  slowly, a full disk, a moved clock and a lossy network were not played; the seconds
  of the three new search-node settings were chosen, not swept; every request to the
  bucket opened a connection of its own (changed in the next entry); runs of one build
  differ by up to 16% in their ingest time on that laptop, and for all but one of the
  slow runs the cause was not found; the cost model still has the CPU of the Python
  writer.
- 28 Dec: a connection to the bucket is kept after an answer and used for the next
  request to that host (`trailgrep.aws.pool`, for the S3 client and the Azure client):
  up to 16 for a host in a process, each for 4 seconds without a request and 300
  seconds in all, each number a setting, and 0 sends every request as before. From a
  laptop far from its bucket a read of 64 KiB from Amazon S3 took 1.2 to 1.7 seconds
  and takes 0.33; against the stand-in a client with 32 threads lost 217 and 224 reads
  in a minute for want of local ports and loses none. Measuring found that an answer of
  200 bytes took 45 ms over a kept connection on Linux and that the ingest of 24 GB
  was 2 to 6% slower: a request on a kept connection now asks for acknowledgements at
  once (`TCP_QUICKACK`), and a search on empty caches and the ingest of 24 GB take what
  they took. Nineteen replays of a store that is killed, away, frozen, cut off, quick
  to close a quiet connection, answering `503`, cutting answers short or dropping
  requests made 190,701 reads and 74,531 writes over kept connections: no read was
  wrong and no write that was acknowledged was lost. An eleventh play of the drills on
  24 GB, on this code, has no failure: 33 failures, 3,681 answers, three audits
  (`bench/results/bucket-connections.md`, `bench/results/failure-drills-24gb.md`). Not
  done: no signed request and no write went to a cloud store over a kept connection,
  and Google Cloud Storage and Azure were not contacted; nothing was run through a
  proxy, where no connection is kept; the connections in use are not bounded; a store
  that is away for longer than the five attempts of the S3 client last (3.75 to 7.5
  seconds) still fails the calls under way, as before (the attempts are a setting
  since the next entry).
- 28 Dec: how often a request to the bucket is sent again, and how long a process
  waits between, are settings (`trailgrep.aws.retries`, for the S3 client and the Azure
  client): `TRAILGREP_BUCKET_ATTEMPTS` (5), `TRAILGREP_BUCKET_RETRY_SECONDS` (0.5),
  `TRAILGREP_BUCKET_RETRY_MAX_SECONDS` (20), `TRAILGREP_BUCKET_REQUEST_SECONDS` (60)
  and `TRAILGREP_BUCKET_BODY_RESUMES` (3). The defaults are the numbers that were
  fixed. 36 replays of a store that is killed and stays away, goes without a word or
  is frozen made 579,550 reads and 268,344 writes: no read was wrong and no write that
  was acknowledged was lost. Away for 20 seconds, 57 reads and 36 writes gave up with
  five attempts and none with eight. Two things the replays found: the last attempt of
  a call can fall into the next absence of a store that came back for some seconds
  only (2 of 13,013 reads with eight attempts), and a request that the store had taken
  and not answered when it vanished waits the 60 seconds of one attempt before it is
  sent again. The drill harness has a plan `store-away` and takes `--set NAME=VALUE`.
  A round on 24 GB with eight attempts has no failure: the store killed for 20 seconds
  four times, 2,386 answers, three audits, one search of 71 seconds. The same round
  with five attempts: 29 of 2,384 answers were errors, all while the store was killed,
  and the three audits found every event once (`bench/results/bucket-retries.md`). The
  Python 3.9 job of the pull request failed on the test of the acknowledgements at
  once: on its runner (Ubuntu 24.04) every short answer whose head and body come apart
  took 36 ms, on a new connection too. The pool asks once more when the head of an
  answer has arrived, and the test compares a kept connection with new ones on the
  machine it runs on. Not done: no cloud store was away; against Azure Blob Storage
  and Google Cloud Storage the settings are covered by unit tests only; whether the
  second question removes the wait on that runner was not measured there; nothing
  notices a store that vanished sooner than the time of one attempt.
