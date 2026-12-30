# Spec: REST API, MCP server and storage

Status: v1, 24 Dec 2026. Depends on the other specs. The router is the source of truth
for which endpoints exist: `docs/site/api/reference/` is generated from it by
`python3 -m trailgrep.api.docgen` (with `PYTHONPATH=src`), one page per route module, and a
test fails when the pages and the router differ. This spec gives the conventions and one
line per resource. Where it and the generated reference differ, the reference is right
and this file is to be corrected.

## 1. Conventions

- Base path `/v1`. JSON in and out. Times are RFC 3339 UTC or relative (`-15m`, `-24h`,
  `-7d`, `-2w`, `-1y`, `now`). The `start` of a query may be `all` (no lower bound).
- Auth: `Authorization: Bearer <api key>`, or the session cookie of the web app with the
  CSRF token in `X-CSRF-Token` on every write. Keys look like `tgk_<32 hex>`; only a
  SHA-256 hash is stored. An API key carries roles of its own, never more than its
  owner's.
- Errors: `{"error": {"code": "invalid_query", "message": "...", "position": 17}}` with a
  matching HTTP status. `code` is stable; `message` is a sentence for a person; other keys
  (`field`, `index`, `position`) say where.
- Every request that reads data is limited by the caller's roles (`product.md`,
  section 7) and recorded in the audit and usage indexes.
- **Strict bodies.** The bodies that decide who may do what refuse a key they do not
  know: a role, a user, an API key and a SCIM token answer 400 (`unknown_field`, or
  `invalid_role` for a role) and save nothing. A misspelt `restriction_filter` therefore
  cannot store a role that limits less than its author meant.
- **Idempotency.** A `POST` sent with an `Idempotency-Key` header creates one thing: a
  repeat with the same key returns the first response for 24 hours; the same key with
  another method, path or body is a 409.
- **Rate limits.** A token bucket per caller: 1,200 requests a minute for a credential,
  120 without one, 6,000 for the push receivers, by default. A refused request is a 429
  with `Retry-After`.
- **Request ids and source.** Every response carries `X-Request-Id`: the caller's own
  when it sends one of up to 64 letters, digits, `.`, `_` and `-`, else one the server
  makes. Every audit event carries that id and a `source`: `api`, `app`, `cli`, `mcp` or
  `system` (`trailgrep.server.context`).
- Lists page with `limit` and a `next` cursor and carry `total`.

## 2. Endpoints

One row per resource. `{id}` routes exist for read, replace or change, and delete unless
the row says otherwise. Permissions are in the generated reference.

### Query

| Method and path | Purpose |
|---|---|
| `POST /v1/query` | Run a query and wait. Body: `query`, `start` (a time or `all`), `end`, `index` (or `indexes`: the indexes to search, in place of `_index=` in the query), `limit` (default 100, max 10,000), `max_scan`. Returns the result object from `query-language.md`, section 5, including `meta.more`, `meta.engine_queries` and `meta.indexes` |
| `POST /v1/query/jobs`, `GET /v1/query/jobs`, `GET /v1/query/jobs/{id}`, `DELETE /v1/query/jobs/{id}` | Background queries: start, list, read status and result, cancel. A job runs as, and is readable only by, the principal that created it |
| `POST /v1/query/validate` | Parse only. Returns the error position, or the plan (`exact`, `pushdown`, notes) |
| `POST /v1/query/suggest` | Autocomplete: field names, values, stage names or functions for a cursor offset |
| `POST /v1/query/histogram` | Event counts over time for a filter |
| `POST /v1/query/export` | Stream a result as CSV or JSON lines |
| `GET /v1/query/context` | Events around one event that share chosen field values |
| `GET /v1/query/history` | The caller's recent queries |
| `POST /v1/query/translate` | Convert SPL, Sigma or the competitor's query syntax to ours, with notes on what changed |

### Indexes and fields

| Method and path | Purpose |
|---|---|
| `GET /v1/indexes`, `POST /v1/indexes`, `GET /v1/indexes/{name}`, `DELETE /v1/indexes/{name}` | Manage indexes; `GET` includes size, event count, time span, retention and `profile`. `POST` takes `profile` (`full`, `lean`, `compact`, `slim`; `lean` when absent) |
| `PATCH /v1/indexes/{name}` | Change `retention_days` or `description`. The name and the profile are fixed for life |
| `GET /v1/indexes/{name}/fields` | Field names with fill rate and top values, from a sample |

### Collect and connections

| Method and path | Purpose |
|---|---|
| `GET /v1/sources` | Catalogue of source types with setup steps and the connection kind |
| `GET /v1/connections`, `POST /v1/connections`, `/v1/connections/{id}` | Connections (`product.md`, section 5.4) |
| `POST /v1/connections/test`, `/discover`, `/preview`, `/estimate` | The checks of the setup flow, before anything is saved |
| `GET /v1/connections/{id}/health`, `POST /v1/connections/{id}/pause`, `/resume`, `/rotate` | Health (statuses `healthy`, `delayed`, `quiet`, `failing`, `paused`, `waiting`), pausing, rotating a push token |
| `/v1/storage-accounts`, `/v1/storage-accounts/{id}`, `POST /v1/storage-accounts/link`, `POST /v1/storage-accounts/{id}/test` | Buckets or folders Trailgrep may read |
| `/v1/index-rules`, `/v1/index-rules/{id}`, `POST /v1/index-rules/preview` | "Index files under this prefix as this source type into this index", with format, compression, transform steps |
| `/v1/collect-rules`, `/v1/collect-rules/{id}` | Pull collectors and push receivers |
| `POST /v1/backfills`, `POST /v1/backfills/estimate`, `GET /v1/backfills`, `GET /v1/backfills/{id}`, `DELETE /v1/backfills/{id}` | Estimate, then scan and ingest files that predate a rule; cancellable. One worker. A file the index rule already ingested is skipped |
| `POST /v1/collect/http/{receiver_id}` | Push receiver. Body is one JSON object, a JSON array or NDJSON |
| `POST /services/collector/event`, `POST /services/collector/raw`, `GET /services/collector/health` | Splunk HEC-compatible receiver (`Authorization: Splunk <token>`) |

### Detections

| Method and path | Purpose |
|---|---|
| `/v1/rules`, `/v1/rules/{id}` | Rules, as JSON or YAML (`Content-Type: application/yaml`) |
| `POST /v1/rules/validate`, `POST /v1/rules/test` | Check a rule or run its inline tests |
| `POST /v1/rules/{id}/backtest` | Run a rule over a history range; returns what it would have raised |
| `POST /v1/rules/{id}/promote`, `POST /v1/rules/{id}/revert`, `GET /v1/rules/{id}/versions`, `GET /v1/rules/{id}/versions/{n}` | Move a rule from `staging` to `active` (`rules:promote`); versions and going back to one |
| `/v1/rules/{id}/exceptions`, `/v1/rules/{id}/overrides`, `/v1/rules/{id}/maintenance-windows` | Exceptions, a severity or dedup override that survives a pack upgrade, and muting between two times |
| `POST /v1/rules/sync` | Upload a zip or tarball of a rules repository; all-or-nothing |
| `POST /v1/rules/import-sigma` | Convert Sigma rules |
| `GET /v1/rules/coverage`, `GET /v1/rules/noise`, `GET /v1/rules/health` | Techniques covered by tactic; alerts per rule; rules that fail, lag or never fire |
| `GET /v1/rule-packs`, `GET /v1/rule-packs/{id}`, `POST /v1/rule-packs/{id}/install` | Rule packs shipped with the product; install or upgrade with `status` and `force` |
| `POST /v1/rule-packs/{id}/status` | Give every rule of a pack one status: on, back to staging, or paused. Turning a pack on, and pausing a pack that has an active rule, needs `rules:promote` |
| `/v1/rule-packs/{id}/maintenance-windows` | Mute every rule of a pack between two times |
| `GET /v1/alerts`, `GET /v1/alerts/{id}`, `PATCH /v1/alerts/{id}`, `PATCH /v1/alerts` | List, read, acknowledge, close, assign, annotate; the last is the bulk change |
| `/v1/sinks`, `/v1/sinks/{id}`, `POST /v1/sinks/{id}/test` | Alert destinations |
| `GET /v1/sink-types` | Every destination type with the fields of its form (name, type, required, secret, default, help) |
| `POST /v1/sinks/preview` | What a destination would send for an alert, without sending it |

An alert read by a caller whose role masks fields carries `redacted`, a list of what was
withheld (`sample_events`, `title`, `fields`, `group`, `runbook_url`), and
`redacted_note`, one sentence that says why. An alert outside the caller's data scope is
a 404 like an id that does not exist, is left out of lists and `total`, and is listed
under `failed` by the bulk change.

### Triage

| Method and path | Purpose |
|---|---|
| `/v1/cases`, `/v1/cases/{id}`, `POST /v1/cases/{id}/merge` | Cases |
| `/v1/cases/{id}/alerts`, `/notes`, `/tasks`, `/pins` | Linked alerts, notes, tasks and pinned events or queries of a case |
| `GET /v1/cases/{id}/suggestions`, `GET /v1/cases/{id}/timeline`, `GET /v1/cases/{id}/export` | Alerts that may belong to the case; one ordered timeline; the case as a document |
| `GET /v1/entities`, `GET /v1/entities/resolve`, `GET /v1/entities/{kind}/{value}`, `GET /v1/entities/{kind}/{value}/timeline` | Entity search, summary and timeline |
| `PATCH /v1/entities/{kind}/{value}`, `/v1/entities/{kind}/{value}/notes` | Labels and notes on an entity |

### Reports, compliance and response

| Method and path | Purpose |
|---|---|
| `/v1/reports`, `/v1/reports/{id}`, `POST /v1/reports/preview` | Scheduled reports. A scheduled run is made as the report's **owner**; preview runs as the caller |
| `POST /v1/reports/{id}/run` | Run now, as the caller |
| `POST /v1/reports/{id}/take-ownership` | Run the schedule as the caller from now on. Only the owner may change a report, so another editor takes ownership first |
| `GET /v1/reports/{id}/runs`, `GET /v1/reports/{id}/runs/{run_id}`, `GET /v1/reports/{id}/runs/{run_id}/download` | Kept runs and their output |
| `GET /v1/compliance/packs`, `GET /v1/compliance/packs/{id}` | Compliance packs: controls and their evidence items |
| `GET /v1/compliance/packs/{id}/evidence`, `POST /v1/compliance/packs/{id}/evidence` | Build the evidence for a period, as the caller. Counts of alerts and cases include only what the caller may see |
| `POST /v1/compliance/packs/{id}/install` | Create a scheduled report from the pack |
| `/v1/playbooks`, `/v1/playbooks/{id}`, `GET /v1/playbooks/actions`, `/v1/playbooks/settings` | Response playbooks, the action catalogue, and the off switch |
| `POST /v1/playbooks/{id}/run`, `POST /v1/playbooks/{id}/dry-run` | Start a run, or show what it would do |
| `GET /v1/playbooks/{id}/runs`, `GET /v1/playbook-runs`, `GET /v1/playbook-runs/{id}` | Runs |
| `POST /v1/playbook-runs/{id}/approve`, `/reject`, `/cancel` | A high-risk step waits for approval by someone other than the requester |

Each report run carries `readable`. A run records a fingerprint of the data scope it was
made with (`scope`). A caller whose scope is not limited, or whose fingerprint is the
same, may read it. Otherwise `readable` is `false`, `download` is `null`,
`not_readable_reason` says whose access the run was made with, and the download route is
a 403 `run_not_readable`.

### Library and admin

| Method and path | Purpose |
|---|---|
| `/v1/lookup-tables`, `/v1/lookup-tables/{name}`, `/v1/lookup-tables/{name}/rows`, `POST /v1/lookup-tables/{name}/rollback`, `/refresh` | Lookup tables as CSV, JSON lines or a JSON array (max 200 MB) |
| `/v1/saved-queries`, `/v1/saved-queries/{id}`, `POST /v1/saved-queries/{id}/take-ownership` | Saved queries. Shared like dashboards: `visibility`, `shared_with_roles`, `editors` (product.md, section 7.5) |
| `/v1/dashboards`, `/v1/dashboards/{id}`, `POST /v1/dashboards/{id}/run`, `/clone`, `/take-ownership`, `GET /v1/dashboards/{id}/export`, `POST /v1/dashboards/import`, `/preview` | Dashboards: a grid of panels, each a query plus a chart type. Each has an owner, a `visibility` (`workspace`, `roles` or `private`), `shared_with_roles` and `editors`; one a caller may not see answers 404 (product.md, section 7.5) |
| `GET /v1/dashboards/builtin`, `GET /v1/dashboards/builtin/{name}`, `POST /v1/dashboards/builtin/{name}/install` | Dashboards shipped with the product |
| `GET /v1/api-keys`, `POST /v1/api-keys`, `DELETE /v1/api-keys/{id}` | The key is shown once on creation |
| `/v1/roles`, `/v1/roles/{id}`, `/v1/users`, `/v1/users/{id}` | Roles and users (strict bodies, section 1) |
| `/v1/settings`, `/v1/settings/{name}` | Workspace settings, among them `pricing` |
| `/v1/sso-connections`, `/v1/sso-connections/{id}`, `GET /v1/scim-tokens`, `POST /v1/scim-tokens`, `DELETE /v1/scim-tokens/{id}` | OIDC single sign-on and SCIM tokens |
| `GET /v1/sessions`, `DELETE /v1/sessions/{id}` | The caller's browser sessions |
| `GET /v1/audit` | Convenience read of the `_audit` index |
| `GET /v1/usage`, `GET /v1/usage/summary` | Bytes and events collected, ingested and scanned, by day, index, source type or connection |
| `GET /v1/usage/estimate` | What the ingested bytes cost (below) |
| `GET /v1/usage/quote` | What a steady ingest would cost, before any data exists (below) |
| `GET /v1/status`, `GET /v1/health`, `GET /v1/health/sources`, `/rules`, `/sinks`, `/engine`, `/storage`, `/ingest`, `/history` | Health of the engine, sources, rules and sinks |
| `GET /v1/home`, `GET /v1/me`, `GET /v1/permissions`, `GET /v1/openapi.json` | Home in one response; the caller; the permission catalogue; this API as OpenAPI 3 |
| `GET /v1/demo`, `POST /v1/demo/seed`, `DELETE /v1/demo` | The demo data set |
| `/v1/agent/triage/{alert_id}`, `/v1/agent/ask`, `/v1/agent/runs`, `/v1/agent/status` | The AI analyst |
| `GET /healthz` | Liveness, no auth |
| `GET /readyz` | Readiness, no auth: 200 `{"status": "ready"}` when the database opens and the engine answers its health call, each within its bound, two seconds unless the deployment sets another; otherwise 503 with `reason` `database` or `engine` and nothing else. Every role answers it, a `worker` process too |
| `GET /metrics` | Prometheus text. Needs the metrics token as a bearer token, or `settings:read` |

**Sign-in.** `GET /v1/auth/status` (reports `setup_required` while nobody can sign in),
`POST /v1/auth/setup` (creates the first administrator, only while setup is required; it
asks for the admin API key when the server was started with one, and is otherwise taken
only from the machine the server runs on), `POST /v1/auth/login`, `POST /v1/auth/logout`,
`GET /v1/auth/oidc/start`, `GET /v1/auth/oidc/callback`: password and single sign-on
sessions for the web app (cookie, `HttpOnly`, CSRF token header on writes). Two-step
sign-in with an authenticator app is under `/v1/auth/mfa`. `/scim/v2/...` is SCIM 2.0
Users and Groups with its own bearer token.

**Usage estimate.** `GET /v1/usage/estimate?start=&end=` returns `currency`,
`bytes_per_gb`, `lines`, `bytes_ingested`, `gb_ingested`, `free_bytes`,
`free_bytes_used`, `base_per_month`, `base_months`, `base_amount`, `usage_amount`,
`total`, `complete`, `unpriced`, `rounding`, `start`, `end`, `priced`, `basis`,
`free_gb_per_month` and, when the list price was used or amounts are off, `note`. A line
has `index`, `profile`, `retention_days`, `retention_tier`, `bytes_ingested`, `gb`,
`free_bytes`, `billable_bytes`, `rate_per_gb`, `amount` and, when it has no amount,
`reason`. `usage_amount` is the sum of the line amounts, `base_amount` is
`base_per_month` times `base_months`, the number of calendar months the range touches,
and `total` is the two added. A month counts its base fee whole, also a month that is
not over and a month with no ingest. `basis` is `hosted_price` (the list price of
`pricing.md`, used when no table is saved), `price_table` (the `pricing` setting) or
`unpriced` (the setting is `{"off": true}`). The list price has no free allowance; when a
saved table has one, the allowance of a month is taken from the indexes with the highest
rate first. A range that spans months is estimated month by month.

**Usage quote.** `GET /v1/usage/quote?gb_per_day=&profile=&retention_days=&hosted_index=`
(`usage:read`) prices a steady ingest: one index, a year of 365 days in 12 equal months,
with the function that prices real usage. `gb_per_day` is required; `profile` defaults to
`lean`, `retention_days` to 30 and `hosted_index` to `false`. The list price is the same
for every profile, so `profile` changes the answer only under a saved price table. Any
other parameter is refused by name (400 `invalid_request`, `field`). It returns
`gb_per_day`, `profile`, `retention_days`, `retention_tier`, `hosted_index`, `currency`,
`basis`, `priced`, `rate_per_gb`, `base_per_month`, `free_gb_per_month`, `month`
(`bytes_ingested`, `gb`, `free_bytes`, `billable_bytes`, `billable_gb`, `usage_amount`,
`base_amount`, `amount`), `year` (`gb`, `usage_amount`, `base_amount`, `amount`),
`effective_rate_per_gb`, `assumptions` and `rounding`; `reason` when the table has no
rate for the profile, and `note` when amounts are off. In `month` and `year`, `amount` is
`usage_amount` plus `base_amount`, the year is 12 times the month, and
`effective_rate_per_gb` is the year's amount, base fee included, divided by the year's
GB. The parameters and an example are in `pricing.md`, section 4.

**Usage.** In `GET /v1/usage`, `rates` has one entry for each rate in use:
`{profile, retention_days, retention_tier, rate_per_gb}`, ordered by profile, then
retention, so the same usage always gives the same list.

Built-in indexes are addressed in queries as `_index=_audit`, `_index=_usage` and
`_index=_detections`; reading each needs `audit:read`, `usage:read` and `alerts:read`.
`_detections` is not searchable by a caller whose data scope is limited.

## 3. MCP server

Transports: streamable HTTP at `/mcp` on the API server, and stdio via `trailgrep mcp`.
Auth: the same API keys, with `agents:use`. Every tool call runs as the key, inside its
data scope. Every tool result is compact JSON with a hard size limit so an agent's
context is not flooded.

| Tool | Purpose |
|---|---|
| `get_context` | Call first. Returns indexes, source types, time span of data, and a one-page query language summary |
| `get_docs(section)` | `syntax`, `stages`, `examples`, `mistakes`, `fields:<source type>` |
| `list_indexes(start, end)` | Readable indexes with event count, time span and source types |
| `top_fields(index, start, end)` | Field names with fill rate and example values |
| `run_query(query, start, end, max_rows)` | Runs a query. Returns a summary (row count, columns, top values per column, first rows) and a `result_id`, not the full rows |
| `fetch_results(result_id, fields, offset, limit, filter_regex)` | Pages selected fields from a cached result |
| `count_by(filter, field, start, end, top)` | Shortcut for the most common question |
| `explain_query(query, start, end)` | Whether a query parses, what it searches and returns, and an estimate, without rows |
| `get_event(id, index)`, `surrounding_events(id, index, before, after)` | One event in full; the events around it |
| `translate_query(query, from)` | A query in another product's syntax, or a Sigma rule, converted to ours |
| `search_entities(q, kind)`, `entity_timeline(entity, start, end, limit)` | Find an entity; everything one IP, user, access key or host did across all sources, one compact line per event |
| `first_last_seen(value, field, start, end)` | First and last time a value appears, and how often |
| `list_alerts(status, severity, start, end)`, `get_alert(id)` | Read alerts with their sample events, as the key may see them |
| `list_cases(status)`, `get_case(id)`, `add_case_note(case_id, text)` | Read cases; append a note. The only write besides `propose_rule` |
| `list_rules(tag, status)`, `get_rule(id)` | Read rules |
| `backtest_rule(rule_id or yaml, start, end)` | What a rule would have raised over past data |
| `propose_rule(yaml)` | Validates, runs tests, and saves the rule in `staging`. It can never create an active rule |

## 4. Access control

Defined in `product.md`, section 7, which replaces what stood here: permissions are
named `resource:action`, a role carries a data scope of index patterns, a restriction
filter and masked fields, and the rules for searches and for records made from events
are stated there once. The user documentation is `docs/site/admin/data-scope.md`.

## 5. Storage

- **Metadata**: SQLite files in `<data_dir>`.
  - `trailgrep.db`, through `trailgrep.store`: users, roles, API keys, sessions, rules, alerts,
    cases, sinks, deliveries, lookup tables, saved queries, dashboards, playbooks,
    settings, the audit backlog and the usage counters.
  - `connections.db`, through `trailgrep.connections`: the record of ingested files (object
    key, etag, status; this is what makes ingest idempotent), the cursors of the API
    collectors and the progress of backfills. A file is read only as the object its
    listing described (`objstore.open_listed`): by its etag in a bucket, by its size
    and modification time in a local folder. One that was replaced or written to
    since is left out, nothing is recorded for it, and the next listing takes it as
    what it is then. A large file that a backfill reads in pieces
    (`connections/pieces.py`) is held to the listing piece by piece: each piece is
    opened with the etag of the listing (`open_from(key, offset, etag)` of the
    built-in stores), and a piece of a file that was replaced is not read. A store
    that cannot hold a read to the listing, a plugin's, is read as it is and looked
    up again after the read.
  - `detect.db`, through `trailgrep.detect.state`: the last evaluation time of each rule,
    rule versions, overrides, maintenance windows, the records of bulk backtests, what
    `new_value` rules have seen, and the per-minute buckets of the stream rules with the
    ids of the events counted in them (tables `rollup_*`; see `detections.md`,
    section 2). The buckets hold sample events, which are event data.
  - `reports.db`: the log of report runs.

  A backup takes `trailgrep.db` and `connections.db` from the same moment. The record of
  ingested files is per index rule and does not know the state of the index: a backfill
  on an existing index rule after the index was lost reads 0 objects. Rebuilding an index
  means deleting the index rule, creating it again and backfilling the new one
  (`docs/site/operations/backup-and-restore.md`).
- **Objects**: `trailgrep.objstore`, with a local folder, S3, Google Cloud Storage (through
  its S3-compatible interface) and Azure Blob Storage. A store has `list`, `open`,
  `put`, `exists` and `delete`. The built-in stores also take the etag of a listing in
  `open(key, etag)` and have `open_from(key, offset, etag)`, a stream from a byte
  offset to the end of the object: with an etag both give the object the listing
  described, or raise `ObjectChanged`. Collect buffers are written as
  `<prefix>/<source>/<yyyy>/<mm>/<dd>/<hh>/<uuid>.ndjson.gz`.
- **Engine**: a provider behind one contract, chosen by the `engine` setting. The default
  is the built-in chunk engine (`docs/spec/chunk-engine.md`): segment files in the folder
  `chunks` of the data directory, or in a bucket. Quickwit is the second provider: local
  runs use its file-backed metastore and local splits; on AWS, S3 for splits, and a
  file-backed metastore in the bucket for one node. It is kept for now as the reference
  the benchmarks compare the built-in engine with, and as a stand-in for a deployment
  that wants a separate search service. The files in `deploy/` run Quickwit and name it
  with `TRAILGREP_ENGINE=quickwit`.
- **System indexes**: `trailgrep-audit` (who did what), `trailgrep-usage` (bytes collected,
  indexed, scanned, by actor and source: `api`, `app`, `cli`, `mcp`, `system`), `trailgrep-detections`.

## 6. Configuration

Environment variables, all prefixed `TRAILGREP_`: `DATA_DIR`, `ENGINE` (`chunk`, the
default, or `quickwit`), `ENGINE_URL` (default
`http://127.0.0.1:7280` for Quickwit; for the built-in engine a folder or a bucket, by
default `chunks` in the data directory), `LISTEN` (default `127.0.0.1:8280`), `SECRET_KEY` (encrypts
stored secrets), `ADMIN_API_KEY` (bootstraps the first key), `OBJSTORE_URL` (`file:///...`
or `s3://bucket/prefix`).

These are the settings a deployment must decide. The server has more: a config file,
certificate and key files for HTTPS, rate limits, a metrics token, scan limits and
detection catch-up. They are defined with their defaults in `trailgrep.server.config` and
documented in `docs/site/operations/configuration.md`, which a test holds to the code.
