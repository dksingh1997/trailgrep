---
title: Server configuration
description: Set every server setting of Trailgrep through the environment or a configuration file, and read what the server says when a setting is wrong.
order: 5
---

# Server configuration

The Trailgrep server has fifty-nine settings and three secrets. Each setting has a default
that works on one machine, so a first install needs none of them. This page lists all
of them, where a value can come from, and what the server answers when one is wrong.

Settings that you change while the server runs (the price table, sign-in lockout,
single sign-on) are not here. Those are stored in the database and changed through the
API; see [Administration](../admin/index.md).

## The shortest example

A configuration file for a server behind a TLS proxy:

```yaml
listen: 0.0.0.0:8280
public_url: https://trailgrep.example.com
trust_proxy: true
query_max_scan: 500000
workspace_name: Example Security
```

Point the server at it with `TRAILGREP_CONFIG`, and give the secret in the environment:

```bash
export TRAILGREP_CONFIG=/etc/trailgrep/trailgrep.yaml
export TRAILGREP_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

The configuration loader read this file in a test run. With `TRAILGREP_QUERY_MAX_SCAN`
also set to `300000` in the environment, the value in effect was 300000: the
environment wins over the file.

## Where a value comes from

From the highest priority to the lowest:

1. A flag on the command line, for the settings that have one. See the
   [command line reference](../cli/server.md).
2. The environment variable `TRAILGREP_` followed by the name in upper case.
3. The configuration file named by `TRAILGREP_CONFIG`: YAML, one `name: value` line for
   each setting.
4. The default.

Three settings are read from the environment only and are refused in the file:
`metrics_token`, which is a secret, `engine_index_prefix`, which the ingest worker
processes and the `trailgrep` command read as well, and `query_max_value_chars`, which
every process that runs a query reads for itself.

`trailgrep config show` prints the settings in effect.

## Settings

| Setting | Environment variable | Default | Meaning |
|---|---|---|---|
| `data_dir` | `TRAILGREP_DATA_DIR` | The folder `trailgrep-data` in the working directory | Folder for the databases and local files |
| `engine` | `TRAILGREP_ENGINE` | `chunk` | Which search engine stores and searches the events: `chunk`, the [built-in engine](chunk-engine.md), which needs no service; `quickwit`; or a provider of your own written as `package.module:Class`. See [Search engines](search-engines.md) |
| `engine_url` | `TRAILGREP_ENGINE_URL` | `trailgrep-data/chunks` in the working directory, which is the folder `chunks` in the data directory | Where the search engine is. For `chunk`, the folder it keeps its indexes in, or a bucket such as `s3://bucket/prefix`. For `quickwit`, the URL the service listens at; when unset, `http://127.0.0.1:7280`. The URL of a service with no engine named is refused |
| `engine_index_prefix` | `TRAILGREP_ENGINE_INDEX_PREFIX` | `trailgrep-` | What this deployment puts before its index names in the engine, so that several deployments can share one engine. From the environment only. See "Several deployments on one engine" below |
| `plugins` | `TRAILGREP_PLUGINS` | Not set: no plugin is loaded | Modules of your own to load when the server, an ingest worker or the command line starts, as `package.module` or `package.module:function`, separated by commas. The file may hold a list. See [Plugins](plugins.md) |
| `listen` | `TRAILGREP_LISTEN` | `127.0.0.1:8280` | Address and port the API server binds |
| `public_url` | `TRAILGREP_PUBLIC_URL` | `http://` and the `listen` address, or `https://` when the server speaks TLS itself | The URL people and identity providers reach the server at |
| `objstore_url` | `TRAILGREP_OBJSTORE_URL` | `objects` in `data_dir` | Where collected objects are kept: `file:///folder`, `s3://bucket/prefix`, `gs://bucket/prefix` or `az://container/prefix` |
| `web_dir` | `TRAILGREP_WEB_DIR` | The `web` folder shipped with Trailgrep | Folder that holds the web app |
| `workspace_name` | `TRAILGREP_WORKSPACE_NAME` | `Trailgrep` | Name shown in the top bar of the web app |
| `max_body_bytes` | `TRAILGREP_MAX_BODY_BYTES` | `33554432` (32 MiB) | Largest request body accepted |
| `request_timeout` | `TRAILGREP_REQUEST_TIMEOUT` | `30` | Seconds a connection may stay idle while a request is read or a response is written |
| `gzip_min_bytes` | `TRAILGREP_GZIP_MIN_BYTES` | `1024` | Smallest JSON response that is compressed |
| `search_max_concurrent` | `TRAILGREP_SEARCH_MAX_CONCURRENT` | `8` | Maximum executing queries per API process |
| `search_queue_size` | `TRAILGREP_SEARCH_QUEUE_SIZE` | `32` | Maximum waiting queries, zero rejects immediately |
| `search_queue_timeout_ms` | `TRAILGREP_SEARCH_QUEUE_TIMEOUT_MS` | `1000` | Maximum time waiting for a planner slot |
| `search_max_queue_bytes` | `TRAILGREP_SEARCH_MAX_QUEUE_BYTES` | `67108864` | Combined UTF-8 text bytes of waiting queries |
| `search_timeout_seconds` | `TRAILGREP_SEARCH_TIMEOUT_SECONDS` | `30` | End-to-end query deadline including admission |
| `search_max_aggregation_bytes` | `TRAILGREP_SEARCH_MAX_AGGREGATION_BYTES` | `268435456` | Estimated retained aggregation bytes |
| `search_max_buckets` | `TRAILGREP_SEARCH_MAX_BUCKETS` | `50000` | Maximum new groups per query |
| `search_allow_partial_results` | `TRAILGREP_SEARCH_ALLOW_PARTIAL_RESULTS` | `false` | Allow answers with unresolved receipts |
| `query_max_scan` | `TRAILGREP_QUERY_MAX_SCAN` | `200000` | Events a query may read when it does not say |
| `query_max_scan_limit` | `TRAILGREP_QUERY_MAX_SCAN_LIMIT` | `5000000` | Most events any one query may read |
| `query_max_limit` | `TRAILGREP_QUERY_MAX_LIMIT` | `10000` | Most events one query may return |
| `query_jobs_max_per_owner` | `TRAILGREP_QUERY_JOBS_MAX_PER_OWNER` | `10` | Most background query jobs one caller may have queued or running, from 1 to 100,000. The next one is refused with 429 `too_many_jobs`. See [Saved queries, history, export and jobs](../query/saved-and-jobs.md) |
| `query_jobs_max_active` | `TRAILGREP_QUERY_JOBS_MAX_ACTIVE` | `100` | Most background query jobs queued or running in one server process, for all callers together, from 1 to 100,000. The next one is refused with 429 `job_queue_full` |
| `query_jobs_max_result_bytes` | `TRAILGREP_QUERY_JOBS_MAX_RESULT_BYTES` | `536870912` (512 MiB) | Memory the rows held by background query jobs may take in one server process, from 1 MiB to 1 TiB. It is an estimate: six bytes for each byte of a row written as JSON. When the rows of a job do not fit, the results of finished jobs are dropped, first those of the caller that holds the most and of that caller the one read longest ago, and a job that still does not fit keeps the rows that do |
| `query_max_value_chars` | `TRAILGREP_QUERY_MAX_VALUE_CHARS` | `1048576` | Most characters of a text that one function of a query may make. A function that would make a longer one gives `null`. From 1024 to 1073741824, and from the environment only. See [Functions](../query/functions.md) |
| `scheduler` | `TRAILGREP_SCHEDULER` | `true` | Run the background jobs (ingestion, rule evaluation, housekeeping) in this process |
| `access_log` | `TRAILGREP_ACCESS_LOG` | `true` | Write one log line for each request |
| `trust_proxy` | `TRAILGREP_TRUST_PROXY` | `false` | Take the caller's address from `X-Forwarded-For`. Turn on only behind a proxy you run |
| `tls_cert` | `TRAILGREP_TLS_CERT` | Not set | PEM file with the server certificate and its intermediates. With `tls_key` it makes the server speak HTTPS. See [TLS and reverse proxies](tls.md) |
| `tls_key` | `TRAILGREP_TLS_KEY` | Not set | PEM file with the private key of `tls_cert`, without a passphrase |
| `rate_limit` | `TRAILGREP_RATE_LIMIT` | `api=1200,anonymous=120,ingest=6000` | Requests each minute: `api` for each API key or session, `anonymous` for each address without one, `ingest` for each address that pushes events. `0` turns a bucket off. See [Request limits](request-limits.md) |
| `metrics_token` | `TRAILGREP_METRICS_TOKEN` | Not set | Bearer token that may read `GET /metrics` without signing in. At least 16 characters, and from the environment only. See [Metrics](metrics.md) |
| `detect_lag_seconds` | `TRAILGREP_DETECT_LAG_SECONDS` | `30` | Seconds a scheduled rule waits after a window ends before it reads it, so that late events are in |
| `detect_catch_up_seconds` | `TRAILGREP_DETECT_CATCH_UP_SECONDS` | `86400` (one day) | How far back the windows a rule missed during downtime or a pause are evaluated. `0` turns catching up off |
| `detect_catch_up_max_windows` | `TRAILGREP_DETECT_CATCH_UP_MAX_WINDOWS` | `288` | Most missed windows evaluated for one rule in one tick |
| `detect_catch_up_budget_seconds` | `TRAILGREP_DETECT_CATCH_UP_BUDGET_SECONDS` | `20` | Seconds of catch-up work in one tick. The rest goes on at the next tick |
| `detect_backtest_workers` | `TRAILGREP_DETECT_BACKTEST_WORKERS` | `4` | Queries a backtest or a retro hunt runs at once, from 1 to 16 |
| `detect_threat_intel_hunt` | `TRAILGREP_DETECT_THREAT_INTEL_HUNT` | `true` | After a threat-intelligence feed brought new indicators, check the past days against the rules that read its table |
| `detect_threat_intel_hunt_days` | `TRAILGREP_DETECT_THREAT_INTEL_HUNT_DAYS` | `30` | Days of past events that check reads |
| `detect_threat_intel_open_alerts` | `TRAILGREP_DETECT_THREAT_INTEL_OPEN_ALERTS` | `false` | Let that check open alerts for what it finds. When off it only reports |
| `backfill_workers` | `TRAILGREP_BACKFILL_WORKERS` | 4, or the number of CPUs when that is smaller | Workers a backfill reads files with, from 1 to 32 |
| `backfill_split_mb` | `TRAILGREP_BACKFILL_SPLIT_MB` | 16 | Megabytes in each piece when a backfill cuts one large plain file into ranges. `0` turns splitting off |
| `commit_timeout_secs` | `TRAILGREP_COMMIT_TIMEOUT_SECS` | The 10 seconds indexes are created with | Seconds the engine may hold accepted events before they are searchable. Must be above 0 |
| `landed_retention_days` | `TRAILGREP_LANDED_RETENTION_DAYS` | `0` | Days Trailgrep keeps the objects it wrote for pushed, pulled and streamed events before it deletes them; `0` keeps them forever. Files in the bucket of a bucket connection are never deleted. See [Landed objects](../ingestion/landed-objects.md) |
| `streams_file` | `TRAILGREP_STREAMS_FILE` | Not set: no stream is read from configuration | YAML file that lists the Kinesis and Kafka streams to read |
| `threat_feeds` | `TRAILGREP_THREAT_FEEDS` | Not set: no feed is fetched | Threat-intelligence feeds to keep fresh: `all`, or names separated by commas. In the file it may also be a list that holds feed definitions |
| `service_role_arn` | `TRAILGREP_SERVICE_ROLE_ARN` | Not set | The IAM role this server runs as. It is offered when a bucket is linked, so the bucket's owner can trust it |
| `log_access_template_url` | `TRAILGREP_LOG_ACCESS_TEMPLATE_URL` | Not set | `https://` address of the log access template in S3, for the one-click CloudFormation link |
| `setup_from_anywhere` | `TRAILGREP_SETUP_FROM_ANYWHERE` | `false` | Let the first administrator be created from any address while no admin API key is set. See "Who may create the first administrator" below |
| `role` | `TRAILGREP_ROLE` | `auto` | What this process does beside serving the API: `auto`, `api` or `worker`. See [Running more than one process](running-more-than-one.md) |
| `lease_timeout` | `TRAILGREP_LEASE_TIMEOUT` | `30` | Seconds without a renewal after which another process takes over the background work. Must be above 0 |
| `log_format` | `TRAILGREP_LOG_FORMAT` | `text` | How log lines are written: `text`, or `json` with one object per line. See [Logs](logs.md) |
| `log_queries` | `TRAILGREP_LOG_QUERIES` | `false` | Write the text of each query a caller runs to the log. Query text can hold names and addresses, so leave it off unless you are debugging |
| `intake_allow_low_ports` | `TRAILGREP_INTAKE_ALLOW_LOW_PORTS` | `false` | Let a syslog listener use a port below 1024, such as 514. The server must be allowed to bind such ports |
| `intake_udp_max_bytes` | `TRAILGREP_INTAKE_UDP_MAX_BYTES` | `65536` | Largest syslog message a UDP listener accepts, in bytes. A larger one is counted and dropped |
| `intake_tcp_max_bytes` | `TRAILGREP_INTAKE_TCP_MAX_BYTES` | `262144` | Largest syslog message a TCP or TLS listener accepts, in bytes. A larger one is counted and dropped |

Whole numbers must be 1 or more. `true` and `false` may also be written `1`, `0`,
`yes`, `no`, `on` and `off`. `query_max_scan` cannot be larger than
`query_max_scan_limit`. `query_max_value_chars` is from 1024 to 1073741824. The
`detect_*_seconds` settings, `backfill_split_mb`, `commit_timeout_secs` and
`lease_timeout` take fractions, for example `2.5`.

`role` and `log_format` take one of the listed words. With `TRAILGREP_ROLE=boss` and
`TRAILGREP_LOG_FORMAT=xml` the loader said:

```text
2 settings need fixing:
  - role (TRAILGREP_ROLE) must be auto, api or worker, not 'boss'
  - log_format (TRAILGREP_LOG_FORMAT) must be text or json, not 'xml'
```

When `public_url` starts with `https://`, or the server speaks TLS itself, the session
cookie gets the `Secure` flag and responses carry `Strict-Transport-Security`.

`tls_cert` and `tls_key` go together: the server refuses one without the other. The
loader said, with only the certificate set:

```text
tls_cert is set but tls_key is not; set both (TRAILGREP_TLS_CERT and TRAILGREP_TLS_KEY) or neither
```

`rate_limit` may name one bucket, two or all three; a bucket it does not name keeps its
default. `off` turns every bucket off.

### Several deployments on one engine

Every index of a deployment is named `<prefix><name>` in the engine, the built-in
indexes included, and a deployment only lists, searches and deletes names that start
with its prefix. Give each deployment its own `TRAILGREP_ENGINE_INDEX_PREFIX` and they can
share one engine, such as one Quickwit node or one bucket, without seeing each other's data:

```bash
export TRAILGREP_ENGINE_INDEX_PREFIX=acme-prod-
```

The value is 2 to 32 characters, starts with a lowercase letter, holds only lowercase
letters, digits and hyphens, and ends with a hyphen. With `Acme_Prod` the loader said:

```text
TRAILGREP_ENGINE_INDEX_PREFIX is 'Acme_Prod'. It must be 2 to 32 characters, start with a lowercase letter, hold only lowercase letters, digits and hyphens, and end with a hyphen, for example acme-prod-.
```

It is read from the environment and from nowhere else, because the server, its ingest
worker processes and the `trailgrep` command must all run with the same value. A file with
an `engine_index_prefix` line gave:

```text
engine_index_prefix cannot be set in the config file, because the server, its ingest worker processes and the trailgrep command must all run with the same value; set TRAILGREP_ENGINE_INDEX_PREFIX in the environment instead
```

Both lines are real output of the loader. `GET /v1/status` shows the prefix in effect
under `engine.index_prefix`, and `trailgrep doctor` prints it. Changing the prefix of a
deployment that holds data hides that data until the prefix is changed back: the
indexes stay in the engine under their old names. More about sharing an engine is in
[Running more than one process](running-more-than-one.md).

### Detection timing and backfills

The `detect_*` settings and the three backfill settings tune work the server does in
the background. Leave them alone until a measurement says otherwise.

- A rule that fires late because its source delivers late needs a larger
  `detect_lag_seconds`, not a longer window. See [Rule health](../detections/rule-health.md).
- After downtime, each rule evaluates the windows it missed, newest first, up to
  `detect_catch_up_seconds` back and `detect_catch_up_max_windows` at a time, and spends
  at most `detect_catch_up_budget_seconds` on it in one tick so that current windows are
  not held up.
- An indicator published today says something about last week's events. When a feed
  refresh reports new indicators to the rule engine, `detect_threat_intel_hunt` makes
  it check the past `detect_threat_intel_hunt_days` days against the active and staging
  rules that read the refreshed table. The check reports what it finds and opens alerts
  only with `detect_threat_intel_open_alerts`. See
  [Retro hunt](../detections/retro-hunt.md), which also says what starts the check
  today.
- `backfill_workers` and `backfill_split_mb` trade speed for memory and for load on the
  bucket. The loader refuses a value outside the range and says which:

```text
backfill_workers (TRAILGREP_BACKFILL_WORKERS) must be between 1 and 32, not 64
```

That line is real output of the loader.

### Threat feeds and streams

`threat_feeds` names the feeds the server downloads on a schedule. In the environment it
is `all` or a list of names:

```bash
export TRAILGREP_THREAT_FEEDS=feodo_tracker,tor_exit_nodes
```

In the file it may also define a feed of your own:

```yaml
threat_feeds:
  - feodo_tracker
  - name: internal-blocklist
    url: https://feeds.example.com/blocklist.txt
    format: plain
```

The loader read this list in a test run, and the feed code accepted both entries. The
built-in feeds are `cisa_kev`, `feodo_tracker` and `tor_exit_nodes`; what each holds,
and the keys of a definition, are in
[Threat intelligence](../transform/threat-intelligence.md). A name that is not a
built-in feed is logged and left out; the others are still fetched. `streams_file`
points at a YAML file with the Kinesis and Kafka streams to read; see
[Streams](../ingestion/streams/index.md).

### Who may create the first administrator

Until a person can sign in, the server shows a setup page. Who may use it depends on
two things:

- With `TRAILGREP_ADMIN_API_KEY` set: only someone who enters that key on the setup page.
- Without a key, and `setup_from_anywhere` off (the default): only a browser on the
  machine the server runs on.
- Without a key, and `setup_from_anywhere` on: anyone who can reach the port.

> **Warning** `TRAILGREP_SETUP_FROM_ANYWHERE=true` without an admin API key lets anyone
> who can reach the port create the first administrator and so take the install. Use
> it only on a network you trust, finish setup at once, and remove the setting. For an
> install that is reached over a network, set `TRAILGREP_ADMIN_API_KEY` instead.

A reverse proxy on the same machine makes every request look local unless
`trust_proxy` is on. Put an install behind a proxy only with `TRAILGREP_ADMIN_API_KEY` set.

### The default data directory

Without `data_dir` the server uses `trailgrep-data` in the working directory, the same
folder the `trailgrep` command uses. Earlier builds of the server used `data` when it was
started with `python3 -m trailgrep.server`. A server started that way where a `data`
folder holds `trailgrep.db`, and no `trailgrep-data` folder does, keeps reading `data` and
prints one notice:

```text
Using the existing data directory /srv/trailgrep/data. The default is now ./trailgrep-data: set TRAILGREP_DATA_DIR=/srv/trailgrep/data to keep this folder without this notice, or stop the server and rename the folder.
```

The notice is real output of the loader; the path is replaced. `trailgrep serve` passes
its own data directory to the server, which was always `trailgrep-data`, so it never
reads `data` by itself.

## Secrets

Secrets come from the environment only. The server refuses them in the configuration
file. The setting `metrics_token` in the table above is a secret too, and is refused in
the file in the same way.

| Variable | Meaning |
|---|---|
| `TRAILGREP_SECRET_KEY` | Encrypts inline secrets in the database. At least 16 characters. See [Secrets](../admin/secrets.md) |
| `TRAILGREP_SECRET_KEY_OLD` | Earlier keys, separated by commas, while you rotate the secret key. The server reads secrets saved under any of them and saves under `TRAILGREP_SECRET_KEY` only. Remove it when every secret is under the new key |
| `TRAILGREP_ADMIN_API_KEY` | An administrator's API key for automation: `tgk_` and 32 lower-case hexadecimal characters. While no person can sign in, the setup page asks for it. See [API keys](../admin/api-keys.md) |

### Rotating the secret key

The secret key is read when the server starts, so a rotation is a restart and one
call:

1. Start the server with the new key in `TRAILGREP_SECRET_KEY` and the previous one in
   `TRAILGREP_SECRET_KEY_OLD`. Everything stored still reads, and new secrets are saved
   under the new key.
2. Ask which key each stored secret is under, then re-encrypt them:

```bash
curl http://127.0.0.1:8280/v1/admin/secrets -H "Authorization: Bearer $API_KEY"
curl -X POST http://127.0.0.1:8280/v1/admin/secrets/rotate -H "Authorization: Bearer $API_KEY"
```

3. When the answer says `"old_keys_still_needed": false`, remove
   `TRAILGREP_SECRET_KEY_OLD` at the next restart.

A real answer of the second call, for a store that held two secrets under the old key
and one reference:

```json
{
  "rotated": 2,
  "key_id": "5e1f0c7a",
  "old_key_ids": ["a41c22e0"],
  "old_keys_still_needed": false,
  "status": {
    "values": 2,
    "current": 2,
    "old": 0,
    "unreadable": 0,
    "references": 1,
    "needs_rotation": false
  }
}
```

The key ids in the example are replaced. A key id is a fingerprint of a key: it tells
two keys apart and cannot be turned back into one. No key and no secret is ever sent
to the API or returned by it; the request has no body.

Both calls need the `settings:write` permission, which of the built-in roles only
`admin` has. Every rotation is in the audit log as `secrets.rotate`, with who ran it,
how many values were rewritten and the id of the key they are under now. Running it
again rewrites nothing and answers `"rotated": 0`.

The call is refused with `409` and changes nothing in two cases. `secret_key_missing`:
the server has no `TRAILGREP_SECRET_KEY`. `old_key_missing`: a stored secret is under a
key the server was not started with; the message names the key id, and the fix is to
put that key in `TRAILGREP_SECRET_KEY_OLD` and restart. `trailgrep admin rotate-secrets`
makes the same call from the command line.

## When a setting is wrong

The server checks every setting before it starts and reports all problems at once.
With `TRAILGREP_LISTEN=8280`, `TRAILGREP_TRUST_PROXY=maybe` and a five-character secret key,
the loader answered:

```text
3 settings need fixing:
  - listen (TRAILGREP_LISTEN) is not usable ('8280'): use host:port, for example 127.0.0.1:8280
  - trust_proxy (TRAILGREP_TRUST_PROXY) must be true or false, not 'maybe'
  - TRAILGREP_SECRET_KEY is too short; use at least 16 characters, for example the output of: python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

A name the server does not know is refused, so a typing mistake cannot pass
silently. A file with `listn: x` and a `secret_key` line gave:

```text
2 settings need fixing:
  - unknown setting 'listn' in /etc/trailgrep/trailgrep.yaml; known settings: access_log, backfill_split_mb, backfill_workers, commit_timeout_secs, data_dir, detect_backtest_workers, detect_catch_up_budget_seconds, detect_catch_up_max_windows, detect_catch_up_seconds, detect_lag_seconds, detect_threat_intel_hunt, detect_threat_intel_hunt_days, detect_threat_intel_open_alerts, engine, engine_index_prefix, engine_url, gzip_min_bytes, intake_allow_low_ports, intake_tcp_max_bytes, intake_udp_max_bytes, landed_retention_days, lease_timeout, listen, log_access_template_url, log_format, log_queries, max_body_bytes, metrics_token, objstore_url, plugins, public_url, query_jobs_max_active, query_jobs_max_per_owner, query_jobs_max_result_bytes, query_max_limit, query_max_scan, query_max_scan_limit, query_max_value_chars, rate_limit, request_timeout, role, scheduler, search_allow_partial_results, search_max_aggregation_bytes, search_max_buckets, search_max_concurrent, search_max_queue_bytes, search_queue_size, search_queue_timeout_ms, search_timeout_seconds, service_role_arn, setup_from_anywhere, streams_file, threat_feeds, tls_cert, tls_key, trust_proxy, web_dir, workspace_name
  - secret_key does not belong in the config file; set TRAILGREP_SECRET_KEY in the environment instead
```

Both outputs are real; the path of the file is replaced.

## Settings to review before production

| Setting | Why |
|---|---|
| `data_dir` | The default is relative to where the server was started. Give an absolute folder on a disk that is backed up |
| `public_url` | Single sign-on redirects and cookie security depend on it |
| `tls_cert` and `tls_key` | Serve HTTPS, either here or at a proxy in front. See [TLS and reverse proxies](tls.md) |
| `listen` and `trust_proxy` | Bind a private address and trust `X-Forwarded-For` only behind your own proxy |
| `setup_from_anywhere` | Leave it off. With it on and no admin API key, whoever reaches the port first becomes the administrator |
| `log_format` | `json` when a log pipeline reads the server's output. See [Logs](logs.md) |
| `log_queries` | Leave it off. Query text can hold names, addresses and other personal data |
| `rate_limit` | The defaults suit a small team. Raise `ingest` for a busy push source rather than turning it off |
| `metrics_token` | Without it, a monitoring system needs an API key with `settings:read` to read the metrics |
| `objstore_url` | Collected objects on a local disk are lost with the disk. Use a bucket |
| `engine_index_prefix` | Choose it before the first event arrives when the engine is shared. Changing it later hides the data stored under the old prefix |
| `query_max_scan` | Raising it lets a single query read more, and cost more |

The [production checklist](production-checklist.md) and the
[security hardening checklist](security-hardening.md) have the rest.

## Limits

- Changing a setting needs a restart. The server reads its configuration once.
- Cloud credentials for the object store are not Trailgrep settings. They come from the
  environment in the way each provider defines; see
  [Cloud storage](../ingestion/storage/index.md).
- Some parts of the product read further environment variables that are not in this
  table and that the server does not validate at start. This page lists what
  `src/trailgrep/server/config.py` defines.
- An ingest node (`trailgrep node ingest`) reads its own variables from its
  environment and refuses to start on one that is malformed. Among them are
  `TRAILGREP_INGEST_OBJECT_RETRY_SECONDS` (5, from 1 to 3,600) and
  `TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS` (300, from 1 to 86,400): how long a
  file waits before it is read again after the store failed, first and at most.
  `TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS` (3,600, from 0 to 604,800) is the
  time over which a node counts the worker processes it started again.
  `TRAILGREP_INGEST_CHECK_INDEX` (1, from 0 to 2) and `TRAILGREP_INGEST_CHECK_FILES`
  (1,000, from 1 to 10,000) say when and how a part with nothing written down is
  checked against the index before it is read. A node checks them when it starts.
  [Run on several machines](several-machines.md) has the table of them, under
  "Writer readiness and resource limits".
- There is no setting for the number of worker threads.
- A wait counted in seconds (`request_timeout`, `search_timeout_seconds`,
  `commit_timeout_secs`, `lease_timeout`) cannot be more than 31536000, a year. A longer
  one is refused at start: no machine can wait that long, and a server given such a
  `request_timeout` would start and then answer no request.
- With several server processes on one data directory, each reads its own
  environment. Give them the same secret key and old keys, or one of them cannot read
  what another saved. See [Running more than one process](running-more-than-one.md).
- The TLS files are read once, at start. A renewed certificate needs a restart.
- Rate limits and the metrics token cannot be changed through the API.
- The index prefix keeps deployments apart by name only. The engine does not enforce
  it: anyone who can reach the engine directly can read every deployment's indexes.
- There is no command that moves a deployment's indexes from one prefix to another.
