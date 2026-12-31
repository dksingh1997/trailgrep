# Trailgrep with Docker Compose

Runs Trailgrep on one machine: Quickwit 0.9.3 and the Trailgrep server, each in a container.
The Compose file names the engine with `TRAILGREP_ENGINE=quickwit`. Without that setting
Trailgrep uses its built-in engine (`chunk`), which this file does not run;
`docker-compose.cluster.yml` does, see "Several containers" below.
An optional `minio` profile adds S3-compatible storage for a laptop.

> **Status, 24 December 2026.** `docker-compose.yml` and the TLS override were validated
> structurally and not run. What was checked: `tests/deploy` passes, and `docker compose
> config` (Compose v2.39) accepts the file with and without the `minio` profile and with
> the TLS override `docker-compose.tls.yml`. What was not done: no container of this
> file was started, and its health checks never ran against a live process. The TLS,
> metrics and backup commands on this page were not run in a container either. Expect
> to fix small things on the first real run and please report them.
>
> **26 December 2026.** The image was built for the first time, on one Apple-silicon
> laptop (`python:3.12-slim-bookworm`, linux/arm64, Docker 28.4), and
> `docker-compose.cluster.yml` was run with it; see "Several containers". The first
> build failed: the package build names the folders `rules/` and `skills/`, and the
> image did not copy them. That is fixed, and `tests/deploy` now checks that the image
> copies every folder the package build names. Started alone, the image serves the web
> app and `/healthz` and uses the built-in engine with its index in the data volume.
> The image also builds the native chunk reader (`native/`, Rust) in a stage on
> `rust:1-slim-bookworm`, which fetches its crates from crates.io, and
> `trailgrep engine show` in a container names it as the reader of chunks. Without that
> stage the image works the same and reads chunks with Python.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | Trailgrep image: `python:3.12-slim-bookworm`, non-root user `10001`, health check on `/healthz` |
| `Dockerfile.dockerignore` | Keeps the build context to `pyproject.toml`, `README.md`, `src/` and the health check |
| `healthcheck.py` | The health check: `GET /healthz` on the node's own address, no curl needed. It reads the role and the `--listen` address from the container's command, or takes `planner`, `reader` or `writer` as its argument |
| `docker-compose.yml` | Services `quickwit` and `trailgrep`, optional `minio` |
| `docker-compose.tls.yml` | Optional override: the Trailgrep server speaks HTTPS itself |
| `quickwit.yaml` | Quickwit node config, mounted read-only |
| `env.example` | Every setting, with comments. Copy it to `.env` |
| `docker-compose.cluster.yml` | The built-in engine on several containers: one server, search nodes and ingest nodes on one index |
| `cluster.env.example` | The settings of the cluster file. Copy it to `.env` |

## Start

You need Docker with Compose v2.20 or later.

```bash
cd deploy/docker
cp env.example .env
```

Open `.env` and set the two required values. The file shows how to generate them:

```bash
openssl rand -hex 32
printf 'tgk_%s\n' "$(openssl rand -hex 16)"
```

Then build and start:

```bash
docker compose up -d --build
docker compose ps
```

Open `http://127.0.0.1:8280` and sign in with the value of `TRAILGREP_ADMIN_API_KEY`.

Compose refuses to start when either required value is empty. That is on purpose: there
are no default secrets.

## Services, ports and volumes

| Service | Image | Published on the host | Volume |
|---|---|---|---|
| `trailgrep` | built from `Dockerfile` | `127.0.0.1:8280` (API, web app, `/mcp`) | `trailgrep-data` at `/var/lib/trailgrep` |
| `quickwit` | `quickwit/quickwit:0.9.3` | `127.0.0.1:7280` (engine API and UI) | `quickwit-data` at `/quickwit/qwdata` |
| `minio` (profile) | see below | `127.0.0.1:9000` (S3), `127.0.0.1:9001` (console) | `minio-data` at `/data` |

Quickwit has no authentication, so its port is published on the loopback address only and
that is not configurable. To reach Trailgrep from other machines, serve it over HTTPS first;
the next section shows both ways.

`trailgrep-data` holds the metadata database (`trailgrep.db`) and, by default, the objects
Trailgrep writes. `quickwit-data` holds the write-ahead log, caches and, by default, the
index itself. Back up both; see "Back up and restore" below and
`docs/site/getting-started/upgrade-and-backup.md`.

## Serve HTTPS

Passwords, session cookies and API keys cross the network, so do not publish port 8280
to other machines over plain HTTP. There are two ways to add TLS. Neither was run; see
the status note at the top.

**A reverse proxy ends TLS.** Use this when the host already runs a proxy or a load
balancer. Keep `BIND_ADDRESS=127.0.0.1`, point the proxy at `http://127.0.0.1:8280`, and
set in `.env`:

```text
TRAILGREP_PUBLIC_URL=https://trailgrep.example.com
TRAILGREP_TRUST_PROXY=true
```

With an `https://` public URL, session cookies get the `Secure` flag and responses carry
`Strict-Transport-Security`. `TRAILGREP_TRUST_PROXY` makes Trailgrep read the caller's address
from the last entry of `X-Forwarded-For`, so the proxy must append the address it
accepted the connection from. Turn it on only behind a proxy you run: without one, a
caller could write any address into that header. The proxy must also pass request bodies
of up to 200 MB, the largest lookup table upload the server accepts.

**The server speaks TLS itself.** Use this when there is no proxy. Put the certificate
with its intermediates and the private key (no passphrase) in `deploy/docker/tls/` as
`fullchain.pem` and `privkey.pem`, make the key readable by user id 10001 only (owner
10001, mode 0400), set `TRAILGREP_PUBLIC_URL=https://trailgrep.example.com:8280` and
`BIND_ADDRESS=0.0.0.0` in `.env`, and start the stack with the override file:

```bash
docker compose -f docker-compose.yml -f docker-compose.tls.yml up -d --build
```

The server accepts TLS 1.2 and later. It refuses to start, and names the reason, when a
file is missing or unreadable or the key does not belong to the certificate; read it with
`docker compose logs trailgrep`. The container health check follows the setting and asks
over HTTPS. To renew a certificate, replace the two files and restart the `trailgrep`
service; the server reads them at start only.

## Metrics and rate limits

`GET /metrics` answers in the Prometheus text format. It is never open: a caller needs an
API key or session with the `settings:read` permission, or the value of
`TRAILGREP_METRICS_TOKEN` as a bearer token. Set the token in `.env` (at least 16
characters) and give the same value to the scraper:

```bash
openssl rand -hex 24
curl -s -H "Authorization: Bearer $TRAILGREP_METRICS_TOKEN" http://127.0.0.1:8280/metrics
```

The token opens `/metrics` and nothing else.

Requests are limited per API key or session, and per address for callers without one.
The defaults are 1,200 a minute for a credential, 120 a minute for an address without
one and 6,000 a minute for an address that pushes events. Change them with
`TRAILGREP_RATE_LIMIT`, for example `api=3000,anonymous=60,ingest=20000`. A caller over its
limit gets status 429 with a `Retry-After` header. The counters live in the server's
memory, so a restart resets them.

## Back up and restore

`trailgrep backup` writes one file with a consistent copy of every SQLite database in the
data directory. The server keeps running while it works.

```bash
docker compose exec trailgrep mkdir -p /var/lib/trailgrep/backups
docker compose exec trailgrep trailgrep backup /var/lib/trailgrep/backups/trailgrep-backup.tar.gz --force
docker compose cp trailgrep:/var/lib/trailgrep/backups/trailgrep-backup.tar.gz .
```

Keep the copy on another machine. The file does not hold `TRAILGREP_SECRET_KEY`, lookup
table files or the logs in Quickwit: keep the secret key in a password manager, and back
up the `quickwit-data` volume or the bucket separately.

To restore, stop the server, restore into the volume, and start it again with the same
`TRAILGREP_SECRET_KEY`:

```bash
docker compose stop trailgrep
docker compose run --rm --no-deps -v "$PWD:/restore:ro" trailgrep restore /restore/trailgrep-backup.tar.gz --force
docker compose start trailgrep
```

`--force` is needed because the volume is not empty; what the restore replaces is kept in
a `replaced-` folder inside the data directory. A backup written by a newer Trailgrep is
refused. Check a file without writing anything with `trailgrep restore <file> --check`.

## Settings

`env.example` documents every variable. The `TRAILGREP_*` names are the ones defined in
`docs/spec/api.md` (section 6) and the settings of the server itself, which
`docs/site/operations/configuration.md` lists; nothing else is invented here.

| Variable | Used by | Default in this stack |
|---|---|---|
| `TRAILGREP_SECRET_KEY` | trailgrep | none, required |
| `TRAILGREP_ADMIN_API_KEY` | trailgrep | none, required |
| `TRAILGREP_OBJSTORE_URL` | trailgrep | `file:///var/lib/trailgrep/objects` |
| `TRAILGREP_ENGINE` | trailgrep | `quickwit`, fixed in the Compose file |
| `TRAILGREP_DATA_DIR`, `TRAILGREP_ENGINE_URL`, `TRAILGREP_LISTEN` | trailgrep | fixed in the Compose file |
| `TRAILGREP_PUBLIC_URL`, `TRAILGREP_TRUST_PROXY` | trailgrep | unset: `http://127.0.0.1:8280`, no proxy |
| `TRAILGREP_RATE_LIMIT` | trailgrep | unset: `api=1200,anonymous=120,ingest=6000` |
| `TRAILGREP_METRICS_TOKEN` | trailgrep | unset: `/metrics` needs `settings:read` |
| `TRAILGREP_ENGINE_INDEX_PREFIX` | trailgrep | unset: index names in the engine start with `trailgrep-`. Needed only when several deployments use one Quickwit node |
| `TRAILGREP_TLS_CERT`, `TRAILGREP_TLS_KEY` | trailgrep | unset; fixed in `docker-compose.tls.yml` |
| `TLS_DIR` | Compose, with `docker-compose.tls.yml` | `./tls` |
| `BIND_ADDRESS` | Compose | `127.0.0.1` |
| `QW_METASTORE_URI`, `QW_DEFAULT_INDEX_ROOT_URI` | quickwit | `/quickwit/qwdata/indexes` |
| `QW_S3_ENDPOINT`, `QW_S3_FORCE_PATH_STYLE_ACCESS` | quickwit | unset, `false` |
| `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | both | unset |
| `MINIO_BUCKET`, `MINIO_IMAGE` | minio | `trailgrep`, a community build |

## The `minio` profile

Use it to try the S3 code path without an AWS account. In `.env`, turn on the lines of
the MinIO block, the three `AWS_` lines and the two `QW_` URLs, then:

```bash
docker compose --profile minio up -d --build
```

Quickwit and Trailgrep each need to be told where MinIO is. Quickwit reads `QW_S3_ENDPOINT`.
Trailgrep reads the endpoint from the store URL itself:
`TRAILGREP_OBJSTORE_URL=s3://trailgrep/collect?endpoint=http://minio:9000`. The unit tests of
`trailgrep.objstore` cover that URL form; it was not tried against a MinIO server.

Three things to know:

- The official `minio/minio` image was not on Docker Hub on 24 December 2026. The default
  is the community build `pgsty/minio:RELEASE.2026-08-04T00-00-00Z`, which was confirmed
  to exist on that date and nothing more. Set `MINIO_IMAGE` to an image you trust.
- The bucket is created by making a folder in MinIO's data directory before the server
  starts. That relies on MinIO treating top-level folders as buckets.
- The MinIO root user and password are `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`
  from `.env`. This is for a laptop only.

## Use a real S3 bucket

Leave the profile off and set, in `.env`:

```text
AWS_REGION=us-east-1
TRAILGREP_OBJSTORE_URL=s3://<bucket>/collect
QW_METASTORE_URI=s3://<bucket>/indexes
QW_DEFAULT_INDEX_ROOT_URI=s3://<bucket>/indexes
```

On an EC2 instance, give the instance a role (see `deploy/terraform/aws`) and leave the
access key settings off.

## Several containers: search nodes and ingest nodes

`docker-compose.cluster.yml` runs the built-in engine in three kinds of
container from one image: the server, search nodes that read chunks for its searches,
and ingest nodes that write one index together. It does not start Quickwit.

```bash
cp cluster.env.example .env      # then set the three keys
docker compose -f docker-compose.cluster.yml up -d --build
docker compose -f docker-compose.cluster.yml up -d --scale search=4
docker compose -f docker-compose.cluster.yml --profile ingest up -d --scale ingest=4
```

- The server finds the search nodes through the name of their service and looks again
  every 10 seconds, so changing `--scale search=N` needs no restart.
- The ingest nodes read `INGEST_PATH`: a bucket address, or `/srv/logs`, which is
  `LOGS_DIR` on the host. Every container works on the same files and none is read twice.
  A node takes the files whose names look like the source type and says in its log
  (`docker compose logs ingest`) how many it leaves alone; `INGEST_ALL_FILES=1` takes
  every file under the path.
- The index is in the volume `index-data`, which every container mounts. That works on
  one machine. On several machines set `CHUNK_INDEX_URL` to a bucket all of them reach.
- `docs/site/operations/several-machines.md` says what each setting does and what
  happens when a node stops.

> **Status of these two files.** They were added on 25 December 2026 and run on
> 26 December 2026 on one laptop (Docker 28.4, Compose v2.39) with the `ingest`
> profile: one server, two search nodes and two ingest nodes started and the server and
> the search nodes became healthy; the ingest nodes read four files of a public
> CloudTrail set (400,000 events) from `LOGS_DIR` into the shared volume, with
> `INGEST_ALL_FILES=1` because the files are not named as CloudTrail names them; counts,
> group-bys and word searches through the server answered. Two defects showed and are
> fixed: an ingest node said nothing about files it left alone because of their names,
> and a search that ended in `head` and `fields` read every matching event. Not run:
> a bucket as `CHUNK_INDEX_URL`, more than one machine, and `--scale` while it was
> running. `tests/deploy/test_deploy_cluster.py` checks the files structurally.

### Automatic reader and writer scaling

Run a controller on the Docker host from this directory after starting the
cluster with the intended project name, environment and image. Start the ingest
profile first if you want the controller to manage writers. Use one controller per
service. No Docker socket is mounted in the application.

```bash
python3 autoscale.py search --min 2 --max 4 --cpus-per-node 4 --once
python3 autoscale.py search --min 2 --max 4 --cpus-per-node 4 --apply
python3 autoscale.py ingest --min 2 --max 3 --cpus-per-node 2 --apply
```

Without `--apply` the controller reports proposed changes only. Set `--project` if
you chose a name other than `trailgrep-cluster`. Choose a maximum the host can
support alongside the API, all other workers and caches. The CPU setting normalizes
Docker's CPU percentage by the expected cores per node. It does not enforce a quota.

By default the controller samples every 15 seconds. Three samples averaging at least
75% add one replica. Six consecutive samples with every node at or below 20% remove
one. After any change the controller waits 120 seconds. Change these times with
`--interval` and `--cooldown`. At 85% reported memory use on any node, during
restarts or with incomplete samples, it pauses. Every one of these numbers is an
option:

| Option | Default | Meaning |
|---|---|---|
| `--interval` | `15` | Seconds between two samples |
| `--cooldown` | `120` | Seconds without a decision after a change |
| `--up-cpu` | `75` | A sample is hot when the fleet's average CPU is at least this many percent of `--cpus-per-node` |
| `--up-samples` | `3` | Hot samples in a row that add one replica |
| `--down-cpu` | `20` | A sample is quiet when the busiest node is at or below this many percent |
| `--down-samples` | `6` | Quiet samples in a row that remove one replica |
| `--memory-pause` | `85` | Nothing is decided while any node reports at least this many percent of its memory |

The defaults were not tuned on a workload. A running fleet below its minimum
can gain one replica on the next valid sample. It leaves an absent fleet alone.
Only the selected service is scaled, without rebuilding, pulling or recreating
existing replicas. Check the project and local Docker context before enabling changes.

The local Docker test on 27 December 2026 exercised both directions of reader
scaling and the minimum writer count on a private network. Removing a writer can
delay unfinished partitions until their leases expire. Adding readers takes effect
on the next service discovery refresh. Scaling uses a fixed host capacity.

## Known limits

- One Quickwit node and one Trailgrep process. The file-backed metastore and the SQLite
  metadata database both allow a single writer. Do not scale either service.
- The Quickwit health check speaks HTTP through `bash` because the image has no `curl`.
  If the `quickwit` container never becomes healthy, run
  `docker compose logs quickwit` and check that it answers on `/health/livez`.
- The image installs Trailgrep without optional dependency groups. The S3 object store
  needs none. Add groups from `pyproject.toml` with
  `docker compose build --build-arg EXTRAS=zstd,parquet`.
- The server looks for the web app in the `web` folder next to `src`, so the image keeps
  that layout under `/opt/trailgrep/app` and installs Trailgrep in editable mode. A test shows
  that the server finds the web app in this layout on a checkout. The image itself was
  not built, so if port 8280 answers the API but shows no web app, check that
  `/opt/trailgrep/app/web/index.html` exists in the container.
- The project's tests ran on Python 3.9.6 only. The image uses Python 3.12; change it with
  `--build-arg PYTHON_VERSION=3.9` if you hit a difference.

## Cluster HTTPS, limits and probes

Keep the reader port (8291) private. Allow only the planner and trusted probes
and scrapers to connect. TLS and request authentication complement this network
restriction. For the signed body digest, upgrade the planner first and the readers
after it. To go back, take the readers back first.

The following override was checked locally on 29 December 2026. It has not been
deployed to a cloud. Keep the files outside the checkout and set `CLUSTER_TLS_DIR`
to an absolute directory. Install the CA chain and public roots in `ca-bundle.pem`,
and the two service chains and keys as `reader.crt`, `reader.key`, `writer.crt` and
`writer.key`. The reader certificate must cover the DNS name `search`. Include the
private DNS names used by your scraper on the respective certificates. Grant UID
10001 read access to its mounted files. Keep each key private. Use separate keys
and certificates per machine for a multi-host installation.

```sh
export CLUSTER_TLS_DIR=/etc/trailgrep/node-tls
docker compose -f docker-compose.cluster.yml -f docker-compose.cluster-tls.yml --profile ingest config --quiet
docker compose -f docker-compose.cluster.yml -f docker-compose.cluster-tls.yml --profile ingest up -d --build
```

HTTPS discovery treats each certificate name as one reader. The default
`https://search:8291` reaches the service as a single target. For several
independently monitored readers, give each replica a stable private DNS name
covered by its certificate. Set `TLS_READERS` to a comma-separated list of those
HTTPS URLs. `cluster.env.example` offers both `CLUSTER_TLS_DIR` and `TLS_READERS`.

Check that the planner discovers every expected reader. This command asks every
named address now and prints one line for each reader among its other lines:

```sh
docker compose -f docker-compose.cluster.yml -f docker-compose.cluster-tls.yml exec trailgrep trailgrep engine show
```

```text
search nodes  2 of 2 answer
search node   https://search-1.internal.example.com:8291 (search-1.internal.example.com:8291): 4 workers
search node   https://search-2.internal.example.com:8291 (search-2.internal.example.com:8291): 4 workers
```

A reader that `does not answer` is down, unreachable or shows a certificate the
planner does not trust. The planner's metrics page holds the same count for a
monitor. `trailgrep_search_reader_addresses` is the number of named addresses.
`trailgrep_search_readers_known{state="ready"}` is the number of readers that took
work at the planner's last look, and `state="busy"` the number that answered at
capacity. A search makes the looks, so run one query before reading the gauge.
`trailgrep_search_readers_look_age_seconds` is the age of that look. Without the
TLS file the same command prints one line for each address behind `search`.

Use these same two files on every subsequent Compose invocation. Upgrade the
planner before the readers so their signed request headers agree, and take the
readers back first when you go back. A reader of this release refuses a planner
of an earlier one. That planner reads every chunk itself: answers stay complete,
searches are slower and `TrailgrepPlannerReadsChunks` warns. This protects
private node traffic. Protect the public API separately with a TLS proxy.
Each container starts with a 4 GiB memory limit. Adjust `SERVER_MEMORY`,
`SEARCH_MEMORY` and `INGEST_MEMORY` for the actual worker counts and available RAM.

All three health checks use `/healthz` for liveness. For HTTPS the local check
uses loopback without a hostname check and sends no credentials. External
scrapers must verify the CA and hostname. Check `/readyz` for worker readiness.

The image's own health check passes no role. It reads the role from the command
the container runs: `trailgrep node search` is a reader and `trailgrep node ingest`
is a writer. Any other command is the planner, or a writer when
`TRAILGREP_NODE_METRICS_LISTEN` is set. A reader started from the image
with the node certificate and key is therefore probed over HTTPS.
`docker-compose.cluster.yml` names the role itself. Do the same when a wrapper
script hides that command:

```yaml
healthcheck:
  test: ["CMD", "python", "/opt/trailgrep/healthcheck.py", "reader"]
```

The roles are `planner`, `reader` and `writer`. A writer is probed on
`TRAILGREP_NODE_METRICS_LISTEN` and is unhealthy without it.

The check asks the address the process took. For a reader that is `--listen` of
its command, and `127.0.0.1:8291` without one: a search node does not read
`TRAILGREP_LISTEN`, which the image sets to the planner's `0.0.0.0:8280`. So a
reader started from the image alone is probed on its own port:

```bash
docker run -d -p 8291:8291 -e TRAILGREP_ENGINE=chunk -e TRAILGREP_ENGINE_URL -e TRAILGREP_CLUSTER_KEY trailgrep:local node search --listen 0.0.0.0:8291
```

A planner is probed on `--listen` of `trailgrep serve` when it has one, else on
`TRAILGREP_LISTEN`. When the command does not show the address of a reader (a
wrapper script starts it, or a shell fills the address in), the check asks
`TRAILGREP_LISTEN`: set it to the reader's address, as `docker-compose.cluster.yml`
does.

Docker restarts an exited process with `unless-stopped`. A failing health check
alone only marks it unhealthy. Alert on a sustained failure and use an orchestrator
with a liveness restart policy or inspect logs before restarting the affected
container. Never restart a writer solely because it is applying backpressure.
