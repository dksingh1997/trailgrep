---
title: Docker
description: Run Trailgrep and its search engine on one machine with Docker Compose, with local volumes, a local S3-compatible store, or a real S3 bucket.
order: 20
---

# Docker

Docker Compose runs Trailgrep on one machine as two containers: the Trailgrep server and
Quickwit 0.9.3. The Compose file names the engine with `TRAILGREP_ENGINE=quickwit`. It
does not run Trailgrep's built-in engine (`chunk`), which is the default when no engine
is named. Data lives in named volumes, so it survives restarts and upgrades. Use
this path for an install that keeps running, or to try the S3 code path with a local
S3-compatible store before you touch AWS.

> **Note** Status on 24 December 2026. The Compose file, the Dockerfile and the settings
> file were validated structurally and not run. `docker compose config` accepts the file
> with and without the `minio` profile, and the project's tests compare its services,
> ports, volumes and variables with the specs. No container of this Compose file was
> started, so its health checks never ran against a live process. The image itself was
> built for the first time on 26 December 2026, on one Apple-silicon laptop, and run as
> the nodes of `docker-compose.cluster.yml`. Expect to fix small things on the first
> real run.

## Start

You need Docker with Compose v2.20 or later. From a checkout of the repository:

```bash
cd deploy/docker
cp env.example .env
```

Open `.env` and set the two required values. Generate them with:

```bash
openssl rand -hex 32
printf 'tgk_%s\n' "$(openssl rand -hex 16)"
```

The first goes into `TRAILGREP_SECRET_KEY`, the second into `TRAILGREP_ADMIN_API_KEY`. Then
build the image and start both services:

```bash
docker compose up -d --build
docker compose ps
```

Open `http://127.0.0.1:8280`. Nobody can sign in to a new install, so the first visit
shows a setup page that creates the first administrator. Choose a user name and a
password. The page also asks for the value of `TRAILGREP_ADMIN_API_KEY`, as proof that the
install is yours. From then on you sign in with the user name and the password. The API
key does not sign you in to the web app: it is for scripts, the command line and the
SDK. [Authentication](../admin/authentication.md) has the rules of the setup page.

Compose refuses to start while either value is empty, with a message that names the
missing variable. That is on purpose: there are no default secrets.

## Load sample data

Run commands inside the server container. It already has the right environment.

```bash
docker compose exec trailgrep trailgrep doctor
docker compose exec trailgrep trailgrep demo --size 50MB
```

Then try a query:

```bash
docker compose exec trailgrep trailgrep query '_type=aws:cloudtrail | top 10 eventName' --start -7d
```

## What runs

| Service | Image | Published on the host | Volume |
|---|---|---|---|
| `trailgrep` | Built from `deploy/docker/Dockerfile` | `127.0.0.1:8280`: API, web app, `/mcp` | `trailgrep-data` at `/var/lib/trailgrep` |
| `quickwit` | `quickwit/quickwit:0.9.3` | `127.0.0.1:7280`: engine API and its own UI | `quickwit-data` at `/quickwit/qwdata` |
| `minio` (optional profile) | See "Local S3-compatible storage" | `127.0.0.1:9000` and `127.0.0.1:9001` | `minio-data` at `/data` |

The Trailgrep image is a small Python base image. The server runs as a non-root user with
the numeric id `10001`, and the image has a health check that calls `GET /healthz`.
The `trailgrep` service starts only after the `quickwit` service reports healthy.

## Settings

`deploy/docker/env.example` documents every setting. The ones you are most likely to
change:

| Variable | Default | Meaning |
|---|---|---|
| `TRAILGREP_SECRET_KEY` | none, required | Encrypts sink secrets at rest |
| `TRAILGREP_ADMIN_API_KEY` | none, required | Creates the first API key |
| `BIND_ADDRESS` | `127.0.0.1` | Host address that port 8280 is published on |
| `TRAILGREP_OBJSTORE_URL` | `file:///var/lib/trailgrep/objects` | Where Trailgrep keeps objects it writes itself |
| `QW_METASTORE_URI`, `QW_DEFAULT_INDEX_ROOT_URI` | `/quickwit/qwdata/indexes` | Where Quickwit keeps the metastore and the index |
| `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | unset | Region and credentials for S3 |

`TRAILGREP_DATA_DIR`, `TRAILGREP_ENGINE` (set to `quickwit`), `TRAILGREP_ENGINE_URL` and
`TRAILGREP_LISTEN` are fixed in the Compose file, because they describe the inside of the
containers.

## Reach it from other machines

By default the server is reachable from the Docker host only. To serve a team, put a
reverse proxy with TLS on the host and let it forward to `127.0.0.1:8280`. Setting
`BIND_ADDRESS=0.0.0.0` publishes plain HTTP on every interface; do that only on a
private network.

> **Warning** Quickwit has no authentication. Its port is published on the loopback
> address only, and that is not configurable in this file. Do not publish it.

## Local S3-compatible storage

The `minio` profile adds an S3-compatible store, so that you can try index storage in a
bucket without an AWS account. In `.env`, turn on the lines of the MinIO block, the
three `AWS_` lines and the two `QW_` URLs, then start with the profile:

```bash
docker compose --profile minio up -d --build
```

Quickwit and Trailgrep each need the endpoint. Quickwit reads `QW_S3_ENDPOINT`. Trailgrep
reads it from the store URL itself:

```text
TRAILGREP_OBJSTORE_URL=s3://trailgrep/collect?endpoint=http://minio:9000
```

Three things to know before you rely on this profile:

- The official `minio/minio` image was not on Docker Hub on 24 December 2026. The
  default is a community build, `pgsty/minio:RELEASE.2026-08-04T00-00-00Z`. It was
  confirmed to exist on that date and nothing more. Set `MINIO_IMAGE` to an image you
  trust.
- The bucket is created by making a folder in the store's data directory before the
  server starts.
- The store's root user and password are the `AWS_ACCESS_KEY_ID` and
  `AWS_SECRET_ACCESS_KEY` values from `.env`. This profile is for a laptop.

## A real S3 bucket

Leave the profile off and set these in `.env`, with your bucket name:

```text
AWS_REGION=us-east-1
TRAILGREP_OBJSTORE_URL=s3://example-trailgrep-index/collect
QW_METASTORE_URI=s3://example-trailgrep-index/indexes
QW_DEFAULT_INDEX_ROOT_URI=s3://example-trailgrep-index/indexes
```

On an EC2 instance, give the instance a role and leave the two access key settings off.
[AWS setup](aws-setup.md) creates the bucket and the role.

## Day to day

```bash
docker compose logs -f trailgrep
docker compose logs -f quickwit
docker compose restart trailgrep
docker compose down
```

`docker compose down` stops the containers and keeps the volumes. Adding `--volumes`
deletes the index and the metadata database.

## If something goes wrong

| What you see | Cause | Fix |
|---|---|---|
| `required variable TRAILGREP_SECRET_KEY is missing a value` | `.env` is missing or the value is empty | Copy `env.example` to `.env` and set both secrets |
| The `quickwit` service never becomes healthy | The health check speaks HTTP through `bash`, because the image has no `curl`; this was not tried against a live container | Run `docker compose logs quickwit`. If Quickwit answers on `/health/livez` but the check fails, report it |
| The `trailgrep` service exits at once with a message about `TRAILGREP_ADMIN_API_KEY` | The key is not `tgk_` followed by 32 lowercase hexadecimal characters | Generate a new one with the command above |
| Port 8280 or 7280 is already allocated | Another process, or a local install from the [local quick start](local-quick-start.md), uses it | Stop the other process |

## Limits

- One Quickwit node and one Trailgrep process. The file-backed metastore and the SQLite
  metadata database each allow a single writer. Do not scale either service.
- The project's tests run on Python 3.9.6. The image uses Python 3.12. If you hit a
  difference, build with `--build-arg PYTHON_VERSION=3.9`.
- The server looks for the web app in the `web` folder next to `src`. The image keeps
  that layout under `/opt/trailgrep/app`. A container of the image, started alone on
  26 December 2026, served the web app. If port 8280 answers the API but shows no web
  app, check that `/opt/trailgrep/app/web/index.html` exists in the `trailgrep` container.

## Next

- [Connect your first source](first-source.md)
- [Upgrade and back up](upgrade-and-backup.md), for the two volumes
