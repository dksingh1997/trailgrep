---
title: Getting started
description: Choose one of three ways to install Trailgrep, connect your first log source, and check that search and detections work.
order: 1
---

# Getting started

This section takes you from nothing to a working install: logs arriving, queries
answering, a detection rule raising an alert. There are three ways to install. Start with
the laptop path, which needs no cloud account, then move to AWS when you want real logs
at real volume.

> **Note** Status on 24 December 2026. The deployment files behind these pages (Docker,
> Terraform, CloudFormation, Helm, systemd and the local installer) were validated
> structurally and not applied: nothing was deployed to an AWS account, no image was
> built and no container was started. The command line exists (`trailgrep doctor`,
> `trailgrep status`, `trailgrep demo`, `trailgrep serve` and the rest), and every `trailgrep`
> command on these pages was parsed with its real argument parser on that date. Most
> were not run for these pages, because they need a running server, a container or an
> AWS account. Where a page prints a command's output, the command was run, and each
> page says exactly what was and was not checked.

## The three paths

| Path | Needs | Good for | Page |
|---|---|---|---|
| Laptop, no containers | macOS or Linux, Python 3.9 or later, about 4 GB of free memory | A first look with sample data in a few minutes | [Local quick start](local-quick-start.md) |
| One machine with Docker | Docker with Compose v2.20 or later | A small always-on install, or a team trial | [Docker](docker.md) |
| Your own AWS account | Permission to create an S3 bucket, an SQS queue and IAM roles | Real log buckets, an index that lives in S3 | [AWS setup](aws-setup.md) |

Every path runs the Trailgrep server (`trailgrep serve`). The search engine is a setting.
Trailgrep's built-in engine (`chunk`) is the default and is part of the server, so with no
engine named there is no second process. The deployment files behind the Docker and AWS
paths, and the local installer, run Quickwit 0.9.3 as a second process and name it with
`TRAILGREP_ENGINE=quickwit`. The paths differ in where the index and the metadata are
stored. In every path your logs and your index stay on machines or in buckets that you own.
[Deployment models](../overview/deployment-models.md) explains what that means.

## The steps, in order

1. **Install.** Follow one of the three paths above.
2. **Connect a source.** [Connect your first source](first-source.md) covers AWS
   CloudTrail from an S3 bucket, then one source that Trailgrep pulls from a vendor API.
3. **Validate.** [Validate your install](validate.md) checks that events arrive, runs
   the first queries, enables starter rules and sends a test alert.
4. **Plan for production.** [Sizing](sizing.md) turns GB a day into CPU, memory and
   storage. [Upgrade and back up](upgrade-and-backup.md) covers what to copy and how to
   move to a new version.

## What you need before you start

- **A machine.** macOS or Linux. Windows works through WSL 2 or Docker; that was not
  tried.
- **Python 3.9 or later** for the laptop path. The Docker image brings its own.
- **Ports.** The server listens on `127.0.0.1:8280` (API, web app and the MCP endpoint
  at `/mcp`). The built-in engine listens on no port. Where a path runs Quickwit, it
  listens on `127.0.0.1:7280`. Quickwit has no authentication, so every such path keeps
  it on the loopback address or inside a private network.
- **Two secrets.** `TRAILGREP_SECRET_KEY` encrypts the secrets of alert destinations at
  rest. `TRAILGREP_ADMIN_API_KEY` creates the first API key, for the command line, scripts
  and the SDK. It does not sign you in to the web app: the first visit shows a setup
  page that creates the first administrator, with a user name and a password, and asks
  for this key as proof that the install is yours. No path ships a default for either
  secret. You generate both.

## Settings you will meet

Every path uses the same environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `TRAILGREP_DATA_DIR` | `./trailgrep-data` | Folder for the metadata database `trailgrep.db` |
| `TRAILGREP_ENGINE` | `chunk` | Which search engine is used: `chunk`, the built-in engine, or `quickwit` |
| `TRAILGREP_ENGINE_URL` | The folder `chunks` in the data directory | Where the search engine is. For the built-in engine, a folder or a bucket such as `s3://bucket/prefix`. For Quickwit, the URL it listens at, `http://127.0.0.1:7280` when unset. The URL of a service with no engine named is refused at start |
| `TRAILGREP_LISTEN` | `127.0.0.1:8280` | Address the server listens on |
| `TRAILGREP_SECRET_KEY` | none | Encrypts sink secrets. Keep it; if it is lost, stored sink secrets cannot be read |
| `TRAILGREP_ADMIN_API_KEY` | none | Creates the first API key: `tgk_` followed by 32 lowercase hexadecimal characters |
| `TRAILGREP_OBJSTORE_URL` | none | Where Trailgrep keeps objects it writes itself: `file:///folder` or `s3://bucket/prefix` |
| `TRAILGREP_API_URL`, `TRAILGREP_API_KEY` | none | Point the `trailgrep` command at a running server instead of the data directory |

Generate the two secrets like this. The commands were run for this page and print 64
and 36 characters.

```bash
openssl rand -hex 32
printf 'tgk_%s\n' "$(openssl rand -hex 16)"
```

## AWS pages

[AWS setup](aws-setup.md) explains what is created in your account and why. Then choose
one way to create it:

- [AWS setup with CloudFormation](aws-cloudformation.md)
- [AWS setup with Terraform](aws-terraform.md)
- [AWS setup with the AWS CLI](aws-manual-cli.md), the same resources step by step in
  CloudShell

When something is refused, [AWS troubleshooting](aws-troubleshooting.md) lists each
common error with its message, cause and fix.

## Where the limits are

- One server process, and one Quickwit node where a path runs it. The metadata database
  is a SQLite file and the default Quickwit metastore is a file; each allows a single
  writer. None of the deployment files behind these pages scales out.
- The server speaks plain HTTP until you give it a certificate. Before you expose it
  beyond one machine, set `tls_cert` and `tls_key`, or put a proxy or load balancer
  with TLS in front. See [TLS](../operations/tls.md).
- Two things are measured, on one laptop (Apple M4 Pro) with one public data set of
  1,939,207 CloudTrail events, 2.39 GB raw, both with Quickwit as the engine: ingest ran
  at 40 to 45 MB per second with 8 worker processes, and the index took 57.6% (`full`),
  35.6% (`lean`) or 27.8% (`compact`) of the raw size. The `slim` profile, measured later
  on the same data set, took 24.1%. The figures are in `bench/results/measured.json`. A
  second run on the same laptop, under load, over a synthetic set of 13,836,286
  events (20 GB) ran at 46.9 to 57.3 MB per second by index profile; see
  [Limits and status](../overview/limits.md).
  Nothing was measured on cloud hardware. Every other number on [Sizing](sizing.md) is
  a planning estimate or a target, and the page labels each one.

[Limits and status](../overview/limits.md) has the full list for the whole product.
