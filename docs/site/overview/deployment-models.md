---
title: Deployment models
description: Choose where Trailgrep runs, know what data leaves your account in each model, and see which models exist today.
order: 5
---

# Deployment models

Trailgrep can run in three places: on one machine that you own, in your own cloud account,
or as a hosted service. The models differ in who operates the software and in what data
crosses the boundary of your account. Read this page before you put real logs into it,
and again before you tell anyone else where their logs are.

Only parts of the first model have been run. The status of each is stated plainly
below.

## The three models at a glance

| | One machine | Your own cloud account | Hosted |
|---|---|---|---|
| Who operates it | You | You | The Trailgrep project |
| Where compute runs | Your laptop or server | Instances in your AWS account | The provider's account |
| Where raw logs live | A local folder or your S3 bucket | Your S3 buckets | Your S3 buckets |
| Where the index lives | A local folder | An S3 bucket in your account | Intended: an S3 bucket in your account |
| Where rules, alerts and users live | A SQLite file in your data directory | A SQLite file on your server | The provider's account |
| Vendor access to your account | None | None | A read role on the log buckets, which you grant |
| Status on 24 December 2026 | The model the project is built and tested on | Not run. Templates are written and have never been applied | Does not exist |

## One machine

This is the model the project is built and tested on. Everything runs on one host.

```text
┌──────────────────────────── one host ────────────────────────────┐
│  trailgrep serve                                                 │
│  API, web app, ingest workers,  ───▶  index: segment files in    │
│  detection scheduler, and the         the folder chunks of the   │
│  built-in engine                      data directory             │
│        │                                                         │
│        ▼                                                         │
│  data directory: trailgrep.db (SQLite)   object store: a folder     │
└──────────────────────────────────────────────────────────────────┘
```

The shortest setup, using the settings from the configuration specification:

```bash
export TRAILGREP_DATA_DIR=./trailgrep-data
export TRAILGREP_OBJSTORE_URL=file:///srv/trailgrep/objects
export TRAILGREP_SECRET_KEY="replace-with-a-long-random-value"
trailgrep doctor
trailgrep serve --listen 127.0.0.1:8280
```

`trailgrep doctor` checks Python, the engine, the data directory and access to object
storage, and prints what to fix. `trailgrep demo` generates sample logs, ingests them and
loads starter rules, if you want data to look at first.

No engine is named here, so the server uses Trailgrep's built-in engine (`chunk`). It is
part of the server process: there is no engine node to install or start. Quickwit is the
second engine. It is kept for now as the reference the benchmarks compare the built-in
engine with, and as a stand-in for a deployment that wants a separate search service.
It is a node that you run on the host and name with `TRAILGREP_ENGINE=quickwit`; it
keeps index splits in a folder, with a file-backed metastore. See
[Search engines](../operations/search-engines.md).

> **Note** These commands exist in the command line and were parsed with its real
> argument parser on 24 December 2026. They were not run for this page. The ingest
> pipeline, the object store and the engines that they call have unit tests.

The repository also holds two packaged ways to start on one machine. Both run a
Quickwit node and name it with `TRAILGREP_ENGINE=quickwit`. Both carry their
own status notes, and neither has been run for real.

| Path in the repository | What it is | Checked how |
|---|---|---|
| `deploy/local/install.sh` | Checks Python, downloads the Quickwit binary, verifies its SHA-256 digest and creates the data directory | Run by tests against a stand-in archive. The real archive was never downloaded |
| `deploy/docker/docker-compose.yml` | A Quickwit node and the Trailgrep server in two containers, with an optional S3-compatible store | The file is accepted by `docker compose config`. No image was built and no container was started |

Use this model for evaluation, for a small team, and for an air-gapped investigation
of a set of log files. Its limits are the limits of one host: one disk, one copy of the
metadata file, and ingest loops written in Python.

### What leaves the machine

Nothing, unless you configure it to. These are the outbound connections that can exist:

- **Alert sinks.** A detection sent to Slack, PagerDuty, Jira, Teams, email or a webhook
  carries the alert title, its fields and sample values from matching events.
- **Pull collectors.** They call a vendor's API with a token you supply and download
  that vendor's logs. Data comes in. The request itself goes out.
- **Your S3 bucket,** if you read logs from one.
- **Your identity provider,** if you turn on single sign-on. Trailgrep calls the
  provider's OIDC endpoints.
- **Response playbooks.** A playbook that you define and a person approves can call a
  webhook, or call your identity provider or cloud account to disable a user or revoke
  a key.
- **Scheduled reports.** A report is sent by email or written to object storage.
- **AI agents.** If you connect an agent to the MCP server, query results go to
  whatever model that agent uses. That path is the agent's, not Trailgrep's, but it is
  the most likely way for log content to leave. See
  [Security model](security-model.md).
- **Engine telemetry,** if Quickwit is the engine. Quickwit has an anonymous usage
  telemetry feature. Its default for version 0.9.3 was not verified for this page. Read
  Quickwit's documentation, and set `QW_DISABLE_TELEMETRY=1` for its process if you want
  it off.

The web app is plain HTML, CSS and JavaScript served by your own server. It loads
nothing from a content delivery network.

## Your own cloud account

In this model you deploy the same software into an AWS account that you control. The
templates for this model run Quickwit as the engine and name it with
`TRAILGREP_ENGINE=quickwit`.

```text
┌──────────────────────────── your AWS account ─────────────────────────────┐
│  log buckets (S3)  ◀── read ──  Trailgrep server and ingest workers          │
│                                         │                                 │
│  index bucket (S3) ◀── splits ── Quickwit indexers and searchers          │
│                                         │                                 │
│                                  PostgreSQL (engine metastore)            │
└───────────────────────────────────────────────────────────────────────────┘
```

What changes from one machine:

- The engine is a Quickwit node, and its index splits are written to an S3 bucket
  instead of a folder on the host.
- The engine's metastore is a file in the index bucket when there is one engine node.
  It moves to PostgreSQL when several engine nodes share it.
- Ingest reads log buckets through an IAM role. It needs `s3:ListBucket` and
  `s3:GetObject` on the log buckets, and `kms:Decrypt` on the key if the logs are
  encrypted with KMS.
- Log buckets can announce each new object to a queue, so that ingest does not have to
  list prefixes to find new files.

The repository holds templates for this model.

| Path in the repository | What it creates |
|---|---|
| `deploy/terraform/aws` | The index bucket, the queue for new-object notifications, the service role, and optionally the compute |
| `deploy/terraform/aws-log-source`, `deploy/cloudformation/trailgrep-log-access.yaml` | The role that lets Trailgrep read a log bucket |
| `deploy/cloudformation/trailgrep-stack.yaml` | The same deployment as a CloudFormation stack |
| `deploy/helm/trailgrep` | A chart for Kubernetes |
| `deploy/systemd` | Unit files for a Linux host |

You operate it. You apply upgrades, you size the instances and you hold the only
credentials. No one outside your organization has a role in the account.

What leaves the account is the same list as for one machine.

> **Warning** This model has not been run. The project has never been deployed on AWS,
> and none of these templates has been applied. They are checked by tests that read the
> files, not by a cloud provider. The build plan lists them as "written, not applied",
> and a scale benchmark on AWS is scheduled only after an AWS account and a budget
> exist. Read the plan output before you apply anything, and expect to fix mistakes.

Object storage other than S3 is at an earlier stage. Clients for Google Cloud Storage
and Azure Blob Storage are written. Neither has contacted the real service, and there
are no deployment templates for those clouds.

## Hosted

In the hosted model the Trailgrep project would run the compute and you would grant it
read access to your log buckets through a role with an external id.

This service does not exist. There is no sign-up, no environment and no operations
team. Nothing here is a commitment.

The design intent, from the architecture in the build plan, is that index splits stay
in a bucket in your account. If that holds, this is what would cross the boundary:

| Data | Where it would be |
|---|---|
| Raw logs | Stay in your buckets. Read by the service through the role you grant |
| Index splits | Intended to stay in a bucket in your account |
| Rules, alert records with sample events, saved queries, dashboards, lookup tables | The provider's account |
| Users, roles, hashes of API keys, encrypted sink secrets | The provider's account |
| Audit and usage records | The provider's account |
| Query text and results in transit | Through the provider's compute |

If you cannot allow log content to pass through another party's compute, the hosted
model is not for you, whatever it turns out to be. Use one of the other two.

## List prices

These are the proposed list prices. They are set out in `docs/spec/pricing.md` in the
repository and on the pricing page of the website, beside the cost they were checked
against: four public data sets ingested on one laptop, and public cloud prices. No one
has been charged them.

| Plan | Deployment model | List price |
|---|---|---|
| Open source, self-hosted | One machine, or your own cloud account | Free. You pay for your own compute and storage |
| Startup | Hosted, on infrastructure shared with other workspaces | $20 a month for a workspace, plus $0.10 per GB ingested with the index in your bucket. When the provider keeps the index, add $0.005 per GB for each month of retention. No GB is free. No query meter |
| Enterprise | A dedicated deployment, by agreement | Talk to us. Volume pricing, single sign-on and support terms are part of the agreement |

The Startup and Enterprise plans are listed because the price is part of the plan, not
because you can buy them.

The product specification fixes how a price is computed, whatever the final rates are.

- There is a flat base fee for each calendar month, and one meter: gigabytes ingested,
  measured as the uncompressed size of each event's source fields.
- Queries, scanned bytes, users, API calls, rules, alerts, sources and agents are not
  metered.
- The rate is the same for every index, whatever its index profile. When the provider
  keeps the index, the rate grows with the retention period. The monthly amount is the
  base fee plus the sum, over indexes, of the gigabytes ingested multiplied by that
  index's rate.
- Ingested bytes are recorded in the `_usage` index, so you can recompute the amount
  with a query.

The base fee and the two rates in the table above are the only prices in the plan. The
Enterprise plan has no list price. [Usage and cost](../operations/usage-and-cost.md)
has the formula and the cost model.

## Choosing

- Start on **one machine**. It is the model the project is built and tested on, and it
  is enough to decide whether the query language and detections fit your work.
- Plan for **your own cloud account** if your logs are in S3 and one host is too small.
  Expect to be among the first to deploy it, and expect to find problems.
- Do not plan around **hosted** yet.

Installation steps for each model are in
[Getting started](../getting-started/index.md). Known gaps for every model are in
[Limits and status](limits.md).
