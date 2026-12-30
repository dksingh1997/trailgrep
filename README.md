# Trailgrep: open-source SIEM and security data lake

Trailgrep is an open-source SIEM built as a data lake for security events: log search,
threat detection and investigation on security logs that stay in object storage you own.

Your security logs stay as ordinary files in object storage you own: an S3 bucket, Google
Cloud Storage, Azure Blob Storage or a local folder. Trailgrep builds a search index beside
them and gives you one query language over every source, detection rules that run as the
data arrives, alerts, cases, dashboards, reports and an API that AI agents can use. The
files stay the source of truth, so an index can be rebuilt from them.

Point Trailgrep at the buckets where CloudTrail, VPC flow logs, Okta, GitHub, Kubernetes audit
and the rest of your security logs land. It indexes them with its built-in search engine
(`chunk`) and keeps the index in a folder or a bucket you own.
[Security data lake](docs/site/overview/security-data-lake.md) says what is stored where,
how a source joins the lake, and what Trailgrep is not.

The search engine is a setting, not a foundation. The built-in engine is the default: it
is part of Trailgrep, needs no service, and its index measured 3 to 11% of the raw logs on
four public data sets, on one machine. [Quickwit](https://quickwit.io) is the second
engine. It is kept for now as the reference the benchmarks compare the built-in engine
with, and as a stand-in for a deployment that wants a separate search service. The
built-in engine's index is a folder of files or
the same files in a bucket ([the chunk engine](docs/site/operations/chunk-engine.md)), and
more machines can ingest into it and read for its searches
([run on several machines](docs/site/operations/several-machines.md); measured with
every node as a process on one laptop, not on separate machines).
`trailgrep engine move` copies and verifies every index before you switch from one
engine to the other. Logs reach Trailgrep through the open-source collectors you may
already run (Vector, Fluent Bit, the OpenTelemetry Collector, Winlogbeat, rsyslog) or the
vendor's own delivery to a bucket; a built-in pull is the fallback, not the first choice.

> **Status: pre-release.** Built and tested locally, on the built-in engine and against a
> real Quickwit node, with public data sets. It has not run in production, and several integrations (vendor APIs, cloud
> object stores, message streams) are tested against fakes only. See
> [Limits and status](docs/site/overview/limits.md) for the exact list.

## What it is for

- **Threat hunting and incident investigation.** Search months of CloudTrail, VPC flow
  logs, Okta, GitHub, Kubernetes audit and endpoint logs with one query language, and
  follow a user, an address, a host or an access key across every source.
- **Detection engineering.** Detection as code: rules are YAML files with tests, kept in
  git, imported from Sigma if you have them, and run against past data before they go
  live.
- **Security monitoring and alerting.** Rules run as the data arrives and send alerts to
  Slack, Teams, PagerDuty, Opsgenie, Jira, email or a webhook.
- **Log management with long retention.** Keep every security log in S3, Google Cloud
  Storage or Azure Blob Storage at object-storage prices, and still search all of it.
- **Compliance evidence.** Evidence packs for CIS AWS, CIS Kubernetes, SOC 2, ISO 27001,
  PCI DSS, HIPAA and NIST.
- **AI agents in the security team.** An MCP server, a Python SDK and an API give an
  agent the same search and the same access rules as a person.

If you are looking for an open-source alternative to a hosted SIEM or log platform such
as Splunk, Elastic Security, Panther or Scanner, this is what Trailgrep is being built to
be. Read the status note above first: it is pre-release.

## Why

A SIEM that charges by the gigabyte and stores everything on its own disks makes teams
choose which logs to keep. Object storage is cheap enough to keep all of them; what was
missing is search and detection that work on top of it at a predictable price.

- **You keep the raw data.** Trailgrep reads the files in your buckets and never moves or
  changes them. Events that arrive another way (an API pull, an HTTP or syslog sender, a
  Kafka or Kinesis stream) are written as gzip JSON lines to the deployment's object
  store before they are indexed: a folder by default, a bucket when you set
  `TRAILGREP_OBJSTORE_URL`. The index can live in your bucket too.
- **Many sources, one lake.** 81 source types, 32 pull collectors for vendor APIs and
  five push protocols end in the same indexes, searched with the same query language.
- **Open formats, no lock-in.** The raw files are what your sources wrote (JSON lines,
  CSV, text or Parquet, plain or compressed), and what Trailgrep adds is gzip JSON lines.
  The index is a copy: rebuild it from the files, or move it to another search engine
  with one command.
- **A small index that answers without reading the raw files.** On four public data sets
  the index measured 3 to 11% of the raw logs. On 1.9 million CloudTrail events (2.39 GB),
  on one laptop with eight workers, a top-10 group-by over every event took 354 ms and a
  filtered count 108 ms ([measured](docs/site/operations/chunk-engine.md)).
- **Detections as code.** Rules are YAML with tests, kept in git, checked against past
  data before you turn them on.
- **One deterministic price.** Self-hosting is free under Apache-2.0; you pay your own
  cloud bill. The proposed hosted Startup plan is $20 a month for a workspace plus $0.10
  per GB ingested, and nothing else; `GET /v1/usage/quote` returns the same number as
  the bill. Enterprise is by agreement. The hosted service does not exist yet, and
  `docs/spec/pricing.md` has the formula and the measured cost behind it.

## What is in the box

| Area | What you get |
|---|---|
| Sources | 80+ source types: bucket readers (S3, GCS, Azure Blob, local folders), API pull collectors, HTTP push, streams (Kafka, Kinesis), and endpoints for the senders you already run: Splunk HEC, OpenTelemetry logs, the Elastic bulk API and syslog |
| Ingest | Parsing, transforms, normalisation to `ecs.*` fields, enrichment (lookups, GeoIP, threat-intel feeds), four index profiles (`full`, `lean`, `compact`, `slim`) |
| Search | A pipeline query language (`filter \| stats … by … \| sort`), field discovery, histograms, live tail, saved queries, long-running jobs, export |
| Detections | About 1,000 rules in 24 packs for AWS, identity, Kubernetes, network, SaaS and more; threshold, correlation, absence and first-seen rules; Sigma import; backtests over past data, one rule or whole packs; staging and promotion |
| Alerts | 14 destination types (Slack, Teams, PagerDuty, Opsgenie, Jira, email, webhooks, …), grouping, suppression, exceptions, maintenance windows, response-time targets and metrics |
| Triage | Cases with pinned evidence, entity pages for users, addresses, hosts and keys with a risk score, timelines |
| Response | Playbooks with approval by a second person for risky steps, including containment actions that can be undone |
| Reporting | Dashboards, scheduled reports, compliance evidence packs (CIS AWS, CIS Kubernetes, SOC 2, ISO 27001, PCI DSS, HIPAA, NIST 800-53, NIST CSF) |
| Access | Roles and permissions, data scopes (index patterns, row filters, masked fields), SSO (OIDC), SCIM, MFA, API keys, service accounts, audit log |
| For agents | An MCP server, a Python SDK, a CLI, an OpenAPI description |
| Operations | TLS, rate limits, metrics, structured logs, backup and restore, retention, legal hold, deletion of matching events, usage, budget and cost, configuration as code |
| Pluggable parts | The search engine (the built-in one, Quickwit or your own class), source types, API pulls, object stores, transform steps, alert destinations and response actions. Your own module is named in `TRAILGREP_PLUGINS` and loaded at start; see [Boundaries and plug points](docs/site/overview/boundaries.md) |

## Quick start

You need macOS or Linux and Python 3.9 or later. The core uses the standard library and
PyYAML only. There is no search engine to install or start: the built-in engine is part of
Trailgrep and keeps its index in `./trailgrep-data/chunks`.

```bash
# 1. Install Trailgrep from the checkout
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

# 2. Two secrets, generated by you
export TRAILGREP_SECRET_KEY="$(openssl rand -hex 32)"
export TRAILGREP_ADMIN_API_KEY="tgk_$(openssl rand -hex 16)"

# 3. Check the install, load sample data, start the server
trailgrep doctor
trailgrep demo
trailgrep serve
```

To run Quickwit instead, `./deploy/local/install.sh` downloads and verifies it and prints
the commands to start it and to name it with `TRAILGREP_ENGINE=quickwit`.

No `pip` on the machine? Every command also runs from the checkout without installing,
as long as PyYAML can be imported: write `PYTHONPATH=src python3 -m trailgrep` in place of
`trailgrep`, for example `PYTHONPATH=src python3 -m trailgrep serve`.

Open `http://127.0.0.1:8280`. The first visit shows a setup page that creates the first
administrator: choose a user name and password, and paste the admin API key from step 2
as proof that the server is yours. After that you sign in with the user name and
password; the API key is for scripts, the CLI and the SDK. Docker Compose, systemd, Helm,
Terraform and CloudFormation files are under [`deploy/`](deploy/); the
[getting-started guide](docs/site/getting-started/index.md) walks through each.

## A first query

```
_type=aws:cloudtrail errorCode=AccessDenied
| stats count() as denied, dc(eventName) as calls by userIdentity.arn
| where denied > 20
| sort -denied
```

The [query language guide](docs/site/query/index.md) has a cheat sheet and a cookbook.

## How it works

```
 buckets ─┐
 APIs    ─┼─► ingest ─► search index ◄─── query gateway ─► API ─► web app, CLI, SDK, MCP
 push    ─┤   parse, normalise,          compile, verify,
 streams ─┘   enrich, detect             apply data scope
```

One server process and, by default, no search engine node: the built-in engine keeps the
index in a folder the server reads itself. With `TRAILGREP_ENGINE=quickwit` the index
is in a Quickwit node that you run.
Detection rules run inside ingest, so an alert does not wait
for a scheduled search. See [How it works](docs/site/overview/how-it-works.md) and
[Search engines](docs/site/operations/search-engines.md).

## Repository layout

| Path | Contents |
|---|---|
| `src/trailgrep/` | The server, ingest, query language, detections and everything else |
| `rules/` | Detection rule packs and compliance packs |
| `web/` | The web app: plain HTML, CSS and JavaScript modules, no build step |
| `docs/` | Specifications (`docs/spec`) and the documentation site source (`docs/site`) |
| `site/` | The public website generator |
| `deploy/` | Docker, systemd, Helm, Terraform, CloudFormation, local installer |
| `bench/` | Benchmarks, the cost model and detection recall tests |
| `tests/` | Unit tests; integration tests run on the engine `TRAILGREP_ENGINE` names. The built-in engine needs no node; Quickwit needs one, on `127.0.0.1:7280` |

## Tests

Start with the [Azure benchmark guide](docs/testing/END_TO_END_VALIDATION.md) to generate 100 GB or 1 TB on Azure, measure indexing and search on three VMs with Blob Storage, and compare throughput, latency, storage overhead and recovery. The [release checklist](docs/testing/END_TO_END_VALIDATION.md#release-validation) covers the separate 24 GB trial, local tests, browser checks and all 54 P0 controls.

For a distributed test, follow the [three-VM deployment and failure-testing guide](bench/harness/three-vm-validation.md) for Azure Blob, Amazon S3 or Google Cloud Storage. It covers private networking, credentials, the 24 GB dataset, simultaneous reader and writer failures, audits, metrics and cleanup.

```bash
python3 -m pytest tests            # unit tests, no network
TRAILGREP_ENGINE=chunk TRAILGREP_ENGINE_URL=/tmp/trailgrep-chunks \
  python3 -m pytest tests -m integration # integration tests on the built-in engine, no node needed
TRAILGREP_ENGINE=quickwit \
  python3 -m pytest tests -m integration # the same tests on Quickwit, needs a node on 127.0.0.1:7280
node --test tests/web/*.test.mjs tests/site/*.test.js # web app and site
```

## Contributing, security, licence

- [CONTRIBUTING.md](CONTRIBUTING.md) explains how to add a source, a rule or a fix.
- Report a vulnerability as described in [SECURITY.md](SECURITY.md), not in a public issue.
- Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
