# Trailgrep: open-source SIEM and security data lake

Trailgrep is an open-source SIEM built as a data lake for security events: log search,
threat detection and investigation on security logs that stay in object storage you own.

Your security logs stay as ordinary files in object storage you own: an S3 bucket, Google
Cloud Storage, Azure Blob Storage or a local folder. Trailgrep builds a search index beside
them and gives you one query language over every source, detection rules that run as the
data arrives, alerts, cases, dashboards, reports and an API that AI agents can use. The
files stay the source of truth, so an index can be rebuilt from them.

Point Trailgrep at the buckets where CloudTrail, VPC flow logs, Okta, GitHub, Kubernetes
audit and the rest of your security logs land. It indexes them with its built-in search
engine and keeps the index in a folder or a bucket you own. Logs reach Trailgrep through
the open-source collectors you may already run (Vector, Fluent Bit, the OpenTelemetry
Collector, Winlogbeat, rsyslog) or the vendor's own delivery to a bucket.

> **Status: pre-release, and the source is on its way.** This repository is being filled
> in stages: the code, the documentation and the tests arrive in the pull requests that
> follow this one, and this page describes what they contain. Trailgrep has been built and
> tested locally with public data sets. It has not run in production, and several
> integrations (vendor APIs, cloud object stores, message streams) are tested against
> fakes only.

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
missing is search and detection that work on top of it.

- **You keep the raw data.** Trailgrep reads the files in your buckets and never moves or
  changes them. Events that arrive another way (an API pull, an HTTP or syslog sender, a
  Kafka or Kinesis stream) are written as gzip JSON lines to the deployment's own store
  before they are indexed: a folder by default, a bucket when you name one. The index can
  live in your bucket too.
- **Many sources, one lake.** 81 source types, 32 pull collectors for vendor APIs and
  five push protocols end in the same indexes, searched with the same query language.
- **Open formats, no lock-in.** The raw files are what your sources wrote (JSON lines,
  CSV, text or Parquet, plain or compressed), and what Trailgrep adds is gzip JSON lines.
  The index is a copy: rebuild it from the files, or move it to another search engine
  with one command.
- **A small index that answers without reading the raw files.** On four public data sets
  the index measured 3 to 11% of the raw logs. On 1.9 million CloudTrail events (2.39 GB),
  on one laptop with eight workers, a top-10 group-by over every event took 354 ms and a
  filtered count 108 ms.
- **Detections as code.** Rules are YAML with tests, kept in git, checked against past
  data before you turn them on.
- **Self-hosted and free.** Apache-2.0. You run it and pay your own cloud bill.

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
| Pluggable parts | The search engine (the built-in one, [Quickwit](https://quickwit.io) or your own class), source types, API pulls, object stores, transform steps, alert destinations and response actions |

## A first query

```
_type=aws:cloudtrail errorCode=AccessDenied
| stats count() as denied, dc(eventName) as calls by userIdentity.arn
| where denied > 20
| sort -denied
```

Who was denied most often, and on how many different API calls: a filter on a source type
and a field, then a group-by, a threshold and a sort.

## How it works

```
 buckets ─┐
 APIs    ─┼─► ingest ─► search index ◄─── query gateway ─► API ─► web app, CLI, SDK, MCP
 push    ─┤   parse, normalise,          compile, verify,
 streams ─┘   enrich, detect             apply data scope
```

One server process and, by default, no search engine node to run: the built-in engine
keeps the index in a folder or a bucket that the server reads itself, and more machines
can ingest into it and read for its searches. Detection rules run inside ingest, so an
alert does not wait for a scheduled search. The core is Python with the standard library
and PyYAML only; the built-in engine also has a reader written in Rust, used when it is
built.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
