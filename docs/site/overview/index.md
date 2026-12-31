---
title: What Trailgrep is
description: Decide whether Trailgrep fits your logs, your team and the tools you already run.
order: 1
---

# What Trailgrep is

Trailgrep is an open-source data lake for security events. Your logs stay as files in
object storage: an S3 bucket, Google Cloud Storage, Azure Blob Storage or a local
folder. Trailgrep parses and normalizes them, builds a search index beside them, and gives
you a query language, detection rules, alerts, a REST API, an MCP server for AI agents
and a web app. The files stay the source of truth, and an index can be rebuilt from
them. With Trailgrep's built-in engine (`chunk`), the default, the index is a set of
files too, in a folder or in a bucket.
[Security data lake](security-data-lake.md) explains the model and what is stored
where.

Use it when you have more audit and security logs than you can afford to load into a
SIEM, and you still need to answer "what did this IP, user or access key do?" quickly.

## The shortest example

Paste an indicator as a bare term. Trailgrep looks for it in every field of every source.

```query
203.0.113.80
| stats count() as events, earliest() as first_seen, latest() as last_seen by _type
```

The result has one row per source type that saw the address, with the number of events
and the first and last time it appeared. The time range is passed next to the query, not
inside it.

> **Note** The queries on this page are checked for syntax by `tests/docs`. They were
> not run against a deployed server when this page was written. See
> [Limits and status](limits.md) for what has been tested.

## What you get

| Part | What it does |
|---|---|
| The lake | Raw logs stay in your bucket as the source wrote them. Events that arrive by API pull, by push or from a stream are written as gzip JSON lines to the object store of the deployment before they are indexed. Trailgrep never changes or removes a raw log |
| Connections | A guided setup for each source: files in object storage, a vendor API that Trailgrep polls, HTTP push, or a stream. Each connection reports its own health |
| Ingest | Decodes, parses, transforms, normalizes and timestamps each event, and can redact and enrich it |
| Index | One index per data set, kept by a search engine you choose. The default is the built-in engine, which is part of Trailgrep and stores immutable segment files in a folder or a bucket. Quickwit (version 0.9.3, Apache-2.0) is the second engine. It is kept for now as the reference the benchmarks compare the built-in engine with, and as a stand-in for a deployment that wants a separate search service. One command moves the indexes between the two |
| Query language | Token and field search, wildcards, CIDR, then pipeline stages such as `stats`, `timechart`, `top`, `sort`, `dedup`, `eval`, `where`, `lookup` and `join` |
| Detections | YAML rules matched while events are ingested, scheduled rules for complex queries, correlation rules over earlier detections, exceptions, Sigma import |
| Alerts and cases | Delivery to Slack, PagerDuty, webhook, Jira, Teams and email, with de-duplication. An alert queue, and cases that group alerts into one investigation |
| Entities | A page and a timeline for each user, IP address, host, access key, domain and hash, built from the normalized fields |
| Dashboards and reports | Panels that are queries, and reports on a schedule |
| Response | Playbooks that call a webhook, disable a user or revoke a key, and run only after a person approves |
| Access control | Roles with permissions, index patterns, restriction filters and masked fields. Single sign-on with OIDC, and SCIM |
| API and CLI | Everything the web app does, as REST endpoints and a `trailgrep` command |
| MCP server | Tools that let an AI agent explore fields, run queries, read alerts and propose rules in staging |

This is the product as its specification defines it. The parts are at different stages
of being built and tested. [Limits and status](limits.md) says which.

The path of one log line through these parts is in [How it works](how-it-works.md).
Where one part ends and the next begins, and which parts you can replace with your own,
is in [Boundaries and plug points](boundaries.md).

## Who it is for

- **A security engineer at a cloud-first company**, often the first security hire, who
  needs to know what happened in AWS, Okta and GitHub and be alerted on what matters.
- **Detection engineers** who keep rules in a Git repository, test them with inline
  events, and want alerts soon after the log lands.
- **On-call analysts and incident responders** who have to decide quickly whether an
  alert is real, and then scope it across months of logs.
- **Compliance leads** who have to show that logs are kept, access is reviewed and
  alerts are handled.
- **Platform engineers** who install it and want it to be cheap and predictable to run.
- **AI agents** working for any of the above, through tools with compact results and
  read-only access by default.

Worked examples for each are in [Use cases](../use-cases/index.md).

## What it replaces, and what it sits beside

Trailgrep is one of three things, depending on what you run today.

- **Beside a SIEM.** Keep the SIEM for the sources and workflows it already handles.
  Send the high-volume logs (cloud audit trails, DNS, flow logs, HTTP access logs) to
  object storage and index them with Trailgrep. See
  [SIEM augmentation](../use-cases/siem-augmentation.md) and
  [Splunk offload](../use-cases/splunk-offload.md).
- **Instead of a SQL engine over the same files, for investigations.** If you query raw
  logs in S3 with a SQL engine, Trailgrep replaces the scan with an index lookup for the
  common investigation questions. The files stay where they are, so the SQL engine can
  keep reading them. Trailgrep does not replace it for reporting joins across business
  tables, and it has no SQL of its own.
- **As the primary SIEM for a small team.** Possible when your sources are among the
  built-in source types and you accept the limits listed below. See
  [Primary SIEM for a small team](../use-cases/primary-siem.md).

A side-by-side comparison with each approach is in [Comparison](comparison.md).

## What it does not do

- **It has no endpoint agent.** It reads what endpoint products and forwarders already
  export, for example CrowdStrike Falcon Data Replicator files in S3.
- **It does not capture packets** and has no network sensors.
- **It does not take a high-risk action on its own.** Response actions exist only as
  playbooks. Low-risk steps, such as a notification or a case, run without a person. A
  high-risk step, such as suspending a user, waits until someone other than the
  requester approves it. AI agents cannot make a rule active.
- **It does not score behavior with machine learning.** A baseline is a query you
  write.
- **It does not forward logs** to other systems after ingest.
- **It does not change an event.** An index is append-only. Retention removes whole
  time ranges, and an administrator can delete the events that match a filter; see
  [Data lifecycle](../admin/data-lifecycle.md).
- **It does not host several tenants in one deployment.** Use one deployment per
  tenant, or roles scoped to indexes for teams that share one.
- **It does not offer SAML or WebAuthn.** Single sign-on is OIDC, and the second step
  of a password sign-in is an authenticator app.
- **It is not a metrics or tracing tool,** and it is not tuned for sub-second search
  under heavy public traffic.

## Project status

Trailgrep is a new project. The build plan describes its first release as a working local
build that will not be production-hardened. This is the state on 24 December 2026.
Everything that has run so far ran on one machine, with no cloud account.

| Area | Status |
|---|---|
| Engine | The built-in engine and Quickwit 0.9.3 each ran on one machine. Quickwit's search behavior was probed with a script and written into the event model |
| Source types and collectors | About 80 source types, each with unit tests on sample events. Collectors are tested against recorded fixtures only. None has run against a live vendor account. Treat them as beta |
| Ingest and object storage | Unit tests, integration tests against a local engine node, and one run over a public CloudTrail data set that finished with no failed or rejected events |
| Query language | Parser, matcher, expressions and pipeline stages with unit tests. The engine compiler and the executor are tested against an in-memory stand-in for the engine, and by tests that run only when a local engine node is reachable. Every query in these pages is parsed by a test |
| Detections, sinks, cases, entities, reports, playbooks, single sign-on, API, MCP server, command line, web app | Built, with unit tests and tests that call the server code with an in-memory engine and a fake transport for outbound requests. The AWS rules were run over public attack logs. Nothing was delivered to a real chat, ticket or paging service, no vendor action was run against a real tenant, and single sign-on never met a real identity provider |
| Cloud storage and cloud deployment | Never contacted. The project has used no S3 bucket, no Google Cloud Storage bucket, no Azure container and no AWS account. Deployment templates are written, not applied |
| Benchmarks | Two runs on one laptop gave first measurements. On a public CloudTrail data set: ingest speed 40 to 45 MB per second with 8 worker processes, and index size 57.6%, 35.6% or 27.8% of the raw size by index profile on Quickwit, above the target for every one of those three; a later run measured 24.1% for the `slim` profile and 9.5% for the built-in engine. On a larger synthetic set, with the laptop under load: 46.9 to 57.3 MB per second. [Limits and status](limits.md) has both runs in full. The other targets are not measured, and the full benchmark report is not published |
| Hosted service | Does not exist |

The status log in `docs/PLAN.md` in the repository is the record that is kept current.
The targets, and the method behind each, are in [Limits and status](limits.md).

## Where to go next

- [Security data lake](security-data-lake.md): what is kept in object storage, in the
  index and in the metadata store, and how to rebuild an index from the files.
- [How it works](how-it-works.md): one log line from an S3 object to a search result
  and to an alert.
- [Why queries are fast](fast-queries.md): what the index does, and where it is slow.
- [The detection engine](detection-engine.md): streaming rules, windows, late data and
  de-duplication.
- [Deployment models](deployment-models.md): one machine, your cloud account, hosted.
- [Data model](data-model.md): events, indexes, source types and normalized fields.
- [Security model](security-model.md): what is stored where, and who can read it.
- [Comparison with other approaches](comparison.md): a SIEM, SQL over a data lake and self-hosted Trailgrep.
- [Limits and status](limits.md): what is tested, what is not, and the hard limits.
- [Glossary](glossary.md): the terms these pages use.
- [Use cases](../use-cases/index.md): worked examples for each kind of work.
- [Getting started](../getting-started/index.md): install it and connect a source.
