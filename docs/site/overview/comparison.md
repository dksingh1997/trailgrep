---
title: Comparison with other approaches
description: Compare Trailgrep with a traditional SIEM, with SQL over a data lake and with Scanner, using public documentation, so you can tell which one fits your situation.
order: 8
---

# Comparison with other approaches

This page compares Trailgrep with three ways of doing the same job: a traditional SIEM, a
data lake queried with SQL, and Scanner, a commercial product with a similar
architecture. Use it to decide which fits, including the cases where the answer is not
Trailgrep.

## How to read this page

- **Date.** Everything here was checked on 24 December 2026. Products change. Follow
  the source links before you rely on a statement about someone else's product.
- **Sources.** Statements about other products come from their public documentation
  and public pricing pages, linked where they are used. We have no access to those
  products and have not run or measured any of them.
- **Trailgrep's side.** Trailgrep is a new project. Where a row describes Trailgrep, it says
  what was tested and what was not. Targets are labeled as targets. The measured
  figures for Trailgrep are index size and ingest speed, from one run on one laptop with
  one public data set. [Limits and status](limits.md) has them with the method.
- **No head-to-head numbers.** Our figures were not measured on cloud hardware, and no
  other product was run beside Trailgrep. They are not a comparison with anything, and
  this page does not use them as one.

## Summary

| | Traditional SIEM | Data lake with SQL | Scanner | Trailgrep |
|---|---|---|---|---|
| Where logs live | The SIEM's own storage | Your object storage | Your object storage | Your object storage |
| What makes search fast | Indexes on fast disks | Partitions and columnar files | An index on object storage | An index on object storage |
| Schema needed before search | Often, for normalized content | Yes, tables and partitions | No | No |
| Detections | Scheduled and real-time searches | Scheduled SQL | Evaluated at index time | Evaluated at ingest, with scheduled fallback |
| Who operates it | You or the vendor | You | The vendor | You |
| Source available | Usually not | The engines often are | Not offered as software you run | Yes, open source |
| Maturity | Established products | Established engines | Commercial service | New project |

## Compared with a traditional SIEM

By a traditional SIEM we mean a product that ingests logs into storage it manages,
indexes them there, and is licensed by the volume ingested or by the compute used.

| Topic | Traditional SIEM | Trailgrep |
|---|---|---|
| Storage | Logs are copied into the product's storage tiers. Retention is a setting with a cost attached | Logs stay where they are. The index is a second set of files on object storage |
| Cost driver | Ingest volume or compute, by license | Self-hosted: your own compute and storage. No license and no query meter |
| Long retention | Often moved to a cold tier that is slower or must be restored before search | One tier. Old data is searched the same way as new data |
| Normalization | A common information model, with content built on it | A small set of `ecs` fields. Source fields are kept as they are |
| Detection content | Large vendor and community libraries | About 1,000 rules in the repository, each with inline tests, and a Sigma converter. The rules have run on sample events and on public attack data, not in anyone's production |
| Correlation | Mature, with stateful searches and risk scoring | Rules over earlier detections for one entity. No risk scoring |
| Response | Case management and playbooks, built in or tightly integrated | Cases that group alerts, and playbooks whose high-risk steps wait for a second person's approval. Both are tested through the server code. No playbook action has been run against a real vendor tenant. Alerts also go to other tools through sinks |
| Integrations | Hundreds of sources and apps | About 80 source types were registered in the code on this date. They are tested on sample events, and collectors against recorded fixtures only |
| Access and identity | Single sign-on, SCIM and fine-grained controls | Roles with permissions, restriction filters and masked fields. Single sign-on with OIDC and SCIM are written and have never met a real identity provider. No SAML |
| Support and assurance | Vendor support, certifications, a track record | Community project. No support contract, no attestations |

**Choose a traditional SIEM when** you need case management that many teams already
depend on, a large content library, compliance reporting that auditors have seen
before, or a vendor who answers the phone.

**Choose Trailgrep beside it when** the volume of some sources makes the SIEM's license the
limiting factor, and those sources already land in object storage. That arrangement is
described in [SIEM augmentation](../use-cases/siem-augmentation.md).

## Compared with a data lake and SQL

By this we mean logs stored in object storage, usually converted to a columnar format
such as Parquet, and queried with a SQL engine or loaded into a warehouse.

Trailgrep is a data lake too, in the first half of that sentence: the logs stay as files
in object storage. It differs in the second half. It builds a search index beside the
files and answers through its own query language, not through SQL over tables.
[Security data lake](security-data-lake.md) says what is stored where.

| Topic | Data lake with SQL | Trailgrep |
|---|---|---|
| Finding one value | The engine reads every file in the partitions the query selects. Partitioning by date and account narrows that. It does not help for a value that is not a partition key | The inverted index maps the value to the events that contain it. Only those are read |
| "Find this string in any field" | Needs a predicate on every column, or a scan of the raw text | A bare term searches a catch-all field that covers every leaf value |
| Schema | Tables, column types and partitions must be defined and maintained. Nested JSON needs flattening or special functions | None. Nested fields are addressed by dotted paths as they arrive |
| Joins and reporting | Full SQL: joins across any tables, window functions, views | Joins only against lookup tables and earlier query results. No SQL |
| Storage overhead | The columnar copy is usually smaller than the raw logs | The index is extra storage on top of the raw logs. Measured on a public CloudTrail data set: 57.6%, 35.6%, 27.8% or 24.1% of the raw size, by index profile, with 35.6% for the default profile. The target is under 25%. Only the `slim` profile is under it, and it keeps value columns for the normalized fields alone. The built-in chunk engine measured 9.5% on the same data set, on one laptop |
| Detections | Queries on a schedule. Each run scans the lookback window again | Matched once, as events are ingested. Evaluations read small per-minute buckets |
| Freshness | Depends on the conversion and partitioning jobs | Target: 95th percentile under 15 seconds from file to first hit. Not measured |
| Skills | SQL, which most analysts know | A search language to learn |
| Ecosystem | Any tool that speaks SQL | The Trailgrep API, command line and MCP server |

The build plan's baseline benchmark, B5, will run the same lookups with DuckDB on
Parquet, DuckDB on gzipped JSON and ripgrep on gzip, on the same machine. The target is
50 times faster on lookups. It is a target, and DuckDB on one machine is a stand-in for
a cloud SQL service, not the service itself.

**Choose a data lake with SQL when** your questions are analytical: joins against
business data, long-range reporting, or work that needs the full language. Many teams
keep one for that.

**Choose Trailgrep when** the questions are investigative: a value, a user or an address,
anywhere, over a long range, asked many times in a row.

## Compared with Scanner

Scanner (scanner.dev) is the closest product to Trailgrep in design. Both index logs that
stay in object storage, both evaluate detections as data arrives, and both offer an MCP
server. Scanner is a commercial service that is in production. Trailgrep is not.

Sources for the Scanner column, all read on 24 December 2026:

- [What and why](https://docs.scanner.dev/scanner/what-and-why/readme)
- [How it works](https://docs.scanner.dev/scanner/what-and-why/how-it-works)
- [How Scanner achieves fast queries](https://docs.scanner.dev/scanner/what-and-why/how-it-works/how-scanner-achieves-fast-queries)
- [Detection rule engine](https://docs.scanner.dev/scanner/what-and-why/how-it-works/detection-rule-engine)
- [Bring your own cloud](https://docs.scanner.dev/scanner/what-and-why/how-it-works/bring-your-own-cloud-byoc-self-hosted)
- [Pricing](https://scanner.dev/pricing)
- [Documentation index](https://docs.scanner.dev/scanner/llms.txt), for the feature reference pages

| Topic | Scanner, per its public documentation | Trailgrep |
|---|---|---|
| How you get it | A managed service, multi-tenant or single-tenant, or deployed by the vendor into a dedicated AWS account in your organization | Open-source software that you deploy and operate. A hosted service does not exist |
| Operator access | In the bring-your-own-cloud model, the vendor deploys and updates the stack through a `deployer` role with `AdministratorAccess` in that dedicated account | No vendor role. You hold the only credentials |
| Where logs and index live | By default in S3 buckets you own. The vendor can host the buckets instead | Your S3 buckets or local folders |
| Object stores | S3 is indexed in place. Google Cloud Storage and Azure Blob Storage are copied through a short-lived buffer into S3 | Local folders are the tested path. Clients for S3, Google Cloud Storage and Azure Blob Storage are written and have never contacted the real services |
| Where compute runs | AWS | Anywhere Python runs. Only one machine has been tested |
| Search execution | Serverless workers read index files in parallel and stop when the query ends | With the built-in engine, the default: the server and its worker processes, or search nodes on other machines, read index files and keep what they read on local disk. With Quickwit: long-running engine nodes with in-memory caches |
| Index format | Its own format | With the built-in engine, the default: its own format, compressed column chunks with a word index, measured at 3.4% to 10.9% of the raw logs on four public data sets on one laptop; see [Chunk engine](../operations/chunk-engine.md). With Quickwit: splits, in one of four index profiles that trade index size against what the engine answers alone, measured at 24.1% to 57.6% on one of those sets |
| Freshness | Files are processed 2 to 5 minutes after they appear in S3 | Target: 95th percentile under 15 seconds. Not measured |
| Query language | Token and field search, wildcards, CIDR, aggregations, `eval`, `where`. Subqueries and lookups are documented as beta. We found no `sort`, `timechart`, `top` or `dedup` stage in the documentation | The same filter forms, plus `sort`, `timechart`, `top`, `rare`, `dedup`, `rex` and joins. The parser accepts several of Scanner's spellings |
| Detection timing | Rule filters run at index time. Checks run as often as every minute. Window and frequency are chosen from six fixed values, up to 24 hours | Rule filters run at ingest. `window` and `every` are any duration, with windows up to 30 days. Target: 95th percentile under 10 seconds from event to alert. Not measured |
| Late data | A window is re-evaluated when logs are indexed within one hour after it ends | Same rule: a bucket can change for one hour |
| Correlation | The engine page describes no correlation rule type. Rules can query the detections index | A `correlation` rule type over earlier detections. 29 such rules are in the repository |
| Sigma | The engine page describes no Sigma runtime | Import through a converter that writes Trailgrep rules. It needs no extra package. A rule that cannot be translated exactly is refused with the reason |
| Rule library | More than 400 rules in public repositories | 999 rules in 24 packs in the repository. One check on public data: the 221 AWS rules raised a detection for 36 of 36 Stratus Red Team techniques. False-alert rates on production data are not known |
| Alert destinations | Slack, PagerDuty, webhook and Torq are documented sink types | Fourteen types, among them Slack, PagerDuty, Opsgenie, webhook, Jira, GitHub, Teams, email, Tines and Torq. Tested with a fake transport; none has delivered to the real service |
| MCP server | Five tools for context, documentation, columns, running queries and fetching results | 27 tools, 24 of them read-only, adding entity timelines, first and last seen, alerts, cases, rules, backtests of one rule or many, and proposing a rule in staging |
| Administration | Roles with restriction filters, single sign-on, SCIM, audit and usage indexes | Roles with restriction filters and masked fields, audit and usage indexes. Single sign-on with OIDC and SCIM are written and untested against a real provider. No SAML |
| Log sources | About 45 source pages | About 80 source types registered in the code on this date, tested on sample events |
| Price | Example annual costs of $50,000 to $95,000 for 250 to 500 GB a day on the multi-tenant plan | Self-hosted is free. The list prices of a hosted service are a proposal, and that service does not exist. See [Deployment models](deployment-models.md) |

### Where Scanner is ahead

- It exists as a running service with customers. Trailgrep has run on one development
  machine.
- Its index is smaller. The build plan records Scanner's published index size as 10 to
  15% of raw log size, and sets Trailgrep a target of under 25%. Measured on a public
  CloudTrail data set, Trailgrep's index was 35.6% of the raw size on the default `lean`
  profile, 27.8% on `compact` and 57.6% on `full`. None of those three met the target.
  The `slim` profile was 24.1%. It gets under the target by keeping value columns for
  the normalized `ecs.*` fields alone, so a filter or a group-by on any other field
  reads events. The built-in [chunk engine](../operations/chunk-engine.md), added on
  25 December 2026, measured 9.5% on the same data set and 3.4 to 10.9% on three
  other public sets, and answers every query form. Its index can be in a folder or in
  a bucket, but a bucket has only ever been a stand-in on one laptop. More machines
  can write one index and read for one search
  ([Run on several machines](../operations/several-machines.md)), and that was only
  ever run as processes on that laptop; Scanner's index is in object storage and its
  searches run on many workers.
- Its single sign-on and SCIM are in use. Trailgrep's are written and have never met a
  real identity provider.
- It has a larger rule library, and its sources are used against live vendor accounts.
  Trailgrep's collectors have only seen recorded fixtures.
- Its query fan-out is serverless, so it does not need search nodes sized in advance.
- It is operated for you.

### Where Trailgrep differs

- You can read the code, run it yourself, and run it without any vendor access to your
  account or network.
- It runs on one machine with a local folder, with no cloud account at all.
- Detection windows are not limited to a fixed set, and a rule can look back 30 days.
- The query language has sorting, time charts and joins as ordinary stages.
- Agents can propose rules through the MCP server, but only into staging.
- There is no query meter in any plan.

### What we do not claim

We do not claim that Trailgrep is faster or cheaper than Scanner. We have not measured
Scanner. Trailgrep's own measurements so far are one run on a laptop, and its benchmark
suite has not been run. Scanner's published figures and our targets are both listed in
the build plan. When Trailgrep's benchmark results exist, they will be shown next to the
figures each vendor published, with the method and the data set, and with the queries
where Trailgrep is slower.

## Corrections

If a statement about another product on this page is wrong or out of date, it is a bug.
Report it with a link to the public page that shows the current behavior.
