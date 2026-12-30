---
title: Comparison with other approaches
description: Compare a SIEM, SQL over object storage and Trailgrep. Decide where to search old events, how to test a rule and who will run the system.
order: 8
---

# Comparison with other approaches

An analyst trying to trace yesterday's cloud logins needs fast pivots between accounts.
A data engineer reconciling a year of billing records needs repeatable joins. The same
team may have both jobs. Start with the one that takes the most time today.

## Summary

| Decision | Traditional SIEM | Data lake with SQL | Self-hosted Trailgrep |
|---|---|---|---|
| Where to start a search | Alerts, fields and indexes already in the SIEM | Tables and partitions over your files | Indexed events in local or object storage |
| How to handle a new log format | Check that the parser maps the fields the rules need | Update the table definition or parsing query | Inspect the raw fields and check timestamp extraction |
| Where to check a delayed alert | Check the collection agent and the SIEM's rule history | Check the export, partitions and query schedule | Check source health, publication and rule evaluation |
| What to budget for | License, retention and operations | Storage, queries, pipelines and on-call cover | Compute, storage, requests, upgrades and recovery drills |

## Compared with a traditional SIEM

By a traditional SIEM we mean a product that ingests logs into storage it manages,
indexes them there, and is licensed by the volume ingested or by the compute used.

| Topic | Traditional SIEM | Trailgrep |
|---|---|---|
| Storage | Logs are copied into the product's storage tiers. Retention is a setting with a cost attached | Logs stay where they are. The index is a second set of files on object storage |
| Cost driver | Ingest volume or compute, by license | Self-hosted: your own compute and storage. No license and no query meter |
| Long retention | Often moved to a cold tier that is slower or must be restored before search | One tier. Old data is searched the same way as new data |
| Normalization | A common information model, with content built on it | A small set of `ecs` fields. Source fields are kept as they are |
| Detection content | Large vendor and community libraries | About 1,000 rules in the repository, each with inline tests, and a Sigma converter. Test them on a sample of your own events before routing notifications |
| Correlation | Mature, with stateful searches and risk scoring | Rules over earlier detections for one entity. No risk scoring |
| Response | Case management and playbooks, built in or tightly integrated | Cases that group alerts, and playbooks whose high-risk steps wait for a second person's approval. Both are tested through the server code. No playbook action has been run against a real vendor tenant. Alerts also go to other tools through sinks |
| Integrations | Hundreds of sources and apps | Check the source catalog against your event types. Test the collectors with your own accounts before relying on them |
| Access and identity | Single sign-on, SCIM and fine-grained controls | Roles with permissions, restriction filters and masked fields. Validate OIDC sign-in and SCIM provisioning against your identity provider before rollout. No SAML |
| Support and assurance | Vendor support, certifications, a track record | Community project. No support contract, no attestations |

**Choose a traditional SIEM when** you need case management that many teams already
depend on, a large content library, compliance reporting that auditors have seen
before, or a vendor who answers the phone.

**Choose Trailgrep beside it when** the volume of some sources makes the SIEM's license the
limiting factor, and those sources already land in object storage. That arrangement is
described in [SIEM augmentation](../use-cases/siem-augmentation.md).

## Compared with a data lake and SQL

Consider a team that stores logs in a bucket and converts them to Parquet for SQL.
What changes if it also builds a Trailgrep index? Try a lookup for a single key ID
and a report that joins a month of activity to a customer table. Record the bytes
read and the time to verify each answer. The [storage guide](security-data-lake.md)
explains which copies to include in your cost estimate.

| Topic | Data lake with SQL | Trailgrep |
|---|---|---|
| Finding one value | Partitions, file statistics and row group metadata can narrow a scan. Check the query plan | The chunk engine can use indexed terms to select candidate chunks. It checks candidate events and may scan more data for filters without a usable term |
| "Find this string in any field" | Needs a predicate on every column, or a scan of the raw text | A bare term searches a catch-all field that covers every leaf value |
| Schema | Tables, column types and partitions must be defined and maintained. Nested JSON needs flattening or special functions | None. Nested fields are addressed by dotted paths as they arrive |
| Joins and reporting | Full SQL: joins across any tables, window functions, views | Joins only against lookup tables and earlier query results. No SQL |
| Storage overhead | Count the columnar copy and any raw files you retain | Count the raw logs and the full index after merges. Measure the storage of the engine and settings you intend to deploy |
| Detections | A scheduler can run a query over a recent time window | The server can check eligible rules during ingest. Scheduled rules search the index. Separate ingest nodes write directly to the index |
| Freshness | Measure export, conversion and partition discovery time | Measure the time from a source event to a successful lookup and then to an alert |
| Skills | SQL and the conventions of your tables | Filters, pipeline stages and the fields your sources supply |
| Ecosystem | Any tool that speaks SQL | The Trailgrep API, command line and MCP server |

Repeat the lookup with a cold cache. A daily report can tolerate a slower first read.
An analyst following a new incident may never run the same search twice.

**Choose a data lake with SQL when** your questions are analytical: joins against
business data, long-range reporting, or work that needs the full language. Many teams
keep one for that.

**Choose Trailgrep when** the questions are investigative: a value, a user or an address,
anywhere, over a long range, asked many times in a row.

## A trial that exposes missing data

Take a known incident and set aside a copy of the original logs. Pick an event that
arrived late and another that appeared in two files. Have the on-call analyst find
both using their normal permissions. A search can return the expected count while
missing one ID and returning another twice.

Next, repeat the investigation with an older day of data. Record how long the restore
took, what it cost and which fields were still available. If the older day is the
only painful part of the investigation, try [searching the archive alongside your
SIEM](../use-cases/siem-augmentation.md) before moving any alert rules.

For a larger trial, use the [migration checklist](../siem/siem-migration-reconciliation.md)
and keep a copy of the [limits of the current release](limits.md) with your results.
