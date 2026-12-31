---
title: Trailgrep documentation
description: Find the page for what you want to do with Trailgrep, from a first install to the API reference.
order: 1
---

# Trailgrep documentation

Trailgrep is a data lake for security events. Your logs stay as files in your own object
storage, a search index is built beside them, and detection rules run on the events as
they arrive. These pages cover installing it, bringing logs in, searching, detecting,
investigating, reporting and running it in production. Use the tables below to find
the page for your task.

## The shortest example

One query answers "who signed in to the AWS console, and from where?":

```query
_type=aws:cloudtrail eventName=ConsoleLogin
| stats count() as sign_ins by userIdentity.userName, sourceIPAddress
```

The first line is a search and every line after a `|` works on its results. The time
range travels next to the query, not inside it. [Query language](query/index.md) teaches
the rest in ten minutes, and [Local quick start](getting-started/local-quick-start.md)
gives you a server to run it on.

> **Note** The documentation tests parse every query on these pages. A page says so in
> a note when an example was not run against a deployed server.

## Where to start

| You want to | Read |
|---|---|
| Decide whether Trailgrep fits your logs and your team | [What Trailgrep is](overview/index.md), then [Comparison with other approaches](overview/comparison.md) and [Limits and status](overview/limits.md) |
| Know where your data is kept and how to get it out again | [Security data lake](overview/security-data-lake.md) |
| See it work on your laptop | [Local quick start](getting-started/local-quick-start.md) with the [demo data](getting-started/demo-data.md) |
| Install it in AWS | [AWS setup](getting-started/aws-setup.md) |
| Connect a log source | [Connections and the guided setup](ingestion/connections.md) and the page for your source under [Source types](ingestion/sources/index.md) |
| Search | [Query language](query/index.md) and its [cheat sheet](query/cheat-sheet.md) |
| Be told when something happens | [Detections](detections/index.md), starting with [Writing a rule](detections/writing-rules.md) and the shipped [rule packs](detections/rule-packs.md) |
| Work an alert to an answer | [Triage](triage/index.md) |
| Take the same response steps each time | [Response playbooks](respond/index.md) |
| See activity at a glance, or send it to someone on a schedule | [Dashboards](dashboards/index.md) and [Scheduled reports](reports/index.md) |
| Collect evidence for an audit | [Compliance evidence](compliance/index.md) |
| Know what it costs | [Usage and cost](operations/usage-and-cost.md) and [Index profiles](ingestion/index-profiles.md) |
| Review its security | [Security model](overview/security-model.md) and the [hardening checklist](operations/security-hardening.md) |
| Give people access | [Administration](admin/index.md) |
| Call it from a program | [API](api/index.md), [Command line](cli/index.md) or the [Python SDK](sdk/index.md) |
| Connect an AI agent | [MCP and AI security operations](ai/index.md) |

## By job

| You are | Start with |
|---|---|
| An analyst on call | [Alerts](triage/alerts.md), [Entities and timelines](triage/entities.md), [Incident response](use-cases/incident-response.md) |
| A detection engineer | [Rule types](detections/rule-types.md), [Testing rules](detections/testing-rules.md), [Detection as code](detections/detection-as-code.md) |
| A threat hunter | [Query language](query/index.md), [Threat hunting](use-cases/threat-hunting.md) |
| The person who runs Trailgrep | [Server configuration](operations/configuration.md), [Health and self-monitoring](operations/health.md), [Backup and restore](operations/backup-and-restore.md), [Upgrading](operations/upgrading.md) |
| An auditor or a compliance lead | [Compliance evidence](compliance/index.md), [Audit log](admin/audit.md), [Retention and deletion](operations/retention-and-deletion.md), [Compliance and audit](use-cases/compliance-and-audit.md) |
| A developer | [API](api/index.md), [REST API reference](api/reference/index.md), [Authentication](api/authentication.md) |

## All sections

Every section, in reading order. The complete list of pages is in `toc.yaml`, in the
same folder as this page.

| Section | What it covers |
|---|---|
| [Overview](overview/index.md) | Decide whether Trailgrep fits your logs, your team and the tools you already run. |
| [Getting started](getting-started/index.md) | Choose one of three ways to install Trailgrep, connect your first log source, and check that search and detections work. |
| [Ingestion](ingestion/index.md) | Follow a log from a bucket, a vendor API, an HTTP sender or a stream to a searchable event, and find the page for each step. |
| [Transform and enrich](transform/index.md) | Parse, reshape, redact and enrich events while they are ingested, and preview what your steps do before you save them. |
| [Query language](query/index.md) | Learn the Trailgrep query language in ten minutes by following one investigation from a single word to a finished table. |
| [Detections](detections/index.md) | Find your way around detection rules in Trailgrep, from writing the first rule to keeping hundreds of them healthy. |
| [Triage](triage/index.md) | Find your way from an alert to an answer using alerts, cases and entity pages. |
| [Dashboards](dashboards/index.md) | Install one of the dashboards that ship with Trailgrep, run it for a time range and a variable, and know where to go to build your own. |
| [Reports](reports/index.md) | Turn queries and dashboards into a file that is built on a schedule, kept for download, and delivered by email, object storage or any alert destination. |
| [Compliance](compliance/index.md) | Build an evidence report for SOC 2, ISO 27001, PCI DSS, HIPAA, NIST SP 800-53, the NIST Cybersecurity Framework or the CIS AWS and CIS Kubernetes benchmarks from your logs and from Trailgrep's own records, and know what the report does and does not show. |
| [Respond](respond/index.md) | Define a playbook of response steps, try it with a dry run, run it for an alert, and approve the high-risk steps, with the safeguards that apply to every run. |
| [Built-in indexes](system-indexes/index.md) | Query Trailgrep's own record of who did what, how much data you used and which detections fired. |
| [Operations](operations/index.md) | Find the page for each task of running Trailgrep, from TLS, limits and metrics to health, cost, retention, capacity, backup, upgrades and hardening. |
| [Administration](admin/index.md) | Find out how people and programs sign in to Trailgrep, how you limit what they can do and see, and where every change is recorded. |
| [MCP and AI](ai/index.md) | Connect an AI agent to Trailgrep so it can search logs, read alerts and draft detection rules with the same limits as the API key you give it. |
| [API](api/index.md) | Call the Trailgrep REST API with an API key, know the conventions every endpoint shares, and find the reference page for each area. |
| [Command line](cli/index.md) | Install the trailgrep command, point it at a data directory or a running server, and read its output and exit status. |
| [Python SDK](sdk/index.md) | Call the Trailgrep API from Python with one client that needs only the standard library - run queries, page through lists, handle errors, and find the example notebooks. |
| [Use cases](use-cases/index.md) | Find the walkthrough that matches your job, with the exact queries and rules, what you get, what it costs at list price and where Trailgrep stops being the right tool. |
| [SIEM and AI security guides](siem/index.md) | Investigate security incidents, audit AI agents, test detection rules and compare SIEM tools with worked examples and local exercises. |

## Limits

- These pages describe the code in this repository, not a hosted service. Each page
  ends with the limits of what it describes, and
  [Limits and status](overview/limits.md) collects what has been tested and what has
  not.
- The pages have no screenshots and no images. Where a picture would help, a page uses
  a text diagram.
- The table of contents in `toc.yaml` is the complete list of pages. A documentation
  test fails when a page is missing from it or when it names a page that is gone.
