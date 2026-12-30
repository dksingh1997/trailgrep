---
title: Cloud audit and compliance evidence
description: Build an evidence report for SOC 2 or the CIS AWS benchmark from your cloud and identity audit logs, answer one-off auditor requests with a query, and know what a log search cannot prove.
order: 60
summary: Build evidence reports for SOC 2, ISO 27001, PCI DSS, HIPAA, NIST and CIS from your audit logs, and answer one-off requests with a query.
persona: Compliance analyst
---

# Cloud audit and compliance evidence

## Who it is for

Compliance analysts, and the engineers who answer an auditor's request list. Also the
security lead who is asked once a quarter to show that monitoring happened.

## The problem

An audit asks for evidence over a period: who signed in to administrative consoles, who
was given access, whether logging was ever switched off, whether alerts were looked at.
The answers are in audit logs that sit in several clouds and identity systems, each with
its own retention and its own export. Collecting them by hand means screenshots and
spreadsheets that nobody can reproduce. Trailgrep keeps the logs searchable for the period
and builds the evidence from them, with the query behind every table printed next to it,
so the auditor can see what was asked and you can run it again.

## Before you start

The steps run on the demo data, so you can repeat them. Load it on an install that has
no data yet:

```bash
trailgrep demo
```

Use the last 14 days as the time range: that is the period the demo covers.
[Demo data](../getting-started/demo-data.md) describes what the demo holds.

> **Note** The results on this page come from the demo at its default size (about 200,000
> events over 14 days), loaded on 24 December 2026 into the stand-in search engine the
> tests use, with the clock set to 14:00 UTC on 20 December 2026. The evidence reports
> were built by the evidence builder called in a test process, not through a running
> server. Nothing here was produced by a real Quickwit node, and no auditor has reviewed
> the packs.

### Run it yourself

With the demo loaded, these two show the kind of evidence this page builds.

| Open | Where in the web app | Shows |
|---|---|---|
| Saved query `Demo: AWS changes made by people` | **Library**, **Saved queries** | Calls that change something, by person and action: 72 rows. Maya Patel's rows include the one `CreateAccessKey` and the one `StopLogging` that step 2 reports |
| Dashboard `Audit of this product`, panel **Latest changes** | **Dashboards** | What people and API keys did in Trailgrep itself, which is the subject of step 4 |

Through the API the same things are `GET /v1/saved-queries?q=Demo` and
`GET /v1/dashboards`. The names are the ones the demo stores. The web app was not opened
for this page, and the dashboard reads the built-in `_audit` index, which the test
process does not have.

## Steps

### 1. Pick the pack

`GET /v1/compliance/packs` lists the packs that ship:

| Pack id | Framework | Controls |
|---|---|---|
| `soc2` | SOC 2, common criteria CC6 and CC7 | 10 |
| `iso27001` | ISO/IEC 27001:2022 Annex A, access and logging controls | 11 |
| `pci-dss` | PCI DSS 4.0, requirement 10 | 14 |
| `hipaa` | HIPAA Security Rule, 164.312(b) audit controls | 3 |
| `cis-aws` | CIS AWS Foundations Benchmark 3.0.0, logging and monitoring | 25 |
| `nist-800-53` | NIST SP 800-53 Rev. 5, moderate baseline controls that logs can support | 31 |
| `nist-csf` | NIST Cybersecurity Framework 2.0, outcomes that logs can support | 23 |
| `cis-kubernetes` | CIS Kubernetes Benchmark 1.9.0, policies and audit logging | 21 of about 130 |

### 2. Build the evidence for the period

Send the period to `POST /v1/compliance/packs/soc2/evidence`:

```json
{
  "range": {"start": "-14d", "end": "now"}
}
```

On the demo, the answer ended with this summary:

```json
{
  "controls": 10,
  "items": 37,
  "collected": 23,
  "empty": 12,
  "partial": 0,
  "not_collected": 0,
  "error": 2,
  "no_source": 0
}
```

An item is one table of evidence. `collected` means it has rows. `empty` means no
matching event was found in the period, which is an answer too: the item for use of the
AWS root account is empty here. `partial` counts the items whose query stopped before
it had read every matching event; such an item is never given as empty or as whole.
`no_source` counts the empty items for which no source
is connected at all, which is no logs and not no events. The two items in `error` are
"Changes to users, roles and keys in Trailgrep" and "Changes to detection rules". They
read Trailgrep's own audit index, which the test process did not have. A running server
has it.

What the demo's two weeks put into some of the items:

| Control | Item | Rows |
|---|---|---|
| CC6.1 Logical access is restricted | Sign-ins to administrative consoles | 23 |
| CC6.1 | Long-lived credentials created | 1 |
| CC6.1 | Use of the AWS root account | 0 |
| CC6.6 Threats from outside are kept out | Failed sign-in attempts by account | 35 |
| CC6.6 | AWS console sign-ins without a second factor | 32 |
| CC7.1 Changes to configuration are detected | Logging stopped, deleted or narrowed | 1 |
| CC7.2 Systems are monitored | Events recorded, by log source | 10 |
| CC7.2 | Retention per index | 4 |
| CC7.3 Security events are evaluated | Alerts raised and how they were handled | 5 |
| CC7.4 Incidents are responded to | Cases opened and closed | 2 |

The one row under "Long-lived credentials created" and the one under "Logging stopped,
deleted or narrowed" are the intrusion in the demo: an access key created for a service
user, and a trail stopped three minutes later. An evidence report is also a review. Read
it before you hand it over.

Add `"format": "html"` to the request to get the same evidence as one self-contained
HTML file. Every item prints its query, and the report opens with the statement that it
is evidence and not an audit opinion.

The same call for `cis-aws` gave 25 controls and 51 items on the demo: 33 collected and
18 empty.

### 3. Answer a one-off request with a query

Auditors also ask questions no pack has. Each is one query, and the query is the
evidence of how you got the answer.

"Show that CloudTrail was collected on every day of the period":

```query
_type=aws:cloudtrail | timechart span=1d count() as events
```

```text
_time                 events
2026-12-06T00:00:00Z  719
2026-12-07T00:00:00Z  2878
2026-12-08T00:00:00Z  2978
2026-12-09T00:00:00Z  2977
2026-12-10T00:00:00Z  3034
2026-12-11T00:00:00Z  2976
2026-12-12T00:00:00Z  1645
2026-12-13T00:00:00Z  1546
2026-12-14T00:00:00Z  2878
2026-12-15T00:00:00Z  2977
2026-12-16T00:00:00Z  2978
2026-12-17T00:00:00Z  2976
2026-12-18T00:00:00Z  2976
2026-12-19T00:00:00Z  1644
2026-12-20T00:00:00Z  826
```

Every day has events. The first and last days are partial because the period starts and
ends at 14:00. The 6th, 12th, 13th, 19th and 20th are weekend days. A day with no row
would be a gap to explain.

"Show every change to audit logging":

```query
_type=aws:cloudtrail eventSource=cloudtrail.amazonaws.com eventName=(StopLogging DeleteTrail UpdateTrail PutEventSelectors) | table _time, eventName, userIdentity.arn, sourceIPAddress, requestParameters.name
```

```text
_time                 eventName    userIdentity.arn                                                                                                   sourceIPAddress  requestParameters.name
2026-12-10T04:19:37Z  StopLogging  arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_66298f1318643bd1/maya.patel@example.com  203.0.113.66     arn:aws:cloudtrail:us-east-1:123456789012:trail/prod-data-events
```

"Who used administrator access to change something, and how often":

```query
_type=aws:cloudtrail userIdentity.sessionContext.sessionIssuer.userName=AWSReservedSSO_AdministratorAccess* readOnly=false | stats count() as changes, dc(eventName) as actions by ecs.user.name | sort -changes | head 5
```

```text
ecs.user.name            changes  actions
ben.carter@example.com   17       5
priya.raman@example.com  14       5
tomas.novak@example.com  14       4
maya.patel@example.com   13       6
aiko.tanaka@example.com  7        3
```

Export any result with `trailgrep export`, or save the query and put it in a report.

### 4. Show that the logs themselves are protected

Two things an auditor asks about the logging system.

Who can read what: the items "What each role in Trailgrep allows" and "Who holds which
role in Trailgrep" list every role with its permissions and data restrictions, and its
members.

Who searched the logs: Trailgrep records every query in its own audit index. This query
needs the `audit:read` permission:

```query
_index=_audit action=query.run | stats count() as queries, sum(query.bytes_scanned) as bytes by actor.name | sort -bytes
```

This one was parsed and not run for this page. See
[The audit index](../system-indexes/audit.md).

### 5. Make it a monthly report

`POST /v1/compliance/packs/soc2/install` creates a scheduled report with the pack as
its section. By default it runs on the first of every month at 06:00 UTC, covers the 30
days before, and keeps the HTML for download. Each run records the SHA-256 of its
files, so an archived run can be shown to be unchanged. Deliver it to an object storage
sink if the evidence must leave the server:

```json
{
  "schedule": "monthly 1 06:00",
  "range": {"start": "-30d", "end": "now"},
  "delivery": {"type": "objstore", "sink": "audit-archive", "prefix": "evidence/soc2"}
}
```

The report runs as you, its owner, so it collects what your role may read. A report
limited to one environment is a report owned by a role whose data scope is that
environment. See [Data scope](../admin/data-scope.md) and
[Compliance evidence](../compliance/index.md).

### 6. Keep the logs for the whole audit period

Retention is a setting of each index. Give audit logs their own index, with a retention
longer than the period plus the time the audit takes:

```bash
trailgrep index create audit-trail --retention-days 400
```

This command was not run for this page. See
[Retention and deletion](../operations/retention-and-deletion.md).

## What you get

- One report for each framework, with a table for each piece of evidence and the query
  that produced it, as JSON or as one HTML file.
- Items that come from Trailgrep itself: retention per index, roles and who holds them,
  how alerts and cases were handled, which rules cover which control.
- Answers to one-off requests as queries that anyone can run again.
- A scheduled monthly run with a checksum for every file.

## What it costs

Take 100 GB a day of cloud and identity audit logs, kept for 400 days.

- **Self-hosted**, the only way to run Trailgrep today: the software is free. You pay for
  one node (2 vCPU and 8 GB at this volume, by the table in
  [Sizing](../getting-started/sizing.md)) and for object storage. On the default `lean`
  index profile the index was 35.6% of the raw size on the one public CloudTrail data
  set that was measured, which makes about 14,200 GB of index for 400 days.
- **Hosted list price**, for a service that does not exist yet: 100 GB a day, with the
  index in your own bucket, is $324.17 a month and $3,890.04 a year on the Startup
  plan. That is the base fee of $20 a month plus $0.10 per GB ingested. The price does
  not depend on retention when the index is in your bucket. Building evidence costs
  nothing extra: only the base fee and GB ingested are charged.

The figures come from `GET /v1/usage/quote?gb_per_day=100`, which answers for your own
numbers. The list price is a proposal; see
[Usage and cost](../operations/usage-and-cost.md).

How long a report takes to build is not among the measured figures of this project
yet.

## Limits

- **Evidence, not an opinion.** The report supports an audit. It is not a certification
  and not a statement that you meet a control. No auditor has reviewed the packs.
- **Logs show what was recorded.** A source that is not connected is absent, and an
  empty item does not prove that nothing happened. Controls about policy, training,
  physical security or vendors are not in the packs.
- **Configuration is not read.** Trailgrep does not read how your AWS accounts are
  configured. For the CIS logging controls the evidence is the configuration *changes*
  CloudTrail recorded. Set it beside a configuration check from AWS.
- **Retention is reported as a setting.** "Retention per index" shows the setting, not
  how far back events really go.
- **A period is at most 400 days**, and a query item keeps at most 200 rows unless the
  pack sets another limit.
- **Not run on a real engine.** See [Limits and status](../overview/limits.md).
