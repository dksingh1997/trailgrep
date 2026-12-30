---
title: Compliance evidence
description: Build an evidence report for SOC 2, ISO 27001, PCI DSS, HIPAA, NIST SP 800-53, the NIST Cybersecurity Framework or the CIS AWS and CIS Kubernetes benchmarks from your logs and from Trailgrep's own records, and know what the report does and does not show.
order: 1
---

# Compliance evidence

A compliance pack lists the controls of a framework and, for each control, the evidence
Trailgrep can collect for it. Use a pack when an auditor asks "show me that administrator
sign-ins are logged" or "show me who can read the audit logs": you pick a period, and
the pack gathers the matching events and settings into one report.

> **Warning** The report is evidence that supports an audit. It is not an audit opinion, not a certification, and not a statement that you comply with anything. Whether a control is met is for your auditor to decide. Every report prints this at the top.

## The shortest example

Ask for the evidence of one control of the PCI DSS pack over the last 30 days:

```json
{
  "range": {"start": "-30d", "end": "now"},
  "controls": ["10.2.1.2"]
}
```

Send it to `POST /v1/compliance/packs/pci-dss/evidence`. The answer names the pack, the
period, who collected it, the statement above, and each control with its items:

```json
{
  "pack": {"id": "pci-dss", "framework": "PCI DSS 4.0"},
  "period": {"start": "2026-11-21T12:00:00Z", "end": "2026-12-21T12:00:00Z"},
  "generated_at": "2026-12-21T12:00:00Z",
  "collected_by": "system",
  "controls": [
    {
      "id": "10.2.1.2",
      "title": "Actions by administrators are logged",
      "summary": {"collected": 4, "empty": 0, "partial": 0, "not_collected": 0, "error": 0},
      "items": [
        {
          "id": "admin-console-signins",
          "title": "Sign-ins to administrative consoles",
          "type": "query",
          "status": "collected",
          "columns": ["ecs.user.name", "ecs.event.outcome", "sign_ins", "source_addresses", "last_seen"],
          "rows": [
            ["ana", "success", 2, 2, "2026-12-20T10:05:00.000Z"],
            ["root", "success", 2, 2, "2026-12-20T10:04:00.000Z"]
          ],
          "truncated": false,
          "total_rows": 2
        }
      ]
    }
  ]
}
```

The query behind that item is part of the answer, so the auditor can see exactly what
was asked:

```query
ecs.event.action=(ConsoleLogin user.session.access_admin_app)
| stats count() as sign_ins, dc(ecs.source.ip) as source_addresses, latest() as last_seen
    by ecs.user.name, ecs.event.outcome
| sort -sign_ins
```

Add `"format": "html"` to get the same evidence as one self-contained HTML file that you
can hand over or print.

> **Note** This example was run through the route handlers with synthetic events in the in-memory test engine. It was not run against a live cluster, and no auditor has reviewed the packs.

## The packs that ship

| Pack id | Framework | Controls |
|---|---|---|
| `soc2` | SOC 2, common criteria CC6 and CC7 | 10: CC6.1 to CC6.3, CC6.6 to CC6.8, CC7.1 to CC7.4 |
| `iso27001` | ISO/IEC 27001:2022 Annex A, access and logging controls | 11: A.5.15 to A.5.18, A.5.25, A.5.26, A.5.28, A.8.2, A.8.5, A.8.15, A.8.16 |
| `pci-dss` | PCI DSS 4.0, requirement 10 | 14: 10.2.1.1 to 10.2.1.7, 10.3.1 to 10.3.3, 10.4.1, 10.4.3, 10.5.1, 10.7.2 |
| `hipaa` | HIPAA Security Rule, 164.312(b) audit controls | 3: recording, examining and protecting the record |
| `cis-aws` | CIS AWS Foundations Benchmark 3.0.0, logging and monitoring | 25: 3.1 to 3.9 and 4.1 to 4.16 |
| `nist-800-53` | NIST SP 800-53 Rev. 5, moderate baseline controls that logs can support | 31 in seven families: AC, AU, CM, IA, IR, SI and SC |
| `nist-csf` | NIST Cybersecurity Framework 2.0, outcomes that logs can support | 23 in Protect, Detect, Respond and Recover |
| `cis-kubernetes` | CIS Kubernetes Benchmark 1.9.0, policies and audit logging | 21: 3.2.1, 3.2.2 and 19 of section 5 |

Each pack's `summary` says which parts of its framework it leaves out, and the pack
view counts its evidence: `nist-800-53` has 100 evidence items (53 queries and 47
from Trailgrep's own records), `nist-csf` has 81 (46 and 35) and `cis-kubernetes` has 43
(23 and 20).

There is no pack for the CIS GitHub benchmark. We counted the shipped GitHub rules
against its five sections: 31 rules relate to source code, 4 to build pipelines, 1 to
deployment and none to dependencies or artifacts. A pack would have had a rule behind
far fewer than half of its controls, so it was left out.

The control descriptions are written in our own words. They are a reading aid, not the
text of the standard: keep your copy of the standard next to the report.

The list of packs and each pack carry a `statement` of their own, saying that a pack
collects evidence and is not an audit opinion or a certification. Anything that shows
the packs can print it before any evidence is built. See [the API reference](api.md)
for the text.

## Two kinds of evidence

**Queries over your logs.** Administrator sign-ins, changes to second factors, privilege
grants, logging switched off, storage policies changed, and so on. They are written
against the normalized `ecs.*` fields, so one item covers every source that maps to
them: an AWS console sign-in and an Okta admin console sign-in land in the same table.

**Evidence from Trailgrep itself.** Some controls are about the logging system, not about
what the logs say. For those the pack reads Trailgrep's own records:

| Item | What it shows | Needs |
|---|---|---|
| Retention per index | The retention setting of every index | `indexes:read` |
| Who holds which role | Every user with their roles | `users:read` |
| What each role allows | Permissions, indexes and data restrictions of every role | `users:read` |
| Changes to detection rules | The audit trail of rule and exception changes in the period | `audit:read` |
| Changes to users, roles and keys | The audit trail of access changes in the period | `audit:read` |
| Enabled detection rules for this control | The active rules whose tags or ids the control names | `rules:read` |
| Gaps in log collection | Alerts Trailgrep raised when a source went quiet or lost its credentials | `alerts:read` |
| Alerts raised and how they were handled | Per severity, how many alerts were opened and closed in the period and how many are still open | `alerts:read` |
| Cases opened and closed | Cases in the period | `cases:read` |

## What each item can say

Every item ends in one of five states, and the report shows which:

| State | Meaning |
|---|---|
| `collected` | The item returned rows, and its query read every matching event |
| `empty` | It ran, read every matching event and found nothing. For a query this means no matching events were found in the logs you may read. It does not prove that nothing happened. The note says whether a source the item reads is connected at all |
| `partial` | It ran, and its query stopped before it had read every matching event. Its rows are a lower bound, and no rows does not mean that nothing matches. The note says why |
| `not_collected` | You may not read this, or the part of Trailgrep that holds it is not running. The note says which permission is needed |
| `error` | It could not be run. The note says why |

### Evidence made from part of the events

A query does not always read every matching event. The scan limit stops a search that
has to check too many events one by one, a read of the engine can stop early, and
segments whose publication cannot be verified are left out. An item made from such a
read is `partial`. It is never `empty`, because rows that the query did not reach may
match, and never `collected`, because its counts are a lower bound. This holds for the
items that read Trailgrep's own audit trail too, and there for one more reason: a change
whose audit event still waits to be indexed is not in the table yet, and the table
knows how many such changes there are.

The note of a partial item says what the part that was read means for it, and gives
the reason in the query's own words:

```text
Partial: the query did not read every matching event. It found no rows in the part it
read, which does not mean that nothing matches. Read the newest 200,000 of 1,450,000
matching events (the scan limit is 200,000); the result covers those only. Narrow the
time range or the filter.
```

| Where | What it says |
|---|---|
| The JSON answer | `status` is `partial`. `meta` holds what the query said: `partial`, `exact`, `more`, `matched`, `scanned`, `notes`. `summary.partial` counts these items, for the pack and for each control |
| The HTML page | The state `Partial` beside the title, the note above the rows in the color of a failure, a `partial` column in the table of controls, and the count in the line under the statement |
| The CSV files of a report | `Partial` in the `state` column of the index, with the note, and a file named `...-incomplete.csv` after the item, with the columns `incomplete` and `reason`. The file is there when the item has no rows too |
| A scheduled report | The run is `failed` and is not delivered. See "Install a pack as a scheduled report" below |

To get the whole item, build the evidence for a shorter period, or one control at a
time.

There is no score, no percentage and no pass or fail anywhere in the report, on purpose.
A table of sign-ins cannot tell whether your access review is adequate.

## No events or no logs

An empty table can mean two different things: the activity did not show up in the logs,
or there are no logs it could have shown up in. An auditor needs to know which. Every
query item therefore says which log sources it reads and whether you have connected
them, taken from your list of [connections](../ingestion/connections.md).

When no source for the item is connected, the note says so and the HTML report marks
the item "Source not connected":

```text
No AWS CloudTrail source is connected, so there are no logs it could have found events in. This says nothing about whether the activity happened.
```

When a source is connected and nothing matched:

```text
Connected, no matching events. AWS CloudTrail is connected (2 connections, 1 of them paused). No matching events were found for the period in the logs this account may read.
```

When some of the sources are connected and others are not, the note names both:

```text
Connected, no matching events. AWS CloudTrail is connected (2 connections, 1 of them paused). No matching events were found for the period in the logs this account may read. Not connected: Okta System Log; activity there would not appear here.
```

The note also says when every connection of a source is paused, and when the oldest
connection was created after the period began, because its logs may then not cover the
whole period. An item that did return rows gets the "Not connected" sentence too when
one of its sources is missing, so a table of AWS sign-ins is not read as all sign-ins.

In the JSON answer each query item has `coverage` and `sources`:

| `coverage` | Meaning |
|---|---|
| `connected` | Every source the item reads has a connection |
| `partly_connected` | Some have one and some do not |
| `not_connected` | None has one. An empty item with this value is counted in `summary.no_source` |
| `unspecified` | The item reads whatever is connected and names no source, such as "Events recorded, by log source" |
| `not_checked` | Whether a source is connected could not be told: you do not hold `connections:read`, or the connections could not be read. The note says which |

Only the type of a source and how many connections it has are shown. The names of your
connections are not in the report.

What this does not tell you:

- "Connected" means a connection of that source type exists. It does not mean events
  arrived for the whole period. Read the "Gaps in log collection" item, and
  "Events recorded, by log source" for the first and last event of each source.
- A connection that was deleted before the report was built counts as not connected,
  even if it delivered logs during the period.
- Your data scope still applies. A source can be connected while your role may not read
  its index; the note says "in the logs this account may read" for that reason.
- A source you mapped yourself under another source type is not recognized as one of
  the item's sources.

## Who the evidence is collected as

Evidence is collected as the person who asks for it:

- Log queries run inside your data scope: your allowed indexes, your restriction filter
  and your masked fields. The report names you as the collector.
- Items built from alerts and cases count only the alerts and cases your data scope
  shows. When your scope is limited, the note under the item says so. See
  [Data scope](../admin/data-scope.md).
- Each item taken from Trailgrep itself needs its own permission, listed in the table
  above. An item you may not read comes back as `not_collected`. It is never filled in
  with someone else's access.
- Whether a source is connected is told only to an account that holds
  `connections:read`. Without it, query items still run and their `coverage` is
  `not_checked`.

For a complete report, build it with a role that holds all of those permissions and
`connections:read`. For a
report limited to one environment (the systems that hold cardholder data, for example),
build it with a role whose data scope is that environment.

## Install a pack as a scheduled report

`POST /v1/compliance/packs/{id}/install` creates a [scheduled report](../reports/index.md)
with the pack as its only section. By default it runs on the first of every month at
06:00 UTC, covers the 30 days before, and is kept for download as HTML. You own the
report, so each run collects what you may read at that time.

```json
{
  "schedule": "monthly 1 06:00",
  "timezone": "UTC",
  "range": {"start": "-30d", "end": "now"},
  "delivery": {"type": "objstore", "sink": "audit-archive", "prefix": "evidence/pci"}
}
```

All keys are optional: `name`, `description`, `schedule`, `timezone`, `range`, `format`,
`delivery` and `enabled`. Because report output is deterministic and each run records the
SHA-256 of its files, an archived run can later be shown to be unchanged.

An item of the pack counts as a part of the report, under each control that prints
it, and the run answers for its state:

| The item | The run |
|---|---|
| `partial` | `failed`, and not delivered. `incomplete` on the run lists the item with its note |
| `error` | `failed`, and not delivered. `error` on the run names the first such item and gives its note |
| Over its limit (`truncated`) | Delivered. `cut` on the run lists the item with how many rows it keeps and how many there were, the email says the same, and `complete` is `false` |
| `not_collected` | Delivered. `skipped` on the run lists the item with its note, and `complete` is `false` |
| `collected` or `empty`, within its limit | Nothing to say. A run with only such items is `complete` |

The part is named after the section, the control and the item, for example `SOC 2
evidence, CC6.1, Admin console sign-ins`, with the id `sec_01.CC6.1.admin-console-signins`.
The output of a failed run is kept, with the item marked, so you can read what was
collected. See "Results that are not complete" in
[Scheduled reports](../reports/index.md).

In the CSV files of a report, an item over its limit is followed by a file named
`...-rows-left-out.csv` with the columns `rows_kept`, `rows_returned` and
`rows_left_out`, so that its rows are not read as all of them. Where the item was also
made from part of the events, the last two are `rows_returned_at_least` and
`rows_left_out_at_least`. The HTML page prints 200 rows of an item at most, and says
under them how many rows there were and how many the other formats hold.

## Limits

- The packs cover the controls that logs can speak to. Controls about policy, training,
  physical security or vendor management are not in them.
- A query item shows what the connected sources recorded. Events older than your
  retention are simply absent, and the report does not say so. A source that is not
  connected is named in the item's note; see "No events or no logs" above for what
  that check covers.
- "Retention per index" reports the setting, not how far back events really go.
- "Gaps in log collection" is built from the alerts Trailgrep raised when a source went
  quiet. A source that was never connected leaves no such alert; the note under each
  query item is where that shows.
- A pack file that is wrong is skipped and listed as invalid with the reason. The other
  packs keep working. See "The checks a pack must pass" in [writing a pack](packs.md).
- A rule in "Enabled detection rules for this control" watches for something. It is not
  proof that the thing did not happen.
- The CIS AWS logging controls (section 3) describe how your accounts are configured.
  Trailgrep does not read AWS configuration. For them the evidence is the configuration
  *changes* CloudTrail recorded; set it beside a configuration check from AWS.
- PCI DSS time synchronization (10.6) is left out because logs do not show it.
- The NIST SP 800-53 pack holds 31 controls of the moderate baseline, in seven of its
  families. Every other family, each family's policy control, and the controls about
  plans, training, design or documents are left out.
- The NIST CSF pack holds 23 outcomes. All of Govern and Identify are left out, as are
  the outcomes about training and communication.
- The CIS Kubernetes pack holds 21 of about 130 controls: the ones the API server
  audit log can speak to. The settings of control plane and worker nodes (sections 1,
  2 and 4) are not in any log, so use a configuration scanner for them.
- The control numbers of CIS Kubernetes 1.9.0 and the outcome ids of CSF 2.0 were
  written from memory and were not checked against the publications. Check them
  against your copy before you hand a report over.
- Trailgrep does not know which systems hold cardholder data or health information. Limit
  the report with a data scope.
- A period is at most 400 days. A query item keeps at most 200 rows unless the pack sets
  another limit (at most 1000). A cut table is marked `truncated`, `total_rows` says how
  many rows there were, and the note gives both numbers: `Only the first 200 rows are
  shown, of the 1,250 the query returned.`
- The tables of rule changes and of access changes read the audit index and keep at most
  1000 rows; a cut table is marked `truncated`. A change whose audit event still waits to
  be indexed is not in them yet. The note of the table then says how many such changes
  there are, and the item is `partial`, with rows or without, as it is when the search
  of the audit index stopped early. Build the report again once the `sysindex` service
  has caught up (see [Audit log](../admin/audit.md)).
- In the app, an item says what it lacks beside its status: **Not every row** for
  `truncated`, **Partial** for a query that stopped at its scan limit (`meta.partial`)
  and **Approximate** for `meta.approximate`. An item with nothing found whose query
  stopped early says that matching events may exist. The evidence and each control say
  how many items lack rows or events, and so does "Check the last 30 days" in the list
  of packs. "Collected" without a mark is the whole answer of the query.
- The event names in the queries follow each vendor's audit log as mapped by the sources
  that ship with Trailgrep. A source you mapped yourself is covered only when it fills the
  same `ecs.*` fields.

Next: [how a pack is written](packs.md) and [the API](api.md).
