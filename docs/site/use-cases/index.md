---
title: Use cases
description: Find the walkthrough that matches your job, with the exact queries and rules, what you get, what it costs at list price and where Trailgrep stops being the right tool.
order: 1
---

# Use cases

Each page in this section takes one job that a security team does and works through it
with Trailgrep. Every page has the same parts: who it is for, the problem, the exact steps
with queries and rules that exist, what you get, what it costs for a stated volume, and
the limits. Start with the page that matches what you were asked to do this week.

## Pick a page

| Use case | Who it is for | In one line |
|---|---|---|
| [Incident response](incident-response.md) | Incident responders, on-call engineers | Go from one indicator to a timeline across identity and cloud logs |
| [Detection engineering](detection-engineering.md) | Detection engineers | Take a rule from a hypothesis to tested, backtested, staged and active |
| [Threat hunting](threat-hunting.md) | Threat hunters, senior analysts | Start from a hypothesis, find the rare and the first-seen, end with a rule |
| [SIEM augmentation and cost offload](siem-augmentation.md) | SIEM owners | Keep the SIEM, index the high-volume logs here, send it alerts instead of logs |
| [Primary SIEM for a small team](primary-siem.md) | The first security hire, an engineer with the security pager | Collect, search, detect and alert with one small deployment |
| [Cloud audit and compliance evidence](compliance-and-audit.md) | Compliance analysts, engineers supporting an audit | Build evidence reports from your audit logs and answer one-off requests with a query |
| [Insider and SaaS activity review](insider-and-saas-activity.md) | Security analysts, IT administrators | Review one account across workspace, chat, password-manager and identity logs |
| [Splunk offload](splunk-offload.md) | Splunk administrators | Move cloud audit logs out of the license, with a translator and a translation table |
| [AI agent investigations](ai-agent-investigations.md) | Security automation engineers | Let an agent triage an alert through the MCP server, inside limits the server enforces |

## The shortest example

Most walkthroughs begin the same way: with one value and no idea where it appears. Load
the demo data with `trailgrep demo`, then search the last 14 days, the period the demo
covers, for an address:

```query
203.0.113.66 | stats count() as events, earliest() as first_seen, latest() as last_seen by _type
```

```text
_type           events  first_seen            last_seen
aws:cloudtrail  56      2026-12-10T04:11:56Z  2026-12-10T04:33:36Z
aws:vpcflow     53      2026-12-06T16:41:00Z  2026-12-20T06:17:00Z
okta:system     21      2026-12-10T04:00:00Z  2026-12-10T04:10:56Z
```

One address, three sources, and a first clue: Okta, then CloudTrail twelve minutes
later. [Incident response](incident-response.md) follows it to the end.

## How the examples were checked

- **Parsed.** Every query and every rule on these pages is parsed by the tests in
  `tests/docs`. A page with an invalid example fails the test.
- **Run on the demo data.** The walkthroughs use the data that `trailgrep demo` loads:
  about 200,000 events over 14 days from ten source types, with five attack stories
  spread over the two weeks. For these pages the demo was loaded on 24 December 2026,
  with its default settings, into the stand-in search engine the tests use, with the
  clock set to 14:00 UTC on 20 December 2026. Each query's result was copied from such
  a load. Tool calls, backtests, evidence reports and dashboard panels ran on further
  loads with the same settings and clock. The stories come out the same in every load;
  ids and a few counts of ordinary activity can differ.
- **Not run on a real engine.** No result on these pages came from a Quickwit node, a
  deployed server or real volumes. Queries on the built-in indexes (`_audit`,
  `_detections`) were parsed only, because the test process does not have them. The
  web app was not opened: the "Run it yourself" tables name what the demo stores.
- **Commands.** A command's output is shown only when the command was run. Each page
  says which commands were not.
- **Rules.** Rule ids are ids of shipped rules. An id that starts with `docs.` is an
  example written for the page, and one that starts with `sigma.` is the output of the
  Sigma converter.
- **Measurements.** Four timings come from a running server on a laptop.
  They are listed once, under "Measured figures" below, and the pages point to that
  table instead of repeating them.
- **Fake identifiers.** The demo's AWS accounts are `123456789012` (production) and
  `111122223333` (staging), the numbers AWS uses in its own examples. Names end in
  `example.com` or in the reserved `.example` top-level domain, such as
  `cdn-telemetry.example` and `mailbox.example`. Public addresses are in the
  documentation ranges `198.51.100.0/24`, `203.0.113.0/24` and `192.0.2.0/24`.

## Measured figures

The use-case pages refer to four timings. Each figure is written in this table and
nowhere else on these pages, so that it has one place to change.

| Key | What ran | Over | Took |
|---|---|---|---|
| `hunt-aws` | A check of past data against the 221 rules of the `aws` pack. 36 of 36 techniques matched | The public Stratus Red Team detonation logs, 36 techniques | 1.3 seconds |
| `hunt-network` | A check of past data against the 66 rules of the `network` pack | 2,048,442 public HTTP events | 11 seconds |
| `group-by-http` | One query: `stats dc(), values(), count() by address` | The same 2,048,442 HTTP events | 0.13 seconds |
| `entity-search` | One search in the entity search box | The same server | 0.24 seconds |

> **Note** All four were measured on 24 December 2026 on a running server with a
> single-node engine, on a laptop under load (Apple M4 Pro), over public data. The
> timings are not in a result file in the repository; the 36 of 36 techniques are, in
> `bench/results/recall-stratus.md`. The volumes are far below the ones the cost
> sections talk about. Treat the figures as a sign that the path works, not as a
> promise of speed.

## Reading a result

Two habits apply to every walkthrough.

- **Pass the time range next to the query.** It is not part of the query text. On the
  command line it is `trailgrep query "<query>" --start -14d`. Start narrow and widen the
  range once you know what you are looking for.
- **Check `meta.partial`.** A query whose first stage cannot run inside the engine reads
  at most 200,000 matching events by default. If it stops there, the result is marked
  partial and covers only the newest events. Narrow the filter, or shorten the range.
  [Why queries are fast](../overview/fast-queries.md) explains which queries take that
  path.

## What the prices mean

Each page gives a cost for a stated daily volume. Running Trailgrep yourself is the only
way to run it today: the software is free, and the page names the node size from
[Sizing](../getting-started/sizing.md). The hosted list price is a proposal for a
service that does not exist yet. Its figures come from `GET /v1/usage/quote`, which
answers for your own volume; see [Usage and cost](../operations/usage-and-cost.md).

## Before any of them

Trailgrep is a new project. None of these walkthroughs has been carried out on production
data. Read [Limits and status](../overview/limits.md) first, and treat each page as a
description of how the tool is meant to be used, checked as far as the list above says.
