---
title: Primary SIEM for a small team
description: Set up Trailgrep as the only log search and detection system for a small team, with three sources, the shipped rule packs in staging and a daily routine, and know what you give up.
order: 50
summary: Collect, search, detect and alert with one small deployment, and know what you give up.
persona: First security hire
---

# Primary SIEM for a small team

## Who it is for

The first security hire, or a site reliability or IT engineer who carries the security
pager. Usually the same person installs it, turns on the rules and answers the alerts.

## The problem

A team of one to five people needs the basics of security monitoring: the audit logs in
one place, a way to search them, rules that page someone, and enough history to answer
a question from a customer or an auditor. A commercial SIEM is often more product than
such a team can buy or run. Doing nothing means the logs sit in vendor consoles with
short retention, and nobody looks at them. Trailgrep covers the basics with one small
deployment, as long as your sources are among the built-in source types and you accept
what is missing. This page is direct about what is missing, because for this use case
you have no second system to fall back on.

## Before you start

Install Trailgrep; [Getting started](../getting-started/index.md) has the ways to do it.
To see every step below with data before you connect anything of your own, load the
demo on an install that has no data yet:

```bash
trailgrep demo
```

> **Note** The query results on this page come from the demo at its default size (about
> 200,000 events over 14 days), loaded on 24 December 2026 into the stand-in search
> engine the tests use, with the clock set to 14:00 UTC on 20 December 2026. They were
> not produced by a real Quickwit node. Counts of ordinary activity can differ from load
> to load. Each command's output is shown as it was printed, unless a note says the
> command was not run.

### Run it yourself

With the demo loaded, these three show what a small team looks at every day.

| Open | Where in the web app | Shows |
|---|---|---|
| Dashboard `Overview`, panel **Sources** | **Dashboards** | Events and the latest event for each source type over the demo period, which is the check of step 2 |
| Dashboard `Detections and alerts`, panel **Rules that fired most** | **Dashboards** | What the demo's active rules recorded, by rule, which is the subject of step 4 |
| Saved query `Demo: failed sign-ins by person` | **Library**, **Saved queries** | Failed sign-ins in Okta, Google Workspace, Slack and 1Password, by person and provider. Step 7 asks the same question by address |

Through the API the same things are `GET /v1/dashboards` and
`GET /v1/saved-queries?q=Demo`. The names are the ones the demo stores. The web app was
not opened for this page, and `Detections and alerts` reads the built-in `_detections`
index, which the test process does not have.

## Steps

### 1. Connect three sources

Start with the logs that record who did what: your cloud provider's audit trail, your
identity provider and your code host. Trailgrep has 81 built-in source types. List them,
and read the setup steps of one:

```bash
trailgrep sources list
trailgrep sources show okta:system
```

The second command prints the steps to take in the vendor's console. For Okta they
begin:

```text
1. Sign in to the Okta admin console as a super admin or a read-only admin. The System
   Log can be read with the read-only admin role, so prefer a dedicated service user
   that holds only that role.
2. Go to **Security > API > Tokens** and create a token. Copy it once; Okta does not
   show it again. The token inherits the permissions of the user who created it.
```

Each source becomes a connection. [Connections](../ingestion/connections.md) describes
how to add one in the web app or through the API.

### 2. Check that every source delivers

Run this over the last day:

```query
* | stats count() as events, latest() as last_event by _type | sort -events
```

```text
_type             events  last_event
aws:vpcflow       3382    2026-12-20T13:58:00Z
aws:cloudtrail    1545    2026-12-20T13:58:59Z
k8s:audit         1020    2026-12-20T13:56:23.703Z
zeek:dns          899     2026-12-20T13:57:26.362Z
osquery:results   181     2026-12-20T13:57:30Z
google:workspace  159     2026-12-20T13:31:19.743Z
okta:system       108     2026-12-20T13:58:51.258Z
github:audit      91      2026-12-20T13:55:03.828Z
1password:events  70      2026-12-20T13:31:20.374Z
slack:audit       35      2026-12-20T13:15:49Z
```

One row for each source type, each with an event in the last hour. A source type that
is missing sent nothing. A silent source is the most common failure of any log system,
so Trailgrep also watches for it: each connection learns how often its source sends, and
the system alert `system.source.quiet` goes to your sinks when a connection stays
silent for longer than that. `system.source.auth-failed` does the same when a
credential stops working. `GET /v1/health/sources` lists the state of every connection.
See [Source health](../ingestion/source-health.md).

### 3. Install the shipped rules, in staging

Trailgrep ships 24 rule packs with 999 rules. Do not write rules in week one. Install the
packs for your sources in staging, where a rule records what it finds and sends
nothing:

```bash
trailgrep packs list
trailgrep packs install okta --status staging
```

```text
Installed the pack okta: 66 rules created as staging, 0 updated, 0 unchanged.
```

Repeat for `aws`, `github` and the other packs that match your sources. `trailgrep packs
list` shows each pack with its source types.
[Rule packs](../detections/rule-packs.md) describes upgrades.

### 4. Read what the rules found

After a week, look at what staging recorded. The demo has the equivalent: its rules
raised 165 alerts in 14 days.

| Severity | Alerts |
|---|---|
| critical | 4 |
| high | 19 |
| medium | 23 |
| low | 7 |
| info | 112 |

The four critical ones are all correlation rules, which fire when several other rules
fired for the same person or account:

| Rule | Alert |
|---|---|
| `okta.correlation.multiple-takeover-signals` | Several takeover signals for maya.patel@example.com |
| `correlation.identity.okta-push-fatigue-then-cloud-credential` | maya.patel@example.com approved a push after denials and then created a cloud credential |
| `correlation.github.token-in-two-countries-then-bulk-clone` | dkim-example: token seen in two countries and then many repositories cloned |
| `correlation.kubernetes.privilege-escalation-signals` | system:serviceaccount:ci:deployer triggered 2 Kubernetes privilege escalation alerts |

All 112 `info` alerts come from one rule, `cross.cloud.console-sign-in`, which records
every console sign-in. That is the kind of rule you leave in staging, or keep out of
the paging sink. From the command line:

```bash
trailgrep alerts list --since -14d --severity critical
```

> **Note** The alert counts and titles were read from the demo in the test process. The
> command above was not run.

### 5. Promote a few rules a week

Promote the rules that were quiet or right. A small team that receives thirty new alert
types in one day stops reading all of them.

```bash
trailgrep rules enable okta.mfa-push-denied-then-approved
```

The command answers `Enabled the rule <id>: it is active.` To install a whole pack as
active, pass `--status active` to `trailgrep packs install`. Rules you write yourself go
through the same states; see [Detection engineering](detection-engineering.md).

### 6. Send alerts to where the team already is

A sink delivers alerts. Two are enough to start: a chat channel for everything, and a
paging service for the alerts that should wake someone.

```yaml
name: secops-slack
type: slack
config:
  webhook_url: https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX
```

```yaml
name: oncall
type: pagerduty
config:
  routing_key: 0123456789abcdef0123456789abcdef
min_severity: high
```

A rule that names no sink is offered to every sink, and each sink keeps what passes its
own filters. Here the channel gets every alert and the pager gets `high` and
`critical`. [Sinks](../detections/sinks.md) lists the 14 sink types. Send a test alert
through each one before you rely on it.

### 7. Look at the same things every day

Failed sign-ins by address, over the last 14 days:

```query
_type=okta:system eventType=user.session.start outcome.result=FAILURE | stats count() as failures, dc(actor.alternateId) as users by client.ipAddress | sort -failures | head 5
```

```text
client.ipAddress  failures  users
198.51.100.10     34        18
198.51.100.40     25        10
198.51.100.70     7         3
198.51.100.108    2         1
198.51.100.111    2         1
```

Many users failing from one address is either an office or a password spray. Here the
top three addresses are the company's offices. New credentials and new users in AWS:

```query
_type=aws:cloudtrail eventSource=iam.amazonaws.com eventName=(CreateAccessKey CreateUser CreateLoginProfile AttachUserPolicy PutUserPolicy) not errorCode:* | table _time, eventName, ecs.user.name, sourceIPAddress, responseElements.accessKey.userName
```

```text
_time                 eventName        ecs.user.name           sourceIPAddress  responseElements.accessKey.userName
2026-12-10T04:16:47Z  CreateAccessKey  maya.patel@example.com  203.0.113.66     svc-backup
```

One row in two weeks. Read every row of a query like this: here it is a person creating a
key for a service user, from an address outside the company's ranges.
[Incident response](incident-response.md) starts from that address.

Put the queries you run daily on a dashboard. Trailgrep ships eleven dashboards, among them
`overview`, `identity-sign-ins`, `aws-activity` and `github-activity`. Install one with
`POST /v1/dashboards/builtin/overview/install`, then change it. See
[Dashboards](../dashboards/index.md). A panel keeps its answer for 30 seconds, so a
second viewer within that time costs no search. How long a whole dashboard takes to
answer is not among the measured figures yet; one group-by query is, in the row
`group-by-http` under "Measured figures" on the [use cases](index.md) page.

### 8. Set retention, access and backup

- **Retention** is per index. Keep audit logs for as long as your contracts or your
  auditor require: `trailgrep index create audit-trail --retention-days 400`.
- **People.** Create a named user for each person and do not share the first admin
  key. The built-in role `analyst` suits a teammate who works alerts and cases,
  `reader` suits on-call engineers who only need to look, and `admin` is for the one or
  two people who run the deployment. See
  [Roles and permissions](../admin/roles-and-permissions.md).
- **Sign-in.** Turn on a second factor; see [MFA](../admin/mfa.md). If your identity
  provider offers OpenID Connect, you can sign users in through it; see
  [Single sign-on](../admin/sso.md).
- **Backup.** Back up the data directory. It holds rules, alerts, cases, users and the
  state of the collectors. See
  [Upgrade and backup](../getting-started/upgrade-and-backup.md).

> **Note** The index command was not run for this page.

### 9. When something fires

Open the alert, then follow [Incident response](incident-response.md). Keep the alerts
of one incident, your notes and the pinned evidence in a [case](../triage/cases.md).
When a customer or an auditor asks for evidence, see
[Cloud audit and compliance evidence](compliance-and-audit.md).

## What you get

- The audit logs of your cloud, identity and code systems in one place, searchable for
  as long as you keep them.
- 999 shipped rules to choose from, each with tests, started in staging.
- A warning when a source goes quiet or a credential fails.
- Alerts in your chat and your pager, cases for incidents, and dashboards for the daily
  look.
- Evidence packs for common frameworks, built from the same logs.

## What it costs

Take 20 GB a day of cloud, identity and code audit logs, kept for a year.

- **Self-hosted**, the only way to run Trailgrep today: the software is free. You pay for
  one node (2 vCPU and 8 GB at this volume, by the table in
  [Sizing](../getting-started/sizing.md)) and for storage. On the default `lean` index
  profile the index was 35.6% of the raw size on the one public CloudTrail data set
  that was measured, which makes about 2,600 GB for a year at this volume. You also pay
  with the time of the person who runs it.
- **Hosted list price**, for a service that does not exist yet: 20 GB a day, with the
  index in your own bucket, is $80.83 a month and $969.96 a year on the Startup plan.
  That is the base fee of $20 a month plus $0.10 per GB ingested. At 10 GB a day it is
  $50.42 a month. No GB is free. Users, rules, alerts and searches are not charged.

The figures come from `GET /v1/usage/quote?gb_per_day=20`, which answers for your own
numbers. The list price is a proposal; see
[Usage and cost](../operations/usage-and-cost.md).

## Limits

Be honest with yourself about each of these before you call Trailgrep your SIEM.

- **It is new.** Nothing on this page has been run by a team in production, and the
  results above came from the stand-in engine. See
  [Limits and status](../overview/limits.md).
- **Nobody is on call for it but you.** There is no vendor support and no service
  level. The hosted service is a proposal.
- **Collectors were tested against recorded responses**, not against live vendor
  tenants. If a collector breaks after a vendor change, that source stops until it is
  fixed.
- **The quiet-source alert covers a connection that stops sending.** It does not notice
  one kind of event going missing inside a source that still sends. Keep the query of
  step 2 on a dashboard.
- **Alert delivery was tested against documented request formats**, not against the
  live chat and paging services.
- **Single sign-on is OpenID Connect only.** SAML is not supported, and sign-in was not
  tested with a real identity provider.
- **One server process.** There is no high-availability design. While the server is
  down, nothing is collected or matched; rules matched while ingesting do not catch up
  on what they missed.
- **One organization per deployment.** There are no workspaces for separate tenants.
- **Evidence, not attestation.** The compliance packs collect evidence from your logs.
  Trailgrep itself holds no certification. If a contract requires a SIEM with a named
  attestation, a mature product is the safer answer.
- **Sources outside the list.** A source with no built-in type needs you to write the
  parsing and the field mapping; see [Custom sources](../ingestion/custom-sources.md).

If two or more of these are blockers, run Trailgrep beside a managed product, as in
[SIEM augmentation and cost offload](siem-augmentation.md), or wait.
