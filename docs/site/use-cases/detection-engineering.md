---
title: Detection engineering
description: Take a detection from a hypothesis to an active, tested rule file, backtest it against history, measure it in staging and promote it through a repository.
order: 20
summary: Take a rule from a hypothesis to tested, backtested, staged and active, with the rule in a repository.
persona: Detection engineer
---

# Detection engineering

## Who it is for

Detection engineers, and in smaller teams the security engineer who also answers the
alerts. The reviewer of a rule change is usually the person who will be paged by it.

## The problem

A detection that lives only in a console cannot be reviewed, tested or rolled back. A
detection that was never run against history either never fires or fires every night. A
detection that goes live untested pages someone for a week before it is tuned.
Detection engineering closes those gaps: write the rule as a file, prove with tests
that it fires when it should and stays quiet when it should not, replay it over the
logs you already have, let it run without paging anyone, and keep it in a repository. A
Trailgrep rule is a YAML file with its tests inside, and every step on this page is a
command or a query.

## Before you start

The steps run on the demo data, so you can repeat them. Load it on an install that has
no data yet, and make a folder for your rules:

```bash
trailgrep demo
mkdir my-rules
```

[Demo data](../getting-started/demo-data.md) describes what the demo holds.

> **Note** The query results on this page come from the demo at its default size (about
> 200,000 events over 14 days), loaded on 24 December 2026 into the stand-in search
> engine the tests use, with the clock set to 14:00 UTC on 20 December 2026. They were
> not produced by a real Quickwit node. Each command's output is shown as it was
> printed, unless a note under it says the command was not run.

### Run it yourself

With the demo loaded, these two show what the rule of this page is about.

| Open | Where in the web app | Shows |
|---|---|---|
| Saved query `Demo: large S3 downloads` | **Library**, **Saved queries** | One row: `svc-backup` read 48 objects and 16,950,418,135 bytes from `example-corp-db-backups`. It is the download that steps 1 and 2 find |
| Dashboard `Detections and alerts`, panel **Rules that fired most** | **Dashboards** | What the demo's active rules recorded over the period, by rule |

Through the API the same things are `GET /v1/saved-queries?q=Demo` and
`GET /v1/dashboards`. The names are the ones the demo stores. The web app was not opened
for this page, and the dashboard reads the built-in `_detections` index, which the test
process does not have.

## Steps

The hypothesis: someone who steals a credential that can read the database backups will
download them from outside the company's network.

### 1. See what the behavior looks like in your data

Do not write the rule yet. Count first, over the last 14 days.

```query
_type=aws:cloudtrail eventName=GetObject | stats count() as objects, dc(userIdentity.arn) as principals by requestParameters.bucketName | sort -objects
```

```text
requestParameters.bucketName  objects  principals
example-corp-app-assets       1256     881
example-corp-reports          1215     880
example-corp-data-lake        1196     844
example-corp-uploads          1187     869
example-corp-build-artifacts  1173     860
example-corp-db-backups       48       1
```

Five buckets are read by hundreds of principals. The backup bucket is read rarely, by
one. A rule about a rarely read bucket can be strict.

### 2. Find out who reads it, and from where

```query
_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-corp-db-backups | stats count() as objects, sum(additionalEventData.bytesTransferredOut) as bytes by userIdentity.arn, sourceIPAddress
```

```text
userIdentity.arn                           sourceIPAddress  objects  bytes
arn:aws:iam::123456789012:user/svc-backup  203.0.113.66     48       16950418135
```

In the demo the only reader is the intruder. On your own data this step shows the
restore job and where it runs. Those addresses become the exclusions of the rule: here,
the VPC range `10.0.0.0/8` and `198.51.100.0/24`, the range the demo uses for the
company's offices and staff.

### 3. Write the rule with its tests

One rule per file. The tests are part of the rule: at least one case that must alert and
one that must not. Save this as `my-rules/db-backup-read-from-unknown-address.yaml`.

```yaml
id: docs.aws.db-backup-read-from-unknown-address
name: Database backups read from an address outside the company ranges
description: >
  An object in the database backup bucket was read from an address that is neither inside
  the VPC nor in the office range. Backups are read by the restore job, from inside the
  VPC. Any other reader deserves a look.
severity: high
status: staging
query: |
  _type=aws:cloudtrail eventSource=s3.amazonaws.com eventName=GetObject
    requestParameters.bucketName=example-corp-db-backups not errorCode:*
    not sourceIPAddress=10.0.0.0/8 not sourceIPAddress=198.51.100.0/24
  | stats count() as objects, sum(additionalEventData.bytesTransferredOut) as bytes
      by userIdentity.arn, sourceIPAddress
window: 15m
every: 5m
group_by: [userIdentity.arn, sourceIPAddress]
dedup: 1h
tags: [attack.exfiltration, attack.t1530]
alert:
  title: "{{ userIdentity.arn }} read {{ objects }} backup objects from {{ sourceIPAddress }}"
  fields:
    - {label: Bytes, value: "{{ bytes }}"}
tests:
  - name: fires for a read from an outside address
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventSource: s3.amazonaws.com,
         eventName: GetObject, sourceIPAddress: "203.0.113.66",
         requestParameters: {bucketName: example-corp-db-backups, key: "daily/orders.dump.001"},
         additionalEventData: {bytesTransferredOut: 1048576},
         userIdentity: {arn: "arn:aws:iam::123456789012:user/svc-backup"}}
    expect: {alerts: 1}
  - name: quiet for the restore job inside the VPC
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventSource: s3.amazonaws.com,
         eventName: GetObject, sourceIPAddress: "10.0.4.20",
         requestParameters: {bucketName: example-corp-db-backups, key: "daily/orders.dump.001"},
         additionalEventData: {bytesTransferredOut: 1048576},
         userIdentity: {arn: "arn:aws:iam::123456789012:role/restore-job"}}
    expect: {alerts: 0}
```

How to read it: the query is a filter followed by a count and a sum, which can be kept
up to date event by event. So the rule is matched while events are ingested and does
not search the index every five minutes. `group_by` and `dedup` together mean one alert
per reader and address per hour, however many objects are read.
[Writing rules](../detections/writing-rules.md) is the reference for every key. The id
starts with `docs.` because this is an example; give your own rules your own prefix.

### 4. Validate and test without a server

```bash
trailgrep rules validate my-rules/
trailgrep rules test my-rules/
```

```text
1 rule file checked: 1 valid, 0 not valid.
PASS  docs.aws.db-backup-read-from-unknown-address  'fires for a read from an outside address'
PASS  docs.aws.db-backup-read-from-unknown-address  'quiet for the restore job inside the VPC'
1 rule, 2 tests: 2 passed, 0 failed, 0 errors.
```

`validate` checks the file against the rule format and parses the query. `test` feeds
each test's events to the rule and compares the alerts with `expect`. Neither needs a
server or data. Both exit with status 3 when something fails, which is what a
continuous integration job needs.

### 5. Backtest against history

A rule only sees events that arrive after it is loaded. To learn what it would have
done over the last two weeks, replay it:

```bash
trailgrep rules backtest my-rules/db-backup-read-from-unknown-address.yaml --start -14d --end now
```

On the demo data the backtest reads 48 events. It raises one alert, on 10 December, for
`svc-backup` from `203.0.113.66`, and holds back 4 repeats inside the one-hour dedup.
The first window that fires is 04:10 to 04:25, with the title
"arn:aws:iam::123456789012:user/svc-backup read 7 backup objects from 203.0.113.66". No
other day raises anything. One alert in two weeks, for a real download, is a rule worth
keeping. Fifty is a rule that needs another exclusion before anyone is paged by it.

> **Note** The figures come from the backtest function that the command calls, run in
> the test process on the stand-in engine. The command itself was not run.

Backtests are meant to run for every rule on every change. Two checks of whole rule
packs over past data were timed on a running server on a laptop: see the rows
`hunt-aws` and `hunt-network` under "Measured figures" on the [use cases](index.md)
page. [Check past data against your rules](../detections/retro-hunt.md) describes that
request.

### 6. Load it in staging

Check what a sync would change, then sync the folder:

```bash
trailgrep rules sync my-rules/ --dry-run
trailgrep rules sync my-rules/
```

```text
Dry run of my-rules/: would create 1, update 0 and delete 0 rules; 0 unchanged. Nothing was changed.
  created  docs.aws.db-backup-read-from-unknown-address
Synced my-rules/: 1 created, 0 updated, 0 deleted, 0 unchanged.
  created  docs.aws.db-backup-read-from-unknown-address
```

The source can be a folder, an archive or a Git URL with `--ref` for a branch or tag. A
sync is all or nothing: if a rule in it is invalid or a test fails, no rule changes. It
also deletes rules that an earlier sync created and that are gone from the source,
unless you pass `--no-prune`. Through the API a sync needs the permission
`rules:promote`, because it can make rules active.

> **Note** These two commands were run on an empty data directory, with the folder given
> by its full path. The output above shows the folder as `my-rules/`.

### 7. Measure it in staging

With `status: staging` the rule runs on live data and records each detection in the
built-in `_detections` index. It delivers nothing to a sink. Leave it for a week, then
count:

```query
_index=_detections rule_id=docs.aws.db-backup-read-from-unknown-address | stats count() as detections by status, suppressed, group.sourceIPAddress
```

Decide in advance how many alerts a week this rule may cost, and compare. This query
was parsed and not run for this page: the test process has no built-in indexes.
[The detections index](../system-indexes/detections.md) lists the fields.

### 8. Tune with an exception, or change the rule

There are two ways to make a rule quieter.

- **Change the rule.** Add the exclusion to the query, add a test that proves the
  excluded case stays quiet, and repeat step 4. Do this when the exclusion is part of
  what the rule means.
- **Add an exception.** An exception is a filter kept beside the rule, with a reason
  and an optional expiry. An event that matches it is taken away from the rule. Do this
  for a narrow, named cause that should end, such as a restore drill.

The body of `POST /v1/rules/{id}/exceptions` for a drill that ends in January:

```json
{
  "filter": "userIdentity.arn=arn:aws:iam::123456789012:role/backup-restore-drill",
  "reason": "Restore drill from the recovery site",
  "expires_at": "2027-01-31T00:00:00Z"
}
```

An exception is a filter only: no pipeline stages, no index name, and not a filter that
matches everything. On a rule in `staging` or paused, adding one needs `rules:write`. On
an active rule it needs `rules:promote`, because it takes alerts away from everyone.
Removing one needs `rules:write`. The author is always the caller, and the change is
written to the audit log.
[Tuning and exceptions](../detections/tuning-and-exceptions.md) has the details.

> **Note** This exception was checked with the function the route calls: it compiled,
> and it excluded a row for that role. The route itself was not called.

### 9. Promote it through the repository

Change `status: staging` to `status: active` in the file, have the change reviewed, and
sync again. The file decides. A rule enabled by hand goes back to what its file says on
the next sync, as this sequence on a test data directory shows:

```bash
trailgrep rules enable docs.aws.db-backup-read-from-unknown-address
trailgrep rules sync my-rules/
trailgrep rules list
```

```text
Enabled the rule docs.aws.db-backup-read-from-unknown-address: it is active.
Synced my-rules/: 0 created, 1 updated, 0 deleted, 0 unchanged.
  updated  docs.aws.db-backup-read-from-unknown-address
ID                                            NAME                                                          SEVERITY  STATUS   TYPE       ALERTS 7D  LAST FIRED  ERRORS 24H
docs.aws.db-backup-read-from-unknown-address  Database backups read from an address outside the company...  high      staging  threshold  0          -           0
```

Making a rule active is a promotion and has its own permission. A caller with
`rules:write` can create and change rules in `staging`. When such a caller changes what
an active rule detects, the rule goes back to `staging`. Making a rule active, pausing
an active rule and syncing need `rules:promote`. Give the key of your continuous
integration job a role that holds it, and give it to nobody who should not be able to
page the team. One rule can also be promoted with `POST /v1/rules/{id}/promote`, which
runs the rule's tests first.
[Staging and promotion](../detections/staging-and-promotion.md) describes the states.

### 10. Join alerts with a correlation rule

One alert about a backup download is worth a look. The same principal signing in
without a second factor and then creating a key for another user is worth a page. A
correlation rule fires on a sequence of alerts from other rules, for the same entity.
This one is shipped:

```yaml
id: correlation.aws.console-login-without-mfa-then-access-key
type: correlation
name: "AWS console sign-in without MFA, then an access key created for another user"
severity: critical
status: active
entity: userIdentity.arn
within: 4h
sequence:
  - aws.signin.console-login-without-mfa
  - aws.iam.access-key-created-for-another-user
dedup: 4h
```

The excerpt leaves out the description, the tags and the alert template. Both member
rules have to exist and be loaded. `GET /v1/rules/coverage` groups your rules' `attack.`
tags by tactic, so you can see which techniques have no rule at all.

### 11. Import Sigma rules

If you have Sigma rules, convert them and treat each result as a draft.

```bash
trailgrep rules import-sigma sigma/aws_root_console_login.yml --out my-rules/sigma/
```

```text
wrote my-rules/sigma/sigma.aws-root-account-console-sign-in-5d1c1b7a.yml
converted 1, refused 0
```

The converted rule is in status `staging`, keeps the author, and is marked
`origin: sigma`. Sigma matches text without regard to case, so the converter keeps that
meaning with a `where` stage:

```query
_type=aws:cloudtrail eventSource:"signin.amazonaws.com" eventName:"ConsoleLogin" userIdentity.type:"Root" | where lower(eventSource) == "signin.amazonaws.com" and lower(eventName) == "consolelogin" and lower(userIdentity.type) == "root"
```

A converted rule has no tests. Write them, then run steps 4 to 7 as for any other rule.
[Sigma rules](../detections/sigma.md) lists what converts and what is refused.

> **Note** The command was run on a small Sigma rule written for this page, with full
> paths. The output above shows the paths shortened.

## What you get

- A rule file that carries its own proof: tests that run without a server.
- A replay over the logs you already have, before the rule can page anyone.
- A staging period in which the rule records what it would have sent.
- Exceptions with a reason and an end date, instead of edits nobody remembers.
- A repository as the only way a rule becomes active, with a separate permission for
  that step.

## What it costs

Take 50 GB a day of cloud, identity and code audit logs, kept for 90 days.

- **Self-hosted**, the only way to run Trailgrep today: the software is free. You pay for
  one node (2 vCPU and 8 GB at this volume, by the table in
  [Sizing](../getting-started/sizing.md)) and for object storage. On the default `lean`
  index profile the index was 35.6% of the raw size on the one public CloudTrail data
  set that was measured, which makes about 1,600 GB for 90 days at this volume.
- **Hosted list price**, for a service that does not exist yet: 50 GB a day, with the
  index in your own bucket, is $172.08 a month and $2,064.96 a year on the Startup
  plan. That is the base fee of $20 a month plus $0.10 per GB ingested. Rules,
  backtests and alerts cost nothing extra, however many you have.

The figures come from `GET /v1/usage/quote?gb_per_day=50`, which answers for your own
numbers. The list price is a proposal; see
[Usage and cost](../operations/usage-and-cost.md).

## Limits

- **Not run on a real engine.** The query results and the backtest came from the
  stand-in engine. The time from an event arriving to its alert being delivered has not
  been measured. See [Limits and status](../overview/limits.md).
- **No behavior model.** There is no machine learning and no automatic baseline. A
  baseline is a subquery you write, and a rule with a subquery runs on a schedule, not
  while events are ingested.
- **Sequences inside raw events.** A rule tests one event, or aggregates events per
  group. "A, then B, by the same user" is two rules and a correlation rule, not one
  query.
- **Absence.** A rule reacts to events that match. A connection that goes quiet is
  covered separately, by the system alert `system.source.quiet`. One kind of event
  going missing inside a source that still sends is not covered.
- **Aggregates while ingesting** are limited to `count`, `sum`, `min`, `max`, `dc` and
  `values`. Percentiles and `timechart` make a rule scheduled.
- **Windows** are at most 30 days.
- **After a restart**, a rule matched while ingesting keeps what it counted before the
  stop when the server was down for 30 minutes or less, and starts empty after a longer
  stop. It does not run the evaluations it missed. Scheduled and correlation rules
  catch up for the last day.
- **Backtests read a bounded number of events.** A broad rule over a long range is
  marked truncated; use a shorter range.
- **Sigma.** Not every Sigma rule converts. The converter reports what it refused and
  why.
