---
title: Splunk offload
description: Move cloud audit logs out of a Splunk license into Trailgrep, with a step-by-step migration, the built-in SPL translator and a table that maps SPL to Trailgrep queries.
order: 70
summary: Move cloud audit logs out of the license, with a migration path, a translator and a translation table.
persona: Splunk administrator
---

# Splunk offload

## Who it is for

The Splunk administrator and a security engineer, together. The administrator knows
which searches and dashboards read the data. The engineer owns the detections that have
to keep working. Whoever pays for the license sets the deadline.

## The problem

Splunk is licensed by how much you ingest or by how much compute you use. Cloud audit
logs, CloudTrail above all, are large, grow with the cloud estate, and already sit in
S3 as JSON before Splunk reads them. A common outcome is that a large part of the
license goes to logs that are searched during a handful of investigations a year. The
team then filters them, shortens their retention or stops collecting data events, and
each choice removes something an investigator will want later. Offloading means the
audit logs stay in S3 and are indexed by Trailgrep, while Splunk keeps the sources its
apps, dashboards and correlation searches depend on.

This page moves one family of sources out of Splunk. For the general pattern, with any
SIEM, see [SIEM augmentation and cost offload](siem-augmentation.md).

## Before you start

You need the Splunk deployment you are moving from, and a Trailgrep install. To try the
Trailgrep side first, load the demo data on an install that has no data yet:

```bash
trailgrep demo
```

> **Note** The Splunk searches on this page are written from Splunk's public
> documentation. They were not run for this page. Check them in your own deployment. The
> Trailgrep results come from the demo at its default size (about 200,000 events over 14
> days), loaded on 24 December 2026 into the stand-in search engine the tests use, with
> the clock set to 14:00 UTC on 20 December 2026, not from a real Quickwit node. The
> translator output is shown as the translator printed it.

### Run it yourself

With the demo loaded, these two show the CloudTrail data behind the Trailgrep results on
this page.

| Open | Where in the web app | Shows |
|---|---|---|
| Dashboard `AWS activity`, panel **Calls by service** | **Dashboards** | CloudTrail calls by service, which is the question the parity check of step 4 asks |
| Saved query `Demo: AWS changes made by people` | **Library**, **Saved queries** | Write calls that people made through an assumed role, by person and event name: 72 rows. Step 5 translates searches of this shape from SPL |

Through the API the same things are `GET /v1/dashboards` and
`GET /v1/saved-queries?q=Demo`. The names are the ones the demo stores. The web app was
not opened for this page.

## Steps

### 1. Measure what each source type costs you

Run this in Splunk. It reads Splunk's own license log.

```text
index=_internal source=*license_usage.log* type=Usage earliest=-30d@d
| stats sum(b) as bytes by st
| eval GB = round(bytes / 1024 / 1024 / 1024, 1)
| sort - GB
```

What to look for: the source types at the top. Candidates for offload are high in
volume, already delivered to object storage, and structured. `aws:cloudtrail` is the
usual first one, followed by flow logs, DNS logs and WAF logs. Divide the 30-day figure
by 30: that daily volume is the input to "What it costs" below.

### 2. List what Splunk does with that data

Find every saved search that reads the source type. Run this in Splunk too.

```text
| rest /servicesNS/-/-/saved/searches
| search search="*aws:cloudtrail*"
| table title, eai:acl.app, cron_schedule, alert.track, search
```

What to look for: three kinds of search. Scheduled alerts become Trailgrep detection rules
(step 6). Ad hoc and investigation searches become Trailgrep queries (step 5). Searches
that feed a Splunk app, a data model or a report that someone signs are the reason a
source might have to stay. Decide those one by one.

### 3. Index the same bucket with Trailgrep

Splunk's AWS input reads CloudTrail from S3. Trailgrep reads the same objects. Nothing
changes for Splunk at this point. Add the bucket as a storage account, add an index
rule of type `aws:cloudtrail` for the prefix that contains `AWSLogs/`, and let both
systems run. [Ingestion](../ingestion/index.md) has the steps.

For sources that are pushed to Splunk's HTTP Event Collector, Trailgrep has a receiver
that accepts the same format at `/services/collector/event`, with the same
`Authorization: Splunk <token>` header. Point the sender at Trailgrep's address and token;
see [HTTP push](../ingestion/http-push.md).

### 4. Check parity for one full day

Compare counts for yesterday in both systems. In Splunk:

```text
index=aws sourcetype=aws:cloudtrail earliest=-1d@d latest=@d
| stats count by eventSource
| sort - count
```

In Trailgrep, with yesterday as the time range:

```query
_type=aws:cloudtrail | stats count() as events by eventSource | sort -events | head 5
```

On the demo data, over its 14 days, this returns:

```text
eventSource        events
s3.amazonaws.com   10713
kms.amazonaws.com  5060
ecr.amazonaws.com  4597
sts.amazonaws.com  3651
ec2.amazonaws.com  2597
```

What to look for: the same services with the same counts. Small differences come from
files that arrived late. Large differences have three usual causes: an account or
region whose prefix the index rule does not cover, events that Splunk drops at index
time with its own filtering rules, and a time zone mismatch in how "yesterday" was
entered.

### 5. Translate the searches

Trailgrep has a translator for SPL. It is a command, an API route
(`POST /v1/query/translate`) and a tool for AI agents (`translate_query`). Give it a
search:

```bash
python3 -m trailgrep.translate query --from spl --case-sensitive 'index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin "responseElements.ConsoleLogin"=Failure | stats count as failures, dc(sourceIPAddress) as ips by userIdentity.arn | where failures > 5 | sort - failures'
```

```text
note: Translated with case-sensitive matching: `field=value` matches only the spelling written. SPL itself ignores case.
_index=aws _type=aws:cloudtrail eventName="ConsoleLogin" responseElements.ConsoleLogin="Failure"
| stats count() as failures, dc(sourceIPAddress) as ips by userIdentity.arn
| where failures > 5
| sort -failures
```

Three differences cause most of the surprises. The translator handles each one and
tells you in a note.

- **Case.** In SPL, `eventName=consolelogin` matches `ConsoleLogin`. In Trailgrep, `=`
  compares the whole value and is case-sensitive. Without `--case-sensitive` the
  translator keeps SPL's meaning: it filters on the words of the value and adds a
  `where` stage that compares in lower case. That query is correct and slower. With
  the flag it writes plain `=` filters, which match only the spelling you wrote.
- **Time.** In SPL, `earliest` and `latest` are part of the search. In Trailgrep the time
  range is passed next to the query. The translator takes them out and prints them as
  `time range: start=-1d end=now`.
- **Commands with no equivalent.** The translator stops at the first command it cannot
  express, says so, and exits with status 1:

```text
warning: The query stops before `| transaction`: that command and the 1 after it were left out.
not translated: the command `transaction`. Group with `stats earliest() as first, latest() as last, values(...) by <key>`, or write a correlation rule for an ordered sequence.
_index=aws _type=aws:cloudtrail
```

The index name is copied as written (`_index=aws`), so rename it to your Trailgrep index.
Treat every translation as a draft and compare counts, as in step 4.
[Migrating queries](../query/migrating.md) is the reference for the translator, and the
section "SPL to Trailgrep" below maps the constructs by hand.

### 6. Replace the alerts with rules

A Splunk alert is a saved search with a schedule and an action. A Trailgrep rule is a YAML
file with a query, a window and tests. Before you translate an alert, check whether a
shipped rule already covers it. The `aws` pack has 221 rules. Install it in staging, so
that it records detections and sends nothing:

```bash
trailgrep packs install aws --status staging
trailgrep rules list --tag attack.t1562.008
```

This Splunk search alerts when someone stops a trail:

```text
index=aws sourcetype=aws:cloudtrail eventSource=cloudtrail.amazonaws.com
    eventName=StopLogging NOT errorCode=*
| stats count by userIdentity.arn, eventName, sourceIPAddress
```

The shipped rule `aws.cloudtrail.logging-stopped` has the same filter:

```query
_type=aws:cloudtrail eventSource=cloudtrail.amazonaws.com eventName=StopLogging not errorCode:*
```

It raised one alert in the demo: "Logging stopped on
arn:aws:cloudtrail:us-east-1:123456789012:trail/prod-data-events". The rule has no
`stats`. In Splunk the aggregation shaped the alert email. In a Trailgrep rule, `group_by`
and `dedup` decide how many alerts you get, and the alert template decides what they
say. Run the rule in `staging` next to the Splunk alert for two weeks and compare what
each one raised. For an alert no shipped rule covers, translate its search and wrap the
result in a rule file, as in [Detection engineering](detection-engineering.md).

> **Note** The install command was run for the `okta` pack on an empty data directory and
> answered `Installed the pack okta: 66 rules created as staging, 0 updated, 0 unchanged.`
> It was not run for the `aws` pack, and the list command was not run.

### 7. Backfill the history you still need

Splunk holds the past. Trailgrep has only indexed objects written since step 3. Index the
older objects that are still in the bucket. The rule id is the id of the index rule
from step 3.

```bash
trailgrep backfill start --rule RULE_ID --from 2026-01-01T00:00:00Z --to now
trailgrep backfill status
```

What to look for: the backfill's progress and its count of failed objects. Repeat the
parity check from step 4 on a day in the backfilled range. A backfill through the
server uses one worker, so it is slower than the measured ingest runs, which used 8
worker processes. Those figures are under "Performance targets" in
[Limits and status](../overview/limits.md); no figure for one worker is in a result
file.

> **Note** These two commands were not run for this page.

### 8. Cut over

1. Promote the rules from `staging` to `active`.
2. Disable the corresponding Splunk alerts.
3. Disable the Splunk input for the source type. Leave the indexed data in Splunk to
   age out under its retention.
4. If analysts should still see the alerts in Splunk, add a `splunk_hec` sink. It posts
   each alert as one event to Splunk's HTTP Event Collector; see
   [Sinks](../detections/sinks.md).
5. Run the license search from step 1 a week later and confirm the source type is gone
   from the top.

Keep the Splunk input configuration. Re-enabling it is your rollback.

## SPL to Trailgrep

Each row shows one construct. The Trailgrep column was checked with the parser.

### Filters

| SPL | Trailgrep | Note |
|---|---|---|
| `index=aws sourcetype=aws:cloudtrail` | `_index=cloud _type=aws:cloudtrail` | Index names are your own |
| `eventName=ConsoleLogin` | `eventName=ConsoleLogin` | Whole value. Case-sensitive in Trailgrep |
| `eventName=consolelogin` | `eventName:consolelogin` | `:` matches tokens and ignores case |
| `eventName IN (CreateUser, CreateAccessKey)` | `eventName=(CreateUser CreateAccessKey)` | A group of alternatives |
| `eventName=Describe*` | `eventName=Describe*` | Prefix match on the whole value |
| `userAgent="*aws-cli*"` | `userAgent:aws-cli` | Token match instead of substring |
| `errorCode=*` | `errorCode:*` | Field exists |
| `NOT errorCode=*` | `not errorCode:*` | Field is missing |
| `errorCode!=AccessDenied` | `errorCode!=AccessDenied` | Also true when the field is missing, in Trailgrep |
| `sourceIPAddress="198.51.100.0/24"` | `sourceIPAddress=198.51.100.0/24` | CIDR works on any field that holds an address |
| `"AKIAIOSFODNN7EXAMPLE"` | `AKIAIOSFODNN7EXAMPLE` | A bare term searches every field |
| `"failed authentication"` | `"failed authentication"` | A phrase: the words must be adjacent |
| `A OR B`, `A AND B`, `NOT A` | `A or B`, `A and B`, `not A` | Keywords are case-insensitive in Trailgrep |
| `earliest=-24h latest=now` | `--start -24h --end now` | Outside the query text |

### Stages

| SPL | Trailgrep | Note |
|---|---|---|
| `stats count by eventName` | `stats count() by eventName` | Aggregates take parentheses |
| `stats count` | `count` | |
| `stats dc(sourceIPAddress) as ips by eventName` | `stats dc(sourceIPAddress) as ips by eventName` | |
| `stats count as n, dc(eventName) as kinds` | `stats count() as n, dc(eventName) as kinds` | Separate aggregates with commas |
| `stats values(eventName) as names` | `stats values(eventName) as names` | Up to 100 values in Trailgrep |
| `stats earliest(_time) as first, latest(_time) as last` | `stats earliest() as first, latest() as last` | No argument |
| `stats perc95(bytes)` | `stats p95(bytes)` | |
| `stats count(eval(isnotnull(errorCode))) as errors` | `stats count(errorCode) as errors` | `count(f)` counts events that have the field |
| `timechart span=1h count by eventName` | `timechart span=1h count() by eventName` | Fixed spans only |
| `top limit=20 eventName` | `top 20 eventName` | |
| `rare eventName` | `rare eventName` | |
| `sort - count` | `sort -count` | No space after the minus |
| `head 10` | `head 10` | |
| `table _time, eventName, sourceIPAddress` | `table _time, eventName, sourceIPAddress` | |
| `fields - userAgent` | `fields - userAgent` | |
| `rename sourceIPAddress as src` | `rename sourceIPAddress as src` | |
| `dedup sourceIPAddress` | `dedup sourceIPAddress` | |
| `where count > 5` | `where count > 5` | |
| `search errorCode=*` after a pipe | `where errorCode:*` | `where` accepts filter terms |
| `eval kind=if(isnull(errorCode), "ok", "error")` | `eval kind = if(isnull(errorCode), "ok", "error")` | |
| `rex field=userAgent "^(?<tool>[^/]+)"` | `rex userAgent "^(?<tool>[^/]+)"` | |
| `lookup accounts account_id as recipientAccountId OUTPUT owner` | `lookup accounts account_id as recipientAccountId output owner` | Upload the CSV as a lookup table first |
| `spath` | Not needed | Nested JSON is addressed by dotted path |
| A subsearch in square brackets | A subquery in double braces, and `in` | See the first example below |
| `transaction`, `eventstats`, `streamstats`, `append`, `map` | No equivalent | Rewrite, or leave the search in Splunk |
| Macros, data models, `tstats` | No equivalent | Trailgrep has no acceleration layer to configure |

### Two more translations

Both Trailgrep queries below are the translator's output with `--case-sensitive`. They were
parsed. They were not run on data, and neither Splunk search was run.

**A subsearch: activity by users created in the last seven days.** In Splunk:

```text
index=aws sourcetype=aws:cloudtrail
    [ search index=aws sourcetype=aws:cloudtrail eventName=CreateUser earliest=-7d
      | rename requestParameters.userName as userIdentity.userName
      | fields userIdentity.userName ]
| stats count by userIdentity.userName, eventName
| sort - count
```

In Trailgrep, the subsearch becomes a subquery. `earliest=` at the start of a subquery sets
the subquery's own range:

```query
_index=aws _type=aws:cloudtrail userIdentity.userName in {{ earliest=-7d _index=aws _type=aws:cloudtrail eventName="CreateUser" | rename requestParameters.userName as userIdentity.userName | fields userIdentity.userName }}
| stats count() by userIdentity.userName, eventName
| sort -count
```

The translator adds a note that the set holds at most 10,000 values.

**An hourly error rate.** In Splunk:

```text
index=aws sourcetype=aws:cloudtrail eventSource=s3.amazonaws.com
| timechart span=1h count as calls, count(eval(isnotnull(errorCode))) as errors
| eval error_pct = round(100 * errors / calls, 1)
```

In Trailgrep:

```query
_index=aws _type=aws:cloudtrail eventSource="s3.amazonaws.com"
| timechart span=1h count() as calls, count(not isnull(errorCode)) as errors
| eval error_pct = round(100 * errors / calls, 1)
```

## What you get

- The audit logs searchable in place, in your own bucket, without a per-GB license on
  top of them.
- A first draft of every search, from the translator, with a note for each change of
  meaning.
- Shipped rules for the common cloud detections, so that most alerts are installed and
  not rewritten.
- A rollback: the Splunk input, disabled and not deleted.

## What it costs

Take 250 GB a day of CloudTrail moved out of the Splunk license, kept for a year.

- **Self-hosted**, the only way to run Trailgrep today: the software is free. You pay for
  one node (4 vCPU and 16 GB at this volume, by the table in
  [Sizing](../getting-started/sizing.md)) and for object storage. On the default `lean`
  index profile the index was 35.6% of the raw size on the one public CloudTrail data
  set that was measured, which makes about 32,500 GB for a year at this volume.
- **Hosted list price**, for a service that does not exist yet: 250 GB a day, with the
  index in your own bucket, is $780.42 a month and $9,365.04 a year on the Startup
  plan. That is the base fee of $20 a month plus $0.10 per GB ingested. Nothing else is
  charged: not searches, users or rules.

The figures come from `GET /v1/usage/quote?gb_per_day=250`, which answers for your own
numbers. The list price is a proposal; see
[Usage and cost](../operations/usage-and-cost.md). What you save is the license volume
you free, less this. The first number is in your contract, and this page cannot know
it.

## Limits

- **Sources that Splunk apps depend on.** If an app, a data model or a risk-based
  alerting setup reads the source, moving it breaks that content. Leave it.
- **Searches that use `transaction`, `streamstats` or data models.** They have no
  equivalent. A few can be rewritten with `stats`. The rest stay in Splunk.
- **One search across both systems.** There is no Splunk app that runs Trailgrep queries
  from SPL. An analyst pivots by copying a value from one system to the other.
- **Field names from Splunk's Common Information Model.** `src_ip` and `user` are
  aliases that Splunk adds. Trailgrep keeps CloudTrail's own names and adds the `ecs`
  fields. Translate aliases back to source fields.
- **The translator was tested on SPL text, not against Splunk.** No translated query
  was compared with a Splunk result. Compare counts yourself.
- **Not measured at this volume.** No benchmark has run Trailgrep at 250 GB a day, and
  search latency on a real engine has not been measured. The `splunk_hec` sink and the
  receiver for Splunk's collector format have not been used with a live Splunk.
- **Maturity.** Splunk is a mature product and Trailgrep is new. Keep the rollback from
  step 8 available until you have been through an incident on the new setup. See
  [Limits and status](../overview/limits.md).
