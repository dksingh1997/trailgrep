---
title: Validate your install
description: Check that events arrive, run your first queries, enable starter detection rules and send a test alert.
order: 50
---

# Validate your install

After you connect a source, check the whole path once: events arrive, queries answer,
a detection rule runs, and an alert reaches a destination. This page walks through
those four checks. Do it once after install and again after each upgrade.

> **Note** Status on 24 December 2026. The `trailgrep` commands on this page were parsed
> with the real argument parser and were not run for this page, because they need a
> running install with data in it. What was run: every query on this page parses and was matched
> against the CloudTrail sample events, and the example rule was loaded and its two
> tests passed with the project's rule checker.

## Check 1: events arrive

Start with the health of the install:

```bash
trailgrep doctor
curl -s http://127.0.0.1:8280/healthz
```

`trailgrep doctor` checks Python, the engine, the data directory and object storage, and
prints a fix for each failed check. `/healthz` answers without authentication when the
server is up.

Then look at the index:

```bash
trailgrep index list
trailgrep index describe cloudtrail
trailgrep fields cloudtrail --start -24h
```

`trailgrep index describe` shows the size, the event count and the time span of the index.
`trailgrep fields` lists the most common fields, which is the quickest way to see that
events were parsed into fields and not stored as one line of text.

Ask for the newest events:

```bash
trailgrep query '_type=aws:cloudtrail' --start -1h --limit 5
```

```query
_type=aws:cloudtrail
```

| What you see | Meaning | What to do |
|---|---|---|
| Events with a recent `_time` | Ingest works | Go on to check 2 |
| No events in the last hour, but events with `--start -7d` | Old files were ingested, new ones are not arriving | Check that ingest is still running with `--watch`, and that the source writes new files |
| No events at all | Nothing was ingested, or the events went to another index | Run `trailgrep index list`. Run the ingest command again and read its output |
| Events without fields such as `eventName` | The files were read as the wrong source type | Ingest again with the right `--source` |

Every event carries a few fields that Trailgrep adds. They help when something looks off:

| Field | Meaning |
|---|---|
| `_time` | Event time, taken from the log record |
| `_ingest_time` | When Trailgrep processed the event. A large gap to `_time` means delay at the source or a backlog |
| `_type` | Source type, for example `aws:cloudtrail` |
| `_file` | The object or file the event came from |

## Check 2: first queries

A query is a filter, optionally followed by stages separated by `|`. Run each of these
with `trailgrep query '<text>' --start -24h` or paste it into the search page.

Find a value anywhere, without naming a field. This one looks for an access key id in
every field of every source:

```query
AKIAIOSFODNN7EXAMPLE
```

Count calls by service over time:

```query
_type=aws:cloudtrail | timechart span=1h count() by eventSource
```

Console sign-ins, by address and result:

```query
_type=aws:cloudtrail eventName=ConsoleLogin
| stats count() as logins by sourceIPAddress, responseElements.ConsoleLogin
```

Everything from one network, across all sources, using a normalized field:

```query
ecs.source.ip:198.51.100.0/24 | stats count() as events by _type, ecs.event.action
```

Failures by source type and user, across all sources:

```query
ecs.event.outcome=failure | stats count() as failures by _type, ecs.user.name | sort -failures
```

Three things to notice:

- `field:value` matches whole words inside the field, without regard to case.
  `field=value` matches the entire value exactly.
- Fields under `ecs.` have the same names in every source, so one query covers
  CloudTrail, Okta and the rest.
- The time range is passed beside the query (`--start`, `--end`), not written in it.

## Check 3: detection rules

### See which rules are loaded

```bash
trailgrep rules list
```

`trailgrep demo` loads the starter rules. On an install without the demo, load the rules
that ship in the repository's `rules/` folder:

```bash
trailgrep rules validate rules/
trailgrep rules test rules/
trailgrep rules sync rules/
```

`validate` checks each file against the rule format and parses its query. `test` runs
the tests that every rule carries. Both work on files and need no running server. They
exit with code `3` when a rule fails, so they fit into a CI job. `sync` loads the
folder into the server.

### Enable a rule

```bash
trailgrep rules enable aws.iam.access-key-created-for-another-user
```

Use an id from `trailgrep rules list`. Enable a few rules that match the sources you
connected. A rule for a source you do not have never fires and tells you nothing.

### Write and test one rule of your own

Save this as `my-rules/root-console-login.yaml`:

```yaml
id: example.aws.root-console-login
name: Console sign-in by the root user
description: >
  The root user of an AWS account signed in to the console. Root has every permission
  and should be used only for the few tasks that need it.
severity: high
status: staging
query: |
  _type=aws:cloudtrail eventName=ConsoleLogin userIdentity.type=Root
window: 15m
every: 5m
group_by: [recipientAccountId]
dedup: 1h
tags: [attack.initial-access, attack.t1078.004]
alert:
  title: "Root console sign-in to account {{ recipientAccountId }} from {{ sourceIPAddress }}"
tests:
  - name: fires on a root sign-in
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:06:19Z", _type: "aws:cloudtrail", eventName: ConsoleLogin,
         userIdentity: {type: Root, arn: "arn:aws:iam::111122223333:root"},
         recipientAccountId: "111122223333", sourceIPAddress: 203.0.113.80}
    expect: {alerts: 1}
  - name: quiet when an IAM user signs in
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:06:19Z", _type: "aws:cloudtrail", eventName: ConsoleLogin,
         userIdentity: {type: IAMUser, arn: "arn:aws:iam::111122223333:user/alice"},
         recipientAccountId: "111122223333", sourceIPAddress: 203.0.113.80}
    expect: {alerts: 0}
```

Then check it and run its tests:

```bash
trailgrep rules validate my-rules/
trailgrep rules test my-rules/
```

The rule starts in `staging`. A staging rule runs and records detections but delivers
to no sink, so you can watch what it would raise before it pages anyone.

See what it would have raised over the last week:

```bash
trailgrep rules backtest my-rules/root-console-login.yaml --start -7d --end now
```

When the result is what you expect, change `status` to `active` and sync the folder.

## Check 4: send a test alert

An alert reaches people through a sink: Slack, PagerDuty, a webhook, Jira, Microsoft
Teams or email.

1. In the web app open **Settings**, then **Sinks**, and add a sink. A webhook to a
   request-inspection page that you control is the simplest first sink.
2. List the sinks to find the id of the new one.
3. Send a test event to it.

```bash
trailgrep sinks list
trailgrep sinks test snk_example
```

Replace `snk_example` with the id from the list. The test sends a fixed sample
detection through the same formatting and delivery code as a real alert. Delivery
retries three times with backoff, and each attempt is recorded.

| What you see | Meaning | What to do |
|---|---|---|
| The message arrives | The sink works | Add the sink's name to the `sinks` list of your rules |
| The command reports an HTTP error from the destination | The URL, token or channel is wrong | Fix the sink's settings and test again |
| The command reports that the secret cannot be read | `TRAILGREP_SECRET_KEY` differs from the one the sink was saved with | Start the server with the original key, or enter the sink's secret again |

To see the whole path with a real alert, wait for an enabled rule to fire, or cause the
event yourself in a test account. Then:

```bash
trailgrep alerts list --since -24h
trailgrep alerts show alr_example
```

Replace `alr_example` with an id from the list. An alert shows the rule, the group it
fired for, and up to five sample events.

## You are done when

- `trailgrep doctor` reports no failed check.
- A query for the last hour returns events from each source you connected.
- `trailgrep rules list` shows the rules you enabled.
- A test event reached your sink.

## Next

- [Sizing](sizing.md), before you add more sources
- [Upgrade and back up](upgrade-and-backup.md)
