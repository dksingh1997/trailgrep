---
title: Detections
description: Find your way around detection rules in Trailgrep, from writing the first rule to keeping hundreds of them healthy.
order: 1
---

# Detections

A detection rule is a saved query that Trailgrep evaluates for you, all the time. When the
query returns rows, Trailgrep records a detection, opens an alert and delivers it to the
sinks you chose. Use detection rules for everything you want to hear about without
searching for it.

Rules are YAML files. You can keep them in git, test them without a server, try them in
staging against live data, and promote them when they are quiet enough.

## The shortest example

```yaml
id: docs.aws.cloudtrail-logging-stopped
name: CloudTrail logging stopped
severity: high
query: _type=aws:cloudtrail eventName=StopLogging
```

Four fields make a rule. This one is evaluated every minute over the last five minutes
and raises one alert when any event matches. Save it with `POST /v1/rules`, or put the
file in your rules repository.

## The path of a rule

```text
write  ->  check and test  ->  staging  ->  promote  ->  active  ->  tune
 YAML      no server needed    records       needs        alerts      exceptions,
                               detections,   rules:promote  go to     noise report
                               alerts nobody               sinks
```

| Step | What you do | Read |
|---|---|---|
| Write | Describe what to find, how often to look and what the alert says | [Writing a rule](writing-rules.md), [Rule types](rule-types.md), [First-seen rules](first-seen-rules.md) |
| Test | Run the rule's inline tests and a backtest over past data | [Testing rules](testing-rules.md) |
| Look back | Run all rules, or some, over a past time range in one request | [Check past data against your rules](retro-hunt.md) |
| Stage | Let the rule run on live data without alerting anyone | [Staging and promotion](staging-and-promotion.md) |
| Tune | Take expected matches away with exceptions, mute a rule for planned work, override its severity; watch the noise report | [Tuning and exceptions](tuning-and-exceptions.md) |
| Change | See who changed a rule and when, and go back to an earlier version | [Version history and revert](staging-and-promotion.md) |
| Operate | Know when a rule stopped running, waits for a table, caught up after downtime or never fires | [Rule health](rule-health.md) |
| Answer | Set how fast alerts must be acknowledged and resolved, and see which are late | [Alert response times](alert-response-times.md) |

## What happens when a rule fires

1. The rule is evaluated at every multiple of its `every`. Rows of the result are
   grouped by `group_by`; each group is one detection.
2. A detection inside the rule's `dedup` period of an earlier one for the same group is
   recorded as suppressed. See [Deduplication and alert grouping](deduplication.md).
3. A detection that is not suppressed, from an `active` rule, opens an alert and is
   delivered to the rule's [sinks](sinks.md) with the text from its `alert` block. See
   [Alert formatting](alert-formatting.md).
4. People work the alert. See [Alerts](../triage/alerts.md) and [Cases](../triage/cases.md).

Every detection, suppressed or not, staging or active, is also written to the
`_detections` index, where you can search it like any log. See
[The detections index](../system-indexes/detections.md).

## How rules are evaluated

Trailgrep reads each rule's query and chooses one of three ways to run it. A rule that is a
filter with simple counting is matched against events while they are ingested. Anything
else runs as a query on a schedule. A correlation rule reads the detections of other
rules. You do not choose the mode, but it decides the latency you can expect. See
[Streaming and scheduled evaluation](streaming-and-scheduled.md), and
[The detection engine](../overview/detection-engine.md) for how it works inside.

## Rules you do not have to write

- **Rule packs.** Trailgrep ships rules for common sources, grouped into packs. Install the
  packs for the sources you connected. See [Rule packs](rule-packs.md).
  [Detection recall](recall.md) measures how many known AWS attack techniques the AWS
  pack detects on public attack logs.
- **Sigma rules.** Import rules in the Sigma format. See [Sigma rules](sigma.md).
- **System rules.** Trailgrep raises detections about its own sources, such as a source
  that went quiet. See [Source health](../ingestion/source-health.md).

## Working as a team

| Topic | Read |
|---|---|
| Keep rules in git and deploy them from CI | [Detection as code](detection-as-code.md) |
| See which ATT&CK techniques your rules cover | [ATT&CK coverage](attack-coverage.md) |
| Separate who may write rules from who may turn them on | [Staging and promotion](staging-and-promotion.md) |
| A full worked example from idea to promoted rule | [Detection engineering](../use-cases/detection-engineering.md) |

## Permissions

| Permission | Allows |
|---|---|
| `rules:read` | Read rules, coverage, the noise report |
| `rules:write` | Create and change rules, run tests and backtests, add exceptions to rules that are not active, remove exceptions |
| `rules:promote` | Make a rule active, pause an active rule, mute an active rule or add an exception to it, delete a rule that is not in staging, sync a repository |
| `alerts:read`, `alerts:write` | Read and work alerts |
| `sinks:read`, `sinks:write` | Read and change sinks |

See [Roles and permissions](../admin/roles-and-permissions.md) and the
[detections API reference](../api/reference/detections.md).

## Limits

- A rule's `window` is at most 30 days, and `every` cannot be longer than `window`.
- A rule alerts on events as they arrive. History that you load with a
  [backfill](../ingestion/backfill.md) raises no alerts, by design. To learn what a
  rule would have raised over history, run a [backtest](testing-rules.md).
- Detection latency for a stream rule is bounded by its `every`, one minute at the
  least. The project's target of a 95th percentile under 10 seconds from object arrival
  to alert has not been measured.
