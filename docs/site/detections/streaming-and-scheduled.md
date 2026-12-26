---
title: Streaming and scheduled evaluation
description: Tell how a rule will be evaluated from its query, estimate its detection latency, and rewrite a rule so that it can run as a stream.
order: 35
---

# Streaming and scheduled evaluation

Trailgrep evaluates a rule in one of three modes and chooses the mode from the rule's
query. You do not set it. It matters because the mode decides how soon after an event
you can hear about it, and what the rule costs to run.

| Mode | How the rule runs | Reads |
|---|---|---|
| `stream` | Every event is tested against the rule while it is ingested. Matches are counted in per-minute buckets | Events, before they are indexed |
| `scheduled` | The rule's query runs against the index on a timer | The index |
| `correlation` | The detections of the member rules are matched | Stored detections |

[The detection engine](../overview/detection-engine.md) explains the buckets and the
matching. This page is about telling the modes apart and working with them.

## The shortest example

Ask the server which mode a rule gets. `POST /v1/rules/validate` returns the plan
without saving anything, and every stored rule carries `mode` and `mode_reason`. This is
the answer for the grouped threshold rule in [Rule types](rule-types.md):

```json
{
  "valid": true,
  "plan": {
    "mode": "stream",
    "reason": "stream shape: filter, mergeable stats",
    "exact": true,
    "streaming": true,
    "pushdown": false,
    "source_types": ["okta:system"]
  }
}
```

## Which shape gives which mode

A rule runs as a stream when its query is a filter, optionally one or more `where`
stages, optionally one `stats` with `count`, `sum`, `min`, `max`, `dc` or `values`, and
optionally a `where` after it. Everything else is scheduled.

The reasons in this table are the planner's own words for each query.

| Query | Mode | Reason |
|---|---|---|
| `_type=aws:cloudtrail eventName=StopLogging` | stream | stream shape: filter |
| `... eventName=CreateAccessKey` then `where requestParameters.userName != userIdentity.userName` | stream | stream shape: filter, per-event where |
| `... outcome.result=FAILURE` then `stats count() as n by client.ipAddress` then `where n >= 10` | stream | stream shape: filter, mergeable stats |
| The same, starting with `_index=okta-system` | scheduled | the query names indexes with _index |
| `stats avg(...)` | scheduled | the aggregate avg() cannot be merged from per-minute buckets |
| `stats p95(...)` | scheduled | the aggregate percentile() cannot be merged from per-minute buckets |
| `stats sum(bytes * 2)` | scheduled | the aggregate sum() takes an expression |
| `stats dc(a, b)` | scheduled | dc() over several fields is counted in the engine |
| `stats ...` then `sort -n` then `head 5` | scheduled | the stage `sort` runs in the engine |
| `eval a = lower(...)` then `stats count() by a` | scheduled | the stage `eval` runs in the engine |
| `where _time > now() - 60` before `stats` | scheduled | a where before stats calls now() |
| Any query with `let`, a subquery or a lookup table | scheduled | the query uses let |
| A stream shape with `window: 90s` | scheduled | window and every are not whole minutes |
| A stream shape with `window: 2d` | scheduled | the window is longer than a day |

## Detection latency

Latency is the time from an event to its alert. Part of it is outside Trailgrep: the vendor
writes the log file minutes after the event. The part inside Trailgrep depends on the mode.

### Stream rules

An event is tested when it is ingested. The rule is evaluated at every multiple of
`every` on the clock, and the server looks for due rules every 15 seconds.

```text
event ingested ---> next multiple of `every` ---> next server tick ---> detection
                    0 to `every`                   0 to 15 seconds
```

With `every: 1m`, the detection is recorded between a few seconds and about 75 seconds
after the event was ingested. `every` cannot be shorter than one minute for a stream
rule: shorter values make the rule scheduled.

### Scheduled rules

A scheduled rule queries the index, so the event must be searchable first. The
evaluator waits 30 seconds after the end of each window before it runs the query, to
give the search engine time to commit.

```text
event ingested ---> searchable ---> multiple of `every` plus 30 s ---> query runs ---> detection
                    engine commit   0 to `every`                         query time
```

With `every: 5m`, expect up to about 6 minutes plus the query's own run time.

### Correlation rules

A correlation rule is evaluated on its own `every` and reads detections that are
already recorded, so its latency is the latency of its slowest member plus up to one
`every`.

### Measure it

Each detection carries `latency_ms`: the time from the ingest of its newest sample
event to the moment the detection was recorded.

```query
_index=_detections | stats count() as detections, p50(latency_ms) as p50_ms, p95(latency_ms) as p95_ms by mode, rule_id | sort -p95_ms
```

> **Note** The project's target is an alert within 10 seconds of an object's arrival at
> the 95th percentile. That target has not been measured, and with `every: 1m` it cannot
> hold for every event. What you can rely on today is the arithmetic above.

## Late events

Logs do not arrive in order. A file from a slow region can hold events that are 20
minutes old.

- **Stream rules** count an event in the minute of its own `_time`, not the minute it
  arrived. A bucket can change for up to one hour after its minute. When it does, the
  windows that include it are evaluated again at the next tick; a group that already
  fired for that window is not recorded twice. An event more than one hour late, or
  stamped more than one hour ahead, is not counted by stream rules.
- **Scheduled rules** see only what is in the index when the query runs. An event that
  arrives after its window was evaluated is missed by that evaluation. A window longer
  than `every` gives later evaluations a chance to see it.

If a source regularly delivers late, give its rules a `window` that is longer than the
usual delay.

### Backfilled history raises no alerts

The same rules decide what a [backfill](../ingestion/backfill.md) does. Rules run on
events as they arrive and look back one window, so a backfill of old events fills the
index and raises no alerts. This is by design. In a run against the server code, six
failed sign-ins that were two days old were backfilled under an active rule that
matches them: all six became searchable and no alert was raised. A
[backtest](testing-rules.md) of the same rule over that day reported one alert.

Use a backtest to learn what a rule would have found in history. It creates no alert
and notifies nobody.

## A stream rule that was just loaded

The stream matcher sees events from the moment a rule is loaded. A rule created at
10:00 with `window: 1h` has no full hour of buckets until 11:00. Until its buckets cover
the whole window, Trailgrep evaluates the rule with a query against the index instead, so
events that were indexed before the rule existed still count. Detections from that
period carry `mode: scheduled` and have the latency of a scheduled rule.

A restart of the server does not put a rule back into that state. The buckets are
stored in the file `detect.db` in the data directory and read back at the start, so the
rule goes on as a stream. There is one exception: when the server was down for more
than 30 minutes the stored buckets are not used, and the rule starts empty as if it had
just been loaded. The same holds for a rule whose stored buckets cannot be read, and
for a rule whose `query` or `group_by` you changed.

Once the buckets cover the window, a stream rule does not read the index for its
events. It then works the same on every [index profile](../ingestion/index-profiles.md).

## Events that another process wrote

The stream matcher sees the events that the server itself ingests. An index can hold
events it never saw: an ingest node of [Run on several machines](../operations/several-machines.md)
or another server writes to it. A stream rule does not answer "nothing" for those.

Once a minute the server compares, for each index that a stream rule reads and each
minute of `_time`, how many events the matcher was fed with how many the index holds.
That costs one request for the names of the indexes and one search without hits for
each such index, whatever the number of stream rules. When the index holds more:

- Every window that holds such a minute is evaluated with a query against the index.
  Its detections carry `mode: scheduled`.
- A window that was read from the buckets before the events could be seen is evaluated
  again, once.
- The server log names the index, once.
- The rule goes back to its buckets when the numbers are level again.

The comparison looks at the newest 5 minutes each minute, and at every minute that can
still take a late event once every 10 minutes. An event that another process writes
more than 5 minutes after its time is therefore found up to 10 minutes later. Fewer
events in the index than the matcher was fed is no finding: they may not be
searchable yet, or were deleted. When the engine cannot be asked, the stream rules go
on from their buckets, unchecked, until a comparison works again.

## After the server was down

Scheduled and correlation rules evaluate the windows they missed once the server is
back, as far back as a day by default; see
[Catch-up after downtime](rule-health.md).

A stream rule cannot do that. It counts events as they arrive. After a start it
evaluates its newest `window` and does not go back to the evaluation times that passed
while the server was down. Its health says `catch_up.supported: false`. To see what
stream rules would have raised during the gap,
[check past data against your rules](retro-hunt.md) for that time range. With
`open_alerts` the alerts are opened as well.

What the rule counted before the stop is not lost, within limits:

| What happened | What the rule has after the start |
|---|---|
| The server was stopped and started again within 30 minutes | Every bucket it had. It goes on as a stream |
| The server crashed or was killed, and started again within 30 minutes | Its buckets as of the last write. Buckets are written every 15 seconds, so the matches counted after that write are missing |
| The server was down for more than 30 minutes | Nothing. The rule starts empty and its first windows are read from the index, with `mode: scheduled` |

An event that happened during the stop is counted when the server reads it less than
one hour after it happened, as any late event is. After a stop, part of that hour is
already used up, so a source that delivers late can lose events it would otherwise have
counted. [The detection engine](../overview/detection-engine.md) explains this and the
30 minutes under "Across a restart".

## Events that are being deleted

An administrator can [delete selected events](../admin/data-lifecycle.md). The events
are hidden from every search when the request is accepted, and the search engine removes
them later. The rule engine's own searches hide them in the same way, from the same
moment:

- the query of a scheduled rule, and of a stream rule while it still reads the index;
- the history a [first-seen rule](first-seen-rules.md) learns from;
- the sample events an alert takes from the index;
- the windows evaluated after the server was down;
- a check of past data that the rule engine starts itself, for example after a
  threat-intelligence refresh.

So an event whose deletion is pending raises no alert in a scheduled run. When the list
of deletions cannot be read, the run fails instead of reading everything; it is tried
again at the next tick and the failure is in the rule's health.

These searches read what a search reads. A rule whose query names no `_index` reads your
own indexes. It reads a built-in index (`_audit`, `_usage`, `_detections`) only when the
query names it, for example `_index=_audit`.

Alerts that were raised before the deletion keep their copies of the events; see
[Data lifecycle](../admin/data-lifecycle.md).

## Make a rule run as a stream

| The rule is scheduled because | Rewrite |
|---|---|
| It names `_index` | Filter on `_type` instead |
| It computes a field with `eval` before `stats` | Compute the field at ingest with a [transform step](../transform/steps.md), or group by the raw field |
| It uses `avg` | Use `sum` and `count`, and divide in the `where` after `stats` |
| It ends in `sort` and `head` | Use a threshold in `where` and let `group_by` make one alert for each row |
| It reads a lookup table | Mark the events at ingest with a `lookup` or `threat_intel` step and filter on the mark |
| Its window is not whole minutes, or is longer than a day | Use whole minutes; for long windows a scheduled rule is the right tool |

A scheduled rule is not a worse rule. New-value and baseline rules have to read
history, and a rule that runs every 15 minutes over a day costs little. Prefer a stream
when minutes matter.

## Limits

- The server evaluates due rules every 15 seconds. That interval is fixed.
- The 30-second wait of scheduled rules is not a documented setting. Treat it as
  fixed.
- A stream rule keeps up to five sample events for each bucket. The alert shows samples,
  not every matching event; search the index for the rest.
- The buckets of stream rules, with their sample events, are stored in `detect.db`. That
  takes disk space and puts event data into the file and into every backup of it. In one
  run with synthetic events in which 500 rules matched every event twice on average,
  the stored buckets took 32.8 MB after an hour, and 83% of the stored bytes were
  sample events in a shorter run of the same stream. A rule set that matches few events
  stores less; how much less was not measured.
- Stream matching happens inside the server's ingest path. Events that reach the index
  another way, for example from an ingest node, are not counted in the buckets. The
  server finds them by comparing counts once a minute and evaluates their windows with
  a query; see "Events that another process wrote". An event written more than 5
  minutes after its time is found up to 10 minutes later, and each index that a stream
  rule reads costs one search without hits a minute.
- A stream rule counts an event when it arrives. An event that was counted before its
  deletion was asked for stays in the rule's counts until its window has passed, so it
  can still raise an alert during that window. Scheduled rules do not have this limit.
