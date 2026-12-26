---
title: The detection engine
description: Learn how a rule is evaluated, when it alerts, how late events and repeats are handled, and how detection latency is measured.
order: 4
---

# The detection engine

A detection rule is a query that should return nothing. When it returns a row, Trailgrep
records a detection and delivers an alert. Rules are matched while events are ingested,
so an alert does not wait for the index. Read this page when you need to predict when a
rule fires, why it fired twice, or why it did not fire for an event that arrived late.

## The shortest example

One rule per YAML file. This one looks for one address failing to sign in to several
Okta accounts. It is an example written for this page, which is why its id starts with
`docs.`. The shipped rule for the same technique is `okta.password-spray-single-source`,
in `rules/okta/` of the repository.

```yaml
id: docs.okta.failed-sign-ins-across-users
name: Failed Okta sign-ins to several accounts from one address
description: >
  One client address failed to sign in to several different accounts inside ten
  minutes. This is the shape of password spraying. Tune both thresholds to your
  organization before you make the rule active.
severity: medium
status: staging
query: |
  _type=okta:system eventType=user.session.start outcome.result=FAILURE
  | stats count() as failures, dc(actor.alternateId) as users by client.ipAddress
  | where failures >= 5 and users >= 3
window: 10m
every: 1m
group_by: [client.ipAddress]
dedup: 1h
tags: [attack.credential-access, attack.t1110.003]
sinks: [secops-slack]
alert:
  title: "{{ client.ipAddress }} failed to sign in to {{ users }} Okta accounts"
  fields:
    - {label: Failures, value: "{{ failures }}"}
tests:
  - name: fires for five failures across three users
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: alice@example.com}, client: {ipAddress: 203.0.113.80}}
      - {_time: "2026-12-20T10:02:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: alice@example.com}, client: {ipAddress: 203.0.113.80}}
      - {_time: "2026-12-20T10:03:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: bob@example.com}, client: {ipAddress: 203.0.113.80}}
      - {_time: "2026-12-20T10:04:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: bob@example.com}, client: {ipAddress: 203.0.113.80}}
      - {_time: "2026-12-20T10:05:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: carol@example.com}, client: {ipAddress: 203.0.113.80}}
    expect: {alerts: 1}
  - name: quiet when one user mistypes a password
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: alice@example.com}, client: {ipAddress: 198.51.100.24}}
      - {_time: "2026-12-20T10:02:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: alice@example.com}, client: {ipAddress: 198.51.100.24}}
    expect: {alerts: 0}
```

Save it as `my-rules/failed-sign-ins-across-users.yaml`. Check the file and run its tests
without a server:

```bash
trailgrep rules validate my-rules/failed-sign-ins-across-users.yaml
trailgrep rules test my-rules/failed-sign-ins-across-users.yaml
```

```text
1 rule file checked: 1 valid, 0 not valid.
PASS  docs.okta.failed-sign-ins-across-users  'fires for five failures across three users'
PASS  docs.okta.failed-sign-ins-across-users  'quiet when one user mistypes a password'
1 rule, 2 tests: 2 passed, 0 failed, 0 errors.
```

> **Note** Both commands were run on a copy of this rule when this page was written, and
> the output above is theirs. No server and no search engine were running.

## When a rule fires

- A rule fires when its query returns at least one row.
- With `group_by`, each distinct group value among the rows is a separate alert. Without
  it, a rule produces one alert per evaluation.
- `window` is how far back each evaluation looks. `every` is how often the rule is
  evaluated. `every` cannot be longer than `window`. A window can be up to 30 days.
- A rule in `staging` runs and records detections but delivers to no sink. Use it to
  measure noise before you turn a rule on. A `paused` rule does not run.
- Moving a rule from `staging` to `active` is an explicit promotion. It needs the
  `rules:promote` permission, which is separate from the permission to write rules.

## Two ways to evaluate a rule

Trailgrep chooses the mode for each rule from the shape of its query.

| Mode | Rule shape | How it runs |
|---|---|---|
| Stream | A filter, optionally `where`, optionally followed by one `stats` with `count`, `sum`, `min`, `max`, `dc` or `values`, optionally a final `where` | Matched in the ingest workers, before the event is indexed |
| Scheduled | Everything else: `sort`, `timechart`, `lookup`, `join`, subqueries, other aggregates | Run as a normal query over the window, every `every` |

A rule of the stream shape still runs as a scheduled rule when its `window` is longer
than one day, or when `window` or `every` is not a whole number of minutes.

Both modes write detections to the same store and share de-duplication and delivery.
The detection record says which mode produced it in its `mode` field.

## Streaming match at ingest

Each ingest worker holds a compiled filter for every streaming rule. It tests each event
against all of them before the event is sent to the engine. The filter is the same
matcher that defines what a search query means, so a rule and a search with the same
text select the same events.

A `where` that comes before `stats` is a test on a single event, so it runs with the
filter. The example rule above has none. The rule in
[How it works](how-it-works.md) has one, comparing two fields of the same event.

## Rollup windows

Matches are not kept one by one. They are folded into per-minute buckets.

- A bucket is keyed by the rule, the group value and the minute of the event's `_time`.
- It holds partial aggregates that can be merged (a count, a sum, a minimum, a set of
  distinct values) and up to five sample events.
- Every `every`, the evaluator merges what falls inside `window`, runs the rest of the
  pipeline on the merged row in memory, and emits a detection for each row that
  remains.

```text
minute of _time   10:00   10:01   10:02   10:03   10:04   10:05
failures bucket   [ 2 ]   [ 0 ]   [ 7 ]   [ 4 ]   [ 9 ]   [ 1 ]      one row per rule and group

evaluated 10:05     └─────────── window 5m ───────────┘              merged: 22
evaluated 10:06             └─────────── window 5m ───────────┘      merged: 21
```

The cost of an evaluation does not depend on the number of events that matched.
Because buckets are keyed by event time, the answer does not depend on the order in
which files arrive.

### The rollup tree

A ten-minute window is ten buckets for each group. A 24-hour window is 1,440, and a
rule with `every: 1m` would merge all of them every minute. So the minute buckets of a
rule are the leaves of a tree with six node sizes. A larger node holds what the nodes
below it hold, already merged.

| Node size | Merged from | Starts at, in UTC |
|---|---|---|
| 1 minute | The events of that minute | Every minute |
| 5 minutes | 5 nodes of 1 minute | Minute 00, 05, 10 and so on |
| 15 minutes | 3 nodes of 5 minutes | Minute 00, 15, 30 and 45 |
| 1 hour | 4 nodes of 15 minutes | Every full hour |
| 6 hours | 6 nodes of 1 hour | 00:00, 06:00, 12:00 and 18:00 |
| 1 day | 4 nodes of 6 hours | 00:00 |

A window is answered from the fewest nodes that cover it exactly: the largest nodes
that fit inside it, and smaller ones at both ends. The window does not have to start or
end where a node does. This is a 24-hour window evaluated at 10:07 UTC:

```text
from 10:07 yesterday                                                       to 10:07 today
| 3 x 1m | 1 x 5m | 3 x 15m | 1 x 1h | 2 x 6h | 1 x 6h | 4 x 1h | 1 x 5m | 2 x 1m |
  10:07    10:10    10:15     11:00    12:00    00:00    06:00    10:00    10:05

18 nodes are read in place of 1,440 minute buckets
```

| Window | Nodes read, at most | Minutes in the window |
|---|---|---|
| 5 minutes | 5 | 5 |
| 1 hour | 10 | 60 |
| 6 hours | 15 | 360 |
| 24 hours | 18, and 1 when the window starts at midnight UTC | 1,440 |

A window of any other length reads at most 34 nodes, plus one for each whole UTC day
inside it.

- **The answer is the same.** A window read from the tree gives the counts, distinct
  counts, minimums, maximums, value lists and sample events that merging every minute
  bucket gives. One difference is possible. A `sum` over numbers that are not whole is
  added in a different grouping, so it can differ in its last digits. A sum of whole
  numbers is exact.
- **Late events.** When a late event changes a minute, the larger nodes that contain
  that minute are thrown away. They are merged again the next time a window needs them,
  so no window is answered from a node that is out of date.
- **Built when needed.** A larger node is merged the first time a window reads it. A
  rule with a ten-minute window never builds an hour node.
- **UTC.** Nodes are aligned to UTC, not to your local day. That changes how many nodes
  a window reads. It never changes the answer.

### What a rule keeps

A rule keeps the minute buckets that one of its windows can still need:

- its `window`, counted as one hour when it is shorter,
- plus one more hour, in which late events are still accepted,
- plus two minutes.

A rule with a ten-minute window keeps a little over two hours of minutes. A rule with a
24-hour window keeps a little over 25 hours. On every tick, older minutes are dropped,
and so is every larger node that reaches back before them.

Memory is bounded by the number of streaming rules, times the group values that
matched, times the minutes in that span. The tree adds at most five larger nodes for
each minute that had a match. A larger node does not copy sample events, and its
aggregates are never larger than those of the minutes it was merged from.

### Across a restart

The minute buckets are also written to the file `detect.db` in the data directory, so a
restart does not empty them.

- **What is written.** The minute buckets, and the `_id` values of the events counted in
  the minutes that can still receive a late event. The larger nodes are not written.
  The first window read after a start merges them again.
- **When.** At the end of every evaluation tick, which the server runs every 15
  seconds, the minutes that changed are written in one transaction. The server writes
  once more when it stops, and again a moment after any event that a collector still
  hands over while the server shuts down.
- **After a start.** The buckets are read back before the first event is counted and
  before the first evaluation. Minutes that a rule can no longer need are not read, and
  the next tick deletes them from the file.
- **Replayed events.** A collector can deliver an event a second time after a restart.
  An event with an `_id` that was counted before the restart is recognized and is not
  counted twice. An event without an `_id` cannot be recognized, as before.

What a streaming rule loses depends on how the server went down:

| What happened | What is lost |
|---|---|
| The server was stopped with Ctrl-C or `SIGTERM` and started again within 30 minutes | Nothing that was counted |
| The server crashed, was killed or lost power, and started again within 30 minutes | The matches counted after the last write. While writes succeed, that is at most 15 seconds of matches, plus the time the last tick took |
| The server was down for more than 30 minutes | Every stored bucket. Each streaming rule starts empty |
| The rule's `query` or `group_by` was changed | The buckets of that rule. It starts empty, as it does when you change it on a running server |

- **After a crash, the events are not lost, but a match can be.** The events are in the
  index, or the collector reads them again and they are counted then. An event that was
  indexed and counted in the last seconds before the crash is not counted again, and a
  streaming rule that goes on from its buckets does not read the index. A window that
  holds that minute can be short by those matches. To check, run
  `trailgrep rules backtest <path> --start <t> --end <t>` over the minutes before the
  crash.
- **Why 30 minutes.** A streaming rule counts an event that reaches it less than one
  hour after the event happened. A stop uses up part of that hour for the events that
  happened during the stop. Stored buckets are used only while half of it is left.
  After a longer stop too many of those events would be refused as late, and the
  buckets could not be made complete. A rule that starts empty is evaluated by a query
  against the index until its buckets cover its window again, and its detections say
  `mode: scheduled` during that time.
- **Slow sources lose part of their hour.** After a stop that does restore, an event
  is still counted only if the server reads it less than one hour after it happened.
  Take a source that delivers 40 minutes late and a stop of 25 minutes. An event that
  was delivered just as the server stopped is 65 minutes old when the server reads it,
  and is refused. Use a scheduled rule for a source like that.
- **Power loss.** A write is one SQLite transaction, followed by a checkpoint that
  syncs the file. This relies on SQLite and on a disk that honors a sync. It was tested
  by cutting the end off the write-ahead log, not by cutting power.
- **A file that cannot be read or written.** When `detect.db` cannot be opened, the
  server says so in its log and keeps everything in memory. When the stored rows of one
  rule cannot be read, that rule starts empty and the others are not affected. When a
  write fails, the server says so in its log, keeps the buckets in memory and tries
  again on the next tick.

> **Note** The restart behavior was tested by driving the detection service the way the
> server does: start, tick and stop it, then start a second service on the same data
> directory, also on a copy of the files as a crash leaves them. It was not tested by
> stopping, killing and starting a real server process.

### What the tree and the stored buckets cost

Both figures come from synthetic events on one laptop with 14 cores, 48 GB of RAM and a
local SSD, with Python 3.9.6 and SQLite 3.43.2. Other work was running on the laptop at
the time, so read the times as rough. The commands need no server and no network.

```bash
PYTHONPATH=src python3 -m trailgrep.detect.bench --windows --groups 10 --days 30
```

One rule with `count`, `dc`, `sum` and `max` by one field. There are 10 group values,
and each one matches once in every minute of the period, which is the most a window
can hold. The times are for one evaluation of the window.

| Window | Merging every minute bucket | From the tree | First read after a start |
|---|---|---|---|
| 24 hours ending 10:07 UTC | 1,440 buckets per group, 49.5 ms | 18 nodes, 0.55 ms | 35.7 ms |
| 24 hours ending at midnight UTC | 1,440 buckets per group, 50.3 ms | 1 node, 0.13 ms | 35.4 ms |
| 30 days ending 10:07 UTC | 43,200 buckets per group, 1,503 ms | 47 nodes, 3.9 ms | 1,527 ms |
| 30 days ending at midnight UTC | 43,200 buckets per group, 1,448 ms | 30 nodes, 2.4 ms | 1,489 ms |

- **From the tree** is what a rule with `every: 1m` pays. For the windows that end at
  10:07 it is the median of 20 evaluations, each one minute after the one before, with
  the events of that minute counted in between. For the windows that end at midnight it
  is a second read of the same window. Four runs gave 0.50 to 0.55 ms for the 24-hour
  window and 2.3 to 3.9 ms for the 30-day window.
- **First read after a start** merges every larger node the window needs, because none
  is stored. In this run it took 0.7 to 1.03 times as long as merging every minute
  bucket once.
- **More groups cost more in both columns.** With 100 group values over 3 days
  (`--groups 100 --days 3`), the 24-hour window ending 10:07 took 480 ms from the
  minute buckets and 7.1 ms from the tree.
- **The 30-day rows call the matcher directly.** A rule cannot ask for them, because a
  rule with a window longer than one day runs as a scheduled rule.

```bash
PYTHONPATH=src python3 -m trailgrep.detect.bench --state
```

500 streaming rules read 200,000 events from 200 actors, spread evenly over 60
minutes. The events are 72.7 MB as JSON lines. The buckets are written every 15
seconds of event time, as the server does.

| Measure | Value |
|---|---|
| Matches | 412,331, in 27,788 pairs of rule and group value and 248,041 minute buckets |
| Stored buckets in `detect.db` | 32.8 MB |
| The same, as a share of the events as JSON lines | 45% |
| One write | median 31 ms, longest 229 ms |
| Reading the buckets back at a start | 2.8 s |

Read the share with care. Most of the stored bytes are sample events: 83% in a shorter
run of the same stream, measured by encoding the same buckets with and without their
samples. In this rule set every event matches two rules on average. 25 of the 500
rules match most events of their source type, and those 25 hold 74% of the bytes in
the stored buckets. A rule set in which most events match no rule stores less. How much
less was not measured. The run is also shorter than the two hours these rules keep. A
run of 150 minutes at the same rate (`--state --events 500000 --minutes 150`) ended
with 64.5 MB, which is what a server that keeps running holds for this stream.

## Scheduled rules

A rule that the streaming matcher cannot handle is run through the same executor as a
search, over the range from `now - window` to `now`, every `every`.

A scheduled rule sees an event only after it is searchable, which is after the engine
commits. It also costs a query per evaluation. Prefer a shape that can stream when the
rule runs every minute. Keep scheduled rules for baselines and joins, and give them a
longer `every`.

This rule has to be scheduled, because it compares against a subquery:

```yaml
id: docs.aws.console-login-from-new-address
name: Console sign-in from an address not seen in 30 days
severity: low
status: staging
query: |
  let known = {{ earliest=@start-30d latest=@start _type=aws:cloudtrail eventName=ConsoleLogin
                 | stats count() by sourceIPAddress | fields sourceIPAddress }};
  _type=aws:cloudtrail eventName=ConsoleLogin responseElements.ConsoleLogin=Success
    not sourceIPAddress in $known
  | stats count() as sign_ins, earliest() as first_seen by userIdentity.arn, sourceIPAddress
window: 1h
every: 15m
group_by: [userIdentity.arn]
dedup: 1d
tags: [attack.initial-access, attack.t1078.004]
```

## Late data

Logs do not arrive in order. A vendor can deliver an event many minutes after it
happened.

- A bucket can change for up to one hour after its minute. When a late event lands in
  an old bucket, every window that contains that minute is evaluated again.
- If the rule now fires for a window in which it did not fire before, a detection is
  recorded. If it had already fired for the same group, de-duplication stops a second
  alert.
- An event that arrives more than one hour late is still indexed and searchable. It is
  not counted by streaming rules.

If a source is regularly more than an hour late, use a scheduled rule with a window
long enough to cover the delay.

## De-duplication

Overlapping windows would otherwise alert again every minute while a condition holds.

- The de-duplication key is the rule id and the group value.
- A detection that falls inside the `dedup` period of an earlier detection with the
  same key is recorded with `suppressed: true` and is not delivered.
- `dedup` defaults to the rule's `window`.

Suppressed detections are still in the detections index, so you can count how often a
condition kept recurring:

```query
_index=_detections suppressed=true
| stats count() as repeats by rule_id
| sort -repeats
```

A high count means the rule's `dedup` period is hiding a condition that persists. Look
for rules that would be better as a single long-running alert.

## Exceptions

An exception is a filter that is subtracted from a rule. Use it to silence one known
cause without rewriting the rule.

- A rule has a list of exceptions. Each one is a filter in the query language, with
  an author, a reason and an optional expiry.
- Every exception is combined onto the rule's filter with `and not`. An event that
  matches any exception is not counted by the rule.
- In the alert queue, "Tune rule" opens a new exception that is filled in from the
  alert's group value.

For the Okta rule above, this exception filter leaves out a vulnerability scanner that
signs in from a known address:

```query
client.ipAddress=198.51.100.77
```

An exception is the right tool for a narrow, named cause. If you need many of them,
the rule's own filter is wrong. Change the rule.

## Correlation rules

A correlation rule does not read logs. It reads earlier detections, and fires when
several rules fired for the same entity inside a time span.

This is the shipped rule `correlation.aws.console-login-without-mfa-then-access-key`
(`rules/correlation/aws-console-without-mfa-then-access-key.yaml` in the repository),
without its description, alert text and investigation notes:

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

- `entity` is the field whose value the member detections must share.
- `sequence` requires the member rules to fire in the stated order. Use `all_of` for any
  order, or `any_of` with a `count` to require some number of a list of rules.

## How latency is measured

There are three delays between something happening and you hearing about it. Only some
of them belong to Trailgrep.

| Delay | From, to | Who controls it |
|---|---|---|
| Source delay | The action happens, the log reaches object storage | The vendor |
| Ingest delay | The object lands, a worker processes the event | Trailgrep: how new objects are found (listing or bucket notifications), and worker capacity |
| Detection delay | The worker processes the event, the detection is recorded | Trailgrep: the rule's `every` |

Each detection record carries `latency_ms`. It is the time from the `_ingest_time` of
the newest sample event to the moment the detection was recorded. It measures the
detection delay only. It does not include the source delay, the ingest delay or the
delivery to a sink.

To see it per rule:

```query
_index=_detections mode=stream
| stats count() as detections, p50(latency_ms) as p50_ms, p95(latency_ms) as p95_ms by rule_id
| sort -p95_ms
```

What to look for: with `every: 1m`, a streaming rule's `latency_ms` should stay below
about one minute. A rule far above that is waiting on something other than its
schedule.

Benchmark B6 measures the longer span, from the event landing in object storage to the
alert being delivered, together with recall on labeled attacks. Its targets are a 95th
percentile under 10 seconds and recall over 90% on covered techniques.

- **Recall was measured** on the public Stratus Red Team detonation logs: 36 of 36 AWS
  techniques raised a detection, with the 221 rules in `rules/aws`. The table of
  techniques and rules is `bench/results/recall-stratus.md` in the repository. This is
  one data set of known attacks. It says nothing about attacks the rules were not
  written for.
- **The latency target has not been measured.**

> **Note** A rule evaluated once a minute cannot alert within 10 seconds of every
> event. The benchmark report has to state the `every` value it used.

## Alerts about Trailgrep itself

A rule cannot fire on events that never arrive. Trailgrep watches its own connections for
that case.

- Each connection has an expected cadence. It is learned from the connection's first
  week and can be edited.
- When a connection is quiet for longer than expected, Trailgrep raises the system alert
  `system.source.quiet` through the normal sinks.
- Repeated authentication failures on a connection raise `system.source.auth-failed`.

These are not rules you write. They are part of connection health.

## Delivery

A detection that is not suppressed, from a rule that is `active`, is delivered to the
rule's sinks. There are 14 sink types, among them Slack, PagerDuty, Jira, Teams, email
and a signed webhook. A failed delivery is retried three times by default, with a pause
that starts at one second and doubles up to 30 seconds. Each attempt is recorded, and a
slow sink never blocks evaluation. See [Sinks](../detections/sinks.md).

## What to know before you rely on it

- **A streaming rule sees events from the moment it is loaded.** It matches at ingest,
  so it has nothing to say about events indexed earlier. Use
  `trailgrep rules backtest <path> --start <t> --end <t>` to see what a rule would have
  raised on history.
- **Rules run as the system.** A rule is not limited by the data scope of the person
  who wrote it. Anyone who can make a rule active can make events from any index appear
  in an alert. See the [Security model](security-model.md).
- **Restarts.** The buckets of a streaming rule are stored in `detect.db` and read back
  after a restart, unless the server was down for more than 30 minutes. A crash can lose
  the matches of its last 15 seconds or so. See "Across a restart" on this page. A
  streaming rule still cannot catch up: after a start it evaluates its newest window
  and does not go back to the evaluations it missed. Scheduled and correlation rules
  do: after a start they run the evaluations they missed, oldest first, as far back as
  the setting `detect_catch_up_seconds` (one day by default).
- **Stored buckets hold sample events.** `detect.db` contains up to five sample events
  for each bucket, for as long as the rule keeps that minute. A backup of the data
  directory contains them too. Deleting events from an index does not remove them from
  a bucket. They leave when the minute is dropped.
- **Sample events are capped at five per bucket.** The detection shows you examples,
  not every matching event. Run the rule's query as a search to see them all.
- **Distinct counts and percentiles in scheduled rules can be estimates** when the
  query is pushed down to the engine. See [Why queries are fast](fast-queries.md).
- **Sigma rules are converted, not run natively by a second engine.** The import writes
  ordinary Trailgrep rules that you can read and edit.

More limits are listed in [Limits and status](limits.md).
