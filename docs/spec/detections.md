# Spec: detections and alerts

Status: v0, 24 Dec 2026. Depends on `event-model.md` and `query-language.md`.

## 1. Rule file

One rule per YAML file. `trailgrep rules validate` and `trailgrep rules test` work on files and
directories without a running server.

```yaml
id: aws.iam.access-key-created-for-another-user     # stable, unique; pattern below
name: IAM access key created for another user
description: >
  A principal created an access key for a different IAM user, a common persistence step.
severity: high                 # info | low | medium | high | critical
status: active                 # active | staging | paused
query: |
  _type=aws:cloudtrail eventName=CreateAccessKey not errorCode:*
  | where `userIdentity.userName` != `requestParameters.userName`
window: 5m                     # how far back each evaluation looks
every: 1m                      # how often it is evaluated
group_by: [userIdentity.arn]   # one alert per distinct value; optional
dedup: 1h                      # suppress repeats of the same group for this long
tags: [attack.persistence, attack.t1098.001]
sinks: [secops-slack]          # logical sink names; optional
alert:
  title: "Access key created for {{ requestParameters.userName }} by {{ userIdentity.arn }}"
  fields:
    - {label: Source IP, value: "{{ sourceIPAddress }}"}
  runbook: https://example.com/runbooks/iam-keys
references: []
author: Trailgrep
license: Apache-2.0
tests:
  - name: fires when the target differs
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {arn: "arn:aws:iam::1:user/alice", userName: alice},
         requestParameters: {userName: deploy-bot}, sourceIPAddress: 185.220.101.4}
    expect: {alerts: 1}
  - name: quiet when a user rotates their own key
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {arn: "arn:aws:iam::1:user/alice", userName: alice},
         requestParameters: {userName: alice}}
    expect: {alerts: 0}
```

Rules:

- Required: `id`, `name`, `severity`, `query`. Defaults: `status: active`, `window: 5m`,
  `every: 1m`, `dedup` equal to `window`.
- `id` matches `^[a-z0-9][a-z0-9._-]{2,120}$` (`trailgrep.detect.rules.RULE_ID`): 3 to 121
  characters, lowercase letters, digits, `.`, `_` and `-`, starting with a letter or a
  digit. The example above is a rule made for this spec; the shipped rule with the same
  purpose is `rules/aws/iam/access-key-created-for-another-user.yaml`.
- Durations are `<n><s|m|h|d>`. `every` must not exceed `window`. `window` may be up to
  30 days.
- A rule fires when its query returns at least one row. With `group_by`, each distinct
  group value among the result rows is a separate alert. Without it, one alert per
  evaluation.
- `staging` rules run and record detections but deliver to no sink.
- Templates use `{{ path }}` over the first matching row or event, plus `{{ rule.id }}`,
  `{{ rule.name }}`, `{{ rule.severity }}`, `{{ count }}` and `{{ window }}`. A missing
  value renders as an empty string.
- `tags` beginning `attack.` follow Sigma's convention: `attack.t1098.001` is a technique,
  `attack.persistence` a tactic.
- Tests: `events` are fed to the rule as if ingested; the rule is evaluated once at `now`.
  `expect` may give `alerts: <n>` and optionally `groups: [..]`.

### Correlation rules

```yaml
id: aws.correlation.new-key-then-data-access
type: correlation
name: Access key created, then bulk object reads, by the same principal
severity: critical
entity: ecs.user.id            # field shared by the member detections
within: 30m
sequence:                      # ordered; use `all_of` for any order, `any_of: {count: 2, rules: [...]}`
  - aws.iam.access-key-created-for-another-user
  - aws.s3.bulk-object-read
```

A correlation rule reads the detections store, not raw logs. It fires when the member
rules fired for the same entity value inside `within`, in the stated order for `sequence`.

### Sigma

`trailgrep rules import-sigma <path> --out rules/sigma/` converts Sigma YAML into the format
above. The converter is `trailgrep.translate.sigma`, written by hand against the Sigma
specification 2.1 (rules, the modifiers appendix and correlation rules) on the standard
library and PyYAML. No Sigma library is used and no extra package is needed. A rule is
converted only when the query means exactly what the Sigma rule means, apart from the
approximations written in its notes; otherwise it is refused with the reasons
(`result.refusals`). Converted files keep `author`, `severity`, `tags`,
`false_positives` and `references`, copy `license` from the rule or set `DRL-1.1`, set
`origin: sigma` and `status: staging`, and are stored in their own directory.

## 2. Engine

Two evaluation modes, chosen per rule by `plan_rule(rule) -> RulePlan`:

**Stream.** For rules of the shape `filter [| where ...]`, optionally followed by
`| stats <count, sum, min, max, dc, values> by ... [| where ...]`. A `where` before
`stats` is a per-event test and runs with the predicate.

- Ingest workers hold a compiled predicate per rule and test every event before it is
  indexed.
- Matches update per-minute buckets keyed by `(rule id, group key, minute of _time)`.
  A bucket holds mergeable partial aggregates and up to 5 sample events.
- Every `every`, the evaluator merges the buckets inside `window` (read from the roll-up
  tree, below), applies the rest of the pipeline in memory, and emits detections.
- Late events: a bucket may change for up to 1 hour after its minute; affected windows are
  re-evaluated and dedup stops double alerts.
- Events the matcher was not fed: the matcher sees what the ingest of its own process
  passes to it. An index that something else writes to as well (a standalone ingest
  node, another server) holds events it never saw. Once for every minute the
  evaluator compares, per index and minute of `_time`, what the matcher was fed with
  what the engine holds (`Evaluator._compare_fed`): one request for the names of the
  indexes and one search without hits for each index a stream rule reads, over the
  newest 5 minutes (`FED_RECENT_MINUTES`) and, every 10 minutes
  (`FED_WHOLE_EVERY`), over all the minutes that can still take an event. A window
  that holds a minute for which the engine has more events is evaluated by search
  (`mode: scheduled`), and a window that was read from the buckets before such
  events could be seen is evaluated again. An event that another writer adds more
  than 5 minutes after its time is found up to 10 minutes later. The comparison is
  one-sided: fewer events in the engine than were fed is no finding. The indexes
  are named in `stream_gaps`, in the server log once each, and counted in the
  status of the detect service. When the engine cannot be asked, the stream rules
  go on from their buckets and `errors["_stream_check"]` says that they are
  unchecked. The counts and the minutes found are stored with the buckets.
- A rule of this shape is still scheduled when `window` is longer than a day
  (`MAX_STREAM_WINDOW`) or when `window` or `every` is not a whole number of minutes.

**Roll-up tree** (`trailgrep.detect.rollup`). The minute buckets of a stream rule are the
leaves of a tree, so that a long window is not merged minute by minute.

- Node sizes: 1, 5, 15, 60, 360 and 1,440 minutes (`LEVELS`). A node of size `s` covers
  `[k * s, (k + 1) * s)` in minutes since 1970-01-01T00:00:00Z, so each node lies inside
  one node of the next size. A node holds, per group key, what a bucket holds: the
  number of matches, the partial aggregates and the 5 newest sample events, merged over
  its span.
- The 1-minute nodes are the state. Larger nodes are derived: merged from the nodes one
  size below the first time a window reads them, and dropped when an event changes a
  minute inside them (a late event), so no window is answered from a stale node. They
  are dropped and not updated in place because counting an event must stay one bucket
  update under a short lock.
- `StreamMatcher.window(rule_id, start, end)` reads the fewest nodes that tile
  `[start, end)` (`rollup.cover`): at each minute, the largest node that starts there
  and ends inside the window. `start` and `end` are any whole minutes. It reads at most
  34 nodes plus one for each whole UTC day inside the window (`rollup.cover_bound`). A
  window of one node size reads at most 5 (5 minutes), 7 (15 minutes), 10 (1 hour), 15
  (6 hours) or 18 nodes (24 hours), and 1 when it starts where a node of that size
  starts. A 30-day window would read at most 47, and 30 from midnight UTC.
- The result is the result of merging every minute bucket in time order
  (`StreamMatcher.window_flat`, kept as the reference for tests and measurements):
  counts, `min`, `max`, `dc`, `values`, the display values of the group and the samples
  are identical, and so are sums of integers. A sum of floats is added in another
  grouping and can differ in its last digits, relative to the largest value added. This
  is the difference `trailgrep.detect.aggregate` already has against `run_stages`.
- Retention: on every tick a rule drops the minutes before
  `clock - max(window, 1 hour) - 1 hour - 2 minutes`, and every larger node that starts
  before that minute. Memory is bounded by rules x group keys with a match x minutes in
  that span. The tree adds at most 5 larger nodes per minute that had a match; a larger
  node copies no sample event and holds partial aggregates no larger than those of its
  parts together.

**Stream buckets on disk** (`StreamMatcher.flush` and `restore`, tables `rollup_*` in
`<data_dir>/detect.db`).

- Written: one row per rule and minute that had a match (the buckets of that minute as
  compressed JSON), one row per rule and minute with the `_id`s of the events counted
  there (only for minutes that can still take a late event), one row per rule with its
  query, its grouping and the time since which its buckets are complete, and one row
  that says when and by whom the state was written. Larger nodes are not written.
- When: at the end of every tick (15 seconds in the server), the minutes that changed
  since the last flush, in one transaction followed by a passive checkpoint. Once more
  when the detect service stops, and again 0.2 seconds after an event that is counted
  later while the server shuts down (the server stops collectors after the detect
  service).
- Read back: when the detect service starts, and in any case before it counts its
  first event and before the first evaluation. Rows before the retention minute are
  not read, and the next flush deletes them. A rule gets its buckets back when its
  `query` and `group_by` are the stored ones. The matcher's clock is restored, so an
  event too old for the stored `_id`s is refused as late and a replayed event is not
  counted twice (events with an `_id`, up to 50,000 ids per rule, as before).
- A stop loses nothing that was counted. A crash loses the matches counted after the
  last flush: at most one tick period plus the time that tick took. Those events are
  indexed, or are read again by the collector and counted then; a match of an event
  that was indexed, counted and not flushed is missing from the buckets. The index
  then holds more events for that minute than the stored counts say, so the
  comparison of events the matcher was not fed (above) has the windows that hold the
  minute evaluated by search.
- A flush that is cut off (a torn write-ahead log) leaves the state of the flush
  before. This relies on SQLite; it was tested by truncating the log, not by cutting
  power.
- A flush that fails (a full disk, for example) changes nothing in the file. The
  failure is logged once and is in the evaluator's `errors` under `_stream`, the
  buckets stay in memory, and the next tick writes every minute that changed since the
  last flush that succeeded. Until one succeeds, the crash bound above does not hold.
- Stored buckets are not used when they were written more than 30 minutes (half the
  late-event allowance, `StreamMatcher.max_stop`) before the start. An event is
  counted when it arrives within an hour of its minute, and a stop uses that hour up
  for the events of the gap; with half of it gone, too many would be refused as late.
  The rules then start empty and are evaluated through the engine until their buckets
  cover their window, as before buckets were stored. The same holds for a rule whose
  stored rows cannot be read, and for all rules when the file cannot be read. After a
  shorter stop the events of the gap have what is left of the hour to arrive.
- Stream rules still do not catch up evaluations they missed, and the minutes that
  changed after the last evaluation are not stored: a late event counted just before a
  stop does not make earlier windows run again after the start.
- The rows hold sample events, which are event data. No route reads them.
  `DetectState.forget(rule_id)` removes them with the rest of the rule's state.

Measured with `python3 -m trailgrep.detect.bench` on synthetic events (one laptop, 14
cores, Python 3.9.6, SQLite 3.43.2, other work running at the same time):

| Command | What | Result |
|---|---|---|
| `--windows --groups 10 --days 30` | One rule, 10 group keys, one match per key and minute. A 24-hour window ending 10:07 UTC | Flat merge: 1,440 minute buckets per key, 49.5 ms. Tree: 18 nodes, 0.55 ms (median of 20 evaluations one minute apart), 35.7 ms for the first read after a start |
| the same | A 24-hour window ending at midnight UTC | Flat merge 50.3 ms. Tree: 1 node, 0.13 ms, 35.4 ms for the first read |
| the same | A 30-day window ending 10:07 UTC (asked of the matcher directly; no rule can have it) | Flat merge: 43,200 minute buckets per key, 1,503 ms. Tree: 47 nodes, 3.9 ms, 1,527 ms for the first read |
| the same | A 30-day window ending at midnight UTC | Flat merge 1,448 ms. Tree: 30 nodes, 2.4 ms, 1,489 ms for the first read |
| `--windows --groups 100 --days 3` | 100 group keys. A 24-hour window ending 10:07 UTC | Flat merge 480 ms. Tree: 18 nodes, 7.1 ms |
| `--state` | 500 rules, 200,000 events of 200 actors over 60 minutes (72.7 MB as JSON lines), a flush every 15 seconds of event time | 412,331 matches, 27,788 (rule, group) pairs, 248,041 minute buckets. State: 32.8 MB, 45% of the events. Flush: median 31 ms, longest 229 ms. Restore: 2.8 s |
| `--state --events 500000 --minutes 150` | The same rate for longer than the 2 hours these rules keep | State: 64.5 MB |

The stored bytes are mostly sample events (83% in a shorter run of the same stream,
found by encoding the same buckets with and without their samples). The synthetic rule
set matches every event twice on average, and its 25 rules without an event name or
token to find them by hold 74% of the stored bucket bytes, so the share is not what a
rule set that matches few events stores; that was not measured. The tree figures are
from one run; four runs gave 0.50 to 0.55 ms and 2.3 to 3.9 ms for the two windows
ending 10:07. `--rules 500 --events 50000` (events per second through `observe`) gave
47,352, 51,014 and 51,806 before the tree and 46,345 to 50,497 over nine runs with it:
a cost of a few percent can be neither shown nor ruled out on a machine this busy.

**Scheduled.** Everything else. The evaluator runs the query through `trailgrep.query.execute`
over `[now - window, now)` every `every`.

Both modes write detections to the same store and share dedup and delivery.

**A window that fails.** A window is done when its evaluation ran to the end. When the
search raised, when its result was cut short (`meta["partial"]`: the scan limit, a page
the engine cut) or when a detection could not be recorded, `errors[rule id]` says why,
what was found is still raised, and the window is not done: the position of the rule,
in memory and in `detect.db`, stays before it. The window is evaluated again at the
rule's next evaluation time, before the newer windows, once for each evaluation time
and not on every tick. Detection ids come from the rule, the group and the evaluation
time, so the second evaluation records nothing twice. A rule that stays behind is
treated as any rule that fell behind. With catch-up on its windows are caught up, and
a catch-up that fails 5 times in a row (`MAX_CATCH_UP_FAILURES`) is given up: the
report of the rule (`caught_up[rule id]`, `catch_up` in rule health) has `gave_up`,
`gave_up_at` and `error`. Without catch-up the newest times are evaluated and the
report names the windows that were left out, with the error. A failed window is never
dropped without one of the two. Until 26 Dec 2026 a window whose evaluation failed
while the server ran was not evaluated again.

**A count of a part.** A detection that is raised from a window that was not read whole
carries `partial: true`, and so does its alert: `count` is the number of matching events
in the part that was read. When a later evaluation of the window raises the same group
again, the store writes what that one counted into the record and its alert
(`recount_detection`): the count, the title, the summary fields, the sample events and
the time of the newest event. `partial` goes when the window was read whole and stays
when a larger part was read. A record made from a whole window is never changed. The
copy in the `trailgrep-detections` index is written once and keeps what it was written
with. Until 30 Dec 2026 the record kept the count of the part and nothing said so.

**Where the events came from.** A detection names every index its events came from
(`provenance.indexes`), and an alert is shown only to a reader of all of them. The names
are written in one place, where an outcome becomes a detection (`build_detection`), from
what the evaluation read and never from the samples: the indexes the search went over
(`meta["indexes"]`) with those the queries inside the rule's query name; the index of
every event a stream bucket counted (`Bucket.indexes`, merged up the roll-up tree and
stored with the bucket); the index of every held event of a replayed group (of the whole
window, where the rule is more than filters and one `stats`: `groups_alone`); the indexes
of the member detections of a correlation rule. `provenance.indexes_from` is then
`read`. An outcome that says nothing gets every index its rule names
(`alerting.named_indexes`, resolved against the engine's indexes where it can be asked,
`*` for a query that names none) and `indexes_from: "rule"`. A stream bucket that was
stored without its indexes, or counted an event that came without one, does not know
them, and neither does a row that no bucket stands for. Until 30 Dec 2026 a detection
that was counted at ingest or replayed by a backtest named the indexes of its samples
alone; those records have no `indexes_from` and are not changed.

## 3. Detection and alert records

A detection is written to the `trailgrep-detections` index and to the metadata store:

```json
{
  "_time": "2026-12-20T10:05:00Z", "_type": "trailgrep:detection",
  "detection_id": "d_01J...", "rule_id": "aws.iam.access-key-created-for-another-user",
  "rule_name": "...", "severity": "high", "status": "active", "tags": ["attack.t1098.001"],
  "group": {"userIdentity.arn": "arn:aws:iam::1:user/alice"},
  "window_start": "...", "window_end": "...", "count": 1,
  "title": "...", "fields": [{"label": "Source IP", "value": "185.220.101.4"}],
  "samples": [{"...": "first matching events, up to 5"}],
  "mode": "stream", "latency_ms": 840
}
```

`latency_ms` is the time from the newest sample's `_ingest_time` to the detection; it
feeds benchmark B6.

Dedup key: `(rule_id, group value)`. A detection inside the `dedup` period of an earlier
one with the same key is recorded with `suppressed: true` and not delivered.

`partial: true` is on a detection that was made from a part of its window (section 2,
"A count of a part"). The field is absent otherwise.

`provenance` is on a detection in the metadata store and on its alert: `indexes` and
`indexes_from` (section 2, "Where the events came from"), the event fields the title,
the summary fields, the group values and the runbook link were made from, and how the
samples relate to the stored events (`samples`).

Alert state in the metadata store: `open`, `acknowledged`, `closed`, with assignee and notes.

## 4. Sinks

Fourteen destination types, registered in `trailgrep.sinks` (`list_sink_types()`), served
with the fields of their forms by `GET /v1/sink-types`. A `*` marks a secret field.

| Type | What it does | Required config | Optional config |
|---|---|---|---|
| `email` | Plain-text and HTML email through an SMTP server | `smtp_host`, `from`, `to` | `smtp_port`, `cc`, `username`, `password`*, `security`, `subject_prefix`, `reply_to` |
| `github` | Opens an issue in a GitHub repository | `owner`, `repo`, `token`* | `labels`, `tags_as_labels`, `assignees`, `api_url` |
| `jira` | Creates an issue in a Jira Cloud project | `base_url`, `project`, `email`, `api_token`* | `issue_type`, `labels`, `priority_map`, `set_priority`, `components` |
| `objstore` | Writes alerts as JSON lines to object storage | | `url`, `prefix`, `layout` |
| `opsgenie` | Creates and closes alerts through the Opsgenie Alert API | `api_key`* | `region`, `responders`, `priority_map`, `tags`, `api_url` |
| `pagerduty` | Triggers and resolves incidents through the Events API v2 | `routing_key`* | `region`, `severity_map`, `source`, `component`, `group`, `class`, `api_url` |
| `slack` | Block Kit message through an incoming webhook or a bot token | one of `webhook_url`*, `bot_token`* | `channel`, `mention`, `mention_min_severity`, `api_url` |
| `sns` | Publishes the detection to an SNS topic | `topic_arn`, `access_key_id`, `secret_access_key`* | `session_token`*, `message_format`, `endpoint_url` |
| `splunk_hec` | Sends the detection to a Splunk HTTP Event Collector | `url`, `token`* | `index`, `source`, `sourcetype`, `host` |
| `syslog` | One RFC 5424 message per alert, in CEF or JSON | `host` | `port`, `protocol`, `format`, `facility`, `app_name`, `hostname`, `framing` |
| `teams` | Adaptive card to a Teams workflow webhook | `webhook_url`* | |
| `tines` | Sends the detection to a Tines webhook action | `webhook_url`* | `hmac_secret`* |
| `torq` | Sends the detection to a Torq webhook trigger | `webhook_url`* | `headers` |
| `webhook` | The detection as JSON to any HTTPS endpoint, signed when a secret is set | `url` | `method`, `headers`, `hmac_secret`*, `signature_header`, `body_template` |

Options every sink has, beside its type's config: routing (`min_severity`,
`include_tags`, `exclude_tags`, `rule_ids`, `exclude_rule_ids`), digests
(`digest_seconds`, `digest_max`, `digest_bypass_severity`), `rate_limit_per_minute`,
`timeout_seconds` (10), `send_resolved`, and the retry settings below.

Delivery makes one attempt and up to `max_retries` more (3 by default, 0 to 10), with a
backoff that doubles from `backoff_seconds` (1) up to `backoff_max_seconds` (30), records
each attempt, and never blocks evaluation. A circuit breaker opens after
`breaker_threshold` failures in a row (5) for `breaker_cooldown_seconds` (60). Every
sink has a "send test event" action (`POST /v1/sinks/{id}/test`), and
`POST /v1/sinks/preview` shows what a destination would send without sending it. Secrets
are stored encrypted in the metadata store and never returned by the API. A sink
delivers the alert as the rule made it: a reader's data scope does not apply to what
leaves through a sink (`product.md`, section 7.5).

## 5. Python contract

Package `trailgrep.detect`. Standard library plus PyYAML. Must run on Python 3.9.

```python
from trailgrep.detect import load_rules, validate_rule, run_rule_tests, plan_rule
from trailgrep.detect import StreamMatcher, Evaluator, DetectionStore, deliver

rules = load_rules(path)                        # list[Rule]; raises RuleError with file and field
report = run_rule_tests(rules)                  # per-test pass/fail, no server needed
matcher = StreamMatcher(stream_rules)           # matcher.observe(event) updates buckets
evaluator = Evaluator(rules, store, engine)     # evaluator.tick(now) -> list[Detection]
```

`DetectionStore` has an in-memory implementation for tests and a SQLite implementation
(`sqlite3` from the standard library) for the server.
