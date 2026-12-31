---
title: Rule health
description: Find detection rules that fail, run slowly or never fire, and fix them before they miss something.
order: 65
---

# Rule health

A rule can stop protecting you without anyone noticing: its query starts to fail after a
field was renamed, it takes longer than its interval, or its source was disconnected
months ago. Rule health lists those rules. Look at it after every change to sources and
at least once a week.

## The shortest example

```bash
curl http://127.0.0.1:8280/v1/health/rules \
  -H "Authorization: Bearer $API_KEY"
```

The answer from the server code with three active rules, shortened to one item:

```json
{
  "id": "rules",
  "name": "Detection rules",
  "status": "ok",
  "level": "ok",
  "summary": "3 running",
  "fix": null,
  "items": [
    {
      "rule_id": "docs.okta.failed-sign-ins-by-address",
      "name": "Many failed Okta sign-ins from one address",
      "status": "ok",
      "level": "ok",
      "last_run_at": "2026-12-20T12:01:00.000Z",
      "last_error": null,
      "last_error_at": null,
      "run_ms_p95": null,
      "errors_24h": 0,
      "never_fired": false,
      "last_fired_at": "2026-12-20T12:00:15.000Z",
      "alerts": 1
    }
  ],
  "total": 3,
  "counts": {"ok": 3},
  "checked_at": "2026-12-20T12:01:15Z"
}
```

Rules with problems come first in `items`. The same numbers for one rule are part of
`GET /v1/rules/{id}`: `last_run_at`, `last_error`, `errors_24h`, `hits_7d` and
`last_fired_at`.

## Health as the rule engine sees it

`GET /v1/rules/health` (permission `rules:read`) lists every rule that is evaluated with
what the detection service itself knows about it: how many alerts it opens, whether it
is muted, whether it caught up after downtime and whether it waits for a lookup table.
`limit` and `cursor` page through it. One item from the server code:

```json
{
  "rule_id": "aws.s3.bulk-object-read",
  "name": "Bulk object reads by one principal",
  "rule_status": "staging",
  "last_run_at": null,
  "last_error": null,
  "errors_24h": 0,
  "alerts_7d": 0,
  "alerts_per_day": 0.0,
  "closed_7d": 0,
  "false_positive_share": 0.0,
  "closed_false_positive_share": null,
  "noisy": false,
  "muted": false,
  "muted_until": null,
  "catch_up": {"supported": false, "pending": false, "windows_missed": 0,
               "note": "A stream rule counts events as they arrive, so the windows it missed are not evaluated again: its buckets hold what was counted, not what arrived while the server was down. Run a backtest over the gap to see what it would have raised."},
  "waiting": null,
  "seen": null,
  "never_fired": false
}
```

| Field | Meaning |
|---|---|
| `alerts_7d`, `alerts_per_day` | Alerts the rule opened in the last 7 days, and their daily average. Every alert of those days is counted, however many alerts other rules opened since |
| `closed_7d`, `closed_false_positive_share` | Alerts of those 7 days that were closed, and the share of them closed as false positive. `null` when none was closed |
| `false_positive_share` | Alerts closed as false positive divided by all alerts of the 7 days |
| `noisy` | The rule opens 20 or more alerts a day, or half or more of at least 5 judged alerts were false positives |
| `muted`, `muted_until` | A [maintenance window](tuning-and-exceptions.md) of the rule or of its pack is running |
| `catch_up` | What happened to the evaluations the rule missed; see below |
| `waiting` | Lookup tables the rule reads that are missing or empty; see below |
| `seen` | For a [first-seen rule](first-seen-rules.md): how many combinations it remembers, since when, and `notes` when it reached its limit or could not read all of its history. `null` for other rules |

The answer also carries `total` and `counts` with the keys `errors`, `noisy`, `muted`,
`never_fired`, `catching_up` and `waiting`.

## Catch-up after downtime

A scheduled rule runs at the multiples of its `every`. When the server was stopped, or
the rule was paused, those runs did not happen. After a restart each scheduled and
correlation rule evaluates the windows it missed, oldest first, before it goes on as
usual:

- The last evaluation time of every rule is kept in `<data_dir>/detect.db`, so the
  server knows what was missed.
- It goes back at most `detect_catch_up_seconds` (default 86400, one day; 0 turns
  catch-up off) and runs at most `detect_catch_up_max_windows` evaluations per rule
  (default 288). When the gap holds more evaluation times than that, the evaluations are
  spread so that their windows still cover the gap.
- Catch-up work takes at most `detect_catch_up_budget_seconds` of each tick (default
  20), so current evaluations are not held up. What does not fit goes on at the next
  tick.
- No alert is raised twice. A detection's id is made from the rule, the group and the
  evaluation time, and dedup works on the time of the events, so a window that was
  already evaluated before the stop raises nothing new.
- A detection raised late carries `catch_up: true`.

`catch_up` in rule health says how it went: `pending` while windows are left,
`missed_from` and `missed_to` (the gap), `windows_missed`, `windows_evaluated`, `step`
(the distance between the evaluations), `covered_from`, `not_covered` (`from` and `to`
of the part of the gap that lies before the horizon, or `null`), `detections`, `alerts`,
`failures` and `finished_at`. A window of a catch-up that fails, or whose search was
cut short, is not counted in `windows_evaluated`; it is tried again, and `error` has
the message. After 5 failures in a row the catch-up is given up, and `gave_up` and
`gave_up_at` say so.

**Stream rules cannot catch up.** A stream rule counts events as they arrive, in
per-minute buckets. The buckets are stored in `<data_dir>/detect.db` and read back when
the server starts, so a restart of 30 minutes or less keeps what the rule counted
before the stop. The evaluations are a different matter: after a start a stream rule
evaluates its newest window and does not go back to the evaluation times that passed
while the server was down. Its `catch_up` says `supported: false` with the note above.
To see what a stream rule would have raised in the gap,
[check past data against your rules](retro-hunt.md) for that time range.

Three things limit what the stored buckets give you:

- After a stop of more than 30 minutes the stored buckets are not used. The rule starts
  empty and is evaluated by a query against the index until its buckets cover its
  `window` again.
- An event from the gap is counted only when the server reads it less than one hour
  after it happened. An older one is indexed and not counted.
- A crash loses the matches counted after the last write. The buckets are written every
  15 seconds, so that is at most 15 seconds of matches plus the time the last tick
  took, as long as the writes succeed.

[The detection engine](../overview/detection-engine.md) has the details under "Across a
restart".

## Rules that wait for a lookup table

A rule that reads a lookup table (`lookuptable("known_domains")`, `| lookup ...`) is not
evaluated while the table does not exist, or while it is empty and the rule uses it as a
set of known values. Evaluating it would either fail every minute or alert on
everything. Such a rule has `waiting` set, is counted under `counts.waiting`, and has no
error:

```json
"waiting": {
  "tables": [{"name": "known_domains", "state": "empty"}],
  "note": "Not evaluated: the lookup table `known_domains` is empty. The rule starts by itself once the table has rows.",
  "since": "2026-12-20T10:01:00.000Z"
}
```

It starts by itself at the next evaluation after the table has rows. Packs say which
tables their rules need and who fills them; see
[Rule packs](rule-packs.md).

## Rule statuses

| `status` | Meaning | Level |
|---|---|---|
| `error` | The last evaluation failed, or the stored rule can no longer be loaded | `warn` |
| `slow` | The rule's runs take longer than 30 seconds | `warn` |
| `never_fired` | The rule is active, is at least 30 days old and has opened no alert in 30 days | `ok` |
| `ok` | None of the above | `ok` |

The check as a whole is `fail` when every rule has errors, `warn` when some rules have
errors or are slow, and `ok` otherwise. Rules that never fired do not lower the level,
because a quiet rule can be a good rule. The check's `fix` names the first rule to look
at and says what is wrong with it.

Paused rules are not listed; they are not evaluated. Staging rules are.

## The last run

`last_run_at` is the last time the rule was evaluated. It is kept in
`<data_dir>/detect.db`, so a rule that ran before a restart does not go back to "not run
yet" until its next evaluation.

Rules can also be evaluated by something other than the rule engine's own schedule: the
demo data set replays its seeded period through the rules, for example. Code that does
this tells the detection service which rules it ran with
`trailgrep.detect.service.record_runs(app, runs)`, where `runs` maps a rule id to
`{"time", "mode", "detections"}`. Each of those rules then shows that run as its last
one. A run older than the one a rule already has is ignored.

## Fix a rule with errors

`last_error` holds the message of the failed evaluation.

| Cause | What you see | Fix |
|---|---|---|
| The query no longer parses after an upgrade, or the stored rule is damaged | The rule is listed under `broken` in `GET /v1/rules`, with the error | Correct the rule and save it again |
| The search engine is down or refuses the query | Errors on every scheduled rule at once | Check `GET /v1/health/engine`. Stream rules keep counting meanwhile |
| A lookup table the query reads was deleted | No error: the rule shows `waiting` with the table's name | Restore the table or change the rule |

A rule that fails is tried again at its next evaluation time. Nothing has to be reset.
A window whose evaluation failed is not done. The same holds for a window whose search
was cut short, for example at the scan limit, and for one whose detection could not be
recorded. The rule evaluates that window again at its next evaluation time, before the
newer windows, and once for each evaluation time and not on every tick. So what
happened during an outage of the search engine is evaluated when the engine is back,
and a restart begins at the window that failed. What a cut-short search did find is
raised at once, and the second evaluation records nothing twice. A first-seen rule
counts a value as seen only once its detection is recorded, so the second evaluation
raises the alert that the first could not record, also after a restart.

An alert that is raised from a window that was not read whole says so. The detection
and the alert carry `partial: true`, and their `count` is a lower bound: the number of
matching events in the part that was read. The alert page and `trailgrep alerts show`
read "At least 4 matching events", and the default text for a sink begins the same
way. The evaluation that reads the window whole writes the count, the title, the
summary fields and the sample events into the detection and its alert, and takes
`partial` away. What people did to the alert in between stays, and no sink is told a
second time. The mark stays in three cases:

- The window is never read whole, for example because it holds more events than the
  scan limit allows.
- The whole window does not raise the group again. A first-seen rule is one case: the
  value is known by then.
- The copy in the detections index. It is written once, when the detection is
  recorded, with the count and the mark of that moment.

A rule whose query is a filter reads the matching events of its window 10,000 at a
time. A window that holds more is read on until none is left, so a group whose events
are all older than the newest 10,000 is raised like any other, and every count is of
the whole window.

At most 200,000 matching events of one window are read and evaluated, to the event:
the last read asks only for what is left of that number, whatever the size of a read.
A window that holds exactly 200,000 is whole, and the rule moves on to the next one.
Whether a window goes on past that number is asked of the search engine: its count of
the matching events says so when it is larger, and otherwise one further event is
asked for, which is looked at and not evaluated.

A window that cannot be read to its end counts as cut short: one with more than
200,000 matching events, or a query with a stage after the filter that still returns
events (`| where ...`, `| eval ...`) and more than 10,000 of them. The rule's `error`
then says that the window holds more matching events than one read returns and why,
for the first kind `more than 200000 events match`. What was read is raised. The
window is tried again at every evaluation time until the rule has fallen behind,
which is described below: it does not hold the later windows for ever. Narrow the
filter, or end the query in `| stats ... by ...`, which counts every event.

The numbers are read from the environment when the server starts. A value that is not
a whole number is replaced by the default, and one outside the range by the nearest
end of it.

- `TRAILGREP_DETECT_RULE_EVENTS`, by default 10000, from 1 to 100000: the events one
  read of a rule's window returns.
- `TRAILGREP_DETECT_RULE_SCAN`, by default 200000, from 1 to 100000000: the most
  matching events of one window that are read and evaluated, and the most hits one
  search of a rule reads.
- `TRAILGREP_DETECT_WHOLE_KEEP`, by default 64, from 6 to 65536: the events of one
  group that are held while a window is read on, before all but the newest 5 are
  dropped. It changes the memory a busy group takes, and no result.

A backtest of a rule that is run through the engine at every evaluation time (its
query holds a subquery) reads a window the same way where its search can read on.
Where it cannot, the evaluation is counted in the report (`partial`, with a warning
that says how many evaluations could not read every matching event) and the backtest
goes on.

A rule that keeps failing falls behind. It is then treated like a rule that missed
its windows while the server was down; see "Catch-up after downtime":

- With catch-up on, the windows are caught up, oldest first. A catch-up that fails 5
  times in a row is given up: `catch_up` has `gave_up: true`, `gave_up_at` with the
  evaluation time it stopped at and `error` with the last message, and the rule goes
  on from now.
- With catch-up off, the newest windows are evaluated, and `catch_up` says how many
  were left out (`windows_missed`, `missed_from`, `missed_to`) with the `error`.

[Check past data against your rules](retro-hunt.md) over the time that was given up or
left out to see what the rule would have raised.

## Fix a slow rule

Only scheduled rules can be slow; a stream rule runs no query. For a rule whose runs
take longer than its `every`:

- Start the query with `_type=` and the most selective field filters.
- Shorten `window`, or raise `every` so that fewer evaluations overlap.
- Narrow the time range and the filter of a `let` query. A 30-day lookback over all
  events of a source is the usual cause.
- Rewrite the rule so that it can run as a stream. The
  [streaming page](streaming-and-scheduled.md) has a table of rewrites.

## Decide about a rule that never fires

A rule that has opened no alert in 30 days is one of three things:

| Case | How to tell | Do |
|---|---|---|
| A good rule for a rare event | Its inline tests pass and a search for its filter finds no events | Keep it |
| A rule whose source is not connected | `source_types` of the rule is not among your connections; see [ATT&CK coverage](attack-coverage.md) | Connect the source or pause the rule |
| A rule whose filter no longer matches the data | The source is connected, but a field or value in the filter changed | Take a current event, update the rule and its tests |

To tell the last two apart, search for the rule's source type without the rest of the
filter:

```query
_type=okta:system | stats count() as events by eventType | sort -events | head 20
```

If events arrive and the rule's value is not among them, the vendor changed the log, or
the rule was written for another product version.

## Rules that fire too much

A noisy rule is a health problem too: people stop reading its alerts. `noisy`,
`alerts_per_day` and `false_positive_share` in `GET /v1/rules/health` name them, and
`counts.noisy` says how many there are. The noise report has the detail for a time range
of your choice; see [Tuning and exceptions](tuning-and-exceptions.md).

## Watch rule health without looking

- `GET /v1/health` includes the rules check, so an external monitor that reads it sees
  a `degraded` status when rules fail. See [Health and self-monitoring](../operations/health.md).
- `GET /v1/status` carries the counts `rules.errors`, `rules.slow` and
  `rules.never_fired`.
- Evaluation latency is in every detection as `latency_ms`; see
  [Streaming and scheduled evaluation](streaming-and-scheduled.md).

## Limits

- `run_ms_p95` was `null` in the run shown above, and the detect service does not fill
  it in for its own rules. The `slow` status therefore depends on run times that are
  not reported in the current code. Treat slow-rule detection as not working until that
  value appears in your own output.
- Trailgrep raises no alert of its own when a rule starts to fail. Monitor the health
  endpoint from outside.
- Error counts are kept in memory and start again from zero when the server restarts.
  The last evaluation time of each rule, rule versions, overrides, maintenance windows
  and the minute buckets of stream rules are in `<data_dir>/detect.db`. Include that
  file in your backups.
- The stored buckets hold up to five sample events each, so `detect.db` and every backup
  of it contain event data. A bucket restored from a backup is used only when it was
  written at most 30 minutes before the server starts; an older one is discarded and
  the rule starts empty.
- `GET /v1/health/rules` does not yet carry the fields of `GET /v1/rules/health`
  (`alerts_per_day`, `noisy`, `muted`, `catch_up`, `waiting`). Read them from the rules
  endpoint.
- `never_fired` looks at alerts. A staging rule opens no alerts and is never marked.
