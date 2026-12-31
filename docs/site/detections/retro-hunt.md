---
title: Check past data against your rules
description: Run every detection rule, or a selection, over a past time range in one request, see what each would have raised, and open the alerts if you want them.
order: 17
---

# Check past data against your rules

Rules are evaluated on events as they arrive. Three kinds of data are never seen by
them: history loaded after the fact (a new source connected with six months of logs),
events from a time when the server was down and the rule is a stream rule, and anything
that happened before a rule existed. A retro hunt runs the backtest of every rule you
select over one time range and puts the results side by side.

## The shortest example

```bash
curl -X POST http://127.0.0.1:8280/v1/rules/backtest \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"start": "2024-07-30T21:30:10Z", "end": "2024-11-30T08:44:18Z", "pack_ids": ["aws"]}'
```

This is the answer for the 221 rules of the AWS pack over public attack logs: the
CloudTrail events of 35 Stratus Red Team detonations (310 events, published by DataDog
under Apache-2.0; see [Detection recall](recall.md) for the data). It was produced with
the server code on an in-memory index. `rules` is cut to its first entry:

```json
{
  "id": "bt_361dd4d9dc3c1f78",
  "state": "done",
  "rules_total": 221,
  "rules_done": 221,
  "summary": {
    "rules_selected": 221,
    "rules_run": 221,
    "rules_fired": 35,
    "rules_failed": 0,
    "rules_waiting": 0,
    "rules_partial": 0,
    "would_raise": 43,
    "by_severity": {"critical": 2, "high": 21, "medium": 20},
    "events_read": 481,
    "engine_queries": 580,
    "rules_screened": 0,
    "rules_without_events": 168,
    "first_at": "2024-07-30T21:31:21.000Z",
    "last_at": "2024-11-30T08:43:17.000Z",
    "partial": false,
    "took_ms": 2606,
    "unknown_rule_ids": [],
    "rules_over_limit": 0,
    "start": "2024-07-30T21:30:10.000Z",
    "end": "2024-11-30T08:44:18.000Z",
    "index": null,
    "open_alerts": false,
    "notify": false,
    "cancelled": false
  },
  "rules": [
    {
      "rule_id": "aws.cloudtrail.trail-deleted",
      "name": "CloudTrail trail deleted",
      "severity": "critical",
      "status": "active",
      "pack": "aws",
      "source_types": ["aws:cloudtrail"],
      "would_raise": 1,
      "suppressed": 4,
      "groups": [{"group": {"requestParameters.name": "stratus-red-team-cloudtraild-trail-kvrwohmiai"},
                  "alerts": 1, "suppressed": 4,
                  "group_value": "stratus-red-team-cloudtraild-trail-kvrwohmiai"}],
      "group_count": 1,
      "first_at": "2024-07-31T12:46:41.000Z",
      "last_at": "2024-07-31T12:46:41.000Z",
      "partial": false,
      "lower_bound": false,
      "approximate": false,
      "mode": "replay",
      "events_read": 1,
      "events_matched": null,
      "evaluations": 5,
      "queries": 1,
      "engine_queries": 2,
      "screen": null,
      "suppressed_is_lower_bound": false,
      "notes": [],
      "waiting": null,
      "error": null,
      "took_ms": 52
    }
  ]
}
```

Nothing is written. No detection is recorded, no alert is opened and no sink is called
unless you ask for it with `open_alerts`.

## The request

`POST /v1/rules/backtest` needs the permission `rules:write`, the same as the backtest
of one rule.

| Field | Meaning |
|---|---|
| `start`, `end` | The time range. Required. At most 366 days |
| `rule_ids` | Only these rules. Ids that do not exist are listed in `summary.unknown_rule_ids` |
| `pack_ids` | Only rules of these packs |
| `source_types` | Only rules written for one of these source types, such as `zeek:http` |
| `severity` | Only rules of these severities |
| `status` | Only rules in these states: `active`, `staging`, `paused`. Default: all |
| `index` | Read this index, or the indexes matching this pattern, instead of the ones each rule names |
| `selection` | `"threat_intel"`: only the rules that match events against a threat-intelligence table; see below |
| `max_rules` | Stop after this many rules. `summary.rules_over_limit` says how many were left out |
| `step` | Distance between evaluations, as for a [single backtest](testing-rules.md) |
| `open_alerts` | Open the alerts the rules would have raised. Default `false`; see below |
| `notify` | With `open_alerts`: also send them to the rules' sinks. Default `false` |
| `async` | Answer at once with a job; see Long ranges |
| `wait_seconds` | How long the request waits for the result before it answers with a job. 0 to 60, default 20 |

The filters narrow each other: a rule is run when it passes every filter you give.
Without any, every stored rule is run.

## Reading the result

`summary` has the totals. `rules` has one entry for each rule: those that would have
raised something first, by severity and then by the number of alerts; then the ones that
failed; then the ones that wait for a lookup table; then the quiet ones.

| Field of a rule | Meaning |
|---|---|
| `would_raise` | Alerts the rule would have opened in the range, after dedup |
| `suppressed` | Matches inside the dedup period of an earlier alert |
| `groups`, `group_count` | The five group values with the most alerts, and how many values fired in all |
| `first_at`, `last_at` | Time of the first and the last event that would have raised an alert |
| `partial`, `lower_bound` | Not every matching event could be read, or an evaluation of the rule failed. `would_raise` is then a lower bound, and `notes` says from when the result is complete or which windows failed |
| `events_read`, `events_matched` | Events read for this rule; events matching its filter when the engine counted them exactly |
| `mode` | How it was evaluated; see [How a backtest reads events](testing-rules.md) |
| `evaluations`, `queries`, `engine_queries` | What the rule cost: how often it was evaluated, the searches made for it, and the requests those made to the search engine |
| `screen` | For a rule in `screened` mode, what the screen found |
| `took_ms` | How long the rule took |
| `waiting` | The rule reads a lookup table that is missing or empty and was not evaluated |
| `error` | Why the rule could not be evaluated at all. One failing rule never stops the others |

`summary.partial` is `true` when any rule's result is partial, and `summary.would_raise`
is then a lower bound as well. A rule with `stats` is counted by the search engine and
is exact however many events there are; a rule that returns events is limited by the
number of events one read returns.

`summary.rules_without_events` counts the rules whose filter matched nothing in the
range: each cost one request. `summary.rules_screened` counts the threshold rules whose
events were not read, because aggregations showed where they can fire, and
`summary.engine_queries` is what the whole check asked of the search engine.

## Correlation rules

A correlation rule reads the detections of its member rules. In a check of past data it
reads what the same check found for them: the member rules are run first, and what they
would have raised is kept in memory for the correlation rules of the check. For a member
rule that is not part of the check, the correlation rule reads the detections that were
recorded when that rule ran live. Its entry lists the member rules under `member_rules`
and says in `notes` when a member's result was partial, waiting or failed.

## After new threat intelligence

An indicator published today says something about last week's events. Send
`"selection": "threat_intel"` to run only the rules that match events against a
threat-intelligence lookup table:

```bash
curl -X POST http://127.0.0.1:8280/v1/rules/backtest \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"start": "2026-11-20T00:00:00Z", "end": "2026-12-20T00:00:00Z", "selection": "threat_intel"}'
```

Such a rule reads its events once for the whole range against the table as it is now,
so a month costs one read for each rule, not one query for each minute. The other
filters still apply, and `summary.selection` and `summary.threat_tables` say what was
selected.

The rule engine starts this check by itself when a refresh of a threat-intelligence feed
adds indicators: the last 30 days, against the active and staging rules that read the
refreshed table, as a job in the list below with `request.trigger` naming the table and
the number of indicators added. It opens no alerts; it reports. Three settings in the
[configuration file](../operations/configuration.md) change that:

| Setting | Default | Meaning |
|---|---|---|
| `detect_threat_intel_hunt` | `true` | Run the check after a refresh that added indicators |
| `detect_threat_intel_hunt_days` | `30` | How many days of past events the check reads |
| `detect_threat_intel_open_alerts` | `false` | Open alerts for what the check finds. When off it only reports |

The check runs as the system, over all of the data, so its result is shown to callers
whose data scope is not limited. It is not started when the refresh added nothing, when
no active or staging rule reads the table, or while two other hunts are running.

## Your data scope applies

The events are read with your permissions, exactly as in a search. If your role is
limited to some indexes, each rule is run over those only, and the result tells you
nothing about the others. Naming an `index` outside your scope is refused with 403.
A stored result can be fetched only by a caller with the same data scope as the one who
started it.

## Open the alerts

With `"open_alerts": true` the alerts are really opened, so that the history can be
triaged like anything else:

- Each alert carries `origin: "backtest"` (alerts raised live have `origin: "live"`),
  `opened_at` and `opened_by`. Its event times, `first_event_at` and `last_event_at`,
  are those of the data, not of the hunt.
- An alert that already exists for the same rule, group and time is not opened again.
  Running the same hunt twice opens nothing the second time; the answer counts them
  under `alerts_existing`.
- Nothing is sent to a sink unless you also set `"notify": true`. A year of history
  should not page anyone.
- Only active rules open alerts. Staging and paused rules are reported and counted
  under `alerts_not_opened`.
- A hunt runs on the rules as they were when it started, and a long one runs for a
  while. Before it opens an alert it reads the rule again: a rule that was paused, sent
  back to staging or deleted in the meantime opens no alert and sends nothing, although
  its line still says what it would have raised. If that happens after some of its
  alerts were opened, those stay and the rest are counted under `alerts_not_opened`.
  Nothing more is recorded for the rule from then on, not even a detection that a
  maintenance window mutes or that an earlier alert of its group covers.
- With `notify`, an alert goes to the sinks the rule names at the moment the alert is
  opened. A sink that was taken off the rule while the hunt ran is not sent the alert.
- At most 1,000 alerts are opened by one hunt, and at most 200 for one rule. What is
  over is counted under `alerts_not_opened`; narrow the selection and run again.
- [Maintenance windows](tuning-and-exceptions.md) apply: what falls
  inside one is counted under `alerts_muted`.

`open_alerts` needs `alerts:write` in addition to `rules:write`, and a role without a
data scope restriction: an alert is visible to everyone who may read alerts, so it is
not opened from a view of the data that others may not share. The run is written to the
audit log as `alert.backfill`.

## Long ranges

A hunt that finishes within `wait_seconds` answers with the result. Otherwise the
answer is `202 Accepted` with a `Location` header and the job as it stands: the fields
`id`, `state`, `rules_total`, `rules_done`, `rules_fired`, `would_raise`, `started_at`,
`finished_at`, `started_by`, `request` and `error` of the example above, without
`summary` and `rules`.

| Request | Does |
|---|---|
| `GET /v1/rules/backtest` | The checks that are kept, newest first, each with its progress, its request and its `summary`. `limit` sets how many |
| `GET /v1/rules/backtest/{id}` | The job; with `summary` and `rules` once `state` is `done` |
| `DELETE /v1/rules/backtest/{id}` | Stop it. Rules that are finished stay in the result, and `summary.cancelled` is `true` |

`state` is `running`, `done`, `failed` or `cancelled`. Send `"async": true` to get the
job at once. Rules are run by a small pool of workers (4 by default, the setting
`detect_backtest_workers`), so a hunt does not take the search engine away from live
detection.

Results are kept on the server's disk: the last 50, for 7 days. They are there after a
restart. A check that was running when the server stopped is shown as `failed` with the
error code `backtest_interrupted`; what it had found is not kept, so run it again.
Alerts it had opened before that stay, and carry its id.

The list and the job show a caller only the checks they may read: all of them for a role
without a data scope restriction, otherwise the ones made under the same data scope.

## Limits

- The last 50 results are kept, for 7 days.
- Two hunts can run at a time. A third is refused with 429 until one finishes.
- The range is at most 366 days. For more, run one hunt per year.
- A hunt uses today's rules, lookup tables and exceptions, not those of the past.
- For each member rule the newest 5,000 detections of the check are kept for its
  correlation rules. Above that the correlation rule's result is marked partial.
- The check after a feed refresh is started only by a refresh that added indicators. A
  table you upload or edit by hand starts nothing; send the request above after you
  change it.
- When the check after a refresh opens alerts, it opens at most 200 for one refresh, and
  only for active rules. The rest are counted for each rule as `alerts_not_opened`.
- There is no page for this in the web app yet, and no command in the CLI.
