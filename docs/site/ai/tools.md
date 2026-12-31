---
title: Tools
description: Look up every MCP tool, the permission it needs, its arguments, and how results are shortened to fit an agent's context window.
order: 3
---

# Tools

The MCP server has 27 tools. Twenty-four only read; three can write, and one of those
(`backtest_rules`) writes only when it is asked to and the key's role allows it. This
page lists each one and explains the rules every result follows. An agent does not need this page: each tool
carries its own description and JSON schema, and `get_context` returns the rest. Use this
page when you decide which role to give an agent, or when you build your own agent on top
of the tools.

## The shortest example

An agent that wants to know where failed console sign-ins came from calls `run_query`:

```json
{
  "name": "run_query",
  "arguments": {
    "query": "eventName=ConsoleLogin ecs.event.outcome=failure | stats count() as n by ecs.source.ip | sort -n | head 20",
    "start": "-24h"
  }
}
```

The query is the same text you would type in the search page:

```query
eventName=ConsoleLogin ecs.event.outcome=failure | stats count() as n by ecs.source.ip | sort -n | head 20
```

```json
{
  "result_id": "res_a323018d475dcbca",
  "kind": "table",
  "range": {"start": "2026-12-23T10:00:00Z", "end": "2026-12-24T10:00:00Z"},
  "rows_total": 3,
  "matched": 4,
  "scanned": 0,
  "columns": ["ecs.source.ip", "n"],
  "rows": [["198.51.100.2", 2], ["198.51.100.1", 1], ["198.51.100.3", 1]]
}
```

> **Note** Every result on this page comes from the test suite: the tools run against an
> in-memory engine with invented events. No result here was produced against a Quickwit
> node.

## Rules every result follows

**Time is an argument.** A tool that searches takes `start` and `end`: RFC 3339
(`2026-12-24T10:00:00Z`) or relative to now (`-15m`, `-24h`, `-7d`). The time range never
goes in the query text. Each tool states its default range in its description; for
`run_query` it is the last 24 hours.

**Results are summaries.** `run_query` returns the row count, the columns, the most common
values of each column and the first rows, with a `result_id`. `fetch_results` reads more
rows by `result_id`, with `offset`, `limit`, a list of `fields` and a `filter_regex`. A
result is kept for 30 minutes and can be read only by the key that ran the query, and
only while the [data scope](../admin/data-scope.md) of that key is the one the query ran
under. After a change of the key's roles the result is gone, with the same error as for
one that expired: run the query again.

**Results have a byte limit.** A result is at most 16,000 bytes of JSON unless the tool
sets its own limit (`get_context`: 24,000). No argument raises a result above 48,000
bytes. When rows are dropped to fit, the result says what was cut and which call returns
the rest:

```json
{
  "reason": "the result was larger than 1880 bytes",
  "more": "Call fetch_results(result_id=\"res_32077c47e849f791\", offset=2) for the next rows.",
  "cut": {"events": {"shown": 2, "of": 30}}
}
```

That note is from a test server with the limit lowered to 2,000 bytes.

**An answer made from part of the data says so.** A tool computes its numbers over
everything that matches: it asks the search engine for the count and for the first and
the last time, and it reads a stored list to its end. Where it cannot, the result says
that it is partial and how, in a field and in a sentence beside it. Read these before
you trust a number or an empty list:

| In the result | It means |
|---|---|
| `partial`: `true`, or a sentence | A number or a list was made from part of the events or the records: the scan limit stopped a search, a list tool stopped at its bound, or `surrounding_events` could not read one side up to the anchor. The sentence names what is affected. Counts beside it are lower bounds. |
| `complete: false`, `note`, `rows_left_out` | A kept result holds fewer rows than its query produced. `rows_left_out` is there when the server counted them. It is left out when nobody did: the filter is checked event by event, the scan limit stopped the read, or the query has stages. Every page of `fetch_results` repeats it, the last one included. |
| `matched_exact: false`, `events_exact: false`, `events_total_exact: false`, `matching_exact: false` | The number named is a lower bound. `count_by` lists such numbers in `lower_bounds`. `run_query` says `matched_exact: false` also for a query whose `head` had its rows before every event was checked: `matched` is then how many had matched when the read stopped. |
| `source_types_not_listed`, `days_not_listed`, `notes_not_shown`, `not_all_shown` | A list is the head of a longer one: so many source types, days of a backtest or notes more, or, for the lists of an alert or a case (notes, tasks, linked alerts, pinned queries, the origins of pinned events), `notes: the newest 10 of 15`. The counts beside it are of the whole list. |
| `filter_partial`, `rows_searched_in_part` | `filter_regex` searched some rows only as far as it searches one row. A match further in is not found. |
| `first_event_unknown` in place of `first_event` | `first_last_seen` could not read the earliest event, and shows none under that name. |

An empty list with `partial` does not mean that nothing matches. `list_alerts` returns
`next` whenever more alerts match than it returned, also when `limit` cut the list:
call it again with `cursor` set to that value and the same status and severity, and it
reads the alerts after those. The cursor carries the time range of its call, so `start`
and `end` are not needed again, and a relative time that has moved on changes nothing.

An alert stands in a time range at its `time`, the moment the detection service raised
it, which is also its `created_at`. The store reads only the alerts of the range, so a
narrower range is a shorter read. The store cannot do that for an alert that has no
`time`, because something other than the detection service stored it. Where there is
one, the tool reads the alerts newest first and checks each, at `created_at` for an
alert without a `time`, so that none is left out; it then stops at the bound below and
says `partial` when it did. A `time` that is a text and no time is in no range.

`surrounding_events` and `first_last_seen` need the oldest events of a range, and the
search engine hands events out newest first. When a range holds more events than one
read may sort, the tool narrows it from its start: it counts ranges that grow by fours
from one second until one holds the events it needs, then halves what lies between the
last two, and reads the range it ends at. So the first events are found wherever they
lie in the range, with 32 counts at most for a range of 30 days. What cannot be read
even so is said, in `partial` or in `first_event_unknown`: one second holds more events
than one read may sort, or the counts of one call ran out (the bound below). When
`first_last_seen` says that `events` is a lower bound and shows `first_event` all the
same, that event and `first_seen` are of the whole range.

The bounds are settings of the server process, read from the environment when it starts:

| Variable | Default | Range | What it bounds |
|---|---|---|---|
| `TRAILGREP_MCP_ALERT_SCAN` | 5,000 | 200 to 1,000,000 | The alerts of its filters one call of `list_alerts` looks through. An alert is read without being listed when a key's data scope hides it, or when it is outside the time range and the range is checked alert by alert. |
| `TRAILGREP_MCP_CASE_SCAN` | 1,000 | 200 to 1,000,000 | The newest cases one call of `list_cases` looks through for a key whose data scope is limited. |
| `TRAILGREP_MCP_RULE_SCAN` | 20,000 | 200 to 1,000,000 | The matching rules one call of `list_rules` counts. |
| `TRAILGREP_MCP_FILTER_ROW_CHARS` | 1,000,000 | 1,000 to 100,000,000 | The characters of one row that `filter_regex` searches. |
| `TRAILGREP_MCP_NARROW_QUERIES` | 64 | 0 to 500 | The counts of narrower ranges one call asks for to find the oldest events of a range that one read cannot sort. With 0 no range is narrowed. |

A value outside the range is held to it, and one that is not a whole number gives the
default.

**Events are one line each.** An event is rendered as time, index, source type, id, the
common fields, then as many other fields as fit in 360 characters. The time is printed as
the search engine keeps it, so a whole second has no fraction:

```text
2026-12-24T09:24:00Z [cloudtrail] aws:cloudtrail id=0000000000000019 action=CreateAccessKey outcome=success user=bob src=198.51.100.1 awsRegion=us-east-1 userAgent="aws-cli/2.0.1 Python/3.11" userIdentity.arn=arn:aws:iam::111122223333:user/bob userIdentity.accessKeyId=AKIAIOSFODNN7EXAMPLE requestParameters.userName=deploy-bot +1 fields
```

`get_event` returns one event in full.

**Errors say how to fix the call.** A failed call returns `isError: true` with `error`,
`code` and `hint`. A query that does not parse also has `position`, the character offset
the parser reported, and `near`, the text around it with a marker.

```json
{
  "error": "There is no result res_0000000000000000 for you; it expired or never existed.",
  "code": "unknown_result",
  "hint": "Results are kept for 30 minutes. Call run_query again and use the new result_id."
}
```

**Permissions and data scope are the key's.** A tool the key may not call is missing from
`tools/list` and answers `forbidden` when called. A query runs with the key's index list,
row filter and masked fields, the same as in the search page. Alerts and cases are shown
by the same rules as in the app; see [Data scope](../admin/data-scope.md).

## Start here

| Tool | Permission | What it returns |
|---|---|---|
| `get_context` | `query:run` | Everything needed to write a correct query: readable indexes, source types with real field names and example values, the time span of the data, the query language on one page, the ten most common mistakes. Arguments: `start`, `end`. |
| `get_docs` | `query:run` | One section of the language documentation: `syntax`, `stages`, `examples`, `mistakes`, or `fields:<source type>`. Arguments: `section`, `start`, `end`. |
| `list_indexes` | `indexes:read` | Readable indexes with event count, first and last event time and the eight largest source types; `source_types_not_listed` says how many more an index has. The built-in indexes are not listed; a query reaches them as `_index=_audit`, `_index=_usage` or `_index=_detections` when the key's role allows. Arguments: `start`, `end`. |
| `top_fields` | `query:run` | The fields of one index from a sample: type, coverage, distinct values, most common values. Arguments: `index`, `source_type`, `sample`, `start`, `end`. |

## Search

| Tool | Permission | What it returns |
|---|---|---|
| `run_query` | `query:run` | A summary of a query's result and a `result_id`. Arguments: `query`, `start`, `end`, `max_rows` (1 to 200). |
| `fetch_results` | `query:run` | Rows of a stored result. `filter_regex` searches the rows the result keeps. Arguments: `result_id`, `offset`, `limit` (1 to 500), `fields`, `filter_regex`. |
| `count_by` | `query:run` | Events matching a filter, counted by one field, most common first, with the number of matching events, of those that have the field and of distinct values. Arguments: `filter`, `field`, `top` (1 to 200), `start`, `end`. |
| `explain_query` | `query:run` | Whether a query parses, its canonical form, the indexes it searches, how the server would run it (`plan`), what it returns, an estimate of matching events and warnings, without returning rows. Arguments: `query`, `start`, `end`, `estimate`. |
| `get_event` | `query:run` | One event with every field, by `_id`. Arguments: `id`, `index`, `start`, `end`. |
| `surrounding_events` | `query:run` | The events just before and after one event, by the instant, also when many share its second. Arguments: `id`, `index`, `before`, `after`, `same_field`, `limit`. |
| `translate_query` | `query:run` | Translate an SPL search, a pipeline query or a Sigma rule and review the changes. Arguments: `query`, `from`. |

`translate_query` returns the converted `query`, `notes` on what changed, `warnings`,
what was `unsupported`, and `complete: false` when something was left out. A time range
found in the source comes back separately as `time_range`, to pass as `start` and `end`.
For a Sigma rule it also returns the converted `rule`, in status `staging`.

Check the translated filter against a known event before you schedule it. For example,
a change in case sensitivity can exclude an account from a sign-in rule.

### What explain_query says about the plan

The `plan` of `explain_query` is the answer of the code that runs queries. It is asked
for the caller's role and for the data in the range, so it says what a run would do,
not what the text of the query allows. The query itself is not run. This is the result
for `_index=cloudtrail | stats count(userAgent)` on the test data, shortened to the
fields about the plan:

```json
{
  "indexes": ["cloudtrail"],
  "plan": {
    "executor_plan": "rows",
    "executor_plan_means": "The server reads the matching events and runs the stages in memory.",
    "filter_exact_in_engine": true,
    "first_stage_in_engine": false,
    "first_stage_note": "an aggregated field holds values that are not numbers; aggregated in memory"
  },
  "cost": {"matching_events": 30}
}
```

- `plan.executor_plan` is `engine`, `rows` or `events`. With `engine` the search engine
  aggregates the first stage and no event is read. With `rows` the server reads the
  matching events, up to the scan limit, and runs the stages. With `events` the query
  returns events.
- `plan.filter_exact_in_engine` is `false` when the engine returns a superset and the
  server checks each event.
- `plan.first_stage_in_engine` says whether the engine takes the first stage. It is
  there only for a query with stages.
- `plan.first_stage_note` and `plan.notes` give the reason, in the server's words.
- `indexes` holds the indexes the query would search for this caller.
- The same query can get a different plan for another role or range. A count of a
  field is the engine's only where every event holds one number in it. A role that
  hides a field makes the server read the events itself when the query has a free-text
  term or a normalised field (`ecs.*`). So do roles that restrict the indexes of the
  query in different ways.
- A query that the caller's role may not run gets no plan: the refusal is in `notes`
  and in `cost.error`.
- With `estimate: false` nothing is asked of the engine. Then `executor_plan` is left
  out, and `filter_exact_in_engine` and `first_stage_in_engine` are `null` wherever the
  answer depends on the data.
- Events that wait for a requested deletion are left out of a run by one more filter.
  The plan does not include that filter.

## Entities

| Tool | Permission | What it returns |
|---|---|---|
| `search_entities` | `query:run` | Users, addresses, hosts, access keys, domains, file hashes and cloud resources whose value contains the given text, with how many events and alerts name each one and, when the key reads alerts, a risk score. Arguments: `q`, `kind`, `sort`, `min_risk`, `limit`, `cursor`, `start`, `end`. |
| `entity_timeline` | `query:run` | What one entity did, oldest first, with a summary and a `result_id`. The number of events and the first and last time are of every event in the range, also when the result keeps only the newest 1,000. The entity is written `kind:value`, for example `user:alice`. Arguments: `entity`, `limit`, `start`, `end`. |
| `first_last_seen` | `query:run` | How many events mention a value and when it was first and last seen, over every source type; the ten largest are listed. Arguments: `value`, `field`, `start`, `end`. |

### What search_entities returns

`search_entities` calls the same code as `GET /v1/entities`, so an agent and the entity
page give the same figures for the same key.

```json
{
  "name": "search_entities",
  "arguments": {"kind": "user", "sort": "risk", "limit": 10}
}
```

- Each entity has `events` (the events of the range that hold it), `events_7d`,
  `alerts_7d`, the first and last time it was seen and its source types. The counts come
  from the search engine, not from a sample.
- `events` is exact unless the entity says `events_exact: false`. The result then has
  an `upper_bound` note that says the figure is an upper bound, so that an agent does
  not report it as a count.
- `partial: true` means something was cut short. `capped` and `notes` say what, for
  example a field with more distinct values than the engine lists.
- `sort` is `events` (the default), `alerts` or `risk`. `min_risk` keeps the entities
  with at least that score.
- `risk` holds a score from 0 to 100, a level and the reasons that add up to it. It is
  made of the alerts of the last days that name the entity. It needs `alerts:read`: a key
  without it gets no `risk`, and `sort: risk` or `min_risk` answer `forbidden`. The score
  ranks where to look first. It is not a verdict.
- With `sort: risk` or `min_risk`, `q` may be left out. The result is then the entities
  that an alert names and the watched ones, the riskiest first.
- When the result has `next`, there are more entities. Call again with the same
  arguments and `cursor` set to it.

## Alerts and cases

| Tool | Permission | What it returns |
|---|---|---|
| `list_alerts` | `alerts:read` | Alerts, newest first. Arguments: `status`, `severity`, `start`, `end`, `limit`, `cursor`. |
| `get_alert` | `alerts:read` | One alert with the rule that fired, the group value, entities, up to five sample events, notes and suggested next calls. Sample events appear only if the key may read their index, with masked fields masked. Argument: `id`. |
| `list_cases` | `cases:read` | Cases, newest first. Arguments: `status`, `limit`. |
| `get_alert_metrics` | `alerts:read` | How the alerts opened in a range were answered: opened, acknowledged, resolved and reopened, the time to acknowledge and to resolve, how many met the response target of their severity, and the open alerts by age, in total and for each severity, rule, assignee or source type. The figures are those of `GET /v1/alerts/metrics`. Arguments: `start`, `end`, `group_by`, `limit`. |
| `get_case` | `cases:read` | One case: alerts, notes, tasks, pinned queries, recent activity. Pinned events are counted, not shown; read one with `get_event`. A case the key may not see answers as if it did not exist, and a pinned saved query that is not shared with the key is listed as `hidden`, without its name and text. Argument: `id`. |
| `add_case_note` | `cases:write` | **Writes.** Appends a note to a case, attributed to the key and marked as written through MCP. It cannot edit or delete a note. Arguments: `case_id`, `text`. |

## Detection rules

| Tool | Permission | What it returns |
|---|---|---|
| `list_rules` | `rules:read` | Rules with id, name, severity, status and tags, and `matching`, the number of rules that match. Arguments: `tag`, `status`, `limit`. |
| `get_rule` | `rules:read` | One rule in full, including its inline tests. Argument: `id`. |
| `propose_rule` | `rules:write` | **Writes.** Validates a rule given as YAML, runs its tests and saves it in status `staging`. Argument: `yaml`. |
| `backtest_rule` | `rules:read` and `query:run` | What a rule would have raised over past data: alerts, repeats held back by dedup, alerts per day, the groups that fired most, and the `step` it was evaluated at. Arguments: `rule_id` or `yaml`, `start`, `end`. |
| `backtest_rules` | `rules:write` and `query:run` | **Writes.** Only with `open_alerts`; without it nothing is written. The backtest of many rules over one range, side by side: which rules would have fired, how many alerts each would have raised, for which groups, and which rules failed. Arguments: `start`, `end`, `rule_ids`, `pack_ids`, `source_types`, `severity`, `status`, `index`, `max_rules`, `open_alerts`, `wait_seconds`, `limit`. |
| `get_backtest` | `rules:write` | The progress of a check that `backtest_rules` started and, once it has ended, its result. Arguments: `job_id`, `limit`. |

### What propose_rule will not do

`propose_rule` cannot create an active rule and cannot change one:

- Any `status` in the YAML is replaced by `staging`. The result says so.
- If a rule with the same id exists and is `active` or `paused`, the call fails and tells
  the agent to choose a new id.
- The rule's tests run before anything is saved. If a person creates, changes, promotes,
  pauses or deletes the rule of that id while they run, the call fails with the code
  `conflict` and changes nothing: the agent only ever replaces the staging rule it
  looked at. It can read the rule again and propose again.
- A rule with no tests is refused. A rule whose tests fail is refused, with the failing
  tests in the error.

A person promotes a staging rule to active in the rules page or through the API, with
their own permissions.

### What backtest_rule covers

`backtest_rule` replays a rule with the same windows, grouping, exceptions and dedup as
the live evaluator. It applies every stored exception of the rule, however many there
are, and it fails when it cannot read them: it does not run without them. It reads
events with the key's data scope, so a role that hides an index backtests against less
data than the live rule sees. It reads at most 20,000 events; past that the result is
marked `approximate`. So is every other result that is a lower bound, and `warnings`
says why: a window that holds more events than a rule reads of one window, or an
evaluation that failed. A result made from part of the events of the range also says
`partial: true` and `lower_bound: true`, because its counts are lower bounds, and
`complete_from` when the report knows from which time on it is whole. A window that
holds more events than the server returns for one query is read on to its end and is
whole. Correlation rules
are not supported and answer `unsupported`; `backtest_rules` handles them.

### What backtest_rules will and will not do

`backtest_rules` checks past data against many rules at once. It is the tool to call
after old data was loaded, because a rule only sees events as they arrive. An agent
that wants the active AWS rules of the last week calls it like this:

```json
{
  "name": "backtest_rules",
  "arguments": {"start": "-7d", "source_types": ["aws:cloudtrail"], "severity": ["critical", "high"]}
}
```

- With no selection it checks every `active` rule. `status` chooses `staging` or
  `paused` rules instead.
- It runs the same check as `POST /v1/rules/backtest`, as the key, so the key's data
  scope applies and a role that hides an index sees fewer detections.
- The result lists the rules that would have fired, failed or are waiting for a lookup
  table, the highest severity first, and counts the quiet ones in `rules_quiet`.
- A check that takes longer than `wait_seconds` (20 unless you say otherwise, at most
  60) answers with `state: running` and a `job_id`. Pass it to `get_backtest`.
- It opens no alert unless the call says `open_alerts: true`. Then the key's role must
  hold `alerts:write`, or the call is refused before anything runs, and the role's data
  scope must not be limited, because an alert is a shared record. The built-in role
  `agent` does not hold `alerts:write`.
- Alerts it opens are never sent to a sink. The tool has no argument for that.

## Usage and cost

| Tool | Permission | What it returns |
|---|---|---|
| `get_price_quote` | `usage:read` | What a steady ingest would cost under the workspace's price table: monthly and yearly GB, the rate, the amount for the GB, the base fee and the two added, and the free allowance when the table has one. The figures are the ones `GET /v1/usage/quote` and `trailgrep usage quote` give. Arguments: `gb_per_day`, `profile`, `retention_days`, `hosted_index`. |

```json
{
  "name": "get_price_quote",
  "arguments": {"gb_per_day": 250, "profile": "lean", "retention_days": 90}
}
```

A quote is an estimate for planning. It is not an invoice.

## The built-in role and the tools

A key with the built-in role `agent` sees 23 of the 27 tools: everything except
`list_cases`, `get_case` and `add_case_note`, which need case permissions, and
`get_price_quote`, which needs `usage:read`. It includes `propose_rule`, and
`backtest_rules` without the right to open alerts. To let an agent read cases, add a role with `cases:read`. To let it add
case notes, add `cases:write`.

| You want the agent to | Give its role |
|---|---|
| Search only | `agents:use`, `query:run`, `indexes:read` |
| Triage alerts, see entity risk and alert metrics | add `alerts:read`, `rules:read` |
| Draft rules, check past data against many rules | add `rules:write` |
| Open alerts from a check of past data | add `alerts:write` |
| Quote costs | add `usage:read` |
| Read cases | add `cases:read` |
| Write case notes | add `cases:write` |
