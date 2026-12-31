---
title: Data scope
description: Limit a role to some indexes, some events and some fields, and know exactly where that limit holds, from searches to alerts, cases, Home, entity pages, AI tools, playbook runs, reports and compliance evidence.
order: 5.5
---

# Data scope

A data scope is the part of a role that says which data its holders may read. It has
three parts: the indexes, a restriction filter that hides events, and masked fields that
hide values. Use it when someone needs Trailgrep but must not see everything: a contractor,
a regional team, an auditor, an AI agent.

This page is the one description of where a data scope is applied. Every other page
links here instead of repeating it. How to write a role, the glob syntax and how several
roles combine are in [Roles and permissions](roles-and-permissions.md).

## The shortest example

A role for outside responders. They may read one index, only the events of the
production account, and never a client address or an access key id:

```json
{
  "name": "contractor",
  "description": "Outside responders: production CloudTrail, no client addresses",
  "permissions": ["query:run", "indexes:read", "alerts:read", "cases:read", "entities:read"],
  "indexes": ["cloud"],
  "restriction_filter": "recipientAccountId=111122223333",
  "masked_fields": ["sourceIPAddress", "**.accessKeyId"]
}
```

Send it to `POST /v1/roles` and give the role to a user. The same search then gives two
answers. An administrator runs:

```query
eventName=ConsoleLogin | stats count() as logins by recipientAccountId
```

```text
recipientAccountId  logins
111122223333        2
444455556666        1
```

Casey, who holds only `contractor`, runs the same text and gets:

```text
recipientAccountId  logins
111122223333        2
```

> **Note** The examples on this page were run on 24 December 2026 through the server
> code with the in-memory test engine: three sign-in events in an index named `cloud`,
> one Okta event in an index named `identity`, and three alerts of the shipped rule
> `aws.iam.access-key-created-for-another-user`. No HTTP socket was opened.

## The three parts

| Part | Field of the role | What it does |
|---|---|---|
| Indexes | `indexes` | Index name patterns the role may read. Empty means the role reads no events |
| Restriction filter | `restriction_filter` | A filter in the query language. An event that does not pass it does not exist for the holder |
| Masked fields | `masked_fields` | Field globs. A masked field is taken out of everything the holder is shown, together with the normalized `ecs.*` values computed from it, and the holder may not name it in a query |

A user with several roles gets the three parts combined per index: indexes add up, an
unfiltered role wins over a filtered one, and a field is masked only when every role
that covers the index masks it. The rules and a worked table are in
[Roles and permissions](roles-and-permissions.md).

The built-in indexes `_audit`, `_usage` and `_detections` are never matched by an index
pattern. A permission grants each one: `audit:read`, `usage:read` and `alerts:read`.
An alert that was made from events of a built-in index needs the same permission: see
"Alerts made from a built-in index" below.

## How it applies to searches

Every search runs as the caller, whichever door it comes through. That covers the
search page, `POST /v1/query`, background query jobs, exports, the histogram, the field
sidebar, autocomplete, "show surrounding events", dashboard panels, a rule backtest and
every MCP tool that reads events.

### Indexes

- A query without `_index` searches the ordinary indexes the caller may read, and no
  others.
- A query that names an index outside the scope is refused with status 403. Nothing is
  searched.
- A built-in index is read only when the query names it and the caller holds its
  permission.

Casey asks for the Okta index:

```query
_index=identity eventType=user.session.start
```

```json
{
  "error": {
    "code": "forbidden",
    "message": "The index identity is outside your data scope.",
    "index": "identity"
  }
}
```

### Restriction filter

The filter is and-ed into the query and into every subquery, at every depth. Counts,
group-bys and charts are computed over the events that pass it, as in the shortest
example. Nothing in a query can widen it.

An event that lacks the field a filter names does not pass. A role restricted to
`recipientAccountId=111122223333` sees no event without a `recipientAccountId`.

### Masked fields

- Masked fields are removed from every event and every result table before the answer
  is sent.
- A query that names a masked field anywhere is refused: in a filter, in `stats`, in
  `fields`, in `sort`. A filter or a count on a hidden field would give its values away.
- A mask is a field glob and is read exactly as a field glob in a query is. `**.x`
  covers `x` at any depth, the top level included (`x`, `a.x`, `a.b.x`). `*.x` covers
  exactly one level (`a.x`). `a.**` covers everything under `a`.
- A field glob in a query is refused when it could reach a masked field. A glob that
  starts with `**` can reach below any masked field, so a caller with masks cannot use
  one. A glob that starts with `*` is refused when the role masks a field that can sit
  at the top level, which every `**.name` mask can.
- A bare word searches every field, masked ones included. For a caller with masks,
  the search engine is therefore not asked the word at all. It answers on the stored
  event, so what it returns, how much it reads and how often it is asked would follow
  from the hidden values: `NOT s3cr3t` would leave out the one event that holds the
  word in a masked field. Trailgrep asks the engine the rest of the query, removes the
  masked fields from the events it gets and matches the word on what is left. The
  count it reports is the count of what was kept. The same holds for an `ecs.*` field
  and for `field=*` on a field that a masked field can lie below (`user=*` when
  `user.email` is masked): `field=*` asks whether anything is there, and a hidden value
  must not count.
- An object or a list that holds nothing after the masked fields are removed is removed
  with them. An event whose `user` held only `user.email` reads like an event without
  `user`; an empty `{}` would say that something is hidden there. What was stored empty
  stays as it was stored.
- A mask is a path in the stored event, so it is applied before a query can move a
  value to another path. `rename` is the one stage that moves a whole object. A role
  that masks `user.email` may write `rename user as u`, because the query names only
  `user`. The object is moved without the masked field, so `u.email` is empty for that
  caller in every later stage. A subquery hands on its events in the same way: a `join`,
  a `let`, a set (`in {{ ... }}`) and `toscalar` get the events without the masked
  fields. Every other stage reads only the fields it names, and naming a masked field
  is refused.

Casey filters on the masked field:

```query
sourceIPAddress=198.51.100.7
```

```json
{
  "error": {
    "code": "masked_field",
    "message": "Your role hides the field sourceIPAddress, so a query cannot use it. Remove it from the query.",
    "field": "sourceIPAddress"
  }
}
```

Casey searches for the address as a bare word. An administrator gets two events for
the same text. Casey gets none, and `meta` says why:

```query
198.51.100.7
```

```json
{
  "events": [],
  "meta": {
    "matched": 0,
    "scanned": 0,
    "notes": ["free-text terms were matched against the fields your role can see"]
  }
}
```

### Normalized fields follow the mask

Every source also writes a normalized copy of some of its fields under `ecs`. For
CloudTrail, `ecs.source.ip` is computed from `sourceIPAddress` and
`ecs.user.target.name` from `requestParameters.userName`. A mask on the vendor's field
hides the normalized value as well. You do not list the `ecs.*` fields yourself.

Trailgrep decides this for each event, when it is about to show it:

1. It removes the masked fields from the event.
2. It runs the normalizer of the event's source type again on what is left.
3. It keeps only the `ecs` values that come out the same as the stored ones.

A value the normalizer can no longer produce was made from something the caller may
not see, so it is removed. When the normalizer would now take the value from another
field, the result differs from the stored one, and it is removed too. Nothing is put
in its place.

| Role masks | Removed from a CloudTrail event |
|---|---|
| `sourceIPAddress` | `sourceIPAddress` and `ecs.source.ip` |
| `requestParameters.**` | Everything under `requestParameters`, and `ecs.user.target.name`, `ecs.resource.name`, `ecs.resource.type` |
| `userIdentity.userName`, `userIdentity.arn` | Both fields, and `ecs.user.name`, `ecs.user.id` |
| `userAgent` | `userAgent` and `ecs.user_agent.original` |
| `ecs.user.**` | Only the normalized `ecs.user` object. `userIdentity.userName` stays |

The last row shows the direction: a mask on a vendor's field reaches the normalized
value, and a mask on an `ecs.*` field hides only that field.

**Queries that name a normalized field.** The engine stores `ecs.source.ip` as an
ordinary field and cannot tell which events got it from a masked one. So when the
caller's role masks anything and the query names an `ecs.*` field, Trailgrep does not let
the engine answer. It reads the events, masks them as above, and applies the filter and
the pipeline stages to what is left. The same happens for a bare word and for a field
glob that could match an `ecs.*` field.

An administrator looks for an address in the normalized field:

```query
ecs.source.ip=198.51.100.7 | stats count() as events by _type
```

```text
_type           events
aws:cloudtrail  1
okta:system     1
```

Casey filters on the same field. The filter finds nothing, because no event Casey is
shown carries that value:

```query
ecs.source.ip=198.51.100.7
```

```json
{
  "events": [],
  "meta": {
    "matched": 0,
    "scanned": 0,
    "notes": ["free-text terms were matched against the fields your role can see"]
  }
}
```

Casey groups by it. The two sign-ins Casey may see are read, and the table has no rows
because neither carries a value for the field:

```query
eventName=ConsoleLogin | stats count() as logins by ecs.source.ip
```

```json
{
  "columns": ["ecs.source.ip", "logins"],
  "rows": [],
  "meta": {"matched": 2, "scanned": 2, "pushdown": false}
}
```

A normalized field that was not computed from a masked field works as usual:

```query
ecs.event.action=ConsoleLogin | stats count() as logins by ecs.user.name
```

```text
ecs.user.name  logins
alice          1
bob            1
```

> **Note** The note in `meta` reads "free-text terms were matched against the fields
> your role can see" for all three kinds of query: a bare word, an `ecs.*` field and a
> field glob.

### Three cases that run in memory

Three situations cannot be answered by one request to the engine. Trailgrep then reads the
matching events, masks them, and runs the pipeline stages itself:

- the query reads indexes that the caller's roles restrict or mask in different ways;
- the caller has masked fields and the query holds a bare word;
- the caller has masked fields and the query names an `ecs.*` field, or a field glob
  that could match one;
- the caller has masked fields and the query asks `field=*` of a field that a masked
  field can lie below. With a mask such as `**.email` that is every field.

In the last three the engine is asked the query without those parts, so it reads every
event that passes the rest. Add what narrows the search in the vendor's own fields
(`eventName=ConsoleLogin`, `message:error`) and a time range.

Such a query is bound by the scan limit: 200,000 events unless the request sets
`max_scan`, and never more than the server's `query_max_scan_limit` (5,000,000 by
default). When the scan stops at the limit, `meta.partial` is `true` and the table is
computed over the events that were read. A query that names only the vendor's own
fields is not affected: it is answered as for any other caller, and only the answer is
masked.

A query with subqueries or `let` bindings cannot be run that way. In these situations
it is refused with status 400 and the code `scope_conflict`, and the message says what
to change. Casey sends:

```query
let seen = {{ eventName=ConsoleLogin | stats count() as n by ecs.user.name | fields ecs.user.name }}; ecs.user.name in $seen
```

```json
{
  "error": {
    "code": "scope_conflict",
    "message": "Your role hides some fields, so a free-text term or a normalised field (ecs.*) cannot be combined with subqueries or let bindings. Name the field to search, for example message:error, and use the vendor's own field in place of an ecs.* one, for example eventName=ConsoleLogin."
  }
}
```

The same question with the vendor's field is answered by the engine:

```query
let seen = {{ eventName=ConsoleLogin | stats count() as n by userIdentity.userName | fields userIdentity.userName }}; userIdentity.userName in $seen | stats count() as events by userIdentity.userName
```

```text
userIdentity.userName  events
alice                  1
bob                    1
```

## How it applies to alerts and what hangs off them

Alerts are kept in the metadata database, not in an index, so the search rules above do
not reach them. One module decides what a caller may see of an alert, and every reader
of stored alerts and cases goes through it. Each part of the scope has one rule:

| Part | Rule for an alert |
|---|---|
| Indexes | The alert is shown only when the caller may read **every** index its events came from |
| Restriction filter | The alert is shown only when **every** event it was made from passes the caller's filter for the index it came from: the sample events it keeps, and the events it only counted. See "Alerts and the rows a filter hides" below |
| Masked fields | Masked fields are removed from the sample events, with the normalized values computed from them. Text that the rule made from events (the title, the summary fields, the group values, the runbook link) is shown only when none of the fields it was made from is masked |
| Masked fields, text made from an `ecs.*` field | A group value or a summary field made from one normalized field is shown only when a sample event the caller sees carries that exact value in that field. A title or a runbook link made from normalized fields is withheld |

A mask hides values. It does not hide that an alert exists. An alert that lost
something says so: `redacted` lists what was withheld (`sample_events`, `title`,
`fields`, `group`, `runbook_url`) and `redacted_note` explains it in a sentence. A
withheld title is replaced by the name of the rule.

The second masked-fields row exists because an alert keeps a few sample events, not
every event it was made from. A value in the title that came from `ecs.source.ip` may be
a copy of a masked address, and the alert cannot be asked which event it came from. So
Trailgrep shows such a value only when it can point at a sample the caller is allowed to
see that still carries it. This applies only to callers whose role masks something.

A caller whose roles read every index with no filter and no masks sees alerts exactly
as stored, except those that a built-in index made (the next section). Whether that
is so is read from the roles themselves: one of them must hold
the index pattern `*`. A narrower pattern, such as `v*` or `*-index`, reads a part of
the indexes however many names it matches, and its holder is limited in every row of
the table below.

### Alerts made from a built-in index

A rule can read a built-in index by naming it:

```query
_index=_audit action=auth.login_failed | stats count() as n by user | where n >= 6
```

Its alert carries what the audit events held: the user in the title, the addresses in
the sample events. So the alert follows the index. It is shown only to a caller who
holds the permission of that index:

| The alert was made from | The caller needs |
|---|---|
| `_audit` | `audit:read` |
| `_usage` | `usage:read` |
| `_detections` | `alerts:read`, and roles that read every index with no filter and no masks, as for a search of `_detections` |

The index pattern `*` does not help, here as in a search. The built-in roles `analyst`,
`reader` and `agent` read every index and hold `alerts:read`, and not `audit:read` or
`usage:read`: they are not shown an alert that the audit log or the usage index made.
`admin` and `detection_engineer` hold all three permissions and see every alert.

An alert says that a built-in index made it in one of three places, and each of them
is enough:

- `provenance.indexes` names the index as it is stored, without the underscore
  (`audit`), when the alert recorded what was read;
- `provenance.indexes` names it as the rule writes it (`_audit`), when the alert names
  the indexes of its rule (`indexes_from` is `rule`);
- a sample event carries it in `_index`.

No other index can have one of these names. A correlation alert names the indexes of
the alerts it is made of, so it follows them. A rule that names no index, or a pattern
such as `a*`, reads no built-in index, and its alerts name none.

When the role that grants the permission has a restriction filter or masked fields,
they apply to the built-in index, and such an alert is judged by them like the alert
of any other index: see the tables above and below.

This is decided each time an alert is read, from what the alert says. Alerts that were
stored before are covered and are not changed. Every row of the table under "Alerts
and the rows a filter hides" holds for such an alert and a caller without the
permission, as it does for a hidden alert and a caller with a limited scope: the
lists, the counts beside a rule, cases, entity pages, Home, playbook runs, the MCP
tools and the AI analyst.

### Which indexes an alert names

An alert keeps at most five sample events, so its samples cannot say where all of its
events came from. The alert records that when it is made, from what was read, as
`provenance.indexes`:

| How the alert was made | The indexes it names |
|---|---|
| A rule that is counted at ingest | The index of every event that was counted for the group, also across a restart |
| A rule that is run as a search | Every index the search went over, and every index that a subquery or a `let` in the rule names |
| A check of past data that opens alerts | The index of every event the alert's group was made from, for a rule that is filters and at most one `stats`. For a rule with other stages: the index of every event of the window. For a rule whose windows are computed by the search engine: every index those searches went over |
| A correlation rule | The indexes of every alert it is made of |

Where what was read does not say it, the alert names every index its rule names, and
`provenance.indexes_from` is `rule` instead of `read`. A rule that names no index reads
all of them, so such an alert is shown only to a caller who may read every index
(the built-in ones aside, which a rule reads only when it names them). This is the
case for an event that reached a rule without the name of its index, for a rule that
fired because nothing matched, and for counts that were stored before Trailgrep kept
the index of every counted event. A correlation alert with such a part names every
index its member rules name.

An example. A rule counts failed sign-ins by user over every index and fires at six.
alice has three in the index `secret` and, a little later, five in `prod`. The alert
keeps her five newest events, all from `prod`, and names `prod` and `secret`. A role
that reads `prod` only is not shown the alert: its count and the addresses in its
title were made from events in `secret` as well.

Alerts that an earlier version opened from a rule counted at ingest, or from a check of
past data, name the indexes of their sample events alone, which can be too few. They
are not changed by an upgrade: such an alert has no `indexes_from` in its `provenance`,
and it is shown as before. The alerts of a live rule that was run as a search already name every
index the search went over. An alert with no `provenance` at all (one that Trailgrep
raised about itself) stays hidden from every caller whose scope is limited.

### Alerts of a rule that changes its events

The rules above read the sample events as they are stored: a mask is a path in the
stored event, and a restriction filter reads the fields of the stored event. Most alerts
keep stored events as samples: a rule that only filters, a rule with `stats`, a
first-seen rule. A rule whose query returns events and changes them on the way keeps
the changed events. After `rename userIdentity as actor` the masked
`userIdentity.arn` lies at `actor.arn`, where no mask finds it, and after
`eval team="a"` every sample passes the filter `team=a`.

Each alert therefore records how its sample events were made, and a caller with a
limited scope is answered from that record:

| The rule's query | A caller with masks | A caller with a restriction filter |
|---|---|---|
| Only filters, sorts or cuts its events (`where`, `sort`, `head`, `tail`, `dedup`), or returns a table (`stats`, `timechart`, `top`, `fields a, b`) | The samples are stored events. Masked fields are removed as described above | The alert is judged on its sample events as described above |
| Writes, renames or drops fields of its events (`eval`, `rename`, `rex`, `lookup ... output`, `fields - a`) | A field the query wrote is shown only when none of the fields it was made from is masked. A field the query renamed away or dropped is not shown. The rest of the event is masked by path. The `ecs` object of such a sample is not shown at all | The alert is not shown when the query wrote, renamed or dropped a field the filter reads, or when the filter holds a bare word or a field glob. Otherwise it is judged on its sample events |
| Adds columns from somewhere else to its events: a `join`, a `let`, a subquery in a stage, a `lookup` without `output` | The sample events are withheld | The alert is not shown |
| A correlation rule. Its samples are summaries of the alerts it is made of, with the title and group value of each | The sample events are withheld | The alert is not shown |

Withheld sample events are reported as `sample_events` in `redacted`. An administrator
sees every alert as stored. So does anyone whose scope is not limited, for the alerts
that no built-in index made.

The right-hand column is about the sample events only. A caller with a restriction
filter must pass it and one more test: the alert has to show that the events it only
counted pass the filter too. The next section, "Alerts and the rows a filter hides",
says how.

The title, the summary fields and the group values follow the same record. Text made
from `actor.arn` after `rename userIdentity as actor` counts as made from
`userIdentity`, however many stages moved it. A rule that joins the whole events of a
subquery (`join type=left {{ eventName=CreateAccessKey }} on eventName prefix got`) can
carry any field into its text under a name of its own, so all the text such a rule
made is withheld from a caller with masks.

### Alerts and the rows a filter hides

An event that does not pass a restriction filter does not exist for the holder. An
alert keeps five sample events at most, and its count, its title and its summary fields
are made from every event of its group. Judging the samples alone would show a holder
of `team=a` an alert that says "10 keys were made" when four of the ten are rows of
another team: the five newest happened to be their own.

So each alert records what can be said about every event it was made from, and a
caller with a restriction filter is shown the alert only when one of three things
holds, for each index the alert names:

| What the alert shows | Example |
|---|---|
| It is made from its sample events alone, and each of them passes the filter. This holds for a rule that returns events when the group has five events or fewer. For a rule with `stats` it holds when the rule's stages, run again over the sample events alone, give the same rows: the same count, the same values in every column | The rule `eventName=CreateAccessKey \| stats count() as n by user`, three matching events of one user, all in team a: three samples make the row `n` = 3 again. With six events the five samples make `n` = 5, not 6, and the alert is not shown |
| Each part of the caller's filter is a part of the rule's own filter, word for word. Parts are what is joined by `and` | The caller's filter is `team=a`. The rule is `team=a eventName=CreateAccessKey \| stats count() as n by user` |
| A part of the caller's filter asks for the value the alert is grouped by: `field=value`, and the alert's group value for that field is that value. The field must be a `by` field of a `stats` that follows the filter directly, or a field of the event that no stage of the rule wrote, renamed or dropped | The caller's filter is `recipientAccountId=111122223333`. The rule ends in `\| stats count() as n by recipientAccountId, user` and is grouped by both: the alert of that account is shown, the alerts of other accounts are not |

The second and third can be mixed: with the filter `team=a recipientAccountId=111122223333`
one part may come from the rule's filter and the other from the group. A filter with
`or` is shown the alert when one side holds.

Any other alert is not shown to a caller with a restriction filter, whatever its
sample events are. That covers:

- a rule with a threshold over many events that neither filters on nor is grouped by
  what the caller's filter reads;
- a part of the caller's filter that is not `field=value`: a `NOT`, a comparison, a
  wildcard, a bare word, a network. (An event can hold several values in one field, so
  a group value does not answer a `NOT`.) Such a part counts only when the rule's
  filter holds it word for word;
- a rule that reads rows through another query (a subquery, a `let`, a join): the
  alert depends on events that its own filter never saw;
- a first-seen rule, unless the second or third row holds: it fires on what no earlier
  event held, and those events are not among its samples;
- a correlation rule.

To give a team its alerts, write the rule so that the alert can show it: group the rule
by the field the team's filter reads, or put the team's filter into the rule.

| Where | What a caller with a limited scope gets |
|---|---|
| Alert list, `GET /v1/alerts` | Only the alerts they may see. `total` counts only those |
| One alert, `GET /v1/alerts/{id}` | The alert without what is masked, or status 404 with "No such alert." The answer for a hidden alert is the same as for an id that does not exist |
| Changing alerts | `PATCH` on a hidden alert answers 404 and changes nothing. A bulk change lists hidden alerts under `failed` with "No such alert." |
| Searching `_detections` | Refused. A detection carries text and sample events from any index, so a caller with a limited scope reads alerts through the alert list. A caller who is not limited searches it with `alerts:read`. The detections that `_audit` or `_usage` made are left out of every such search, also of a subquery, an export and a report, unless the caller holds `audit:read` or `usage:read` with no filter and no masks. They are found by `provenance.indexes` and by `_index` of the sample events |
| [Cases](../triage/cases.md) | A case is shown only when the caller may see **every** linked alert and **every** pinned event in full, with nothing withheld. Otherwise it answers 404 and is left out of lists and counts. Linking an alert needs that alert in full. Notes and tasks are written by people; `cases:read` grants them. A pinned event is judged as the stored event it is a copy of, so the server must have read it from an index itself: see "Pinned events" below. A pinned event that says it is of a built-in index, in `_index` or in `origin.index`, hides the case from a caller without the permission of that index |
| Home, `GET /v1/home` | Open alerts, alerts per day and the top entities are counted alert by alert, so a number on Home never says more than the alert list does. The open alerts are counted over every open alert, however many of them the caller may not see, so Home says no less than the list either. The count stops only after 100,000 open alerts (`TRAILGREP_HOME_OPEN_ALERT_SCAN`, 1,000 to 10,000,000). Then `alerts.open_truncated` is `true`, the numbers are lower bounds, and the "needs attention" item stays and says that not every open alert was counted. The alerts of the last 14 days and the top entities are made from the newest 5,000 alerts (`TRAILGREP_HOME_ALERT_SCAN`, 1,000 to 10,000,000); with more, the panel says `truncated` |
| Numbers beside a rule: the rule list, a rule's page, `GET /v1/rules/noise`, `GET /v1/rules/health` | Alerts in seven days, alerts per day, the last time the rule fired and the false-positive share count only the alerts the caller may see. A rule whose alerts are all hidden reads as one that has not fired. These routes ask for `rules:read`. A caller without `alerts:read` may see no alert, so for them every rule reads as one whose alerts are all hidden: 0 alerts, no last time fired, a false-positive share of 0, and an empty noise report |
| [System health](../operations/health.md): `GET /v1/health/rules`, `GET /v1/health`, `GET /v1/health/history`, `GET /v1/status` | The rules check is made again for the caller from the alerts they may see: the alerts of a rule, the last time it fired, whether it is noisy and whether it never fired, in `GET /v1/health/rules` and in `rules.never_fired` of `GET /v1/status`. Where the check is shown in brief, among the parts of `GET /v1/health` and in the history, its words leave out how many rules never fired and how many are noisy, because those were counted over every alert. Errors and slow runs are told to everyone. These routes ask for `health:read`. A caller without `alerts:read` may see no alert, so the check is made for them as for a caller whose scope hides every alert: each rule reads as one that has not fired. A caller without `rules:read` gets no rows at all, and on Home one "needs attention" item that says how many rules fail, without their names and errors |
| [Metrics](../operations/metrics.md), `GET /metrics` | Refused with status 403 and `"reason": "data_scope"`. The page counts the alerts and the events of the whole server, so beside `settings:read` it needs a data scope that hides nothing: every index with no filter and no masks, and the built-in indexes with `audit:read`, `usage:read` and `alerts:read`. A monitoring system reads it with the metrics token |
| [Audit log](audit.md), `GET /v1/audit` and a search of `_audit` | Needs `audit:read`. The audit event of an alert names it by its rule and its id and says what was done to it. It never holds the title, the group values, the summary fields, the sample events or the notes, for any reader. The audit event of a case leaves out the events pinned to it |
| Index list, `GET /v1/indexes` | For an index the role reads through a restriction filter, `events`, `earliest_at` and `latest_at` are counted by searches run as the caller, `size_bytes` is null and `pending_deletion_events` is 0. The engine's own figures are for the whole index |
| [Deleting events](data-lifecycle.md) | A deletion and its preview are refused with status 403 for a caller whose roles hide rows or fields of the index. The answer is the same whatever the filter matches, and nothing is counted first. The list of an index's deletions, `GET /v1/indexes/{name}/deletions`, is refused in the same way: a deletion keeps its filter and its count. A deletion that does not finish is listed in the health answer and on Home only for a caller who reads the whole index |
| [Entity pages](../triage/entities.md) | Events come from searches run as the caller. Fields the role masks are left out of the entity's own queries. Related alerts and cases follow the rows above |
| [MCP tools](../ai/tools.md) | Tools read events only through searches run as the caller. The alert and case tools use the alert rules above; a hidden alert is reported as not found |
| [AI analyst](../ai/ai-analyst.md) | Triage of an alert the caller may not see answers 404. With the in-process backend, every tool call of a run is made as the caller who started it. With the hosted backend, the agent calls the tools with its own API key, so the role of that key is the limit, not the role of the person who asked |
| [Playbook runs](../respond/index.md) | A run keeps the title and group values of its alert. A limited caller sees a run only when they may see that alert in full, or, for a run without an alert, when they asked for it. They cannot start a run for an alert they do not see in full |
| [Report output](../reports/index.md) | See the next section |
| [Compliance evidence](../compliance/index.md) | Evidence queries run as the account that asks. Items taken from the product need the permission that reads them directly. Counts of alerts and cases include only what the account may see, and the table's note says so |

### Pinned events

A pin keeps a copy of an event with the case. A mask is a path in the stored event and
a restriction filter reads its fields, so a copy can be judged only when it is known to
be a stored event of a known index. A copy that someone sent in is not: it may be a row
after `rename userIdentity as actor`, where the masked `userIdentity.arn` lies at
`actor.arn`; it may be a row after `eval team="a"`; it may name an index it did not
come from.

So each pinned event records whether the server read it from an index itself, from
which index, and whether the copy is the whole event:

| The pin | A caller with a limited scope |
|---|---|
| Made with `event_id`, or with an `event` that is exactly the event the server found under its `_id`, by someone whose role masks nothing in that index | Sees the case when they may read that index, the event passes their restriction filter and none of its fields is masked for them |
| The same, made by someone whose role masks fields of that index. The copy lacks those fields | A caller without a restriction filter sees the case when none of the remaining fields is masked for them. A caller with a restriction filter sees it only when their filter and masks for that index are the ones the copy was read under: a filter cannot be asked of an event with fields missing, and under the same scope the event passed that same filter when it was pinned |
| An `event` the server could not find as sent: a changed row, an edited event, an event past its retention | Does not see the case |
| Made before this was recorded | Does not see the case |

The index a pin shows is the one the server read the event from, whatever the request
said. A caller with a limited scope cannot send an `event` that the server cannot find:
the request is refused with status 400, because the case would disappear for them as
well. Whoever is not limited sees every case.

### Reports

A scheduled report runs as its **owner**, with the owner's current roles and data
scope. "Run now" and preview run as the caller. Only the owner can change a report;
someone else with `dashboards:write` takes ownership first
(`POST /v1/reports/{id}/take-ownership`), and the report then runs as them. When the
owner is gone, disabled or no longer allowed to schedule reports, the run fails and
says so.

The output of a run holds what one account's scope let through. Each kept run records a
name for that scope: a hash of its index patterns, filters and masks, without role
names, and the built-in indexes (`_audit`, `_usage`, `_detections`) the account could
read. A caller reads the output in one of two cases:

- Their scope is the same scope.
- Their scope is not limited, and they read every built-in index that the account
  the run was made as could read. `*` reaches no built-in index, so this is about
  permissions: a run made by an administrator, who holds `audit:read`, `usage:read`
  and `alerts:read`, is read only by a caller who holds all three, whatever index the
  report reads. A `reader` or an `analyst` holds `alerts:read` alone and does not read
  it. They read the runs of an account that holds no more than they do, so let such an
  account own a report that is made for them (take ownership), or let them run it.

A run that was kept before runs recorded the built-in indexes does not say which of
them it may hold. It is read by the same scope, and otherwise only by a caller who is
not limited and holds all three permissions. Nothing is rewritten in the kept runs. A
kept check of past data (`GET /v1/rules/backtest`) follows the same rule, and answers
404 for a check the caller may not read.

Every run in the API carries `readable`. When it is `false`, `download` is
`null`, `not_readable_reason` says whose access the run was made with, and the download
route answers 403 with the code `run_not_readable`.

A run that is not readable for a caller tells them that it exists, what started it,
when, as which account and how it ended (`status`). Everything on the record that was
made from the data is left out, in the list of runs and in a single run alike: how many
rows a part kept of how many (`cut`), the parts that are incomplete, skipped or failed
and why (`incomplete`, `skipped`, `error`, `errors`), `complete`, the files with their
names and sizes (`files`, `bytes`) and what was sent (`delivery`). A count of events
the caller's filter hides would give them away, and so would the title of a panel of a
dashboard that is not shared with them. `withheld` lists the fields that were left out.

## It fails closed

When Trailgrep cannot tell whether a caller may see something, the answer is no.

| Situation | Result |
|---|---|
| The alert does not say which index its events came from | Not shown to a caller with a limited scope |
| The caller has a restriction filter and the alert kept no sample event | Not shown |
| A restriction filter no longer parses | Searches are refused with the code `restriction_invalid`; alerts from that index are not shown |
| The filter cannot judge a sample event | The alert is not shown |
| The alert does not show that every event it was made from passes the caller's restriction filter, or does not say what it was made from | The alert is not shown |
| Trailgrep does not know which fields a piece of alert text was made from | The text is withheld from a caller with masks |
| The alert does not say how its sample events were made, or its rule put columns from other rows into them (a join, a `let`) | The sample events are withheld from a caller with masks. The alert is not shown to a caller with a restriction filter |
| The rule's query changed a field that the caller's restriction filter reads | The alert is not shown |
| A pinned event that the server did not read from an index itself, or that was pinned before this was recorded | The case is not shown to a caller with a limited scope |
| A caller whose scope cannot be read | Reads no index |
| A scope that does not say which roles it is made of | Limited: it is never taken for one that reads everything |
| A report run or a kept check of past data that does not say what scope it was made with, or which built-in indexes its account could read | Readable only by callers who are not limited and hold `audit:read`, `usage:read` and `alerts:read` |
| Rows the server kept for a caller whose scope has changed since they were read: a query job, a result an agent pages through | Dropped, never shown |
| A permission name the code does not know | Refused for everyone, administrators included |

Rights are read again on every request. Removing a role takes effect on the holder's
next request, inside an open session too. Every refusal is written to the
[audit log](audit.md) as `access.denied` with the reason.

Rows that the server keeps for a caller follow the same rule. The rows of a
[background query job](../query/saved-and-jobs.md) and a result that an agent pages
through with [`fetch_results`](../ai/tools.md) were read before the request that asks
for them. They are kept with a name for the scope they were read under: a hash of its
index patterns, filters and masks, without role names. They are shown again only while
the caller's scope has that name. After any change of the scope, also one that only
widens it, the job shows `failed` with the code `access_changed`, the agent's result is
gone, and the rows are dropped. The query is run again and reads what the caller may
read now.

## Worked example: a contractor

Casey holds the `contractor` role from the top of this page. `GET /v1/me` shows the
scope Casey has, under `data_scope` (shortened):

```json
{
  "indexes": ["cloud", "_detections"],
  "restriction_filters": ["recipientAccountId=111122223333"],
  "masked_fields": ["**.accessKeyId", "sourceIPAddress"],
  "uniform": true
}
```

`_detections` is listed because the role holds `alerts:read`.

**A search.** Casey looks up one user's sign-ins:

```query
eventName=ConsoleLogin userIdentity.userName=alice
```

The stored event holds `sourceIPAddress`, `userIdentity.accessKeyId` and
`ecs.source.ip`. Casey gets it without all three:

```json
{
  "_time": "2026-12-24T09:01:00Z",
  "_type": "aws:cloudtrail",
  "eventName": "ConsoleLogin",
  "eventSource": "signin.amazonaws.com",
  "awsRegion": "us-east-1",
  "recipientAccountId": "111122223333",
  "userIdentity": {
    "type": "IAMUser",
    "userName": "alice",
    "arn": "arn:aws:iam::111122223333:user/alice",
    "accountId": "111122223333"
  },
  "ecs": {
    "event": {"action": "ConsoleLogin", "outcome": "success", "provider": "signin.amazonaws.com"},
    "user": {"name": "alice", "id": "arn:aws:iam::111122223333:user/alice"},
    "cloud": {"provider": "aws", "account": {"id": "111122223333"}, "region": "us-east-1"}
  },
  "_index": "cloud"
}
```

**The alert list.** The workspace holds three alerts of the rule
`aws.iam.access-key-created-for-another-user`. Alice's event is in `cloud` in account
`111122223333`. Bob's is in `cloud` in account `444455556666`. Carol's is in `identity`.
An administrator sees three. Casey's `GET /v1/alerts` answers `"total": 1`:

| Alert | Casey sees it? | Why |
|---|---|---|
| Alice's | Yes, with `redacted` | The index and the filter allow it. Two of the rule's summary fields are made from masked fields |
| Bob's | No | Its sample event does not pass the restriction filter |
| Carol's | No | Its event came from an index outside the scope |

The rule writes seven summary fields. An administrator sees all seven. Alice's alert,
as Casey gets it (the sample event is shortened):

```json
{
  "rule_id": "aws.iam.access-key-created-for-another-user",
  "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
  "severity": "high",
  "status": "open",
  "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
  "fields": [
    {"label": "Target user", "value": "deploy-bot"},
    {"label": "Actor", "value": "arn:aws:iam::111122223333:user/alice"},
    {"label": "Region", "value": "us-east-1"},
    {"label": "Account", "value": "111122223333"},
    {"label": "User agent", "value": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15.0 exe/x86_64"}
  ],
  "redacted": ["sample_events", "fields"],
  "redacted_note": "Some details of this alert are hidden because your role hides fields the rule uses.",
  "sample_events": [
    {
      "_time": "2026-12-20T10:10:50Z",
      "_type": "aws:cloudtrail",
      "eventName": "CreateAccessKey",
      "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"},
      "requestParameters": {"userName": "deploy-bot"},
      "responseElements": {"accessKey": {"userName": "deploy-bot", "status": "Active"}},
      "recipientAccountId": "111122223333",
      "ecs": {
        "user": {"name": "alice", "target": {"name": "deploy-bot"}},
        "cloud": {"provider": "aws", "account": {"id": "111122223333"}, "region": "us-east-1"}
      },
      "_index": "cloud"
    }
  ]
}
```

Two summary fields are gone: "New key id", made from
`responseElements.accessKey.accessKeyId`, and "Source IP", made from `sourceIPAddress`.
The sample event lost `sourceIPAddress`, both `accessKeyId` fields and `ecs.source.ip`.
The title is intact because it is made from `responseElements.accessKey.userName` and
`userIdentity.arn`, and neither is masked.

**The hidden alerts.** Opening Bob's or Carol's alert by its id answers:

```json
{"error": {"code": "not_found", "message": "No such alert."}}
```

With `alerts:write`, a bulk acknowledge of all three ids changes one alert and reports
the other two:

```json
{
  "updated": 1,
  "failed": [
    {"id": "alr_01makc0ez5vq9k0kx17qyyb6h1", "error": "No such alert."},
    {"id": "alr_01makc0ez49rq4chztydqtwv8k", "error": "No such alert."}
  ]
}
```

**The detections index.** Casey cannot search it:

```json
{
  "error": {
    "code": "forbidden",
    "message": "Your role limits the data you may read, so the built-in index _detections cannot be searched. The alert list shows the alerts you may see.",
    "index": "_detections"
  }
}
```

**A case.** A case that links Alice's alert is not shown to Casey, because Casey does
not see that alert in full: its sample event lost fields and two summary fields are
withheld. Every CloudTrail event carries `sourceIPAddress`, so with
this role Casey sees no case that links a CloudTrail alert. To let a contractor work
cases, give them a role without masks on that index, or keep the masked values out of
the index with [redaction](../transform/redaction.md).

## What masking does not cover

Four limits of masked fields. Plan a role around them.

**1. A mask is a path glob, not a value.** It hides the paths it matches and the
normalized values computed from them. It does not find the same kind of value under
another path. CloudTrail holds an access key id in more than one place:

| Mask | `userIdentity.accessKeyId` | `responseElements.accessKey.accessKeyId` |
|---|---|---|
| `userIdentity.accessKeyId` | Hidden | **Shown** |
| `**.accessKeyId` | Hidden | Hidden |

Write `**.name` globs for values that can sit at several depths, as the `contractor`
role does. Free text is not covered either: a raw message that happens to contain an
email address is shown unless you mask the field that holds the message.

**2. Custom sources lose the whole `ecs` object.** The check needs the normalizer of
the event's source type. An event whose `_type` is not one of the built-in source
types, or has no normalizer, cannot be checked. A caller with any mask on that index
gets such events without `ecs`, and a filter on an `ecs.*` field matches none of them.
The vendor's own fields are shown as usual.

**3. Fields added by enrichment are not recomputed.** A [transform step](../transform/steps.md)
that adds fields from a lookup table, GeoIP or threat intelligence writes them under
their own names. Masking `sourceIPAddress` does not hide a country or a network owner
that an enrichment step derived from it. Mask those fields by name.

**4. A normalizer that changes can only hide more.** Stored events keep the `ecs`
values their normalizer wrote at ingest. After an upgrade that changes how a source is
normalized, the new normalizer may not reproduce an old value, and a caller with masks
then sees fewer `ecs` values on older events. It never shows more.

To remove a value for everyone, administrators included, use
[redaction](../transform/redaction.md) at ingest. It changes the stored event.

### A test that was run

The rules for alerts were checked on a running server with the public Stratus Red Team
attack logs and a contractor role: index pattern `attack-*`, a restriction filter and
masked fields. With three different restriction filters, the alerts shown to the
contractor were exactly the alerts whose sample events pass the filter: 21 of 21, 13 of
13 and 4 of 4. No alert was shown or hidden wrongly, and no masked value appeared in
any alert detail. This is one test on one data set. It is not a guarantee, and the
code has not had an outside security review. The test was run when an alert was judged
on its sample events alone. The rule is stricter now (see "Alerts and the rows a filter
hides"), so some of those alerts would no longer be shown. The test has not been
repeated since.

## What a data scope does not limit

- **Detection rules.** A rule runs as the system, over every index, whoever wrote it.
  The alert it makes is then shown or hidden by the rules above. Who may write rules is
  decided by `rules:write`, and who may make one active by `rules:promote`.
- **Rule text.** Anyone with `rules:read` can read every rule and its query.
- **Sinks.** An alert sent to Slack, a pager or a webhook leaves Trailgrep as the rule made
  it. Whoever reads that channel sees it.
- **Writes.** `rules:write`, `lookups:write` and the other write permissions are not
  tied to an index.
- **Lookup tables.** A table is readable by everyone who holds `lookups:read`.
- **Notes and tasks.** Text that people write on alerts, cases and entities is not
  checked against masks. Do not paste a masked value into a note.

## Rules that sit next to the data scope

These are not part of a role's data scope, and they decide who may do what with data
all the same.

| Rule | Why |
|---|---|
| Opening alerts from a check of past data needs an unlimited scope. `POST /v1/rules/backtest` reads events as the caller, so a limited caller checks only what they may read. With `open_alerts` the call also needs `alerts:write`, and it is refused with 403 and `"reason": "data_scope"` for a caller whose scope is limited | An alert is a shared record. One made from a part of the data would tell everyone else less than a rule would |
| An exception on an **active** rule needs `rules:promote`, as a maintenance window and an override do. On a rule in `staging` or paused, `rules:write` is enough. Removing an exception needs `rules:write` only | An exception takes alerts away from everyone |
| A playbook run that needs approval cannot be approved by the person who asked for it, and an API key counts as its owner and as whoever made it. Such an approval is refused with `"reason": "requester_key"` | Two different people are required. See [API keys](api-keys.md) |
| An API key made for another person is recorded as `api_key.create_for_other` and shown on the key as `created_by_other`. The setting `keys_for_other_people` forbids it | What the key reads is logged under its owner's name |
| Sign-in itself: a second step, the password policy and the sessions of a user | See [Two-step sign-in](mfa.md) |

The refusal for `open_alerts` reads: "Your role reads a part of the data. Alerts are
shared, so they are opened only from all of it". These rules were read from the route
code and its tests; the calls were not made for this page.

## Limits

- A mask follows field paths and the normalized values computed from them. It does not
  cover custom sources' `ecs` values one by one, enrichment fields or free text. See
  "What masking does not cover" above.
- For a caller with masks, a query that names an `ecs.*` field, holds a bare word or
  asks `field=*` above a masked field is answered in memory within the scan limit, and
  cannot use subqueries or `let`. The engine does not narrow the search by those
  parts, so such a query reads more than it does for other callers and is `partial`
  sooner.
- How long a search takes depends on everything the index holds, also on rows and
  fields the caller cannot see: the size of a hidden field, the events a restriction
  filter leaves out. Trailgrep does not hide that. An aggregate over an object that a
  masked field lies below (`stats count(user)`) also makes the engine count the
  values at and below it once, to learn their kind; the count is not shown.
- A mask on a field that every event of a source carries makes every alert of that
  source `redacted` for the holder, and so hides every case that links one.
- A case is all or nothing: one linked alert that the caller does not see in full hides
  the whole case.
- For a caller with a limited scope, lists of alerts, cases and playbook runs are
  filtered record by record. The alert list is read on until a page is full, and its
  `total` counts every alert the caller may see. For cases and for playbook runs, one
  call reads up to 5,000 records to fill its page (`TRAILGREP_CASES_SCOPE_SCAN`,
  `TRAILGREP_PLAYBOOK_RUNS_SCOPE_SCAN`): a page can be short, or empty, and still have
  a `next`, and following `next` reaches every record. The `total` of these two lists
  covers the newest 5,000 matching records; when there are more, the answer says
  `"partial": true` with a `note`.
- An alert made before Trailgrep recorded which index its events came from is hidden from
  every caller with a limited scope.
- An alert made before Trailgrep recorded how its sample events were made is treated as
  one whose samples may have been changed, unless its rule was evaluated at ingest
  (such a rule cannot change events). A caller with masks sees it without sample
  events, and without the text that is shown only when a sample event vouches for it:
  text made from an `ecs.*` field, or from an object that a masked field can lie
  below. A caller with a restriction filter does not see it. New alerts carry the
  record. Old ones are not rewritten.
- A caller with a restriction filter is shown an alert only when the alert shows that
  every event it was made from passes the filter. An alert that is not made from its
  sample events alone shows that only through its rule's filter or its group values,
  so a rule that was not written with the filter in mind raises alerts that such a
  caller does not see. Nothing tells them that an alert was left out.
- An alert that is left out can still be missed. A caller who knows a rule and counts
  their own events can work out that an alert should be there; when it is not, rows
  they cannot see were counted with theirs. Hiding an alert does not hide that. What
  they learn is that such rows exist in that group and window, not what they hold.
- An alert made before Trailgrep recorded what its events passed and held is not shown
  to a caller with a restriction filter. New alerts carry the record. Old ones are not
  rewritten.
- A case with a pinned event that the server did not read from an index itself is
  hidden from every caller with a limited scope. That includes every event pinned
  before Trailgrep recorded this. To show such a case to them, remove the pin and pin
  the event again by `event_id` and `index`, while the event is still in the index.
- There is no explicit deny. To take access away, remove or replace the role that
  grants it. Adding a role never narrows a scope.
- The access-control code has not had an outside security review.
