---
title: Indexes and the built-in indexes
description: Search one index, several or all of them, and query the built-in indexes _audit, _usage and _detections with ready queries.
order: 83
---

# Indexes and the built-in indexes

An index is a named set of events with its own retention and access rules. A query
searches every index you may read unless you name the ones you want. Trailgrep also keeps
three indexes about itself, which you query in the same language.

The shortest example counts the events of each source type across every index:

```trailgrep
* | stats count() as events by _type
```

```result
_type                events
aws:cloudtrail       19
aws:route53resolver  5
aws:vpcflow          7
crowdstrike:fdr      6
github:audit         8
k8s:audit            8
nginx:access         6
okta:system          12
```

The example data has six indexes: `cloudtrail`, `okta`, `github`, `k8s`, `network` and
`endpoint`.

## Choose the indexes

| You write | It searches |
|---|---|
| Nothing | Every ordinary index that you may read. The built-in indexes are left out |
| `_index=okta` | One index |
| `_index=(okta github)` | The indexes in the list |
| `_index=o*` | Every ordinary index whose name matches. `*` stands for any characters |
| `_index=*` | The same as writing nothing |
| `_index=_audit` | A built-in index. See [below](#the-built-in-indexes) |
| `_index=(okta _audit)` | An ordinary index and a built-in one together |

`@index=okta` and `_index:okta` mean the same as `_index=okta`.

```trailgrep
_index=(okta github) | stats count() as events by _type
```

```result
_type         events
github:audit  8
okta:system   12
```

```trailgrep
_index=o* | stats count() as events by _type
```

```result
_type        events
okta:system  12
```

Index names are case-sensitive, and so are the patterns.

### `_index` in the filter

In the filter, `_index` chooses where to search before anything else runs. It is not an
ordinary term:

- It takes `=` or `:` only. `_index!=okta` and `_index in (okta, github)` are errors.
- It cannot stand under `or` or `not`. See [Boolean logic](boolean.md).
- Several `_index` terms add up. `_index=okta _index=github` searches both.
- A search for a word and a wildcard in a field name do not see it. `okta` as a bare
  word searches the values of the events, and `**=okta` finds nothing.

### `_index` in the result

Every event that a query returns carries `_index`, the name of the index it came from.
Stages can use it like any other field: group by it, sort by it, test it in `where`, show
it with `table`.

```trailgrep
bob | stats count() as events by _index
```

```result
_index      events
cloudtrail  8
endpoint    3
github      3
k8s         4
okta        5
```

```trailgrep
_index=(okta github) bob
| where _index != "okta"
| sort _time
| table _index, _time, action
```

```result
_index  _time                 action
github  2026-12-20T09:10:00Z  repo.access
github  2026-12-20T09:12:00Z  protected_branch.destroy
github  2026-12-20T09:15:00Z  org.add_member
```

Two things to know:

- The engine has no field for the name of an index. For `stats ... by _index` and
  `timechart ... by _index` the gateway asks the engine once for each index and puts the
  name of the index into the rows. No event is read, so the scan limit does not apply,
  and a note in the result says that there was one aggregation per index. This is done
  for up to 64 indexes, when the engine can answer the rest of the stage for every one
  of them. In the other cases the gateway reads the matching events, up to the scan
  limit: more than 64 indexes, a stage that would read rows on one index too, `top` or
  `rare` on `_index`, and a caller whose roles restrict the indexes of the query in
  different ways. See [Performance](performance.md).
- An event from a built-in index carries the name without the underscore: `audit`,
  `usage` or `detections`.

```trailgrep
_index=(okta _audit) | stats count() as events by _index
```

```result
_index  events
audit   12
okta    12
```

### Names that do not exist

A name that matches no index is an error with the code `unknown_index`. A name that
your role may not read is refused with the code `forbidden`. A pattern with `*` is never
an error: when it matches nothing, the query searches nothing and the result is empty.
`meta.indexes` lists the indexes that were searched, which is none here, and a note in
`meta.notes` says that no index matches and that nothing was searched.

```trailgrep
_index=no* | count
```

```result
count
0
meta: indexes=[] matched=0 notes=["no index matches _index=no*; nothing was searched"]
```

So check `meta.indexes` and the notes of a query that returns nothing before you
conclude that nothing happened.
`GET /v1/indexes` lists the indexes, and `GET /v1/indexes/{name}/fields` lists the fields
of one index with their most common values.

## Search across sources

Without `_index`, one query covers every source. A word search finds a value wherever
it appears, in any field:

```trailgrep
203.0.113.50 | stats count() as events by _type
```

```result
_type                events
aws:cloudtrail       10
aws:route53resolver  1
aws:vpcflow          2
crowdstrike:fdr      1
github:audit         6
k8s:audit            4
okta:system          5
```

Field names differ between sources: the address is `sourceIPAddress` in CloudTrail,
`client.ipAddress` in Okta and `actor_ip` in GitHub. The normalized `ecs.*` fields have
one name in every source, so use them to filter and group across indexes:

```trailgrep
ecs.source.ip=203.0.113.50
| stats count() as events, earliest() as first, latest() as last by _type
```

```result
_type           events  first                 last
aws:cloudtrail  10      2026-12-20T09:01:10Z  2026-12-20T11:46:00Z
github:audit    6       2026-12-20T09:10:00Z  2026-12-20T10:41:00Z
k8s:audit       4       2026-12-20T09:35:00Z  2026-12-20T09:50:00Z
okta:system     5       2026-12-20T08:58:10Z  2026-12-20T09:00:45Z
```

```trailgrep
ecs.user.name=bob
| stats count() as events, dc(ecs.event.action) as actions by _type
```

```result
_type            events  actions
aws:cloudtrail   8       5
crowdstrike:fdr  3       1
github:audit     3       3
okta:system      5       3
```

A query that names no index reads all of them. Name the index when you know it: the
query has less to read. See [Performance](performance.md).

A subquery chooses its indexes by itself, so one query can take a list from one index
and use it in another. See [Joins, subqueries and let](joins.md).

## The built-in indexes

| Name | What it holds | Source type | Permission you need |
|---|---|---|---|
| `_audit` | Sign-ins, changes, refusals and queries, each with the person or key that did it | `trailgrep:audit` | `audit:read` |
| `_usage` | One event for each measured amount: bytes and events ingested, queries run, events scanned | `trailgrep:usage` | `usage:read` |
| `_detections` | One event each time a detection rule fired, including the ones that were not delivered | `trailgrep:detection` | `alerts:read` |

Rules that are different from an ordinary index:

- A built-in index is searched only when you name it. `*` and `_index=*` leave it out.
- A wildcard never matches it. Write the whole name.
- It is granted by its permission, not by the index list of your role.
- You cannot write to it.
- An event takes a few seconds to appear after the thing happened.

The fields of each index are listed in [Built-in indexes](../system-indexes/index.md).
The rest of this page is queries that you can copy.

### `_audit`: who signed in

```trailgrep
_index=_audit action=auth.login outcome=success
| stats count() as logins, earliest() as first, latest() as last by actor.name, actor.ip
```

```result
actor.name  actor.ip       logins  first                 last
dana        198.51.100.33  1       2026-12-20T07:50:00Z  2026-12-20T07:50:00Z
erin        198.51.100.34  1       2026-12-20T08:10:00Z  2026-12-20T08:10:00Z
```

Sign-ins that failed, with the name that was tried:

```trailgrep
_index=_audit action=auth.login outcome=failure
| stats count() as failures, latest() as last by detail.username, detail.reason
```

```result
detail.username  detail.reason  failures  last
erin             bad_password   2         2026-12-20T07:58:20Z
```

### `_audit`: who changed a rule

`changed` lists the fields that were changed. `before` and `after` hold the record
before and after the change:

```trailgrep
_index=_audit action=rule.*
| table _time, actor.name, action, target.id, changed, before.severity, after.severity, after.status
```

```result
_time                 actor.name  action       target.id                      changed   before.severity  after.severity  after.status
2026-12-20T08:25:00Z  erin        rule.update  aws.console-login-without-mfa  status    null             null            active
2026-12-20T08:20:00Z  dana        rule.update  aws.console-login-without-mfa  severity  medium           high            null
```

Changes to rules, roles and API keys, by person:

```trailgrep
_index=_audit action in (rule.update, role.update, api_key.create)
| stats count() as changes, values(target.id) as targets by actor.name, action
```

```result
actor.name  action          changes  targets
dana        api_key.create  1        ["key_report"]
dana        role.update     1        ["analyst"]
dana        rule.update     1        ["aws.console-login-without-mfa"]
erin        rule.update     1        ["aws.console-login-without-mfa"]
```

Everything one person did, in order:

```trailgrep
_index=_audit actor.name=dana
| sort _time
| table _time, action, target.kind, target.id, outcome
```

```result
_time                 action          target.kind  target.id                      outcome
2026-12-20T07:50:00Z  auth.login      null         null                           success
2026-12-20T08:20:00Z  rule.update     rule         aws.console-login-without-mfa  success
2026-12-20T08:30:00Z  role.update     role         analyst                        success
2026-12-20T09:30:00Z  api_key.create  api_key      key_report                     success
```

### `_audit`: queries and refusals

Who ran which query:

```trailgrep
_index=_audit action=query.run
| table _time, actor.name, source, query.text, query.rows
```

```result
_time                 actor.name  source  query.text                                                 query.rows
2026-12-20T09:05:00Z  ci-sync     api     _index=okta outcome.result=FAILURE                         3
2026-12-20T09:00:00Z  erin        app     eventName=ConsoleLogin | stats count() by sourceIPAddress  4
```

Queries and exports for each person, with the slowest one:

```trailgrep
_index=_audit action=query.*
| stats count() as queries, sum(query.rows) as rows, max(query.duration_ms) as slowest_ms by actor.name, action
```

```result
actor.name  action        queries  rows  slowest_ms
ci-sync     query.run     1        3     9
erin        query.export  1        9     40
erin        query.run     1        4     18
```

What was refused, to whom, and which permission was missing:

```trailgrep
_index=_audit outcome=denied
| table _time, actor.name, actor.type, action, target.id, detail.needs
```

```result
_time                 actor.name  actor.type  action         target.id  detail.needs
2026-12-20T09:06:00Z  ci-sync     api_key     access.denied  _audit     audit:read
```

Everything an AI agent did through the MCP server. The example data has no such events,
so this query has no printed result:

```trailgrep
_index=_audit source=mcp | stats count() as events by actor.name, action
```

### `_usage`: what was ingested for each source and day

```trailgrep
_index=_usage metric=bytes_ingested
| timechart span=1d sum(amount) as bytes by source_type
```

```result
_time                 source_type     bytes
2026-12-20T00:00:00Z  aws:cloudtrail  100000000
2026-12-20T00:00:00Z  aws:vpcflow     310000000
2026-12-20T00:00:00Z  okta:system     9000000
```

The same by index, in megabytes, largest first:

```trailgrep
_index=_usage metric=bytes_ingested
| stats sum(amount) as bytes by index
| eval megabytes = round(bytes / 1000000, 1)
| sort -bytes
```

```result
index       bytes      megabytes
network     310000000  310
cloudtrail  100000000  100
okta        9000000    9
```

Bytes and events side by side. Dividing them gives the average size of an event:

```trailgrep
_index=_usage metric=events_ingested
| stats sum(amount) as events by source_type
| join {{ _index=_usage metric=bytes_ingested | stats sum(amount) as bytes by source_type }} on source_type
| eval bytes_per_event = round(bytes / events)
```

```result
source_type     events   bytes      bytes_per_event
aws:cloudtrail  80000    100000000  1250
aws:vpcflow     2100000  310000000  148
okta:system     7500     9000000    1200
```

Who reads the most data with queries:

```trailgrep
_index=_usage metric=events_scanned
| stats sum(amount) as events, count() as queries by actor.name, source
| sort -events
```

```result
actor.name  source  events  queries
erin        app     19      1
ci-sync     api     12      1
```

### `_detections`: which rules fired

```trailgrep
_index=_detections
| stats count() as fired, latest() as last by rule_id, severity
| sort -fired, rule_id
```

```result
rule_id                                      severity  fired  last
aws.console-login-without-mfa                high      2      2026-12-20T09:08:10Z
aws.cloudtrail.logging-stopped               critical  1      2026-12-20T09:07:46Z
aws.console-login-failures                   medium    1      2026-12-20T09:01:50Z
aws.iam.access-key-created-for-another-user  high      1      2026-12-20T09:05:31Z
k8s.anonymous-request                        low       1      2026-12-20T10:16:01Z
```

The serious ones, newest first, with the identity they are about. `group` holds the
values of the rule's grouping fields:

```trailgrep
_index=_detections severity in (high, critical)
| table _time, rule_name, severity, suppressed, group.userIdentity.arn
```

```result
_time                 rule_name                                severity  suppressed  group.userIdentity.arn
2026-12-20T09:08:10Z  Console login without MFA                high      true        arn:aws:iam::111122223333:user/bob
2026-12-20T09:07:46Z  CloudTrail logging stopped               critical  false       arn:aws:iam::111122223333:user/bob
2026-12-20T09:05:31Z  IAM access key created for another user  high      false       arn:aws:iam::111122223333:user/bob
2026-12-20T09:03:06Z  Console login without MFA                high      false       arn:aws:iam::111122223333:user/bob
```

Detections for each hour by severity:

```trailgrep
_index=_detections | timechart span=1h count() as detections by severity
```

```result
_time                 severity  detections
2026-12-20T09:00:00Z  critical  1
2026-12-20T09:00:00Z  high      3
2026-12-20T09:00:00Z  medium    1
2026-12-20T10:00:00Z  low       1
```

Detections that were not delivered because the rule had fired for the same group a
short time before:

```trailgrep
_index=_detections suppressed=true | stats count() as suppressed by rule_id
```

```result
rule_id                        suppressed
aws.console-login-without-mfa  1
```

What the rules in staging would have sent:

```trailgrep
_index=_detections status=staging | stats count() as would_fire by rule_id
```

```result
rule_id                would_fire
k8s.anonymous-request  1
```

Detections by ATT&CK technique. `tags` is a list, and each value is counted:

```trailgrep
_index=_detections | stats count() as fired by tags
```

```result
tags              fired
attack.t1078      2
attack.t1098.001  1
attack.t1110      1
attack.t1190      1
attack.t1562.008  1
```

### Combine the built-in indexes with your logs

Take the identities from the serious detections and show everything they did in AWS:

```trailgrep
_index=cloudtrail userIdentity.arn in {{
    _index=_detections severity in (high, critical)
    | stats count() by group.userIdentity.arn
}}
| stats count() as calls, values(eventName) as actions by userIdentity.arn
```

```result
userIdentity.arn                    calls  actions
arn:aws:iam::111122223333:user/bob  8      ["AttachUserPolicy", "ConsoleLogin", "CreateAccessKey", "PutBucketPolicy", "StopLogging"]
```

Rules that fired after somebody edited them the same day:

```trailgrep
_index=_detections
| join type=inner {{
    _index=_audit action=rule.*
    | stats count() as edits, latest() as last_edit by target.id
  }} on rule_id = target.id
| stats count() as fired by rule_id, edits, last_edit
```

```result
rule_id                        edits  last_edit             fired
aws.console-login-without-mfa  2      2026-12-20T08:25:00Z  2
```

## Limits

- Grouping by `_index` is answered by the engine for up to 64 indexes at a time. With
  more, the gateway reads the matching events, up to the scan limit.
- A wildcard in `_index` matches ordinary indexes only, and matches nothing without an
  error when no name fits.
- The built-in indexes hold what Trailgrep recorded. They are not a copy of your logs, and
  an event that was dropped while the search engine was unreachable is not there. See
  [Built-in indexes](../system-indexes/index.md) for how drops are reported.
- The examples on this page ran against the in-memory test engine through the same code
  path as the server. They were not run against a Quickwit node.
