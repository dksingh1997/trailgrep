---
title: Query language
description: Learn the Trailgrep query language in ten minutes by following one investigation from a single word to a finished table.
order: 1
---

# Query language

You use the query language to find events and to turn them into answers. A query is a
filter that picks events, followed by optional pipeline stages that count, group, sort and
reshape them. The same language runs in the search page, in detection rules, in
dashboards, in the API and in the MCP server.

This page teaches the language with one investigation. Every query on it is run by a test
against the example data set described below, and each result shown is what the query
returns.

## The shortest example

```trailgrep
eventName=ConsoleLogin | stats count() by sourceIPAddress
```

```result
sourceIPAddress  count
198.51.100.7     1
203.0.113.50     4
203.0.113.77     1
```

The part before the pipe is the filter. The part after it is a stage. The time range is
not part of the query text. You choose it next to the search box, or send `start` and
`end` with an API call.

## The example data

The examples in this section search one day of synthetic logs, 20 December 2026 (UTC), in
six indexes.

| Index | Source type (`_type`) | What it holds |
|---|---|---|
| `cloudtrail` | `aws:cloudtrail` | AWS API calls and console sign-ins |
| `okta` | `okta:system` | Okta sign-ins and administration |
| `github` | `github:audit` | GitHub organization audit log |
| `k8s` | `k8s:audit` | Kubernetes API server audit log |
| `network` | `aws:vpcflow`, `aws:route53resolver`, `nginx:access` | Flow logs, DNS queries and web requests |
| `endpoint` | `crowdstrike:fdr` | Process starts on laptops and build machines |

In the story, someone guesses the password of the user `bob` from the address
`203.0.113.50` and then uses his access. The data set is the file
`tests/docs/docs_query_data.py` in the source tree.

## Step 1: search for a word

Type a word. Trailgrep returns every event that holds that word in any field.

```trailgrep
bob | stats count() by _type
```

```result
_type            count
aws:cloudtrail   8
crowdstrike:fdr  3
github:audit     3
k8s:audit        4
okta:system      5
```

A word matches a whole token. Tokens are runs of letters and digits, so `bob` matches
`bob@example.com` and `user/bob`, but not `bobby`. Search is not case-sensitive. Put a
phrase in quotes to match its words in order:

```trailgrep
"failed authentication"
```

```result
3 events
_time                 eventName     userIdentity.userName  sourceIPAddress
2026-12-20T09:01:48Z  ConsoleLogin  bob                    203.0.113.50
2026-12-20T09:01:25Z  ConsoleLogin  bob                    203.0.113.50
2026-12-20T09:01:10Z  ConsoleLogin  bob                    203.0.113.50
```

Without a stage, a query returns the events themselves, newest first. See
[Search text and phrases](search.md).

## Step 2: filter on a field

Name a field to search only there. `=` matches the whole value and is case-sensitive. `:`
matches tokens inside the value and is not.

```trailgrep
_index=cloudtrail eventName=ConsoleLogin responseElements.ConsoleLogin=Failure
```

```result
3 events
_time                 userIdentity.userName  sourceIPAddress
2026-12-20T09:01:48Z  bob                    203.0.113.50
2026-12-20T09:01:25Z  bob                    203.0.113.50
2026-12-20T09:01:10Z  bob                    203.0.113.50
```

Nested fields are written with dots. `_index` chooses the index. `_type` is the source
type. See [Filter on fields](fields.md).

## Step 3: combine terms

Terms next to each other are joined with `and`. You can also write `and`, `or` and `not`,
and group with parentheses.

```trailgrep
sourceIPAddress=203.0.113.50 not eventName=ConsoleLogin (eventSource:iam or eventSource:cloudtrail)
```

```result
3 events
_time                 eventName         requestParameters.userName
2026-12-20T09:07:45Z  StopLogging       null
2026-12-20T09:06:12Z  AttachUserPolicy  svc-backup
2026-12-20T09:05:30Z  CreateAccessKey   svc-backup
```

See [Boolean logic](boolean.md).

## Step 4: count and group

`stats` turns events into a table. Each aggregate becomes a column, and `by` makes one
row for each value.

```trailgrep
sourceIPAddress=203.0.113.50
| stats count() as calls, dc(eventName) as actions, earliest() as first_seen by userIdentity.userName
```

```result
userIdentity.userName  calls  actions  first_seen
bob                    8      5        2026-12-20T09:01:10Z
svc-backup             2      1        2026-12-20T11:45:00Z
```

The address was used by two identities. See [Aggregation functions](aggregations.md).

## Step 5: filter, sort and cut the table

Stages run from left to right. Each one works on the table that the stage before it made.

```trailgrep
_index=cloudtrail
| stats count() as calls, dc(sourceIPAddress) as addresses by userIdentity.userName
| where calls > 1
| sort -calls
| head 3
```

```result
userIdentity.userName  calls  addresses
bob                    8      1
carol                  3      1
svc-backup             2      1
```

Events without a `userIdentity.userName` are left out of the groups. See
[The pipeline and its stages](pipeline.md).

## Step 6: compute a column

`eval` adds a column from an expression. Expressions have arithmetic, comparisons and
[functions](functions.md).

```trailgrep
_index=cloudtrail eventName=GetObject
| eval megabytes = round(additionalEventData.bytesTransferredOut / 1048576, 1)
| table _time, userIdentity.userName, requestParameters.key, megabytes
```

```result
_time                 userIdentity.userName  requestParameters.key  megabytes
2026-12-20T11:46:00Z  svc-backup             2026/12/invoice.csv    2
2026-12-20T11:45:00Z  svc-backup             2026/11/invoice.csv    1
```

## Step 7: see it over time

`timechart` counts per time bucket.

```trailgrep
sourceIPAddress=203.0.113.50 | timechart span=1h count() as calls
```

```result
_time                 calls
2026-12-20T09:00:00Z  7
2026-12-20T10:00:00Z  1
2026-12-20T11:00:00Z  2
```

A bucket with no event has no row. See [Time ranges and time functions](time.md).

## Step 8: add what you know

A lookup table holds reference data, such as who is on which team. `lookup` adds its
columns to each row.

```trailgrep
_index=cloudtrail eventName=ConsoleLogin
| stats count() as logins by userIdentity.userName
| lookup employees user as userIdentity.userName output team, manager
```

```result
userIdentity.userName  logins  team      manager
alice                  1       platform  dana
bob                    4       finance   erin
```

See [Lookups and enrichment](lookups.md).

## Step 9: use one query inside another

A subquery in double braces produces a set of values. Here the inner query finds the
addresses with failed console sign-ins, and the outer query shows what else came from
them, in every index.

```trailgrep
let bad = {{ _index=cloudtrail responseElements.ConsoleLogin=Failure | stats count() by sourceIPAddress }};
ecs.source.ip in $bad
| stats count() as events, dc(ecs.event.action) as actions by _type
| sort -events
```

```result
_type           events  actions
aws:cloudtrail  10      6
github:audit    6       5
okta:system     5       3
k8s:audit       4       3
```

`ecs.source.ip` is a normalized field that every source fills in the same way, so one
filter works across AWS, Okta, GitHub and Kubernetes. See
[Joins, subqueries and let](joins.md).

## What to read next

| You want to | Read |
|---|---|
| Find a word, a phrase or part of a word | [Search text and phrases](search.md) |
| Match fields, numbers, addresses and arrays | [Filter on fields](fields.md) |
| Combine terms correctly | [Boolean logic](boolean.md) |
| Work with time | [Time ranges and time functions](time.md) |
| Look up a stage | [The pipeline and its stages](pipeline.md) |
| Look up an aggregate | [Aggregation functions](aggregations.md) |
| Look up a function | [Scalar functions](functions.md) |
| Pull a value out of text | [Regular expressions and extraction](regex.md) |
| Enrich with reference data | [Lookups and enrichment](lookups.md) |
| Correlate two searches | [Joins, subqueries and let](joins.md) |
| Search several indexes, or Trailgrep's own records | [Indexes and built-in indexes](indexes.md) |
| Save, export or run a long query | [Saved queries, history, export and jobs](saved-and-jobs.md) |
| Watch events as they arrive | [Live tail](live-tail.md) |
| Make a slow query fast | [Performance](performance.md) |
| Understand an error | [Limits and errors](errors.md) |
| Copy a hunting query | [Cookbook](cookbook.md) |
| See everything on one page | [Cheat sheet](cheat-sheet.md) |
| Bring queries from another product | [Migrate saved searches and detection rules](migrating.md) |

## Rules that hold everywhere

- A query is `filter | stage | stage ...`. The filter may be empty: `| count` counts
  every event in the time range.
- Keywords (`and`, `or`, `not`, `by`, `as`, stage names, function names) are not
  case-sensitive. Field names are.
- A field that an event does not have is never an error. The term is false, or the value
  is `null`.
- There are no comments in the query language.
- Ordinary queries do not search the built-in indexes `_audit`, `_usage` and
  `_detections`. Name one with `_index=` to search it.
