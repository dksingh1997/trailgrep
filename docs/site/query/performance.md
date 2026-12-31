---
title: Performance
description: What the search engine answers by itself and what makes Trailgrep read rows, for each index profile, with the scan limit and the ways to make a slow query fast.
order: 85
---

# Performance

Some queries return at once on a year of data, and others read every event that
matches. This page says which is which, how to tell from the response, and how to turn
the second kind into the first.

The shortest example is two queries that give the same count. The engine answers the
first one without reading an event. For the second, the gateway reads all 19 events of
the index:

```trailgrep
_index=cloudtrail eventName=ConsoleLogin | count
```

```result
count
6
meta: pushdown=true scanned=0
```

```trailgrep
_index=cloudtrail | where eventName = "ConsoleLogin" | count
```

```result
count
6
meta: pushdown=false scanned=19
```

"The engine" is the search engine that stores the indexes. "The gateway" is the Trailgrep
server, which sends work to the engine and does the rest itself.

## Three ways a query runs

| How | When | What it costs |
|---|---|---|
| **The engine returns events** | The query has no stage, or only `head`, and the engine can answer the filter by itself | The engine finds the newest matching events and returns as many as you asked for |
| **The engine computes the table** | The engine can answer the filter by itself, and the first stage is an aggregation that it can compute | No event is read. The later stages run in the gateway over the small table |
| **The gateway reads rows** | Everything else | Every event that the engine's filter lets through is read, newest first, up to the scan limit. The gateway checks the filter and runs the stages in memory |

A query is correct in all three cases. The gateway checks every event against your
filter whenever the engine's answer could contain too much.

## Read `meta`

Every response carries `meta`, which says how the query ran:

| Key | Meaning |
|---|---|
| `exact` | `true` when the engine answered the filter by itself and the result covers every matching event. `false` when the gateway checked events after the engine, and whenever `partial` is `true` |
| `pushdown` | `true` when the engine computed the first stage |
| `scanned` | The number of events the gateway read. `0` when the engine computed the table |
| `matched` | The number of events that match the filter. When the engine answers the filter by itself, this is the engine's count of every matching event in the range, however many were read or returned. Otherwise it is the number of matching events among those the gateway read: every one of them, unless `more` is `true`. `null` when a `head` had its rows and the read stopped there with events left unchecked: the result is whole, `more` is `false`, and nobody counted |
| `at_least` | Present only when `matched` is `null`: how many events had matched when the read stopped at the `head`. `_index=app msg=*ell* \| head 5` answers `"matched": null, "at_least": 5` when the engine cannot answer the filter by itself and more than five events are candidates for it. The same query with `sort` in front of `head`, or with a filter the engine answers by itself, reads or counts every event, and `matched` is the total |
| `more` | `true` when events that match are not in the result: more events match than were returned, or `partial` is `true`. For a table it is `true` only when the table is partial or cut |
| `partial` | `true` when the result does not cover every matching event: the scan limit stopped the read, or a list of groups was cut. Then `exact` is `false`, `more` is `true`, and a note names the limit and how much was read |
| `approximate` | `true` when a number in the result is an estimate, or groups are missing. See [below](#estimates) |
| `notes` | Sentences that say why the gateway had to check events, or what was cut |
| `indexes` | The indexes that were searched |
| `truncated` | Present and `true` when the API cut a table at the most rows one query returns: 10,000, unless the server setting `query_max_limit` says otherwise |
| `engine_queries` | The number of requests the gateway sent to the engine |
| `engine_ms`, `total_ms` | Milliseconds spent in the engine and in total |

A result that does not cover every matching event is never passed off as whole. When
`exact` is `true` and `partial` is `false`, the result is what the query asks for.

`notes` names the reason in words:

```trailgrep
_index=cloudtrail readOnly=true | count
```

```result
count
6
meta: exact=false pushdown=false scanned=6 notes=["true and false may be booleans or text; checked after the engine"]
```

To learn the same before the query runs, see
[See the plan without running the query](#see-the-plan-without-running-the-query).

## What the engine answers by itself

The engine answers these filter terms directly, on every index profile:

- `field=value`, and `field=value*` with a wildcard at the end only.
- `field!=value`, `field=*` and `not field=*`.
- `field in (a, b, c)`, and `field in` a table with up to 256 values that are not
  networks.
- Comparisons of numbers and of `_time`: `bytes>100000`, `status>=400`.
- Comparisons of text on a field that holds only text: `userIdentity.userName>=b`.
- One word searched in all fields, with or without a wildcard: `bob`, `Console*`.
- `and`, `or` and `not` over terms that it can answer.

On a `full` index it also answers words and phrases inside one field, such as
`userAgent:mozilla`.

### Terms answered through the values of a field

Some terms have no direct form in the engine:

- A wildcard that is not at the end of the value: `eventName=*Login`.
- A network: `sourceIPAddress=203.0.113.0/24`.
- A word or a phrase inside one field on a `lean` or `compact` index:
  `userAgent:mozilla`.

For such a term, the gateway first asks the engine for the different values of the field
among the events that could match. It tests each value itself and then asks the engine
for exactly the values that passed. No event is read:

```trailgrep
_index=cloudtrail eventName=*Login | count
```

```result
count
6
meta: exact=true pushdown=true scanned=0
```

This costs a few more requests to the engine, which `meta.engine_queries` counts.
It works when all of this is true:

- The field holds only text in the time range: no numbers, no `true` or `false`, no
  timestamps.
- There are at most 1,000 different values to test, among the events that could match.
  For a wildcard pattern the gateway first cuts down which events those are. See
  [the next section](#wildcards-that-are-not-at-the-end-of-the-value).
- The values that pass can be written as at most 64 values, or 64 runs of values that are
  neighbors in alphabetical order.
- No value of the field is 255 bytes or longer.
- The query has asked for at most 8 such lists of values.

Otherwise the gateway reads the events that the engine lets through, and `meta.notes`
says why.

### Wildcards that are not at the end of the value

`eventName=*AccessKey*` is a test of the whole value, and no index answers that. The
gateway narrows it first. A run of three or more letters and digits in the pattern has
to lie inside one word of a matching value. So the gateway asks the engine for events
that hold such words, and it starts with the cheap ones:

- **Whole words and starts of words** are always asked for: `backup*` in
  `*svc-backup*`, and `example com` in `*0007.example.com`.
- **A run behind a leading `*`**, such as `*svc` or `*accesskey*`, makes the engine
  walk through every word it knows. It is asked for only when the pattern has nothing
  else, or when more than 2,000 events are candidates without it. The gateway finds
  that out with one count request. When the count fails, the run is asked for. Only
  the longest such run of a pattern is used.

| Pattern | Words the engine looks for |
|---|---|
| `eventName=*AccessKey*` | `*accesskey*`, because the pattern has nothing else |
| `userIdentity.userName=*svc-backup*` | `backup*`. Also `*svc` when more than 2,000 events are candidates without it |
| `host=*0007.example.com` | `example com`. Also `*0007` when more than 2,000 events are candidates without it |
| `path=*login/00*` | `*login`. The run `00` is too short to use |

A `?` in a pattern only says that the word may go on. On a `full` index the engine
looks at the words of the field. On `lean` and `compact` it looks at the words of the
whole event and asks that the field exists.

The events that the engine returns are the candidates. What happens next depends on
them:

- **The candidates hold at most 1,000 different values in the field**, and the other
  conditions above hold. The gateway tests those values and asks the engine for the
  ones that pass. No event is read, `meta.exact` is `true`, and a `stats` after the
  filter is computed by the engine.
- **They hold more.** The gateway reads the candidates, and only those, and checks each
  one. The result is complete, `meta.exact` is `false`, and a note says how the
  candidates were chosen.

The note reads:

```text
a glob over the whole value: the candidates for path=*login* are narrowed through _all (*login*) and then checked row by row
```

On a `full` index the note names the words of the field in place of `_all`.

When the gateway had a choice about a run behind a leading `*`, and it reads rows, a
second note gives the reason. It is one of these three:

```text
50 events are candidates without *svc: few enough to check row by row, so the engine does not search for it
```

```text
2,500 events are candidates without *0007, more than 2,000, so the engine searches for it too
```

```text
the engine did not count the candidates without *svc, so the engine searches for it too
```

So a run that is left out costs at most 2,000 events to read and check. With 1,001 hosts
under one domain, `host=*0007.example.com` reads those 1,001 events: the result is
complete and not partial, and `meta.exact` is `false`. With 2,500 hosts the engine
searches for `*0007` too and answers alone.

Either way the gateway's test of the whole value has the final word. The engine only
chooses which events are looked at.

```trailgrep
_index=cloudtrail eventName=*AccessKey* | count
```

```result
count
1
meta: exact=true pushdown=true scanned=0
```

Two kinds of pattern are not narrowed:

- A pattern without a run of three letters or digits: `eventName=*Ke*`, `host=a*b`. A
  shorter run is used only when it is a whole word of the value, such as the `3` in
  `ip=*.3.*`.
- A pattern on a field that holds numbers or booleans, when it could match one of them:
  `dstport=*43`.

For these the candidates are all the events that have the field. With at most 1,000
different values the gateway still tests the values and reads no event. With more, it
reads every event that has the field, up to the scan limit.

> **Note** These numbers were measured once on a real Quickwit node, on a `lean` index
> with the public flaws.cloud CloudTrail data set (1,939,207 events), on one laptop.
> `eventName=*AccessKey*` returned its first 100 events in 613 ms on the first run and
> in 104 ms after that. `eventName=*AccessKey* | stats count()` returned the exact
> count, 1,189, in 251 ms and then 30 ms. Before patterns were narrowed, the first
> query took 34.5 seconds, and the second one stopped at the scan limit with a partial
> count. `eventName=*Key*` was counted exactly, 14,405, in 128 ms and then 27 ms. The
> tests of this page run on an in-memory engine and do not repeat these timings.

### Terms that always make the gateway read rows

- A wildcard in a field name: `user*.userName=bob`, `**=bob`.
- `field=true` and `field=false` on a field that holds booleans, because the engine
  cannot tell the boolean from the text. Use `field:true` on a `full` index.
- `in` with a lookup table or a subquery that holds networks.
- A wildcard in a search term of several words without a field name:
  `2026/*/invoice.csv`.
- A text search in `_type`: `_type:cloudtrail`. Use `_type=aws:cloudtrail`.
- A wildcard that is not at the end of the value, on a field that holds numbers or
  booleans, when the pattern could match one of them: `dstport=*43`.
- A term that needs the values of a field, when one of the conditions above does not
  hold. One case is still answered without reading events: a `stats` that groups by the
  field. See [A filter on the `by` fields](#a-filter-on-the-by-fields).

## Index profiles

An index is created with one of four profiles. The profile cannot be changed later.
Results are the same on all four. What changes is the size of the index and what the
engine can answer directly. An index that you create in the web app, with the API or
with the command line gets `lean` unless you choose another profile.

| Profile | What the index keeps for each field | What it keeps for the search in all fields |
|---|---|---|
| `full` | The words of the value with their positions, and the whole value | Words with their positions |
| `lean` | The whole value only | Words with their positions |
| `compact` | The whole value only | Words without their positions |
| `slim` | The whole value for the normalized `ecs.*` fields, `_time`, `_ingest_time` and `_type`. Nothing for any other field | Words without their positions |

So `lean` and `compact` answer a word inside one field (`field:word`) through the values
of the field, as described above, and read rows when the field has too many different
values. `compact` cannot check by itself that several words stand next to each other.

`slim` gives up more. For a field outside `ecs.*` the engine has only the words in the
search in all fields. An exact value on such a field (`eventName=ConsoleLogin`) is
narrowed through those words and the gateway reads the rows. A comparison, `field=*`
and `field!=value` cannot be narrowed at all. `stats`, `timechart` and `top` by such a
field are not computed by the engine: the gateway reads the events. The values of such
a field cannot be listed either, so no term on it is answered through the values of the
field. On an `ecs.*` field `slim` behaves as `compact` does.
[Index profiles](../ingestion/index-profiles.md) has the details.

The next table is checked by the tests against the executor on an index of each of the
three profiles it names. It has no column for `slim`, which those tests do not cover.
`engine` means the engine returns the events or computes the table. `reads rows` means
the gateway reads the events that the engine lets through.

`*` marks a query that is answered through the values of the field. Every field of the
example data has few different values. On a field with more than 1,000 different values
among the events that could match, `engine` turns into `reads rows`: on every profile
for the wildcard and the network, and on `lean` and `compact` for the words inside a
field. The two rows where `stats` groups by the field of the term stay `engine`. See
[A filter on the `by` fields](#a-filter-on-the-by-fields).

| Query | full | lean | compact |
|---|---|---|---|
| `_index=cloudtrail eventName=ConsoleLogin` | engine | engine | engine |
| `_index=cloudtrail eventName=ConsoleLogin \| count` | engine | engine | engine |
| `_index=cloudtrail eventName=Console* \| count` | engine | engine | engine |
| `_index=cloudtrail eventName=*Login \| count` * | engine | engine | engine |
| `_index=cloudtrail eventName:consolelogin \| count` * | engine | engine | engine |
| `_index=cloudtrail userAgent:mozilla \| count` * | engine | engine | engine |
| `_index=cloudtrail userAgent:moz* \| count` * | engine | engine | engine |
| `_index=cloudtrail not userAgent:mozilla \| count` * | engine | engine | engine |
| `_index=cloudtrail bob \| count` | engine | engine | engine |
| `_index=cloudtrail Console* \| count` | engine | engine | engine |
| `_index=cloudtrail "access key" \| count` | engine | engine | reads rows |
| `_index=cloudtrail 203.0.113.50 \| count` | engine | engine | reads rows |
| `_index=okta invalid_credentials \| count` | engine | engine | reads rows |
| `_index=cloudtrail 2026/*/invoice.csv \| count` | reads rows | reads rows | reads rows |
| `_index=cloudtrail sourceIPAddress=203.0.113.50 \| count` | engine | engine | engine |
| `_index=cloudtrail sourceIPAddress=203.0.113.0/24 \| count` * | engine | engine | engine |
| `_index=cloudtrail sourceIPAddress=203.0.113.* \| count` | engine | engine | engine |
| `_index=cloudtrail errorCode=* \| count` | engine | engine | engine |
| `_index=cloudtrail not errorCode=* \| count` | engine | engine | engine |
| `_index=cloudtrail readOnly=true \| count` | reads rows | reads rows | reads rows |
| `_index=cloudtrail readOnly:true \| count` | engine | reads rows | reads rows |
| `_index=network bytes>100000 \| count` | engine | engine | engine |
| `_index=network dstport:443 \| count` | engine | engine | engine |
| `_index=network dstport in (22, 3389) \| count` | engine | engine | engine |
| `_index=cloudtrail userIdentity.userName>=b \| count` | engine | engine | engine |
| `_index=cloudtrail user*.userName=bob \| count` | reads rows | reads rows | reads rows |
| `_index=cloudtrail sourceIPAddress in lookuptable("employees") \| count` | engine | engine | engine |
| `_index=cloudtrail sourceIPAddress in lookuptable("threat_ips") \| count` | reads rows | reads rows | reads rows |
| `_type=aws:cloudtrail \| count` | engine | engine | engine |
| `_type:cloudtrail \| count` | reads rows | reads rows | reads rows |
| `_index=cloudtrail \| stats count() by eventName, sourceIPAddress` | engine | engine | engine |
| `_index=cloudtrail \| stats count() by eventName, sourceIPAddress, awsRegion` | reads rows | reads rows | reads rows |
| `_index=network \| stats sum(bytes), avg(bytes), max(bytes), p95(bytes) by dstport` | engine | engine | engine |
| `_index=cloudtrail \| stats dc(eventName) by sourceIPAddress` | engine | engine | engine |
| `_index=cloudtrail \| stats count(errorCode) by eventName` | reads rows | reads rows | reads rows |
| `_index=cloudtrail \| stats values(eventName) by sourceIPAddress` | engine | engine | engine |
| `_index=cloudtrail \| stats values(readOnly) by sourceIPAddress` | reads rows | reads rows | reads rows |
| `_index=cloudtrail sourceIPAddress=203.0.113.0/24 \| stats count() by sourceIPAddress` * | engine | engine | engine |
| `ecs.source.ip:10.* \| stats count() by ecs.source.ip` * | engine | engine | engine |
| `_index=cloudtrail \| stats earliest(), latest() by sourceIPAddress` | engine | engine | engine |
| `_index=cloudtrail \| stats min(_time), max(_time) by eventName` | engine | engine | engine |
| `_index=cloudtrail \| timechart span=1h count(), latest()` | engine | engine | engine |
| `_index=network \| stats count(bytes) by srcaddr` | engine | engine | engine |
| `_index=cloudtrail \| stats max(readOnly)` | reads rows | reads rows | reads rows |
| `_index=cloudtrail \| timechart span=1h count() by eventName` | engine | engine | engine |
| `_index=cloudtrail \| top 5 eventName, sourceIPAddress` | engine | engine | engine |
| `_index=cloudtrail \| rare 5 eventName` | engine | engine | engine |
| `_index=cloudtrail \| stats count() by eventName \| sort -count \| head 3` | engine | engine | engine |
| `_index=cloudtrail \| eval x = 1 \| stats count() by eventName` | reads rows | reads rows | reads rows |
| `_index=cloudtrail \| where errorCode:* \| stats count() by eventName` | reads rows | reads rows | reads rows |
| `_index=cloudtrail \| sort eventName \| head 3` | reads rows | reads rows | reads rows |
| `_index=cloudtrail \| head 5` | engine | engine | engine |
| `_index=cloudtrail \| head 5 \| table _time, eventName` | reads rows | reads rows | reads rows |

Choose `full` for sources where people search for words inside long text fields every
day, such as command lines and messages. Keep `lean` for everything else: a word inside
a field with few different values, such as an event name, is answered by the engine on
`lean` too. Choose `compact` for data that you keep for a long time and seldom search.
Choose `slim` only for a very large source that you search and count through its
normalized `ecs.*` fields.

A query over several indexes is planned for the weakest profile among them.

## What the engine computes

The engine computes the first stage when all of this is true:

- The engine can answer the filter by itself.
- The first stage is `stats`, `timechart`, `top`, `rare` or an
  [aggregate short form](pipeline.md).
- Every aggregate is one of those in the table below. An aggregate over an expression,
  such as `sum(len(userAgent))`, is computed by the gateway.
- There are at most two `by` fields, and at most one for `timechart`.

| Aggregate | The engine computes it |
|---|---|
| `count()` | Always. Without `by` it is the engine's count of the matching events |
| `sum`, `avg`, `min`, `max` and the percentiles (`p50`, `p95`, `median`, ...) of one field | When the field holds numbers only. Text in the field makes the gateway read the events, because `min` and `max` also compare text |
| `dc` of one field | Always, as an estimate |
| `count(field)` | When every event that has the field holds exactly one number in it. Text, a boolean or a list makes the gateway read the events |
| `earliest()`, `latest()` | Always, also with `by` and in `timechart` |
| `min`, `max`, `first` and `last` of `_time` | Always, also with `by` and in `timechart` |
| `values` of one field | When the field holds text only. Numbers, booleans or timestamps in the field make the gateway read the events. See [Lists from `values`](#lists-from-values) |

`stdev`, `var`, `mode`, and `first` and `last` of any field but `_time` are always
computed by the gateway. The gateway also computes the table when a `by` field or an
aggregated field holds timestamps or, for an aggregated field, booleans. A note says
why each time:

```trailgrep
_index=network _type=nginx:access | stats min(request_uri) as first_path, max(request_time) as slowest
```

```result
first_path               slowest
/admin/../../etc/passwd  1.874
meta: pushdown=false scanned=6 notes=["an aggregated field holds text values; aggregated in memory"]
```

When the engine computes the first stage, the result covers every matching event,
however many there are. The scan limit does not apply. So `| count`, `earliest()`,
`latest()` and the numeric aggregates are safe on any amount of data, as long as the
engine can answer the filter by itself.

The stages after the first one run in the gateway over the table, which is small. So
this query reads no event, although it has four stages:

```trailgrep
_index=network _type=aws:vpcflow
| stats sum(bytes) as bytes by srcaddr, dstaddr
| eval megabytes = round(bytes / 1000000, 1)
| sort -bytes
| head 3
```

```result
srcaddr       dstaddr       bytes    megabytes
10.0.1.15     203.0.113.50  5804200  5.8
10.0.1.15     10.0.2.8      96000    0.1
203.0.113.80  10.0.2.8      540      0.0
meta: pushdown=true scanned=0
```

### Estimates

When the engine computes `dc` or a percentile, the number is an estimate and
`meta.approximate` is `true`. On small sets `dc` is the exact number. A percentile from
the engine is rounded to four significant digits, so `4659200` is returned as `4659000`.
The gateway computes both exactly when it reads rows.

```trailgrep
_index=network _type=aws:vpcflow
| stats dc(dstaddr) as destinations, p90(bytes) as p90 by srcaddr
```

```result
srcaddr       destinations  p90
10.0.1.15     2             4659000
10.0.2.8      1             160
203.0.113.80  1             180
meta: pushdown=true approximate=true
```

### Lists from `values`

The engine computes `values(field)` when the field holds text only. Two things differ
from a list that the gateway computes, and a note says so each time:

- **More than 100 distinct values in one group.** A list holds at most 100 values. The
  gateway keeps the 100 smallest. The engine returns 100 of the most frequent ones, so
  the list is a different one. `meta.approximate` is `true`.
- **Values of 255 bytes or more.** The engine lists no value of that length, so such a
  value is missing from the list. `meta.approximate` is `true`, and the note gives the
  number of events that hold such a value.

The two notes read:

```text
A group holds more than 100 distinct values in a values() list: the list shows 100 of the most frequent ones, not the smallest as a row scan does.
```

```text
1 events hold a value of 255 bytes or more in name; the engine lists no value of that length, so the values() lists do not show it.
```

A list with up to 100 values, none of them that long, is the same either way, and
`meta.approximate` stays `false`:

```trailgrep
_index=cloudtrail | stats values(eventName) as actions by sourceIPAddress
```

```result
sourceIPAddress  actions
198.51.100.20    ["AuthorizeSecurityGroupIngress", "GetCallerIdentity", "PutObject", "RunInstances"]
198.51.100.7     ["ConsoleLogin"]
198.51.100.9     ["GetSecretValue", "ListBuckets"]
203.0.113.50     ["AttachUserPolicy", "ConsoleLogin", "CreateAccessKey", "GetObject", "PutBucketPolicy", "StopLogging"]
203.0.113.77     ["ConsoleLogin"]
meta: pushdown=true scanned=0 approximate=false
```

> **Note** The tests check the two notes on a separate index. No result is printed for
> them, because no field of the example data has that many values or a value that long.

### A filter on the `by` fields

Some filter terms have no direct form in the engine and are answered through the
values of the field: a wildcard that is not at the end, a network, and a word inside a
field on a `lean` or `compact` index. That stops working when the field has more than
1,000 different values, and the gateway then reads the events.

There is one more way out. When such a term names only fields that the first `stats`
groups by, the gateway does not need the events at all. It lets the engine aggregate,
and then drops the groups whose key does not pass the term. The result is exact, and
`meta.pushdown` is `true`:

```trailgrep
ecs.source.ip:10.* | stats count() by ecs.source.ip
```

```result
ecs.source.ip  count
10.0.1.15      7
10.0.2.8       2
meta: exact=true pushdown=true scanned=0
```

This works when all of this is true:

- The first stage is `stats` with `by`. It does not work for `timechart`, `top` and
  `rare`.
- The term is one of the terms of the filter that are joined by `and`, and it names
  only `by` fields. `not` and `or` are fine inside it:
  `(host=*7.example.com or host=*8.example.com)` names one field. A term that is inside
  an `or` with a term on another field is not of this kind.
- Every `by` field holds text only in the time range.
- No event holds a list in a `by` field. When one does, the gateway reads the events,
  as before.
- The engine can answer the rest of the filter by itself.
- The groups fit in what the engine returns: 10,000 for one `by` field, 1,000 for each
  level with two. Otherwise the gateway reads the events, or, when they do not fit in
  the scan limit, returns a partial table and says so.

On a `lean` or `compact` index this matters most. `host:example` there is a word inside
a field, which those profiles answer through the values of the field. With more than
1,000 hosts, `host:example | count` reads every event that holds the word anywhere, and
`host:example | stats count() by host` is still computed by the engine. On a `full`
index the engine answers the word directly, and the two are equally fast.

> **Note** In the example above the field has few different values, so the term is
> answered through the values of the field, and the result is the same. The tests check
> the rules of this section on an index with 1,001 hosts and addresses, on each profile.

### More groups than the engine returns

The engine returns at most 10,000 groups for one `by` field, and 1,000 for each level
with two. A query with more groups is never cut silently. What happens depends on the
stage and on how many events match:

| Stage | The matching events fit in the scan limit | More events match than the scan limit |
|---|---|---|
| `stats`, `timechart` | The gateway reads the events and computes every group. A note says so | You get the groups with the most events. `meta.partial` and `meta.more` are `true`, `meta.exact` is `false`, and a note says that groups are missing |
| `top` | You get the most frequent values, and `meta.approximate` is `true` | The same |
| `rare` | The gateway reads the events and computes every group. A note says so | The gateway reads up to the scan limit, and the result is partial |
| Any subquery | The gateway reads the events and computes every group | The query fails with an error |

The two notes read:

```text
more than 10,000 groups; aggregated in memory
```

```text
A list of groups was cut at 10,000, the largest by count; the other groups are missing. Narrow the time range or the filter.
```

> **Warning** A partial `stats` table looks like a complete one, and a stage after it,
> such as `| count`, works on the cut table. An export and a job hold the same cut table
> and say that it is cut. Check `meta.partial`, then narrow the filter or the time range
> until the events fit in the scan limit, or raise `max_scan` for that request.

> **Note** The tests check this behavior on an index with 10,050 groups. No result is
> printed here, because the example data has no field with that many values.

## See the plan without running the query

`POST /v1/query/validate` returns the plan of a query: how `POST /v1/query` would run
it, for your role and for the time range you send. It reads no event:

```http
POST /v1/query/validate

{"query": "_index=network _type=nginx:access | stats min(request_uri) as first_path", "start": "-24h"}
```

```http
HTTP/1.1 200 OK

{
  "ok": true,
  "valid": true,
  "error": null,
  "query": "_index=network _type=nginx:access | stats min(request_uri) as first_path",
  "stages": ["stats"],
  "indexes": ["network"],
  "plan": {
    "returns": "table",
    "plan": "rows",
    "exact": true,
    "pushdown": false,
    "profile": "full",
    "engine_queries": "...",
    "notes": ["an aggregated field holds text values; aggregated in memory"]
  }
}
```

| `plan.plan` | Meaning | `meta` of the query when it runs |
|---|---|---|
| `events` | The engine returns the events | `scanned` is the number of events returned |
| `engine` | The engine computes the first stage. `plan.pushdown` is `true` | `pushdown` is `true`, `scanned` is `0` |
| `rows` | The gateway reads the matching events and runs the stages | `pushdown` is `false`, `scanned` counts the events read |

`plan.exact` says whether the engine answers the filter by itself. When it is `false`
the gateway checks each event, and `plan.notes` names the term that causes it.
`plan.notes` also says why an aggregation is not computed by the engine, as above.
`plan.profile` is the weakest index profile among the indexes, and
`plan.engine_queries` is the number of small requests that the plan cost.

The plan comes from the code that runs the query. It asks the engine what the fields of
the query hold in the time range, so it is right about text among numbers, lists and
long values. What it cannot know:

- **A query with a subquery or `let`.** The subquery would have to run. `plan.plan`,
  `plan.exact` and `plan.pushdown` are `null`, and a note says so.
- **More groups than the engine returns.** The plan says `engine`. When the query runs
  and a list of groups is cut, the gateway reads the events instead. See
  [More groups than the engine returns](#more-groups-than-the-engine-returns).

In Python code that runs inside the server, `trailgrep.query.execute.explain` returns the
same answer: `plan`, `pushdown`, `exact`, `indexes`, `notes` and `engine_queries`.

## The scan limit

The gateway reads at most 200,000 events for one query. Send `max_scan` with the
request to change that for one query, up to 5,000,000. An administrator sets both
numbers with the server settings `query_max_scan` and `query_max_scan_limit`.

When the limit is reached, the query does not fail. The result is computed from the
events that were read, which are the newest ones, and the response says so:
`meta.partial` and `meta.more` are `true`, `meta.exact` is `false`, and a note names the
limit and the number of events read. Here the limit is ten events, and the index holds
19:

```http
POST /v1/query

{"query": "_index=cloudtrail | eval x = 1 | stats count() as events", "start": "-24h", "max_scan": 10}
```

```http
HTTP/1.1 200 OK

{
  "columns": ["events"],
  "rows": [[10]],
  "events": null,
  "meta": {
    "exact": false,
    "pushdown": false,
    "approximate": false,
    "partial": true,
    "more": true,
    "matched": 19,
    "scanned": 10,
    "engine_queries": "...",
    "engine_ms": "...",
    "total_ms": "...",
    "notes": [
      "Read the newest 10 of 19 matching events (the scan limit is 10); the result covers those only. Narrow the time range or the filter."
    ],
    "indexes": ["cloudtrail"]
  }
}
```

> **Warning** A partial table looks like a complete one. The count above is 10, not 19.
> Check `meta.partial` before you trust a number from a query that reads rows.
> `meta.matched` is still 19 here: the engine counts every event that matches the
> filter, also when the gateway reads only some of them.

A subquery never returns a partial result. When a subquery reaches the scan limit, the
whole query fails with an error, because a partial list would make the main query
wrong. See [Joins, subqueries and let](joins.md).

A query that returns events stops reading as soon as it has the events to show. Only a
query whose filter matches very few of the events that the engine lets through reaches
the limit there. `meta.more` is `true` when matching events are not in the result: the
limit of the request was reached, or the scan limit stopped the read. In the first case
`meta.partial` stays `false`, because nothing went wrong: you asked for that many events.

## Make a slow query fast

Work through this list from the top. The first three matter most.

### 1. Narrow the time range

Every query reads only the data in its time range. Halving the range halves the work,
whichever way the query runs.

### 2. Name the index

A query without `_index` searches every index you may read. `_index=cloudtrail` keeps
the others out. Add `_type=` when one index holds several source types.

### 3. Let the engine answer the filter

Replace the terms that read rows with terms that the engine answers:

| Slow | Fast | Why |
|---|---|---|
| `request_uri=*lo*` on a field with thousands of values | `request_uri=*login*` or `request_uri=/lo*` | The engine picks the candidates for a run of three or more letters or digits, and it answers a wildcard at the end directly, however many values the field has |
| `http_user_agent:curl` on a `lean` or `compact` index, on a field with thousands of values | `http_user_agent=curl*` | Those profiles keep whole values, not words, for each field |
| `**.userName=bob` | `userIdentity.userName=bob` | A wildcard in a field name is always checked by the gateway |
| `"access key"` on a `compact` index | `access key` | Two words in any order need no positions. A phrase does |
| `readOnly=true` | `readOnly:true` on a `full` index | The engine cannot tell the boolean from the text for `=` |
| `\| where dstport = 443` | `dstport=443` in the filter | A `where` stage runs in the gateway, after the events are read |

The two forms in a row do not always mean the same thing. `access key` also matches an
event that holds the two words apart. Check that the faster form still asks your
question.

A network test on a field with more than 1,000 different addresses reads the events
whose address could be in the network. Add a term that the engine answers directly, such
as an event name or a source type, to cut down what is read. When you want a table for
each address anyway, group by the field: `srcaddr=10.0.0.0/8 | stats count() by srcaddr`
reads no event. See [A filter on the `by` fields](#a-filter-on-the-by-fields).

### 4. Put the aggregation first

The engine computes only the first stage. A stage in front of `stats` makes the gateway
read every matching event:

```trailgrep
_index=network _type=aws:vpcflow
| eval megabytes = bytes / 1000000
| stats sum(megabytes) as megabytes by srcaddr
```

```result
srcaddr       megabytes
10.0.1.15     5.9002
10.0.2.8      0.00016
203.0.113.80  0.00054
meta: pushdown=false scanned=7
```

Aggregate first, and calculate on the result:

```trailgrep
_index=network _type=aws:vpcflow
| stats sum(bytes) as bytes by srcaddr
| eval megabytes = bytes / 1000000
| fields srcaddr, megabytes
```

```result
srcaddr       megabytes
10.0.1.15     5.9002
10.0.2.8      0.00016
203.0.113.80  0.00054
meta: pushdown=true scanned=0
```

The same holds for `lookup`, `join` and `rex`: run them on the aggregated rows when the
question allows it.

### 5. Use aggregates that the engine computes

| Slow | Fast |
|---|---|
| `\| stats count(errorCode) by eventName`, where `errorCode` holds text | `errorCode=* \| stats count() by eventName` |
| `\| stats count() by a, b, c` | Two `by` fields, or a first `stats` by two fields and a second one over its result |
| `\| stats values(dstport) by srcaddr`, where `dstport` holds numbers | `\| stats count() by srcaddr, dstport` |
| `\| stats first(eventName) by user` | `\| stats earliest() by user` when you only need to know when |
| `\| stats sum(len(userAgent))` | An aggregate over a field, with the calculation after it |

### 6. Do not add stages to a query that returns events

`_index=cloudtrail | head 5` reads five events. `_index=cloudtrail | head 5 | table
_time, eventName` reads every event in the range and then keeps five, because only a
query that ends after `head` is handed to the engine as it is. To look at a few events,
leave the pipeline off and choose the columns in the web app. To export chosen fields,
use the `fields` option of an [export](saved-and-jobs.md).

`sort`, `dedup`, `tail`, `fields`, `table`, `where`, `eval` and `rex` as the first stage
all read every matching event.

### 7. When the result is still too big

- A filter that matches more events than the scan limit, followed by stages that the
  gateway runs, gives a partial result. Narrow the range, or raise `max_scan` for that
  request. `count()`, `earliest()`, `latest()` and the numeric aggregates as the first
  stage are not bound by the scan limit.
- To get every event of a plain filter, use an export. It reads page after page and is
  not bound by the scan limit of one query.
- A job does not raise the scan limit. It saves you from waiting on an open connection.

## Limits

| Limit | Value |
|---|---|
| Values in one `values()` list | 100 |
| Events the gateway reads for one query | 200,000 by default, 5,000,000 at most |
| Groups the engine returns for one `by` field | 10,000 |
| Groups the engine returns for each of two `by` fields | 1,000 |
| `by` fields the engine can group by | 2, and 1 for `timechart` |
| Values in an `in` list that the engine tests | 256 |
| Different values of a field that the gateway tests for one term | 1,000 |
| Values or runs of neighboring values that may pass that test | 64 |
| Lists of values the gateway asks the engine for in one query | 8 |
| Length of a value that the engine can search or group | 254 bytes. Longer values are checked by the gateway |

> **Note** The examples and the table on this page ran against the in-memory test
> engine, which follows the rules of each index profile. Timings are not shown, because
> none were measured against a Quickwit node for this page.
