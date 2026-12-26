---
title: Time ranges and time functions
description: Choose the time range of a query, filter on event time inside a query, bucket events over time and compute with timestamps.
order: 40
---

# Time ranges and time functions

Every query runs over a time range. The range is the most effective filter there is,
because the search engine skips all data outside it. This page covers how to set the
range, how to filter on time inside a query, and the stages and functions that work with
time.

## The shortest example

```trailgrep
_index=okta outcome.result=FAILURE | timechart span=30m count() as failures
```

```result
_time                 failures
2026-12-20T08:30:00Z  3
```

## The time range is not part of the query

A query has no time range in its text. You choose it beside the query:

- In the search page, with the time picker.
- In the API, with `start` and `end` in the request body.
- In a detection rule, with the rule's `window`.

`start` is inclusive and `end` is exclusive. Both are optional. A missing bound means no
limit on that side.

| Form | Example | Meaning |
|---|---|---|
| RFC 3339 | `2026-12-20T09:00:00Z`, `2026-12-20T10:00:00+01:00` | An exact moment |
| Relative | `-15m`, `-24h`, `-7d`, `-2w`, `-1y` | That long before now |
| `now` | `now` | The moment the request arrives |
| Epoch | `1797757200` | Seconds since 1970. Milliseconds and finer are recognized by size |
| `all` | `all` | For `start` only: no start, the same as leaving `start` out |

The units of a relative time are `ms`, `s`, `m`, `h`, `d`, `w` (7 days) and `y` (365
days). There is no unit for months. A bound with a fraction of a second is widened to a
whole second: `start` is rounded down and `end` is rounded up.

```json
{"query": "eventName=ConsoleLogin | count", "start": "-24h", "end": "now"}
```

> **Note** The examples on this page run over the whole of 20 December 2026 (UTC). The API
> request above is shown for its shape. It was not sent to a running server for this page.

## Event time

Every event has `_time`, the moment the event happened, in UTC, as RFC 3339 text:
`2026-12-20T09:07:45Z`. Events also have `_ingest_time`, the moment Trailgrep processed
them. All times in Trailgrep are UTC.

The search engine keeps a time as an instant and prints it in its shortest form. The
fraction of a second is there only when it is not zero, and it has no zeros at the end:

| The event was sent with | `_time` in the result |
|---|---|
| `2026-12-20T09:07:45.000Z` | `2026-12-20T09:07:45Z` |
| `2026-12-20T09:07:45.250Z` | `2026-12-20T09:07:45.25Z` |

Every time in a result has this one form: `_time` of an event, the buckets of
`timechart`, the results of `earliest()`, `latest()`, `min(_time)` and `max(_time)`, and
what `time_bucket` returns. The example at the top of this page shows a bucket, and the
next one shows events.

Without a pipeline stage, events come back newest first. `sort _time` turns that around:

```trailgrep
_index=okta | sort _time | head 2 | table _time, eventType, actor.alternateId
```

```result
_time                 eventType           actor.alternateId
2026-12-20T07:55:00Z  user.session.start  alice@example.com
2026-12-20T08:58:10Z  user.session.start  bob@example.com
```

## Filter on time inside a query

You can compare `_time` with an RFC 3339 time. This narrows the query inside the range you
chose. The time may have an offset, and a space may stand in for the `T` when the value is
quoted.

```trailgrep
_time>=2026-12-20T09:00:00Z _time<2026-12-20T09:05:00Z | stats count() by _type
```

```result
_type                count
aws:cloudtrail       4
aws:route53resolver  5
aws:vpcflow          2
crowdstrike:fdr      3
okta:system          2
```

```trailgrep
_time>=2026-12-20T12:00:00+01:00 | count
```

```result
count
5
```

> **Warning** Only RFC 3339 times work with `>`, `>=`, `<` and `<=`. Anything else is
> refused: a relative time (`_time>-1h`), `now`, a date without a time
> (`_time>2026-12-20`) and a number of seconds. Use the time range of the request for
> relative times.

`_time=`, `_time!=` and `_time in (...)` compare moments too. Any way of writing the same
moment matches: with or without `.000`, and with `Z` or an offset.

```trailgrep
_index=cloudtrail _time=2026-12-20T10:07:45.000+01:00 | table _time, eventName
```

```result
_time                 eventName
2026-12-20T09:07:45Z  StopLogging
```

`_time=` selects one moment, not one second. An event at `09:07:45.250` does not match
`_time=2026-12-20T09:07:45Z`. To select a whole second, use two comparisons:

```trailgrep
_index=cloudtrail _time>=2026-12-20T09:07:45.000Z _time<2026-12-20T09:07:46.000Z | table _time, eventName
```

```result
_time                 eventName
2026-12-20T09:07:45Z  StopLogging
```

`_time>=` and `_time<` with a whole second are answered by the search engine, and are as
fast as the time range itself. For `_time>` and `_time<=`, and for a time with a
fraction of a second, the engine narrows the search and the gateway checks the events
at the edge. For `_time=` and `_time in (...)` the engine returns the events of that
second and the gateway checks them, so they are fast too. `_time!=` reads every event
in the range.

## Count over time: `timechart`

`timechart span=<duration>` groups events into time buckets and aggregates each bucket.
The first column is `_time`, the start of the bucket.

```trailgrep
_index=cloudtrail | timechart span=1h count() as calls, dc(userIdentity.userName) as users
```

```result
_time                 calls  users
2026-12-20T08:00:00Z  3      1
2026-12-20T09:00:00Z  10     2
2026-12-20T10:00:00Z  3      1
2026-12-20T11:00:00Z  3      1
```

Add `by` to get one row for each bucket and value:

```trailgrep
_index=okta eventType=user.session.start | timechart span=1h count() by outcome.result
```

```result
_time                 outcome.result  count
2026-12-20T07:00:00Z  SUCCESS         1
2026-12-20T08:00:00Z  FAILURE         2
2026-12-20T09:00:00Z  SUCCESS         1
2026-12-20T10:00:00Z  SUCCESS         1
2026-12-20T11:00:00Z  SUCCESS         1
```

Rules:

- `span` is a whole number of seconds or more: `30s`, `5m`, `90m`, `1h`, `1d`, `1w`.
- Buckets start at whole multiples of the span, counted from 1 January 1970 UTC. So `1h`
  buckets start on the hour and `1d` buckets start at midnight UTC. `1w` buckets start on
  Thursdays, because 1 January 1970 was a Thursday.
- A bucket with no event has no row. The chart above the search results fills empty
  buckets with zero. A query does not.
- `timechart` takes at most one `by` field.

See the [`timechart` stage](pipeline.md#timechart) for every option.

## First and last

Four aggregates work with event time. See [Aggregation functions](aggregations.md).

| Aggregate | Gives |
|---|---|
| `earliest()` | The smallest `_time` in the group |
| `latest()` | The largest `_time` in the group |
| `first(field)` | The value of `field` in the earliest event that has it |
| `last(field)` | The value of `field` in the latest event that has it |

```trailgrep
_index=okta
| stats earliest() as first_seen, latest() as last_seen, first(client.ipAddress) as first_ip, last(client.ipAddress) as last_ip by actor.alternateId
| where first_ip != last_ip
```

```result
actor.alternateId  first_seen            last_seen             first_ip      last_ip
alice@example.com  2026-12-20T07:55:00Z  2026-12-20T11:31:00Z  198.51.100.7  203.0.113.99
```

## Time functions

Four functions work with timestamps in `eval` and `where`. Each accepts an RFC 3339 text
or an epoch number.

| Function | Gives |
|---|---|
| `now()` | The current time as epoch seconds |
| `to_epoch(t)` | `t` as epoch seconds. A whole number when `t` has no fraction of a second |
| `strftime(t, format)` | `t` as text, in UTC, with `%Y`, `%m`, `%d`, `%H`, `%M`, `%S`, `%A` and the other `strftime` codes |
| `time_bucket(t, span)` | The start of the bucket that holds `t`, as RFC 3339. `span` is a duration such as `"5m"`, or a number of seconds |

```trailgrep
_index=okta
| eval hour = strftime(_time, "%H"), weekday = strftime(_time, "%A"), half_hour = time_bucket(_time, "30m")
| table _time, hour, weekday, half_hour
| head 3
```

```result
_time                 hour  weekday  half_hour
2026-12-20T11:31:00Z  11    Sunday   2026-12-20T11:30:00Z
2026-12-20T11:30:00Z  11    Sunday   2026-12-20T11:30:00Z
2026-12-20T10:06:00Z  10    Sunday   2026-12-20T10:00:00Z
```

### How long between two events

Subtract epoch seconds.

```trailgrep
_index=okta
| stats earliest() as first_seen, latest() as last_seen, count() as events by actor.alternateId
| eval minutes = round((to_epoch(last_seen) - to_epoch(first_seen)) / 60, 1)
| where events > 1
```

```result
actor.alternateId  first_seen            last_seen             events  minutes
alice@example.com  2026-12-20T07:55:00Z  2026-12-20T11:31:00Z  3       216
bob@example.com    2026-12-20T08:58:10Z  2026-12-20T09:00:45Z  5       2.6
dana@example.com   2026-12-20T09:30:00Z  2026-12-20T10:06:00Z  2       36
```

### How old is an event

`now()` minus the event time is the age in seconds. In these examples `now()` is the end
of the example day, midnight on 21 December 2026.

```trailgrep
_index=okta eventType=system.api_token.create
| eval hours_ago = round((now() - to_epoch(_time)) / 3600, 1)
| table _time, actor.alternateId, hours_ago
```

```result
_time                 actor.alternateId  hours_ago
2026-12-20T09:40:00Z  erin@example.com   14.3
```

### Group by hour of the day

`timechart` buckets are moments. To group by the hour of the day, whatever the day, make
the hour a column first.

```trailgrep
_index=cloudtrail
| eval hour = strftime(_time, "%H")
| stats count() as calls by hour
```

```result
hour  calls
08    3
09    10
10    3
11    3
```

`stats ... by` takes field names, not expressions. That is why the `eval` comes first.

### Another time zone

There is no time zone setting. To show a local time, add the offset in seconds before you
format. Japan is nine hours ahead of UTC:

```trailgrep
_index=okta eventType=system.api_token.create
| eval tokyo = strftime(to_epoch(_time) + 9 * 3600, "%Y-%m-%d %H:%M")
| table _time, tokyo
```

```result
_time                 tokyo
2026-12-20T09:40:00Z  2026-12-20 18:40
```

### Compare times in `where`

In `where` and `eval`, two RFC 3339 times are compared as moments, with `=`, `!=`, `<`,
`<=`, `>`, `>=` and `in(...)`. The way a time is written does not matter:
`where _time = "2026-12-20T09:07:45.000Z"` is true for an event that prints as
`2026-12-20T09:07:45Z`, and an offset works as well.

```trailgrep
_index=okta | where _time >= "2026-12-20T12:00:00+01:00" | count
```

```result
count
2
```

A time without `Z` or an offset is not a moment. It is compared as text and matches no
`_time`. To calculate with a time, convert it with `to_epoch`.

When you can, put the comparison in the filter instead (`_time>=2026-12-20T11:00:00Z`).
The engine then skips the other events, and `where` does not have to read them.

## Timestamps in other fields

`_time` is not the only field that can hold a time. The search engine treats every text
value in RFC 3339 form as a time: a date, a time with seconds, and `Z` or an offset
such as `+05:30`. It keeps the moment, not the text. So such a value comes back in UTC,
in the same short form as `_time`, whatever the source wrote:

| The event was sent with | The field in the result |
|---|---|
| `2026-12-20T10:00:00.000Z` | `2026-12-20T10:00:00Z` |
| `2026-12-20T10:00:00.500+05:30` | `2026-12-20T04:30:00.5Z` |
| `2026-12-20T10:00:00` (no zone) | `2026-12-20T10:00:00`, kept as text |

What follows from that:

- `field=`, `field!=` and `field in (...)` compare moments, as for `_time`. Any way of
  writing the same moment matches: `created=2026-12-20T10:00:00Z`,
  `created="2026-12-20T10:00:00.000Z"` and `created=2026-12-20T15:30:00+05:30` find the
  same events. `where` compares moments too.
- A filter term on such a field is checked by the gateway, and a note says so.
- `stats ... by` such a field is computed by the gateway.

> **Warning** A time with a year before 1678 or after 2261 does not fit in the engine's
> clock. It is stored as a different time and the value that was sent is lost.
> `0001-01-01T00:00:00Z`, which some sources send for "never", comes back as
> `1754-08-30T22:43:41.128654848Z`, and `9999-12-31T23:59:59Z` comes back as
> `1816-03-30T05:56:07.066277376Z`. A filter for the value that was sent still finds the
> event, and the event shows the other time. This is a known limit. It applies to every
> field but `_time`.

> **Note** The example data has no such field, so no query is printed here. The tests
> check each line of this section on a separate index in the in-memory test engine. They
> were not run against a Quickwit node for this page.

## Time ranges of subqueries

A subquery searches the same time range as the main query unless it starts with
`earliest=` or `latest=`. That is how you compare today with a baseline:

```trailgrep
let known = {{ earliest=@start-30d latest=@start _index=okta eventType=user.session.start
               | stats count() by client.ipAddress }};
_index=okta eventType=user.session.start not client.ipAddress in $known
```

`@start` and `@end` are the bounds of the main query's range. See
[Joins, subqueries and let](joins.md#time-range-of-a-subquery).

## Related pages

- [The pipeline and its stages](pipeline.md)
- [Scalar functions](functions.md#time)
- [Performance](performance.md)
