---
title: Aggregation functions
description: Count, sum, average, rank and summarize events with every aggregation function of stats and timechart.
order: 60
---

# Aggregation functions

An aggregation function turns many rows into one value: how many, how much, how many
different, the largest, the first. You use them in the [`stats`](pipeline.md#stats) and
[`timechart`](pipeline.md#timechart) stages, alone or grouped with `by`.

## The shortest example

```trailgrep
_index=network _type=nginx:access
| stats count() as requests, sum(body_bytes_sent) as bytes, max(request_time) as slowest
```

```result
requests  bytes  slowest
6         22126  1.874
```

## All aggregates

| Aggregate | Gives |
|---|---|
| [`count()`](#count) | The number of rows |
| [`count(field)`](#count-field) | The number of rows that have the field |
| [`dc(field)`](#dc-field) | The number of distinct values |
| [`sum(field)`](#sum-field) | The total |
| [`avg(field)`](#avg-field) | The mean |
| [`min(field)`](#min-field), [`max(field)`](#max-field) | The smallest and largest value |
| [`percentile(field, n)`](#percentile-field-n), [`p95(field)`](#p50-field-p90-field-p95-field-p99-field), [`median(field)`](#median-field) | The value below which `n` percent of the values fall |
| [`stdev(field)`](#stdev-field), [`var(field)`](#var-field) | Spread: standard deviation and variance |
| [`mode(field)`](#mode-field) | The most frequent value |
| [`values(field)`](#values-field) | The distinct values, as a list |
| [`first(field)`](#first-field), [`last(field)`](#last-field) | The value in the earliest and the latest row |
| [`earliest()`](#earliest), [`latest()`](#latest) | The smallest and largest `_time` |

## Rules for every aggregate

- **Column names.** `as name` names the column. Without it the name is the function, an
  underscore and the field: `sum_bytes`, `dc_sourceIPAddress`, `p95_request_time`.
  `count()` is `count`. Dots in the field name are kept: `dc_userIdentity.userName`.
- **Missing fields.** A row without the field adds nothing. If no row in the group has
  the field, the result is `null` (and `0` for the counting aggregates).
- **Several values.** When a field has several values in one event, each value is
  counted. `sum` adds all of them and `dc` sees each of them.
- **Numbers as text.** `sum`, `avg`, `min`, `max`, the percentiles, `stdev` and `var`
  read text that is a number, such as `"42"`, as that number. Other text is skipped.
- **The largest number.** A number is at most 1.7976931348623157e308, the largest a
  decimal number holds. Text of more digits than that is text, not a number. `sum`,
  `avg`, `stdev`, `var` and a percentile that falls between two values are `null` when
  the result, or a step on the way to it, is larger.
- **Expressions.** The argument can be an expression instead of a field:
  `sum(bytes / 1024)`, `avg(len(userAgent))`, `count(status >= 500)`. The default column
  name is then the function and `_expr`: `sum_expr`, then `sum_expr2` for a second one.
- **Names are not case-sensitive.** `COUNT()` and `count()` are the same.

Aggregates over a plain field are usually computed by the search engine without reading
events. See [What the engine computes](#what-the-engine-computes).

## Counting

### `count()`

The number of rows in the group. `count(*)` means the same.

```trailgrep
_index=okta | stats count() by outcome.result
```

```result
outcome.result  count
FAILURE         3
SUCCESS         9
```

### `count(field)`

The number of rows that have at least one value for the field. With an expression, the
number of rows for which the expression is true.

```trailgrep
_index=cloudtrail
| stats count() as calls, count(errorCode) as with_error, count(readOnly == true) as read_only
```

```result
calls  with_error  read_only
19     2           6
```

### `dc(field)`

The number of distinct values. With several fields, `dc(a, b)` counts distinct
combinations, and a row that lacks one of the fields adds nothing. The numbers `200` and
`200.0` are one value.

```trailgrep
_index=cloudtrail
| stats dc(sourceIPAddress) as addresses, dc(userIdentity.userName, sourceIPAddress) as user_address_pairs
```

```result
addresses  user_address_pairs
5          4
```

| Alias | Same as |
|---|---|
| `countdistinct(field)` | `dc(field)` |
| `distinct_count(field)` | `dc(field)` |

## Numbers

### `sum(field)`

The total of the numeric values. `null` when the group has none.

```trailgrep
_index=network _type=aws:vpcflow | stats sum(bytes) as bytes, sum(packets) as packets by action
```

```result
action  bytes    packets
ACCEPT  5900360  4354
REJECT  540      9
```

### `avg(field)`

The mean of the numeric values. The result is always a decimal number.

```trailgrep
_index=network _type=nginx:access | stats avg(body_bytes_sent) as avg_bytes by request_method
```

```result
request_method  avg_bytes
GET             4763.5
POST            1536.0
```

### `min(field)`

The smallest value. When every value is a number, they compare as numbers. Otherwise all
values compare as text.

### `max(field)`

The largest value, with the same rule.

```trailgrep
_index=network _type=nginx:access
| stats min(request_time) as fastest, max(request_time) as slowest, min(request_uri) as first_path
```

```result
fastest  slowest  first_path
0.001    1.874    /admin/../../etc/passwd
```

### `percentile(field, n)`

The value below which `n` percent of the numeric values fall. `n` is a number from 0 to
100 and may have decimals: `percentile(request_time, 99.9)`. The two arguments can be
written in either order. When the rank falls between two values, the result is
interpolated between them.

```trailgrep
_index=network _type=nginx:access | stats percentile(body_bytes_sent, 75) as p75_bytes
```

```result
p75_bytes
1792
```

### `p50(field)`, `p90(field)`, `p95(field)`, `p99(field)`

Short names for percentiles. Any whole number from 0 to 99 works after the `p`: `p75`,
`p10`. The default column name is `p95_<field>`.

```trailgrep
_index=network _type=aws:vpcflow | stats p50(bytes), p90(bytes)
```

```result
p50_bytes  p90_bytes
180        2378000
```

When the engine computes a percentile, the number is an estimate, rounded to four
significant digits. The exact 90th percentile here is 2377600. Put a stage before
`stats`, such as `| eval x = 1`, when you need the exact number: the gateway then reads
the events and computes it.

```trailgrep
_index=network _type=aws:vpcflow | eval x = 1 | stats p90(bytes)
```

```result
p90_bytes
2377600
```

### `median(field)`

The 50th percentile. The default column name is `median_<field>`.

```trailgrep
_index=network _type=nginx:access
| stats median(request_time) as median, avg(request_time) as mean
| eval median = round(median, 4), mean = round(mean, 4)
```

```result
median  mean
0.0265  0.3737
```

The median is the better "typical value" when a few rows are much larger than the rest,
as the one slow request is here.

### `stdev(field)`

The sample standard deviation. `null` when the group has fewer than two numeric values.

### `var(field)`

The sample variance, which is the standard deviation squared. `null` for fewer than two
values.

```trailgrep
_index=network _type=aws:vpcflow
| stats avg(bytes) as mean, stdev(bytes) as spread, count() as flows by action
| eval mean = round(mean), spread = round(spread)
```

```result
action  mean     spread   flows
ACCEPT  1475090  2883613  4
REJECT  180      0        3
```

All rejected flows are the same size, so their spread is `0`.

## Values

### `mode(field)`

The most frequent value. When several values are equally frequent, the smallest one wins.

```trailgrep
_index=cloudtrail | stats mode(eventName) as usual_action, count() as calls by sourceIPAddress
```

```result
sourceIPAddress  usual_action                   calls
198.51.100.20    AuthorizeSecurityGroupIngress  4
198.51.100.7     ConsoleLogin                   1
198.51.100.9     GetSecretValue                 3
203.0.113.50     ConsoleLogin                   10
203.0.113.77     ConsoleLogin                   1
```

### `values(field)`

The distinct values of the field as a sorted list. `null` when the group has none.

```trailgrep
_index=cloudtrail sourceIPAddress=203.0.113.50
| stats values(eventName) as actions by userIdentity.userName
```

```result
userIdentity.userName  actions
bob                    ["AttachUserPolicy", "ConsoleLogin", "CreateAccessKey", "PutBucketPolicy", "StopLogging"]
svc-backup             ["GetObject"]
```

`values` is how you carry detail through a `stats`. To turn the list into one line of
text, use `mvjoin`. To count it, use `mvcount`. See
[Scalar functions](functions.md#multiple-values).

A list holds at most 100 values. Which 100 depends on who computes the list:

- When Trailgrep reads the events, it keeps the 100 smallest values.
- When the search engine computes the list, it returns 100 of the most frequent values.
  The result is then marked `approximate`, and a note in `meta.notes` says that a list
  was cut.

The engine computes the list when `values` is in the first stage and the field holds
text only. It lists no value of 255 bytes or more. When events hold such a value, the
result is marked `approximate` and a note gives their number. See
[Performance](performance.md#lists-from-values).

## First and last

### `first(field)`

The value of the field in the row with the smallest `_time` that has the field.

### `last(field)`

The value of the field in the row with the largest `_time` that has the field.

```trailgrep
_index=okta
| stats first(eventType) as first_action, last(eventType) as last_action by actor.alternateId
```

```result
actor.alternateId  first_action                  last_action
alice@example.com  user.session.start            policy.lifecycle.update
bob@example.com    user.session.start            user.mfa.factor.deactivate
carol@example.com  user.session.start            user.session.start
dana@example.com   user.account.privilege.grant  application.user_membership.add
erin@example.com   system.api_token.create       system.api_token.create
```

On a table whose rows have no `_time` (after another `stats`), `first` and `last` use the
row order.

### `earliest()`

The smallest `_time` in the group, as RFC 3339 in the same form as `_time`:
`2026-12-20T09:07:45Z`, with a fraction of a second only when it is not zero. It takes no
argument.

### `latest()`

The largest `_time` in the group, in the same form. It takes no argument.

```trailgrep
_index=github | stats earliest() as first_seen, latest() as last_seen, count() as events by actor
```

```result
actor    first_seen            last_seen             events
alice    2026-12-20T08:30:00Z  2026-12-20T08:30:00Z  1
bob      2026-12-20T09:10:00Z  2026-12-20T09:15:00Z  3
mallory  2026-12-20T10:20:00Z  2026-12-20T10:41:00Z  3
svc-ci   2026-12-20T10:00:00Z  2026-12-20T10:00:00Z  1
```

## Aggregates over expressions

An expression argument is computed for each row before it is aggregated.

```trailgrep
_index=network _type=nginx:access
| stats count() as requests, count(status >= 400) as errors, sum(body_bytes_sent / 1024) as kilobytes by remote_addr
| eval kilobytes = round(kilobytes, 1)
```

```result
remote_addr   requests  errors  kilobytes
198.51.100.7  2         0       19.8
198.51.100.9  1         0       0.0
203.0.113.80  3         3       1.8
```

## What the engine computes

When `stats`, `timechart`, `top` or `rare` is the first stage, the search engine can often
compute the result itself, without Trailgrep reading the events. That is what makes counting
a billion events fast. It happens when all of this is true:

- The filter is one the engine answers exactly. See [Performance](performance.md).
- Every aggregate is `count()`, `earliest()`, `latest()`, `dc` of one field, `values` of
  one field that holds text only, or `sum`, `avg`, `min`, `max`, `count` or a percentile
  of one field that holds numbers only. `min`, `max`, `first` and `last` of `_time` count
  too.
- There are at most two `by` fields (one for `timechart`).

`mode`, `stdev`, `var`, `first` and `last` of other fields, `dc` of several fields,
`values` of a field that holds numbers, booleans or timestamps, a numeric aggregate of a
field that holds text, and every aggregate over an expression are computed by Trailgrep
from the events it reads, up to the scan limit. A note in
`meta.notes` says why when a field made the difference.

When the engine computes `dc` or a percentile, the number is an estimate and the result
is marked `approximate`. Counts, sums, minimums and maximums are exact.

> **Warning** The engine returns at most 10,000 groups for one `by` field and 1,000 for
> each of two. For a `stats` or `timechart` with more groups, Trailgrep reads the events
> and computes every group when they fit in the scan limit. When they do not, the table
> holds only the largest groups, `meta.partial` is `true` and a note says so. See
> [Performance](performance.md#more-groups-than-the-engine-returns).

```trailgrep
_index=network _type=aws:vpcflow | stats count() as flows, sum(bytes) as bytes by action
```

```result
action  flows  bytes
ACCEPT  4      5900360
REJECT  3      540
meta: pushdown=true scanned=0
```

```trailgrep
_index=network _type=aws:vpcflow | stats count() as flows, values(dstport) as ports by action
```

```result
action  flows  ports
ACCEPT  4      [53, 443, 5432]
REJECT  3      [22, 3389, 5432]
meta: pushdown=false scanned=7
```

## Related pages

- [The pipeline and its stages](pipeline.md)
- [Scalar functions](functions.md)
- [Performance](performance.md)
