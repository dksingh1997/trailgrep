---
title: The pipeline and its stages
description: Chain stages after a filter to count, group, sort, compute, enrich and reshape events, with the syntax, options and output of every stage.
order: 50
---

# The pipeline and its stages

A pipeline turns the events a filter matches into the answer you want. Each stage starts
with a pipe (`|`), takes the output of the stage before it and passes its own output on.
Use stages to count and group, to keep the top rows, to compute new columns and to join
in other data.

## The shortest example

```trailgrep
_index=cloudtrail | top 3 eventName
```

```result
eventName       count  percent
ConsoleLogin    6      31.58
GetObject       2      10.53
GetSecretValue  2      10.53
```

## How a pipeline runs

```text
filter | stage | stage | stage
```

1. The filter picks events. Without stages, the result is those events, newest first.
2. Stages run from left to right.
3. Some stages keep events as events: `where`, `sort`, `head`, `tail`, `dedup`, `eval`,
   `rex`, `lookup`, `join`, `rename` and `fields -`. After them you still get whole
   events, with any columns that were added.
4. Other stages produce a **table** with named columns: `stats` and its short forms,
   `timechart`, `top`, `rare`, `fields` and `table`. Every stage after that works on the
   rows of the table, and a column name refers to a column of the table, not to a field
   of the original events.

In a stage, a field with several values gives its first value, unless the stage or
function says otherwise.

All stages at a glance:

| Stage | What it does |
|---|---|
| [`stats`](#stats) | Aggregate, optionally by group |
| [`count`, `sum`, `avg` and the other short forms](#aggregate-short-forms) | One aggregate without writing `stats` |
| [`timechart`](#timechart) | Aggregate per time bucket |
| [`top`](#top), [`rare`](#rare) | Most and least frequent values |
| [`groupbycount`](#groupbycount) | Count by fields, largest first |
| [`sort`](#sort) | Order rows |
| [`head`, `limit`](#head-and-limit), [`tail`](#tail) | First or last rows |
| [`fields`](#fields), [`table`](#table) | Choose columns |
| [`rename`](#rename) | Rename columns |
| [`where`](#where) | Keep rows that satisfy a condition |
| [`eval`](#eval) | Add or replace a column |
| [`dedup`](#dedup) | Keep the first row for each key |
| [`rex`](#rex) | Extract columns with a regular expression |
| [`lookup`](#lookup) | Add columns from a lookup table |
| [`join`](#join) | Join with a subquery or a table |

Stage names are not case-sensitive. Any stage can also be written as a call:
`head(3)`, `table(a, b)`, `eval(x = 1)`.

## `stats`

Aggregates rows. Without `by` you get exactly one row. With `by` you get one row for each
distinct combination of the `by` fields.

```text
stats <aggregate> [as <name>], ... [by <field>, ...]
```

| Part | Meaning |
|---|---|
| `<aggregate>` | An [aggregation function](aggregations.md), such as `count()`, `dc(field)`, `sum(field)` |
| `as <name>` | The column name. Without it the column is named after the function and the field: `sum_bytes`, `dc_sourceIPAddress`, and `count` for `count()` |
| `by <field>, ...` | The fields to group on |

```trailgrep
_index=network _type=aws:vpcflow
| stats count() as flows, sum(bytes) as bytes, max(bytes) by action
```

```result
action  flows  bytes    max_bytes
ACCEPT  4      5900360  5800000
REJECT  3      540      180
```

Rules:

- Rows come out ordered by the `by` values, ascending. Numbers come before text.
- An event that does not have a `by` field is left out. It belongs to no group.
- An event with several values for a `by` field counts once in each distinct value.
- Without `by`, the result is one row even when nothing matched. `count()` is `0` and the
  other aggregates are `null`.
- Two aggregates may not produce the same column name. Name one of them with `as`.
- `by` takes field names. To group by a computed value, make it a column with `eval`
  first.

An event with several values is counted in each group. Every Kubernetes user here is in
two groups:

```trailgrep
_index=k8s | stats count() as requests, dc(user.username) as users by user.groups
```

```result
user.groups             requests  users
example:engineers       5         2
system:authenticated    7         4
system:serviceaccounts  2         2
system:unauthenticated  1         1
```

No match still gives a row:

```trailgrep
eventName=NoSuchEvent | stats count(), max(bytes)
```

```result
count  max_bytes
0      null
```

## Aggregate short forms

A stage named after an aggregate is `stats` with that one aggregate. Brackets are not
needed. `by` and `as` work as in `stats`.

| Stage | Same as |
|---|---|
| `count` | `stats count()` |
| `count field` | `stats count(field)` |
| `sum field` | `stats sum(field)` |
| `avg field` | `stats avg(field)` |
| `min field` | `stats min(field)` |
| `max field` | `stats max(field)` |
| `dc field` | `stats dc(field)` |
| `countdistinct field, field2` | `stats dc(field, field2)` |
| `distinct_count field` | `stats dc(field)` |
| `percentile 95, field` | `stats percentile(field, 95)` |
| `median field` | `stats median(field)` |
| `stdev field` | `stats stdev(field)` |
| `var field` | `stats var(field)` |
| `mode field` | `stats mode(field)` |

```trailgrep
_index=network _type=nginx:access | count by status
```

```result
status  count
200     3
400     1
401     1
500     1
```

```trailgrep
_index=network _type=nginx:access | max request_time as slowest by request_method
```

```result
request_method  slowest
GET             0.042
POST            1.874
```

## `timechart`

Aggregates per time bucket. The first column is `_time`, the start of the bucket.

```text
timechart span=<duration> <aggregate> [as <name>], ... [by <field>]
```

| Part | Meaning |
|---|---|
| `span=<duration>` | The bucket size. Required. A whole number of seconds or more: `30s`, `5m`, `1h`, `1d` |
| `<aggregate>` | As in `stats` |
| `by <field>` | At most one field. You get one row for each bucket and value |

```trailgrep
_index=network _type=aws:vpcflow | timechart span=30m count() as flows, sum(bytes) as bytes
```

```result
_time                 flows  bytes
2026-12-20T09:00:00Z  5      5804740
2026-12-20T09:30:00Z  1      96000
2026-12-20T10:00:00Z  1      160
```

Buckets with no event have no row. Events without a `_time` are left out. See
[Time ranges and time functions](time.md#count-over-time-timechart) for how buckets are
aligned.

## `top`

The most frequent values of one or more fields, with how often each occurs.

```text
top [<n>] <field>[, <field> ...]
```

| Part | Meaning |
|---|---|
| `<n>` | How many rows to keep. The default is 10 |
| `<field>, ...` | With several fields, each distinct combination is one row |

The output has the fields, then `count`, then `percent`: the share of all counted values,
with two decimals. Equal counts are ordered by value.

```trailgrep
_index=cloudtrail | top 3 userIdentity.userName, eventName
```

```result
userIdentity.userName  eventName       count  percent
bob                    ConsoleLogin    4      28.57
carol                  GetSecretValue  2      14.29
svc-backup             GetObject       2      14.29
```

## `rare`

The least frequent values. Same syntax and columns as `top`, in the opposite order.

```text
rare [<n>] <field>[, <field> ...]
```

```trailgrep
_index=cloudtrail | rare 3 userAgent
```

```result
userAgent                                        count  percent
aws-cli/2.0.1 Python/3.11                        4      21.05
Boto3/1.34.0 Python/3.12                         5      26.32
Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)  10     52.63
```

## `groupbycount`

Counts by the fields you list and sorts the largest count first. It is short for
`stats count() by ... | sort -count`.

```text
groupbycount <field>[, <field> ...]
```

```trailgrep
_index=okta | groupbycount actor.alternateId
```

```result
actor.alternateId  count
bob@example.com    5
alice@example.com  3
dana@example.com   2
carol@example.com  1
erin@example.com   1
```

Unlike `top`, it has no row limit and no `percent` column.

## `sort`

Orders rows by one or more columns.

```text
sort [-]<column>[, [-]<column> ...]
```

| Part | Meaning |
|---|---|
| `<column>` | Ascending |
| `-<column>` | Descending. `<column> desc` means the same |
| `+<column>`, `<column> asc` | Ascending, written out |

```trailgrep
_index=network _type=nginx:access
| sort -status, request_time
| table status, request_time, request_uri
```

```result
status  request_time  request_uri
500     1.874         /login?user=admin%27%20OR%201%3D1--
401     0.011         /admin/login
400     0.004         /admin/../../etc/passwd
200     0.001         /health
200     0.042         /products?page=2
200     0.31          /cart/checkout
```

Rules:

- Numbers sort before text, and text that is a number sorts as that number.
- A row without the column goes last, ascending or descending.
- Rows that are equal on every key keep the order they had.
- Sorting events by `_time` gives oldest first. `sort -_time` is newest first, which is
  the order events start in.

## `head` and `limit`

Keeps the first rows. `limit` is another name for `head`.

```text
head [<n>]
limit [<n>]
```

`<n>` is 0 or more. Without a number, 10 rows are kept.

```trailgrep
_index=cloudtrail | stats count() as calls by eventName | sort -calls | head 2
```

```result
eventName     calls
ConsoleLogin  6
GetObject     2
```

A query whose only stage is `head` stops reading as soon as it has enough events. That
makes `... | head 5` a cheap way to look at a sample. So does a `head` that comes after
stages which keep one row for each event (`eval`, `fields`, `rename`, `rex`, `lookup`,
`join type=left`), whatever follows it: `... | head 5 | fields eventName, errorCode`
and `... | fields eventName, errorCode | head 5` read five events. A `where`, `dedup`,
`sort` or `tail` before the `head` reads every matching event, up to the scan limit.

## `tail`

Keeps the last rows.

```text
tail [<n>]
```

`<n>` is 0 or more. Without a number, 10 rows are kept. On events, which are newest
first, `tail` gives the oldest.

```trailgrep
_index=cloudtrail | tail 2 | table _time, eventName
```

```result
_time                 eventName
2026-12-20T08:15:40Z  GetCallerIdentity
2026-12-20T08:02:11Z  ConsoleLogin
```

## `fields`

Keeps the columns you list, in that order, or drops the columns you list.

```text
fields <column>[, <column> ...]
fields - <column>[, <column> ...]
```

| Form | Result |
|---|---|
| `fields a, b` | A table with exactly the columns `a` and `b`. `fields + a, b` is the same |
| `fields - a, b` | Everything except `a` and `b`. Events stay events |

```trailgrep
_index=github action=git.clone | fields _time, actor, repo
```

```result
_time                 actor    repo
2026-12-20T10:41:00Z  mallory  example-org/infra
2026-12-20T10:40:00Z  mallory  example-org/payments
2026-12-20T10:00:00Z  svc-ci   example-org/payments
```

When a field has several values in an event, the cell holds all of them as a list. A field
the event does not have gives `null`.

Dropping columns from a table:

```trailgrep
_index=github | top 2 actor | fields - percent
```

```result
actor    count
bob      3
mallory  3
```

## `table`

The same as `fields a, b`: a table with exactly these columns in this order. `table` has
no form that drops columns.

```text
table <column>[, <column> ...]
```

```trailgrep
_index=k8s verb=create | table _time, user.username, objectRef.resource, user.groups
```

```result
_time                 user.username      objectRef.resource   user.groups
2026-12-20T10:50:00Z  carol@example.com  pods                 ["example:engineers", "system:authenticated"]
2026-12-20T09:50:00Z  bob@example.com    clusterrolebindings  ["example:engineers", "system:authenticated"]
2026-12-20T09:35:00Z  bob@example.com    pods                 ["example:engineers", "system:authenticated"]
```

## `rename`

Renames columns. The values do not change.

```text
rename <column> as <new name>[, <column> as <new name> ...]
```

```trailgrep
_index=cloudtrail eventName=ConsoleLogin
| stats count() by sourceIPAddress
| rename sourceIPAddress as address, count as logins
```

```result
address       logins
198.51.100.7  1
203.0.113.50  4
203.0.113.77  1
```

Renaming a column that does not exist does nothing. If the new name is already a column,
that column is replaced.

## `where`

Keeps the rows for which an expression is true.

```text
where <expression>
```

The expression can use column names, numbers, text in quotes, the operators
`+ - * / %`, `== = != < <= > >=`, `and`, `or`, `not`, parentheses and any
[scalar function](functions.md).

```trailgrep
_index=network _type=aws:vpcflow
| stats sum(bytes) as bytes, count() as flows by srcaddr, dstaddr
| where bytes > 100000 and not is_private_ip(dstaddr)
```

```result
srcaddr    dstaddr       bytes    flows
10.0.1.15  203.0.113.50  5804200  2
```

Rules:

- A column that does not exist is `null`. A comparison with `null` is false, and
  arithmetic with `null` is `null`.
- `=` and `==` both mean equality. Text must be in quotes: `where action == "REJECT"`.
  Without quotes, `REJECT` would be a column name.
- Numbers compare as numbers. Text that is a number compares as a number when the other
  side is a number.
- A column name with a hyphen or other special character goes in backticks:
  ``where `interface-id` == "eni-0a1b2c3d4e5f67890"``.

`where` also accepts filter terms. A column name directly followed by `:` is a text
search in that column, with the rules of the [filter](fields.md):

```trailgrep
_index=cloudtrail
| stats count() as calls by userAgent
| where userAgent:aws-cli or userAgent:boto3
```

```result
userAgent                  calls
Boto3/1.34.0 Python/3.12   5
aws-cli/2.0.1 Python/3.11  4
```

> **Note** Use the filter, not `where`, for conditions on the original events. The search
> engine answers the filter. `where` runs after the events have been read. Keep `where`
> for conditions on computed columns and aggregates.

## `eval`

Adds a column, or replaces one, with the value of an expression.

```text
eval <column> = <expression>[, <column> = <expression> ...]
```

Several assignments run in order, so a later one can use an earlier one.

```trailgrep
_index=network _type=nginx:access
| eval kind = case(status >= 500, "server error", status >= 400, "client error", "ok"),
       slow = request_time > 1
| table request_uri, status, kind, slow
```

```result
request_uri                          status  kind          slow
/health                              200     ok            false
/cart/checkout                       200     ok            false
/login?user=admin%27%20OR%201%3D1--  500     server error  true
/admin/../../etc/passwd              400     client error  false
/admin/login                         401     client error  false
/products?page=2                     200     ok            false
```

On events, `eval` keeps them as events and adds the field. A dotted name sets a nested
field. An expression that cannot be computed gives `null`. It is never an error.

## `dedup`

Keeps the first row for each distinct value of the fields you list, and drops the rest.

```text
dedup <field>[, <field> ...]
```

Events are newest first, so `dedup` on events keeps the newest event for each key.

```trailgrep
_index=okta | dedup actor.alternateId | table _time, actor.alternateId, eventType
```

```result
_time                 actor.alternateId  eventType
2026-12-20T11:31:00Z  alice@example.com  policy.lifecycle.update
2026-12-20T10:06:00Z  dana@example.com   application.user_membership.add
2026-12-20T10:05:00Z  carol@example.com  user.session.start
2026-12-20T09:40:00Z  erin@example.com   system.api_token.create
2026-12-20T09:00:45Z  bob@example.com    user.mfa.factor.deactivate
```

A missing value is a key like any other: all rows without the field count as one group,
and the first of them is kept. To keep the oldest instead, `sort _time` first.

## `rex`

Extracts new columns from a field with a regular expression. Each named group in the
expression becomes a column.

```text
rex <field> "<regex>"
```

| Part | Meaning |
|---|---|
| `<field>` | The field to read. `rex field=<field> "<regex>"` is also accepted |
| `"<regex>"` | A regular expression with at least one named group, `(?P<name>...)` or `(?<name>...)`. A regex literal, `/.../i`, also works |

```trailgrep
_index=network _type=nginx:access
| rex request_uri "^/(?P<section>[a-z]+)"
| stats count() by section
```

```result
section   count
admin     2
cart      1
health    1
login     1
products  1
```

The first match in the field is used. A row where the expression does not match is kept,
without the new columns. See [Regular expressions and extraction](regex.md).

## `lookup`

Adds columns from a lookup table to each row whose key is in the table.

```text
lookup <table> <key> [as <column>] [output <column>, ...]
```

| Part | Meaning |
|---|---|
| `<table>` | The name of the lookup table |
| `<key>` | The key column of the table |
| `as <column>` | The column of your rows to match against the key. Leave it out when it has the same name as the key |
| `output <column>, ...` | The table columns to add. Without it, every column except the key is added |

```trailgrep
_index=cloudtrail eventSource=iam.amazonaws.com
| lookup admin_actions eventName output risk
| table _time, eventName, userIdentity.userName, risk
```

```result
_time                 eventName         userIdentity.userName  risk
2026-12-20T09:06:12Z  AttachUserPolicy  bob                    high
2026-12-20T09:05:30Z  CreateAccessKey   bob                    medium
```

Rows without a match are kept, without the added columns. See
[Lookups and enrichment](lookups.md).

## `join`

Joins each row with a row of another table: a subquery, a `let` table or a lookup table.

```text
join [type=left|inner|anti] <table> on <column> [= <table column>] [prefix <prefix>]
```

| Part | Meaning |
|---|---|
| `type=left` | Keep every row and add the columns of the first matching table row. The default |
| `type=inner` | Keep only rows that have a match |
| `type=anti` | Keep only rows that have no match. Nothing is added |
| `<table>` | `{{ query }}`, `$name` or `lookuptable("name")` |
| `on <column> = <table column>` | The columns to compare. Write only `on <column>` when both have the same name |
| `prefix <prefix>` | Name added columns `<prefix>.<column>` so they cannot replace your own |

```trailgrep
_index=cloudtrail eventName=ConsoleLogin responseElements.ConsoleLogin=Success
| join type=inner {{ _index=okta eventType=user.session.start outcome.result=FAILURE
                    | stats count() as okta_failures by client.ipAddress }}
       on sourceIPAddress = client.ipAddress
| table _time, userIdentity.userName, sourceIPAddress, okta_failures
```

```result
_time                 userIdentity.userName  sourceIPAddress  okta_failures
2026-12-20T09:03:05Z  bob                    203.0.113.50     2
```

See [Joins, subqueries and let](joins.md).

## Write a stage as a call

Every stage can be written with its arguments in parentheses. The two forms mean the
same. Use whichever you find easier to read.

```trailgrep
_index=cloudtrail | stats(count() as calls by eventName) | sort(-calls) | head(2)
```

```result
eventName     calls
ConsoleLogin  6
GetObject     2
```

## Order matters

- **Filter first.** Everything you can say in the filter, say there. The engine answers
  the filter and can often answer the first `stats`, `timechart`, `top` or `rare` as well.
  See [Performance](performance.md).
- **`head` before `sort` is not `sort` before `head`.** `sort -bytes | head 5` gives the
  five largest. `head 5 | sort -bytes` sorts the first five rows, which for events are
  the newest five.
- **A table forgets the events.** After `stats count() by user`, only `user` and `count`
  exist. If a later stage needs another field, carry it through with an aggregate such as
  `values(field)` or `first(field)`.
- **The row limit applies to events.** A query that returns events returns at most the
  limit you asked for (100 by default in the API). A table is not cut by that limit.
  Shorten it with `head`. The API returns at most 10,000 table rows in one response. See
  [Saved queries, history, export and jobs](saved-and-jobs.md).

## Related pages

- [Aggregation functions](aggregations.md)
- [Scalar functions](functions.md)
- [Limits and errors](errors.md)
