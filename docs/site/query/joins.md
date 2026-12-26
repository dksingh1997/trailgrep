---
title: Joins, subqueries and let
description: Use the result of one query inside another with subqueries, let bindings, toscalar and the join stage, with the rules and limits of each.
order: 82
---

# Joins, subqueries and let

One query can use the result of another. You need this when the answer depends on two
questions: "which addresses failed to sign in to AWS" and then "what did those addresses
do in Okta".

The shortest example puts the first question in double braces and uses its result as a
list:

```trailgrep
_index=okta client.ipAddress in {{
    _index=cloudtrail responseElements.ConsoleLogin=Failure
    | stats count() by sourceIPAddress
}}
| stats count() as events by actor.alternateId, eventType
```

```result
actor.alternateId  eventType                         events
bob@example.com    user.authentication.auth_via_mfa  1
bob@example.com    user.mfa.factor.deactivate        1
bob@example.com    user.session.start                3
```

The building blocks are:

| You write | It is |
|---|---|
| `{{ query }}` | A subquery. It runs first and its result is a table |
| `let name = ...;` | A name for a value or for a table. You use it as `$name` |
| `field in <table>` | A filter term: the field's value is in the first column of the table |
| `toscalar(<table>)` | One value: the first column of the first row of the table |
| `\| join <table> on ...` | A stage that adds the table's columns to the rows that match |

A `<table>` is a subquery, a `$name` that you bound to a table, or a
[lookup table](lookups.md) written `lookuptable("name")`.

## Subqueries

A subquery is a whole query between `{{` and `}}`: a filter and, if you like, a
pipeline. It may search other indexes than the query around it. It runs before the main
query, over the same time range unless you
[give it its own](#time-range-of-a-subquery).

A subquery may stand in four places: after `in`, in a `join` stage, inside `toscalar`,
and after `let name =`. Anywhere else it is an error.

> **Warning** End every subquery with a stage that makes a table, such as `stats ... by
> field`, `table field` or `top field`. A subquery that returns events gives a table
> whose first column is whatever field comes first in the first event, and whose nested
> fields cannot be joined on. `in` then matches nothing, and no error is shown.

## Filter by the result of another query

`field in {{ ... }}` keeps the events whose value is in the first column of the
subquery's result. The other columns are ignored:

```trailgrep
_index=github actor_ip in {{
    _index=okta outcome.result=FAILURE
    | stats count() as failures by client.ipAddress
    | where failures >= 2
}}
| table _time, actor, action, repo
```

```result
_time                 actor    action                                repo
2026-12-20T10:41:00Z  mallory  git.clone                             example-org/infra
2026-12-20T10:40:00Z  mallory  git.clone                             example-org/payments
2026-12-20T10:20:00Z  mallory  personal_access_token.access_granted  null
2026-12-20T09:15:00Z  bob      org.add_member                        null
2026-12-20T09:12:00Z  bob      protected_branch.destroy              example-org/payments
2026-12-20T09:10:00Z  bob      repo.access                           example-org/payments
```

The column that you group by comes first in the result of `stats`, so `stats ... by
field` is the usual way to end the subquery. When you want another column, make it the
only one with `table`.

`not` in front keeps the events whose value is not in the list. This finds the people
who used AWS and did not sign in through Okta on the same day:

```trailgrep
_index=cloudtrail not ecs.user.name in {{
    _index=okta eventType=user.session.start outcome.result=SUCCESS
    | stats count() by ecs.user.name
}}
| stats count() as calls by ecs.user.name
```

```result
ecs.user.name  calls
deploy_bot     4
root           1
svc-backup     2
```

A value in CIDR form in the list matches every address inside that network. The list
may hold at most 10,000 different values.

A subquery that returns no rows gives an empty list. It is not an error: `in` then
matches no event, and `not ... in` matches every event. Here no Okta event holds the
word, so the list is empty:

```trailgrep
_index=cloudtrail sourceIPAddress in {{
    _index=okta nosuchword | stats count() by client.ipAddress
}}
| count
```

```result
count
0
```

## Name things with `let`

`let` statements come before the main query. Each one ends with a semicolon.

### A value

```trailgrep
let threshold = 3;
_index=cloudtrail
| stats count() as calls by eventName
| where calls >= $threshold
```

```result
eventName     calls
ConsoleLogin  6
```

The value is any expression: a number, text, a calculation, a function call. A later
`let` may use an earlier one:

```trailgrep
let low = 2;
let high = $low * 5;
_index=cloudtrail
| stats count() as calls by userIdentity.userName
| where calls > $low and calls < $high
```

```result
userIdentity.userName  calls
bob                    8
carol                  3
```

A `$name` also works in the filter, as the value of a term or as a term of its own.
Here one name is used in the filter, in a subquery and in `where`:

```trailgrep
let who = "bob";
let minimum = 2;
_index=cloudtrail userIdentity.userName=$who
  sourceIPAddress in {{ _index=okta actor.alternateId:$who | stats count() by client.ipAddress }}
| stats count() as calls by eventName
| where calls >= $minimum
```

```result
eventName     calls
ConsoleLogin  4
```

The rules for a `$name` in the filter:

- The value is used as if you had written it in quotes. A `*` in it is not a wildcard,
  and a network such as `203.0.113.0/24` in it is compared as text.
- The word must be exactly `$name`. With anything attached, as in `$who*`, it is
  ordinary text.
- A name that no `let` defines is refused. To search for text that starts with `$`, put
  it in quotes: `"$who"`.
- A name that holds a table is refused here. Use it with `in`.

> **Note** A dashboard fills in its own variables before the query is parsed. A `$name`
> that the query binds itself with `let` is left to the query. See
> [Building a dashboard](../dashboards/building.md).

### A table

Bind a subquery to a name when you need its result more than once, or to keep a long
query readable. The subquery runs once, however often you use the name:

```trailgrep
let noisy = {{
    _index=okta outcome.result=FAILURE
    | stats count() as failures by client.ipAddress
    | where failures >= 2
}};
_index=cloudtrail sourceIPAddress in $noisy
| join $noisy on sourceIPAddress = client.ipAddress
| stats count() as calls by sourceIPAddress, failures
```

```result
sourceIPAddress  failures  calls
203.0.113.50     3         10
```

A name can also stand for a lookup table:

```trailgrep
let known = lookuptable("employees", "email");
_index=okta not actor.alternateId in $known
| stats count() as events by actor.alternateId
```

```result
actor.alternateId  events
erin@example.com   1
```

### Rules for names

- A name is letters, digits and underscores, and does not start with a digit.
- A name is bound once. Binding it twice is an error.
- A name that holds a table cannot be used as a value. Use `toscalar($name)` for its
  first value, or `field in $name`.
- A name that was never bound is an error, with the position of the name.

## One value from a subquery: `toscalar`

`toscalar(<table>)` gives the first column of the first row. Use it to compare each row
with a total:

```trailgrep
let total = toscalar({{ _index=cloudtrail | count }});
_index=cloudtrail
| stats count() as calls by eventSource
| eval percent = round(100 * calls / $total, 1)
| sort -calls
| head 3
```

```result
eventSource           calls  percent
signin.amazonaws.com  6      31.6
s3.amazonaws.com      5      26.3
ec2.amazonaws.com     2      10.5
```

A second argument names the column to read:

```trailgrep
_index=cloudtrail eventName=ConsoleLogin
| eval names = toscalar({{ _index=cloudtrail | stats count() as calls, dc(eventName) as names }}, "names")
| stats count() as logins by names
```

```result
names  logins
12     6
```

You can also call it where a value is expected in `where`. This keeps the calls from the
address with the most failed Okta sign-ins:

```trailgrep
_index=cloudtrail
| where sourceIPAddress = toscalar({{ _index=okta outcome.result=FAILURE | top 1 client.ipAddress }})
| stats count() as calls by sourceIPAddress
```

```result
sourceIPAddress  calls
203.0.113.50     10
```

When the table has no rows, the value is `null`. `count` always gives one row, so a
count of nothing is `0`, not `null`.

## Join

```text
join [type=left|inner|anti] <table> on <column> [= <table column>] [prefix <prefix>]
```

`join` compares one column of each row with one column of the table. Where they are
equal, it adds the table's other columns to the row.

### Keep every row: `type=left`

This is the default. Rows without a match are kept and get no new columns. Here each
successful Okta sign-in gets the number of failures of the same person:

```trailgrep
_index=okta eventType=user.session.start outcome.result=SUCCESS
| join {{
    _index=okta eventType=user.session.start outcome.result=FAILURE
    | stats count() as failures, latest() as last_failure by actor.alternateId
  }} on actor.alternateId
| table _time, actor.alternateId, client.ipAddress, failures, last_failure
```

```result
_time                 actor.alternateId  client.ipAddress  failures  last_failure
2026-12-20T11:30:00Z  alice@example.com  203.0.113.99      null      null
2026-12-20T10:05:00Z  carol@example.com  198.51.100.9      null      null
2026-12-20T09:00:10Z  bob@example.com    203.0.113.50      2         2026-12-20T08:58:40Z
2026-12-20T07:55:00Z  alice@example.com  198.51.100.7      null      null
```

### Keep only matches: `type=inner`

```trailgrep
_index=okta eventType=user.session.start outcome.result=SUCCESS
| join type=inner {{
    _index=okta eventType=user.session.start outcome.result=FAILURE
    | stats count() as failures by actor.alternateId
  }} on actor.alternateId
| table _time, actor.alternateId, client.ipAddress, failures
```

```result
_time                 actor.alternateId  client.ipAddress  failures
2026-12-20T09:00:10Z  bob@example.com    203.0.113.50      2
```

### Keep only rows without a match: `type=anti`

An anti join adds nothing. It answers "which of these have no counterpart":

```trailgrep
_index=okta eventType=user.session.start outcome.result=SUCCESS
| join type=anti {{
    _index=okta eventType=user.session.start outcome.result=FAILURE
    | stats count() as failures by actor.alternateId
  }} on actor.alternateId
| table _time, actor.alternateId, client.ipAddress
```

```result
_time                 actor.alternateId  client.ipAddress
2026-12-20T11:30:00Z  alice@example.com  203.0.113.99
2026-12-20T10:05:00Z  carol@example.com  198.51.100.9
2026-12-20T07:55:00Z  alice@example.com  198.51.100.7
```

### Columns with different names

`on <column>` is enough when the column has the same name on both sides. Otherwise write
`on <your column> = <table column>`:

```trailgrep
_index=k8s
| join {{ _index=cloudtrail | stats count() as aws_calls by sourceIPAddress }}
       on sourceIPs = sourceIPAddress
| stats count() as requests by sourceIPs, aws_calls
```

```result
sourceIPs      aws_calls  requests
198.51.100.20  4          2
198.51.100.9   3          1
203.0.113.50   10         4
```

The table's key column is not added. Your own column stays as it is.

### Keep added columns apart: `prefix`

An added column replaces a column of the same name in your row. `prefix` names the
added columns `<prefix>.<column>` so that this cannot happen:

```trailgrep
_index=cloudtrail eventName=CreateAccessKey
| join {{
    _index=cloudtrail eventName=ConsoleLogin responseElements.ConsoleLogin=Success
    | stats latest() as time, values(sourceIPAddress) as ip by userIdentity.userName
  }} on userIdentity.userName prefix login
| table _time, userIdentity.userName, requestParameters.userName, login.time, login.ip
```

```result
_time                 userIdentity.userName  requestParameters.userName  login.time            login.ip
2026-12-20T09:05:30Z  bob                    svc-backup                  2026-12-20T09:03:05Z  203.0.113.50
```

### Several joins

Each `join` is a stage, so you can use several. This builds one row for each person
from three sources. The normalized field `ecs.user.name` has the same meaning in all of
them:

```trailgrep
_index=cloudtrail
| stats count() as aws_calls by ecs.user.name
| join {{ _index=github | stats count() as github_actions by ecs.user.name }} on ecs.user.name
| join {{ _index=okta | stats count() as okta_events by ecs.user.name }} on ecs.user.name
| sort ecs.user.name
```

```result
ecs.user.name  aws_calls  github_actions  okta_events
alice          1          1               3
bob            8          3               5
carol          3          null            1
deploy_bot     4          null            null
root           1          null            null
svc-backup     2          null            null
```

The rows come from the left side. A person who is in Okta and not in CloudTrail does not
appear. Start from the source that has everyone you care about.

### How rows are matched

- Values are compared as text. The number `443` equals the text `443`.
- One row gets at most one table row: the first one with that key. A join never turns
  one row into several. Make the table have one row for each key with `stats ... by
  key`.
- A table key in CIDR form matches the addresses inside it. The most specific network
  wins.
- When your column holds several values, the first one is used.
- The join runs in the gateway, in memory, over the rows that reach it. Aggregate before
  you join when you can: the example with three sources joins six rows, not 19 events.

## Time range of a subquery

A subquery searches the time range of the main query. To give it another one, start it
with `earliest=`, `latest=` or both:

| You write | It means |
|---|---|
| `@start` | The start of the main query's range |
| `@end` | The end of the main query's range |
| `@start-30d`, `@start+9h`, `@end-1h` | One of the two, moved by a duration |
| `-7d` | Seven days before the end of the main range |
| `2026-12-20T09:00:00Z` | A moment, in RFC 3339 form |

The examples on this page run over the whole of 20 December 2026. This query finds the
addresses that called AWS after 09:00 and had not been seen earlier that day:

```trailgrep
let earlier = {{
    latest=@start+9h
    _index=cloudtrail
    | stats count() by sourceIPAddress
}};
_index=cloudtrail not sourceIPAddress in $earlier
| stats count() as calls, earliest() as first_seen by sourceIPAddress
| sort first_seen
```

```result
sourceIPAddress  calls  first_seen
203.0.113.50     10     2026-12-20T09:01:10Z
198.51.100.9     3      2026-12-20T09:20:00Z
203.0.113.77     1      2026-12-20T11:00:05Z
```

In daily use, the main query covers the last day and the subquery looks further back.
This is the pattern for "new this week":

```trailgrep
let seen_before = {{
    earliest=@start-30d latest=@start
    _index=cloudtrail eventName=ConsoleLogin
    | stats count() by sourceIPAddress
}};
_index=cloudtrail eventName=ConsoleLogin not sourceIPAddress in $seen_before
| stats count() as logins, values(userIdentity.userName) as users by sourceIPAddress
```

A range whose start is after its end is an error.

## Limits

| Limit | Value | What happens beyond it |
|---|---|---|
| Subqueries in one query | 16 | The query is refused |
| Subqueries inside subqueries | 3 levels | The query is refused |
| Rows in a subquery's result | 100,000 | The query fails with an error |
| Values in a list for `in` | 10,000 | The query fails with an error |
| Events a subquery may read | The scan limit of the query | The query fails with an error |

None of these limits cuts a result short without telling you. The main query can return
a partial result when it reaches the scan limit. A subquery cannot, because a partial
list would make the main query wrong. See [Performance](performance.md) for the scan
limit and [Limits and errors](errors.md) for the messages.

A `let` table that you use twice counts as one subquery.
