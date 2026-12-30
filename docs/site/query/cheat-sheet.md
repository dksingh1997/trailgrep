---
title: Query cheat sheet
description: The whole Trailgrep query language on one page, with a short example for every filter form, stage, aggregate and function.
order: 88
---

# Query cheat sheet

Use this page to look up how something is written. Each line has a short example and
says what it does. The other pages of this section explain why.

A query is a filter, then stages separated by pipes:

```trailgrep
_index=cloudtrail eventName=ConsoleLogin
| stats count() as logins by sourceIPAddress
| sort -logins
| head 2
```

```result
sourceIPAddress  logins
203.0.113.50     4
198.51.100.7     1
```

Every query in a column headed **Example** is parsed and run by a test over the
[example data](index.md#the-example-data). The time range is not part of the query: choose
it next to the search box, or send `start` and `end` with the API call.

## Search text

See [Search text and phrases](search.md).

| Example | Finds |
|---|---|
| `bob` | The word `bob` in any field. Case does not matter |
| `bob StopLogging` | Events that hold both words |
| `bob -StopLogging` | Events that hold `bob` and not `StopLogging`. `!StopLogging` and `not StopLogging` are the same |
| `"reset factor"` | The two words next to each other, in that order |
| `admin*` | A word that starts with `admin` |
| `203.0.113.5*` | An address whose last part starts with `5`. A wildcard stays inside one word |
| `userAgent:aws-cli` | The words inside one field |
| `"s3:GetObject"` | Text with a colon. Without the quotes it is a filter on a field named `s3` |
| `*` | Every event |

## Filter on fields

See [Filter on fields](fields.md).

| Example | Finds |
|---|---|
| `eventName=ConsoleLogin` | The whole value. Case matters |
| `eventName=Console*` | A value that starts with `Console` |
| `eventName!=ConsoleLogin` | Any other value, and events without the field |
| `errorCode:*` | Events that have the field |
| `not errorCode:*` | Events that do not have the field |
| `bytes>1000000` | A number above one million |
| `status>=400 status<500` | A number in a range |
| `eventName in (StopLogging, DeleteTrail)` | One of the listed values |
| `sourceIPAddress=203.0.113.0/24` | An address inside a network |
| `**.cidrIp="0.0.0.0/0"` | The text `0.0.0.0/0`. In quotes a network is not a network test |
| `sourceIPAddress in lookuptable("threat_ips")` | A value in a lookup table |
| `actor in {{ _index=github action=git.clone \| stats count() by actor }}` | A value in the first column of a subquery |
| `requestParameters.*=svc-backup` | Any field directly under `requestParameters` |
| `**.privileged=true` | A field with that name at any depth, the top level included |
| `requestParameters=*` | Events that have any value under `requestParameters` |
| `_type=aws:cloudtrail` | One source type |
| `_index=cloudtrail bob` | One index |
| `_index=cloud* bob` | The indexes whose name starts with `cloud` |
| `_index=cloudtrail _index=okta bob` | Both indexes |
| `_index=_audit action=auth.login` | A built-in index. It is searched only when you name it |

## Combine terms

See [Boolean logic](boolean.md).

| You write | It means |
|---|---|
| `a b` | `a and b` |
| `a b or c` | `(a and b) or c` |
| `a or b c` | `a or (b and c)` |
| `not a b` | `(not a) and b` |
| `not (a or b)` | Neither `a` nor `b` |

`and`, `or` and `not` can be written in any case. `-a` and `!a`, with the sign touching
the term, mean `not a`.

## Time

See [Time ranges and time functions](time.md).

| Where | Forms |
|---|---|
| `start` and `end` of a request | `2026-12-20T09:00:00Z`, `-15m`, `-24h`, `-7d`, `-2w`, `-1y`, `now`, epoch seconds. `start` may be `all` |
| Inside a query | `_time>=2026-12-20T09:00:00Z`, with a full RFC 3339 time. A relative time such as `_time>-1h` is refused |
| Inside a subquery | `earliest=-7d`, `latest=@start`, `latest=@start+9h`, `earliest=2026-12-20T00:00:00Z` |
| Durations | `30s`, `5m`, `1h`, `1d`, `1w` |

| Example | Gives |
|---|---|
| `_index=cloudtrail _time>=2026-12-20T09:00:00Z _time<2026-12-20T10:00:00Z` | The events of one hour |
| `_index=cloudtrail \| timechart span=1h count()` | A count for each hour |
| `_index=cloudtrail \| timechart span=1h count() by eventName` | A count for each hour and event name |
| `_index=okta \| stats earliest() as first, latest() as last by actor.alternateId` | The first and last time for each person |
| `_index=okta \| eval hour = strftime(_time, "%H") \| stats count() by hour` | A count for each hour of the day |

## Stages

See [The pipeline and its stages](pipeline.md).

| Example | Does |
|---|---|
| `\| stats count() as calls, dc(eventName) as actions by userIdentity.arn` | Aggregates, one row for each group |
| `\| stats count()` | One row for the whole result |
| `\| stats count() by _index` | Events for each index. Every event carries the name of its index in `_index` |
| `\| timechart span=1h count() by _type` | Aggregates for each time bucket |
| `\| top 5 eventName` | The five most frequent values, with `count` and `percent` |
| `\| rare 5 eventName` | The five least frequent values |
| `\| groupbycount eventName, sourceIPAddress` | Counts by fields, largest first |
| `\| stats count() by eventName \| sort -count, eventName` | Orders rows. `-` means descending |
| `\| head 5` | The first five rows. `limit 5` is the same |
| `\| sort _time \| tail 5` | The last five rows |
| `\| where bytes > 1000 and action = "ACCEPT"` | Keeps the rows where the condition is true |
| `\| where errorCode:*` | Keeps the rows that have the column |
| `\| eval megabytes = round(bytes / 1000000, 1)` | Adds or replaces a column |
| `\| table _time, eventName, sourceIPAddress` | A table with these columns, in this order |
| `\| fields eventName, sourceIPAddress` | The same as `table` |
| `\| fields - userAgent, requestParameters` | Removes columns and keeps the rest |
| `\| stats count() by eventName \| rename count as calls` | Renames a column |
| `\| dedup sourceIPAddress` | The first row for each value |
| `\| rex userAgent "^(?P<tool>[^/]+)/"` | Adds a column for each named group |
| `\| lookup employees user as userIdentity.userName output team` | Adds columns from a lookup table |
| `\| join type=inner lookuptable("employees") on actor = user` | Adds the columns of a table or subquery and keeps the rows with a match |

Short forms of `stats` with one aggregate:

| Example | Same as |
|---|---|
| `\| count` | `\| stats count()` |
| `\| count errorCode` | `\| stats count(errorCode)` |
| `\| sum bytes` | `\| stats sum(bytes)` |
| `\| avg bytes` | `\| stats avg(bytes)` |
| `\| min bytes` | `\| stats min(bytes)` |
| `\| max bytes` | `\| stats max(bytes)` |
| `\| dc eventName` | `\| stats dc(eventName)` |
| `\| countdistinct eventName` | `\| stats dc(eventName)` |
| `\| distinct_count eventName` | `\| stats dc(eventName)` |
| `\| percentile 95, bytes` | `\| stats percentile(bytes, 95)` |
| `\| median bytes` | `\| stats median(bytes)` |
| `\| stdev bytes` | `\| stats stdev(bytes)` |
| `\| var bytes` | `\| stats var(bytes)` |
| `\| mode eventName` | `\| stats mode(eventName)` |

## Aggregates

Used in `stats` and `timechart`. Add `as <name>` to name the column. See
[Aggregation functions](aggregations.md).

| Aggregate | Gives |
|---|---|
| `count()` | The number of rows |
| `count(field)` | The number of rows that have the field |
| `dc(field)`, `countdistinct(field)`, `distinct_count(field)` | The number of distinct values |
| `sum(field)`, `avg(field)` | The total and the mean |
| `min(field)`, `max(field)` | The smallest and largest value |
| `percentile(field, 95)`, `p50(field)`, `p90(field)`, `p95(field)`, `p99(field)`, `median(field)` | A percentile. Any `pNN` works |
| `stdev(field)`, `var(field)` | Standard deviation and variance |
| `mode(field)` | The most frequent value |
| `values(field)` | The distinct values as a list, at most 100 |
| `first(field)`, `last(field)` | The value in the earliest and the latest row |
| `earliest()`, `latest()` | The smallest and largest `_time` |

An aggregate also takes an expression: `sum(if(status >= 500, 1, 0))`.

## Functions

Used in `eval`, `where` and inside aggregates. See [Scalar functions](functions.md).

| Group | Functions |
|---|---|
| Text | `lower(s)`, `upper(s)`, `len(s)`, `trim(s)`, `concat(a, ...)`, `substr(s, start, length)`, `split(s, sep)`, `tostring(x)` |
| Text tests | `contains(s, sub)`, `startswith(s, prefix)`, `endswith(s, suffix)` |
| Regular expressions | `match(s, regex)`, `extract(s, regex, group)`, `replace(s, regex, repl)`, `replace_first(s, regex, repl)` |
| Decoding and hashing | `urlencode(s)`, `urldecode(s)`, `base64_decode(s)`, `sha256(s)`, `md5(s)`, `entropy(s)` |
| Numbers | `tonumber(x)`, `round(x, n)`, `floor(x)`, `ceil(x)`, `abs(x)` |
| Time | `now()`, `to_epoch(t)`, `strftime(t, format)`, `time_bucket(t, span)` |
| Addresses | `cidrmatch(cidr, ip)`, `is_private_ip(ip)` |
| Conditions | `if(condition, then, else)`, `case(condition, value, ..., default)`, `coalesce(a, ...)`, `isnull(x)`, `in(x, a, b, ...)` |
| JSON text | `json_extract(s, path)` |
| Lists | `mvcount(f)`, `mvjoin(f, sep)`, `mvindex(f, i)` |
| Tables | `toscalar(table, column)` |

Operators, strongest first: `-x`; `*`, `/`, `%`; `+`, `-`; `==`, `=`, `!=`, `<`, `<=`,
`>`, `>=`; `not`; `and`; `or`. Text in an expression needs quotes: `eventName = "ConsoleLogin"`.
A word without quotes is a column name.

| Example | Gives |
|---|---|
| `\| eval who = coalesce(userIdentity.userName, userIdentity.type)` | The first value that is not `null` |
| `\| eval result = if(errorCode:*, "refused", "ok")` | One of two values |
| `\| eval size = case(bytes > 1000000, "large", bytes > 1000, "medium", "small")` | The value of the first true condition, or the last value |
| `\| eval tool = extract(userAgent, /^([^\/]+)\//)` | The text of the first group |
| `\| where match(userAgent, /(?i)boto/)` | Rows where the pattern matches |
| `\| where cidrmatch("203.0.113.0/24", sourceIPAddress)` | Rows with an address in the network |
| `\| eval day = strftime(_time, "%Y-%m-%d")` | The day as text, in UTC |
| `\| eval label = concat(eventSource, ":", eventName)` | Texts joined together |

## Regular expressions

See [Regular expressions and extraction](regex.md).

| Example | Does |
|---|---|
| `\| rex userAgent "^(?P<tool>[^/]+)/(?P<version>\S+)"` | Adds the columns `tool` and `version` |
| `\| rex field=userAgent /^(?P<tool>[a-z-]+)/i` | The same stage with a regex literal and a flag |
| `\| eval domain = extract(actor.alternateId, /@(.+)$/)` | Returns the first group |
| `\| eval path = replace(request_uri, /\d+/, "N")` | Rewrites every match |
| `_type=nginx:access \| where not match(http_user_agent, /^Mozilla/)` | Keeps the rows where the pattern does not match |

Write a pattern as `/.../` with the flags `i`, `m`, `s` and `x`, or as a quoted string. In
a quoted string write `r"..."` to keep backslashes as they are.

## Lookup tables

See [Lookups and enrichment](lookups.md).

| Example | Does |
|---|---|
| `_index=github \| lookup employees user as actor` | Adds every column of the table, matched on its `user` column |
| `_index=github \| lookup employees user as actor output team, manager` | Adds two columns |
| `_index=github actor_ip in lookuptable("threat_ips")` | Keeps the events whose value is in the first column of the table |
| `_index=github not actor_ip in lookuptable("networks")` | Keeps the events whose value is not in the table |
| `_index=github actor in lookuptable("employees", "user")` | Uses a named column of the table |
| `_index=github \| join type=anti lookuptable("employees") on actor = user` | Keeps the rows without a match |

## Subqueries, `let` and `join`

See [Joins, subqueries and let](joins.md).

A subquery is a query in `{{ }}`. End it with a stage that makes a table:

```trailgrep
_index=cloudtrail userIdentity.userName in {{ _index=github action=repo.access
  | stats count() by actor }}
| stats count() as calls by userIdentity.userName
```

```result
userIdentity.userName  calls
bob                    8
```

`let` names a value or a table. Use a table with `in`. Use a value in the filter, in
`where` and in `eval`:

```trailgrep
let limit = 3;
let busy = {{ _index=cloudtrail | stats count() as calls by sourceIPAddress
  | where calls > $limit }};
_index=okta client.ipAddress in $busy
| stats count() as events by client.ipAddress
```

```result
client.ipAddress  events
203.0.113.50      5
```

`join` adds the columns of a table to your rows:

```trailgrep
_index=okta eventType=user.session.start outcome.result=SUCCESS
| join type=inner {{ _index=cloudtrail eventName=ConsoleLogin
    | stats count() as aws_logins by sourceIPAddress }}
  on client.ipAddress = sourceIPAddress
| table actor.alternateId, client.ipAddress, aws_logins
```

```result
actor.alternateId  client.ipAddress  aws_logins
bob@example.com    203.0.113.50      4
alice@example.com  198.51.100.7      1
```

| Part | Forms |
|---|---|
| Join type | `type=left` (the default, keeps every row), `type=inner` (rows with a match), `type=anti` (rows without a match) |
| Table | `{{ query }}`, `$name`, `lookuptable("name")` |
| Condition | `on column` when both sides use the same name, or `on column = table_column`. One column on each side |
| Added columns | `prefix p` names them `p.column` |
| One value | `toscalar({{ query }})` in `where` and `eval` |
| Time range | `{{ earliest=-7d latest=@start ... }}` |

## How a query runs

See [Performance](performance.md).

| The query | How it runs | In `meta` |
|---|---|---|
| A filter alone, or a filter and `head` | The engine finds the events and returns the newest | `exact` is `true` when the engine answered the whole filter |
| A filter the engine answers, then `stats`, `timechart`, `top` or `rare` with `count()`, `earliest()`, `latest()`, `dc`, `values` of a field that holds text, or `sum`, `avg`, `min`, `max`, `count` or a percentile of fields that hold numbers | The engine computes the table. No event is read, and the scan limit does not apply | `pushdown` is `true` |
| Anything else | Trailgrep reads the matching events, up to the scan limit | `scanned` says how many. When the limit stopped it, `partial` and `more` are `true`, `exact` is `false`, and a note says how many events were read |

To make a query fast: name the index, use `field=value` terms, and put `stats` directly
after the filter. `POST /v1/query/validate` returns the plan without running the query.

## Mistakes that give no error

See [Limits and errors](errors.md).

| You write | What happens | Write instead |
|---|---|---|
| `\| where eventName = ConsoleLogin` | `ConsoleLogin` is read as a column name. Nothing matches | `\| where eventName = "ConsoleLogin"` |
| `eventname=ConsoleLogin` | Field names are case-sensitive. Nothing matches | `eventName=ConsoleLogin` |
| `sourceIPAddress in threat_ips` | Three words are searched | `sourceIPAddress in lookuptable("threat_ips")` |
| `s3:GetObject` | A field named `s3` is searched | `"s3:GetObject"` |
| `sourceIPAddress="203.0.113.0/24"` | In quotes a network is plain text. Nothing matches | `sourceIPAddress=203.0.113.0/24` |
| `_index=no*` | No index matches, so nothing is searched. No error, and a note in `meta.notes` | A name that exists |
| `_time=2026-12-20T09:07:45Z` to get one second | `_time=` selects one moment, in any spelling. An event at `09:07:45.250` does not match | `_time>=2026-12-20T09:07:45Z _time<2026-12-20T09:07:46Z` |

## API

See [Saved queries, history, export and jobs](saved-and-jobs.md).

| Request | Does |
|---|---|
| `POST /v1/query` | Runs a query. Body: `query`, `index`, `start`, `end`, `limit`, `max_scan`. Any other field is refused |
| `POST /v1/query/validate` | Checks a query without running it |
| `POST /v1/query/export` | Returns the whole result as CSV or JSON lines |
| `POST /v1/query/jobs` | Starts a long query in the background |
| `GET /v1/query/jobs/{job_id}` | The state of a job and a page of its rows |
| `GET /v1/query/history` | Your recent queries |
| `POST /v1/query/tail` | Follows the events that match a filter as they arrive. Body: `query`, `index`, `after`, `limit`, `start`. See [Live tail](live-tail.md) |
| `POST /v1/saved-queries` | Saves a query under a name |
| `GET /v1/saved-queries` | Lists saved queries |

## Limits

| Limit | Value |
|---|---|
| Events returned by one query | 100 by default, at most 10,000 |
| Table rows returned by one query | 10,000. Use an export or a job for more |
| Events read by one query | 200,000 by default, at most 5,000,000 |
| Subqueries in one query | 16, nested at most 3 deep |
| Rows returned by a subquery | 100,000 |
| Values in a list from a subquery or a lookup table | 10,000 |
| Values kept by `values()` | 100 for each group |
| `by` fields the engine can group by itself | 2, and 1 for `timechart` |
| Groups in a `stats` or `timechart` table that the engine computes | 10,000 for one `by` field, 1,000 for each of two. With more groups, Trailgrep reads the events and computes them all when they fit in the scan limit. Otherwise the rest are left out, `meta.partial` is `true` and a note says so |
| Length of a query | 100,000 characters |

## Related pages

- [Query language](index.md) teaches the language step by step.
- [Query cookbook](cookbook.md) has ready queries for hunting and investigation.
- [Live tail](live-tail.md) follows the events that match a filter as they arrive.
- [Migrate saved searches and detection rules](migrating.md) maps other languages to this one.
