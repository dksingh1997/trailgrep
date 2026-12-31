---
title: Limits and errors
description: Every error code a query can return with its meaning and the fix, the messages for the most common mistakes, the mistakes that give no error, and every limit in one place.
order: 86
---

# Limits and errors

A query that cannot run is refused with an error that says what is wrong, where, and
often what to write instead. This page lists every error code, shows the messages for
the common mistakes, and collects the limits of the query language and the API.

The shortest example is a misspelled stage:

```http
POST /v1/query

{"query": "_index=cloudtrail | stat count() by eventName", "start": "-24h"}
```

```http
HTTP/1.1 400 Bad Request

{
  "error": {
    "code": "invalid_query",
    "message": "unknown stage `stat`; did you mean `stats`?; the stages are avg, count, countdistinct, dc, dedup, distinct_count, eval, fields, groupbycount, head, join, limit, lookup, max, median, min, mode, percentile, rare, rename, rex, sort, stats, stdev, sum, table, tail, timechart, top, var, where (at character 20)",
    "position": 20
  }
}
```

## The shape of an error

Every error is a JSON object with one key, `error`:

| Key | Meaning |
|---|---|
| `code` | A short, stable name. Programs should test this |
| `message` | A sentence for people. The wording can change between versions |
| `position` | For `invalid_query`: where the mistake is, in characters from the start of the query, counted from 0. Absent when the mistake has no place in the text |
| `field` | For `invalid_request`: the request field that is wrong |
| `accepted` | For `invalid_request` about a field that the endpoint does not take: the fields it takes |
| `index` | For `unknown_index` and `forbidden`: the index name |
| `needs` | For `forbidden`: the permissions that would allow the request |

## Error codes

These are the codes that the query endpoints return. The tests reproduce each one
against the server application and check the code and the status.

| Code | Status | Meaning | What to do |
|---|---|---|---|
| `invalid_query` | 400 | The query text does not parse, or names something that does not exist, such as a lookup table | Read `message`. `position` points at the mistake. See the [messages](#messages-for-a-query-that-does-not-parse) below |
| `invalid_request` | 400 | A field of the request has the wrong form, or the endpoint does not take it: a `start` that is not a time, a `limit` that is not a whole number, `index` together with `_index=` in the query, a field name that is misspelled | Correct the field named in `field`. For a field that is not taken, `accepted` lists the ones that are |
| `invalid_resource` | 400 | The sharing of a saved query is not valid: a role that does not exist, or `visibility` is `roles` and no role is named | Correct the field named in `field`. The message lists the roles that exist |
| `unknown_index` | 400 | The query, or the `index` field of the request, names an index that does not exist. A built-in index that has no data yet gives the same code | Check the spelling. Index names are case-sensitive, and the built-in ones start with `_` |
| `unsupported_query` | 400 | [Live tail](live-tail.md) was sent a query with a stage, a subquery or a `let` | Send the filter only, or run the query as a search |
| `invalid_cursor` | 400 | `after` is not a cursor that live tail returned for this query, these indexes and this `start` | Send the `next` of the answer before, unchanged, or leave `after` out |
| `scope_conflict` | 400 | Your roles limit the indexes of the query in different ways, or hide fields, and the query has a subquery or a `let` binding that cannot be run under those limits | Follow the message: name one index with `_index=`, or name the field to search in place of a free word |
| `unauthenticated` | 401 | The request carries no valid session or API key | Sign in, or send an API key |
| `forbidden` | 403 | Your role lacks the permission, or the query names an index outside your role | Ask an administrator for the permission in `needs`, or for access to the index in `index` |
| `masked_field` | 403 | The query names a field that your role hides | Remove the field named in `field` from the query |
| `restriction_invalid` | 403 | The filter that restricts your role does not parse, so nothing can be shown safely | Ask an administrator to correct the role |
| `not_found` | 404 | No such endpoint, job or saved query. A job or a private saved query of somebody else gives the same answer | Check the ID. A job is removed one hour after it ends |
| `method_not_allowed` | 405 | The endpoint exists, but not for this method | Use the method named in the message |
| `version_conflict` | 409 | You sent a `version` with a change to a saved query, and somebody changed the query since you read it | Read the saved query again, apply your change and send it with the new `version` |
| `rate_limited` | 429 | You called live tail more often than a tail needs: more than 30 calls at once, or more than five a second after that | Wait for the number of seconds in the `Retry-After` header. Wait `poll_after_ms` between two calls |
| `too_many_jobs` | 429 | You already have ten jobs queued or running. The server setting `query_jobs_max_per_owner` changes the number | Wait for a job to end, or cancel one |
| `job_queue_full` | 429 | The server already has a hundred jobs queued or running, for all callers together. The server setting `query_jobs_max_active` changes the number | Send the job again later |
| `internal_error` | 500 | Something went wrong in the server. The details are in the server log, not in the response | Try again. Report it with the time of the request if it happens again |
| `engine_error` | 502 | The search engine did not answer, or refused the request. `message` starts with "The search engine did not answer:" and goes on with the engine's own message | Try again. If it keeps failing, check that the search engine is running. For an index that is damaged, trying again does not help: see below |
| `unavailable` | 503 | The server is shutting down and takes no new jobs | Send the request again after the restart |

A query that reaches the scan limit is not an error. It returns a partial result. See
[Performance](performance.md).

The built-in engine does not search an index that is damaged: one that has lost a
segment its commit record or a receipt names, or the record itself. It would answer without the
events of that segment, so it answers `engine_error`, and the message names the index
and the command that goes on without what is lost:

```text
The search engine did not answer: chunk engine: the index main is damaged: 1 of its segments are in its commit record or have a receipt and are not stored (001a2b1b3ae57-6c9324058c88). A search would answer without their events, so it is not run. Put the segments back, or go on without them: trailgrep engine repair --index main
```

An administrator puts the segment back or runs that command.
[The chunk engine](../operations/chunk-engine.md) says what each choice costs.

> **Note** Two more codes come from the HTTP server before a request reaches the query
> endpoints: `body_too_large` (413) and `unsupported_encoding` (415). They were not
> reproduced by the tests of this page, which call the application without a network.

> **Note** One code needs two server processes over the same data directory:
> `job_elsewhere` (409). You asked one process for the rows of a job that another
> process runs, and the rows are in that process's memory. Ask the process that
> started the job; behind a load balancer, send the request again. The tests of the
> query jobs reproduce it, not the tests of this page.

### Errors inside a job

A job that fails still answers `GET /v1/query/jobs/{job_id}` with status 200. The
failure is in the job: `status` is `failed` and `error` holds a code and a message.

| Code in `error` | Meaning | What to do |
|---|---|---|
| `invalid_query` | The query failed while it ran, for example in a subquery that returned too many rows | Read the message and change the query |
| `engine_error` | The search engine did not answer | Start the job again |
| `internal_error` | Something went wrong in the server | Start the job again |
| `job_lost` | The server restarted before you read the result. Rows are kept in memory only | Start the job again |
| `access_changed` | What you may read changed after the job read its rows: an index, a filter or a hidden field of your roles. Or the account, session or API key that started the job is no longer active. The rows were dropped. See [Saved queries, history, export and jobs](saved-and-jobs.md) | Start the job again. It reads what you may read now |
| `result_dropped` | The job was done, and the server needed the memory of its rows for newer results. See [Saved queries, history, export and jobs](saved-and-jobs.md) | Start the job again, and read its rows when it is done |

A refusal for missing access appears in the job's `error` with the same code that
`POST /v1/query` would return.

## Messages for a query that does not parse

All of these have the code `invalid_query`. Each query below is refused with exactly
the message printed under it.

### A name that does not exist

The message suggests the nearest name when there is one, and lists the names that do
exist:

```invalid
_index=cloudtrail | stats cnt() by eventName
```

```error
unknown aggregate `cnt`; did you mean `count`?; the aggregates are avg, count,
countdistinct, dc, distinct_count, earliest, first, last, latest, max, median, min,
mode, p50, p90, p95, p99, percentile, stdev, sum, values, var (at character 26)
```

```invalid
_index=cloudtrail | eval n = strlen(userAgent)
```

```error
unknown function `strlen` (at character 29)
```

The function is `len`. See [Scalar functions](functions.md) for all of them.

```invalid
_index=cloudtrail | eval n = len(userAgent, 1)
```

```error
`len` takes 1 argument, found 2 (at character 29)
```

### Something is missing

```invalid
_index=cloudtrail | stats count() by
```

```error
expected a field name after `by`, found the end of the query (at character 36)
```

```invalid
_index=cloudtrail (eventName=ConsoleLogin or eventName=StopLogging
```

```error
expected `)` to close the `(` at character 18, found the end of the query (at character
66)
```

```invalid
_index=cloudtrail eventName="ConsoleLogin
```

```error
this string is never closed; add a closing " (at character 28)
```

```invalid
_index=cloudtrail |
```

```error
expected a stage name after `|`, found the end of the query (at character 19)
```

```invalid
_index=cloudtrail eventName=
```

```error
expected a value after `=`, found the end of the query (at character 28)
```

To find the events that have the field, write `eventName=*`.

### A stage written the wrong way

`timechart` needs its bucket size:

```invalid
_index=cloudtrail | timechart count()
```

```error
`timechart` needs a bucket size first, for example `timechart span=5m count()`; found
`count` (at character 30)
```

The items of a list are separated with commas, and `top` takes its number first:

```invalid
_index=cloudtrail | top eventName limit=5
```

```error
expected `|` or the end of the query after the `top` stage, found `limit=5`; separate
the items of a list with commas (at character 34)
```

Write `top 5 eventName`.

`in` with a list is a filter form. In `where` and `eval`, it is a function:

```invalid
_index=cloudtrail | where sourceIPAddress in ("203.0.113.50")
```

```error
expected `|` or the end of the query after the `where` stage, found `in`; in an
expression write in(x, a, b) (at character 42)
```

`rex` must name at least one group, or it would add no column:

```invalid
_index=cloudtrail | rex userAgent "[a-z]+"
```

```error
this regex has no named group, so `rex` would add no column; name a group with
(?P<name>...) (at character 34)
```

### A time that is not a full time

`_time` in a filter takes a full RFC 3339 time. A relative time, `now`, a date without
a time and a number of seconds are refused:

```invalid
_index=cloudtrail _time>-1h
```

```error
`_time` takes a full RFC 3339 time such as 2026-12-20T09:00:00Z, not `-1h`; for a
relative time such as -1h or now, set the time range of the request instead (`start` and
`end`) (at character 24)
```

Set the time range of the request for a relative time. See [Time ranges](time.md).

### A sign on its own

`-` and `!` mean `not` only when they touch the term after them:

```invalid
_index=cloudtrail bob - StopLogging
```

```error
`-` on its own is not a search term; write `-word` or `not word` to leave out the events
that have the word, or put the text in quotes to search for it (at character 22)
```

Write `bob -StopLogging` or `bob not StopLogging`. See [Boolean logic](boolean.md).

### `_index` in the wrong place

```invalid
_index=cloudtrail or _index=okta
```

```error
`_index` chooses which indexes to search, so it can only be a top-level `and` term; it
cannot be used under `or` or `not` (at character 0)
```

Write `_index=(cloudtrail okta)`. See [Indexes](indexes.md).

### Variables and subqueries

```invalid
_index=cloudtrail | stats count() as calls by eventName | where calls > $limit
```

```error
`$limit` is not defined; define it before the query with `let limit = ...;` (at
character 72)
```

```invalid
let total = {{ _index=cloudtrail | count }};
_index=cloudtrail | stats count() as calls by eventName | eval share = calls / $total
```

```error
`$total` is a table, not a single value; use toscalar($total) for its first value, or
`field in $total` to test membership (at character 124)
```

A `$name` in the filter must be bound too. To search for text that starts with `$`, put
it in quotes:

```invalid
_index=cloudtrail userIdentity.userName=$who
```

```error
`$who` is not defined; define it before the query with `let who = ...;`, or write "$who"
in quotes to search for that text (at character 40)
```

A name that holds a table cannot stand where one value is expected:

```invalid
let ips = {{ _index=okta | stats count() by client.ipAddress }};
_index=cloudtrail sourceIPAddress=$ips
```

```error
`$ips` is a table, not a single value; write `field in $ips` to test membership, or bind
one value with `let name = toscalar($ips);` (at character 99)
```

```invalid
_index=cloudtrail sourceIPAddress in {{ _index=okta | stats count() by client.ipAddress
```

```error
expected `}}` to close the subquery opened at character 37, found the end of the query
(at character 87)
```

### Mistakes found when the query runs

Some mistakes can only be seen when the query runs. They have the same code,
`invalid_query`, and no `position`:

```invalid
_index=cloudtrail | lookup nosuch user
```

```error
unknown lookup table 'nosuch'
```

```invalid
_index=cloudtrail | where match(userAgent, "(")
```

```error
bad regular expression '(': missing ), unterminated subpattern at position 0
```

```invalid
_index=cloudtrail sourceIPAddress in {{ earliest=@end latest=@start _index=okta | stats count() by client.ipAddress }}
```

```error
a subquery's earliest time is after its latest time
```

## Mistakes that give no error

These queries run and return nothing, or less than you expect. For most of them no
message tells you why. Check for them when a result is empty.

**A value without quotes in `where` is a column name.** `ConsoleLogin` here is read as a
column that no event has, so nothing is equal to it:

```trailgrep
_index=cloudtrail | where eventName = ConsoleLogin | count
```

```result
count
0
```

```trailgrep
_index=cloudtrail | where eventName = "ConsoleLogin" | count
```

```result
count
6
```

**A calculation that cannot be done gives `null`.** That covers dividing by zero,
arithmetic on text, and a number that does not parse:

```trailgrep
_index=cloudtrail eventName=StopLogging
| eval a = 1 / 0, b = "abc" + 1, c = tonumber("abc")
| table eventName, a, b, c
```

```result
eventName    a     b     c
StopLogging  null  null  null
```

**A field name is case-sensitive, and a wrong name matches nothing:**

```trailgrep
_index=cloudtrail eventname=ConsoleLogin | count
```

```result
count
0
```

More of the same kind, each shown on the page that covers it:

| You write | What happens | Write instead | See |
|---|---|---|---|
| `sourceIPAddress in threat_ips` | Three words are searched | `sourceIPAddress in lookuptable("threat_ips")` | [Lookups](lookups.md) |
| `s3:GetObject` | A field named `s3` is searched | `"s3:GetObject"` | [Search text and phrases](search.md) |
| `_time=2026-12-20T09:07:45Z` to get one second | `_time=` selects one moment. An event at `09:07:45.250` does not match | `_time>=2026-12-20T09:07:45Z _time<2026-12-20T09:07:46Z` | [Time ranges](time.md) |
| `sourceIPAddress="203.0.113.0/24"` | In quotes a network is plain text, and no address is equal to it | `sourceIPAddress=203.0.113.0/24` | [Filter on fields](fields.md) |
| `_index=no*` | Nothing is searched when no index matches. `meta.notes` says `no index matches _index=no*; nothing was searched` | A name that exists | [Indexes](indexes.md) |
| `field in` a subquery or a table with no rows | The set is empty and no event matches. It is not an error | Check the subquery by itself | [Joins, subqueries and let](joins.md) |
| A subquery that returns events | `in` matches nothing | End the subquery with `stats ... by field` | [Joins, subqueries and let](joins.md) |
| `\| lookup employees nosuchcolumn` | No row gets new columns | The key column of the table | [Lookups](lookups.md) |
| `\| sort nosuchcolumn` | The order does not change | A column of the result | [The pipeline](pipeline.md) |

## Limits

### The query language

| Limit | Value | Beyond it |
|---|---|---|
| Depth of parentheses and nested expressions | 60 | The query is refused |
| Subqueries in one query | 16 | The query is refused |
| Subqueries inside subqueries | 3 levels | The query is refused |
| Rows in the result of a subquery | 100,000 | The query fails |
| Values in a list made by `in` with a table | 10,000 | The query fails |
| Values in an `in` list that the engine tests | 256 | The gateway reads rows |
| Different values of a field that are tested for one wildcard, network or word term | 1,000 | The gateway reads rows. See [Performance](performance.md#terms-answered-through-the-values-of-a-field) |
| Values kept by `values()` for one group | 100 | The rest are left out: the gateway keeps the smallest, the engine the most frequent. See [Performance](performance.md#lists-from-values) |
| Length of a value that the engine can search or group | 254 bytes | The gateway checks those events |
| `by` fields that the engine can group by | 2, and 1 for `timechart` | The gateway reads rows |
| Groups the engine returns | 10,000 for one `by` field, 1,000 for each of two | The gateway reads the events and computes every group when they fit in the scan limit. Otherwise `stats` and `timechart` return the groups with the most events, `meta.partial` is `true` and a note says that groups are missing. See [Performance](performance.md#more-groups-than-the-engine-returns) |

### One request

| Limit | Value | Beyond it |
|---|---|---|
| Length of the query text | 100,000 characters | `invalid_request` |
| Length of a saved query | 20,000 characters | `invalid_request` |
| Events returned | 100 by default, 10,000 at most | The newest are returned, with a note |
| Table rows returned | 10,000 | The table is cut, `meta.truncated` and `meta.more` are `true`, and a note says so |
| Events read by the gateway | 200,000 by default, 5,000,000 at most | `meta.partial` and `meta.more` are `true`, `meta.exact` is `false`, and a note says how many events were read. In a subquery, the query fails |
| Rows in an export | 100,000 | The file ends there. The header `X-Trailgrep-More` says whether rows are missing |
| Rows kept by a job | 10,000 by default, 100,000 at most | The job keeps the first rows, and its `more` is `true` |
| Jobs queued or running for one owner | 10, or the server setting `query_jobs_max_per_owner` | `too_many_jobs` |
| Jobs queued or running for all callers | 100, or the server setting `query_jobs_max_active` | `job_queue_full` |
| Memory for the rows of all jobs | 512 MiB, or the server setting `query_jobs_max_result_bytes` | Finished results are dropped, first those of the caller that holds the most and of that caller the one read longest ago: `result_dropped` in the job. A job that still does not fit keeps the rows that do, and its `more` is `true` |
| Time a finished job is kept | 1 hour | `not_found` |
| Events one call of live tail returns | 50 by default, 500 at most | `more` is `true`, and the next call returns the next events. See [Live tail](live-tail.md#limits) |
| History entries for one person | 200 | The oldest are removed |
| Bars in a histogram | 60 by default, 500 at most | The number is brought down to 500 |
| Window of `GET /v1/query/context` | 5 minutes each way by default, 7 days at most | `invalid_request` |

[Saved queries, history, export and jobs](saved-and-jobs.md) says which of these an
administrator can change.
