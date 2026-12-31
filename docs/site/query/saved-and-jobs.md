---
title: Saved queries, history, export and jobs
description: Run a query over the API, check it without running it, save it, find it again in your history, export the result and run a long query as a background job.
order: 84
---

# Saved queries, history, export and jobs

Everything the search page does goes through the API, and you can use the same
endpoints yourself: run a query, save it for later, download the result as a file, or
start a long query in the background and collect the rows when it is done.

The shortest example runs a query over the last 24 hours:

```http
POST /v1/query

{"query": "_index=cloudtrail eventName=ConsoleLogin | stats count() as logins by sourceIPAddress", "start": "-24h"}
```

```http
HTTP/1.1 200 OK

{
  "columns": ["sourceIPAddress", "logins"],
  "rows": [["198.51.100.7", 1], ["203.0.113.50", 4], ["203.0.113.77", 1]],
  "events": null,
  "meta": {
    "exact": true,
    "pushdown": true,
    "approximate": false,
    "partial": false,
    "more": false,
    "matched": 6,
    "scanned": 0,
    "engine_queries": "...",
    "engine_ms": "...",
    "total_ms": "...",
    "notes": [],
    "indexes": ["cloudtrail"]
  }
}
```

> **Note** Every request on this page was sent by the tests to the server application in
> one process, over the example data, with the clock at midnight after the example day.
> So `-24h` is 20 December 2026. No request was sent over a network, and nothing was run
> against a Quickwit node. `"..."` in a response stands for a value that changes from
> run to run, such as an ID or a duration. Add your own `Authorization` header to each
> request.

## Run a query

`POST /v1/query` needs the permission `query:run`. The body is a JSON object:

| Field | Meaning | Default |
|---|---|---|
| `query` | The query text. At most 100,000 characters | Every event in the time range |
| `index` | The indexes to search: a name, a pattern such as `aws-*`, several separated by commas, or a list. `indexes` is read as `index` | Every index you may read |
| `start` | The start of the time range, included | No start: all the data you keep |
| `end` | The end of the time range, not included | No end |
| `limit` | The most events to return when the query returns events. A larger number is brought down to 10,000, and a note says so | 100, at most 10,000 |
| `max_scan` | The most events the gateway may read to answer the query | 200,000, at most 5,000,000 |

A time is RFC 3339 (`2026-12-20T09:00:00Z`), relative to now (`-15m`, `-24h`, `-7d`,
`-2w`, `-1y`), `now`, or a number of seconds since 1970. The units are `s`, `m`, `h`,
`d`, `w` (7 days) and `y` (365 days). `start` may also be `all`, which means no start.
See [Time ranges](time.md).

> **Warning** A request without `start` searches everything you keep. Send a range with
> every request, or write `"start": "all"` to show that you mean it.

`index` means what `_index=` at the front of the query means. Use one or the other: a
request with `index` whose query also names its indexes is refused. This request counts
the console sign-ins in one index, over everything you keep:

```http
POST /v1/query

{"query": "eventName=ConsoleLogin | count", "index": "cloudtrail", "start": "all"}
```

```http
HTTP/1.1 200 OK

{
  "columns": ["count"],
  "rows": [[6]],
  "events": null,
  "meta": {
    "exact": true,
    "pushdown": true,
    "approximate": false,
    "partial": false,
    "more": false,
    "matched": 6,
    "scanned": 0,
    "engine_queries": "...",
    "engine_ms": "...",
    "total_ms": "...",
    "notes": [],
    "indexes": ["cloudtrail"]
  }
}
```

A query that is empty or left out matches every event in the time range, like `*`.

A field that the endpoint does not take is refused and nothing is run. The answer lists
the fields it does take:

```http
POST /v1/query

{"query": "_index=cloudtrail | count", "time_range": "-24h"}
```

```http
HTTP/1.1 400 Bad Request

{
  "error": {
    "code": "invalid_request",
    "message": "`time_range` is not a field of this endpoint, so the request was not run. It takes: query, index, start, end, limit, max_scan.",
    "field": "time_range",
    "accepted": ["query", "index", "start", "end", "limit", "max_scan"]
  }
}
```

The same holds for the other endpoints on this page that take a query.

The response always has the same four keys:

| Key | Meaning |
|---|---|
| `columns`, `rows` | The table, when the query ends in a table. Otherwise both are `null` |
| `events` | The events, newest first, when the query returns events. Otherwise `null` |
| `meta` | How the query ran. See [Performance](performance.md) |

A query that returns events:

```http
POST /v1/query

{"query": "_index=cloudtrail eventName=StopLogging", "start": "-24h", "limit": 1}
```

```http
HTTP/1.1 200 OK

{
  "columns": null,
  "rows": null,
  "events": [
    {
      "_time": "2026-12-20T09:07:45Z",
      "_type": "aws:cloudtrail",
      "_id": "d0c500000000000a",
      "_index": "cloudtrail",
      "eventName": "StopLogging",
      "eventSource": "cloudtrail.amazonaws.com",
      "sourceIPAddress": "203.0.113.50",
      "userIdentity": {
        "type": "IAMUser",
        "userName": "bob",
        "accountId": "111122223333",
        "arn": "arn:aws:iam::111122223333:user/bob"
      },
      "requestParameters": {"name": "arn:aws:cloudtrail:us-east-1:111122223333:trail/main"},
      "...": "..."
    }
  ],
  "meta": {
    "exact": true,
    "pushdown": false,
    "approximate": false,
    "partial": false,
    "more": false,
    "matched": 1,
    "scanned": 1,
    "engine_queries": "...",
    "engine_ms": "...",
    "total_ms": "...",
    "notes": [],
    "indexes": ["cloudtrail"]
  }
}
```

`"...": "..."` stands for the fields of the event that are not printed here. Every
event carries `_index`, the name of the index it came from. `_time` is printed without a
fraction when the event falls on a whole second. See [Time ranges](time.md).

When more events match than `limit` allows, you get the newest ones, `meta.more` is
`true`, and a note in `meta.notes` says how many are shown. `meta.matched` is the number
of events that match when `meta.exact` is `true`. With `"limit": 0` you get no event and
the count alone.

A query with `head` can stop before anybody has counted. `msg=*ell* | head 5` reads
events until five of them match and stops there, because the index cannot answer that
filter alone and `head` needs no more. The answer is whole, so `meta.more` is `false`,
but five is not how many events match. `meta.matched` is then `null`, and
`meta.at_least` holds the number that had matched when the read stopped. `at_least` is
in no other answer. See [Read `meta`](performance.md#read-meta).

A table is returned whole, up to 10,000 rows. A longer table is cut at 10,000 rows,
`meta.truncated` and `meta.more` are `true`, and a note says so. Use a
[job](#run-a-long-query-as-a-job) or an [export](#export-a-result) for more. The server
setting `query_max_limit` sets both numbers: the most events and the most table rows
that one query returns.

A result that is cut always says so. When the scan limit stops a query, or a `stats`
table has more groups than the engine returns, `meta.partial` and `meta.more` are
`true` and a note names the limit. See
[Performance](performance.md#the-scan-limit).

## Check a query without running it

`POST /v1/query/validate` parses the query and reads no event. It returns the query as
the formatter writes it, the stages, the indexes it would search and the plan, which
says how `POST /v1/query` would run it:

```http
POST /v1/query/validate

{"query": "_index=cloudtrail   eventName=ConsoleLogin | stats count() by sourceIPAddress | sort -count", "start": "-24h"}
```

```http
HTTP/1.1 200 OK

{
  "ok": true,
  "valid": true,
  "error": null,
  "query": "_index=cloudtrail eventName=ConsoleLogin | stats count() by sourceIPAddress | sort -count",
  "stages": ["stats", "sort"],
  "indexes": ["cloudtrail"],
  "plan": {
    "returns": "table",
    "plan": "engine",
    "exact": true,
    "pushdown": true,
    "profile": "full",
    "engine_queries": "...",
    "notes": []
  }
}
```

| Key of `plan` | Meaning |
|---|---|
| `returns` | `table` when the query has a stage that makes a table, otherwise `events` |
| `plan` | `engine`: the search engine computes the first stage. `rows`: the gateway reads the matching events and runs the stages. `events`: the engine returns the events |
| `exact` | `true` when the engine answers the filter by itself |
| `pushdown` | `true` when `plan` is `engine` |
| `profile` | The weakest index profile among the indexes searched |
| `engine_queries` | The number of small requests that working out the plan cost |
| `notes` | Why the gateway would read rows, in the words that `meta.notes` uses |

The plan comes from the same code that runs the query, for your role and for the time
range of the request. It looks at what the fields hold in that range, so it knows, for
example, that an aggregated field holds text. All of this is explained in
[Performance](performance.md#see-the-plan-without-running-the-query).

The body takes `query`, `index`, `start` and `end`, and they are checked as
`POST /v1/query` checks them. An index that does not exist is refused with the code
`unknown_index`, and an index that you may not read with `forbidden`.

A query that does not parse is a 400 with the position of the mistake, counted in
characters from 0:

```http
POST /v1/query/validate

{"query": "_index=cloudtrail | stats count() bye sourceIPAddress"}
```

```http
HTTP/1.1 400 Bad Request

{
  "error": {
    "code": "invalid_query",
    "message": "expected `|` or the end of the query after the `stats` stage, found `bye`; separate the items of a list with commas (at character 34)",
    "position": 34
  },
  "ok": false,
  "valid": false
}
```

## Save a query

A saved query is a name, the query text and, if you like, a time range, a description
and tags. Reading saved queries needs `dashboards:read`. Creating, changing and deleting
them needs `dashboards:write`.

```http
POST /v1/saved-queries

{"name": "Console logins without MFA", "query": "_index=cloudtrail eventName=ConsoleLogin additionalEventData.MFAUsed=No | stats count() as logins by userIdentity.arn, sourceIPAddress", "start": "-24h", "description": "Console sign-ins that did not use MFA.", "tags": ["aws", "identity"], "visibility": "workspace"}
```

```http
HTTP/1.1 201 Created
Location: /v1/saved-queries/...

{
  "id": "...",
  "name": "Console logins without MFA",
  "description": "Console sign-ins that did not use MFA.",
  "query": "_index=cloudtrail eventName=ConsoleLogin additionalEventData.MFAUsed=No | stats count() as logins by userIdentity.arn, sourceIPAddress",
  "start": "-24h",
  "end": null,
  "owner": "dana",
  "owner_id": "...",
  "shared": true,
  "sharing": "workspace",
  "tags": ["aws", "identity"],
  "version": 1,
  "created_at": "2026-12-21T00:00:00.000000Z",
  "updated_at": "2026-12-21T00:00:00.000000Z",
  "visibility": "workspace",
  "shared_with_roles": [],
  "editors": [],
  "is_owner": true,
  "can_edit": true
}
```

| Field | Meaning |
|---|---|
| `name` | Required. At most 127 characters |
| `query` | Required. At most 20,000 characters. It must parse, or the request is refused with the position of the mistake |
| `start`, `end` | Kept as you wrote them. A relative range such as `-24h` stays relative, so the query always covers the last day when you run it |
| `visibility` | Who sees the query: `private` (only you), `workspace` (everyone who may read saved queries) or `roles` (the holders of the roles in `shared_with_roles`). The default is `private` |
| `shared_with_roles` | The names of the roles that see the query. Required, with at least one role, when `visibility` is `roles` |
| `editors` | The names of roles whose holders may change the query. They also see it |
| `description`, `tags` | Free text and a list of text |

The response adds `is_owner` and `can_edit`, which say what you may do with the query,
and the older keys `sharing` and `shared`. A request may still send `sharing`
(`private` or `workspace`) or `shared` (`true` or `false`) in place of `visibility`.
`sharing` reads `private` for a query that is shared with roles.

Saving does not run the query. To run a saved query, read it and send its `query`,
`start` and `end` to `POST /v1/query`.

### Find, change and delete

`GET /v1/saved-queries` lists your own queries and the shared ones:

```http
GET /v1/saved-queries?q=mfa&sort=name
```

```http
HTTP/1.1 200 OK

{
  "items": [
    {
      "id": "...",
      "name": "Console logins without MFA",
      "description": "Console sign-ins that did not use MFA.",
      "query": "_index=cloudtrail eventName=ConsoleLogin additionalEventData.MFAUsed=No | stats count() as logins by userIdentity.arn, sourceIPAddress",
      "start": "-24h",
      "end": null,
      "owner": "dana",
      "owner_id": "...",
      "shared": true,
      "sharing": "workspace",
      "tags": ["aws", "identity"],
      "version": 1,
      "created_at": "2026-12-21T00:00:00.000000Z",
      "updated_at": "2026-12-21T00:00:00.000000Z",
      "visibility": "workspace",
      "shared_with_roles": [],
      "editors": [],
      "is_owner": true,
      "can_edit": true
    }
  ],
  "total": 1,
  "next": null
}
```

| Parameter | Meaning |
|---|---|
| `q` | Keep the queries whose name, description, query text or tags contain this text |
| `mine=true` | Leave out other people's queries |
| `sort` | `name`, `created_at` or `updated_at`. Put `-` in front for descending |
| `limit`, `offset` | The page: 50 queries by default, at most 500. `next` in the response is the `offset` of the next page |

`GET /v1/saved-queries/{id}` returns one query. `PUT /v1/saved-queries/{id}` replaces
it: send every field again, not only the ones that change.

```http
PUT /v1/saved-queries/{id}

{"name": "Console logins without MFA", "query": "_index=cloudtrail eventName=ConsoleLogin additionalEventData.MFAUsed=No | stats count() as logins by userIdentity.arn", "start": "-7d", "visibility": "private"}
```

```http
HTTP/1.1 200 OK

{
  "id": "...",
  "name": "Console logins without MFA",
  "description": "",
  "query": "_index=cloudtrail eventName=ConsoleLogin additionalEventData.MFAUsed=No | stats count() as logins by userIdentity.arn",
  "start": "-7d",
  "end": null,
  "owner": "dana",
  "owner_id": "...",
  "shared": false,
  "sharing": "private",
  "tags": [],
  "version": 2,
  "created_at": "2026-12-21T00:00:00.000000Z",
  "updated_at": "2026-12-21T00:00:00.000000Z",
  "visibility": "private",
  "shared_with_roles": [],
  "editors": [],
  "is_owner": true,
  "can_edit": true
}
```

```http
DELETE /v1/saved-queries/{id}
```

```http
HTTP/1.1 200 OK

{
  "deleted": true,
  "id": "..."
}
```

### Who can see and change a saved query

| Who | Can do |
|---|---|
| The owner | Everything: change it, delete it, and change who sees it and who edits it |
| A holder of a role in `editors` | See it and change it. Not delete it, and not change who sees or edits it |
| Someone the query is shared with | See it. To change it, take ownership first |
| Someone who may change workspace settings | Change or delete a query whose `visibility` is `workspace`, without taking it over |
| Anyone else | Nothing. The query does not exist for them: the answer is 404 |

A private query does not exist for anyone but its owner, administrators included. A
change that you are not allowed to make is refused with 403 and the code `forbidden`. A
`PUT` that names no sharing field leaves the sharing as it is.

To change a query that you can see and do not own, take it over. You need
`dashboards:write`:

```text
POST /v1/saved-queries/{id}/take-ownership
```

The response is the query with you as `owner`. The audit log records the request as
`saved_query.take_ownership`. The previous owner keeps access only if the sharing still
covers them.

> **Note** The take-ownership request needs a second person, so it is not among the
> requests that the tests replay from this page. A separate test sends it.

## History

Trailgrep remembers the queries you ran, exported or started as jobs. History is your own.
Nobody else can read it, and it needs only `query:run`.

```http
GET /v1/query/history?limit=2
```

```http
HTTP/1.1 200 OK

{
  "items": [
    {
      "id": "...",
      "query": "_index=cloudtrail eventName=StopLogging",
      "start": "-24h",
      "end": null,
      "ran_at": "2026-12-21T00:00:00Z",
      "runs": 1,
      "matched": 1,
      "more": false,
      "at_least": null,
      "total_ms": "...",
      "source": "api",
      "how": "query"
    },
    {
      "id": "...",
      "query": "_index=cloudtrail eventName=ConsoleLogin | stats count()",
      "start": "all",
      "end": null,
      "ran_at": "2026-12-21T00:00:00Z",
      "runs": 1,
      "matched": 6,
      "more": false,
      "at_least": null,
      "total_ms": "...",
      "source": "api",
      "how": "query"
    }
  ],
  "total": 3,
  "next": "..."
}
```

| Key | Meaning |
|---|---|
| `query`, `start`, `end` | What you sent, with the range as you wrote it. A query sent with `index` is kept as the formatter writes it, with `_index=` in front: `eventName=ConsoleLogin \| count` becomes `_index=cloudtrail eventName=ConsoleLogin \| stats count()` |
| `ran_at` | When it last ran |
| `runs` | How often you ran it in a row. Running the same query over the same range again updates the newest entry and does not add one. Runs at the same moment, from two tabs or through two servers, are each counted |
| `matched` | How many events matched, and only that. `null` for exports and jobs, and for a run that stopped before it had counted them all |
| `more`, `at_least` | `more` is `true` when the run stopped before it had counted every matching event: at its `limit`, at the scan limit, or at a `head` that had its rows while events were left unchecked. There is then no total: `matched` is `null`, and `at_least` is how many matching events the run had found when it stopped. Otherwise `more` is `false` and `at_least` is `null`. `more` here is about the count. It is not `meta.more` of the answer, which is about the rows: a query that ends in `head N` and returned its N events under a `limit` of N or more is whole, and its answer says `meta.more: false`, `meta.matched: null` and the number it had found as `meta.at_least`, while its entry here says `more: true`. Both are `null` for exports and jobs, and on entries written before they were kept. In the app, the History list of Search says "at least 200 events" for such a run |
| `total_ms` | Milliseconds taken. `null` for exports and jobs |
| `source` | `api`, `app` (the web app) or `mcp` (an AI agent) |
| `how` | `query`, `export` or `job` |

The newest 200 entries are kept for each person. `limit` is 50 by default and at most
500, and `next` is the `cursor` for the next page.

> **Note** Before a count that stopped at a `head` was kept apart, an entry of such a
> query held the rows of the `head` as `matched`: 5 for `msg=*ell* | head 5`, whatever
> the filter matched. Those entries do not say whether their number was a total. So an
> entry written before, of a query whose `head` a read can stop at (a `head` that comes
> first, or behind `eval`, `fields`, `rename`, `rex`, `lookup` or a left `join`), is
> shown with its number as `at_least`, with `matched` `null` and `more` `true`. That is
> true of every one of them, and it gives up the totals some of them did hold. An entry
> whose number is below the rows of its `head` keeps it as `matched`: the `head` never
> had its rows, so the run read to the end and the number is the total. Run the query
> again and the entry is written anew.

## Export a result

`POST /v1/query/export` sends the result as a file. It takes the same body as
`POST /v1/query`, and these fields:

| Field | Meaning | Default |
|---|---|---|
| `format` | `csv` or `jsonl` (one JSON object on each line) | `csv` |
| `fields` | For a query that returns events: the fields to write | Every field found in the first page of events |
| `limit` | The most rows to write | 100,000 |
| `raw_cells` | `true` writes CSV cells as they are. See below | `false` |

A table keeps its columns:

```http
POST /v1/query/export

{"query": "_index=cloudtrail eventSource=iam.amazonaws.com | table _time, eventName, userIdentity.userName", "start": "-24h", "format": "csv"}
```

```http
HTTP/1.1 200 OK
Content-Disposition: attachment; filename="trailgrep-export-20261221T000000Z.csv"
X-Trailgrep-Row-Cap: 100000
X-Trailgrep-More: false

_time,eventName,userIdentity.userName
2026-12-20T09:06:12Z,AttachUserPolicy,bob
2026-12-20T09:05:30Z,CreateAccessKey,bob
```

Events as JSON lines, cut down to three fields:

```http
POST /v1/query/export

{"query": "_index=cloudtrail eventSource=iam.amazonaws.com", "start": "-24h", "format": "jsonl", "fields": ["_time", "eventName", "sourceIPAddress"]}
```

```http
HTTP/1.1 200 OK
Content-Disposition: attachment; filename="trailgrep-export-20261221T000000Z.jsonl"
X-Trailgrep-Row-Cap: 100000
X-Trailgrep-More: false

{"_time":"2026-12-20T09:06:12Z","eventName":"AttachUserPolicy","sourceIPAddress":"203.0.113.50"}
{"_time":"2026-12-20T09:05:30Z","eventName":"CreateAccessKey","sourceIPAddress":"203.0.113.50"}
```

The headers say whether the file is cut, before the first byte is sent:

| Header | Meaning |
|---|---|
| `X-Trailgrep-More` | `false` when the file holds every row that matches. `true` when rows are missing: the row cap, the most events one query returns, or the scan limit was reached. `unknown` when the server cannot tell before it has read every page |
| `X-Trailgrep-Note` | A sentence that says what was cut and what to do. Absent when `X-Trailgrep-More` is `false` |
| `X-Trailgrep-Row-Cap` | The most rows any export holds |
| `X-Trailgrep-Partial` | `true` when the rows of the file are made from part of the events that match, because the search stopped early: a table is then built from the events that were read, so a count in it is short. Absent otherwise. The SDK raises `incomplete_result` for such a file, and the app says after the download that the file is made from a part of the events that match |

What to know before you rely on an export:

- **The row cap.** An export stops at 100,000 rows, whatever the query matches. With
  `X-Trailgrep-More: unknown`, the file is complete exactly when it holds fewer rows than
  the cap. An administrator can change the cap.
- **Events are read in pages.** A query that is only a filter is read newest first, a
  page at a time, so it can export more events than one query may return. Events that
  share one second are all read, however many there are. Each page is one query, so
  `max_scan` is the scan limit of each page and not of the file. A query with stages,
  `let` or a subquery runs once and is bound by the limits of one query.
- **A download that breaks off is not the file.** The headers are sent before the first
  row and cannot be taken back. When a later page cannot be read in full and the
  headers did not say that the query stopped early, the server ends the transfer
  without finishing it. Your HTTP client then reports an error and does not take half a
  file for a whole one: `curl` exits with an error (status 18), and `trailgrep export`
  and the SDK keep nothing. The server's log says why. An error of the operating
  system while a later page is read (too many open files, a disk or network error)
  ends the transfer the same way, on HTTP/1.0 and on HTTP/1.1. Two things in the query
  do that:
    - A page stopped at the scan limit. Send a larger `max_scan`, narrow the time range
      or add a filter.
    - More matching events share one second than one query returns, and the server
      answers the query from several reads. It does when your roles restrict or mask
      the indexes it reads in different ways, when a role hides fields from you and the
      query has a free-text term or names an `ecs.` field, and while events of those
      indexes wait to be deleted. Add a filter so that fewer events of that second
      match. Naming one index (`_index=name`) is enough when only your roles differ
      between the indexes.
- **Spreadsheet formulas.** In CSV, text that a spreadsheet would run as a formula (it
  starts with `=`, `+`, `-` or `@` and is not a number) gets a `'` in front. The
  heading row is treated the same way as every other row: a field name is whatever the
  sender of an event wrote, so a heading can hold a formula as a value can. Set
  `raw_cells` to `true` when a program reads the file and not a spreadsheet; then
  headings and values are written as they are.
- **Several values in one cell.** In CSV, a field with several values is written as a
  JSON list.
- **Errors come first.** The first page is read before the download starts, so a query
  that does not parse or that you may not run gives a normal error response, not half a
  file.

## Run a long query as a job

A job runs a query in the background. You get an ID at once, ask for the status when
you like, and read the rows in pages when it is done.

```http
POST /v1/query/jobs

{"query": "_index=cloudtrail | stats count() as calls by eventName | sort -calls", "start": "-24h"}
```

```http
HTTP/1.1 202 Accepted
Location: /v1/query/jobs/...

{
  "job_id": "...",
  "status": "queued",
  "progress": 0.0,
  "query": "_index=cloudtrail | stats count() as calls by eventName | sort -calls",
  "start": "2026-12-20T00:00:00Z",
  "end": null,
  "max_rows": 10000,
  "total_rows": 0,
  "more": false,
  "error": null,
  "created_at": "2026-12-21T00:00:00Z",
  "started_at": null,
  "finished_at": null,
  "expires_at": null
}
```

The body is the same as for `POST /v1/query`. `limit` is the most rows the job keeps:
10,000 by default, at most 100,000.

`GET /v1/query/jobs/{job_id}` returns the job with one page of its rows. `result` has
the shape that `POST /v1/query` returns:

```http
GET /v1/query/jobs/{job_id}?limit=3
```

```http
HTTP/1.1 200 OK

{
  "job_id": "...",
  "status": "done",
  "progress": 1.0,
  "query": "_index=cloudtrail | stats count() as calls by eventName | sort -calls",
  "start": "2026-12-20T00:00:00Z",
  "end": null,
  "max_rows": 10000,
  "total_rows": 12,
  "more": false,
  "error": null,
  "created_at": "2026-12-21T00:00:00Z",
  "started_at": "2026-12-21T00:00:00Z",
  "finished_at": "2026-12-21T00:00:00Z",
  "expires_at": "2026-12-21T01:00:00Z",
  "offset": 0,
  "limit": 3,
  "result": {
    "columns": ["eventName", "calls"],
    "rows": [["ConsoleLogin", 6], ["GetObject", 2], ["GetSecretValue", 2]],
    "events": null,
    "meta": {
      "exact": true,
      "pushdown": true,
      "approximate": false,
      "partial": false,
      "more": false,
      "matched": 19,
      "scanned": 0,
      "engine_queries": "...",
      "engine_ms": "...",
      "total_ms": "...",
      "notes": [],
      "indexes": ["cloudtrail"]
    }
  }
}
```

| Key | Meaning |
|---|---|
| `status` | `queued`, `running`, `done`, `failed` or `cancelled` |
| `progress` | From 0 to 1 |
| `max_rows` | The most rows the job keeps |
| `total_rows` | The rows it holds now |
| `more` | `true` when the job is done and rows that match are not among those it kept. `result.meta.notes` says why. `false` while the job runs |
| `error` | `null`, or the error with its `code` and `message` when the status is `failed` |
| `expires_at` | When the job and its rows are removed: one hour after it ended |
| `offset`, `limit` | The page of rows in `result`. `limit` is 100 by default, at most 10,000 |

`result.meta.matched` and `result.meta.exact` mean what they mean for `POST /v1/query`:
when `exact` is `true`, `matched` is the number of events that match in the whole time
range. That is also so for a job that kept only its newest `max_rows` events, or the
events its memory had room for: it counts what it did not read, once, without reading
it. When that count is not exact, `exact` is `false` and `matched` is what was counted.
For a query whose `head` had its rows before every event was checked, `matched` is
`null` and `result.meta.at_least` is the number found by then, as for `POST /v1/query`.

Read the next page with `offset`:

```http
GET /v1/query/jobs/{job_id}?offset=3&limit=2
```

`GET /v1/query/jobs` lists your jobs. `DELETE /v1/query/jobs/{job_id}` cancels a job
that is queued or running. For a job that has ended, it removes the job and its rows:

```http
DELETE /v1/query/jobs/{job_id}
```

```http
HTTP/1.1 200 OK

{
  "cancelled": false,
  "job_id": "...",
  "status": "done",
  "removed": true
}
```

How a job runs depends on the query:

| Query | How it runs | Progress | Cancel |
|---|---|---|---|
| Only a filter | Over up to 16 slices of the time range, newest first | The share of the range read so far. You can read the rows found so far while it runs | The search of the slice in hand stops, and no further slice is read |
| With stages, `let` or a subquery | As one query | 0 until it returns, then 1 | The search stops and what it had found is discarded |

A cancel reaches the search that is running. A search checks between the pieces of work
it does (the built-in engine between the chunks it reads, and every engine between two
pages of events) whether it should go on, and a search of a cancelled job stops at its
next check. The same happens when the job is removed and when the server stops. The job
is then listed as `cancelled`, not as `failed`.

What to know before you rely on jobs:

- **A job is yours.** It belongs to the user or API key that created it. Anyone else
  gets 404, whatever their role.
- **Rows follow your access.** A job reads its rows with the access you have while it
  runs: the indexes your roles open, their filters and their hidden fields. The rows
  are shown only while your access is still the same. After any change of it (a role
  was edited, a role was taken from you or given to you) the job shows the status
  `failed` with the code `access_changed`, in the list too, and its rows are dropped.
  A job that is running ends in the same way. Run the query again: it reads what you
  may read now. A job that has not started is not ended. It runs with the access you
  have when it starts.
- **Ten at a time.** You may have ten jobs queued or running. The eleventh is refused
  with status 429 and the code `too_many_jobs`, also when many requests arrive at the
  same moment. A job that ended or that you cancelled no longer counts. The server
  setting `query_jobs_max_per_owner` changes the number.
- **The server takes a hundred jobs.** That many may be queued or running for all
  callers together. The next one is refused with status 429 and the code
  `job_queue_full`, whoever sends it. Try again when some have finished. The server
  setting `query_jobs_max_active` changes the number.
- **Rows are kept in memory.** They are gone when the server restarts. A job that lost
  its rows shows the status `failed` with the code `job_lost`. Run it again.
- **A job ends, also when something fails under it.** What a job is (queued, running,
  done) is saved in the server's database. When the server cannot read or write it,
  it tries again for two seconds. A job whose record still cannot be read shows the
  status `failed` with the code `internal_error`, and the jobs after it run. A job
  that ended while nothing could be saved is saved as it ended once the database
  answers again, at the latest 15 seconds later. Until then a job that failed already
  shows `failed`, and a job that is done shows `running` with all its rows to read.
  A job whose worker stopped for a reason nobody foresaw ends as `failed` with
  `internal_error` within 15 seconds, and the worker is replaced, so a queued job
  always gets its turn. Run a job that failed in this way again. The
  [metrics page](../operations/metrics.md) counts what went wrong. Three environment
  variables set the times. `TRAILGREP_QUERY_JOB_STORE_PATIENCE_SECONDS` is how long a
  read or a write of a job's state is tried again before the failure is the job's: 2
  seconds, from 0 (one try) to 60. `TRAILGREP_QUERY_JOB_BEAT_SECONDS` is how often the
  server looks after its jobs and writes on each that it is alive: every 15 seconds,
  from 1 to 3600. `TRAILGREP_QUERY_JOB_HOLDER_SILENT_SECONDS` bounds how long a job
  stays `queued`, `running` or `done` after the server process that holds it has gone
  silent, when several processes share one data directory: after 90 seconds without
  that sign of life, another process ends the job as `failed` with the code
  `job_lost`. It can be up to a week (604800 seconds) and is never less than three
  times `TRAILGREP_QUERY_JOB_BEAT_SECONDS`, so one late beat does not cost a job. Give
  the processes of one data directory the same values.
- **That memory has a limit.** The rows of all jobs together may take 512 MiB, or what
  the server setting `query_jobs_max_result_bytes` says. The server estimates it: six
  bytes for each byte of a row written as JSON. When the rows a job has just read do
  not fit, results of finished jobs are dropped until they do. The caller that holds
  the most gives way first, and of its results the one that was read longest ago. A
  job whose result was dropped shows the status `failed` with the code
  `result_dropped`. Run it again. Read the rows of a finished job soon, and remove a
  job when you have them.
- **A caller that holds little is not pushed out by one that holds a lot.** When your
  job is the one that reads and you already hold the most, with no finished result
  left to drop, the job keeps the rows that fit. It ends as `done` with `more` set to
  `true`, and a note in `result.meta.notes` names the setting. The rows of a job that
  still runs are never dropped.
- **Rows expire.** A job and its rows are removed one hour after it ends.
- **A job is bound by the same scan limit as any query.** A job does not read more
  events for a query with stages than `POST /v1/query` does. It only saves you from
  waiting on an open connection.

## Other endpoints

| Endpoint | What it does |
|---|---|
| `POST /v1/query/histogram` | Counts over time for the filter of a query, for the bar chart above the results. `buckets` is the number of bars to aim for: 60 by default, at most 500. Without `start`, the range is the last 24 hours. With `"start": "all"`, the chart begins at the first matching event. `span_seconds` sets the size of a bucket outright. `more` is `true` when the scan limit stopped the query and the counts are too low |
| `POST /v1/query/suggest` | Completions for the text before `cursor`: fields, values, stages, functions. 20 by default |
| `GET /v1/query/context` | The events around one event. `event_id` is the `_id` of the event, `before` and `after` are durations (5 minutes by default, at most 7 days), and `fields` keeps only events with the same values in up to eight fields. The events shown after the event are the ones that follow it, also when the window after it holds more events than one query may read: `truncated` is then `true`, and the far end of the window is what is left out. When so many events follow within the first second that they cannot be read in order, none is shown after the event and `after_problem` says so in a sentence; choose a field to narrow them. In the app, the drawer of an event prints that sentence above the events it lists around it |
| `GET /v1/indexes/{name}/fields` | The fields of an index with their type, how often they are present and their most common values, from a sample of the newest 1,000 events |

The histogram of one address over the example day, in buckets of six hours:

```http
POST /v1/query/histogram

{"query": "_index=cloudtrail sourceIPAddress=203.0.113.50", "start": "-24h", "buckets": 4}
```

```http
HTTP/1.1 200 OK

{
  "span_seconds": 21600,
  "span_text": "6h",
  "start": "2026-12-20T00:00:00Z",
  "end": "2026-12-21T00:00:00Z",
  "total": 10,
  "exact": true,
  "more": false,
  "buckets": [
    {"t": "2026-12-20T00:00:00Z", "count": 0},
    {"t": "2026-12-20T06:00:00Z", "count": 10},
    {"t": "2026-12-20T12:00:00Z", "count": 0},
    {"t": "2026-12-20T18:00:00Z", "count": 0}
  ],
  "meta": {
    "exact": true,
    "pushdown": true,
    "approximate": false,
    "partial": false,
    "more": false,
    "matched": 10,
    "scanned": 0,
    "engine_queries": "...",
    "engine_ms": "...",
    "total_ms": "...",
    "notes": [],
    "indexes": ["cloudtrail"]
  }
}
```

## Limits

| Limit | Value | Who can change it |
|---|---|---|
| Length of a query sent to the API | 100,000 characters | Nobody |
| Length of a saved query | 20,000 characters | Nobody |
| Events returned by one query | 100 by default, at most 10,000 | The server setting `query_max_limit` lowers or raises the ceiling |
| Table rows returned by one query | 10,000 | The same setting, `query_max_limit`. Use a job or an export for more |
| Events read by one query | 200,000 by default, at most 5,000,000 | The server settings `query_max_scan` and `query_max_scan_limit` |
| Rows in one export | 100,000 | The workspace setting `query`, key `export_max_rows` |
| Rows kept by one job | 10,000 by default, at most 100,000 | The workspace setting `query`, key `job_max_rows` |
| Time a finished job is kept | One hour | The workspace setting `query`, key `job_ttl_seconds` |
| Jobs queued or running for one owner | 10 | The server setting `query_jobs_max_per_owner` |
| Jobs queued or running for all callers | 100 | The server setting `query_jobs_max_active` |
| Memory for the rows of all jobs | 512 MiB, estimated | The server setting `query_jobs_max_result_bytes` |
| History entries for one person | 200 | The workspace setting `query`, key `history_per_user` |

The errors these endpoints return are listed in [Limits and errors](errors.md). To follow
events as they arrive, with `GET` or `POST /v1/query/tail`, see [Live tail](live-tail.md).
