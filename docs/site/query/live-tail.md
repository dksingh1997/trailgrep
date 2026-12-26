---
title: Live tail
description: Follow the events that match a filter as they arrive, from the command line or the API. How polling works, the order events appear in, what happens to a late event, and the limits.
order: 84.5
---

# Live tail

Live tail shows the events that match a filter as they arrive. You get the newest
matching events first, and then each new one once. Use it to watch a source while you
change something: a new log source, a deploy, a sign-in that you are about to try.

The shortest example follows console sign-ins from the command line. The first two
lines were there when the command started. The other two arrived while it ran:

```bash
trailgrep tail 'eventName=ConsoleLogin' --index cloudtrail --last 2 --fields _time,userIdentity.userName,sourceIPAddress
```

```text
2026-12-20T23:59:19Z  alice  198.51.100.7
2026-12-20T23:59:39Z  bob  203.0.113.50
2026-12-21T00:00:00Z  carol  198.51.100.9
2026-12-20T22:00:00Z  alice  198.51.100.7
```

Press Ctrl-C to stop. The options of the command are listed in
[Search from the terminal](../cli/search.md).

The same with the API is one request that you repeat. The first request has no cursor
and returns the newest events, oldest first:

```http
POST /v1/query/tail

{"query": "_index=cloudtrail eventName=ConsoleLogin", "limit": 2}
```

```http
HTTP/1.1 200 OK

{
  "items": [
    {
      "_time": "2026-12-20T23:59:19Z",
      "_ingest_time": "2026-12-20T23:59:20Z",
      "_id": "d0c5live00000001",
      "_type": "aws:cloudtrail",
      "eventName": "ConsoleLogin",
      "eventSource": "signin.amazonaws.com",
      "awsRegion": "us-east-1",
      "sourceIPAddress": "198.51.100.7",
      "userIdentity": {"type": "IAMUser", "userName": "alice"},
      "_index": "cloudtrail"
    },
    {
      "_time": "2026-12-20T23:59:39Z",
      "_ingest_time": "2026-12-20T23:59:40Z",
      "_id": "d0c5live00000002",
      "_type": "aws:cloudtrail",
      "eventName": "ConsoleLogin",
      "eventSource": "signin.amazonaws.com",
      "awsRegion": "us-east-1",
      "sourceIPAddress": "203.0.113.50",
      "userIdentity": {"type": "IAMUser", "userName": "bob"},
      "_index": "cloudtrail"
    }
  ],
  "next": "...",
  "more": false,
  "poll_after_ms": 2000,
  "lag_ms": 20000,
  "settle_ms": 40000,
  "skipped": 0,
  "reset": false,
  "meta": {
    "exact": true,
    "partial": false,
    "engine_queries": "...",
    "engine_ms": "...",
    "indexes": ["cloudtrail"],
    "notes": []
  }
}
```

Send the value of `next` back as `after` to get what arrived since:

```http
POST /v1/query/tail

{"query": "_index=cloudtrail eventName=ConsoleLogin", "limit": 2, "after": "{next}"}
```

```http
HTTP/1.1 200 OK

{
  "items": [
    {
      "_time": "2026-12-21T00:00:00Z",
      "_ingest_time": "2026-12-21T00:00:01Z",
      "sourceIPAddress": "198.51.100.9",
      "userIdentity": {"type": "IAMUser", "userName": "carol"},
      "...": "..."
    },
    {
      "_time": "2026-12-20T22:00:00Z",
      "_ingest_time": "2026-12-21T00:00:02Z",
      "sourceIPAddress": "198.51.100.7",
      "userIdentity": {"type": "IAMUser", "userName": "alice"},
      "...": "..."
    }
  ],
  "next": "...",
  "more": false,
  "poll_after_ms": 2000,
  "lag_ms": 3000,
  "settle_ms": 40000,
  "skipped": 0,
  "reset": false,
  "meta": "..."
}
```

When nothing new matches, `items` is empty and you ask again with the new cursor:

```http
POST /v1/query/tail

{"query": "_index=cloudtrail eventName=ConsoleLogin", "limit": 2, "after": "{next}"}
```

```http
HTTP/1.1 200 OK

{
  "items": [],
  "next": "...",
  "more": false,
  "poll_after_ms": 2000,
  "lag_ms": null,
  "settle_ms": 40000,
  "skipped": 0,
  "reset": false,
  "meta": "..."
}
```

> **Note** The examples on this page ran in the tests against a stand-in for the search
> engine and for the clock. Two sign-ins were ingested in the minute before the first
> request. Before the second request five seconds passed and two more arrived, one of
> them with a time of its own that was two hours old. Live tail was not run against a
> real Quickwit node for this page. So the delay you will see there, and what `start`
> saves on a large index, were not measured.

## It is polling, not a stream

The search engine makes events searchable in batches, some seconds after they are
ingested. So there is nothing to push, and the server holds no connection open. The
client asks again and again:

1. Send the filter without `after`. You get the newest matching events and a cursor in
   `next`.
2. Wait `poll_after_ms` milliseconds.
3. Send the same request with `after` set to the `next` of the answer before. You get
   the events that arrived since, oldest first, and a new cursor.
4. Go back to step 2.

`trailgrep tail` does exactly this. An event appears in the tail when a search would find
it, not sooner.

| Request | Meaning |
|---|---|
| `GET /v1/query/tail?query=...&index=...&after=...&limit=...&start=...` | One call, with the fields as URL parameters |
| `POST /v1/query/tail` | The same, with the fields in a JSON body |

| Field | Meaning | Default |
|---|---|---|
| `query` | The filter. Left out, it matches every event | every event |
| `index` | The index or indexes to follow, as for `POST /v1/query`. Not allowed when the filter names `_index` | every index you may read |
| `after` | The `next` of the answer before, unchanged. Left out, or `latest`, starts at the newest events | start at the newest |
| `limit` | The most events one call returns, from 1 to 500. A larger number is lowered to 500 | 50 |
| `start` | Leave out events whose own time is older than this. See [below](#bound-the-event-time-on-large-indexes) | no bound |

Live tail needs the permission `query:run`, like a search. You see the events that a
search would show you: the indexes of your role, its filter and its hidden fields apply.

## The filter takes no stages

Live tail takes a filter only: everything that may stand before the first `|` of a
query. A stage, a subquery and a `let` are refused, because an aggregation has no
meaning on events that keep arriving:

```http
POST /v1/query/tail

{"query": "_index=cloudtrail eventName=ConsoleLogin | stats count() by sourceIPAddress"}
```

```http
HTTP/1.1 400 Bad Request

{
  "error": {
    "code": "unsupported_query",
    "message": "Live tail shows events as they arrive, so it takes a filter only: no stages after a |, no subquery and no let. Remove everything from the first | on, or run the whole query as a search (POST /v1/query, the search page), which aggregates.",
    "field": "query"
  }
}
```

To count or group, run the whole query as a search.

## Events appear in the order they were ingested

The tail orders events by `_ingest_time`, the moment Trailgrep processed them, and not by
`_time`, the moment they happened. So an event that arrives late, or that carries an old
timestamp, is still shown, and it is shown once. In the example at the top, the last
event has a `_time` two hours before the others. A search sorted by time would put it
far down the list. The tail shows it when it arrives.

Events with the same ingest time are ordered by their `_id`.

## What the answer holds

| Key | Meaning |
|---|---|
| `items` | The events, oldest first by ingest time. Each one is whole, with `_index`, `_id` and `_ingest_time` |
| `next` | The cursor to send as `after` in the next call |
| `more` | `true` when more events are waiting than `limit` allowed. Ask again at once |
| `poll_after_ms` | How long to wait before the next call: 2,000 milliseconds, or 250 when `more` is `true` |
| `lag_ms` | The age of the newest event in `items`: now minus its ingest time, in milliseconds. `null` when `items` is empty |
| `settle_ms` | How far back the tail looks for late events, in milliseconds. See [below](#late-events) |
| `skipped` | The number of matching events that this call left out. `0` unless an event became searchable very late or the tail could not keep up |
| `reset` | `true` when the tail started again at the newest events. See [below](#when-the-tail-cannot-keep-up) |
| `meta` | `exact`, `partial`, `engine_queries`, `engine_ms`, `indexes` and `notes`, as for a search. `notes` says in words what was left out |

## Late events

An event is shown by the first call after it became searchable. Nothing waits.

But indexes and sources make their events searchable at different moments. An event
that was ingested at 12:00:03 can become searchable after one that was ingested at
12:00:05. A tail that only looked forward from the newest event it had shown would miss
the first one.

So the cursor does not stand at the newest event. It stands `settle_ms` behind the
clock and remembers which events after that point it has returned. Each call reads
that stretch again and leaves out what it has shown. `settle_ms` is three times the
commit timeout of the slowest index you follow plus ten seconds, and at least 30
seconds. With the default commit timeout of ten seconds it is 40,000.

What follows from that depends on how late an event becomes searchable, counted from
its ingest time:

| The event becomes searchable | What the tail does |
|---|---|
| Within `settle_ms` | It returns the event exactly once, also when newer events were returned before it |
| Later than `settle_ms`, by up to 60 seconds | It does not show the event. It counts it: `skipped` is the number of such events, `meta.partial` is `true`, `meta.exact` is `false`, and a note says so |
| Later than that | Nothing. The tail does not notice the event |

A search finds the event in every case. The note for the second case reads:

```text
1 events became searchable more than 40 seconds after they were ingested. The tail had moved on, so they are left out; a search finds them.
```

`lag_ms` tells you how fresh the newest event is. A `lag_ms` that stays far above the
commit timeout means that ingest or the search engine is behind.

> **Warning** Do not use live tail as proof that an event did not arrive. An event that
> is held up for longer than `settle_ms` is missing from the tail and present in a
> search. Check `skipped` and `meta.partial`, and run a search over the time range to be
> sure.

## When the tail cannot keep up

A filter that matches many events a second gives the tail more than it can show. It
never fails for that reason. It says what it did in `more`, `skipped`, `reset` and
`meta.notes`:

| What happened | What you get |
|---|---|
| More events arrived than `limit` | `more` is `true` and `poll_after_ms` is 250. The next call returns the next events. Nothing is lost |
| More than 500 events arrived within `settle_ms` | The cursor remembers 500 events at most, so it moves forward early, and a note says so. An event that becomes searchable late is then left out and counted in `skipped` |
| More than 2,000 events match within `settle_ms` and the 60 seconds before it | The tail cannot check whether an event became searchable late. `meta.exact` is `false`, and a note says so |
| More than 2,000 matching events were ingested in one second | The call returns `limit` of them. `skipped` is the number left out, `meta.partial` is `true` and `meta.exact` is `false` |
| More than 2,000 matching events were ingested shortly before the first call | The first events shown are a sample of the newest, and a note says so. The tail goes on from that moment |
| You send a cursor more than 300 seconds after you got it | `reset` is `true`. The tail starts again at the newest events, and the events in between are not shown |

The notes read like this one, which comes with `reset`:

```text
The tail was more than 300 seconds behind, so it starts again at the newest events. The events in between are not shown here; a search finds them.
```

A narrower filter is the cure in every case. Live tail is for watching a trickle of
events, not for reading a busy index. For that, run a search or an
[export](saved-and-jobs.md).

## Bound the event time on large indexes

The search engine skips stored data by event time only, not by ingest time. So each call
of a tail consults all the data of the indexes it follows, however old. The larger the
index, the more each call costs.

Send `start` to leave out events whose own time is older: a relative time such as
`-1h`, or an RFC 3339 time. The engine can then skip the older data:

```http
POST /v1/query/tail

{"query": "_index=cloudtrail eventName=ConsoleLogin", "limit": 2, "start": "-1h"}
```

```http
HTTP/1.1 200 OK

{
  "items": [
    {
      "_time": "2026-12-20T23:59:39Z",
      "_ingest_time": "2026-12-20T23:59:40Z",
      "sourceIPAddress": "203.0.113.50",
      "userIdentity": {"type": "IAMUser", "userName": "bob"},
      "...": "..."
    },
    {
      "_time": "2026-12-21T00:00:00Z",
      "_ingest_time": "2026-12-21T00:00:01Z",
      "sourceIPAddress": "198.51.100.9",
      "userIdentity": {"type": "IAMUser", "userName": "carol"},
      "...": "..."
    }
  ],
  "...": "..."
}
```

The price is that an event with an older timestamp is not shown. Above, the sign-in
with a `_time` two hours old is missing. Choose a `start` that is further back than the
latest event you expect.

A cursor belongs to its query, its indexes and its `start` as you wrote it. Send the
same three with every call. A cursor that is sent with another query or another `start`
is refused with the code `invalid_cursor`.

## The audit log and the history

A tail makes a call every two seconds, so calls are not recorded one by one:

- The audit log gets one `query.tail` event when a tail starts, and then at most one a
  minute for each person and query, with the number of calls and events since.
- The query history does not list the calls of a tail.

## Errors

| Code | Status | When |
|---|---|---|
| `unsupported_query` | 400 | The query has a stage, a subquery or a `let` |
| `invalid_cursor` | 400 | `after` is not a cursor that this endpoint returned for this query, these indexes and this `start` |
| `invalid_request` | 400 | A field that the endpoint does not take, or a `limit` below 1 |
| `unknown_index` | 400 | The index does not exist |
| `forbidden` | 403 | Your role lacks `query:run`, or may not read the index |
| `masked_field` | 403 | Your role hides a field that the filter names, or hides `_ingest_time`, which the tail needs for its order |
| `rate_limited` | 429 | You made more than 30 calls at once, or more than five a second after that. The `Retry-After` header says how long to wait |

See [Limits and errors](errors.md) for the shape of an error.

## Limits

| Limit | Value |
|---|---|
| Events one call returns | 50 by default, 500 at most |
| Wait between two calls | 2 seconds, or 250 milliseconds when more events are waiting |
| How late an event may become searchable and still be shown | `settle_ms`: three commit timeouts of the index plus 10 seconds, at least 30 seconds |
| How late an event may become searchable and still be counted in `skipped` | `settle_ms` plus 60 seconds |
| Events a cursor remembers | 500 |
| Matching events read for one second of ingest time | 2,000 |
| Time between two calls | 300 seconds at most. After that the tail starts again at the newest events |
| Calls for one person | 30 at once, then five a second |
| Pipeline stages, subqueries, `let` | None. Live tail takes a filter only |
| Order | By ingest time. You cannot sort a tail |

## See also

- [Search basics](search.md), for the filter language.
- [Time ranges](time.md), for `_time`, `_ingest_time` and the forms of `start`.
- [Saved queries, history, export and jobs](saved-and-jobs.md), for the other query
  endpoints.
