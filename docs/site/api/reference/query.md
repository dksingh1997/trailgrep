---
title: "Query"
description: "Run, validate, export and schedule queries over the API."
order: 10
---

# Query

This page lists the 13 endpoints that `trailgrep/api/routes/query.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Query and analysis](../../query/index.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `POST` | `/v1/query` | `query:run` | Run a query. |
| `POST` | `/v1/query/validate` | `query:run` | Check a query without running it. |
| `POST` | `/v1/query/suggest` | `query:run` | Autocomplete at `cursor`. |
| `POST` | `/v1/query/histogram` | `query:run` | Counts over time for the query's filter. |
| `POST` | `/v1/query/export` | `query:run` | Stream the result as a file. |
| `GET` | `/v1/query/context` | `query:run` | The events around one event. |
| `GET` | `/v1/query/tail` | `query:run` | Live tail: the events that match a filter as they are ingested. |
| `POST` | `/v1/query/tail` | `query:run` | Live tail: the events that match a filter as they are ingested. |
| `POST` | `/v1/query/jobs` | `query:run` | Start a query in the background and return the job. |
| `GET` | `/v1/query/jobs` | `query:run` | List the caller's query jobs, newest first. |
| `GET` | `/v1/query/jobs/{id}` | `query:run` | Read a query job: its state, its progress and, when it is done, a page of its rows. |
| `DELETE` | `/v1/query/jobs/{id}` | `query:run` | Stops a queued or running job: `cancelled` is true and it stays listed as cancelled until it expires. |
| `GET` | `/v1/query/history` | `query:run` | The caller's own recent queries, newest first. |

## POST /v1/query

Run a query. `meta.more` is true when events that match are not in the answer; then a note says how many are shown. A table longer than the most one query may return is cut the same way, with `meta.truncated`.

- Permission: `query:run`.
- Audit action: `POST /v1/query` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | body | JSON | Read by the handler |
| `max_scan` | body | JSON | Read by the handler |
| `start` | body | JSON | Read by the handler |
| `end` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/query" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/query/validate

Check a query without running it. A query that does not parse, or that names an index that does not exist, is a 400 `invalid_query` like `POST /v1/query`, with `ok` and `valid` false beside the error. Otherwise: the query as the formatter writes it, its stages, the indexes it would search and the plan: whether the engine aggregates the first stage (`plan` is `engine`, `pushdown` true) or the server reads the matching events (`rows`), and whether the engine answers the filter exactly. The plan is the one `POST /v1/query` would follow for this caller; working it out asks the engine a few small questions and reads no event. `index`, `start` and `end` are checked as `POST /v1/query` checks them (an index or a field outside the caller's data scope is a 403 here too), so a request that passes here is one that `POST /v1/query` accepts.

- Permission: `query:run`.
- Audit action: `POST /v1/query/validate` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `start` | body | JSON | Read by the handler |
| `end` | body | JSON | Read by the handler |
| `query` | body | JSON | Read by the handler |
| `index` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/query/validate" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/query/suggest

Autocomplete at `cursor`. With `index`, fields and values come from those indexes, as if the text began with `_index=...`.

- Permission: `query:run`.
- Audit action: `POST /v1/query/suggest` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `cursor` | body | JSON | Read by the handler |
| `start` | body | JSON | Read by the handler |
| `end` | body | JSON | Read by the handler |
| `limit` | body | JSON | Read by the handler |
| `query` | body | JSON | Read by the handler |
| `index` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/query/suggest" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/query/histogram

Counts over time for the query's filter. `buckets` is how many bars to aim for (60); `span_seconds` sets the bucket size outright. Without `start` the range is the last 24 hours, and without `end` it runs to now. With `start` of `all` the chart begins at the first matching event. `more` is true when the counts are short.

- Permission: `query:run`.
- Audit action: `POST /v1/query/histogram` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `buckets` | body | JSON | Read by the handler |
| `max_scan` | body | JSON | Read by the handler |
| `span_seconds` | body | JSON | Read by the handler |
| `start` | body | JSON | Read by the handler |
| `end` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/query/histogram" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/query/export

Stream the result as a file. The headers say whether it is cut, before the first byte: `X-Trailgrep-More` is `true`, `false` or `unknown` (see `trailgrep.queryapi.export`), `X-Trailgrep-Note` says what to do when it is not `false`, and `X-Trailgrep-Row-Cap` is the most rows any export holds. `X-Trailgrep-Partial` is `true` when the rows of the file are made from part of the events that match, because the search stopped early: a table is then built from the events that were read, so a count in it is short. It is absent from a file that holds the whole answer or its first rows. A download that breaks off is not that file: when a later page cannot be read in full and the headers did not say so, the server ends the transfer without finishing it, and the HTTP client reports an error. `max_scan` is the scan limit of each page of a query that is only a filter.

- Permission: `query:run`.
- Audit action: `query.export`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `fields` | body | JSON | Read by the handler |
| `columns` | body | JSON | Read by the handler |
| `format` | body | JSON | Read by the handler |
| `limit` | body | JSON | Read by the handler |
| `raw_cells` | body | JSON | Read by the handler |
| `max_scan` | body | JSON | Read by the handler |
| `start` | body | JSON | Read by the handler |
| `end` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/query/export" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/query/context

The events around one event. `index` narrows the search to one index; without it every index the caller may read is searched for the event and its neighbours.

- Permission: `query:run`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `index` | query | text | Optional |
| `event_id` | query | text | Optional |
| `before` | query | text | Optional |
| `after` | query | text | Optional |
| `fields` | query | list | Optional |
| `limit` | query | integer | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/query/context" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/query/tail

Live tail: the events that match a filter as they are ingested. Without `after` the answer holds the newest `limit` events (50; at most 500), oldest first, and a cursor in `next`. Send that cursor as `after` every `poll_after_ms` for the events ingested since, each exactly once and in ingest order. `more` is true when further ones wait; `after=latest` starts again at the newest. The query is a filter: no stages after a `|`. `start` limits the tail to events whose own time is not older.

- Permission: `query:run`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/query/tail" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/query/tail

Live tail: the events that match a filter as they are ingested. Without `after` the answer holds the newest `limit` events (50; at most 500), oldest first, and a cursor in `next`. Send that cursor as `after` every `poll_after_ms` for the events ingested since, each exactly once and in ingest order. `more` is true when further ones wait; `after=latest` starts again at the newest. The query is a filter: no stages after a `|`. `start` limits the tail to events whose own time is not older.

- Permission: `query:run`.
- Audit action: `POST /v1/query/tail` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Optional |
| `limit` | body | JSON | Read by the handler |
| `after` | body | JSON | Read by the handler |
| `start` | body | JSON | Read by the handler |
| `query` | body | JSON | Read by the handler |
| `index` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/query/tail" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/query/jobs

Start a query in the background and return the job.

- Permission: `query:run`.
- Audit action: `query_job.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | body | JSON | Read by the handler |
| `max_scan` | body | JSON | Read by the handler |
| `start` | body | JSON | Read by the handler |
| `end` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/query/jobs" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/query/jobs

List the caller's query jobs, newest first.

- Permission: `query:run`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/query/jobs" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/query/jobs/{id}

Read a query job: its state, its progress and, when it is done, a page of its rows.

- Permission: `query:run`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `job_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `offset` | query | integer | Default `0` |
| `limit` | query | integer | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/query/jobs/job_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## DELETE /v1/query/jobs/{id}

Stops a queued or running job: `cancelled` is true and it stays listed as cancelled until it expires. A job that had already ended is removed with its rows: `cancelled` is false and `removed` true.

- Permission: `query:run`.
- Audit action: `query_job.cancel`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `job_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/query/jobs/job_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/query/history

The caller's own recent queries, newest first. It needs only `query:run`: history belongs to whoever ran the queries.

- Permission: `query:run`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/query/history" \
  -H "Authorization: Bearer $API_KEY"
```
