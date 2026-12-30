---
title: Rate limits
description: Know the request rate the Trailgrep API allows each caller, what a limited call returns, how to read the rate headers, and which other limits a client meets.
order: 40
---

# Rate limits

Trailgrep counts every request against a limit for each minute. There are three classes of
caller: a request with an API key or a session, a request without a credential, and a
push sender. A caller over its limit gets status 429 with the code `rate_limited` and
the number of seconds to wait. This page is for the author of a client. The operator's
side, which is the setting and how to choose rates, is in
[Request limits](../operations/request-limits.md).

## The shortest example

With the limit for API keys set to 3 requests a minute, the fourth `GET /v1/roles` in a
row from one key was answered with status 429 and these headers:

```text
Retry-After: 20
X-RateLimit-Limit: 3
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 60
```

```json
{
  "error": {
    "code": "rate_limited",
    "message": "Too many requests: the limit is 3 per minute. Wait 20 seconds and try again.",
    "retry_after": 20,
    "limit": 3,
    "bucket": "api"
  }
}
```

This is the answer of the server code, run in one process without a network socket.
The limit of 3 was set for the example; the default is 1,200.

## The three classes

| Class (`bucket`) | Which requests | Counted for each | Default each minute |
|---|---|---|---|
| `api` | Requests with a valid API key or session | API key, or browser session | 1,200 |
| `anonymous` | Requests without a valid credential: the sign-in page, a wrong key | Source address | 120 |
| `ingest` | Requests to the push receivers under `/v1/collect/` and `/services/collector` | Source address | 6,000 |

- The allowance is one minute's worth. You may send that many requests at once; after
  that you are held to the rate. With 1,200 a minute, one more request is allowed every
  50 milliseconds.
- Two API keys have two allowances, also when they belong to one user.
- `GET /healthz` and `GET /readyz` are never counted.
- The operator can change each rate or turn a class off with the setting `rate_limit`.
  Read the headers; do not build the defaults into a client.

## The headers

Every answer to a counted request carries the first three headers. A 429 carries the
fourth.

| Header | Meaning |
|---|---|
| `X-RateLimit-Limit` | The limit of your class, in requests each minute |
| `X-RateLimit-Remaining` | Requests you may still send now |
| `X-RateLimit-Reset` | Seconds until your allowance is full again |
| `Retry-After` | On a 429: seconds to wait before one more request is allowed |

When a class is turned off, its answers carry none of these headers.

A 429 always means "later", never "never". Wait for the time in `Retry-After`. The same
number is in the body as `error.retry_after`.

## Other limits a client meets

| Limit | Value | When it is reached |
|---|---|---|
| Failed password sign-ins in a row, for each account | 5, then locked for 900 seconds. Both can be changed in the auth settings | 429 `account_locked` with `Retry-After` |
| Query jobs queued or running, for each caller | `query_jobs_max_per_owner`, 10 | 429 `too_many_jobs`. Wait for one to finish or cancel one |
| Query jobs queued or running, for all callers | `query_jobs_max_active`, 100 | 429 `job_queue_full`. Send the job again later |
| Memory for the rows that query jobs keep | `query_jobs_max_result_bytes`, 512 MiB | Finished results are dropped: first those of the caller that holds the most, and of that caller the one read longest ago. Such a job shows `failed` with `result_dropped` |
| Runs of one response playbook in an hour | The playbook's own `max_runs_per_hour` | 429 `rate_limited` |
| Request body | `max_body_bytes`, 32 MiB by default. Some routes have their own limit | 413 `body_too_large` |
| Idle time while a request is read or an answer is written | `request_timeout`, 30 seconds by default | The connection is closed |
| Events a query may read | `query_max_scan`, 200,000 when the query does not say; never more than `query_max_scan_limit`, 5,000,000 | The query returns what it found, marked `partial` |
| Events a query may return | `query_max_limit`, 10,000 | A higher `limit` is lowered |
| Items in a page | 500 on most lists | A higher `limit` is lowered. See [Paging](paging.md) |
| Panel queries of one dashboard run at the same time | 4 | The others wait |

The sign-in lockout is separate from the rate limit: it counts failed passwords for
one account, whatever address they come from. API keys are not subject to lockout. See
[Authentication](../admin/authentication.md).

The settings are described in [Server configuration](../operations/configuration.md),
and the query limits in [Limits and status](../overview/limits.md).

## What is not limited

- **Work, as opposed to requests.** The limit counts requests. One heavy query counts
  the same as one small read. `max_scan` bounds what a single query may read.
- **Concurrent queries through `POST /v1/query`.** Each waits for the engine.
- **Push volume in events or bytes.** The `ingest` class counts requests from an
  address, not what is in them. The answer 503 from a push endpoint means the
  connection is paused or its storage cannot be written, not that a limit was reached.
  See [HTTP push](../ingestion/http-push.md).

Trailgrep is a single process. One caller that sends heavy queries without pause slows
everyone, and ingestion and rule evaluation with them.

## Writing a client

- Read `X-RateLimit-Remaining` and slow down before it reaches 0.
- On 429, wait for `Retry-After` seconds. On 502 and 503, wait and double the wait on
  each attempt.
- Give each automation its own API key. Each key has its own allowance, and the audit
  log then says which job made which call.
- Run queries one after another, or a few at a time, not all at once.
- For a large result, start a query job or an export instead of many small queries.
- Poll no faster than the data changes. The health checks run once a minute and
  dashboards cache for 30 seconds.

## What the operator sees

A refusal is written to the audit log with the action `rate_limit.exceeded`, once for
each caller in a minute and not once for each refused request. The server also counts
refusals in the metric `trailgrep_http_requests_rate_limited_total`, by class. See
[Request limits](../operations/request-limits.md) and
[Metrics](../operations/metrics.md).

## Limits Trailgrep meets on the other side

Trailgrep is itself a client of rate-limited APIs.

- **API pull collectors** honor the vendor's limits: they wait as the vendor's
  `Retry-After` or rate-limit headers say and continue from their cursor. See
  [API pull collectors](../ingestion/api-pull.md).
- **Alert destinations** have their own rate limiting and grouping, so that a noisy
  rule does not flood a channel. See [Alert destinations](../detections/sinks.md) and
  [Deduplication and alert grouping](../detections/deduplication.md).

## Limits

- The counts are kept in the memory of the server process. They start again when the
  server restarts, and two servers behind one load balancer each count on their own.
- A request without a credential is counted by its source address. Behind a proxy the
  operator must turn on `trust_proxy`, or every such caller shares the proxy's address
  and one allowance.
- There is no per-role or per-user budget. A role limits what a caller may read, not
  how much work the caller may cause. A user with two keys, or two browser sessions,
  has two allowances.
- The limits in the table of other limits are fixed in the code except where a setting
  is named.
- The example was run in one process with a test clock. The limiter is covered by unit
  tests; it was not measured under load.
