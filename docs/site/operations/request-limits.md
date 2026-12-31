---
title: Request limits
description: Set the rate limits of the server, know the size limit of each request, repeat a create safely with an idempotency key, and trace a request in the audit log.
order: 14
---

# Request limits

The server protects itself from a client that sends too much: too many requests, a
body that is too large, or the same create twice after a timeout. It also gives every
request an id that appears in the audit log. This page is the operator's view: what
the limits are, how to change them, and what a caller sees. The caller's view is in
the [API section](../api/index.md).

## The shortest example

Change the rates with one setting, then restart the server:

```bash
export TRAILGREP_RATE_LIMIT="api=3000,anonymous=60,ingest=20000"
```

A caller that goes over its limit gets status 429. A real answer from the server code,
for a server with `anonymous=3` and a fourth request from one address within a minute:

```text
HTTP/1.1 429 Too Many Requests
Retry-After: 20
X-RateLimit-Limit: 3
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 60
X-Request-Id: req_da2db700505d9df3
```

```json
{
  "error": {
    "code": "rate_limited",
    "message": "Too many requests: the limit is 3 per minute. Wait 20 seconds and try again.",
    "retry_after": 20,
    "limit": 3,
    "bucket": "anonymous"
  }
}
```

The status line is added here for reading; the headers and the body are what the
handler returned in a test, without a socket.

## Rate limits

Every request is counted in one of three buckets:

| Bucket | Counts | Counted for each | Default each minute |
|---|---|---|---|
| `api` | Requests with a valid API key or session | API key, or browser session | 1,200 |
| `anonymous` | Requests without a credential: the sign-in page, a wrong key, a scrape with the metrics token | Source address | 120 |
| `ingest` | Requests to the push receivers under `/v1/collect/` and `/services/collector` | Source address | 6,000 |

`GET /healthz` and `GET /readyz` are never counted, so a load balancer's probe cannot use up a limit.

A bucket holds one minute's worth of requests. A caller may send that many at once and
is then held to the rate: with 1,200 a minute, one more request is allowed every 50
milliseconds.

The setting `rate_limit` (`TRAILGREP_RATE_LIMIT`) takes `name=requests each minute`,
separated by commas. A bucket that is not named keeps its default, `0` turns one bucket
off and `off` turns all three off. A value the server cannot read stops the start:

```text
rate_limit (TRAILGREP_RATE_LIMIT) is not usable ('web=10'): unknown bucket 'web'; the buckets are api, anonymous, ingest
```

Every answer to a counted request carries three headers, and a 429 carries a fourth:

| Header | Meaning |
|---|---|
| `X-RateLimit-Limit` | The limit of the caller's bucket, in requests each minute |
| `X-RateLimit-Remaining` | Requests the caller may still send now |
| `X-RateLimit-Reset` | Seconds until the bucket is full again |
| `Retry-After` | On a 429: seconds to wait before the next request is allowed |

A refusal is written to the audit log once for each caller in a minute, not once for
each refused request, so a client in a loop cannot fill the log. The event of the
example above:

```json
{
  "action": "rate_limit.exceeded",
  "outcome": "denied",
  "actor": {"id": "anonymous", "type": "anonymous", "ip": "203.0.113.9"},
  "detail": {
    "bucket": "anonymous",
    "caller": "ip:203.0.113.9",
    "limit": 3,
    "retry_after": 20,
    "reason": "more than 3 requests per minute",
    "method": "GET",
    "path": "/v1/rules",
    "request_id": "req_da2db700505d9df3",
    "source": "api"
  }
}
```

The time and the event id are left out. A rule over the audit index finds callers that
keep hitting a limit:

```query
_index=_audit action=rate_limit.exceeded | stats count() by detail.caller, detail.bucket
```

> **Note** This query was parsed and not run against audit data for this page.

The sign-in lockout is separate: five failed sign-ins lock an account for 15 minutes
by default. Unlike the rate limits, its counters are kept in the store, so a restart
does not clear an attacker's failed attempts. See
[Authentication](../admin/authentication.md).

### Choosing rates

- Behind a proxy, turn on `trust_proxy`. Without it every caller has the proxy's
  address, and all callers without a credential share one `anonymous` bucket.
- A push sender behind one address, such as a log forwarder for a whole site, may need
  more than 6,000 requests a minute. Raise `ingest`; do not turn it off.
- An automation that pages through large lists may need more than 1,200. Raise `api`,
  or give each job its own API key so that each has its own bucket. A person signed in
  on two browsers has two sessions and so two buckets.
- Lower `anonymous` on a server that faces the internet. A person signing in needs a
  handful of requests.

## Body size limits

| Requests | Largest body |
|---|---|
| Lookup table uploads: `POST /v1/lookup-tables`, `PUT /v1/lookup-tables/{name}`, `POST /v1/lookup-tables/{name}/rows` | 200 MB |
| Every other request | `max_body_bytes`, 32 MiB by default |

A route can declare its own limit in the code, and the limit of the matched route is
applied before the body is read. A body over the limit is answered with status 413
and the limit in words and in bytes:

```json
{
  "error": {
    "code": "body_too_large",
    "message": "The request body is larger than the 32 MB this endpoint accepts. Send less in one request.",
    "limit_bytes": 33554432
  }
}
```

Raising `max_body_bytes` raises the limit of every route that does not declare one. It
does not lower the 200 MB of the lookup uploads. A proxy in front must allow the
largest body you expect; see [TLS and reverse proxies](tls.md).

A body may be sent with `Content-Encoding: gzip`. The limit then counts the bytes after
decompression. A gzip body may hold several members one after the other, as some log
shippers send it; every member is decompressed and the limit counts them together. A
gzip body that ends before its data does was cut off on the way. It is answered with
status 400 before any handler runs, so nothing of it is stored:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "The gzip request body ends before its data does, so it was cut off on the way. Send the request again."
  }
}
```

Bytes after the last member that are not another gzip member, and a body that is not
gzip at all under that header, are answered with status 400 as well.

## Idempotency keys

A client that did not get an answer cannot know whether its create happened. With an
`Idempotency-Key` header it can send the same request again and get the first answer
back, and nothing is created twice.

```bash
curl -X POST http://127.0.0.1:8280/v1/api-keys \
  -H "Authorization: Bearer $API_KEY" \
  -H "Idempotency-Key: deploy-2026-12-24-01" \
  -H "Content-Type: application/json" \
  -d '{"name": "ci-rules-sync", "roles": ["admin"]}'
```

In a test, the first request answered 201 with a new key. The same request again
answered 201 with the same body, including the same key value, and this header:

```text
Idempotent-Replayed: true
```

The same `Idempotency-Key` with another body was refused with status 409:

```json
{
  "error": {
    "code": "idempotency_key_reused",
    "message": "This Idempotency-Key was already used for a different request (another path or body). Use a new key for a new request, and the same key only to repeat the same request."
  }
}
```

The rules:

| Rule | Detail |
|---|---|
| Which requests | `POST` requests with a valid credential that change something. A `POST` that only reads (a query, a validation, a preview) ignores the header, and so do other methods |
| What is the same request | The same method, path, query string and body, from the same API key or the same user |
| What is stored | The first answer with a 2xx status, for 24 hours. A failed request stores nothing, so the key can be used again |
| A request that is still running | A second one with its key gets 409 `idempotency_in_progress` and a `Retry-After` header |
| A repeat after the caller's data scope changed | It gets 409 `idempotency_access_changed`: the kept answer is not shown again and the request is not run again |
| The key | 1 to 255 printable characters without spaces. A random UUID is a good key. Anything else gets 400 `invalid_idempotency_key` |
| Permissions | Checked before a stored answer is returned. A stored answer is never a way around a role |

The store is in the server's memory: at most 10,000 answers and 64 MB in total, and an
answer larger than 1 MB is not kept. When it is full, the oldest answers go first.

## Request ids and the source of a request

Every answer carries `X-Request-Id`. A client may send its own id in that header (up
to 64 letters, digits, dots, dashes and underscores) and the server keeps it; otherwise
the server makes one. Every audit event written for the request carries the id and
where the request came from, under `detail`:

```json
{
  "action": "api_key.create",
  "outcome": "success",
  "actor": {"type": "user", "name": "root@example.com", "ip": "198.51.100.7", "via": "password"},
  "resource": {"kind": "api_keys", "name": "ci-rules-sync"},
  "detail": {
    "request_id": "req_042163b35cdd2c1b",
    "source": "app"
  }
}
```

This is part of the real event for the create shown above; ids and the `after` part
are left out.

| `source` | The request came from |
|---|---|
| `app` | The web app: a browser session |
| `api` | An API key, or a caller without a credential |
| `cli` | The `trailgrep` command |
| `mcp` | An AI agent through the MCP endpoint |
| `system` | The server itself: the scheduler, a rule, housekeeping. One id for each run of a job |

To find everything one request did, search the audit index for its id:

```query
_index=_audit detail.request_id=req_042163b35cdd2c1b
```

> **Note** This query was parsed and not run against audit data for this page.

## Limits

- Rate limits and idempotency keys are kept in memory, by each process. A restart
  clears both. A client that repeats a create after a restart of the server creates a
  second record.
- With more than one server process on a data directory, a caller is allowed each
  limit once per process, and a repeated create is recognised only by the process
  that answered the first one. `GET /v1/health` says so under `processes.note` when
  it sees a second process. See
  [Running more than one process](running-more-than-one.md).
- Limits are per caller. There is no limit on the whole server, per route or per
  role, and no limit on concurrent requests.
- The `anonymous` and `ingest` buckets count by address. Many senders behind one
  address share a bucket, and one sender with many addresses does not.
- At most 50,000 callers are remembered. Beyond that the one seen longest ago is
  forgotten and starts again with a full bucket.
- The size limit applies to the body as sent after decompression. There is no limit
  on the number of rows or events in a body of allowed size beyond what each endpoint
  checks itself.
- The `cli` source is what a caller says about itself. The `trailgrep` command sends the
  header `X-Trailgrep-Client: cli` with an API key, and any other client can send the
  same header. Read the source as a label for sorting requests, not as proof of
  where one came from.
- The examples on this page come from handlers called in tests. No request was sent
  over a network.
