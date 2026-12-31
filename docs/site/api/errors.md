---
title: API errors
description: Read an error from the Trailgrep API, tell from its status and code what went wrong, and know which errors are worth retrying.
order: 20
---

# API errors

Every failed call answers with the same JSON shape: a stable code for programs and a
message for people. This page lists the status codes and the common error codes, with
what each means and what to do. Every example on this page is a real answer of the
server code.

## The shortest example

A query with a mistake in it:

```bash
curl -X POST http://127.0.0.1:8280/v1/query \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query": "_type=okta:system | stats count( by x"}'
```

Status 400:

```json
{
  "error": {
    "code": "invalid_query",
    "message": "expected `)` to close `count(`, found `x` (at character 36)",
    "position": 36
  }
}
```

## The error body

| Key | Meaning |
|---|---|
| `error.code` | A short name that does not change with the wording. Branch on this |
| `error.message` | One or two sentences for a person. Many say what to do next. Do not parse it |
| `error.field` | The key or parameter that is wrong, for validation errors. Nested keys are written as a path: `panels.0.chart` |
| Other keys | Extra facts that depend on the code: `needs`, `position`, `expected` and `actual`, `retry_after`, the id of the record in the way |

The response also carries the header `X-Request-Id`. The server log has the same id
next to the request. An error with status 500 never shows a traceback to the caller;
the detail is in the server log under that id.

## Status codes

| Status | Meaning | Retry? |
|---|---|---|
| 400 | The request is wrong: the body does not parse, a value is invalid, a query has a mistake | No. Fix the request |
| 401 | No credentials, or credentials that are not valid | No. See [API authentication](authentication.md) |
| 403 | The caller is known and may not do this | No. The answer names the permission |
| 404 | No such endpoint, or no such record | No |
| 405 | The path exists and does not take this method. The message names the methods it takes | No |
| 409 | The request conflicts with the current state: a name that is taken, a version that is stale, something already running | After reading the current state |
| 413 | The body is larger than the server accepts | No. Send less in one request |
| 415 | The body has a content encoding other than gzip | No |
| 422 | The request is well formed and cannot be carried out on this data | No |
| 429 | A limit was reached: the request rate, sign-in lockout, too many query jobs | Yes, after the seconds in `Retry-After`. See [Rate limits](rate-limits.md) |
| 500 | A fault in the server. It was logged | Yes, once, then report it with the request id |
| 502 | The search engine did not answer | Yes, with a pause |
| 503 | A part of the server is not running or not configured | Yes, with a pause, or fix the configuration |

## Common codes

### 400

| Code | Meaning |
|---|---|
| `invalid_request` | A parameter or the body is wrong. `field` names it |
| `invalid_resource` | A record you sent does not pass validation. `field` names the key |
| `invalid_query` | The query does not parse or is not allowed. `position` is the character where it went wrong |
| `invalid_rule` | A rule file is not valid. See [Writing a rule](../detections/writing-rules.md) |
| `invalid_exception`, `invalid_backtest`, `invalid_alert_change` | The named thing is not valid; the message says why |
| `invalid_variable` | A dashboard variable has a value it cannot take |
| `unknown_field`, `invalid_role` | A user, API key, SCIM token or role was sent with a key that is not one of its fields. Nothing was saved |
| `weak_password` | The password does not meet the policy |
| `invalid_idempotency_key` | The `Idempotency-Key` header is empty, longer than 255 characters or holds a space |

The body does not parse:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "The JSON body does not parse: Expecting value: line 1 column 11 (char 10)"
  }
}
```

A parameter is out of range:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "`limit` must be at least 1.",
    "field": "limit"
  }
}
```

A key that is not a field. The message offers the likely spelling:

```json
{
  "error": {
    "code": "unknown_field",
    "message": "role is not a field of a new API key; did you mean roles? Nothing was saved.",
    "field": "role"
  }
}
```

```json
{
  "error": {
    "code": "invalid_role",
    "message": "indexs is not a field of a role; the fields are data_scope, description, indexes, masked_fields, name, permissions, restriction_filter, version. Nothing was saved.",
    "field": "indexs"
  }
}
```

### 401 and 403

| Code | Status | Meaning |
|---|---|---|
| `unauthenticated` | 401 | No credentials, or a key or session that is not valid |
| `credentials_held` | 401 | The key or the password is the right one, and it is held since the workspace was restored from a backup into a data directory without a store. An administrator releases it; the message says how. See [Backup and restore](../operations/backup-and-restore.md) |
| `forbidden` | 403 | The caller lacks the permission in `needs`, or the record is outside the caller's data scope |
| `csrf_failed` | 403 | A browser session sent a change without the `X-CSRF-Token` header |

```json
{
  "error": {
    "code": "forbidden",
    "message": "Your role does not allow this. It needs the permission rules:write.",
    "needs": ["rules:write"]
  }
}
```

### 404 and 405

```json
{"error": {"code": "not_found", "message": "No such endpoint: /v1/nothing"}}
```

```json
{"error": {"code": "not_found", "message": "No such rule."}}
```

```json
{"error": {"code": "method_not_allowed", "message": "DELETE is not supported here; use GET."}}
```

### 409

| Code | Meaning | Do |
|---|---|---|
| `duplicate` | A record with this id or name exists | Choose another, or change the existing record |
| `version_conflict` | You sent a `version` that is no longer current | Read the record again, apply your change, send it again |
| `conflict` | Something is in the way: a backfill is already running for the rule, an alert is in another case | The message and the extra keys name it |
| `index_exists` | An index with this name exists | |
| `secret_unread` | A threat feed cannot be deleted now, because a feed saved after it has a stored secret this server cannot read, and the delete would lose it | Delete the feed the message names first, or make its secret readable |
| `builtin_index` | A built-in index cannot be deleted | |
| `tests_failed` | A rule cannot be made active because its inline tests fail | Fix the rule or its tests. See [Staging and promotion](../detections/staging-and-promotion.md) |
| `rule_changed` | A rule was changed by another request while this one was promoting it, or while a sync was checking its archive; nothing was promoted or synced | Read the rule again and repeat the request if it is still wanted. See [Staging and promotion](../detections/staging-and-promotion.md) and [Detection as code](../detections/detection-as-code.md) |
| `idempotency_key_reused` | The `Idempotency-Key` was already used for another path or body | Use a new key for a new request. See [Idempotency and safe retries](idempotency.md) |
| `idempotency_in_progress` | A request with this `Idempotency-Key` is still running | Wait for the second in `Retry-After` and send it again |
| `idempotency_access_changed` | The first request with this `Idempotency-Key` succeeded, but your data scope has changed since. Its answer is not shown again and the request is not run again | Look up what the first request made, or send it again with a new key |

```json
{
  "error": {
    "code": "version_conflict",
    "message": "saved_query sq_01ma9n7nqrzmbgw53n440x7pew was changed by someone else: you sent version 1, the current version is 2; read it again and retry",
    "expected": 1,
    "actual": 2
  }
}
```

```json
{
  "error": {
    "code": "conflict",
    "message": "A backfill of this index rule is already pending (bf_01ma9n7nqrn8ev9gjnjq6kasjw). Wait for it, or cancel it with DELETE /v1/backfills/bf_01ma9n7nqrn8ev9gjnjq6kasjw.",
    "backfill_id": "bf_01ma9n7nqrn8ev9gjnjq6kasjw"
  }
}
```

### 413, 415 and 429

| Code | Status | Meaning |
|---|---|---|
| `body_too_large` | 413 | The body is larger than `max_body_bytes`, 32 MiB by default |
| `unsupported_encoding` | 415 | `Content-Encoding` is something other than gzip |
| `rate_limited` | 429 | The caller sent more requests in a minute than its class allows. `retry_after`, `limit` and `bucket` are in the body; `Retry-After` is in the headers. See [Rate limits](rate-limits.md) |
| `account_locked` | 429 | Too many failed sign-ins. `retry_after` and the `Retry-After` header say how long to wait |
| `too_many_jobs` | 429 | The caller already has as many query jobs queued or running as the server setting `query_jobs_max_per_owner` allows: 10 by default |
| `job_queue_full` | 429 | The server already has as many query jobs queued or running, for all callers together, as the server setting `query_jobs_max_active` allows: 100 by default |

### 500, 502 and 503

| Code | Status | Meaning |
|---|---|---|
| `internal_error` | 500 | An unexpected fault. The message is always the same; the cause is in the server log |
| `secret_key_missing` | 500 | A secret had to be stored or read and no secret key is configured. See [Secrets](../admin/secrets.md) |
| `engine_error` | 502 | The search engine did not answer or refused. Check `GET /v1/health/engine` |
| `service_unavailable`, `unavailable` | 503 | A part of the server is not running. `GET /v1/status` lists the parts that are missing |
| `busy` | 503 | Another change was still being written after ten seconds of waiting, so this one was not made. Nothing was written: send the same request again after the seconds in `Retry-After` |
| `agent_not_configured` | 503 | The AI analyst has no model configured. See [AI analyst](../ai/ai-analyst.md) |

## Errors in other places

- **Ingest errors** (a file that cannot be read, a record that does not parse) are not
  API errors. They appear on the connection and the backfill. See
  [Troubleshooting ingestion](../ingestion/troubleshooting.md).
- **Query language errors** and their fixes are listed in
  [Query errors](../query/errors.md).
- **The HEC endpoints** answer in Splunk's own format, not in this one, so that
  existing senders understand them. See [HTTP push](../ingestion/http-push.md).
- **The SCIM endpoints** answer in the SCIM error format. See
  [SCIM](../admin/scim.md).

## Handle errors in a client

1. Treat any status of 400 or above as a failure and read `error.code`.
2. Retry only 429, 502 and 503, and a 500 once. Wait between attempts and wait longer
   each time; honor `Retry-After` when it is present.
3. Before you retry a call that creates something, read
   [Idempotency and safe retries](idempotency.md).
4. Log `X-Request-Id` with every failure.

## Limits

- The list of codes on this page is the common ones, not all of them. A client must
  cope with a code it has not seen and fall back on the status.
- Error messages are in English only.
- A list endpoint does not report partial failures; a call either succeeds or fails.
  The bulk alert update is the exception and reports `failed` ids in a 200 answer.
