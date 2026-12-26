---
title: API
description: Call the Trailgrep REST API with an API key, know the conventions every endpoint shares, and find the reference page for each area.
order: 1
---

# API

Everything the web app does, it does through the REST API, and you can do the same from
a script, a CI job or your own tooling. This section explains the conventions that
every endpoint shares and links to the reference, which is generated from the routes
the server registers.

## The shortest example

```bash
curl http://127.0.0.1:8280/v1/me -H "Authorization: Bearer $API_KEY"
```

The server code answered this for a key that carries the `reader` role (shortened):

```json
{
  "user": {"id": "usr_01ma9n7nqrx343fc25469qpwzx", "username": "reader1", "auth": "api_key"},
  "auth": {"kind": "api_key", "key_id": "key_01ma9n7nqrf9z6qk467qs76tve"},
  "roles": [{"id": "reader", "name": "reader"}],
  "permissions": ["alerts:read", "cases:read", "connections:read", "dashboards:read",
                  "entities:read", "health:read", "indexes:read", "lookups:read",
                  "query:run", "rules:read", "sinks:read"]
}
```

`GET /v1/me` is the quickest way to check that a key works and what it may do.

## Conventions

| Topic | Rule |
|---|---|
| Base address | The address of the server, by default `http://127.0.0.1:8280`. Paths start with `/v1/` |
| Format | JSON in, JSON out, UTF-8. A body may also be YAML when the content type is `application/yaml`; rule files use this |
| Times | RFC 3339 in UTC, for example `2026-12-20T12:00:00Z`. Query parameters such as `start` and `end` also accept relative values such as `-24h` and `now` |
| Ids | Text with a prefix that names the kind: `alr_` for an alert, `case_` for a case, `con_` for a connection. Rules, indexes and roles use the name you gave them |
| Lists | `{"items": [...], "next": ...}`; see [Paging](paging.md) |
| Errors | `{"error": {"code": ..., "message": ...}}`; see [Errors](errors.md) |
| Created | A `POST` that creates a record answers 201 with the record and a `Location` header |
| Concurrent edits | Records carry `version`. Send it back with a change to be told when someone else changed the record first; see [Idempotency and safe retries](idempotency.md) |
| Compression | Send a request body with `Content-Encoding: gzip` if you like. Responses are compressed when you send `Accept-Encoding: gzip` and the body is large enough |
| Request id | Every response carries `X-Request-Id`. Quote it when you report a problem. The audit event of the call carries the same id |
| Rate limit | Requests are counted for each minute and each caller. Every answer carries `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`; over the limit the answer is 429 `rate_limited`. See [Rate limits](rate-limits.md) |
| Safe retries | A `POST` may carry `Idempotency-Key`. A repeat with the same key and body gets the first answer back for 24 hours; see [Idempotency and safe retries](idempotency.md) |
| Unknown keys | Most write endpoints refuse a key they do not know, so that a typing mistake does not pass silently |

## Pages in this section

| Page | Covers |
|---|---|
| [Authentication](authentication.md) | API keys, sessions, tokens for push and SCIM, and what a refused call looks like |
| [Errors](errors.md) | The error body, status codes, and every common error code with its fix |
| [Paging](paging.md) | `limit`, `cursor` and reading a whole list |
| [Rate limits](rate-limits.md) | The request rate each caller is allowed, the 429 answer and the rate headers |
| [Idempotency and safe retries](idempotency.md) | The `Idempotency-Key` header, and which calls are safe to repeat without it |
| [REST API reference](reference/index.md) | Every endpoint: method, path, permission, parameters and an example request |

## Other ways in

- The web app uses this API with a session cookie.
- The `trailgrep` command, when you point it at a running server, and the Python client
  call this API for you. See [Command line](../cli/index.md) and
  [Python SDK](../sdk/index.md).
- AI agents use the MCP endpoint, which exposes a subset as tools. See
  [MCP server](../ai/mcp.md).
- Senders of events use the push endpoints with their own tokens. See
  [HTTP push](../ingestion/http-push.md).
- Identity providers use the SCIM endpoints. See [SCIM](../admin/scim.md).

## Limits

- **There is one version, `v1`, and no stability promise yet.** The project has one
  release. Endpoints can still change between versions; read the release notes when
  you upgrade.
- The server describes this API as an OpenAPI 3 document at `GET /v1/openapi.json`,
  for any signed-in caller. See [OpenAPI document](../operations/openapi.md). The
  reference pages are generated from the same route table. No client is generated
  from the document, and it was not checked with an OpenAPI validator for this page.
- There are no webhooks for changes to records. Alerts reach other systems through
  [alert destinations](../detections/sinks.md).
- There is no bulk endpoint except for alerts (`PATCH /v1/alerts`).
