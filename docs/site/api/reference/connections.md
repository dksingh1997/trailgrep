---
title: "Connections"
description: "Browse the source catalog and create, test, pause and rotate connections."
order: 13
---

# Connections

This page lists the 25 endpoints that `trailgrep/api/routes/connections.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Connections and the guided setup](../../ingestion/connections.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/sources` | `connections:read` | The catalog. |
| `GET` | `/v1/sources/{id}` | `connections:read` | One catalog entry: what the source is, what to prepare, each field with an example and where to find it, the permissions and the time to the first event. |
| `GET` | `/v1/sources/{id}/recipes` | `connections:read` | The ways to bring one source type in, the recommended one first: the vendor's own delivery, open-source collectors, and the built-in collector as the fallback. |
| `POST` | `/v1/connections/test` | `connections:write` | Run the checks of a draft; saves nothing. |
| `POST` | `/v1/connections/discover` | `connections:write` | Top prefixes of a bucket and what they hold. |
| `POST` | `/v1/connections/preview` | `connections:write` | How sample files or events will parse. |
| `POST` | `/v1/connections/estimate` | `connections:write` | GB and time of a backfill, before starting one. |
| `GET` | `/v1/connections` | `connections:read` | List connections. |
| `POST` | `/v1/connections` | `connections:write` | Create a connection and the storage, collect and index rule records behind it. |
| `GET` | `/v1/connections/{id}` | `connections:read` | Read one connection. |
| `PUT` | `/v1/connections/{id}` | `connections:write` | Change a connection. |
| `DELETE` | `/v1/connections/{id}` | `connections:write` | Delete; the body carries the name. |
| `GET` | `/v1/connections/{id}/health` | `connections:read` | Status, lag, volume, errors. |
| `GET` | `/v1/connections/{id}/rejects` | `connections:read` | The last records the connection could not use, the newest first: at most 500, at most 4 KB of each, none older than 7 days. |
| `DELETE` | `/v1/connections/{id}/rejects` | `connections:write` | Drop every kept rejected record of the connection. |
| `POST` | `/v1/connections/{id}/pause` | `connections:write` | Pause a connection: nothing is collected or indexed until it is resumed. |
| `POST` | `/v1/connections/{id}/resume` | `connections:write` | Resume a paused connection. |
| `POST` | `/v1/connections/{id}/rotate` | `connections:write` | Replace the credentials of a connection, or the receiver token of a push connection. |
| `GET` | `/v1/threat-feeds` | `lookups:read` | Every feed with its type, URL without credentials, schedule, last refresh, indicators by kind, what the last refresh added and removed, and its last error. |
| `POST` | `/v1/threat-feeds` | `lookups:write` | Add a preset or a feed of your own. |
| `POST` | `/v1/threat-feeds/test` | `lookups:write` | Fetch and parse a draft; saves nothing. |
| `GET` | `/v1/threat-feeds/{id}` | `lookups:read` | Read one threat feed. |
| `PUT` | `/v1/threat-feeds/{id}` | `lookups:write` | Replace a threat feed. |
| `DELETE` | `/v1/threat-feeds/{id}` | `lookups:write` | Stop fetching it; its lookup table stays. |
| `POST` | `/v1/threat-feeds/{id}/refresh` | `lookups:write` | Fetch it now. |

## GET /v1/sources

The catalog. `?category=` and `?q=` narrow it; it is not paged (under 100 types).

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `category` | query | text | Optional |
| `q` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/sources" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/sources/{id}

One catalog entry: what the source is, what to prepare, each field with an example and where to find it, the permissions and the time to the first event.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/sources/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/sources/{id}/recipes

The ways to bring one source type in, the recommended one first: the vendor's own delivery, open-source collectors, and the built-in collector as the fallback. Each has a configuration that points at this server. `?receiver_id=` fills the receiver of a push connection in; the token is always a placeholder.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `receiver_id` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/sources/id_01jf3q8z6m4k2v9x7c5b1n0d8a/recipes" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/connections/test

Run the checks of a draft; saves nothing.

- Permission: `connections:write`.
- Audit action: `POST /v1/connections/test` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `config` | body | JSON | Read by the handler |
| `connection_id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/connections/test" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/connections/discover

Top prefixes of a bucket and what they hold.

- Permission: `connections:write`.
- Audit action: `POST /v1/connections/discover` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `config` | body | JSON | Read by the handler |
| `connection_id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/connections/discover" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/connections/preview

How sample files or events will parse.

- Permission: `connections:write`.
- Audit action: `POST /v1/connections/preview` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `config` | body | JSON | Read by the handler |
| `connection_id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/connections/preview" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/connections/estimate

GB and time of a backfill, before starting one.

- Permission: `connections:write`.
- Audit action: `connection.estimate`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/connections/estimate" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/connections

List connections. `source_type`, `method`, `state` and `status` narrow the list.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |
| `source_type` | query | text | Optional |
| `method` | query | text | Optional |
| `state` | query | text | Optional |
| `status` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/connections" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/connections

Create a connection and the storage, collect and index rule records behind it.

- Permission: `connections:write`.
- Audit action: `connection.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `config` | body | JSON | Read by the handler |
| `connection_id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/connections" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/connections/{id}

Read one connection.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/connections/{id}

Change a connection.

- Permission: `connections:write`.
- Audit action: `connection.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `config` | body | JSON | Read by the handler |
| `connection_id` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/connections/{id}

Delete; the body carries the name.

- Permission: `connections:write`.
- Audit action: `connection.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/connections/{id}/health

Status, lag, volume, errors.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a/health" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/connections/{id}/rejects

The last records the connection could not use, the newest first: at most 500, at most 4 KB of each, none older than 7 days. `?reason=` keeps one reason code; `?limit=` and `?cursor=` page. `text` is null with `text_status: "hidden"` for a caller who may not read all of the connection's index.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |
| `reason` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a/rejects" \
  -H "Authorization: Bearer $API_KEY"
```

## DELETE /v1/connections/{id}/rejects

Drop every kept rejected record of the connection. Like deleting the connection, the body carries its name: `{"name": "..."}`.

- Permission: `connections:write`.
- Audit action: `connection.clear_rejects`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a/rejects" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/connections/{id}/pause

Pause a connection: nothing is collected or indexed until it is resumed.

- Permission: `connections:write`.
- Audit action: `connection.pause`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a/pause" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/connections/{id}/resume

Resume a paused connection.

- Permission: `connections:write`.
- Audit action: `connection.resume`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a/resume" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/connections/{id}/rotate

Replace the credentials of a connection, or the receiver token of a push connection.

- Permission: `connections:write`.
- Audit action: `connection.rotate`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `con_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/connections/con_01jf3q8z6m4k2v9x7c5b1n0d8a/rotate" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/threat-feeds

Every feed with its type, URL without credentials, schedule, last refresh, indicators by kind, what the last refresh added and removed, and its last error. `presets` lists the built-in feeds with their licence.

- Permission: `lookups:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/threat-feeds" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/threat-feeds

Add a preset or a feed of your own.

- Permission: `lookups:write`.
- Audit action: `threat_feed.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/threat-feeds" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/threat-feeds/test

Fetch and parse a draft; saves nothing.

- Permission: `lookups:write`.
- Audit action: `POST /v1/threat-feeds/test` (the default for a write).

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/threat-feeds/test" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/threat-feeds/{id}

Read one threat feed.

- Permission: `lookups:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/threat-feeds/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/threat-feeds/{id}

Replace a threat feed.

- Permission: `lookups:write`.
- Audit action: `threat_feed.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/threat-feeds/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/threat-feeds/{id}

Stop fetching it; its lookup table stays.

- Permission: `lookups:write`.
- Audit action: `threat_feed.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/threat-feeds/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/threat-feeds/{id}/refresh

Fetch it now.

- Permission: `lookups:write`.
- Audit action: `threat_feed.refresh`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/threat-feeds/id_01jf3q8z6m4k2v9x7c5b1n0d8a/refresh" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
