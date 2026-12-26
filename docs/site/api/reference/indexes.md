---
title: "Indexes"
description: "List, create, change and delete indexes, and read an index's fields."
order: 12
---

# Indexes

This page lists the 6 endpoints that `trailgrep/api/routes/indexes.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Index profiles](../../ingestion/index-profiles.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/indexes` | `indexes:read` | List indexes. |
| `POST` | `/v1/indexes` | `settings:write` | Create an index. |
| `GET` | `/v1/indexes/{name}` | `indexes:read` | Read one index. |
| `PATCH` | `/v1/indexes/{name}` | `settings:write` | Change an index. |
| `DELETE` | `/v1/indexes/{name}` | `settings:write` | Delete an index. |
| `GET` | `/v1/indexes/{name}/fields` | `query:run` | Field names with type, fill rate (`coverage`), distinct count and top values, from a sample of the newest events in `[start, end)`. |

## GET /v1/indexes

List indexes.

- Permission: `indexes:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/indexes" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/indexes

Create an index.

- Permission: `settings:write`.
- Audit action: `index.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/indexes" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/indexes/{name}

Read one index.

- Permission: `indexes:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-cloudtrail` |

```bash
curl \
  "http://127.0.0.1:8280/v1/indexes/aws-cloudtrail" \
  -H "Authorization: Bearer $API_KEY"
```

## PATCH /v1/indexes/{name}

Change an index.

- Permission: `settings:write`.
- Audit action: `index.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-cloudtrail` |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/indexes/aws-cloudtrail" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/indexes/{name}

Delete an index.

- Permission: `settings:write`.
- Audit action: `index.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-cloudtrail` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/indexes/aws-cloudtrail" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/indexes/{name}/fields

Field names with type, fill rate (`coverage`), distinct count and top values, from a sample of the newest events in `[start, end)`. Cached for a short time; `refresh=true` reads the sample again. `top` is how many values to return for each field (10), and `meta=true` adds `_time`, `_id`, `_file` and `_ingest_time`.

- Permission: `query:run`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-cloudtrail` |
| `top` | query | integer | Optional |
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `sample` | query | integer | Optional |
| `refresh` | query | boolean | Optional |
| `meta` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/indexes/aws-cloudtrail/fields" \
  -H "Authorization: Bearer $API_KEY"
```
