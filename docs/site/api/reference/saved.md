---
title: "Saved queries"
description: "Store, list, change and delete saved queries over the API."
order: 11
---

# Saved queries

This page lists the 6 endpoints that `trailgrep/api/routes/saved.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Query and analysis](../../query/index.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/saved-queries` | `dashboards:read` | `limit` and `offset` page the list (`cursor`, the `next` of the page before, may be sent in place of `offset`); `mine`, `q` and `sort` narrow and order it. |
| `POST` | `/v1/saved-queries` | `dashboards:write` | Save a query. |
| `GET` | `/v1/saved-queries/{id}` | `dashboards:read` | Read one saved query. |
| `PUT` | `/v1/saved-queries/{id}` | `dashboards:write` | Replace a saved query. |
| `DELETE` | `/v1/saved-queries/{id}` | `dashboards:write` | Delete a saved query. |
| `POST` | `/v1/saved-queries/{id}/take-ownership` | `dashboards:write` | Make the caller the owner of a saved query they can see. |

## GET /v1/saved-queries

`limit` and `offset` page the list (`cursor`, the `next` of the page before, may be sent in place of `offset`); `mine`, `q` and `sort` narrow and order it.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `offset` | query | integer | Default `0` |
| `cursor` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `mine` | query | boolean | Optional |
| `q` | query | text | Optional |
| `sort` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/saved-queries" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/saved-queries

Save a query. It is private unless the body says `"visibility": "workspace"` or `"roles"` (with `shared_with_roles`); `editors` lists roles whose holders may change it.

- Permission: `dashboards:write`.
- Audit action: `saved_query.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/saved-queries" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/saved-queries/{id}

Read one saved query.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sq_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/saved-queries/sq_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/saved-queries/{id}

Replace a saved query. The owner and holders of a role in `editors` may; only the owner changes who may see or change it. A body that says nothing about sharing leaves the sharing as it is.

- Permission: `dashboards:write`.
- Audit action: `saved_query.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sq_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/saved-queries/sq_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/saved-queries/{id}

Delete a saved query.

- Permission: `dashboards:write`.
- Audit action: `saved_query.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sq_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/saved-queries/sq_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/saved-queries/{id}/take-ownership

Make the caller the owner of a saved query they can see. The audit log records who took it and who owned it before.

- Permission: `dashboards:write`.
- Audit action: `saved_query.take_ownership`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sq_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/saved-queries/sq_01jf3q8z6m4k2v9x7c5b1n0d8a/take-ownership" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
