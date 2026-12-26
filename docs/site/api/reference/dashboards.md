---
title: "Dashboards"
description: "Store, run, clone, export and import dashboards, and install the built-in ones."
order: 21
---

# Dashboards

This page lists the 15 endpoints that `trailgrep/api/routes/dashboards.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Dashboards](../../dashboards/index.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/dashboards` | `dashboards:read` | List dashboards. |
| `POST` | `/v1/dashboards` | `dashboards:write` | Create a dashboard owned by the caller. |
| `GET` | `/v1/dashboards/builtin` | `dashboards:read` | The dashboards shipped with the product. |
| `GET` | `/v1/dashboards/builtin/{name}` | `dashboards:read` | One of them in full. |
| `POST` | `/v1/dashboards/builtin/{name}/install` | `dashboards:write` | Copy it into the store. |
| `POST` | `/v1/dashboards/import` | `dashboards:write` | Create one from an exported file. |
| `POST` | `/v1/dashboards/preview` | `dashboards:read` | Run a dashboard that is not saved. |
| `GET` | `/v1/dashboards/{id}` | `dashboards:read` | One dashboard in full. |
| `PUT` | `/v1/dashboards/{id}` | `dashboards:write` | Replace a dashboard. |
| `PATCH` | `/v1/dashboards/{id}` | `dashboards:write` | Change a dashboard. |
| `DELETE` | `/v1/dashboards/{id}` | `dashboards:write` | Delete a dashboard. |
| `POST` | `/v1/dashboards/{id}/run` | `dashboards:read` | Run every panel, chart-ready data back. |
| `POST` | `/v1/dashboards/{id}/clone` | `dashboards:write` | A private copy, optionally with a new name. |
| `POST` | `/v1/dashboards/{id}/take-ownership` | `dashboards:write` | Make the caller the owner of a dashboard they can see. |
| `GET` | `/v1/dashboards/{id}/export` | `dashboards:read` | The definition of a dashboard the caller can see, as a file. |

## GET /v1/dashboards

List dashboards. Query parameters: `q`, `tag`, `owner`, `mine`, `sort`, `limit`, `offset`.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Default `50` |
| `offset` | query | integer | Optional |
| `cursor` | query | integer | Default `0` |
| `q` | query | text | Optional |
| `tag` | query | text | Optional |
| `owner` | query | text | Optional |
| `sort` | query | text | Default `-updated_at` |
| `mine` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/dashboards" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/dashboards

Create a dashboard owned by the caller. `visibility` is `workspace` unless the body says `private` or `roles` (with `shared_with_roles`); `editors` lists roles whose holders may change it.

- Permission: `dashboards:write`.
- Audit action: `dashboard.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/dashboards" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/dashboards/builtin

The dashboards shipped with the product.

- Permission: `dashboards:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/dashboards/builtin" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/dashboards/builtin/{name}

One of them in full.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-activity` |

```bash
curl \
  "http://127.0.0.1:8280/v1/dashboards/builtin/aws-activity" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/dashboards/builtin/{name}/install

Copy it into the store.

- Permission: `dashboards:write`.
- Audit action: `dashboard.install`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-activity` |
| `replace` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/dashboards/builtin/aws-activity/install" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/dashboards/import

Create one from an exported file.

- Permission: `dashboards:write`.
- Audit action: `dashboard.import`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/dashboards/import" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/dashboards/preview

Run a dashboard that is not saved.

- Permission: `dashboards:read`.
- Audit action: `POST /v1/dashboards/preview` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `dashboard` | body | JSON | Read by the handler |
| `variables` | body | JSON | Read by the handler |
| `panels` | body | JSON | Read by the handler |
| `refresh` | body | JSON | Read by the handler |
| `range` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/dashboards/preview" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/dashboards/{id}

One dashboard in full.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `dash_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/dashboards/dash_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/dashboards/{id}

Replace a dashboard.

- Permission: `dashboards:write`.
- Audit action: `dashboard.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `dash_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/dashboards/dash_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PATCH /v1/dashboards/{id}

Change a dashboard. Only the keys that are sent change.

- Permission: `dashboards:write`.
- Audit action: `dashboard.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `dash_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/dashboards/dash_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/dashboards/{id}

Delete a dashboard.

- Permission: `dashboards:write`.
- Audit action: `dashboard.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `dash_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/dashboards/dash_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/dashboards/{id}/run

Run every panel, chart-ready data back.

- Permission: `dashboards:read`.
- Audit action: `POST /v1/dashboards/{id}/run` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `dash_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `variables` | body | JSON | Read by the handler |
| `panels` | body | JSON | Read by the handler |
| `refresh` | body | JSON | Read by the handler |
| `range` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/dashboards/dash_01jf3q8z6m4k2v9x7c5b1n0d8a/run" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/dashboards/{id}/clone

A private copy, optionally with a new name.

- Permission: `dashboards:write`.
- Audit action: `dashboard.clone`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `dash_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `name` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/dashboards/dash_01jf3q8z6m4k2v9x7c5b1n0d8a/clone" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/dashboards/{id}/take-ownership

Make the caller the owner of a dashboard they can see. The owner and the roles in `editors` change a dashboard; anyone else with `dashboards:write` takes ownership first. The audit log records who took it and who owned it before.

- Permission: `dashboards:write`.
- Audit action: `dashboard.take_ownership`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `dash_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `name` | body | JSON | Read by the handler |
| `owner` | body | JSON | Read by the handler |
| `owner_id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/dashboards/dash_01jf3q8z6m4k2v9x7c5b1n0d8a/take-ownership" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/dashboards/{id}/export

The definition of a dashboard the caller can see, as a file. It holds the panel queries and never any data.

- Permission: `dashboards:read`.
- Audit action: `dashboard.export`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `dash_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/dashboards/dash_01jf3q8z6m4k2v9x7c5b1n0d8a/export" \
  -H "Authorization: Bearer $API_KEY"
```
