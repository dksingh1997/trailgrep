---
title: "Lookup tables"
description: "Create, replace, append to, roll back and refresh lookup tables."
order: 15
---

# Lookup tables

This page lists the 10 endpoints that `trailgrep/api/routes/lookups.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Lookup tables](../../transform/lookup-tables.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/lookup-tables` | `lookups:read` | Every table's metadata, by name. |
| `POST` | `/v1/lookup-tables` | `lookups:write` | Create a table. |
| `GET` | `/v1/lookup-tables/{name}` | `lookups:read` | A table's metadata. |
| `PUT` | `/v1/lookup-tables/{name}` | `lookups:write` | Create a table or replace its content, atomically. |
| `PATCH` | `/v1/lookup-tables/{name}` | `lookups:write` | Change `key_column`, `key_type`, `description` or `refresh` without uploading. |
| `DELETE` | `/v1/lookup-tables/{name}` | `lookups:write` | Delete a table. |
| `GET` | `/v1/lookup-tables/{name}/rows` | `lookups:read` | A page of rows. |
| `POST` | `/v1/lookup-tables/{name}/rows` | `lookups:write` | Add rows to a table. |
| `POST` | `/v1/lookup-tables/{name}/rollback` | `lookups:write` | Bring back the version before the current one. |
| `POST` | `/v1/lookup-tables/{name}/refresh` | `lookups:write` | Fetch the table's refresh URL now. |

## GET /v1/lookup-tables

Every table's metadata, by name. `?q=` filters on name and description; `?builtin=false` leaves out the tables shipped with Trailgrep.

- Permission: `lookups:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |
| `q` | query | text | Optional |
| `builtin` | query | boolean | Default `true` |

```bash
curl \
  "http://127.0.0.1:8280/v1/lookup-tables" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/lookup-tables

Create a table. The name comes from `?name=` or from `name` in a JSON object body. Refused with 409 when a table of that name was already uploaded.

- Permission: `lookups:write`.
- Audit action: `lookup_table.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | query | text | Optional |
| `format` | query | text | Optional |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/lookup-tables" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/lookup-tables/{name}

A table's metadata. `?references=true` adds the rules and enrichment steps that use the table.

- Permission: `lookups:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `assets` |
| `references` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/lookup-tables/assets" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/lookup-tables/{name}

Create a table or replace its content, atomically. The version before is kept for `POST .../rollback`.

- Permission: `lookups:write`.
- Audit action: `lookup_table.replace`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `assets` |
| `format` | query | text | Optional |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/lookup-tables/assets" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PATCH /v1/lookup-tables/{name}

Change `key_column`, `key_type`, `description` or `refresh` without uploading.

- Permission: `lookups:write`.
- Audit action: `lookup_table.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `assets` |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/lookup-tables/assets" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/lookup-tables/{name}

Delete a table. Refused with 409 while a rule or an enrichment step refers to it, unless `?force=true`.

- Permission: `lookups:write`.
- Audit action: `lookup_table.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `assets` |
| `force` | query | boolean | Optional |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/lookup-tables/assets" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/lookup-tables/{name}/rows

A page of rows. `?q=` keeps rows where any value contains the text.

- Permission: `lookups:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `assets` |
| `offset` | query | integer | Optional |
| `cursor` | query | integer | Default `0` |
| `limit` | query | integer | Default `100` |
| `q` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/lookup-tables/assets/rows" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/lookup-tables/{name}/rows

Add rows to a table. The body is CSV with a header row, JSON lines, a JSON array, or a JSON object with `rows` or `csv`.

- Permission: `lookups:write`.
- Audit action: `lookup_table.append`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `assets` |
| `format` | query | text | Optional |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/lookup-tables/assets/rows" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/lookup-tables/{name}/rollback

Bring back the version before the current one.

- Permission: `lookups:write`.
- Audit action: `lookup_table.rollback`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `assets` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/lookup-tables/assets/rollback" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/lookup-tables/{name}/refresh

Fetch the table's refresh URL now.

- Permission: `lookups:write`.
- Audit action: `lookup_table.refresh`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `assets` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/lookup-tables/assets/refresh" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
