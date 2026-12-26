---
title: "Demo data"
description: "Load, inspect and remove the demo data set."
order: 32
---

# Demo data

This page lists the 3 endpoints that `trailgrep/api/routes/demo.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Demo data](../../getting-started/demo-data.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/demo` | `health:read` | Whether the demo data is loaded, its summary and, while it is being loaded, how far that is. |
| `POST` | `/v1/demo/seed` | `settings:write` | Load the demo data. |
| `DELETE` | `/v1/demo` | `settings:write` | Remove what loading the demo made. |

## GET /v1/demo

Whether the demo data is loaded, its summary and, while it is being loaded, how far that is.

- Permission: `health:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/demo" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/demo/seed

Load the demo data. The body may hold `days`, `events`, `seed` and `wait`.

- Permission: `settings:write`.
- Audit action: `demo.seed`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `days` | body | JSON | Read by the handler |
| `events` | body | JSON | Read by the handler |
| `seed` | body | JSON | Read by the handler |
| `wait` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/demo/seed" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/demo

Remove what loading the demo made.

- Permission: `settings:write`.
- Audit action: `demo.remove`.

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/demo" \
  -H "Authorization: Bearer $API_KEY"
```
