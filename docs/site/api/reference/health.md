---
title: "Health"
description: "Read the health of sources, rules, sinks, the engine, ingest and storage."
order: 25
---

# Health

This page lists the 8 endpoints that `trailgrep/api/routes/health.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Health and self-monitoring](../../operations/health.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/health` | `health:read` | Overall status, the reason in words, each part in brief. |
| `GET` | `/v1/health/history` | `health:read` | When each part changed state, newest first. |
| `GET` | `/v1/health/sources` | `health:read` | One row per connection (from the connections service). |
| `GET` | `/v1/health/rules` | `health:read` | Rules that fail, run slowly or never fired (from detect). |
| `GET` | `/v1/health/sinks` | `health:read` | Delivery failures per alert destination, last 24 hours. |
| `GET` | `/v1/health/engine` | `health:read` | The search engine, its indexes and the ingest lag. |
| `GET` | `/v1/health/storage` | `health:read` | Free space for the data directory and the store's size. |
| `GET` | `/v1/health/ingest` | `health:read` | The ingest lag on its own. |

## GET /v1/health

Overall status, the reason in words, each part in brief.

- Permission: `health:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `refresh` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/health" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/health/history

When each part changed state, newest first.

- Permission: `health:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `part` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/health/history" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/health/sources

One row per connection (from the connections service).

- Permission: `health:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `status` | query | text | Optional |
| `refresh` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/health/sources" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/health/rules

Rules that fail, run slowly or never fired (from detect).

- Permission: `health:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `status` | query | text | Optional |
| `refresh` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/health/rules" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/health/sinks

Delivery failures per alert destination, last 24 hours.

- Permission: `health:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `status` | query | text | Optional |
| `refresh` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/health/sinks" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/health/engine

The search engine, its indexes and the ingest lag.

- Permission: `health:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `status` | query | text | Optional |
| `refresh` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/health/engine" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/health/storage

Free space for the data directory and the store's size.

- Permission: `health:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `status` | query | text | Optional |
| `refresh` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/health/storage" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/health/ingest

The ingest lag on its own.

- Permission: `health:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `status` | query | text | Optional |
| `refresh` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/health/ingest" \
  -H "Authorization: Bearer $API_KEY"
```
