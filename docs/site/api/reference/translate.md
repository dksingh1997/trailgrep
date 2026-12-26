---
title: "Translation"
description: "Translate a query from another language and convert Sigma rules."
order: 18
---

# Translation

This page lists the 2 endpoints that `trailgrep/api/routes/translate.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Import Sigma rules](../../detections/sigma.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `POST` | `/v1/query/translate` | `query:run` | Translate a query from SPL, Sigma or the competitor's syntax into the Trailgrep query language, with notes on what changed. |
| `POST` | `/v1/rules/import-sigma` | `rules:write` | Convert Sigma rules into Trailgrep rule files, and store them in staging when `save` is true. |

## POST /v1/query/translate

Translate a query from SPL, Sigma or the competitor's syntax into the Trailgrep query language, with notes on what changed.

- Permission: `query:run`.
- Audit action: `POST /v1/query/translate` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `query` | body | JSON | Read by the handler |
| `source` | body | JSON | Read by the handler |
| `from` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/query/translate" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/rules/import-sigma

Convert Sigma rules into Trailgrep rule files, and store them in staging when `save` is true.

- Permission: `rules:write`.
- Audit action: `rule.import_sigma`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `save` | query | boolean | Optional |
| `save` | body | JSON | Read by the handler |
| `archive` | body | JSON | Read by the handler |
| `files` | body | JSON | Read by the handler |
| `rules` | body | JSON | Read by the handler |
| `rule` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/import-sigma" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
