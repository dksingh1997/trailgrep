---
title: "AI analyst"
description: "Start a triage or an investigation run and read earlier runs."
order: 29
---

# AI analyst

This page lists the 5 endpoints that `trailgrep/api/routes/agent.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [AI analyst](../../ai/ai-analyst.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `POST` | `/v1/agent/triage/{alert_id}` | `agents:use` | Triage one alert; writes a note on it. |
| `POST` | `/v1/agent/ask` | `agents:use` | Ask the AI analyst a question. |
| `GET` | `/v1/agent/runs` | `agents:use` | The caller's runs, newest first: `{"items", "next"}`. |
| `GET` | `/v1/agent/runs/{id}` | `agents:use` | One run with its tool calls and evidence. |
| `GET` | `/v1/agent/status` | `agents:use` | Configured or not, and why. |

## POST /v1/agent/triage/{alert_id}

Triage one alert; writes a note on it.

- Permission: `agents:use`.
- Audit action: `POST /v1/agent/triage/{alert_id}` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `alert_id` | path | text | Required. For example `alr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/agent/triage/alr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/agent/ask

Ask the AI analyst a question. The body holds `question` and optional `start` and `end`.

- Permission: `agents:use`.
- Audit action: `POST /v1/agent/ask` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `question` | body | JSON | Read by the handler |
| `start` | body | JSON | Read by the handler |
| `end` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/agent/ask" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/agent/runs

The caller's runs, newest first: `{"items", "next"}`. `limit` is 1 to 200 (default 50), `kind` is `triage` or `ask`, `alert_id` keeps the runs about one alert, and `cursor` is the `next` of the page before. A caller with `audit:read` sees every run; anyone else sees their own.

- Permission: `agents:use`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | text | Default `50` |
| `kind` | query | text | Optional |
| `alert_id` | query | text | Optional |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/agent/runs" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/agent/runs/{id}

One run with its tool calls and evidence.

- Permission: `agents:use`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `arun_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/agent/runs/arun_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/agent/status

Configured or not, and why.

- Permission: `agents:use`.

```bash
curl \
  "http://127.0.0.1:8280/v1/agent/status" \
  -H "Authorization: Bearer $API_KEY"
```
