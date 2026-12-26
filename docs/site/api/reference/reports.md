---
title: "Scheduled reports"
description: "Store, preview and run scheduled reports, and read the output of their runs."
order: 22
---

# Scheduled reports

This page lists the 12 endpoints that `trailgrep/api/routes/reports.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Scheduled reports](../../reports/index.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/reports` | `dashboards:read` | List reports. |
| `POST` | `/v1/reports` | `dashboards:write` | Create a scheduled report. |
| `POST` | `/v1/reports/preview` | `dashboards:write` | Run a report that is not saved. |
| `GET` | `/v1/reports/{id}` | `dashboards:read` | One report in full. |
| `PUT` | `/v1/reports/{id}` | `dashboards:write` | Replace a report. |
| `PATCH` | `/v1/reports/{id}` | `dashboards:write` | Change only the keys of a report that are sent. |
| `DELETE` | `/v1/reports/{id}` | `dashboards:write` | Delete a report and its kept runs. |
| `POST` | `/v1/reports/{id}/run` | `dashboards:write` | Run the report now as the caller. |
| `POST` | `/v1/reports/{id}/take-ownership` | `dashboards:write` | Run the schedule as the caller from now on. |
| `GET` | `/v1/reports/{id}/runs` | `dashboards:read` | The kept runs, newest first. |
| `GET` | `/v1/reports/{id}/runs/{run_id}` | `dashboards:read` | Read one run of a report. |
| `GET` | `/v1/reports/{id}/runs/{run_id}/download` | `dashboards:read` | Download the output of a run. |

## GET /v1/reports

List reports. `q` and `enabled` narrow the list.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `enabled` | query | boolean | Optional |
| `q` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `offset` | query | integer | Optional |
| `cursor` | query | integer | Default `0` |

```bash
curl \
  "http://127.0.0.1:8280/v1/reports" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/reports

Create a scheduled report.

- Permission: `dashboards:write`.
- Audit action: `report.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/reports" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/reports/preview

Run a report that is not saved.

- Permission: `dashboards:write`.
- Audit action: `POST /v1/reports/preview` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `report` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/reports/preview" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/reports/{id}

One report in full.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/reports/{id}

Replace a report.

- Permission: `dashboards:write`.
- Audit action: `report.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PATCH /v1/reports/{id}

Change only the keys of a report that are sent.

- Permission: `dashboards:write`.
- Audit action: `report.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/reports/{id}

Delete a report and its kept runs.

- Permission: `dashboards:write`.
- Audit action: `report.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/reports/{id}/run

Run the report now as the caller. The service writes the audit event.

- Permission: `dashboards:write`.
- Audit action: `POST /v1/reports/{id}/run` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `deliver` | query | boolean | Default `true` |
| `deliver` | body | JSON | Read by the handler |
| `range` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a/run" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/reports/{id}/take-ownership

Run the schedule as the caller from now on.

- Permission: `dashboards:write`.
- Audit action: `report.take_ownership`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a/take-ownership" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/reports/{id}/runs

The kept runs, newest first.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `limit` | query | integer | Default `50` |
| `offset` | query | integer | Optional |
| `cursor` | query | integer | Default `0` |

```bash
curl \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a/runs" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/reports/{id}/runs/{run_id}

Read one run of a report.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `run_id` | path | text | Required. For example `run_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a/runs/run_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/reports/{id}/runs/{run_id}/download

Download the output of a run. `file` names one file of it.

- Permission: `dashboards:read`.
- Audit action: `report.download`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `rep_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `run_id` | path | text | Required. For example `run_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `file` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/reports/rep_01jf3q8z6m4k2v9x7c5b1n0d8a/runs/run_01jf3q8z6m4k2v9x7c5b1n0d8a/download" \
  -H "Authorization: Bearer $API_KEY"
```
