---
title: "Cases"
description: "Open cases, link alerts, add notes, tasks and pins, and export a case."
order: 19
---

# Cases

This page lists the 20 endpoints that `trailgrep/api/routes/cases.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Cases](../../triage/cases.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/cases` | `cases:read` | List, newest first. |
| `POST` | `/v1/cases` | `cases:write` | Open a case. |
| `GET` | `/v1/cases/metrics` | `cases:read` | Case figures over a period (the last 30 days unless `start` and `end` say otherwise; `start=all` is from the first case): opened, resolved, open now by severity, the median and 90th percentile time to resolve, per owner and per resolution. |
| `GET` | `/v1/cases/{id}` | `cases:read` | The case page: everything and the timeline. |
| `PATCH` | `/v1/cases/{id}` | `cases:write` | Title, severity, owner, status, resolution, tags. |
| `DELETE` | `/v1/cases/{id}` | `cases:write` | Delete a case. |
| `POST` | `/v1/cases/{id}/alerts` | `cases:write` | Link alerts to a case. |
| `DELETE` | `/v1/cases/{id}/alerts/{alert_id}` | `cases:write` | Unlink one alert from a case. |
| `GET` | `/v1/cases/{id}/suggestions` | `cases:read` | Alerts that share an entity with the case. |
| `POST` | `/v1/cases/{id}/notes` | `cases:write` | Add a note to a case. |
| `PATCH` | `/v1/cases/{id}/notes/{note_id}` | `cases:write` | Edit; the old text is kept in history. |
| `DELETE` | `/v1/cases/{id}/notes/{note_id}` | `cases:write` | Delete one note of a case. |
| `POST` | `/v1/cases/{id}/tasks` | `cases:write` | Add a task to a case. |
| `PATCH` | `/v1/cases/{id}/tasks/{task_id}` | `cases:write` | Tick, rename or assign a task of a case. |
| `DELETE` | `/v1/cases/{id}/tasks/{task_id}` | `cases:write` | Delete one task of a case. |
| `POST` | `/v1/cases/{id}/pins` | `cases:write` | Pin an event, a query or a saved query. |
| `DELETE` | `/v1/cases/{id}/pins/{pin_id}` | `cases:write` | Remove one pin from a case. |
| `GET` | `/v1/cases/{id}/timeline` | `cases:read` | The timeline of a case, oldest first. |
| `GET` | `/v1/cases/{id}/export` | `cases:read` | The case as a Markdown or JSON document. |
| `POST` | `/v1/cases/{id}/merge` | `cases:write` | Merge another case into this one. |

## GET /v1/cases

List, newest first.

- Permission: `cases:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `owner` | query | text | Optional |
| `assignee` | query | text | Optional |
| `status` | query | list | Optional |
| `severity` | query | list | Optional |
| `tag` | query | text | Optional |
| `q` | query | text | Optional |
| `alert_id` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/cases" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/cases

Open a case.

- Permission: `cases:write`.
- Audit action: `case.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `alerts` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/cases" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/cases/metrics

Case figures over a period (the last 30 days unless `start` and `end` say otherwise; `start=all` is from the first case): opened, resolved, open now by severity, the median and 90th percentile time to resolve, per owner and per resolution. Only the cases the caller may see are counted. The figures are made of the newest cases, 20,000 unless the server is set otherwise; when there are more, `partial` is true and `note` says how many were read. See `trailgrep.cases.metrics`.

- Permission: `cases:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `start` | query | text | Optional |
| `end` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/cases/metrics" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/cases/{id}

The case page: everything and the timeline.

- Permission: `cases:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PATCH /v1/cases/{id}

Title, severity, owner, status, resolution, tags.

- Permission: `cases:write`.
- Audit action: `case.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/cases/{id}

Delete a case.

- Permission: `cases:write`.
- Audit action: `case.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/cases/{id}/alerts

Link alerts to a case. The body holds `alerts`, a list of alert ids.

- Permission: `cases:write`.
- Audit action: `case.link_alerts`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `alerts` | body | JSON | Read by the handler |
| `alert_ids` | body | JSON | Read by the handler |
| `alert_id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/alerts" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/cases/{id}/alerts/{alert_id}

Unlink one alert from a case.

- Permission: `cases:write`.
- Audit action: `case.unlink_alert`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `alert_id` | path | text | Required. For example `alr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/alerts/alr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/cases/{id}/suggestions

Alerts that share an entity with the case.

- Permission: `cases:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `window` | query | text | Default `24h` |
| `limit` | query | integer | Default `20` |

```bash
curl \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/suggestions" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/cases/{id}/notes

Add a note to a case. The body holds `text` (Markdown).

- Permission: `cases:write`.
- Audit action: `case.add_note`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/notes" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PATCH /v1/cases/{id}/notes/{note_id}

Edit; the old text is kept in history.

- Permission: `cases:write`.
- Audit action: `case.edit_note`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `note_id` | path | text | Required. For example `note_01` |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/notes/note_01" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/cases/{id}/notes/{note_id}

Delete one note of a case.

- Permission: `cases:write`.
- Audit action: `case.delete_note`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `note_id` | path | text | Required. For example `note_01` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/notes/note_01" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/cases/{id}/tasks

Add a task to a case. The body holds `text` and an optional `assignee`.

- Permission: `cases:write`.
- Audit action: `case.add_task`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/tasks" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PATCH /v1/cases/{id}/tasks/{task_id}

Tick, rename or assign a task of a case.

- Permission: `cases:write`.
- Audit action: `case.update_task`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `task_id` | path | text | Required. For example `task_01` |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/tasks/task_01" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/cases/{id}/tasks/{task_id}

Delete one task of a case.

- Permission: `cases:write`.
- Audit action: `case.delete_task`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `task_id` | path | text | Required. For example `task_01` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/tasks/task_01" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/cases/{id}/pins

Pin an event, a query or a saved query.

- Permission: `cases:write`.
- Audit action: `case.add_pin`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/pins" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/cases/{id}/pins/{pin_id}

Remove one pin from a case.

- Permission: `cases:write`.
- Audit action: `case.delete_pin`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `pin_id` | path | text | Required. For example `pin_01` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/pins/pin_01" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/cases/{id}/timeline

The timeline of a case, oldest first.

- Permission: `cases:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/timeline" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/cases/{id}/export

The case as a Markdown or JSON document.

- Permission: `cases:read`.
- Audit action: `case.export`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `format` | query | text | Default `markdown` |
| `download` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/export" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/cases/{id}/merge

Merge another case into this one. The body holds `source`, the id of the case to merge in.

- Permission: `cases:write`.
- Audit action: `case.merge`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `case_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `source` | body | JSON | Read by the handler |
| `source_id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/cases/case_01jf3q8z6m4k2v9x7c5b1n0d8a/merge" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
