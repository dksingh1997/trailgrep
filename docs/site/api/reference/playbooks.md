---
title: "Response playbooks"
description: "Store response playbooks, run or dry-run one, and approve, reject or cancel a run."
order: 24
---

# Response playbooks

This page lists the 18 endpoints that `trailgrep/api/routes/playbooks.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Response playbooks](../../respond/index.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/playbooks` | `settings:read` or `alerts:write` | List playbooks. |
| `POST` | `/v1/playbooks` | `settings:write` | Create a playbook. |
| `GET` | `/v1/playbooks/actions` | `settings:read` or `alerts:write` | The actions a step can name, with their risk,. |
| `GET` | `/v1/playbooks/templates` | `settings:read` or `alerts:write` | The playbooks that ship as starting points, such as "Contain a compromised host". |
| `GET` | `/v1/playbooks/settings` | `settings:read` or `alerts:write` | The off switch and the approval expiry, with the `version` of these settings to send back with a change: 0 while nothing was ever changed. |
| `PUT` | `/v1/playbooks/settings` | `settings:write` | Switch all response actions off or on (`enabled`, with an optional `reason`), or change how long a run may wait for approval (`approval_expiry_hours`, 1 to 720). |
| `GET` | `/v1/playbooks/{id}` | `settings:read` or `alerts:write` | One playbook; secrets are shown as markers. |
| `PUT` | `/v1/playbooks/{id}` | `settings:write` | Replace a playbook. |
| `PATCH` | `/v1/playbooks/{id}` | `settings:write` | Change a playbook. |
| `DELETE` | `/v1/playbooks/{id}` | `settings:write` | Delete a playbook and cancel its runs that have not finished. |
| `POST` | `/v1/playbooks/{id}/run` | `alerts:write` | Ask for a run. |
| `POST` | `/v1/playbooks/{id}/dry-run` | `alerts:write` | Show every step as it would be sent for this alert and input. |
| `GET` | `/v1/playbooks/{id}/runs` | `alerts:read` | The runs of one playbook, newest first. |
| `GET` | `/v1/playbook-runs` | `alerts:read` | The runs of all playbooks, newest first. |
| `GET` | `/v1/playbook-runs/{id}` | `alerts:read` | One run with every step and what it sent. |
| `POST` | `/v1/playbook-runs/{id}/approve` | `settings:write` | Approve a waiting run. |
| `POST` | `/v1/playbook-runs/{id}/reject` | `settings:write` | Reject a waiting run. |
| `POST` | `/v1/playbook-runs/{id}/cancel` | `alerts:write` | Stop a run that has not finished. |

## GET /v1/playbooks

List playbooks. Query parameters: `q`, `trigger`, `enabled`, `limit`, `offset`.

- Permission: `settings:read` or `alerts:write`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `trigger` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `offset` | query | integer | Optional |
| `cursor` | query | integer | Default `0` |
| `enabled` | query | boolean | Optional |
| `q` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/playbooks" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/playbooks

Create a playbook.

- Permission: `settings:write`.
- Audit action: `playbook.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/playbooks" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/playbooks/actions

The actions a step can name, with their risk,.

- Permission: `settings:read` or `alerts:write`.

```bash
curl \
  "http://127.0.0.1:8280/v1/playbooks/actions" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/playbooks/templates

The playbooks that ship as starting points, such as "Contain a compromised host". Each has a `playbook` to send to `POST /v1/playbooks` once the settings listed in `fill_in` are your own. Nothing runs until you create a playbook from one.

- Permission: `settings:read` or `alerts:write`.

```bash
curl \
  "http://127.0.0.1:8280/v1/playbooks/templates" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/playbooks/settings

The off switch and the approval expiry, with the `version` of these settings to send back with a change: 0 while nothing was ever changed.

- Permission: `settings:read` or `alerts:write`.

```bash
curl \
  "http://127.0.0.1:8280/v1/playbooks/settings" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/playbooks/settings

Switch all response actions off or on (`enabled`, with an optional `reason`), or change how long a run may wait for approval (`approval_expiry_hours`, 1 to 720). A key that is not sent keeps the value that is stored when the change is written, so two changes of different keys at the same moment both hold. With `version` (the one `GET` gave, 0 while nothing was ever changed) the change is made only while the settings are still at that version; otherwise the answer is 409 `version_conflict` and nothing is stored.

- Permission: `settings:write`.
- Audit action: `PUT /v1/playbooks/settings` (the default for a write).

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/playbooks/settings" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/playbooks/{id}

One playbook; secrets are shown as markers.

- Permission: `settings:read` or `alerts:write`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `pb_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/playbooks/pb_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/playbooks/{id}

Replace a playbook.

- Permission: `settings:write`.
- Audit action: `playbook.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `pb_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/playbooks/pb_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PATCH /v1/playbooks/{id}

Change a playbook. Only the keys that are sent change.

- Permission: `settings:write`.
- Audit action: `playbook.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `pb_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/playbooks/pb_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/playbooks/{id}

Delete a playbook and cancel its runs that have not finished.

- Permission: `settings:write`.
- Audit action: `playbook.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `pb_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/playbooks/pb_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/playbooks/{id}/run

Ask for a run. Low-risk steps run at once; the run waits at the first step that needs approval. `dry_run: true` shows what it would send and sends nothing.

- Permission: `alerts:write`.
- Audit action: `POST /v1/playbooks/{id}/run` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `pb_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `alert_id` | body | JSON | Read by the handler |
| `dry_run` | body | JSON | Read by the handler |
| `input` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/playbooks/pb_01jf3q8z6m4k2v9x7c5b1n0d8a/run" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/playbooks/{id}/dry-run

Show every step as it would be sent for this alert and input. Sends nothing and records no run. A step that cannot be built has the status `error`.

- Permission: `alerts:write`.
- Audit action: `POST /v1/playbooks/{id}/dry-run` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `pb_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `alert_id` | body | JSON | Read by the handler |
| `input` | body | JSON | Read by the handler |
| `dry_run` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/playbooks/pb_01jf3q8z6m4k2v9x7c5b1n0d8a/dry-run" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/playbooks/{id}/runs

The runs of one playbook, newest first. `status` and `alert_id` narrow the list.

- Permission: `alerts:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `pb_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `status` | query | text | Optional |
| `alert_id` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/playbooks/pb_01jf3q8z6m4k2v9x7c5b1n0d8a/runs" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/playbook-runs

The runs of all playbooks, newest first. `playbook_id`, `status` and `alert_id` narrow the list.

- Permission: `alerts:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `playbook_id` | query | text | Optional |
| `status` | query | text | Optional |
| `alert_id` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/playbook-runs" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/playbook-runs/{id}

One run with every step and what it sent.

- Permission: `alerts:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `run_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/playbook-runs/run_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/playbook-runs/{id}/approve

Approve a waiting run. Refused for the person who asked for it, for someone who already approved it, and for a run that has expired.

- Permission: `settings:write`.
- Audit action: `POST /v1/playbook-runs/{id}/approve` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `run_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/playbook-runs/run_01jf3q8z6m4k2v9x7c5b1n0d8a/approve" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/playbook-runs/{id}/reject

Reject a waiting run. Its remaining steps are skipped.

- Permission: `settings:write`.
- Audit action: `POST /v1/playbook-runs/{id}/reject` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `run_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/playbook-runs/run_01jf3q8z6m4k2v9x7c5b1n0d8a/reject" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/playbook-runs/{id}/cancel

Stop a run that has not finished. A step that is being sent is not interrupted.

- Permission: `alerts:write`.
- Audit action: `POST /v1/playbook-runs/{id}/cancel` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `run_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/playbook-runs/run_01jf3q8z6m4k2v9x7c5b1n0d8a/cancel" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
