---
title: "Collect and push"
description: "Manage storage accounts, index rules, collect rules and backfills, and push events over HTTP."
order: 14
---

# Collect and push

This page lists the 32 endpoints that `trailgrep/api/routes/collect.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Index rules](../../ingestion/index-rules.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/storage-accounts` | `connections:read` | List storage accounts. |
| `POST` | `/v1/storage-accounts` | `connections:write` | Create a storage account. |
| `POST` | `/v1/storage-accounts/link` | `connections:write` | External ID, launch link, Terraform, CLI. |
| `POST` | `/v1/storage-accounts/test` | `connections:write` | Verify a role and its external ID before anything is saved: the `test` request that `POST /v1/storage-accounts/link` hands out. |
| `GET` | `/v1/storage-accounts/{id}` | `connections:read` | Read one storage account. |
| `PUT` | `/v1/storage-accounts/{id}` | `connections:write` | Replace a storage account. |
| `DELETE` | `/v1/storage-accounts/{id}` | `connections:write` | Delete a storage account. |
| `POST` | `/v1/storage-accounts/{id}/test` | `connections:write` | The access checks of a saved account. |
| `GET` | `/v1/index-rules` | `connections:read` | List index rules. |
| `POST` | `/v1/index-rules` | `connections:write` | Create an index rule. |
| `POST` | `/v1/index-rules/preview` | `connections:write` | Show which objects a draft index rule matches and how their first events parse. |
| `GET` | `/v1/index-rules/{id}` | `connections:read` | Read one index rule. |
| `PUT` | `/v1/index-rules/{id}` | `connections:write` | Replace an index rule. |
| `DELETE` | `/v1/index-rules/{id}` | `connections:write` | Delete an index rule. |
| `GET` | `/v1/collect-rules` | `connections:read` | List collect rules. |
| `POST` | `/v1/collect-rules` | `connections:write` | Create a collect rule. |
| `GET` | `/v1/collect-rules/{id}` | `connections:read` | Read one collect rule. |
| `PUT` | `/v1/collect-rules/{id}` | `connections:write` | Replace a collect rule. |
| `DELETE` | `/v1/collect-rules/{id}` | `connections:write` | Delete a collect rule. |
| `GET` | `/v1/backfills` | `connections:read` | List backfills. |
| `POST` | `/v1/backfills` | `connections:write` | Start a backfill of an index rule. |
| `POST` | `/v1/backfills/estimate` | `connections:write` | Estimate the objects, GB and time of a backfill before starting one. |
| `GET` | `/v1/backfills/{id}` | `connections:read` | Read one backfill. |
| `DELETE` | `/v1/backfills/{id}` | `connections:write` | Cancel a backfill. |
| `POST` | `/v1/collect/http/{receiver_id}` | The receiver's own token | Answers 200 with `{"accepted", "rejected", "received", "errors"}` once the events are stored. |
| `POST` | `/services/collector` | The receiver's own token | Splunk HEC events; the same receiver as `/services/collector/event`. |
| `POST` | `/services/collector/event` | The receiver's own token | Splunk HEC events (also /services/collector). |
| `POST` | `/services/collector/event/1.0` | The receiver's own token | Splunk HEC events; the same receiver as `/services/collector/event`. |
| `POST` | `/services/collector/raw` | The receiver's own token | Splunk HEC raw lines. |
| `POST` | `/services/collector/raw/1.0` | The receiver's own token | Splunk HEC raw lines; the same receiver as `/services/collector/raw`. |
| `GET` | `/services/collector/health` | The receiver's own token | Splunk HEC health check: answers in HEC's own format when the receiver is ready. |
| `GET` | `/services/collector/health/1.0` | The receiver's own token | Splunk HEC health check; the same as `/services/collector/health`. |

## GET /v1/storage-accounts

List storage accounts.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/storage-accounts" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/storage-accounts

Create a storage account.

- Permission: `connections:write`.
- Audit action: `storage_account.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/storage-accounts" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/storage-accounts/link

External ID, launch link, Terraform, CLI.

- Permission: `connections:write`.
- Audit action: `storage_account.link`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/storage-accounts/link" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/storage-accounts/test

Verify a role and its external ID before anything is saved: the `test` request that `POST /v1/storage-accounts/link` hands out.

- Permission: `connections:write`.
- Audit action: `POST /v1/storage-accounts/test` (the default for a write).

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/storage-accounts/test" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/storage-accounts/{id}

Read one storage account.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sa_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/storage-accounts/sa_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/storage-accounts/{id}

Replace a storage account.

- Permission: `connections:write`.
- Audit action: `storage_account.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sa_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/storage-accounts/sa_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/storage-accounts/{id}

Delete a storage account.

- Permission: `connections:write`.
- Audit action: `storage_account.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sa_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/storage-accounts/sa_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/storage-accounts/{id}/test

The access checks of a saved account.

- Permission: `connections:write`.
- Audit action: `POST /v1/storage-accounts/{id}/test` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sa_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/storage-accounts/sa_01jf3q8z6m4k2v9x7c5b1n0d8a/test" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/index-rules

List index rules.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `storage_account_id` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/index-rules" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/index-rules

Create an index rule.

- Permission: `connections:write`.
- Audit action: `index_rule.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/index-rules" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/index-rules/preview

Show which objects a draft index rule matches and how their first events parse. Nothing is saved.

- Permission: `connections:write`.
- Audit action: `POST /v1/index-rules/preview` (the default for a write).

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/index-rules/preview" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/index-rules/{id}

Read one index rule.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `ir_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/index-rules/ir_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/index-rules/{id}

Replace an index rule.

- Permission: `connections:write`.
- Audit action: `index_rule.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `ir_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/index-rules/ir_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/index-rules/{id}

Delete an index rule.

- Permission: `connections:write`.
- Audit action: `index_rule.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `ir_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/index-rules/ir_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/collect-rules

List collect rules.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `mode` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/collect-rules" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/collect-rules

Create a collect rule.

- Permission: `connections:write`.
- Audit action: `collect_rule.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/collect-rules" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/collect-rules/{id}

Read one collect rule.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `cr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/collect-rules/cr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/collect-rules/{id}

Replace a collect rule.

- Permission: `connections:write`.
- Audit action: `collect_rule.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `cr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/collect-rules/cr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/collect-rules/{id}

Delete a collect rule.

- Permission: `connections:write`.
- Audit action: `collect_rule.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `cr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/collect-rules/cr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/backfills

List backfills.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/backfills" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/backfills

Start a backfill of an index rule.

- Permission: `connections:write`.
- Audit action: `backfill.start`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/backfills" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/backfills/estimate

Estimate the objects, GB and time of a backfill before starting one.

- Permission: `connections:write`.
- Audit action: `backfill.estimate`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/backfills/estimate" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/backfills/{id}

Read one backfill.

- Permission: `connections:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `bf_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/backfills/bf_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## DELETE /v1/backfills/{id}

Cancel a backfill. It stops after the object being read.

- Permission: `connections:write`.
- Audit action: `backfill.cancel`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `bf_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/backfills/bf_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/collect/http/{receiver_id}

Answers 200 with `{"accepted", "rejected", "received", "errors"}` once the events are stored. A request that cannot be accepted at all gets the API's error body.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `receiver_id` | path | text | Required. For example `cr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/collect/http/cr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /services/collector

Splunk HEC events; the same receiver as `/services/collector/event`.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/services/collector" \
  -H "Authorization: Splunk $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /services/collector/event

Splunk HEC events (also /services/collector).

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/services/collector/event" \
  -H "Authorization: Splunk $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /services/collector/event/1.0

Splunk HEC events; the same receiver as `/services/collector/event`.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/services/collector/event/1.0" \
  -H "Authorization: Splunk $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /services/collector/raw

Splunk HEC raw lines.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/services/collector/raw" \
  -H "Authorization: Splunk $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /services/collector/raw/1.0

Splunk HEC raw lines; the same receiver as `/services/collector/raw`.

- Permission: The receiver's own token.
- Exempt from the browser CSRF check.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/services/collector/raw/1.0" \
  -H "Authorization: Splunk $RECEIVER_TOKEN" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /services/collector/health

Splunk HEC health check: answers in HEC's own format when the receiver is ready.

- Permission: The receiver's own token.

```bash
curl \
  "http://127.0.0.1:8280/services/collector/health"
```

## GET /services/collector/health/1.0

Splunk HEC health check; the same as `/services/collector/health`.

- Permission: The receiver's own token.

```bash
curl \
  "http://127.0.0.1:8280/services/collector/health/1.0"
```
