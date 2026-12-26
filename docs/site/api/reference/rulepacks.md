---
title: "Rule packs"
description: "List the rule packs shipped with Trailgrep and install or upgrade one."
order: 17
---

# Rule packs

This page lists the 7 endpoints that `trailgrep/api/routes/rulepacks.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Rule packs](../../detections/rule-packs.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/rule-packs` | `rules:read` | Every pack with its installation state. |
| `GET` | `/v1/rule-packs/{id}` | `rules:read` | One pack and a summary of each of its rules. |
| `POST` | `/v1/rule-packs/{id}/install` | `rules:write` | Install or upgrade a rule pack. |
| `POST` | `/v1/rule-packs/{id}/status` | `rules:write` | Turn a whole pack on, back to staging, or pause it. |
| `GET` | `/v1/rule-packs/{id}/maintenance-windows` | `rules:read` | ?ended=true adds the ones that are over. |
| `POST` | `/v1/rule-packs/{id}/maintenance-windows` | `rules:write` | Maintenance windows a rule pack. |
| `DELETE` | `/v1/rule-packs/{id}/maintenance-windows/{wid}` | `rules:write` | Delete a maintenance window. |

## GET /v1/rule-packs

Every pack with its installation state.

- Permission: `rules:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/rule-packs" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/rule-packs/{id}

One pack and a summary of each of its rules.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws` |

```bash
curl \
  "http://127.0.0.1:8280/v1/rule-packs/aws" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/rule-packs/{id}/install

Install or upgrade a rule pack. The body may hold `status` and `force`.

- Permission: `rules:write`.
- Audit action: `rule_pack.install`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws` |
| `status` | body | JSON | Read by the handler |
| `force` | body | JSON | Read by the handler |
| `activate` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rule-packs/aws/install" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/rule-packs/{id}/status

Turn a whole pack on, back to staging, or pause it.

- Permission: `rules:write`.
- Audit action: `rule_pack.status`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws` |
| `status` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rule-packs/aws/status" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/rule-packs/{id}/maintenance-windows

?ended=true adds the ones that are over.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws` |
| `ended` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/rule-packs/aws/maintenance-windows" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/rule-packs/{id}/maintenance-windows

Maintenance windows a rule pack.

- Permission: `rules:write`.
- Audit action: `rule_pack.mute`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rule-packs/aws/maintenance-windows" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/rule-packs/{id}/maintenance-windows/{wid}

Delete a maintenance window.

- Permission: `rules:write`.
- Audit action: `rule_pack.unmute`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws` |
| `wid` | path | text | Required. For example `example` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/rule-packs/aws/maintenance-windows/example" \
  -H "Authorization: Bearer $API_KEY"
```
