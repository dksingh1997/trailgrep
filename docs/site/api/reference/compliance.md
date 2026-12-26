---
title: "Compliance packs"
description: "List the compliance packs, build their evidence for a period and install one as a report."
order: 23
---

# Compliance packs

This page lists the 5 endpoints that `trailgrep/api/routes/compliance.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Compliance evidence](../../compliance/index.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/compliance/packs` | `dashboards:read` | List the packs. |
| `GET` | `/v1/compliance/packs/{id}` | `dashboards:read` | One pack: controls and their evidence items. |
| `GET` | `/v1/compliance/packs/{id}/evidence` | `dashboards:read` | Build the evidence for a period. |
| `POST` | `/v1/compliance/packs/{id}/evidence` | `dashboards:read` | The same, with the options in a JSON body. |
| `POST` | `/v1/compliance/packs/{id}/install` | `dashboards:write` | Create a scheduled report from the pack. |

## GET /v1/compliance/packs

List the packs. A pack whose file is wrong is listed with `status: "invalid"` and the `reason`; `invalid` counts them.

- Permission: `dashboards:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/compliance/packs" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/compliance/packs/{id}

One pack: controls and their evidence items.

- Permission: `dashboards:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `soc2` |

```bash
curl \
  "http://127.0.0.1:8280/v1/compliance/packs/soc2" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/compliance/packs/{id}/evidence

Build the evidence for a period.

- Permission: `dashboards:read`.
- Audit action: `compliance.evidence`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `soc2` |

```bash
curl \
  "http://127.0.0.1:8280/v1/compliance/packs/soc2/evidence" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/compliance/packs/{id}/evidence

The same, with the options in a JSON body.

- Permission: `dashboards:read`.
- Audit action: `compliance.evidence`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `soc2` |
| `range` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/compliance/packs/soc2/evidence" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/compliance/packs/{id}/install

Create a scheduled report from the pack.

- Permission: `dashboards:write`.
- Audit action: `compliance.install`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `soc2` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/compliance/packs/soc2/install" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
