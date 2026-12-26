---
title: "MCP endpoint"
description: "Send Model Context Protocol requests to the server."
order: 30
---

# MCP endpoint

This page lists the 3 endpoints that `trailgrep/api/routes/mcp.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [MCP server](../../ai/mcp.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `POST` | `/mcp` | `agents:use` | One JSON-RPC request or notification. |
| `GET` | `/mcp` | `agents:use` | 405 for GET and DELETE, with `Allow: POST`. |
| `DELETE` | `/mcp` | `agents:use` | 405 for GET and DELETE, with `Allow: POST`. |

## POST /mcp

One JSON-RPC request or notification. A request is answered with one JSON object; a notification with 202 and no body.

- Permission: `agents:use`.
- Audit action: `POST /mcp` (the default for a write).
- Exempt from the browser CSRF check.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/mcp" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /mcp

405 for GET and DELETE, with `Allow: POST`.

- Permission: `agents:use`.

```bash
curl \
  "http://127.0.0.1:8280/mcp" \
  -H "Authorization: Bearer $API_KEY"
```

## DELETE /mcp

405 for GET and DELETE, with `Allow: POST`.

- Permission: `agents:use`.
- Audit action: `DELETE /mcp` (the default for a write).
- Exempt from the browser CSRF check.

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/mcp" \
  -H "Authorization: Bearer $API_KEY"
```
