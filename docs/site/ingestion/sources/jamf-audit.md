---
title: "Jamf audit events"
description: "Connect Jamf audit events to Trailgrep as source type jamf:audit, check a sample event and its normalized fields, and start from three example queries."
order: 40
---

# Jamf audit events

Jamf Platform audit events (`jamf:audit`).

Events of this source type are stored with `_type` set to `jamf:audit`. It is listed under Endpoint in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: read from `time`.

## Set up

1. Sign in to Jamf Account as an administrator and open **Integrations**. Create an
   integration scoped to the **platform environment** that holds your Jamf tenants.
2. Grant the integration exactly one permission: `audit:read`. It allows reading audit
   events and nothing else.
3. Copy the client ID and the client secret. The secret is shown once. Integrations
   expire after six months, so plan to replace the secret before then.
4. Copy the platform environment ID (a UUID) from the integration details panel, and
   note the region of the environment: `us`, `eu` or `apac`.
5. In Trailgrep add a pull source of type `jamf:audit` with the region, the environment
   ID, the client ID and the client secret.
6. Trailgrep asks for the audit sources `api-gateway`, `blueprints` and `ai-policy`. If your
   environment emits others, add them to the list of audit sources; the Jamf endpoint
   `GET /audit/v1/audit/sources` names them.
7. Trailgrep polls every few minutes and keeps its place between polls. The first poll
   reads the last 24 hours.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "auditId": "7d3f9b2a-5c1e-4a8b-9f2d-000000000001",
  "txId": "4b2c1d0e-8f7a-4e6b-bc5d-0000000000a1",
  "auditSource": "api-gateway",
  "auditType": "api.call",
  "orgId": "org-1a2b3c",
  "tenantId": null,
  "environmentId": "e77c1408-10c8-4007-b177-000000000001",
  "resourceId": null,
  "time": "2026-12-20T09:30:11.204Z",
  "actor": {
    "id": "auth0|5f3a2b1c9d8e7f6a5b4c3d2e",
    "kind": "user",
    "displayName": "erin@example.com"
  },
  "requestContext": {
    "method": "POST",
    "path": "/api/v1/blueprints",
    "route": "/api/v1/blueprints",
    "remoteIp": "198.51.100.42",
    "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
  }
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `api.call`, `blueprint.created` |
| `ecs.event.outcome` | `unknown` |
| `ecs.event.provider` | `api-gateway`, `blueprints` |
| `ecs.http.request.method` | `POST`, `DELETE` |
| `ecs.resource.name` | `bp-001` |
| `ecs.resource.type` | `blueprint` |
| `ecs.source.ip` | `198.51.100.42`, `203.0.113.19` |
| `ecs.url.path` | `/api/v1/blueprints`, `/devices/v1/devices/0f6d5c4b-1111-4222-8333-000000000003` |
| `ecs.user.email` | `erin@example.com` |
| `ecs.user.id` | `auth0\|5f3a2b1c9d8e7f6a5b4c3d2e`, `49d3ef33-24a9-4936-bda1-000000000003` |
| `ecs.user.name` | `erin@example.com`, `49d3ef33-24a9-4936-bda1-000000000003` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)`, `example-automation/1.4` |

## Example queries

Count `api.call` events by `requestContext.remoteIp`.

```query
_type=jamf:audit auditType=api.call | stats count() by requestContext.remoteIp
```

See what one user did, counted by action.

```query
_type=jamf:audit ecs.user.name=49d3ef33-24a9-4936-bda1-000000000003 | stats count() by ecs.event.action
```

Count events by action.

```query
_type=jamf:audit | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
