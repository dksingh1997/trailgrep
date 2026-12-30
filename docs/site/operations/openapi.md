---
title: "OpenAPI document"
description: "Fetch the OpenAPI 3 description of the Trailgrep API, know what it holds, and see which endpoints still lack a written summary."
order: 16
---

# OpenAPI document

The server describes its own API as an OpenAPI 3 document. It is built from the routes the running server registered, so it names every endpoint that exists and none that does not. This page is generated from the same routes by `trailgrep.api.docgen`; do not edit it by hand.

## The shortest example

```bash
curl "http://127.0.0.1:8280/v1/openapi.json" \
  -H "Authorization: Bearer $API_KEY" -o trailgrep-openapi.json
```

Any signed-in caller may read `GET /v1/openapi.json`. The document has 338 operations in 25 groups. It was not fetched from a running server for this page; the numbers below are read from the route table.

## What the document holds

| Part | Where it comes from |
|---|---|
| Paths and methods | The routes the server registered |
| `x-permission` | The permissions the route asks for; any one of them is enough. An empty list with `x-public` false means any signed-in caller |
| `x-public` | True for a route that needs no sign-in, such as a push receiver, which checks its own token |
| `x-audit-action` | The action recorded in the audit log for a successful call, when the route names one |
| `x-csrf-exempt` | True for a route that skips the browser CSRF check |
| `x-max-body-bytes` | The largest body the route accepts, when the route declares its own limit |
| `summary` and `description` | The handler's docstring. Without one: the route's line in the table of `trailgrep.api.docgen`, then its line in the docstring of its route module, then words worked out from the method and the path |
| `x-summary-source` | Which of those four the summary came from: `handler`, `table`, `module` or `path` |
| Parameters | Path parameters from the route pattern, query parameters from the names the handler reads |
| `x-trailgrep-summaries` | At the top of the document: the counts in the next section |

## Summaries by source

150 of the 338 handlers have a docstring of their own. The other 188 fall back to a line written elsewhere, and 48 of those have no written line at all, so their summary is worked out from the method and the path.

| Group | Endpoints | Handler docstring | Table in docgen | Module docstring | Worked out from the path |
|---|---|---|---|---|---|
| [Query](../api/reference/query.md) | 13 | 10 | 3 | 0 | 0 |
| [Saved queries](../api/reference/saved.md) | 6 | 4 | 2 | 0 | 0 |
| [Indexes](../api/reference/indexes.md) | 6 | 1 | 0 | 0 | 5 |
| [Connections](../api/reference/connections.md) | 25 | 6 | 7 | 12 | 0 |
| [Collect and push](../api/reference/collect.md) | 32 | 2 | 9 | 4 | 17 |
| [Lookup tables](../api/reference/lookups.md) | 10 | 10 | 0 | 0 | 0 |
| [Rules, alerts and sinks](../api/reference/detections.md) | 43 | 23 | 3 | 8 | 9 |
| [Rule packs](../api/reference/rulepacks.md) | 7 | 1 | 1 | 3 | 2 |
| [Translation](../api/reference/translate.md) | 2 | 0 | 2 | 0 | 0 |
| [Cases](../api/reference/cases.md) | 20 | 1 | 11 | 7 | 1 |
| [Entities](../api/reference/entities.md) | 7 | 2 | 1 | 4 | 0 |
| [Dashboards](../api/reference/dashboards.md) | 15 | 3 | 0 | 11 | 1 |
| [Scheduled reports](../api/reference/reports.md) | 12 | 1 | 7 | 4 | 0 |
| [Compliance packs](../api/reference/compliance.md) | 5 | 1 | 0 | 4 | 0 |
| [Response playbooks](../api/reference/playbooks.md) | 18 | 10 | 0 | 8 | 0 |
| [Health](../api/reference/health.md) | 8 | 0 | 0 | 8 | 0 |
| [Usage](../api/reference/sysindex.md) | 3 | 3 | 0 | 0 | 0 |
| [Administration](../api/reference/admin.md) | 40 | 14 | 13 | 0 | 13 |
| [Sign-in and identity](../api/reference/auth.md) | 23 | 22 | 0 | 1 | 0 |
| [AI analyst](../api/reference/agent.md) | 5 | 1 | 1 | 3 | 0 |
| [MCP endpoint](../api/reference/mcp.md) | 3 | 3 | 0 | 0 | 0 |
| [Status and Home](../api/reference/core.md) | 8 | 8 | 0 | 0 | 0 |
| [Demo data](../api/reference/demo.md) | 3 | 0 | 2 | 1 | 0 |
| [intake](../api/reference/intake.md) | 18 | 18 | 0 | 0 | 0 |
| [lifecycle](../api/reference/lifecycle.md) | 6 | 6 | 0 | 0 | 0 |
| Total | 338 | 150 | 62 | 78 | 48 |

## Endpoints without a written summary

These 48 endpoints have no docstring and no line in a table. The summary in the document is a guess from the method and the path. A docstring on the handler replaces it.

| Method | Path | Route module | Summary in the document |
|---|---|---|---|
| `GET` | `/v1/indexes` | `indexes` | List indexes. |
| `POST` | `/v1/indexes` | `indexes` | Create an index. |
| `GET` | `/v1/indexes/{name}` | `indexes` | Read one index. |
| `PATCH` | `/v1/indexes/{name}` | `indexes` | Change an index. |
| `DELETE` | `/v1/indexes/{name}` | `indexes` | Delete an index. |
| `GET` | `/v1/storage-accounts` | `collect` | List storage accounts. |
| `POST` | `/v1/storage-accounts` | `collect` | Create a storage account. |
| `GET` | `/v1/storage-accounts/{id}` | `collect` | Read one storage account. |
| `PUT` | `/v1/storage-accounts/{id}` | `collect` | Replace a storage account. |
| `DELETE` | `/v1/storage-accounts/{id}` | `collect` | Delete a storage account. |
| `GET` | `/v1/index-rules` | `collect` | List index rules. |
| `POST` | `/v1/index-rules` | `collect` | Create an index rule. |
| `GET` | `/v1/index-rules/{id}` | `collect` | Read one index rule. |
| `PUT` | `/v1/index-rules/{id}` | `collect` | Replace an index rule. |
| `DELETE` | `/v1/index-rules/{id}` | `collect` | Delete an index rule. |
| `GET` | `/v1/collect-rules` | `collect` | List collect rules. |
| `POST` | `/v1/collect-rules` | `collect` | Create a collect rule. |
| `GET` | `/v1/collect-rules/{id}` | `collect` | Read one collect rule. |
| `PUT` | `/v1/collect-rules/{id}` | `collect` | Replace a collect rule. |
| `DELETE` | `/v1/collect-rules/{id}` | `collect` | Delete a collect rule. |
| `GET` | `/v1/backfills` | `collect` | List backfills. |
| `GET` | `/v1/backfills/{id}` | `collect` | Read one backfill. |
| `POST` | `/v1/rules` | `detections` | Create a rule. |
| `DELETE` | `/v1/rules/{id}` | `detections` | Delete a rule. |
| `GET` | `/v1/rules/{id}/overrides` | `detections` | List overrides. |
| `GET` | `/v1/alerts/{id}` | `detections` | Read one alert. |
| `GET` | `/v1/sinks` | `detections` | List sinks. |
| `POST` | `/v1/sinks` | `detections` | Create a sink. |
| `GET` | `/v1/sinks/{id}` | `detections` | Read one sink. |
| `PUT` | `/v1/sinks/{id}` | `detections` | Replace a sink. |
| `DELETE` | `/v1/sinks/{id}` | `detections` | Delete a sink. |
| `POST` | `/v1/rule-packs/{id}/maintenance-windows` | `rulepacks` | Maintenance windows a rule pack. |
| `DELETE` | `/v1/rule-packs/{id}/maintenance-windows/{wid}` | `rulepacks` | Delete a maintenance window. |
| `DELETE` | `/v1/cases/{id}` | `cases` | Delete a case. |
| `DELETE` | `/v1/dashboards/{id}` | `dashboards` | Delete a dashboard. |
| `GET` | `/v1/users` | `admin` | List users. |
| `POST` | `/v1/users` | `admin` | Create a user. |
| `GET` | `/v1/users/{id}` | `admin` | Read one user. |
| `PATCH` | `/v1/users/{id}` | `admin` | Change a user. |
| `DELETE` | `/v1/users/{id}` | `admin` | Delete a user. |
| `GET` | `/v1/roles` | `admin` | List roles. |
| `POST` | `/v1/roles` | `admin` | Create a role. |
| `GET` | `/v1/roles/{id}` | `admin` | Read one role. |
| `PUT` | `/v1/roles/{id}` | `admin` | Replace a role. |
| `DELETE` | `/v1/roles/{id}` | `admin` | Delete a role. |
| `GET` | `/v1/settings` | `admin` | List settings. |
| `GET` | `/v1/settings/{name}` | `admin` | Read one setting. |
| `DELETE` | `/v1/settings/{name}` | `admin` | Delete a setting. |

## Limits

- The document has no request or response schemas. Handlers do not declare them, so every body is described as a JSON object and the fields a handler reads are listed by name only. A generated client gets paths, parameters, security and the error shape right and treats bodies as free-form.
- The document describes the server that answers. A route module that failed to load at start is absent from it; the start-up text names such modules.
- The document is not served without a sign-in.
- The reference pages under [REST API reference](../api/reference/index.md) are generated from the same routes and say the same in prose.
