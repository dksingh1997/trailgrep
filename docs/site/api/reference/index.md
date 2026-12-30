---
title: "REST API reference"
description: "Find every endpoint of the Trailgrep API by area, with its method, path and permission."
order: 1
---

# REST API reference

The API has 339 endpoints in 25 groups. Each group below is one page, generated from the routes the server registers, so a page cannot name an endpoint that does not exist.

Read [authentication](../authentication.md), [errors](../errors.md), [paging](../paging.md), [rate limits](../rate-limits.md) and [idempotency](../idempotency.md) first: they apply to every endpoint.

| Group | Endpoints | What it covers |
|---|---|---|
| [Query](query.md) | 13 | Run, validate, export and schedule queries over the API. |
| [Saved queries](saved.md) | 6 | Store, list, change and delete saved queries over the API. |
| [Indexes](indexes.md) | 6 | List, create, change and delete indexes, and read an index's fields. |
| [Connections](connections.md) | 25 | Browse the source catalog and create, test, pause and rotate connections. |
| [Collect and push](collect.md) | 32 | Manage storage accounts, index rules, collect rules and backfills, and push events over HTTP. |
| [Lookup tables](lookups.md) | 10 | Create, replace, append to, roll back and refresh lookup tables. |
| [Rules, alerts and sinks](detections.md) | 43 | Manage detection rules, exceptions, alerts and alert destinations. |
| [Rule packs](rulepacks.md) | 7 | List the rule packs shipped with Trailgrep and install or upgrade one. |
| [Translation](translate.md) | 2 | Translate a query from another language and convert Sigma rules. |
| [Cases](cases.md) | 20 | Open cases, link alerts, add notes, tasks and pins, and export a case. |
| [Entities](entities.md) | 7 | Search entities, read an entity page and its timeline, and keep notes and a watchlist. |
| [Dashboards](dashboards.md) | 15 | Store, run, clone, export and import dashboards, and install the built-in ones. |
| [Scheduled reports](reports.md) | 12 | Store, preview and run scheduled reports, and read the output of their runs. |
| [Compliance packs](compliance.md) | 5 | List the compliance packs, build their evidence for a period and install one as a report. |
| [Response playbooks](playbooks.md) | 18 | Store response playbooks, run or dry-run one, and approve, reject or cancel a run. |
| [Health](health.md) | 8 | Read the health of sources, rules, sinks, the engine, ingest and storage. |
| [Usage](sysindex.md) | 3 | Read usage roll-ups and the cost estimate. |
| [Administration](admin.md) | 40 | Manage users, roles, API keys, settings, single sign-on, sessions, and read the audit log and usage. |
| [Sign-in and identity](auth.md) | 23 | Sign in, sign out, read the caller's identity and permissions, and reach the SCIM endpoints. |
| [AI analyst](agent.md) | 5 | Start a triage or an investigation run and read earlier runs. |
| [MCP endpoint](mcp.md) | 3 | Send Model Context Protocol requests to the server. |
| [Status and Home](core.md) | 9 | Check liveness, read the server status, load the Home page data, scrape the metrics and fetch the OpenAPI document. |
| [Demo data](demo.md) | 3 | Load, inspect and remove the demo data set. |
| [intake](intake.md) | 18 |  |
| [lifecycle](lifecycle.md) | 6 |  |

## Every endpoint

| Method | Path | Permission | Page |
|---|---|---|---|
| `POST` | `/v1/query` | `query:run` | [Query](query.md) |
| `POST` | `/v1/query/validate` | `query:run` | [Query](query.md) |
| `POST` | `/v1/query/suggest` | `query:run` | [Query](query.md) |
| `POST` | `/v1/query/histogram` | `query:run` | [Query](query.md) |
| `POST` | `/v1/query/export` | `query:run` | [Query](query.md) |
| `GET` | `/v1/query/context` | `query:run` | [Query](query.md) |
| `GET` | `/v1/query/tail` | `query:run` | [Query](query.md) |
| `POST` | `/v1/query/tail` | `query:run` | [Query](query.md) |
| `POST` | `/v1/query/jobs` | `query:run` | [Query](query.md) |
| `GET` | `/v1/query/jobs` | `query:run` | [Query](query.md) |
| `GET` | `/v1/query/jobs/{id}` | `query:run` | [Query](query.md) |
| `DELETE` | `/v1/query/jobs/{id}` | `query:run` | [Query](query.md) |
| `GET` | `/v1/query/history` | `query:run` | [Query](query.md) |
| `GET` | `/v1/saved-queries` | `dashboards:read` | [Saved queries](saved.md) |
| `POST` | `/v1/saved-queries` | `dashboards:write` | [Saved queries](saved.md) |
| `GET` | `/v1/saved-queries/{id}` | `dashboards:read` | [Saved queries](saved.md) |
| `PUT` | `/v1/saved-queries/{id}` | `dashboards:write` | [Saved queries](saved.md) |
| `DELETE` | `/v1/saved-queries/{id}` | `dashboards:write` | [Saved queries](saved.md) |
| `POST` | `/v1/saved-queries/{id}/take-ownership` | `dashboards:write` | [Saved queries](saved.md) |
| `GET` | `/v1/indexes` | `indexes:read` | [Indexes](indexes.md) |
| `POST` | `/v1/indexes` | `settings:write` | [Indexes](indexes.md) |
| `GET` | `/v1/indexes/{name}` | `indexes:read` | [Indexes](indexes.md) |
| `PATCH` | `/v1/indexes/{name}` | `settings:write` | [Indexes](indexes.md) |
| `DELETE` | `/v1/indexes/{name}` | `settings:write` | [Indexes](indexes.md) |
| `GET` | `/v1/indexes/{name}/fields` | `query:run` | [Indexes](indexes.md) |
| `GET` | `/v1/sources` | `connections:read` | [Connections](connections.md) |
| `GET` | `/v1/sources/{id}` | `connections:read` | [Connections](connections.md) |
| `GET` | `/v1/sources/{id}/recipes` | `connections:read` | [Connections](connections.md) |
| `POST` | `/v1/connections/test` | `connections:write` | [Connections](connections.md) |
| `POST` | `/v1/connections/discover` | `connections:write` | [Connections](connections.md) |
| `POST` | `/v1/connections/preview` | `connections:write` | [Connections](connections.md) |
| `POST` | `/v1/connections/estimate` | `connections:write` | [Connections](connections.md) |
| `GET` | `/v1/connections` | `connections:read` | [Connections](connections.md) |
| `POST` | `/v1/connections` | `connections:write` | [Connections](connections.md) |
| `GET` | `/v1/connections/{id}` | `connections:read` | [Connections](connections.md) |
| `PUT` | `/v1/connections/{id}` | `connections:write` | [Connections](connections.md) |
| `DELETE` | `/v1/connections/{id}` | `connections:write` | [Connections](connections.md) |
| `GET` | `/v1/connections/{id}/health` | `connections:read` | [Connections](connections.md) |
| `GET` | `/v1/connections/{id}/rejects` | `connections:read` | [Connections](connections.md) |
| `DELETE` | `/v1/connections/{id}/rejects` | `connections:write` | [Connections](connections.md) |
| `POST` | `/v1/connections/{id}/pause` | `connections:write` | [Connections](connections.md) |
| `POST` | `/v1/connections/{id}/resume` | `connections:write` | [Connections](connections.md) |
| `POST` | `/v1/connections/{id}/rotate` | `connections:write` | [Connections](connections.md) |
| `GET` | `/v1/threat-feeds` | `lookups:read` | [Connections](connections.md) |
| `POST` | `/v1/threat-feeds` | `lookups:write` | [Connections](connections.md) |
| `POST` | `/v1/threat-feeds/test` | `lookups:write` | [Connections](connections.md) |
| `GET` | `/v1/threat-feeds/{id}` | `lookups:read` | [Connections](connections.md) |
| `PUT` | `/v1/threat-feeds/{id}` | `lookups:write` | [Connections](connections.md) |
| `DELETE` | `/v1/threat-feeds/{id}` | `lookups:write` | [Connections](connections.md) |
| `POST` | `/v1/threat-feeds/{id}/refresh` | `lookups:write` | [Connections](connections.md) |
| `GET` | `/v1/storage-accounts` | `connections:read` | [Collect and push](collect.md) |
| `POST` | `/v1/storage-accounts` | `connections:write` | [Collect and push](collect.md) |
| `POST` | `/v1/storage-accounts/link` | `connections:write` | [Collect and push](collect.md) |
| `POST` | `/v1/storage-accounts/test` | `connections:write` | [Collect and push](collect.md) |
| `GET` | `/v1/storage-accounts/{id}` | `connections:read` | [Collect and push](collect.md) |
| `PUT` | `/v1/storage-accounts/{id}` | `connections:write` | [Collect and push](collect.md) |
| `DELETE` | `/v1/storage-accounts/{id}` | `connections:write` | [Collect and push](collect.md) |
| `POST` | `/v1/storage-accounts/{id}/test` | `connections:write` | [Collect and push](collect.md) |
| `GET` | `/v1/index-rules` | `connections:read` | [Collect and push](collect.md) |
| `POST` | `/v1/index-rules` | `connections:write` | [Collect and push](collect.md) |
| `POST` | `/v1/index-rules/preview` | `connections:write` | [Collect and push](collect.md) |
| `GET` | `/v1/index-rules/{id}` | `connections:read` | [Collect and push](collect.md) |
| `PUT` | `/v1/index-rules/{id}` | `connections:write` | [Collect and push](collect.md) |
| `DELETE` | `/v1/index-rules/{id}` | `connections:write` | [Collect and push](collect.md) |
| `GET` | `/v1/collect-rules` | `connections:read` | [Collect and push](collect.md) |
| `POST` | `/v1/collect-rules` | `connections:write` | [Collect and push](collect.md) |
| `GET` | `/v1/collect-rules/{id}` | `connections:read` | [Collect and push](collect.md) |
| `PUT` | `/v1/collect-rules/{id}` | `connections:write` | [Collect and push](collect.md) |
| `DELETE` | `/v1/collect-rules/{id}` | `connections:write` | [Collect and push](collect.md) |
| `GET` | `/v1/backfills` | `connections:read` | [Collect and push](collect.md) |
| `POST` | `/v1/backfills` | `connections:write` | [Collect and push](collect.md) |
| `POST` | `/v1/backfills/estimate` | `connections:write` | [Collect and push](collect.md) |
| `GET` | `/v1/backfills/{id}` | `connections:read` | [Collect and push](collect.md) |
| `DELETE` | `/v1/backfills/{id}` | `connections:write` | [Collect and push](collect.md) |
| `POST` | `/v1/collect/http/{receiver_id}` | The receiver's own token | [Collect and push](collect.md) |
| `POST` | `/services/collector` | The receiver's own token | [Collect and push](collect.md) |
| `POST` | `/services/collector/event` | The receiver's own token | [Collect and push](collect.md) |
| `POST` | `/services/collector/event/1.0` | The receiver's own token | [Collect and push](collect.md) |
| `POST` | `/services/collector/raw` | The receiver's own token | [Collect and push](collect.md) |
| `POST` | `/services/collector/raw/1.0` | The receiver's own token | [Collect and push](collect.md) |
| `GET` | `/services/collector/health` | The receiver's own token | [Collect and push](collect.md) |
| `GET` | `/services/collector/health/1.0` | The receiver's own token | [Collect and push](collect.md) |
| `GET` | `/v1/lookup-tables` | `lookups:read` | [Lookup tables](lookups.md) |
| `POST` | `/v1/lookup-tables` | `lookups:write` | [Lookup tables](lookups.md) |
| `GET` | `/v1/lookup-tables/{name}` | `lookups:read` | [Lookup tables](lookups.md) |
| `PUT` | `/v1/lookup-tables/{name}` | `lookups:write` | [Lookup tables](lookups.md) |
| `PATCH` | `/v1/lookup-tables/{name}` | `lookups:write` | [Lookup tables](lookups.md) |
| `DELETE` | `/v1/lookup-tables/{name}` | `lookups:write` | [Lookup tables](lookups.md) |
| `GET` | `/v1/lookup-tables/{name}/rows` | `lookups:read` | [Lookup tables](lookups.md) |
| `POST` | `/v1/lookup-tables/{name}/rows` | `lookups:write` | [Lookup tables](lookups.md) |
| `POST` | `/v1/lookup-tables/{name}/rollback` | `lookups:write` | [Lookup tables](lookups.md) |
| `POST` | `/v1/lookup-tables/{name}/refresh` | `lookups:write` | [Lookup tables](lookups.md) |
| `GET` | `/v1/rules` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/validate` | `rules:read` or `rules:write` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/test` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/sync` | `rules:promote` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/coverage` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/noise` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/health` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/{id}` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `PUT` | `/v1/rules/{id}` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `DELETE` | `/v1/rules/{id}` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/{id}/promote` | `rules:promote` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/{id}/backtest` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/backtest` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/backtest` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/backtest/{id}` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `DELETE` | `/v1/rules/backtest/{id}` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/{id}/exceptions` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/{id}/exceptions` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `DELETE` | `/v1/rules/{id}/exceptions/{eid}` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/{id}/versions` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/{id}/versions/{n}` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/{id}/revert` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/{id}/overrides` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `PUT` | `/v1/rules/{id}/overrides` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rules/{id}/maintenance-windows` | `rules:read` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/rules/{id}/maintenance-windows` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `DELETE` | `/v1/rules/{id}/maintenance-windows/{wid}` | `rules:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/alerts` | `alerts:read` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/alerts/metrics` | `alerts:read` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/alerts/sla` | `alerts:read` | [Rules, alerts and sinks](detections.md) |
| `PUT` | `/v1/alerts/sla` | `settings:write` | [Rules, alerts and sinks](detections.md) |
| `PATCH` | `/v1/alerts` | `alerts:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/alerts/{id}` | `alerts:read` | [Rules, alerts and sinks](detections.md) |
| `PATCH` | `/v1/alerts/{id}` | `alerts:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/sink-types` | `sinks:read` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/sinks/preview` | `sinks:read` or `rules:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/sinks` | `sinks:read` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/sinks` | `sinks:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/sinks/{id}` | `sinks:read` | [Rules, alerts and sinks](detections.md) |
| `PUT` | `/v1/sinks/{id}` | `sinks:write` | [Rules, alerts and sinks](detections.md) |
| `DELETE` | `/v1/sinks/{id}` | `sinks:write` | [Rules, alerts and sinks](detections.md) |
| `POST` | `/v1/sinks/{id}/test` | `sinks:write` | [Rules, alerts and sinks](detections.md) |
| `GET` | `/v1/rule-packs` | `rules:read` | [Rule packs](rulepacks.md) |
| `GET` | `/v1/rule-packs/{id}` | `rules:read` | [Rule packs](rulepacks.md) |
| `POST` | `/v1/rule-packs/{id}/install` | `rules:write` | [Rule packs](rulepacks.md) |
| `POST` | `/v1/rule-packs/{id}/status` | `rules:write` | [Rule packs](rulepacks.md) |
| `GET` | `/v1/rule-packs/{id}/maintenance-windows` | `rules:read` | [Rule packs](rulepacks.md) |
| `POST` | `/v1/rule-packs/{id}/maintenance-windows` | `rules:write` | [Rule packs](rulepacks.md) |
| `DELETE` | `/v1/rule-packs/{id}/maintenance-windows/{wid}` | `rules:write` | [Rule packs](rulepacks.md) |
| `POST` | `/v1/query/translate` | `query:run` | [Translation](translate.md) |
| `POST` | `/v1/rules/import-sigma` | `rules:write` | [Translation](translate.md) |
| `GET` | `/v1/cases` | `cases:read` | [Cases](cases.md) |
| `POST` | `/v1/cases` | `cases:write` | [Cases](cases.md) |
| `GET` | `/v1/cases/metrics` | `cases:read` | [Cases](cases.md) |
| `GET` | `/v1/cases/{id}` | `cases:read` | [Cases](cases.md) |
| `PATCH` | `/v1/cases/{id}` | `cases:write` | [Cases](cases.md) |
| `DELETE` | `/v1/cases/{id}` | `cases:write` | [Cases](cases.md) |
| `POST` | `/v1/cases/{id}/alerts` | `cases:write` | [Cases](cases.md) |
| `DELETE` | `/v1/cases/{id}/alerts/{alert_id}` | `cases:write` | [Cases](cases.md) |
| `GET` | `/v1/cases/{id}/suggestions` | `cases:read` | [Cases](cases.md) |
| `POST` | `/v1/cases/{id}/notes` | `cases:write` | [Cases](cases.md) |
| `PATCH` | `/v1/cases/{id}/notes/{note_id}` | `cases:write` | [Cases](cases.md) |
| `DELETE` | `/v1/cases/{id}/notes/{note_id}` | `cases:write` | [Cases](cases.md) |
| `POST` | `/v1/cases/{id}/tasks` | `cases:write` | [Cases](cases.md) |
| `PATCH` | `/v1/cases/{id}/tasks/{task_id}` | `cases:write` | [Cases](cases.md) |
| `DELETE` | `/v1/cases/{id}/tasks/{task_id}` | `cases:write` | [Cases](cases.md) |
| `POST` | `/v1/cases/{id}/pins` | `cases:write` | [Cases](cases.md) |
| `DELETE` | `/v1/cases/{id}/pins/{pin_id}` | `cases:write` | [Cases](cases.md) |
| `GET` | `/v1/cases/{id}/timeline` | `cases:read` | [Cases](cases.md) |
| `GET` | `/v1/cases/{id}/export` | `cases:read` | [Cases](cases.md) |
| `POST` | `/v1/cases/{id}/merge` | `cases:write` | [Cases](cases.md) |
| `GET` | `/v1/entities` | `entities:read` | [Entities](entities.md) |
| `GET` | `/v1/entities/resolve` | `entities:read` | [Entities](entities.md) |
| `GET` | `/v1/entities/{kind}/{value}` | `entities:read` | [Entities](entities.md) |
| `GET` | `/v1/entities/{kind}/{value}/timeline` | `entities:read` | [Entities](entities.md) |
| `PATCH` | `/v1/entities/{kind}/{value}` | `cases:write` | [Entities](entities.md) |
| `POST` | `/v1/entities/{kind}/{value}/notes` | `cases:write` | [Entities](entities.md) |
| `DELETE` | `/v1/entities/{kind}/{value}/notes/{note_id}` | `cases:write` | [Entities](entities.md) |
| `GET` | `/v1/dashboards` | `dashboards:read` | [Dashboards](dashboards.md) |
| `POST` | `/v1/dashboards` | `dashboards:write` | [Dashboards](dashboards.md) |
| `GET` | `/v1/dashboards/builtin` | `dashboards:read` | [Dashboards](dashboards.md) |
| `GET` | `/v1/dashboards/builtin/{name}` | `dashboards:read` | [Dashboards](dashboards.md) |
| `POST` | `/v1/dashboards/builtin/{name}/install` | `dashboards:write` | [Dashboards](dashboards.md) |
| `POST` | `/v1/dashboards/import` | `dashboards:write` | [Dashboards](dashboards.md) |
| `POST` | `/v1/dashboards/preview` | `dashboards:read` | [Dashboards](dashboards.md) |
| `GET` | `/v1/dashboards/{id}` | `dashboards:read` | [Dashboards](dashboards.md) |
| `PUT` | `/v1/dashboards/{id}` | `dashboards:write` | [Dashboards](dashboards.md) |
| `PATCH` | `/v1/dashboards/{id}` | `dashboards:write` | [Dashboards](dashboards.md) |
| `DELETE` | `/v1/dashboards/{id}` | `dashboards:write` | [Dashboards](dashboards.md) |
| `POST` | `/v1/dashboards/{id}/run` | `dashboards:read` | [Dashboards](dashboards.md) |
| `POST` | `/v1/dashboards/{id}/clone` | `dashboards:write` | [Dashboards](dashboards.md) |
| `POST` | `/v1/dashboards/{id}/take-ownership` | `dashboards:write` | [Dashboards](dashboards.md) |
| `GET` | `/v1/dashboards/{id}/export` | `dashboards:read` | [Dashboards](dashboards.md) |
| `GET` | `/v1/reports` | `dashboards:read` | [Scheduled reports](reports.md) |
| `POST` | `/v1/reports` | `dashboards:write` | [Scheduled reports](reports.md) |
| `POST` | `/v1/reports/preview` | `dashboards:write` | [Scheduled reports](reports.md) |
| `GET` | `/v1/reports/{id}` | `dashboards:read` | [Scheduled reports](reports.md) |
| `PUT` | `/v1/reports/{id}` | `dashboards:write` | [Scheduled reports](reports.md) |
| `PATCH` | `/v1/reports/{id}` | `dashboards:write` | [Scheduled reports](reports.md) |
| `DELETE` | `/v1/reports/{id}` | `dashboards:write` | [Scheduled reports](reports.md) |
| `POST` | `/v1/reports/{id}/run` | `dashboards:write` | [Scheduled reports](reports.md) |
| `POST` | `/v1/reports/{id}/take-ownership` | `dashboards:write` | [Scheduled reports](reports.md) |
| `GET` | `/v1/reports/{id}/runs` | `dashboards:read` | [Scheduled reports](reports.md) |
| `GET` | `/v1/reports/{id}/runs/{run_id}` | `dashboards:read` | [Scheduled reports](reports.md) |
| `GET` | `/v1/reports/{id}/runs/{run_id}/download` | `dashboards:read` | [Scheduled reports](reports.md) |
| `GET` | `/v1/compliance/packs` | `dashboards:read` | [Compliance packs](compliance.md) |
| `GET` | `/v1/compliance/packs/{id}` | `dashboards:read` | [Compliance packs](compliance.md) |
| `GET` | `/v1/compliance/packs/{id}/evidence` | `dashboards:read` | [Compliance packs](compliance.md) |
| `POST` | `/v1/compliance/packs/{id}/evidence` | `dashboards:read` | [Compliance packs](compliance.md) |
| `POST` | `/v1/compliance/packs/{id}/install` | `dashboards:write` | [Compliance packs](compliance.md) |
| `GET` | `/v1/playbooks` | `settings:read` or `alerts:write` | [Response playbooks](playbooks.md) |
| `POST` | `/v1/playbooks` | `settings:write` | [Response playbooks](playbooks.md) |
| `GET` | `/v1/playbooks/actions` | `settings:read` or `alerts:write` | [Response playbooks](playbooks.md) |
| `GET` | `/v1/playbooks/templates` | `settings:read` or `alerts:write` | [Response playbooks](playbooks.md) |
| `GET` | `/v1/playbooks/settings` | `settings:read` or `alerts:write` | [Response playbooks](playbooks.md) |
| `PUT` | `/v1/playbooks/settings` | `settings:write` | [Response playbooks](playbooks.md) |
| `GET` | `/v1/playbooks/{id}` | `settings:read` or `alerts:write` | [Response playbooks](playbooks.md) |
| `PUT` | `/v1/playbooks/{id}` | `settings:write` | [Response playbooks](playbooks.md) |
| `PATCH` | `/v1/playbooks/{id}` | `settings:write` | [Response playbooks](playbooks.md) |
| `DELETE` | `/v1/playbooks/{id}` | `settings:write` | [Response playbooks](playbooks.md) |
| `POST` | `/v1/playbooks/{id}/run` | `alerts:write` | [Response playbooks](playbooks.md) |
| `POST` | `/v1/playbooks/{id}/dry-run` | `alerts:write` | [Response playbooks](playbooks.md) |
| `GET` | `/v1/playbooks/{id}/runs` | `alerts:read` | [Response playbooks](playbooks.md) |
| `GET` | `/v1/playbook-runs` | `alerts:read` | [Response playbooks](playbooks.md) |
| `GET` | `/v1/playbook-runs/{id}` | `alerts:read` | [Response playbooks](playbooks.md) |
| `POST` | `/v1/playbook-runs/{id}/approve` | `settings:write` | [Response playbooks](playbooks.md) |
| `POST` | `/v1/playbook-runs/{id}/reject` | `settings:write` | [Response playbooks](playbooks.md) |
| `POST` | `/v1/playbook-runs/{id}/cancel` | `alerts:write` | [Response playbooks](playbooks.md) |
| `GET` | `/v1/health` | `health:read` | [Health](health.md) |
| `GET` | `/v1/health/history` | `health:read` | [Health](health.md) |
| `GET` | `/v1/health/sources` | `health:read` | [Health](health.md) |
| `GET` | `/v1/health/rules` | `health:read` | [Health](health.md) |
| `GET` | `/v1/health/sinks` | `health:read` | [Health](health.md) |
| `GET` | `/v1/health/engine` | `health:read` | [Health](health.md) |
| `GET` | `/v1/health/storage` | `health:read` | [Health](health.md) |
| `GET` | `/v1/health/ingest` | `health:read` | [Health](health.md) |
| `GET` | `/v1/usage/summary` | `usage:read` | [Usage](sysindex.md) |
| `GET` | `/v1/usage/estimate` | `usage:read` | [Usage](sysindex.md) |
| `GET` | `/v1/usage/quote` | `usage:read` | [Usage](sysindex.md) |
| `GET` | `/v1/users` | `users:read` | [Administration](admin.md) |
| `POST` | `/v1/users` | `users:manage` | [Administration](admin.md) |
| `GET` | `/v1/users/{id}` | `users:read` | [Administration](admin.md) |
| `PATCH` | `/v1/users/{id}` | `users:manage` | [Administration](admin.md) |
| `DELETE` | `/v1/users/{id}` | `users:manage` | [Administration](admin.md) |
| `GET` | `/v1/roles` | `users:read` | [Administration](admin.md) |
| `POST` | `/v1/roles` | `users:manage` | [Administration](admin.md) |
| `GET` | `/v1/roles/{id}` | `users:read` | [Administration](admin.md) |
| `PUT` | `/v1/roles/{id}` | `users:manage` | [Administration](admin.md) |
| `DELETE` | `/v1/roles/{id}` | `users:manage` | [Administration](admin.md) |
| `GET` | `/v1/api-keys` | Any signed-in caller | [Administration](admin.md) |
| `POST` | `/v1/api-keys` | Any signed-in caller | [Administration](admin.md) |
| `DELETE` | `/v1/api-keys/{id}` | Any signed-in caller | [Administration](admin.md) |
| `GET` | `/v1/service-accounts` | `users:read` | [Administration](admin.md) |
| `POST` | `/v1/service-accounts` | `users:manage` | [Administration](admin.md) |
| `GET` | `/v1/service-accounts/{id}` | `users:read` | [Administration](admin.md) |
| `PUT` | `/v1/service-accounts/{id}` | `users:manage` | [Administration](admin.md) |
| `DELETE` | `/v1/service-accounts/{id}` | `users:manage` | [Administration](admin.md) |
| `GET` | `/v1/service-accounts/{id}/keys` | `keys:read` | [Administration](admin.md) |
| `POST` | `/v1/service-accounts/{id}/keys` | `keys:manage` | [Administration](admin.md) |
| `DELETE` | `/v1/service-accounts/{id}/keys/{key_id}` | `keys:manage` | [Administration](admin.md) |
| `GET` | `/v1/settings` | `settings:read` | [Administration](admin.md) |
| `GET` | `/v1/settings/{name}` | `settings:read` | [Administration](admin.md) |
| `PUT` | `/v1/settings/{name}` | `settings:write` | [Administration](admin.md) |
| `DELETE` | `/v1/settings/{name}` | `settings:write` | [Administration](admin.md) |
| `GET` | `/v1/sso-connections` | `settings:read` | [Administration](admin.md) |
| `POST` | `/v1/sso-connections` | `settings:write` | [Administration](admin.md) |
| `GET` | `/v1/sso-connections/{id}` | `settings:read` | [Administration](admin.md) |
| `PUT` | `/v1/sso-connections/{id}` | `settings:write` | [Administration](admin.md) |
| `DELETE` | `/v1/sso-connections/{id}` | `settings:write` | [Administration](admin.md) |
| `GET` | `/v1/scim-tokens` | `settings:read` | [Administration](admin.md) |
| `POST` | `/v1/scim-tokens` | `settings:write` | [Administration](admin.md) |
| `DELETE` | `/v1/scim-tokens/{id}` | `settings:write` | [Administration](admin.md) |
| `GET` | `/v1/sessions` | Any signed-in caller | [Administration](admin.md) |
| `DELETE` | `/v1/sessions/{id}` | Any signed-in caller | [Administration](admin.md) |
| `GET` | `/v1/users/{id}/sessions` | `users:read` | [Administration](admin.md) |
| `DELETE` | `/v1/users/{id}/sessions` | `users:manage` | [Administration](admin.md) |
| `POST` | `/v1/users/{id}/mfa/reset` | `users:manage` | [Administration](admin.md) |
| `GET` | `/v1/audit` | `audit:read` | [Administration](admin.md) |
| `GET` | `/v1/usage` | `usage:read` | [Administration](admin.md) |
| `GET` | `/v1/auth/status` | Public | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/setup` | Public | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/login` | Public | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/logout` | Public | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/mfa/verify` | Public | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/mfa/setup` | Public | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/mfa/setup/confirm` | Public | [Sign-in and identity](auth.md) |
| `GET` | `/v1/auth/mfa` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/mfa/enroll` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/mfa/enroll/confirm` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/mfa/disable` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/mfa/recovery-codes` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/password` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `POST` | `/v1/auth/sessions/revoke-others` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `GET` | `/v1/auth/oidc/start` | Public | [Sign-in and identity](auth.md) |
| `GET` | `/v1/auth/oidc/callback` | Public | [Sign-in and identity](auth.md) |
| `GET` | `/v1/me` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `GET` | `/v1/permissions` | Any signed-in caller | [Sign-in and identity](auth.md) |
| `GET` | `/scim/v2/{rest:path}` | A SCIM token | [Sign-in and identity](auth.md) |
| `POST` | `/scim/v2/{rest:path}` | A SCIM token | [Sign-in and identity](auth.md) |
| `PUT` | `/scim/v2/{rest:path}` | A SCIM token | [Sign-in and identity](auth.md) |
| `PATCH` | `/scim/v2/{rest:path}` | A SCIM token | [Sign-in and identity](auth.md) |
| `DELETE` | `/scim/v2/{rest:path}` | A SCIM token | [Sign-in and identity](auth.md) |
| `POST` | `/v1/agent/triage/{alert_id}` | `agents:use` | [AI analyst](agent.md) |
| `POST` | `/v1/agent/ask` | `agents:use` | [AI analyst](agent.md) |
| `GET` | `/v1/agent/runs` | `agents:use` | [AI analyst](agent.md) |
| `GET` | `/v1/agent/runs/{id}` | `agents:use` | [AI analyst](agent.md) |
| `GET` | `/v1/agent/status` | `agents:use` | [AI analyst](agent.md) |
| `POST` | `/mcp` | `agents:use` | [MCP endpoint](mcp.md) |
| `GET` | `/mcp` | `agents:use` | [MCP endpoint](mcp.md) |
| `DELETE` | `/mcp` | `agents:use` | [MCP endpoint](mcp.md) |
| `GET` | `/healthz` | Public | [Status and Home](core.md) |
| `GET` | `/readyz` | Public | [Status and Home](core.md) |
| `GET` | `/v1/status` | `health:read` | [Status and Home](core.md) |
| `GET` | `/v1/home` | Any signed-in caller | [Status and Home](core.md) |
| `GET` | `/metrics` | `settings:read` | [Status and Home](core.md) |
| `GET` | `/v1/openapi.json` | Any signed-in caller | [Status and Home](core.md) |
| `GET` | `/v1/admin/secrets` | `settings:write` | [Status and Home](core.md) |
| `POST` | `/v1/admin/secrets/rotate` | `settings:write` | [Status and Home](core.md) |
| `POST` | `/v1/admin/restore/acknowledge` | `settings:write` | [Status and Home](core.md) |
| `GET` | `/v1/demo` | `health:read` | [Demo data](demo.md) |
| `POST` | `/v1/demo/seed` | `settings:write` | [Demo data](demo.md) |
| `DELETE` | `/v1/demo` | `settings:write` | [Demo data](demo.md) |
| `GET` | `/v1/intake/endpoints` | `connections:read` | [intake](intake.md) |
| `GET` | `/v1/intake/listeners` | `connections:read` | [intake](intake.md) |
| `POST` | `/v1/intake/listeners` | `connections:write` | [intake](intake.md) |
| `GET` | `/v1/intake/listeners/{id}` | `connections:read` | [intake](intake.md) |
| `PUT` | `/v1/intake/listeners/{id}` | `connections:write` | [intake](intake.md) |
| `DELETE` | `/v1/intake/listeners/{id}` | `connections:write` | [intake](intake.md) |
| `POST` | `/v1/collect/otlp/{receiver_id}/v1/logs` | The receiver's own token | [intake](intake.md) |
| `POST` | `/v1/collect/otlp/v1/logs` | The receiver's own token | [intake](intake.md) |
| `GET` | `/v1/collect/elastic/{receiver_id}` | The receiver's own token | [intake](intake.md) |
| `GET` | `/v1/collect/elastic/{receiver_id}/_cluster/health` | The receiver's own token | [intake](intake.md) |
| `POST` | `/v1/collect/elastic/{receiver_id}/_bulk` | The receiver's own token | [intake](intake.md) |
| `POST` | `/v1/collect/elastic/{receiver_id}/{index}/_bulk` | The receiver's own token | [intake](intake.md) |
| `PUT` | `/v1/collect/elastic/{receiver_id}/_bulk` | The receiver's own token | [intake](intake.md) |
| `PUT` | `/v1/collect/elastic/{receiver_id}/{index}/_bulk` | The receiver's own token | [intake](intake.md) |
| `GET` | `/v1/collect/elastic/{receiver_id}/{rest:path}` | The receiver's own token | [intake](intake.md) |
| `POST` | `/v1/collect/elastic/{receiver_id}/{rest:path}` | The receiver's own token | [intake](intake.md) |
| `PUT` | `/v1/collect/elastic/{receiver_id}/{rest:path}` | The receiver's own token | [intake](intake.md) |
| `DELETE` | `/v1/collect/elastic/{receiver_id}/{rest:path}` | The receiver's own token | [intake](intake.md) |
| `POST` | `/v1/indexes/{name}/legal-hold` | `indexes:hold` | [lifecycle](lifecycle.md) |
| `DELETE` | `/v1/indexes/{name}/legal-hold` | `indexes:hold` | [lifecycle](lifecycle.md) |
| `GET` | `/v1/indexes/{name}/deletions` | `indexes:read` | [lifecycle](lifecycle.md) |
| `POST` | `/v1/indexes/{name}/deletions` | `events:delete` or `settings:write` | [lifecycle](lifecycle.md) |
| `GET` | `/v1/usage/budget` | `usage:read` | [lifecycle](lifecycle.md) |
| `PUT` | `/v1/usage/budget` | `settings:write` | [lifecycle](lifecycle.md) |

## How these pages are made

```bash
/usr/bin/python3 -m trailgrep.api.docgen
```

The command imports every route module, reads the registered routes and writes this folder. A test fails when a page on disk differs from what the command would write, so the reference cannot fall behind the code.
