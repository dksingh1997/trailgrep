---
title: "Lifecycle"
description: "Endpoints of the lifecycle route module."
order: 34
---

# Lifecycle

This page lists the 6 endpoints that `trailgrep/api/routes/lifecycle.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

[Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `POST` | `/v1/indexes/{name}/legal-hold` | `indexes:hold` | Put the index under legal hold: the engine keeps every event, and the index and its events cannot be deleted. |
| `DELETE` | `/v1/indexes/{name}/legal-hold` | `indexes:hold` | Release the hold. |
| `GET` | `/v1/indexes/{name}/deletions` | `indexes:read` | The deletions of the index, newest first: `pending` while the search engine has not removed the events (they are hidden from every query meanwhile), then `applied`. |
| `POST` | `/v1/indexes/{name}/deletions` | `events:delete` or `settings:write` | Delete the events of the index that match `query` (a filter, no stages) with `_time` in `[start, end)`. |
| `GET` | `/v1/usage/budget` | `usage:read` | The ingest budget, GB ingested this month to date, the projection for the whole month and the state: `ok`, `warning` (a threshold of `warn_at` is reached) or `exceeded`. |
| `PUT` | `/v1/usage/budget` | `settings:write` | Set the budget (the whole object is replaced). |

## POST /v1/indexes/{name}/legal-hold

Put the index under legal hold: the engine keeps every event, and the index and its events cannot be deleted. `reason` is required; `reference` (a case or matter number) and `until` (a review date; the hold does not end by itself) are optional. Works on the built-in indexes too.

- Permission: `indexes:hold`.
- Audit action: `index.hold`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-cloudtrail` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/indexes/aws-cloudtrail/legal-hold" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/indexes/{name}/legal-hold

Release the hold. `reason` is required, in the body or as `?reason=`. The retention period of the index goes back to the engine, which then removes what is older.

- Permission: `indexes:hold`.
- Audit action: `index.hold_release`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-cloudtrail` |
| `reason` | query | text | Optional |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/indexes/aws-cloudtrail/legal-hold" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/indexes/{name}/deletions

The deletions of the index, newest first: `pending` while the search engine has not removed the events (they are hidden from every query meanwhile), then `applied`. A deletion carries its filter and how many events of the whole index it matched, so the list is for a caller who reads the whole index: one whose roles hide rows or fields of it is refused, as for a deletion of their own.

- Permission: `indexes:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-cloudtrail` |

```bash
curl \
  "http://127.0.0.1:8280/v1/indexes/aws-cloudtrail/deletions" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/indexes/{name}/deletions

Delete the events of the index that match `query` (a filter, no stages) with `_time` in `[start, end)`. `dry_run: true` returns the count, five sample events and the copies kept in alerts and cases. A real deletion needs `reason` and `confirm` equal to that count. The events are hidden from every query at once; the search engine removes them later, and the deletion is `pending` until it has.

- Permission: `events:delete` or `settings:write`.
- Audit action: `events.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `aws-cloudtrail` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/indexes/aws-cloudtrail/deletions" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/usage/budget

The ingest budget, GB ingested this month to date, the projection for the whole month and the state: `ok`, `warning` (a threshold of `warn_at` is reached) or `exceeded`. `version` is the version of the stored budget, to send back with `PUT`: 0 while no budget was ever saved.

- Permission: `usage:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/usage/budget" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/usage/budget

Set the budget (the whole object is replaced). `monthly_gb`: the ceiling in GB for a calendar month (UTC), or null for none. `warn_at`: fractions of it that are announced once a month each (default 0.8 and 1.0). `on_exceed`: `notify`, or `pause` to pause every connection when the budget is reached. `budget_sink_id`: the alert destination that is told. `connection_caps`: `[{"connection_id", "daily_gb"}]`, each pausing one connection for the rest of the UTC day.

- Permission: `settings:write`.
- Audit action: `budget.update`.

The handler passes the whole body to the service.

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/usage/budget" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
