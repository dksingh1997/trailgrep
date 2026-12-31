---
title: "Entities"
description: "Search entities, read an entity page and its timeline, and keep notes and a watchlist."
order: 20
---

# Entities

This page lists the 7 endpoints that `trailgrep/api/routes/entities.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Entities and timelines](../../triage/entities.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/entities` | `entities:read` | List the entities of a time range, most active first, or the watchlist. |
| `GET` | `/v1/entities/resolve` | `entities:read` | `q` is the text to classify; `value` is another name for it. |
| `GET` | `/v1/entities/{kind}/{value}` | `entities:read` | The entity page. |
| `GET` | `/v1/entities/{kind}/{value}/timeline` | `entities:read` | Its events, newest first, paged. |
| `PATCH` | `/v1/entities/{kind}/{value}` | `cases:write` | Set tags and the watchlist flag. |
| `POST` | `/v1/entities/{kind}/{value}/notes` | `cases:write` | Add an analyst note. |
| `DELETE` | `/v1/entities/{kind}/{value}/notes/{note_id}` | `cases:write` | Delete one note of an entity. |

## GET /v1/entities

List the entities of a time range, most active first, or the watchlist. `q` is one or more words: a value is listed when it holds them one after the other, and the last word may be the beginning of a word (`ali` finds `alice`; `lic` does not). `sort` is `events`, `alerts` or `risk`, and `min_risk` (0 to 100) keeps the rows with at least that risk score; both risk options need `alerts:read`. The watchlist (`watched=true`) reads no event: its rows have `events` and `events_7d` null, no sources and no first or last seen time, and the page of an entity gives them. When its alert figures were made from a part of the alerts it says `partial`, `capped` and `notes` as the list does.

- Permission: `entities:read`.
- Audit action: `entity.list`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `kind` | query | text | Optional |
| `watched` | query | boolean | Optional |
| `min_risk` | query | integer | Default `0` |
| `sort` | query | text | Optional |
| `q` | query | text | Optional |
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/entities" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/entities/resolve

`q` is the text to classify; `value` is another name for it.

- Permission: `entities:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `q` | query | text | Optional |
| `value` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/entities/resolve" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/entities/{kind}/{value}

The entity page.

- Permission: `entities:read`.
- Audit action: `entity.view`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `kind` | path | text | Required. For example `user` |
| `value` | path | text | Required. For example `alice@example.com` |
| `start` | query | text | Optional |
| `end` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/entities/user/alice@example.com" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/entities/{kind}/{value}/timeline

Its events, newest first, paged.

- Permission: `entities:read`.
- Audit action: `entity.timeline`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `kind` | path | text | Required. For example `user` |
| `value` | path | text | Required. For example `alice@example.com` |
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/entities/user/alice@example.com/timeline" \
  -H "Authorization: Bearer $API_KEY"
```

## PATCH /v1/entities/{kind}/{value}

Set tags and the watchlist flag.

- Permission: `cases:write`.
- Audit action: `entity.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `kind` | path | text | Required. For example `user` |
| `value` | path | text | Required. For example `alice@example.com` |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/entities/user/alice@example.com" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/entities/{kind}/{value}/notes

Add an analyst note.

- Permission: `cases:write`.
- Audit action: `entity.add_note`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `kind` | path | text | Required. For example `user` |
| `value` | path | text | Required. For example `alice@example.com` |
| `text` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/entities/user/alice@example.com/notes" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/entities/{kind}/{value}/notes/{note_id}

Delete one note of an entity.

- Permission: `cases:write`.
- Audit action: `entity.delete_note`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `kind` | path | text | Required. For example `user` |
| `value` | path | text | Required. For example `alice@example.com` |
| `note_id` | path | text | Required. For example `note_01` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/entities/user/alice@example.com/notes/note_01" \
  -H "Authorization: Bearer $API_KEY"
```
