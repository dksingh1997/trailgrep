---
title: "Usage"
description: "Read usage roll-ups and the cost estimate."
order: 26
---

# Usage

This page lists the 3 endpoints that `trailgrep/api/routes/sysindex.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Usage and cost](../../operations/usage-and-cost.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/usage/summary` | `usage:read` | Usage between two UTC days, grouped. |
| `GET` | `/v1/usage/estimate` | `usage:read` | The cost estimate for a range (default: this month to date) under the price table in the `pricing` setting: one line per index, their sum as `usage_amount`, the base fee of the table for each calendar month in the range as `base_amount`, and the `total` of the two. |
| `GET` | `/v1/usage/quote` | `usage:read` | What a steady ingest would cost: `gb_per_day` (required), `profile` (full, lean, compact or slim; default lean), `retention_days` (default 30) and `hosted_index` (true when the hosted service keeps the index instead of your bucket; default false). |

## GET /v1/usage/summary

Usage between two UTC days, grouped. `by` is `day` (default), `index`, `source_type` or `connection`, or `day` with one other (`day,source_type`). `start` and `end` are days, RFC 3339 times or relative forms; the default is the last 30 days. Any other parameter is refused with 400.

- Permission: `usage:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `by` | query | text | Default `day` |

```bash
curl \
  "http://127.0.0.1:8280/v1/usage/summary" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/usage/estimate

The cost estimate for a range (default: this month to date) under the price table in the `pricing` setting: one line per index, their sum as `usage_amount`, the base fee of the table for each calendar month in the range as `base_amount`, and the `total` of the two. A month counts its base fee whole, also when the range covers part of it or nothing was ingested. `start` and `end` are the only parameters; any other is refused with 400. An index whose profile is not known is priced as the profile new indexes get, and `notes` says which.

- Permission: `usage:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `start` | query | text | Optional |
| `end` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/usage/estimate" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/usage/quote

What a steady ingest would cost: `gb_per_day` (required), `profile` (full, lean, compact or slim; default lean), `retention_days` (default 30) and `hosted_index` (true when the hosted service keeps the index instead of your bucket; default false). One index, a year of 365 days in 12 equal months, priced by the function that prices real usage. The month and the year each show `usage_amount` for the GB, `base_amount` for the base fee of the price table and `amount`, their sum. The list price has one rate for every profile. The same inputs always give the same figures.

- Permission: `usage:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `gb_per_day` | query | text | Optional |
| `retention_days` | query | text | Default `30` |
| `hosted_index` | query | text | Default `false` |
| `profile` | query | text | Default `lean` |

```bash
curl \
  "http://127.0.0.1:8280/v1/usage/quote" \
  -H "Authorization: Bearer $API_KEY"
```
