---
title: "Rules, alerts and sinks"
description: "Manage detection rules, exceptions, alerts and alert destinations."
order: 16
---

# Rules, alerts and sinks

This page lists the 43 endpoints that `trailgrep/api/routes/detections.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Detections and alerting](../../detections/index.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/rules` | `rules:read` | List, with hits and noise per rule. |
| `POST` | `/v1/rules` | `rules:write` | Create a rule. |
| `POST` | `/v1/rules/validate` | `rules:read` or `rules:write` | Always answers 200: `valid` says whether the rule would be accepted. |
| `POST` | `/v1/rules/test` | `rules:write` | Run the inline tests of the rule in the body, or of a stored rule: `{"id": ...}`. |
| `POST` | `/v1/rules/sync` | `rules:promote` | A zip or tarball of a rules repository. |
| `GET` | `/v1/rules/coverage` | `rules:read` | ATT&CK matrix and gaps. |
| `GET` | `/v1/rules/noise` | `rules:read` | Alerts per rule, false-positive rate. |
| `GET` | `/v1/rules/health` | `rules:read` | One row per rule that is evaluated: when it last ran and failed, how noisy it is (alerts per day and the share judged or closed as false positives, over 7 days), whether it is muted, and what its last catch-up did. |
| `GET` | `/v1/rules/{id}` | `rules:read` | The rule, its YAML and its health. |
| `PUT` | `/v1/rules/{id}` | `rules:write` | Replace a rule. |
| `DELETE` | `/v1/rules/{id}` | `rules:write` | Delete a rule. |
| `POST` | `/v1/rules/{id}/promote` | `rules:promote` | Staging -> active (tests must pass). |
| `POST` | `/v1/rules/{id}/backtest` | `rules:write` | Run the stored rule, or the unsaved edit sent as `rule`, over a past range. |
| `POST` | `/v1/rules/backtest` | `rules:write` | Check past data against many rules at once: the backtest of every selected rule over one range, side by side. |
| `GET` | `/v1/rules/backtest` | `rules:write` | The checks of past data that are kept, newest first: each with its progress, its request and, once it is over, its `summary` (the lines of the rules are in `GET /v1/rules/backtest/{id}`). |
| `GET` | `/v1/rules/backtest/{id}` | `rules:write` | Progress of a check of past data and, once it is over, its result. |
| `DELETE` | `/v1/rules/backtest/{id}` | `rules:write` | Stop a running check after the rules it is on. |
| `GET` | `/v1/rules/{id}/exceptions` | `rules:read` | List the exceptions of a rule. |
| `POST` | `/v1/rules/{id}/exceptions` | `rules:write` | Add an exception to a rule. |
| `DELETE` | `/v1/rules/{id}/exceptions/{eid}` | `rules:write` | Remove an exception. |
| `GET` | `/v1/rules/{id}/versions` | `rules:read` | Every kept version of a rule, newest first: number, who, when, what kind of change and which keys changed. |
| `GET` | `/v1/rules/{id}/versions/{n}` | `rules:read` | One version with its document and YAML. |
| `POST` | `/v1/rules/{id}/revert` | `rules:write` | Make the rule what it was in an earlier version. |
| `GET` | `/v1/rules/{id}/overrides` | `rules:read` | List overrides. |
| `PUT` | `/v1/rules/{id}/overrides` | `rules:write` | Replace the overrides of a rule: `severity` and `dedup` used instead of the rule's own. |
| `GET` | `/v1/rules/{id}/maintenance-windows` | `rules:read` | The maintenance windows that cover a rule: its own and those of its pack. |
| `POST` | `/v1/rules/{id}/maintenance-windows` | `rules:write` | Mute a rule from `start` (default now) to `end`, or for `duration`. |
| `DELETE` | `/v1/rules/{id}/maintenance-windows/{wid}` | `rules:write` | End a maintenance window of the rule now (it is kept, ending now, and what it muted stays muted), or remove one that has not started or is over. |
| `GET` | `/v1/alerts` | `alerts:read` | List alerts, newest first. |
| `GET` | `/v1/alerts/metrics` | `alerts:read` | How alerts were answered: counts, time to acknowledge and to resolve, response targets met and breached, and open alerts by age, in total and per `group_by` (`severity`, `rule`, `assignee` or `source_type`). |
| `GET` | `/v1/alerts/sla` | `alerts:read` | The response targets in force, per severity, and the defaults. |
| `PUT` | `/v1/alerts/sla` | `settings:write` | Set the response targets: `{"value": {"critical": {"acknowledge": "10m"}, ...}}`. |
| `PATCH` | `/v1/alerts` | `alerts:write` | The same change on several alerts. |
| `GET` | `/v1/alerts/{id}` | `alerts:read` | Read one alert. |
| `PATCH` | `/v1/alerts/{id}` | `alerts:write` | Change one alert: status, assignee, note, verdict or case. |
| `GET` | `/v1/sink-types` | `sinks:read` | Every destination type: its name, a one-line summary and the fields of its form (name, type, required, secret, default, help), in name order. |
| `POST` | `/v1/sinks/preview` | `sinks:read` or `rules:write` | What a destination would send for an alert, without sending it. |
| `GET` | `/v1/sinks` | `sinks:read` | List sinks. |
| `POST` | `/v1/sinks` | `sinks:write` | Create a sink. |
| `GET` | `/v1/sinks/{id}` | `sinks:read` | Read one sink. |
| `PUT` | `/v1/sinks/{id}` | `sinks:write` | Replace a sink. |
| `DELETE` | `/v1/sinks/{id}` | `sinks:write` | Delete a sink. |
| `POST` | `/v1/sinks/{id}/test` | `sinks:write` | Send a marked test alert. |

## GET /v1/rules

List, with hits and noise per rule.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `status` | query | list | Optional |
| `severity` | query | list | Optional |
| `type` | query | list | Optional |
| `tag` | query | list | Optional |
| `q` | query | text | Optional |
| `limit` | query | integer | Optional |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/rules

Create a rule.

- Permission: `rules:write`.
- Audit action: `rule.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/rules/validate

Always answers 200: `valid` says whether the rule would be accepted.

- Permission: `rules:read` or `rules:write`.
- Audit action: `POST /v1/rules/validate` (the default for a write).

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/validate" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/rules/test

Run the inline tests of the rule in the body, or of a stored rule: `{"id": ...}`.

- Permission: `rules:write`.
- Audit action: `POST /v1/rules/test` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/test" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/rules/sync

A zip or tarball of a rules repository.

- Permission: `rules:promote`.
- Audit action: `rule.sync`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `dry_run` | query | boolean | Optional |
| `prune` | query | boolean | Default `true` |
| `skip_tests` | query | boolean | Optional |
| `commit` | query | text | Optional |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/sync" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/rules/coverage

ATT&CK matrix and gaps.

- Permission: `rules:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/coverage" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/rules/noise

Alerts per rule, false-positive rate.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `limit` | query | integer | Default `100` |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/noise" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/rules/health

One row per rule that is evaluated: when it last ran and failed, how noisy it is (alerts per day and the share judged or closed as false positives, over 7 days), whether it is muted, and what its last catch-up did. Rules with problems come first, then noisy ones. `?noisy=true` keeps the noisy rules only. The alerts counted are the ones the caller may see.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `noisy` | query | boolean | Optional |
| `limit` | query | integer | Optional |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/health" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/rules/{id}

The rule, its YAML and its health.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/rules/{id}

Replace a rule.

- Permission: `rules:write`.
- Audit action: `rule.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/rules/{id}

Delete a rule.

- Permission: `rules:write`.
- Audit action: `rule.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/rules/{id}/promote

Staging -> active (tests must pass).

- Permission: `rules:promote`.
- Audit action: `rule.promote`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/promote" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/rules/{id}/backtest

Run the stored rule, or the unsaved edit sent as `rule`, over a past range. The events are read as the caller, so a data scope applies; a correlation rule reads the stored detections the caller may see. `step` (a duration such as `15m`, or seconds) evaluates that often instead of every `every` of the rule.

- Permission: `rules:write`.
- Audit action: `POST /v1/rules/{id}/backtest` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |
| `rule` | body | JSON | Read by the handler |
| `range` | body | JSON | Read by the handler |
| `days` | body | JSON | Read by the handler |
| `step` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/backtest" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/rules/backtest

Check past data against many rules at once: the backtest of every selected rule over one range, side by side. Body: `start`, `end` (required), and optionally `rule_ids`, `pack_ids`, `source_types`, `severity`, `status`, `index`, `max_rules`, `step`, `open_alerts`, `notify`, `async`, `wait_seconds`. See `trailgrep.detect.hunt`.

- Permission: `rules:write`.
- Audit action: `rule.backtest_all`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `range` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/backtest" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/rules/backtest

The checks of past data that are kept, newest first: each with its progress, its request and, once it is over, its `summary` (the lines of the rules are in `GET /v1/rules/backtest/{id}`). A caller sees the checks whose result they may read: the ones made under the very data scope they have, and, when their role is not limited, the ones made by an account that could read no built-in index (`_audit`, `_usage`, `_detections`) that they do not read themselves.

- Permission: `rules:write`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `limit` | query | integer | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/backtest" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/rules/backtest/{id}

Progress of a check of past data and, once it is over, its result. The record is kept in the detect state file, so this answers after a restart too; a check that was running when the server stopped is `failed` with the code `backtest_interrupted`.

- Permission: `rules:write`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/backtest/aws.iam.access-key-created" \
  -H "Authorization: Bearer $API_KEY"
```

## DELETE /v1/rules/backtest/{id}

Stop a running check after the rules it is on. What it found so far is kept.

- Permission: `rules:write`.
- Audit action: `rule.backtest_cancel`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/rules/backtest/aws.iam.access-key-created" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/rules/{id}/exceptions

List the exceptions of a rule.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/exceptions" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/rules/{id}/exceptions

Add an exception to a rule. On an active rule it takes alerts away, exactly as a mute does, so it needs `rules:promote`; on a rule in staging or paused `rules:write` is enough. The audit record says which rule, in which status, what is exempted, why and until when.

- Permission: `rules:write`.
- Audit action: `rule_exception.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/exceptions" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/rules/{id}/exceptions/{eid}

Remove an exception. That makes the rule alert on more, never on less, so `rules:write` is enough whatever the rule's status.

- Permission: `rules:write`.
- Audit action: `rule_exception.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |
| `eid` | path | text | Required. For example `exc_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/exceptions/exc_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/rules/{id}/versions

Every kept version of a rule, newest first: number, who, when, what kind of change and which keys changed. The newest is the rule as it is now.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/versions" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/rules/{id}/versions/{n}

One version with its document and YAML.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |
| `n` | path | text | Required. For example `example` |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/versions/example" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/rules/{id}/revert

Make the rule what it was in an earlier version. The status is kept, and the change follows the rules of any change: without `rules:promote`, reverting what an active rule detects sends it to staging.

- Permission: `rules:write`.
- Audit action: `rule.revert`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/revert" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/rules/{id}/overrides

List overrides.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/overrides" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/rules/{id}/overrides

Replace the overrides of a rule: `severity` and `dedup` used instead of the rule's own. The rule is not edited, so the overrides survive a pack upgrade and a sync. A key that is null or left out is not overridden; `{}` removes them all.

- Permission: `rules:write`.
- Audit action: `rule.override`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/overrides" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/rules/{id}/maintenance-windows

The maintenance windows that cover a rule: its own and those of its pack. Ended windows are left out unless `?ended=true`.

- Permission: `rules:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |
| `ended` | query | boolean | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/maintenance-windows" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/rules/{id}/maintenance-windows

Mute a rule from `start` (default now) to `end`, or for `duration`. The rule is still evaluated and its detections are recorded, marked `muted`; no alert is opened and nothing is delivered.

- Permission: `rules:write`.
- Audit action: `rule.mute`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/maintenance-windows" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/rules/{id}/maintenance-windows/{wid}

End a maintenance window of the rule now (it is kept, ending now, and what it muted stays muted), or remove one that has not started or is over. A window of the rule's pack is ended on the pack.

- Permission: `rules:write`.
- Audit action: `rule.unmute`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `aws.iam.access-key-created` |
| `wid` | path | text | Required. For example `example` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created/maintenance-windows/example" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/alerts

List alerts, newest first. `status`, `severity`, `rule_id`, `assignee`, `tag`, `start` and `end` narrow the list.

- Permission: `alerts:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `status` | query | list | Optional |
| `severity` | query | list | Optional |
| `rule_id` | query | list | Optional |
| `assignee` | query | text | Optional |
| `tag` | query | text | Optional |
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `sla` | query | text | Optional |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/alerts" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/alerts/metrics

How alerts were answered: counts, time to acknowledge and to resolve, response targets met and breached, and open alerts by age, in total and per `group_by` (`severity`, `rule`, `assignee` or `source_type`). `start` and `end` choose the alerts by when they were opened (default: the last 30 days). Only the alerts the caller may see are counted. See `trailgrep.detect.sla`.

- Permission: `alerts:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `group_by` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/alerts/metrics" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/alerts/sla

The response targets in force, per severity, and the defaults. `version` is the version of the stored setting (0: nothing is stored), for the `PUT` that follows.

- Permission: `alerts:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/alerts/sla" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/alerts/sla

Set the response targets: `{"value": {"critical": {"acknowledge": "10m"}, ...}}`. What is not named keeps its default; `null` for a severity or a target means none. The value is checked before it is stored (the setting `alert_sla`). With `version` (the one `GET` gave) the targets are stored only while the setting is still at that version; otherwise the answer is 409 `version_conflict` and nothing is stored. Without `version` they replace whatever is there.

- Permission: `settings:write`.
- Audit action: `alert_sla.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `value` | body | JSON | Read by the handler |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/alerts/sla" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## PATCH /v1/alerts

The same change on several alerts. Alerts that cannot be changed are listed in `failed`; the others are changed.

- Permission: `alerts:write`.
- Audit action: `alert.bulk_update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `ids` | body | JSON | Read by the handler |
| `action` | body | JSON | Read by the handler |
| `case_id` | body | JSON | Read by the handler |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/alerts" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/alerts/{id}

Read one alert.

- Permission: `alerts:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `alr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/alerts/alr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PATCH /v1/alerts/{id}

Change one alert: status, assignee, note, verdict or case.

- Permission: `alerts:write`.
- Audit action: `alert.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `alr_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `action` | body | JSON | Read by the handler |
| `case_id` | body | JSON | Read by the handler |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/alerts/alr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/sink-types

Every destination type: its name, a one-line summary and the fields of its form (name, type, required, secret, default, help), in name order.

- Permission: `sinks:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/sink-types" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/sinks/preview

What a destination would send for an alert, without sending it.

- Permission: `sinks:read` or `rules:write`.
- Audit action: `POST /v1/sinks/preview` (the default for a write).

| Parameter | In | Type | Notes |
|---|---|---|---|
| `type` | body | JSON | Read by the handler |
| `action` | body | JSON | Read by the handler |
| `rule` | body | JSON | Read by the handler |
| `sample` | body | JSON | Read by the handler |
| `config` | body | JSON | Read by the handler |
| `name` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/sinks/preview" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/sinks

List sinks.

- Permission: `sinks:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/sinks" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/sinks

Create a sink.

- Permission: `sinks:write`.
- Audit action: `sink.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/sinks" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/sinks/{id}

Read one sink.

- Permission: `sinks:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sink_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/sinks/sink_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/sinks/{id}

Replace a sink.

- Permission: `sinks:write`.
- Audit action: `sink.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sink_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/sinks/sink_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/sinks/{id}

Delete a sink.

- Permission: `sinks:write`.
- Audit action: `sink.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sink_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/sinks/sink_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/sinks/{id}/test

Send a marked test alert. The secret is read inside the service, never here.

- Permission: `sinks:write`.
- Audit action: `sink.test`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sink_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/sinks/sink_01jf3q8z6m4k2v9x7c5b1n0d8a/test" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
