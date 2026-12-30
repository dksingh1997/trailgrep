---
title: "Status and Home"
description: "Check liveness, read the server status, load the Home page data, scrape the metrics and fetch the OpenAPI document."
order: 31
---

# Status and Home

This page lists the 9 endpoints that `trailgrep/api/routes/core.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Health and self-monitoring](../../operations/health.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/healthz` | Public | Liveness for load balancers and container probes. |
| `GET` | `/readyz` | Public | Readiness for load balancers and container probes. |
| `GET` | `/v1/status` | `health:read` | The state of the engine, the sources, the rules, the sinks and the server's own parts, for the caller's permissions. |
| `GET` | `/v1/home` | Any signed-in caller | One response with every Home panel the caller may see. |
| `GET` | `/metrics` | `settings:read` | Requests by route and status, latency, ingest, queries, alerts, sink deliveries, scheduler lag and engine reachability, in the Prometheus text format. |
| `GET` | `/v1/openapi.json` | Any signed-in caller | This API as an OpenAPI 3 document: every path and method the server registers, with its permission as `x-permission`. |
| `GET` | `/v1/admin/secrets` | `settings:write` | Which encryption key each stored secret is under: the id of the current key, the ids of the earlier keys the server was started with, how many stored values are under each, and the values that still wait for a rotation (`items`, at most `limit`, 500 unless given). |
| `POST` | `/v1/admin/secrets/rotate` | `settings:write` | Re-encrypt every stored secret with the current key (`TRAILGREP_SECRET_KEY`). |
| `POST` | `/v1/admin/restore/acknowledge` | `settings:write` | Say that the API keys, users and roles of this workspace were looked at after a restore that left them as of the backup (`trailgrep restore` into a data directory without the store of that workspace, or with `--credentials-as-of-backup`). |

## GET /healthz

Liveness for load balancers and container probes. Without a sign-in it touches neither the engine nor the database, so it answers while they are slow. A caller who may read the settings also gets `process`: the role of this process (`primary`, `standby`, `api` or `worker`) and which process holds the worker lease.

- Permission: Public.

```bash
curl \
  "http://127.0.0.1:8280/healthz"
```

## GET /readyz

Readiness for load balancers and container probes. Ready when the database opens and the search engine answers its health call, each within its bound: two seconds, or what `TRAILGREP_READY_DATABASE_SECONDS` and `TRAILGREP_READY_ENGINE_SECONDS` say. Otherwise the answer is 503 with one word: `database`, `engine`, or `threads` when the process could not start the thread of a check. It needs no sign-in and says nothing else, a hung engine holds it no longer than the bound, and a process of every role answers it, a worker too.

- Permission: Public.

```bash
curl \
  "http://127.0.0.1:8280/readyz"
```

## GET /v1/status

The state of the engine, the sources, the rules, the sinks and the server's own parts, for the caller's permissions.

- Permission: `health:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/status" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/home

One response with every Home panel the caller may see. A panel whose service is not running is null and `reasons` says why.

- Permission: Any signed-in caller.

```bash
curl \
  "http://127.0.0.1:8280/v1/home" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /metrics

Requests by route and status, latency, ingest, queries, alerts, sink deliveries, scheduler lag and engine reachability, in the Prometheus text format. A monitoring system may send the metrics token (`TRAILGREP_METRICS_TOKEN`) as a bearer token instead of signing in.

- Permission: `settings:read`.

```bash
curl \
  "http://127.0.0.1:8280/metrics" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/openapi.json

This API as an OpenAPI 3 document: every path and method the server registers, with its permission as `x-permission`. Any signed-in caller may read it.

- Permission: Any signed-in caller.

```bash
curl \
  "http://127.0.0.1:8280/v1/openapi.json" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/admin/secrets

Which encryption key each stored secret is under: the id of the current key, the ids of the earlier keys the server was started with, how many stored values are under each, and the values that still wait for a rotation (`items`, at most `limit`, 500 unless given). A key id is a fingerprint of a key. No secret and no key is in the answer.

- Permission: `settings:write`.

```bash
curl \
  "http://127.0.0.1:8280/v1/admin/secrets" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/admin/secrets/rotate

Re-encrypt every stored secret with the current key (`TRAILGREP_SECRET_KEY`). Run it after starting the server with the new key in `TRAILGREP_SECRET_KEY` and the previous one in `TRAILGREP_SECRET_KEY_OLD`. The body is empty: a key is never sent to the API. Answers `rotated`, the number of values rewritten (0 when all were current, so the call is safe to repeat), and the state afterwards. It is refused, and nothing is changed, when no key is set (`secret_key_missing`) or when a stored value is under a key the server was not given (`old_key_missing`).

- Permission: `settings:write`.
- Audit action: `secrets.rotate`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/admin/secrets/rotate" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/admin/restore/acknowledge

Say that the API keys, users and roles of this workspace were looked at after a restore that left them as of the backup (`trailgrep restore` into a data directory without the store of that workspace, or with `--credentials-as-of-backup`). Until then `GET /v1/status` is `degraded` with the reason `restore.access`, and health lists the part `credentials` as not settled. After a restore into a data directory without that store the credentials of the backup are held (an API key, a password, a single sign-on connection and a SCIM token of the backup is refused with 401 `credentials_held`), and this call is their release. So it is made with a credential that is not held: the administrator key of the environment (`TRAILGREP_ADMIN_API_KEY`) or one made since the restore; on the server, `trailgrep admin acknowledge-restore` needs none. What was deleted while they were held stays deleted. The body is empty. Answers `acknowledged` (false, with nothing changed, when nothing waited, so the call is safe to repeat) and `restore`: what the last restore did with access, with `held` and, after a release, `released`, the number of API keys, users, SCIM tokens and single sign-on connections it let in; null on a workspace that was not restored. The audit log gets `workspace.restore_acknowledged` with who did it and the same numbers.

- Permission: `settings:write`.
- Audit action: `workspace.restore_acknowledged`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/admin/restore/acknowledge" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```
