---
title: "Administration"
description: "Manage users, roles, API keys, settings, single sign-on, sessions, and read the audit log and usage."
order: 27
---

# Administration

This page lists the 40 endpoints that `trailgrep/api/routes/admin.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Administration](../../admin/index.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/users` | `users:read` | List users. |
| `POST` | `/v1/users` | `users:manage` | Create a user. |
| `GET` | `/v1/users/{id}` | `users:read` | Read one user. |
| `PATCH` | `/v1/users/{id}` | `users:manage` | Change a user. |
| `DELETE` | `/v1/users/{id}` | `users:manage` | Delete a user. |
| `GET` | `/v1/roles` | `users:read` | List roles. |
| `POST` | `/v1/roles` | `users:manage` | Create a role. |
| `GET` | `/v1/roles/{id}` | `users:read` | Read one role. |
| `PUT` | `/v1/roles/{id}` | `users:manage` | Replace a role. |
| `DELETE` | `/v1/roles/{id}` | `users:manage` | Delete a role nobody holds. |
| `GET` | `/v1/api-keys` | Any signed-in caller | `?unused_days=N` keeps the keys nobody has used for N days (or that were never used and are older than that); `?created_by=<user id>` keeps the keys that person made, for whomever. |
| `POST` | `/v1/api-keys` | Any signed-in caller | Create an API key. |
| `DELETE` | `/v1/api-keys/{id}` | Any signed-in caller | Revoke an API key. |
| `GET` | `/v1/service-accounts` | `users:read` | Every service account, oldest first, with its roles, its narrower data scope if it has one, who created it and when one of its keys was last used. |
| `POST` | `/v1/service-accounts` | `users:manage` | Body: `name`, `roles`, and optionally `description`, `scope` (`indexes`, `restriction_filter`, `masked_fields`) and `enabled`. |
| `GET` | `/v1/service-accounts/{id}` | `users:read` | One service account. |
| `PUT` | `/v1/service-accounts/{id}` | `users:manage` | Replace what can change: `roles` (required), `description` and `scope` (left out: cleared), `enabled` (left out: kept). |
| `DELETE` | `/v1/service-accounts/{id}` | `users:manage` | Delete a service account and every API key it has. |
| `GET` | `/v1/service-accounts/{id}/keys` | `keys:read` | The API keys of one service account, with who made each and when and from where it was last used. |
| `POST` | `/v1/service-accounts/{id}/keys` | `keys:manage` | Body: `name`, and optionally `roles` (a subset of the account's), `expires_at` or `expires_in_days`, and `allowed_cidrs`. |
| `DELETE` | `/v1/service-accounts/{id}/keys/{key_id}` | `keys:manage` | Revoke one API key of a service account. |
| `GET` | `/v1/settings` | `settings:read` | List settings. |
| `GET` | `/v1/settings/{name}` | `settings:read` | Read one setting. |
| `PUT` | `/v1/settings/{name}` | `settings:write` | Store the value of one setting: `{"value": ...}`. |
| `DELETE` | `/v1/settings/{name}` | `settings:write` | Delete a setting. |
| `GET` | `/v1/sso-connections` | `settings:read` | List single sign-on connections. |
| `POST` | `/v1/sso-connections` | `settings:write` | Create a single sign-on connection. |
| `GET` | `/v1/sso-connections/{id}` | `settings:read` | Read one single sign-on connection. |
| `PUT` | `/v1/sso-connections/{id}` | `settings:write` | Replace a single sign-on connection. |
| `DELETE` | `/v1/sso-connections/{id}` | `settings:write` | Delete a single sign-on connection. |
| `GET` | `/v1/scim-tokens` | `settings:read` | List SCIM tokens. |
| `POST` | `/v1/scim-tokens` | `settings:write` | Create a SCIM token. |
| `DELETE` | `/v1/scim-tokens/{id}` | `settings:write` | Revoke a SCIM token. |
| `GET` | `/v1/sessions` | Any signed-in caller | List sign-in sessions: the caller's own, or everyone's with `users:manage`. |
| `DELETE` | `/v1/sessions/{id}` | Any signed-in caller | End a sign-in session. |
| `GET` | `/v1/users/{id}/sessions` | `users:read` | One user's sessions that are still good, newest first: when each started and was last used, the address and the browser. |
| `DELETE` | `/v1/users/{id}/sessions` | `users:manage` | End every session of a user: they are signed out everywhere at once. |
| `POST` | `/v1/users/{id}/mfa/reset` | `users:manage` | Remove a user's authenticator and recovery codes, for a lost phone. |
| `GET` | `/v1/audit` | `audit:read` | Audit events, newest first. |
| `GET` | `/v1/usage` | `usage:read` | Bytes ingested and scanned per day, from the store's daily counters. |

## GET /v1/users

List users.

- Permission: `users:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `type` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/users" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/users

Create a user.

- Permission: `users:manage`.
- Audit action: `user.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `username` | body | JSON | Read by the handler |
| `email` | body | JSON | Read by the handler |
| `password` | body | JSON | Read by the handler |
| `roles` | body | JSON | Read by the handler |
| `name` | body | JSON | Read by the handler |
| `display_name` | body | JSON | Read by the handler |
| `type` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/users" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/users/{id}

Read one user.

- Permission: `users:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `usr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/users/usr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PATCH /v1/users/{id}

Change a user.

- Permission: `users:manage`.
- Audit action: `user.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `usr_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `active` | body | JSON | Read by the handler |
| `status` | body | JSON | Read by the handler |
| `version` | body | JSON | Read by the handler |
| `roles` | body | JSON | Read by the handler |
| `email` | body | JSON | Read by the handler |
| `name` | body | JSON | Read by the handler |
| `display_name` | body | JSON | Read by the handler |
| `password` | body | JSON | Read by the handler |
| `unlock` | body | JSON | Read by the handler |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/v1/users/usr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/users/{id}

Delete a user.

- Permission: `users:manage`.
- Audit action: `user.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `usr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/users/usr_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/roles

List roles.

- Permission: `users:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/roles" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/roles

Create a role.

- Permission: `users:manage`.
- Audit action: `role.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/roles" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/roles/{id}

Read one role.

- Permission: `users:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `analyst` |

```bash
curl \
  "http://127.0.0.1:8280/v1/roles/analyst" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/roles/{id}

Replace a role.

- Permission: `users:manage`.
- Audit action: `role.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `analyst` |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/roles/analyst" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/roles/{id}

Delete a role nobody holds. While anything still gives it, the answer is 409 `role_in_use`, and `in_use` in the error lists what: `kind` (`user`, `service_account`, `group`, `sso_connection`, `sso_user`, `scim_mapping`, `scim_user`, `api_key`), `count` and up to ten `names` of each.

- Permission: `users:manage`.
- Audit action: `role.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `analyst` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/roles/analyst" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/api-keys

`?unused_days=N` keeps the keys nobody has used for N days (or that were never used and are older than that); `?created_by=<user id>` keeps the keys that person made, for whomever. With either, the answer is the whole list, not a page.

- Permission: Any signed-in caller.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `user_id` | query | text | Optional |
| `unused_days` | query | text | Optional |
| `created_by` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/api-keys" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/api-keys

Create an API key. The key is in the answer once and is never shown again.

- Permission: Any signed-in caller.
- Audit action: `api_key.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `user_id` | body | JSON | Read by the handler |
| `name` | body | JSON | Read by the handler |
| `roles` | body | JSON | Read by the handler |
| `expires_at` | body | JSON | Read by the handler |
| `expires_in_days` | body | JSON | Read by the handler |
| `allowed_cidrs` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/api-keys" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/api-keys/{id}

Revoke an API key.

- Permission: Any signed-in caller.
- Audit action: `api_key.revoke`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `key_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/api-keys/key_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/service-accounts

Every service account, oldest first, with its roles, its narrower data scope if it has one, who created it and when one of its keys was last used. The account that `TRAILGREP_ADMIN_API_KEY` creates is in the list.

- Permission: `users:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/service-accounts" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/service-accounts

Body: `name`, `roles`, and optionally `description`, `scope` (`indexes`, `restriction_filter`, `masked_fields`) and `enabled`. The roles and the scope must be within what the caller holds.

- Permission: `users:manage`.
- Audit action: `service_account.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | body | JSON | Read by the handler |
| `roles` | body | JSON | Read by the handler |
| `description` | body | JSON | Read by the handler |
| `scope` | body | JSON | Read by the handler |
| `enabled` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/service-accounts" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/service-accounts/{id}

One service account. The id of a person answers 404.

- Permission: `users:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/service-accounts/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/service-accounts/{id}

Replace what can change: `roles` (required), `description` and `scope` (left out: cleared), `enabled` (left out: kept). `version` guards against a lost update.

- Permission: `users:manage`.
- Audit action: `service_account.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `enabled` | body | JSON | Read by the handler |
| `roles` | body | JSON | Read by the handler |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/service-accounts/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/service-accounts/{id}

Delete a service account and every API key it has. A key cannot delete the account it belongs to.

- Permission: `users:manage`.
- Audit action: `service_account.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/service-accounts/id_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/service-accounts/{id}/keys

The API keys of one service account, with who made each and when and from where it was last used. The secret is never in the list.

- Permission: `keys:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/service-accounts/id_01jf3q8z6m4k2v9x7c5b1n0d8a/keys" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/service-accounts/{id}/keys

Body: `name`, and optionally `roles` (a subset of the account's), `expires_at` or `expires_in_days`, and `allowed_cidrs`. The key is in the answer once.

- Permission: `keys:manage`.
- Audit action: `api_key.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `name` | body | JSON | Read by the handler |
| `roles` | body | JSON | Read by the handler |
| `expires_at` | body | JSON | Read by the handler |
| `expires_in_days` | body | JSON | Read by the handler |
| `allowed_cidrs` | body | JSON | Read by the handler |
| `user_id` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/service-accounts/id_01jf3q8z6m4k2v9x7c5b1n0d8a/keys" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/service-accounts/{id}/keys/{key_id}

Revoke one API key of a service account. It stops working at once. A key of another account answers 404 here.

- Permission: `keys:manage`.
- Audit action: `api_key.revoke`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `id_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `key_id` | path | text | Required. For example `example` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/service-accounts/id_01jf3q8z6m4k2v9x7c5b1n0d8a/keys/example" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/settings

List settings.

- Permission: `settings:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/settings" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/settings/{name}

Read one setting.

- Permission: `settings:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `pricing` |

```bash
curl \
  "http://127.0.0.1:8280/v1/settings/pricing" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/settings/{name}

Store the value of one setting: `{"value": ...}`. The settings whose form is known (`alert_sla`, `entity_risk`) are checked first, and a value they could not use is refused with 400 and the path of what to change in `field`. With `version` (the one `GET` gave) the value is stored only while the setting is still at that version; otherwise the answer is 409 `version_conflict` and nothing is stored. `version: 0` says that `GET` answered 404: the value is stored only while there is still no setting of that name.

- Permission: `settings:write`.
- Audit action: `setting.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `pricing` |
| `value` | body | JSON | Read by the handler |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/settings/pricing" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/settings/{name}

Delete a setting.

- Permission: `settings:write`.
- Audit action: `setting.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | path | text | Required. For example `pricing` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/settings/pricing" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/sso-connections

List single sign-on connections.

- Permission: `settings:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/sso-connections" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/sso-connections

Create a single sign-on connection.

- Permission: `settings:write`.
- Audit action: `sso_connection.create`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/sso-connections" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/sso-connections/{id}

Read one single sign-on connection.

- Permission: `settings:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sso_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/sso-connections/sso_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## PUT /v1/sso-connections/{id}

Replace a single sign-on connection.

- Permission: `settings:write`.
- Audit action: `sso_connection.update`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sso_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `version` | body | JSON | Read by the handler |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/v1/sso-connections/sso_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/sso-connections/{id}

Delete a single sign-on connection.

- Permission: `settings:write`.
- Audit action: `sso_connection.delete`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `sso_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/sso-connections/sso_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/scim-tokens

List SCIM tokens.

- Permission: `settings:read`.

```bash
curl \
  "http://127.0.0.1:8280/v1/scim-tokens" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/scim-tokens

Create a SCIM token. The token is in the answer once and is never shown again.

- Permission: `settings:write`.
- Audit action: `scim_token.create`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `name` | body | JSON | Read by the handler |
| `expires_in_days` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/scim-tokens" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## DELETE /v1/scim-tokens/{id}

Revoke a SCIM token.

- Permission: `settings:write`.
- Audit action: `scim_token.revoke`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `scim_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/scim-tokens/scim_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/sessions

List sign-in sessions: the caller's own, or everyone's with `users:manage`.

- Permission: Any signed-in caller.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `user_id` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/sessions" \
  -H "Authorization: Bearer $API_KEY"
```

## DELETE /v1/sessions/{id}

End a sign-in session.

- Permission: Any signed-in caller.
- Audit action: `session.revoke`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `ses_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/sessions/ses_01jf3q8z6m4k2v9x7c5b1n0d8a" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/users/{id}/sessions

One user's sessions that are still good, newest first: when each started and was last used, the address and the browser. Also says whether two-step sign-in is on for the user.

- Permission: `users:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `usr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  "http://127.0.0.1:8280/v1/users/usr_01jf3q8z6m4k2v9x7c5b1n0d8a/sessions" \
  -H "Authorization: Bearer $API_KEY"
```

## DELETE /v1/users/{id}/sessions

End every session of a user: they are signed out everywhere at once. The session making this request is kept when it is the caller's own. API keys are not touched; revoke those one by one, or disable the user.

- Permission: `users:manage`.
- Audit action: `session.revoke`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `usr_01jf3q8z6m4k2v9x7c5b1n0d8a` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/v1/users/usr_01jf3q8z6m4k2v9x7c5b1n0d8a/sessions" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/users/{id}/mfa/reset

Remove a user's authenticator and recovery codes, for a lost phone. Body: `{"reason": "..."}` (optional, kept in the audit log). Every session of the user ends. If the workspace requires two-step sign-in, the user sets it up again at their next sign-in. Answers `reset: false` when there was nothing to remove.

- Permission: `users:manage`.
- Audit action: `mfa.reset`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `id` | path | text | Required. For example `usr_01jf3q8z6m4k2v9x7c5b1n0d8a` |
| `reason` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/users/usr_01jf3q8z6m4k2v9x7c5b1n0d8a/mfa/reset" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/audit

Audit events, newest first. `next` in the answer is the `cursor` of the page after it; send it back with the same filters.

- Permission: `audit:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `actor` | query | text | Optional |
| `action` | query | text | Optional |
| `outcome` | query | text | Optional |
| `limit` | query | integer | Default `50` |
| `cursor` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/audit" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/usage

Bytes ingested and scanned per day, from the store's daily counters.

- Permission: `usage:read`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `start` | query | text | Optional |
| `end` | query | text | Optional |
| `by` | query | text | Default `day` |

```bash
curl \
  "http://127.0.0.1:8280/v1/usage" \
  -H "Authorization: Bearer $API_KEY"
```
