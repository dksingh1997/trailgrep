---
title: "Sign-in and identity"
description: "Sign in, sign out, read the caller's identity and permissions, and reach the SCIM endpoints."
order: 28
---

# Sign-in and identity

This page lists the 23 endpoints that `trailgrep/api/routes/auth.py` registers. It is generated from the router by `trailgrep.api.docgen`; do not edit it by hand.

What these endpoints are for is explained in [Authentication](../../api/authentication.md). [Authentication](../authentication.md), [errors](../errors.md) and [paging](../paging.md) work the same on every endpoint.

> **Note** The request lines below are built from the route table. They were not sent to a running server. `$API_KEY` stands for an API key and `body.json` for a file that holds the JSON body.

## Endpoints

| Method | Path | Permission | Summary |
|---|---|---|---|
| `GET` | `/v1/auth/status` | Public | What the sign-in page needs before anyone is signed in. |
| `POST` | `/v1/auth/setup` | Public | Create the first administrator and sign them in: `{"username", "password"}`, and optionally `email`, `name`, `workspace`. |
| `POST` | `/v1/auth/login` | Public | Password sign-in: `{"username", "password"}`. |
| `POST` | `/v1/auth/logout` | Public | End the session and clear the cookies. |
| `POST` | `/v1/auth/mfa/verify` | Public | The second step of a sign-in: `{"code": "123456"}` from the authenticator app, or one of the recovery codes. |
| `POST` | `/v1/auth/mfa/setup` | Public | Start setting up an authenticator during sign-in, when the workspace requires two-step sign-in and the account has none. |
| `POST` | `/v1/auth/mfa/setup/confirm` | Public | Finish setting up the authenticator with its first code, `{"code": "123456"}`, and sign in. |
| `GET` | `/v1/auth/mfa` | Any signed-in caller | Whether two-step sign-in is on for the caller, whether the workspace requires it, how many recovery codes are left, and whether this session passed it. |
| `POST` | `/v1/auth/mfa/enroll` | Any signed-in caller | Start setting up an authenticator: `{"password": ...}`. |
| `POST` | `/v1/auth/mfa/enroll/confirm` | Any signed-in caller | Turn two-step sign-in on with the first code from the authenticator: `{"code": "123456"}`. |
| `POST` | `/v1/auth/mfa/disable` | Any signed-in caller | Turn your own two-step sign-in off: `{"code": ...}` from the authenticator or a recovery code. |
| `POST` | `/v1/auth/mfa/recovery-codes` | Any signed-in caller | Replace your recovery codes: `{"code": ...}` from the authenticator. |
| `POST` | `/v1/auth/password` | Any signed-in caller | Change your own password: `{"current_password", "new_password"}`. |
| `POST` | `/v1/auth/sessions/revoke-others` | Any signed-in caller | End every session of yours except the one making this request (sign out everywhere else). |
| `GET` | `/v1/auth/oidc/start` | Public | Begin single sign-on: `?connection=<id or name>` (optional when there is one). |
| `GET` | `/v1/auth/oidc/callback` | Public | Finish single sign-on and send the browser to the app, or back to the sign-in page with the reason when it failed. |
| `GET` | `/v1/me` | Any signed-in caller | The caller: user, roles, permissions, data scope. |
| `GET` | `/v1/permissions` | Any signed-in caller | The permission catalogue and the built-in roles, for the role editor. |
| `GET` | `/scim/v2/{rest:path}` | A SCIM token | SCIM 2.0. |
| `POST` | `/scim/v2/{rest:path}` | A SCIM token | SCIM 2.0. |
| `PUT` | `/scim/v2/{rest:path}` | A SCIM token | SCIM 2.0. |
| `PATCH` | `/scim/v2/{rest:path}` | A SCIM token | SCIM 2.0. |
| `DELETE` | `/scim/v2/{rest:path}` | A SCIM token | SCIM 2.0. |

## GET /v1/auth/status

What the sign-in page needs before anyone is signed in. `setup` says whether the first administrator is still to be created and which proof that takes: the admin API key of the install (`needs_bootstrap_key`), or being on the server itself (`local_only`).

- Permission: Public.

```bash
curl \
  "http://127.0.0.1:8280/v1/auth/status"
```

## POST /v1/auth/setup

Create the first administrator and sign them in: `{"username", "password"}`, and optionally `email`, `name`, `workspace`. Works only while no person can sign in (service accounts and accounts without a password do not count).

- Permission: Public.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `bootstrap_key` | body | JSON | Read by the handler |
| `username` | body | JSON | Read by the handler |
| `email` | body | JSON | Read by the handler |
| `password` | body | JSON | Read by the handler |
| `name` | body | JSON | Read by the handler |
| `display_name` | body | JSON | Read by the handler |
| `workspace` | body | JSON | Read by the handler |
| `workspace_name` | body | JSON | Read by the handler |
| `type` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/setup" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/login

Password sign-in: `{"username", "password"}`. Sets the session cookie.

- Permission: Public.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `email` | body | JSON | Read by the handler |
| `username` | body | JSON | Read by the handler |
| `password` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/logout

End the session and clear the cookies. With a cookie session the CSRF header is required, so another site cannot sign a user out. A request with no session, or one that has already ended, still clears the cookies and answers 200.

- Permission: Public.
- Exempt from the browser CSRF check.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/logout" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/mfa/verify

The second step of a sign-in: `{"code": "123456"}` from the authenticator app, or one of the recovery codes. Needs the half-session cookie that `login` set and its CSRF token; answers like `login` and sets the session cookie. A code works once. A wrong code counts as a failed sign-in, and a few of them end the half-session.

- Permission: Public.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `code` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/mfa/verify" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/mfa/setup

Start setting up an authenticator during sign-in, when the workspace requires two-step sign-in and the account has none. Needs the half-session cookie. Answers with the secret and the `otpauth://` URI to scan; this is the only time the secret is shown. Asking again makes a new secret and the earlier one stops working.

- Permission: Public.
- Exempt from the browser CSRF check.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/mfa/setup" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/mfa/setup/confirm

Finish setting up the authenticator with its first code, `{"code": "123456"}`, and sign in. Answers like `login`, plus `recovery_codes`: ten codes, each good for one sign-in when the authenticator is not at hand. They are shown this once.

- Permission: Public.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `code` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/mfa/setup/confirm" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/auth/mfa

Whether two-step sign-in is on for the caller, whether the workspace requires it, how many recovery codes are left, and whether this session passed it. Never the secret or a code.

- Permission: Any signed-in caller.

```bash
curl \
  "http://127.0.0.1:8280/v1/auth/mfa" \
  -H "Authorization: Bearer $API_KEY"
```

## POST /v1/auth/mfa/enroll

Start setting up an authenticator: `{"password": ...}`. The password is asked for again so that a session left open cannot be used to attach someone else's authenticator. Answers with the secret and the `otpauth://` URI, once.

- Permission: Any signed-in caller.
- Audit action: `mfa.enroll_start`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `password` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/mfa/enroll" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/mfa/enroll/confirm

Turn two-step sign-in on with the first code from the authenticator: `{"code": "123456"}`. This session stays; your other sessions end. Answers with the ten recovery codes, shown this once.

- Permission: Any signed-in caller.
- Audit action: `mfa.enroll`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `code` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/mfa/enroll/confirm" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/mfa/disable

Turn your own two-step sign-in off: `{"code": ...}` from the authenticator or a recovery code. Refused while the workspace requires two-step sign-in.

- Permission: Any signed-in caller.
- Audit action: `mfa.disable`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `code` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/mfa/disable" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/mfa/recovery-codes

Replace your recovery codes: `{"code": ...}` from the authenticator. The old codes stop working; the ten new ones are shown this once.

- Permission: Any signed-in caller.
- Audit action: `mfa.recovery_codes`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `code` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/mfa/recovery-codes" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/password

Change your own password: `{"current_password", "new_password"}`. The new one must meet the password policy; the answer says what to fix. Every other session of yours ends, and this one stays.

- Permission: Any signed-in caller.
- Audit action: `auth.password_change`.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `current_password` | body | JSON | Read by the handler |
| `new_password` | body | JSON | Read by the handler |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/password" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## POST /v1/auth/sessions/revoke-others

End every session of yours except the one making this request (sign out everywhere else). Answers with how many ended.

- Permission: Any signed-in caller.
- Audit action: `session.revoke`.

The handler passes the whole body to the service. The guide page linked above lists its fields.

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/v1/auth/sessions/revoke-others" \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @body.json
```

## GET /v1/auth/oidc/start

Begin single sign-on: `?connection=<id or name>` (optional when there is one).

- Permission: Public.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `connection` | query | text | Optional |
| `login_hint` | query | text | Optional |

```bash
curl \
  "http://127.0.0.1:8280/v1/auth/oidc/start"
```

## GET /v1/auth/oidc/callback

Finish single sign-on and send the browser to the app, or back to the sign-in page with the reason when it failed. `trailgrep.auth` records the outcome.

- Permission: Public.

```bash
curl \
  "http://127.0.0.1:8280/v1/auth/oidc/callback"
```

## GET /v1/me

The caller: user, roles, permissions, data scope.

- Permission: Any signed-in caller.

```bash
curl \
  "http://127.0.0.1:8280/v1/me" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /v1/permissions

The permission catalogue and the built-in roles, for the role editor.

- Permission: Any signed-in caller.

```bash
curl \
  "http://127.0.0.1:8280/v1/permissions" \
  -H "Authorization: Bearer $API_KEY"
```

## GET /scim/v2/{rest:path}

SCIM 2.0. `trailgrep.auth.scim` checks the SCIM bearer token and records changes.

- Permission: A SCIM token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `rest` | path | text | Required. For example `Users` |

```bash
curl \
  "http://127.0.0.1:8280/scim/v2/Users" \
  -H "Authorization: Bearer $SCIM_TOKEN"
```

## POST /scim/v2/{rest:path}

SCIM 2.0. `trailgrep.auth.scim` checks the SCIM bearer token and records changes.

- Permission: A SCIM token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `rest` | path | text | Required. For example `Users` |

```bash
curl \
  -X POST \
  "http://127.0.0.1:8280/scim/v2/Users" \
  -H "Authorization: Bearer $SCIM_TOKEN"
```

## PUT /scim/v2/{rest:path}

SCIM 2.0. `trailgrep.auth.scim` checks the SCIM bearer token and records changes.

- Permission: A SCIM token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `rest` | path | text | Required. For example `Users` |

```bash
curl \
  -X PUT \
  "http://127.0.0.1:8280/scim/v2/Users" \
  -H "Authorization: Bearer $SCIM_TOKEN"
```

## PATCH /scim/v2/{rest:path}

SCIM 2.0. `trailgrep.auth.scim` checks the SCIM bearer token and records changes.

- Permission: A SCIM token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `rest` | path | text | Required. For example `Users` |

```bash
curl \
  -X PATCH \
  "http://127.0.0.1:8280/scim/v2/Users" \
  -H "Authorization: Bearer $SCIM_TOKEN"
```

## DELETE /scim/v2/{rest:path}

SCIM 2.0. `trailgrep.auth.scim` checks the SCIM bearer token and records changes.

- Permission: A SCIM token.
- Exempt from the browser CSRF check.

| Parameter | In | Type | Notes |
|---|---|---|---|
| `rest` | path | text | Required. For example `Users` |

```bash
curl \
  -X DELETE \
  "http://127.0.0.1:8280/scim/v2/Users" \
  -H "Authorization: Bearer $SCIM_TOKEN"
```
