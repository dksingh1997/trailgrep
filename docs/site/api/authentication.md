---
title: API authentication
description: Authenticate API calls with an API key, know which other credentials exist and where each is accepted, and read a refused call.
order: 10
---

# API authentication

Every call to the API is made as someone: a user, through an API key or a browser
session, or a sender or identity provider with a token of its own. This page shows how
to send each credential and what the server answers when it refuses one. How keys,
roles and sessions are managed is in [Administration](../admin/index.md).

## The shortest example

Create a key, then use it:

```bash
curl -X POST http://127.0.0.1:8280/v1/api-keys \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "docs-probe", "user_id": "usr_01ma9n7nqrx343fc25469qpwzx", "roles": ["reader"]}'
```

The server code answered 201. The key itself is in the answer, once:

```json
{
  "id": "key_01ma9n7nqrf9z6qk467qs76tve",
  "name": "docs-probe",
  "prefix": "tgk_868b",
  "roles": ["reader"],
  "user_id": "usr_01ma9n7nqrx343fc25469qpwzx",
  "owner": "reader1",
  "created_by": "root2",
  "created_at": "2026-12-20T12:01:15.000000Z",
  "last_used_at": null,
  "expires_at": null,
  "key": "tgk_868b0000000000000000000000000000"
}
```

The `key` value here is shortened and made up after its prefix. Send the real one with
every call:

```bash
curl http://127.0.0.1:8280/v1/me -H "Authorization: Bearer $API_KEY"
```

## Credentials

| Credential | Looks like | Send it as | Accepted on |
|---|---|---|---|
| API key | `tgk_` and 32 hexadecimal characters | `Authorization: Bearer <key>` | Every endpoint that needs a signed-in caller |
| Session | A cookie named `trailgrep_session` | The browser sends it | The same endpoints; used by the web app |
| Push token | Starts with `trailgrep_push_` | `Authorization: Bearer <token>`, or one of the other forms in [HTTP push](../ingestion/http-push.md) | The push and HEC endpoints of its connection only |
| SCIM token | Created with `POST /v1/scim-tokens` | `Authorization: Bearer <token>` | `/scim/v2/` only |
| None | | | The public endpoints: `GET /healthz`, `GET /readyz`, the sign-in endpoints |

A push token and a SCIM token are not API keys. They open nothing else, and an API key
does not work in their place.

## API keys

- A key belongs to a user and can never do more than that user. `roles` on the key
  narrows it further: a key may carry only roles its owner holds. Asking for more is
  refused:

```json
{
  "error": {
    "code": "invalid_resource",
    "message": "an API key can only carry roles its owner holds; not held: reader",
    "field": "roles"
  }
}
```

- Leave out `user_id` to create a key for yourself. Creating one for another user needs
  `keys:manage`.
- Give a key an end with `expires_in_days` or `expires_at`.
- The key is shown once. Only a hash is stored.
- `GET /v1/api-keys` lists keys with their prefix and last use.
  `DELETE /v1/api-keys/{id}` revokes one at once.

For automation, create a user for the integration, give it the smallest role that
works, and create the key for that user. The audit log then names the integration.
See [API keys](../admin/api-keys.md) and
[Roles and permissions](../admin/roles-and-permissions.md).

## Browser sessions

`POST /v1/auth/login` with `username` and `password` sets the session cookie. A call
that changes something and is authenticated by the cookie must also carry the CSRF
token in the `X-CSRF-Token` header; the token is in the sign-in answer and in
`GET /v1/me`. Calls with an API key need no CSRF token.

Use a session only from a browser. For a script, use an API key. See
[Authentication](../admin/authentication.md) and [Single sign-on](../admin/sso.md).

## What a refused call looks like

No credentials, on an endpoint that needs them. Status 401, with the header
`WWW-Authenticate: Bearer realm="trailgrep"`:

```json
{"error": {"code": "unauthenticated", "message": "Sign in or send an API key."}}
```

A key that is malformed, unknown, expired or revoked, or whose owner is disabled.
Status 401, and the same answer for all of them, so that a caller cannot tell which:

```json
{"error": {"code": "unauthenticated", "message": "invalid or expired API key"}}
```

A key that is the right one, in a workspace that was restored from a backup into a data
directory without a store. Status 401 with a code of its own, so that a program can tell
it from a key that is wrong; the message says how an administrator releases the keys
of the backup (see "Keys, users and sessions after a restore" in
[Backup and restore](../operations/backup-and-restore.md)):

```json
{"error": {"code": "credentials_held", "message": "This API key is held. The workspace was restored from a backup made 2026-12-24T07:14:21Z, and nothing says what was revoked or removed after that backup, so no API key, password, single sign-on connection or SCIM token of the backup signs in until an administrator has released them: `trailgrep admin acknowledge-restore` on the server, or POST /v1/admin/restore/acknowledge with the administrator key of the environment (TRAILGREP_ADMIN_API_KEY)."}}
```

A valid caller without the permission. Status 403, with the permission that is missing:

```json
{
  "error": {
    "code": "forbidden",
    "message": "Your role does not allow this. It needs the permission rules:write.",
    "needs": ["rules:write"]
  }
}
```

All four are real answers of the server code. Refused calls are recorded in the audit
log; see [Audit log](../admin/audit.md).

## Permissions and data scope

Each endpoint needs one permission, which the [reference](reference/index.md) lists.
Two callers with the same permission can still see different data: a role can limit
which indexes a caller reads (`indexes`), add a filter to every query
(`restriction_filter`) and mask fields (`masked_fields`).
`GET /v1/me` shows the caller's `permissions` and `data_scope`. See
[Roles and permissions](../admin/roles-and-permissions.md) for the fields of a role, and
[Data scope](../admin/data-scope.md) for what each part does to queries, alerts, cases,
reports and playbook runs.

## Limits

- There is no OAuth client-credentials flow and no short-lived token exchange. An API
  key is a long-lived bearer secret; give it an expiry and rotate it.
- A key cannot be limited to a network range.
- There is no request signing. Use TLS: give the server a certificate with `tls_cert`
  and `tls_key`, or end TLS in a proxy. See [TLS](../operations/tls.md) and the
  [hardening checklist](../operations/security-hardening.md).
- Keys are not scoped to single endpoints. The role decides.
