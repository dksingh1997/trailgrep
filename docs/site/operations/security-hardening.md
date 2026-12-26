---
title: Security hardening checklist
description: Go through the settings and practices to check before a Trailgrep deployment holds production logs, each with the reason and the page that explains it.
order: 70
---

# Security hardening checklist

Trailgrep holds your security logs and can read your log buckets, so treat it as a
high-value system. This checklist is what to verify before production and at each
review. Every item states what to do, why, and where the detail is. The design behind
the items is in [Security model](../overview/security-model.md).

## The shortest example

Three checks that take a minute. The server answers on loopback only, a call without
credentials is refused, and the secret key is set:

```bash
curl -i http://127.0.0.1:8280/v1/rules
```

```bash
curl http://127.0.0.1:8280/v1/status -H "Authorization: Bearer $API_KEY"
```

The first must answer 401. In the second, `store.secret_key_set` must be `true`; it was
in the real answer shown in [Upgrading](upgrading.md).

> **Note** The 401 for a call without credentials is covered by the project's tests.
> The `curl` commands were not run against a listening server for this page.

## Network

| Check | Why | Detail |
|---|---|---|
| The server listens on loopback or a private address | The default `listen` is `127.0.0.1:8280`. Do not bind a public address directly | [Deployment models](../overview/deployment-models.md) |
| People reach the server over HTTPS only: the server's own TLS (`tls_cert`, `tls_key`) or a proxy in front | Without it, passwords, session cookies and API keys cross the network in the clear | [TLS and reverse proxies](tls.md) |
| `public_url` is the `https://` address people use | With an HTTPS public URL the session cookie gets the `Secure` flag and responses carry `Strict-Transport-Security` | [Authentication](../admin/authentication.md) |
| `trust_proxy` is on only behind a proxy you run | It makes the server take the caller's address from `X-Forwarded-For`, which a direct caller can forge. The address is what the audit log records | [Authentication](../admin/authentication.md) |
| The search engine is reachable only from the server | The built-in engine keeps every event in the folder or bucket `engine_url` names, and a Quickwit node has no sign-in. Anyone who reaches either reads every event and bypasses roles | [Security model](../overview/security-model.md) |
| The rate limits fit your traffic | Each API key or session, and each address without a credential, is held to a number of requests a minute. The defaults are generous; lower `anonymous` on a server that faces the internet | [Request limits](request-limits.md) |
| `GET /metrics` is read with the metrics token or a key that holds only `settings:read` | The page is never open, and the token opens nothing else | [Metrics](metrics.md) |
| Push endpoints are exposed on their own path or host | Senders need only the push and HEC paths, not the whole API | [HTTP push](../ingestion/http-push.md) |

The API adds these headers to every response by itself: `X-Content-Type-Options:
nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a
`Content-Security-Policy` of `default-src 'none'`, `Cross-Origin-Resource-Policy:
same-origin` and `Cache-Control: no-store`. Do not strip them in the proxy.

## Secrets

| Check | Why | Detail |
|---|---|---|
| `TRAILGREP_SECRET_KEY` is set, random and at least 32 characters | It encrypts inline secrets. The server refuses a key shorter than 16 characters | [Secrets](../admin/secrets.md) |
| The secret key comes from a secret store, not from a file in the repository | Secrets are refused in the configuration file on purpose | [Secrets](../admin/secrets.md) |
| The secret key is stored apart from database backups | Together they reveal every inline secret | [Backup and restore](backup-and-restore.md) |
| Credentials are secret references where possible | A reference keeps the value out of the database entirely | [Secrets](../admin/secrets.md) |
| The bootstrap key is revoked and `TRAILGREP_ADMIN_API_KEY` is removed | If the variable stays set, the key is created again whenever it is missing | [API keys](../admin/api-keys.md) |
| A procedure exists to rotate the secret key | Rotation uses `TRAILGREP_SECRET_KEY_OLD` and a re-encryption step | [Secrets](../admin/secrets.md) |

Generate a key:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

## People

| Check | Why | Detail |
|---|---|---|
| People sign in through your identity provider | Multi-factor sign-in and offboarding then follow your provider. Trailgrep supports OIDC, not SAML | [Single sign-on](../admin/sso.md) |
| Accounts are provisioned and removed with SCIM | A person who leaves loses access without a manual step | [SCIM](../admin/scim.md) |
| Local password accounts are few and known | Each is a way in that bypasses the identity provider. Keep one for emergencies | [Authentication](../admin/authentication.md) |
| The lockout settings are in place | Five failed sign-ins lock an account for 15 minutes by default. Lockout is per account; the `anonymous` rate limit bounds the attempts from one address | [Authentication](../admin/authentication.md) |
| Nobody has `admin` who does not need it | `admin` can read everything and change roles | [Roles and permissions](../admin/roles-and-permissions.md) |
| Writing rules and promoting rules are held by different people where you can | A rule that is active can send data to a sink. `rules:write` saves to staging; `rules:promote` makes it live | [Staging and promotion](../detections/staging-and-promotion.md) |
| Roles are scoped to the indexes each team needs | A role can limit indexes (`indexes`), add a filter to every query (`restriction_filter`) and mask fields (`masked_fields`). A role sent with a misspelled key is refused with status 400, so a scope is never dropped silently | [Roles and permissions](../admin/roles-and-permissions.md) |

## API keys and automation

| Check | Why | Detail |
|---|---|---|
| Each integration has its own key | A leaked key is revoked without breaking the others, and the audit log names the caller | [API keys](../admin/api-keys.md) |
| Each key has the smallest role that works | A monitoring probe needs `health:read`. A CI job that syncs rules needs `rules:write` and `rules:promote`, and nothing else | [Detection as code](../detections/detection-as-code.md) |
| Keys have an expiry | A forgotten key ends by itself | [API keys](../admin/api-keys.md) |
| Push senders use push tokens, not API keys | A push token can only send events to its connection | [HTTP push](../ingestion/http-push.md) |
| AI agents run with the `agent` role or less | An agent can do whatever its key allows. Tools that change something need the same permissions as a person | [AI agents](../ai/index.md) |

## Data

| Check | Why | Detail |
|---|---|---|
| Trailgrep reads log buckets through a read-only role with an external id | It never needs to write to or delete from your log buckets | [Amazon S3](../ingestion/storage/amazon-s3.md) |
| The index bucket and the data directory are encrypted at rest | Trailgrep leaves encryption at rest to the storage | [Security model](../overview/security-model.md) |
| The data directory is readable by the service account only | It holds the databases, with password hashes, key hashes and alerts | [Backup and restore](backup-and-restore.md) |
| Fields you must not keep are removed at ingest | What is never indexed cannot leak and needs no deletion. Selected events cannot be deleted later | [Redaction](../transform/redaction.md) |
| Retention is set on every index | An index without `retention_days` keeps events for ever | [Retention and deletion](retention-and-deletion.md) |
| Sinks do not point at private addresses unless you mean it | A sink refuses loopback, private and link-local destinations unless `allow_private` is set on it, and plain `http` unless `allow_http` is set | [Alert destinations](../detections/sinks.md) |

## Watching the watcher

| Check | Why | Detail |
|---|---|---|
| Something outside Trailgrep polls `GET /healthz` and `GET /v1/health` | A server that is down sends nothing | [Health and self-monitoring](health.md) |
| An alert destination receives the `system.platform` alerts | An unreachable engine, a stalled scheduler, a nearly full disk and a failing audit writer raise an alert by themselves, and it goes where your other alerts go | [Health and self-monitoring](health.md) |
| Backups run on a schedule and a restore was tried | `trailgrep backup` writes one file; `trailgrep restore --check` verifies it | [Backup and restore](backup-and-restore.md) |
| Audit events are traced by request | Every event carries `detail.request_id` and `detail.source` (`app`, `api`, `cli`, `mcp` or `system`) | [Request limits](request-limits.md) |
| Rules run over the audit index | Role changes, new API keys, failed sign-ins and denied requests are events like any other | [Audit log](../admin/audit.md) |
| The audit index keeps events as long as your policy requires | The default is 2,555 days, fixed when the index is created | [Retention and deletion](retention-and-deletion.md) |
| Someone reviews roles, keys and sinks on a schedule | Access accumulates | [Roles and permissions](../admin/roles-and-permissions.md) |

Two queries to save as rules. Refused requests by caller:

```query
_index=_audit action=access.denied | stats count() by actor.name, detail.permission | sort -count
```

New API keys:

```query
_index=_audit action=api_key.create | table _time, actor.name, after.name, after.user_id, after.expires_at
```

Both are taken from [Audit log](../admin/audit.md), where they were run.

## What no setting fixes

Know these before you rely on the deployment:

- **No independent security review has been done.**
- **The cipher for inline secrets has not been reviewed.** Prefer secret references.
- **No mutual TLS**, neither for callers nor to the engine, and no automatic
  certificate renewal. A proxy can add the first for callers.
- **Rate limits are per process and in memory.** A restart clears them, two processes
  on one data directory allow each caller twice the rate, and there is no limit on
  the whole server or on concurrent requests. The sign-in lockout is different: its
  counters are in the store, so they survive a restart and hold for every process.
  See [Running more than one process](running-more-than-one.md).
- **No SAML.**
- **One deployment is one tenant.** Roles scope data; they are not a tenant boundary.
- **Selected events cannot be deleted.**

The full list is in [Security model](../overview/security-model.md) and
[Limits and status](../overview/limits.md).

## Limits

- This checklist is advice drawn from the code and the other pages. It is not a
  compliance framework and no auditor has reviewed it.
- Trailgrep does not check these items for you. There is no built-in configuration audit.
