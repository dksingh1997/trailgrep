---
title: Threat model
description: See the assets Trailgrep holds, the boundaries they cross, the threats considered at each one, the control in the code for each threat, and what is not covered.
order: 75
---

# Threat model

This page lists what Trailgrep holds that is worth attacking, the boundaries that data
crosses, the threats considered at each boundary and the control in the code for each
threat. Every control names the file that holds it, so you can read the code and not
take this page's word for it. The last sections say what is not covered.

> **Note** This page was written from the code on 24 December 2026. Nobody outside
> the project has reviewed the code or this page, and no penetration test has been
> run. The repository has tests for these areas (`tests/auth`, `tests/server`,
> `tests/store`, `tests/sinks`, `tests/respond`, `tests/mcp`, `tests/agent`). They run
> in one process, with stand-ins for the engine and the network.

Read [Security model](../overview/security-model.md) first for the shape of the system.
This page goes one level down. For the settings to check before production, use the
[Security hardening checklist](security-hardening.md).

## The shortest example

One control, run in process. A sink may never reach a cloud metadata service, even
when its owner allows private addresses and plain HTTP:

```python
from trailgrep.sinks.urlcheck import check_url

check_url("http://169.254.169.254/latest/meta-data/", allow_private=True, allow_http=True)
```

```text
trailgrep.sinks.errors.UrlNotAllowed: the url points at a cloud metadata service, which a sink may never reach
```

This is the last line of the real traceback, from a run against the code on
24 December 2026. The same check runs again after the name is resolved, and the
connection goes to the address that passed.

## Assets

| Asset | Where it is kept | Form |
|---|---|---|
| Log data | The engine's indexes, on disk or in your object storage | As ingested. The engine applies no access control of its own |
| Alerts, cases, rules, saved queries | The store in the data directory | Plain records. Read access goes through permissions and data scope |
| Credentials for sources and destinations | Secret fields of records in the store | Encrypted with the secret key, or a reference to an environment variable or a file. See [Secrets](../admin/secrets.md) and the section below |
| Passwords | The store | PBKDF2-HMAC-SHA256 hash with a salt for each password |
| TOTP secrets and recovery codes | The store | The TOTP secret is an encrypted secret field. Recovery codes are salted SHA-256 hashes |
| API keys, SCIM tokens, push tokens | The store | SHA-256 hash only. The value is shown once |
| Sessions | The store | SHA-256 hash of the token. The token is in the browser cookie |
| The secret key | The environment of the server process (`TRAILGREP_SECRET_KEY`) | Plain. Trailgrep never writes it to disk or into a backup |
| The audit trail | The built-in `_audit` index, and an outbox in the store until it is written | Plain events. Not signed and not chained |

## Trust boundaries

| Boundary | What crosses it | Who is on the other side |
|---|---|---|
| Browser and API | Sign-in, the session cookie, every call of the web app, and calls made with an API key | A person, a script, or a page in the person's browser that is not Trailgrep |
| API and engine | Search requests, index management, events on their way in | The search engine. Trailgrep's built-in engine (`chunk`), the default, is not a service: its indexes are files in a folder or a bucket. A Quickwit node is a service. It has no authentication of its own and must not be exposed |
| API, vendor APIs and customer buckets | Source credentials on the way out, log data on the way in | Vendor services and your cloud storage |
| Pushed data from forwarders | Events with a token | Anything that can reach the push routes |
| Alert destinations and playbook actions | Alerts and action requests with destination credentials | Chat tools, ticket systems, webhooks and identity providers |
| The AI model API | Alert context and tool results, when the assistant is on | The model provider |
| MCP clients | Tool calls in, results out | An AI agent that holds an API key |

## Browser and API

### Signing in

The settings named here are authentication settings unless the row says otherwise.
[Authentication](../admin/authentication.md) and [Two-step sign-in](../admin/mfa.md)
describe them.

| Threat | Control | Where in the code |
|---|---|---|
| A stolen copy of the store is cracked offline | Passwords are stored as PBKDF2-HMAC-SHA256 with a 16-byte random salt and 600,000 iterations. `password_iterations` raises the count (600,000 to 10,000,000). A hash below the current count is redone at the next sign-in | `src/trailgrep/auth/passwords.py`, `src/trailgrep/auth/config.py` |
| Password guessing against the sign-in route | After `lockout_threshold` wrong attempts (default 5) the account is locked for `lockout_seconds` (default 900). Wrong passwords, wrong codes and wrong recovery codes feed one counter. It is kept in the store, so it survives a restart and is shared by processes. The `anonymous` rate limit applies as well | `src/trailgrep/auth/lockout.py`, `src/trailgrep/server/ratelimit.py` |
| Finding out which user names exist | An unknown name costs one password verification and is counted like a real one, so the answer and its timing do not differ | `src/trailgrep/auth/passwords.py` (`burn`), `src/trailgrep/auth/lockout.py` |
| Weak passwords | A minimum length (`password_min_length`, default 12). Common passwords and the user's own name are refused | `src/trailgrep/auth/passwords.py`, `src/trailgrep/auth/config.py` |
| A stolen password is enough to sign in | A second step with TOTP (RFC 6238, six digits, 30 seconds, one step either side). `require_mfa` makes it required for everyone; it is off by default and refused when no secret key is set | `src/trailgrep/auth/mfa.py`, `src/trailgrep/auth/totp.py` |
| A code is used twice | The last accepted time step is kept, so a code works once. A recovery code is deleted when it is used | `src/trailgrep/auth/mfa.py` |
| The step between password and code is abused | The token for that step is a separate cookie limited to the MFA routes. It lasts `mfa_challenge_seconds` (default 300) and allows `mfa_challenge_attempts` tries (default 5) | `src/trailgrep/auth/mfa.py`, `src/trailgrep/auth/web.py` |
| Somebody else creates the first administrator | First-run setup is accepted from the loopback address only. When `TRAILGREP_ADMIN_API_KEY` is set, only a caller that presents it. The server setting `setup_from_anywhere` lifts the loopback rule | `src/trailgrep/auth/firstrun.py` |
| A forged or replayed single sign-on answer | OIDC authorization code flow with PKCE (S256), `state` and `nonce`. The ID token's signature (RS256 or HS256), issuer, audience and expiry are checked. The algorithm `none` is refused. Only https URLs are used | `src/trailgrep/auth/oidc.py`, `src/trailgrep/auth/jwt.py` |
| Another site signs a victim in, or runs setup | Sign-in and first-run setup refuse a request that the browser marks as cross-site, or whose `Origin` is not the server's | `src/trailgrep/auth/web.py` (`cross_site`), `src/trailgrep/api/routes/auth.py` |

### Requests after sign-in

The settings named in the controls for the network are server settings. See
[Server configuration](configuration.md), [TLS and reverse proxies](tls.md) and
[Request limits](request-limits.md).

| Threat | Control | Where in the code |
|---|---|---|
| A session token is read from the store or a backup | The token is 256 random bits. Only its SHA-256 hash is stored | `src/trailgrep/auth/sessions.py` |
| Session fixation | A new token is made at every sign-in. No token is accepted from the caller | `src/trailgrep/auth/sessions.py` |
| A stolen cookie works for ever | A session ends after `session_ttl_seconds` (default 12 hours) or `session_idle_seconds` without use (default 1 hour). It also ends when it is revoked, when the user is disabled and when MFA becomes required | `src/trailgrep/auth/sessions.py` |
| A script in the page reads the cookie | The cookie is `HttpOnly` and `SameSite=Lax`. It is `Secure` when the server has TLS or `public_url` starts with https | `src/trailgrep/auth/web.py` |
| Cross-site request forgery | Every request that is authenticated by the cookie and is not GET, HEAD or OPTIONS must carry `X-CSRF-Token`, an HMAC of the session token. It is compared in constant time, and a refusal is audited as `access.denied`. The server sends no CORS headers, so another origin cannot read an answer | `src/trailgrep/auth/web.py`, `src/trailgrep/server/app.py` |
| Script injection in the web app | The content security policy allows scripts, styles, fonts and connections from the server itself only. It has no inline script, `base-uri 'none'` and `frame-ancestors 'none'` | `src/trailgrep/server/static.py` (`APP_CSP`) |
| Injection through an API answer or a report | API answers carry `default-src 'none'`, `nosniff`, `X-Frame-Options: DENY` and `no-store`. HTML reports carry a `sandbox` policy | `src/trailgrep/server/app.py` (`API_HEADERS`), `src/trailgrep/api/routes/reports.py`, `src/trailgrep/api/routes/compliance.py` |
| Reading files outside the web app folder | The static file server refuses `..`, encoded separators, hidden files and links that leave the folder. It answers GET and HEAD only | `src/trailgrep/server/static.py` |
| Eavesdropping on the connection | Built-in TLS 1.2 and 1.3 with `tls_cert` and `tls_key`. HSTS is sent when the server is served securely. The default `listen` is `127.0.0.1:8280` | `src/trailgrep/server/tls.py`, `src/trailgrep/server/app.py` |
| A forged client address | `X-Forwarded-For` is believed only when `trust_proxy` is on. It is off by default | `src/trailgrep/server/httpd.py` (`client_ip`) |
| An API key is read from the store | A key is 128 random bits and is shown once. Only its SHA-256 hash and a short prefix are stored. The comparison is in constant time | `src/trailgrep/auth/apikeys.py` |
| A leaked API key is used from elsewhere | A key can carry `allowed_cidrs` and an expiry, and `api_key_max_days` caps the lifetime. The last use and its address are recorded | `src/trailgrep/auth/apikeys.py` |
| A key hides who acted | A key belongs to a user and never has more than a subset of that user's roles, worked out at each request. The creator is recorded, and a key made for someone else is audited as `api_key.create_for_other` | `src/trailgrep/auth/apikeys.py`, `src/trailgrep/auth/grants.py` |
| Someone grants more than they hold | A role, a key or a user can only receive permissions and data scope that the person granting them has | `src/trailgrep/auth/grants.py` |
| A flood of requests, or one huge request | `rate_limit` (default 1,200 a minute for a key or session, 120 for an anonymous address, 6,000 for ingest), `max_body_bytes` (default 32 MiB, checked before the body is read) and `request_timeout` (default 30 seconds) | `src/trailgrep/server/ratelimit.py`, `src/trailgrep/server/app.py`, `src/trailgrep/server/httpd.py` |
| A query that reads everything | Server settings cap what one query may scan and return: `query_max_scan`, `query_max_scan_limit` and `query_max_limit` | `src/trailgrep/server/config.py` |

### What a caller may read

[Roles and permissions](../admin/roles-and-permissions.md) and
[Data scope](../admin/data-scope.md) describe these controls for the administrator.

| Threat | Control | Where in the code |
|---|---|---|
| A call goes through because of an unknown or mistyped permission | Access is denied by default. A permission the catalogue does not know is denied for everyone. Nothing is cached, so a role change applies at the next request | `src/trailgrep/auth/rbac.py`, `src/trailgrep/auth/permissions.py` |
| Reading an index outside the caller's scope | The index patterns of the caller's roles are checked for every query and every subquery | `src/trailgrep/auth/scope.py`, `src/trailgrep/server/scoped.py` |
| Reading events outside a restriction filter | The filter is added to every query and every subquery in one function, `run_scoped`. Every search goes through it by way of `App.query` | `src/trailgrep/server/scoped.py`, `src/trailgrep/server/app.py` |
| Learning a masked field by filtering or grouping on it | A query that names a masked field is refused. Masked fields are removed from results, and so are values derived from them | `src/trailgrep/server/scoped.py`, `src/trailgrep/server/derived.py` |
| Reading alerts or cases built from events outside the scope | Stored alerts and cases are filtered by the same scope in a second place, `Visibility`. It fails closed: a filter that cannot be read gives 403 `restriction_invalid` | `src/trailgrep/server/visibility.py` |
| Reading the audit trail or usage records | The built-in indexes need their own permissions: `audit:read`, `usage:read` and `alerts:read` | `src/trailgrep/server/scoped.py` |

**What is left.** A session cookie and an API key are bearer tokens: whoever holds one
is the user until it ends. TOTP does not stop a phishing page that relays the code.
Without TLS the cookie is not `Secure`. Detection rules run as the system and are not
bound by the author's data scope, and sinks deliver alerts as they are stored. The
content security policy reports nothing, and the web app's own handling of log content
has not been reviewed. OIDC and SCIM were never run against a real identity provider;
see [Single sign-on](../admin/sso.md) and [SCIM provisioning](../admin/scim.md).

## API and engine

| Threat | Control | Where in the code |
|---|---|---|
| Somebody talks to the engine directly | None in Trailgrep. With the built-in engine, the default, whoever can read or write its folder or bucket reaches the log data. A Quickwit node has no authentication and Trailgrep sends it no credential. The default `engine_url` of Quickwit is on the loopback address (`http://127.0.0.1:7280`) | `src/trailgrep/engine/registry.py`, `src/trailgrep/server/config.py` |
| A caller makes Trailgrep send a request of the caller's design | One module talks to the engine. Index names are validated before they become part of a URL, and search requests are built by Trailgrep from the parsed query | `src/trailgrep/engine/__init__.py` |
| Two deployments on one engine read each other's indexes | Each deployment puts its own prefix before its index names and only lists, searches and deletes names with that prefix. The engine does not enforce this | `src/trailgrep/engine/__init__.py` (`index_prefix_from`) |

**What is left.** You must keep the folder or bucket of the built-in engine out of reach
of anything but Trailgrep, and a Quickwit node off every network that anything but
Trailgrep can reach. Nothing in the code checks or warns that the engine port is open.
Anyone who reaches the engine or its files reads, changes and deletes all log data, the
`_audit` index included, and roles, data scope and masks do not apply. The index prefix
is a naming rule, not a permission. Traffic to a Quickwit node is plain HTTP unless you
set `engine_url` to an https address.
[Deployment models](../overview/deployment-models.md) shows where the engine sits.

## API, vendor APIs and customer buckets

| Threat | Control | Where in the code |
|---|---|---|
| A source credential is read from the store, a backup or an API answer | Credentials are secret fields: encrypted, or a reference. The API returns a redaction marker in their place | `src/trailgrep/store/secrets.py`, `src/trailgrep/store/kinds.py` |
| A credential is sent over plain HTTP | A collector refuses a URL that is not https. Plain http is allowed for the loopback address only | `src/trailgrep/collect/base.py` (`_check_url`) |
| A redirect or a next-page link carries the credential to another host | Redirects are refused. Links are followed to the configured host only | `src/trailgrep/collect/transport.py`, `src/trailgrep/collect/base.py` (`same_site`) |
| A huge answer or record exhausts memory | An answer is read up to 256 MiB, and one record up to 64 MiB of text | `src/trailgrep/collect/transport.py`, `src/trailgrep/ingest/formats.py` |
| Trailgrep holds more power in your cloud account than it needs | The AWS link uses a role you create from a template. The role is read-only and needs an external ID of 16 to 128 characters | `src/trailgrep/connections/awslink.py`, `deploy/cloudformation/trailgrep-log-access.yaml`, `deploy/terraform/aws-log-source` |
| A person with `connections:write` runs code on the server through an index rule | An index rule that arrives through the API cannot use a `python` step and cannot read a file by path. The pipeline runs a `python` step only for a rule that code marked `trusted`, and nothing marks a rule that came through the API, the web app or `trailgrep ingest` | `src/trailgrep/connections/ingestrules.py` (`compile_checked`), `src/trailgrep/ingest/pipeline.py` |
| A lookup refresh URL is used to reach an internal service | Only https. No credentials in the URL. Private, loopback and link-local addresses and local names are refused as written. Redirects are refused | `src/trailgrep/lookups/refresh.py` (`check_url`) |

**What is left.** A collector's base URL is checked for https and nothing more. Unlike
a sink, it is not checked against private or metadata addresses, so a person with
`connections:write` can point a collector at an internal https service. A lookup
refresh URL is checked as written and not again after the name is resolved. The
collectors were tested against recorded and hand-made responses only; see
[API pull collectors](../ingestion/api-pull.md). Log content is untrusted input. Trailgrep stores it
as data, and then shows it to people and, when you turn that on, to AI models.

## Pushed data from forwarders

| Threat | Control | Where in the code |
|---|---|---|
| A sender without a token writes events | Each push connection has a token. Only its SHA-256 hash is stored, on the collect rule | `src/trailgrep/connections/push.py` |
| The token leaks through a URL or a log line | The token is read from the `Authorization` header, a basic-auth password or `X-Trailgrep-Token`, and never from the URL | `src/trailgrep/connections/receivers.py` |
| An oversized or highly compressed body | 32 MiB after decompression, with a bounded inflate. 50,000 events in one request and 1 MiB for one event | `src/trailgrep/connections/senders.py`, `src/trailgrep/connections/receivers.py` |
| A flood | The `ingest` rate limit, 6,000 requests a minute for each address by default | `src/trailgrep/server/ratelimit.py` |
| The sender is told the events arrived and they are lost | The answer is sent once the events are in object storage | `src/trailgrep/connections/push.py` |

**What is left.** Whoever holds a valid token can write any content for that
connection: invented events, misleading timestamps, or text aimed at an analyst or an
AI model. The token is one shared secret for the connection. There are no client
certificates and no identity for each sender. See [HTTP push](../ingestion/http-push.md).

## Alert destinations and playbook actions

| Threat | Control | Where in the code |
|---|---|---|
| A sink URL is used to reach an internal service | Only https unless the sink sets `allow_http`. Loopback, link-local, private, carrier-grade NAT, multicast and reserved addresses are refused unless the sink sets `allow_private`. Cloud metadata addresses and names are refused always. The host is checked as written and again after it is resolved, the connection goes to the checked address, and redirects are never followed | `src/trailgrep/sinks/urlcheck.py`, `src/trailgrep/sinks/transport.py` |
| A destination credential ends up in a log or a delivery record | Known secret values and values that look like secrets are redacted before anything is written | `src/trailgrep/sinks/redact.py` |
| A receiver cannot tell a real alert from a forged one | A webhook with `hmac_secret` signs the body and a timestamp with HMAC-SHA256 in the `X-Trailgrep-Signature` header | `src/trailgrep/sinks/types_webhook.py` |
| A huge answer from a destination | The answer is read up to 64 KiB | `src/trailgrep/sinks/transport.py` |
| A field of an alert steers a playbook request to another host | The host of a webhook action is fixed text. Placeholders are allowed after the host only, and the sink URL check applies | `src/trailgrep/respond/actions.py` (`check_url_template`) |
| A missing field turns a request into a wider one | Templates are strict: a missing value is an error unless the template gives a `default(...)` | `src/trailgrep/respond/strict.py` |
| One person disables an account alone | `webhook` and every vendor action are high risk and always wait for approval. The approver is never the requester, and an API key counts as its owner and as the person who created it. `approvals_required` asks for several different people. An approval request expires, after 168 hours by default | `src/trailgrep/respond/model.py`, `src/trailgrep/respond/runs.py`, `src/trailgrep/respond/engine.py` |
| A noisy rule starts a playbook again and again | `max_runs_per_hour` (default 20). A step is retried only when its action is idempotent, three attempts at most. One setting switches all playbooks off | `src/trailgrep/respond/runs.py`, `src/trailgrep/respond/engine.py`, `src/trailgrep/respond/service.py` |
| Nobody can tell later what an action did | The run record keeps each request with its secrets masked, and every change of state is audited | `src/trailgrep/respond/runs.py`, `src/trailgrep/api/routes/playbooks.py` |

**What is left.** `allow_private` and `allow_http` are switches on the sink, so the
person who may edit sinks decides. Data scope does not apply to delivery: a sink gets
the alert as stored. Defining a playbook and approving a run both need `settings:write`,
so two administrators can do anything a playbook can do. The vendor actions were run in
tests against a stand-in for the network, not against the vendors. See
[Sinks](../detections/sinks.md) and [Response playbooks](../respond/index.md).

## The AI model API

This boundary exists only when the assistant is on. See [AI analyst](../ai/ai-analyst.md)
and [Safety](../ai/safety.md).

| Threat | Control | Where in the code |
|---|---|---|
| Data goes to a provider that nobody chose | The assistant is off unless a model credential and the optional `anthropic` package are present. Its routes need `agents:use` and answer 503 `agent_not_configured` otherwise | `src/trailgrep/agent/config.py`, `src/trailgrep/api/routes/agent.py` |
| The model reads more than the caller may | Tools run as the caller, with the caller's roles and data scope. Only read-only tools that the role allows are offered | `src/trailgrep/agent/runner.py`, `src/trailgrep/agent/service.py` |
| Credentials inside log data reach the provider | Values that look like credentials are replaced with numbered placeholders before a request is sent | `src/trailgrep/agent/guard.py` (`Vault`) |
| Text in a log record gives the model instructions | Tool results are wrapped in a tag that carries a random number for the run, with a reminder that they are data. A verdict of `likely_benign` over data that holds text aimed at an AI becomes `needs_review` | `src/trailgrep/agent/guard.py` |
| The model changes something | Its only write is one note on the alert. It cannot change the alert's status | `src/trailgrep/agent/service.py` |
| The model invents its evidence | The evidence list is built from the tool calls the server recorded, not from the model's text | `src/trailgrep/agent/service.py` |
| A run that never ends | 20 model calls, 400,000 tokens and 300 seconds for one run by default | `src/trailgrep/agent/config.py` |

**What is left.** The provider sees what you send it. The placeholder step works from
patterns, so a secret in an unusual form passes. The check for text aimed at an AI is a
heuristic, and the code itself calls it no defence on its own. With the hosted backend
the provider runs the agent loop and calls the MCP endpoint with a stored API key. The
placeholder step does not apply there, and the provider keeps the session history.

## MCP clients

| Threat | Control | Where in the code |
|---|---|---|
| A web page drives the endpoint through a signed-in browser | The endpoint takes an API key only and refuses a browser session | `src/trailgrep/mcp/http.py` |
| A request from another origin, or DNS rebinding | An `Origin` header must equal the request's host or an allow-listed origin. `null` is refused. The endpoint lends no credential: a page has no API key, whatever name it calls the server by | `src/trailgrep/mcp/http.py` (`_origin_ok`) |
| A web page uses the key of the local bridge (`trailgrep mcp --http`), which adds its API key to a request that brings none | The bridge answers only a request whose `Host` names it: `127.0.0.1`, `localhost`, `[::1]`, the host it listens on or a name the operator listed, with its port. A page whose name was pointed at the machine (DNS rebinding) sends its own name and gets 403. `Origin` must name one of the same hosts. The bridge refuses to start on an address that is not loopback unless a setting says so | `src/trailgrep/mcp/stdio.py` (`HttpProxy`, `http_listener`) |
| An agent reads more than its key allows | The endpoint needs `agents:use`, and each tool needs its own permissions. Queries run through the same scoped path as every other search and are recorded with the source `mcp` | `src/trailgrep/mcp/server.py`, `src/trailgrep/mcp/registry.py` |
| An agent changes what is detected or alerted | Three of the 27 tools write. `propose_rule` saves to staging only and never overwrites an active or paused rule. `add_case_note` adds one note. `backtest_rules` opens alerts only when asked, and only for a key with `alerts:write` and an unrestricted scope | `src/trailgrep/mcp/tools_rules.py`, `src/trailgrep/mcp/tools_alerts.py`, `src/trailgrep/mcp/tools_hunt.py` |
| One result carries the whole index out | A result is cut at 16,000 bytes by default and 48,000 at most. A stored result is read back by its owner only and is kept for 1,800 seconds | `src/trailgrep/mcp/render.py`, `src/trailgrep/mcp/results.py` |

**What is left.** A request without an `Origin` header passes, because clients that are
not browsers send none. The local bridge lends its key to every program on the machine
that can reach its port, and to every machine that can when it was started on an address
that is not loopback. What the model does with a result is outside Trailgrep, and the
result goes to whichever provider the agent uses. The placeholder step of the built-in
assistant does not apply to MCP results. Give an agent key a restriction filter and
masked fields; see [MCP server](../ai/mcp.md).

## Secrets at rest

A secret field of a record is stored in one of three forms: a reference to an
environment variable, a reference to a file, or a value encrypted with the secret key.
[Secrets](../admin/secrets.md) describes how to use each one. This section says
what the encryption is.

It is a stream construction built from HMAC-SHA256 in the Python standard library. It
is **not AES-GCM**, and it is not any other standard authenticated cipher.

```text
master  = PBKDF2-HMAC-SHA256(TRAILGREP_SECRET_KEY, salt "trailgrep/secret/v1", 200000 rounds)
enc_key = HMAC-SHA256(master, "enc")
mac_key = HMAC-SHA256(master, "mac")
key id  = first 8 hex characters of HMAC-SHA256(master, "key-id")

nonce   = 16 random bytes for each value
stream  = HMAC-SHA256(enc_key, nonce + 8-byte counter), one 32-byte block after another
cipher  = plaintext XOR stream
tag     = HMAC-SHA256(mac_key, "v1" + length of aad + aad + nonce + cipher)
stored  = "enc:v1:" + key id + ":" + base64url(nonce + cipher + tag)
aad     = record kind + "/" + record id + "/" + field path
```

The tag is checked in constant time before anything is decrypted. All of it is in
`src/trailgrep/store/secrets.py`; the `aad` is built in `src/trailgrep/store/store.py`.

What that means for you:

- **It is the project's own composition.** HMAC in counter mode as a key stream, with
  a separate HMAC over the result, is a textbook encrypt-then-MAC design, and the parts
  are sound. The whole is not a published standard, has no standard test vectors and
  has not been reviewed by a cryptographer. The reason is the project's rule of using
  the standard library only, which has no AES.
- **Do not answer "AES-256" in a questionnaire.** If a policy asks for AES or for a
  validated module, this scheme does not meet it. Use a reference to a file or an
  environment variable for those secrets, so the value never enters the store, and
  encrypt the volume that holds the data directory.
- **The key is a passphrase in the environment.** It must be at least 16 characters.
  The salt is fixed, so the same passphrase gives the same key on every deployment. Use
  a long random value. Whoever reads the process environment or its memory reads every
  secret. The code has no link to a key management service or a hardware module.
- **The length of a secret is visible.** The cipher is as long as the plaintext.
- **A value is bound to its record and field, not to a version.** A value moved to
  another record or field fails its check. An older value of the same field does not,
  so someone who can write the store's file can put an old credential back.
- **Without the key, encrypted values are refused.** References still work. Reading a
  record through the API returns a redaction marker, never the value.
- **Rotation is a command.** Put the old key in `TRAILGREP_SECRET_KEY_OLD`, set the new
  one, and run `trailgrep admin rotate-secrets`. The run is audited as `secrets.rotate`.
- **References are limited.** Only allow-listed variable names and directories can be
  named, a file may hold 64 KiB at most, and the server's own keys can never be named.
  A `${NAME}` placeholder in a threat feed is read under the same limits, so editing
  feeds (`lookups:write`) does not give a way to the server's environment.

## The audit trail

| Threat | Control | Where in the code |
|---|---|---|
| A change is made and leaves no record | The audit event is written to an outbox in the same transaction as the change, and moved to the `_audit` index from there | `src/trailgrep/store/audit.py`, `src/trailgrep/server/auditlog.py` |
| A refused attempt leaves no record | A request that ends in 403 is recorded as `access.denied` with the permission it lacked. Sign-ins, failed sign-ins and lockouts are recorded by the authentication code as `auth.login` and `auth.lockout` | `src/trailgrep/server/app.py` (`_audit_outcome`), `src/trailgrep/auth/service.py` |
| Someone edits or deletes audit events through the API | No route edits an audit event. Deleting events is refused on the built-in indexes with 409 `builtin_index` | `src/trailgrep/api/routes/lifecycle.py` |
| Someone reads the trail without the right | The `_audit` index needs `audit:read` | `src/trailgrep/server/scoped.py` |

**What is left.** Audit events are not signed and not chained to each other. Someone
with access to the data directory, the object storage or the engine can change or
remove them, and Trailgrep does not notice. See [Audit log](../admin/audit.md).

## Not covered

- **Outside review.** No security review, audit or penetration test by an outside party
  has taken place. [Limits and status](../overview/limits.md) says the same.
- **SAML and WebAuthn.** The code has neither. Single sign-on is OIDC only, and the
  second step is TOTP only.
- **Separation inside the server.** The server is one trust domain. It can run as
  several processes on one data directory (the `role` setting), and every one of them
  holds the secret key and full access to the store and the engine. A `python`
  transform step from a rule file on the server's disk runs with all of that.
- **The engine.** It must be isolated at the network. Trailgrep does not check this.
- **The host, the data directory, the object storage and backups.** Trailgrep trusts all
  four. A backup holds the store, hashes and encrypted secrets included, and is not
  encrypted by Trailgrep. See [Backup and restore](backup-and-restore.md).
- **Live vendors.** The collectors, the vendor actions of playbooks, OIDC and SCIM were
  tested against recorded responses and stand-ins only.
- **Rate limits across processes.** The counters are in memory in each process. Two
  processes allow twice the rate, and a restart clears them. A flood from many
  addresses is not handled; put a proxy or a firewall in front.
- **Tenants.** One deployment is one workspace. Data scope separates readers from each
  other. It does not separate tenants: rules, sinks and the system's own work see
  everything.
- **Administrators.** The built-in `admin` role holds every permission and every
  index. The audit trail is the only control over what its holders do, and it is not
  tamper evident.
- **Model providers.** They see the data you send them, and Trailgrep has no say in what
  they keep.
- **Outbound checks that are incomplete.** Collector base URLs are not checked against
  private addresses, and lookup refresh URLs are not checked after name resolution.
- **Pushed content.** A valid push token can write anything.
- **Client certificates.** The built-in TLS does not ask for one.
- **How the software reaches your server.** This page does not cover the integrity of
  the Trailgrep package, of Python or of the engine binary.

## Limits

- This page describes the code as it was on 24 December 2026. The paths are the
  reference. When the page and the code differ, the code is right.
- The tables list the threats that were considered. A threat that is not in a table
  was not considered, which is different from being ruled out.
- The numbers are the defaults in the code. Where a setting changes one, the setting is
  named.
- Nothing here was tested against a live attack or on a production deployment.
- This page is not a compliance statement and names no standard that Trailgrep meets.
