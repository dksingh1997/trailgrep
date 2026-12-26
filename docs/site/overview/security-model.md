---
title: Security model
description: Know where Trailgrep stores logs, indexes, metadata and secrets, how access is controlled and audited, and which protections are not built yet.
order: 7
---

# Security model

A log platform holds the most sensitive record an organization has: who did what, from
where, with which credentials. This page says what Trailgrep stores and where, how secrets
are kept, how access to data is controlled, and what is recorded about its own use. Read
it before you connect real sources, and use it to answer a security review.

It describes the design in the specifications and in the access-control code. The code
has not had a security review. The build plan schedules one for the API and the ingest
paths, and it has not happened yet.

## The shortest example

Give a contractor read access to GitHub audit events for one organization, and nothing
else. A role combines permissions with a data scope. Part of the data scope is a
restriction filter written in the query language:

```query
_type=github:audit org=example-org
```

With this as the role's restriction filter, every query that person runs has the filter
and-ed onto it. A search for a bare IP address returns only matching GitHub events from
that organization. The same filter applies to the API, the web app, the MCP server,
exports, entity pages, rule tests and backtests.

## What is stored where

| Data | Where it is | Notes |
|---|---|---|
| Raw logs | Your bucket or folder | Read by ingest, which needs read access only |
| Collect buffers | Your object store, under `<prefix>/<source>/<yyyy>/<mm>/<dd>/<hh>/` | Gzipped newline-delimited JSON written by pull collectors and push receivers |
| Index files | Where the engine is pointed: a local folder, or a bucket in your account | Contain a full copy of every indexed event |
| Metadata | A SQLite file, `trailgrep.db`, in the data directory | Users, roles, hashes of keys and passwords, connections, rules, detections, alerts, cases, sinks, playbooks, lookup tables, saved queries, dashboards, reports, query jobs |
| Detection records | The `_detections` index and the metadata file | Include up to five sample events per bucket |
| Audit and usage records | The `_audit` and `_usage` indexes | Queryable by roles that hold `audit:read` or `usage:read` |

Two consequences are worth stating.

- **The index is a copy of your logs.** Deleting a raw log file does not remove its
  events from the index. Protect the index location as carefully as the log bucket.
- **Alerts carry log content.** A detection holds sample events, and an alert sent to a
  sink holds values from them. Whoever can read the Slack channel can read those values.

## Secrets

| Secret | How it is kept |
|---|---|
| API keys | Keys look like `tgk_` followed by 32 hexadecimal characters. The key is shown once, when it is created. Only a SHA-256 hash is stored |
| Passwords | Stored as a salted PBKDF2-SHA256 hash. Repeated failed sign-ins lock the account for a time |
| Web sessions and SCIM tokens | Random tokens. Only a hash is stored, so a copy of the metadata file does not let anyone sign in |
| Sink secrets, collector tokens, the single sign-on client secret | A secret field holds a reference (`env:NAME` or `file:/absolute/path`) or an encrypted value. The API never returns the secret. It returns a redaction marker |
| Webhook signing | A webhook sink with an `hmac_secret` signs the body of each delivery, so the receiver can check where it came from |
| The first admin key | Bootstrapped from `TRAILGREP_ADMIN_API_KEY` |
| Access to S3 | An IAM role, with an external id when the role is assumed across accounts |

Prefer references. With `env:NAME` or `file:/absolute/path` the secret never enters the
metadata file. Trailgrep reads it from the environment or the file when it is needed.
References are limited, so that a person who can edit a sink cannot read arbitrary
files or variables. By default an environment reference must name a variable that
starts with `TRAILGREP_SECRET_`, and a file reference must point under `/run/secrets` or
`/var/run/secrets`. `TRAILGREP_SECRET_ENV_ALLOW` and `TRAILGREP_SECRET_FILE_DIRS` change
those lists.

An inline secret is encrypted with a key derived from `TRAILGREP_SECRET_KEY`.

> **Warning** The inline cipher is built from the Python standard library, because the
> project allows no other dependency. It is an encrypt-then-MAC construction on
> HMAC-SHA256. It is not a reviewed authenticated cipher such as AES-GCM, and nobody
> outside the project has examined it. Use secret references in production.

What you need to do:

- Generate `TRAILGREP_SECRET_KEY` randomly and keep it out of the data directory. Anyone
  with both the metadata file and the key can read the inline secrets.
- Rotate the bootstrap admin key after you create named keys.
- Back up the metadata file. It is the only copy of your rules' state, alerts, cases
  and roles.
- Give collector tokens the narrowest read-only scope the vendor offers.

## Access control

Access is denied unless a role grants it. Every decision is made on the server. The web
app hides what a role cannot do, and the API refuses it regardless.

### Permissions and roles

A permission is named `resource:action`, for example `query:run`, `alerts:write`,
`rules:write`, `rules:promote`, `connections:write`, `sinks:write`, `users:manage`,
`keys:manage`, `settings:write`, `audit:read`, `usage:read` and `agents:use`. Each
resource also has a read permission. A role is a list of permissions plus a data scope.

Six roles are built in. Custom roles combine permissions as you choose.

| Role | What it can do |
|---|---|
| `admin` | Everything, including users, roles, keys and settings |
| `detection_engineer` | Write and promote rules, manage lookup tables and dashboards, read everything else |
| `analyst` | Search, work alerts and cases, open entity pages, build dashboards. No changes to rules or connections |
| `reader` | Read only |
| `ingest` | Send events to push endpoints. Reads no data |
| `agent` | The default for an AI agent: search, read alerts and rules, propose rules into staging. Nothing else |

Writing a rule and making it active are separate permissions. `rules:write` covers
rules in `staging`. Making a rule active needs `rules:promote`.

### Data scope

Every role carries a data scope with three parts.

| Part | Meaning |
|---|---|
| Index patterns | The indexes the role may read |
| Restriction filter | Optional. A filter in the query language that is and-ed onto every query the role runs, including subqueries |
| Masked fields | Optional. Field patterns that are removed from every result |

A role may not name a masked field in a query. The query is rejected, so the value
cannot leak through a filter or a `by` clause. A mask on a source's own field also
hides the normalized `ecs.*` values computed from it: masking `sourceIPAddress` on
CloudTrail removes `ecs.source.ip` too.

The same scope decides what a person sees of alerts, cases, Home, entity pages, report
output and compliance evidence, and what an AI agent sees through the MCP tools. When
Trailgrep cannot tell whether a caller may see something, it is not shown.
[Data scope](../admin/data-scope.md) states the rules once, with a worked example and
the limits of masking.

The built-in indexes are not granted by index patterns. Reading `_audit` needs
`audit:read`, `_usage` needs `usage:read` and `_detections` needs `alerts:read`.

### A caller with several roles

Permissions add up. Data scope combines so that a second role never takes away what the
first one gave.

1. The index patterns are combined. The caller can read an index if any role grants it.
2. For one index, a role that grants it with no restriction filter wins. Otherwise the
   restriction filters of the roles that grant it are combined with `or`.
3. A field is masked only if every role that grants the index masks it.

### What runs as the system, and what runs as a person

Detection rules run as the system, not as their author. They are not limited by
anyone's data scope. A person who can make a rule active can therefore make events from
any index appear in an alert. The alert is then shown or hidden by each reader's own
data scope. Control who holds `rules:promote`, and review rule changes like code
changes.

A scheduled report runs as its owner, with the owner's current roles and data scope. Its
output is readable by people whose data scope is the same or is not limited. "Run now"
runs as the person who asks. [Data scope](../admin/data-scope.md) is the one page that
says where a data scope applies.

### API keys

An API key belongs to a user and carries a subset of that user's roles. It can never
do more than the user. Give an integration a key with one narrow role, not a copy of
your own. An administrator can set a longest lifetime for new keys.

### Sign-in

- **Passwords.** Password sign-in can be turned off to require single sign-on.
- **Single sign-on with OIDC.** Trailgrep signs users in through an OIDC provider and can
  map the provider's groups to roles. SAML is not supported.
- **SCIM 2.0.** An identity provider can create, change and disable users and groups.
- **Sessions.** The web app uses a session cookie marked `HttpOnly` and
  `SameSite=Lax`, and requires a CSRF token header on requests that change state.
  Sessions end after a fixed lifetime or a period without requests.

> **Note** The sign-in code runs in the server and is covered by tests in one process.
> It has never been used with a real identity provider. Test single sign-on and SCIM
> against your own provider before you rely on them.

### What the engine does not protect

No engine checks who asks. The built-in engine, the default, is files in a folder or a
bucket: whoever can read them reads every index. A Quickwit node has no authentication
and no authorization of its own: anyone who can reach its port can read every index.
Either way every role is bypassed.

- With the built-in engine, let only the user the server runs as read and write the
  folder or the bucket.
- Keep a Quickwit node on a loopback or private address. The default address Trailgrep
  uses for it is on `127.0.0.1`.
- Let only the Trailgrep server reach it.
- Treat network access to the engine, and read access to the index location, as
  equivalent to the `admin` role.

The Trailgrep server also listens on `127.0.0.1:8280` by default, over plain HTTP. To
serve it on a network, give it a certificate with the settings `tls_cert` and
`tls_key`; it then speaks HTTPS with TLS 1.2 and 1.3 only. A deployment that needs
client certificates, other protocol settings or automatic renewal ends TLS in a reverse
proxy instead. See [TLS](../operations/tls.md).

## Audit and usage

Trailgrep records its own use in two built-in indexes.

- `_audit` records who did what: sign-ins, queries, exports, denied requests, and every
  change to a rule, connection, sink, role, user or key. A change is written in the same
  database transaction as the change itself, then copied to the index.
- `_usage` records bytes collected, ingested and scanned, by actor and by where the
  request came from: `api`, `app`, `cli`, `mcp` or `system`.

An audit event has an `action` such as `rule.update` or `query.run`, an `outcome` of
`success`, `failure` or `denied`, the `actor`, and the `resource` that was touched.
Secret values are never written to it. This query counts refused requests by caller:

```query
_index=_audit outcome=denied
| stats count() by actor.id, action
| sort -count
```

> **Note** This query is parsed by the documentation tests. It was not run for this
> page: the running server fills the built-in indexes, and the documentation tests do
> not start one. The field names are the ones [The audit index](../system-indexes/audit.md)
> lists.

Restrict who holds `audit:read`. A record of someone's query can reveal the names and
indicators of an open investigation.

Detections and their delivery attempts are recorded too. Every attempt to deliver an
alert to a sink is kept, including failures.

## AI agents

An agent connected through the MCP server is a caller like any other. It uses an API
key and is bound by that key's roles and data scope. The built-in `agent` role is the
intended starting point, and the MCP server requires `agents:use`.

- The MCP tools read data, with three exceptions. `propose_rule` validates a rule, runs
  its tests and saves it in `staging`. It can never create an active rule, so an agent
  cannot start sending alerts on its own. `add_case_note` adds a note to a case and
  needs `cases:write`. `backtest_rules` opens alerts only when it is called with
  `open_alerts`, by a caller that holds `alerts:write` and has an unlimited data scope.
  The built-in `agent` role holds neither of those two permissions.
- Every tool result is compact and has a hard size limit.
- Agent queries are recorded in the usage index with the source `mcp`.

What the model does with the results is outside Trailgrep's control. Log content returned
to an agent goes to the model provider that agent uses. Give agent keys a restriction
filter and masked fields, and decide which indexes an agent may read before you connect
one. [AI agent investigations](../use-cases/ai-agent-investigations.md) shows a setup.

## Code and actions that run with your data

- **Transform steps of type `python`** call a function you name. That function runs in
  the ingest worker with the worker's privileges. The pipeline runs such a step only
  for an index rule that code marked `trusted`. An index rule that arrives through the
  API or the web app is refused when it has a `python` step or reads a lookup file by
  path, and `trailgrep ingest` never marks its rule trusted, so `connections:write` does
  not let a caller run code. Today only your own code that builds the rule can turn
  this on. Treat such code as code deployment.
- **Lookup enrichment** reads a lookup table that was uploaded. A rule that arrives
  through the API cannot name a CSV file by its path on the server.
- **Rules as code.** A rule sync is all-or-nothing: an invalid rule or a failing test
  rejects the whole upload. A rule decides who gets paged.
- **Response playbooks** can call a webhook, disable a user or revoke a key. Low-risk
  steps, such as a notification or a case, run without a person. A high-risk step waits
  until someone other than the requester approves it, and the run is audited. Defining
  a playbook and approving a run need `settings:write`; starting a run needs
  `alerts:write`. The credentials a playbook uses can change
  your identity provider or cloud account, so scope them as narrowly as the action
  allows.

## What is not built

| Gap | Effect |
|---|---|
| Independent security review | Not done. Scheduled in the build plan for the API and ingest paths |
| SAML single sign-on, and security keys or passkeys (WebAuthn) | Not offered. Use OIDC, and an authenticator app as the second step |
| Several tenants in one deployment | Not supported. Use one deployment per tenant, or roles scoped to indexes |
| Client certificates, automatic certificate renewal, other TLS settings | Not in the server, which serves HTTPS from one certificate and key file. End TLS in a proxy for these |
| A reviewed cipher for inline secrets | See the warning above. Use secret references |
| Editing an event | Not possible. An index is append-only. Events that match a filter can be deleted, with the `events:delete` permission; see [Data lifecycle](../admin/data-lifecycle.md) |
| Encryption of the index at rest | Left to the storage: bucket encryption on S3, disk encryption on a host |
| Compliance attestations | None. This is a new open-source project |

The full list of limits is in [Limits and status](limits.md).
