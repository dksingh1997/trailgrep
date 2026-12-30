---
title: Roles and permissions
description: Choose what each role may do and which data it may read, write a restriction filter, mask fields, and predict what a user with several roles can see.
order: 5
---

# Roles and permissions

A role says two things: what its holders may do, and which data they may read. You use
roles to give a detection engineer the right to ship rules without the right to manage
users, or to let a regional team search only its own region's events. Trailgrep ships six
roles. Add your own when those do not fit.

Access is denied unless a role allows it. That holds for every way in: the API, the web
app, the MCP server and agents all pass through the same checks.

## The shortest example

Create a role for analysts who may only see events from EU regions in the production
indexes, with email addresses and passwords hidden.

```python
store.create("roles", {
    "name": "emea-analyst",
    "description": "Analysts for the EU accounts",
    "permissions": ["query:run", "indexes:read", "alerts:read"],
    "indexes": ["prod-*"],
    "restriction_filter": "cloud.region:eu-*",
    "masked_fields": ["user.email", "**.password"],
}, actor=principal)

pat = auth.create_user("pat@example.com", roles=["emea-analyst"])
```

Over the API the same body goes to `POST /v1/roles`. This is what Pat's data scope looks
like in `GET /v1/me`:

```json
{
  "indexes": ["prod-*", "_detections"],
  "restriction_filters": ["cloud.region:eu-*"],
  "masked_fields": ["**.password", "user.email"],
  "uniform": true,
  "grants": [
    {
      "role": "emea-analyst",
      "indexes": ["prod-*", "_detections"],
      "restriction_filter": "cloud.region:eu-*",
      "masked_fields": ["user.email", "**.password"]
    }
  ]
}
```

`_detections` is there because the role holds `alerts:read`. See *Built-in indexes*
below.

## A role, field by field

| Field | Meaning |
|---|---|
| `name` | Lower-case letters, digits and `: . _ -`. The name is the role's ID and cannot change |
| `description` | Free text |
| `permissions` | Permission names from the catalog below, or a shorthand |
| `indexes` | Index name patterns the role may read. `*` stands for any run of characters. Empty means the role reads no data |
| `restriction_filter` | Optional. A filter in the query language that is and-ed onto every query its holders run |
| `masked_fields` | Optional. Field globs that are removed from every result its holders see |

## Permissions

A permission is named `resource:action`. This table is generated from the catalog in
the code (`trailgrep.auth.permissions`), and a test fails if the two differ.

| Permission | Allows |
|---|---|
| `query:run` | Run searches, query jobs, histograms, exports and field listings on the indexes in the role's data scope |
| `indexes:read` | List indexes with their size, time span and retention |
| `indexes:hold` | Place and release a legal hold on an index |
| `events:delete` | Delete the events of an index that match a filter |
| `alerts:read` | Read alerts and detections, and query the _detections index |
| `alerts:write` | Acknowledge, close, assign and annotate alerts; start a response playbook |
| `cases:read` | Read cases and notes on entities |
| `cases:write` | Create and change cases, their notes, tasks and pins, and notes on entities |
| `entities:read` | Open entity pages and timelines |
| `rules:read` | Read detection rules, exceptions, rule packs and coverage |
| `rules:write` | Create and change detection rules in staging, their tests and exceptions; import and backtest rules |
| `rules:promote` | Make a rule active, change or delete a rule that is not in staging, install rule packs and configure rule sync |
| `connections:read` | Read connections, storage accounts, index rules, collect rules and backfills |
| `connections:write` | Create, change, pause and delete connections and the storage, collect and index rules behind them; start backfills |
| `sinks:read` | Read alert destinations (secrets are never shown) |
| `sinks:write` | Create, change, test and delete alert destinations |
| `lookups:read` | Read lookup tables and threat intelligence feeds |
| `lookups:write` | Create, replace and delete lookup tables and feeds |
| `dashboards:read` | Read dashboards, saved queries and reports |
| `dashboards:write` | Create, change and delete dashboards, saved queries and scheduled reports |
| `users:read` | Read users, groups and roles |
| `users:manage` | Create, change, disable and delete users and groups; create and change roles; assign roles; end sessions |
| `keys:read` | See every API key's name, owner, prefix and last use |
| `keys:manage` | Create and revoke API keys for any user |
| `settings:read` | Read workspace settings, single sign-on and SCIM setup, and playbook definitions |
| `settings:write` | Change workspace settings, single sign-on, SCIM, indexes and retention; define playbooks and approve their runs |
| `audit:read` | Read the audit log and query the _audit index |
| `usage:read` | Read usage and cost, and query the _usage index |
| `health:read` | Read system health: sources, rules, sinks, lag |
| `agents:use` | Use the MCP server and the built-in AI agents |
| `ingest:write` | Send events to push endpoints |

A role can also list these shorthands:

| Shorthand | Stands for |
|---|---|
| `*` | Every permission, including ones added in later versions |
| `*:read` | Every permission whose action is `read` |
| `rules:*` | Every permission of one resource, here `rules:read`, `rules:write` and `rules:promote` |

A name that is not in the catalog is refused when you save the role. When code asks for
a permission that is not in the catalog, the answer is no for everyone, the `admin`
role included. A typo can therefore never open a door.

### Permissions that need a second look

- **`rules:write` and `rules:promote`.** `rules:write` covers rules that are in `staging`
  and stay there: creating, editing, testing and deleting drafts. Making a rule active,
  pausing it, or changing or deleting a rule that is not in `staging` also needs
  `rules:promote`. That is how an agent can propose rules that a person must approve.
  Anything that takes alerts away from an active rule needs `rules:promote` as well: a
  maintenance window, an override of its severity or deduplication, and an exception.
  On a rule in `staging` or paused, `rules:write` is enough for those. Removing an
  exception only makes a rule alert on more, so `rules:write` is always enough.
- **`alerts:write` and the check of many rules.** `POST /v1/rules/backtest` checks past
  data against many rules as the caller. With `open_alerts` it opens real alerts for
  what active rules would have raised. That needs `alerts:write` and a data scope that
  is not limited, because an alert is a shared record and must be made from all of the
  data. See [Data scope](data-scope.md).
- **`users:manage`.** It manages accounts and roles, and it is held back by one rule:
  nobody hands out more than they hold. See the section below. Someone with this
  permission and no other can therefore not make themselves an administrator.
- **`keys:manage`.** This is for other people's keys. A signed-in user can create and
  revoke their own keys without it, unless you turn `self_service_keys` off. A key made
  for another person acts in that person's name, so it is recorded as an audit event
  of its own, `api_key.create_for_other`, and it can be forbidden with
  `keys_for_other_people`. See [API keys](api-keys.md).
- **`settings:write`.** Includes single sign-on and SCIM setup, so it can change who is
  able to sign in and which roles a sign-in gives. The rule below does not cover those
  settings. Treat this permission as equal to full administration.
- **`indexes:hold` and `events:delete`.** Among the built-in roles only `admin` holds
  these two, through `*`. To let someone else place legal holds and delete events,
  create a custom role for a records manager with `indexes:hold`, `events:delete`,
  `indexes:read` and `query:run`, and give it to that person. `query:run` is part of
  it because a deletion is refused for a caller who cannot search the index. Deleting
  events, and previewing a deletion, also needs a data scope that shows the caller the
  whole index: the index must be inside the role's indexes, with no restriction filter
  and no masked fields on it. Otherwise the answer is 403, whatever the filter of the
  deletion matches: a refusal that depended on the hidden events would tell the caller
  that they exist. See [Data lifecycle](data-lifecycle.md).

## Built-in roles

The built-in roles are part of the code, not records in the database. You cannot change,
delete or redefine them, and a custom role cannot take one of their names. This table is
generated from the code.

| Role | Purpose | Permissions | Indexes |
|---|---|---|---|
| `admin` | Everything, including users, roles, keys and settings. | `*` | `*` |
| `detection_engineer` | Writes and ships detection rules, lookup tables and dashboards. Reads everything else. | `agents:use`, `alerts:read`, `audit:read`, `cases:read`, `connections:read`, `dashboards:read`, `dashboards:write`, `entities:read`, `health:read`, `indexes:read`, `keys:read`, `lookups:read`, `lookups:write`, `query:run`, `rules:promote`, `rules:read`, `rules:write`, `settings:read`, `sinks:read`, `usage:read`, `users:read` | `*` |
| `analyst` | Searches, works alerts and cases, opens entity pages and builds dashboards. Cannot change rules or connections. | `agents:use`, `alerts:read`, `alerts:write`, `cases:read`, `cases:write`, `connections:read`, `dashboards:read`, `dashboards:write`, `entities:read`, `health:read`, `indexes:read`, `lookups:read`, `query:run`, `rules:read`, `sinks:read` | `*` |
| `reader` | Read only: searches and reads alerts, cases, entities, rules, connections, sinks, lookup tables and dashboards. | `alerts:read`, `cases:read`, `connections:read`, `dashboards:read`, `entities:read`, `health:read`, `indexes:read`, `lookups:read`, `query:run`, `rules:read`, `sinks:read` | `*` |
| `ingest` | Push endpoints only. Reads no data. | `health:read`, `ingest:write` | none |
| `agent` | What an AI agent gets by default: searches, reads alerts and rules, and proposes rules into staging. Nothing else. | `agents:use`, `alerts:read`, `indexes:read`, `query:run`, `rules:read`, `rules:write` | `*` |

`reader` cannot read the audit log, usage, users, API keys or settings. `ingest` reads no
data at all: it exists for the keys that push events in. `agent` is what an AI agent
should run as: it can search and propose rules into staging, and nothing else.

## Data scope

The data scope of a role has three parts. All three apply to every query its holders run,
wherever the query comes from. They also decide what the holder sees of alerts, cases,
Home, entity pages, AI tools, playbook runs, report output and compliance evidence.
[Data scope](data-scope.md) is the one page that says how, with a worked example for a
contractor role. This section is the reference for writing the three parts.

### Index patterns

`indexes` lists the indexes the role may read, by name or with `*`:

```json
{"indexes": ["prod-*", "okta", "audit-2026.*"]}
```

A query that names an index outside the scope is refused. A query that names no index
searches only the indexes the caller may read.

### Restriction filter

A restriction filter is a filter in the query language. It is and-ed onto every query
and every subquery, so the holder can only ever match events that pass it. Each of these
is a valid restriction filter.

Events from EU regions:

```query
cloud.region:eu-*
```

One AWS account:

```query
cloud.account.id=111122223333
```

CloudTrail, without key management events:

```query
_type=aws:cloudtrail and not eventSource=kms.amazonaws.com
```

One team's production and staging events:

```query
team=payments and (env=prod or env=staging)
```

Events from one network:

```query
source.ip:198.51.100.0/24
```

A restriction filter must be a filter and nothing else. These are refused when you save
the role:

- A pipeline stage. Anything with `|` outside quotes.
- An `_index` term. Use the role's `indexes` instead.
- A `let` binding, a variable or a subquery.

The filter must also parse as a query. An event that lacks the field a filter names does
not match it. A role restricted to `cloud.region:eu-*` therefore sees no events that have
no `cloud.region` field at all.

### Masked fields

`masked_fields` is a list of field globs, read the same way as a field glob in a query.
`*` matches inside one segment of a field path and `**` matches across segments. A
leading `**.` stands for zero or more whole segments.

| Glob | Hides |
|---|---|
| `user.email` | That field |
| `user` | The whole `user` object and everything inside it |
| `user.*` | Every field directly under `user` |
| `*.password` | A field named `password` exactly one level down, such as `user.password` |
| `**.password` | Every field named `password` at any depth, the top level included: `password`, `user.password`, `a.b.password` |
| `user.**` | Everything under `user`, at any depth. Not a plain value stored as `user` itself; mask `user` to hide both |
| `http.request.headers.*` | Every request header |

Masked fields are removed from events and from result tables. A query that names a
masked field in a filter, an aggregate or any other stage is refused, because a filter or
a count on a hidden field would leak its values. A field glob in a query that could match
a masked field is refused for the same reason.

A mask on a vendor's field also hides the normalized `ecs.*` values computed from it.
Masking `sourceIPAddress` on CloudTrail removes `ecs.source.ip` as well, so you do not
list the `ecs.*` fields yourself. How that is decided, and what it means for a query
that names an `ecs.*` field, is in [Data scope](data-scope.md).

> **Warning** A mask is a path glob. `userIdentity.accessKeyId` hides that one field and
> leaves `responseElements.accessKey.accessKeyId` readable. Write `**.accessKeyId` to
> hide a value wherever it sits. Fields added by enrichment steps are not covered by a
> mask on the field they were derived from. Mask them by name.

### Built-in indexes

`_audit`, `_usage` and `_detections` are never matched by an index pattern, not even by
`*`. Each is granted by a permission:

| Index | Granted by |
|---|---|
| `_audit` | `audit:read` |
| `_usage` | `usage:read` |
| `_detections` | `alerts:read` |

A role's restriction filter and masked fields also apply to the built-in indexes that
role grants.

## How several roles combine

A user can hold several roles: directly, through groups, and from single sign-on.
Permissions simply add up. Data scope combines **per index**, by three rules.

1. **Indexes add up.** An index is readable when any role covers it.
2. **Filters join with `or`, and no filter wins.** Among the roles that cover an index,
   if one has no restriction filter, the index is unrestricted. Otherwise an event is
   visible when it passes the filter of at least one of them.
3. **A field is masked only if every role masks it.** Among the roles that cover an
   index, one role that shows a field is enough to show it.

A role that does not cover an index has no effect on that index.

### A worked example

Pat holds three roles:

| Role | Indexes | Restriction filter | Masked fields |
|---|---|---|---|
| `emea-analyst` | `prod-*` | `cloud.region:eu-*` | `user.email`, `**.password` |
| `us-analyst` | `prod-*` | `cloud.region:us-*` | `user.email`, `source.ip` |
| `dev-reader` | `dev-*` | none | none |

The result, as computed by `access.data_scope(principal).for_index(name)`:

| Index | Readable | Filter | `user.email` | `source.ip` | `db.password` |
|---|---|---|---|---|---|
| `prod-aws` | yes | EU or US events | masked | shown | shown |
| `dev-1` | yes | none | shown | shown | shown |
| `staging` | no | | | | |

For `prod-aws` the effective filter is:

```query
(cloud.region:eu-*) or (cloud.region:us-*)
```

`user.email` stays masked in `prod-aws` because both roles that cover it mask it.
`source.ip` is shown because `emea-analyst` shows it, and `db.password` is shown because
`us-analyst` shows it. `dev-reader` unmasks nothing in `prod-aws`, because it does not
cover that index.

### What adding a role can and cannot do

- Adding a role never hides an index, never narrows what is visible in an index and
  never masks a field that was visible.
- Adding a role never reveals more than that role reveals by itself. Whatever a user can
  see, at least one of their roles shows it.

So you cannot take access away by adding a role. To restrict someone, remove or replace
the role that grants too much. Both properties are tested with randomly generated sets
of roles against an independent model.

### The flat view and `uniform`

`GET /v1/me` reports one list of index patterns, one list of filters and one list of
masked fields. When the roles treat every index the same way, that flat view is exact and
`uniform` is `true`. When they differ per index, as in the example above, `uniform` is
`false` and the flat view is the strictest reading: it applies every filter and every
mask everywhere, so it can only hide data. Queries are always checked per index, never
against the flat view. `grants` lists what each role contributes, which is the input to
the three rules.

## You can give only what you hold

Managing users, roles and keys does not mean holding every permission. Each of these is
refused with 403 `grant_exceeds_own_rights` unless the caller already holds everything
it would give:

| Action | What is compared with the caller's own rights |
|---|---|
| Create a role, or change what a role grants | The role's permissions and its data scope |
| Give a user a role, or create a user with roles | Each role that is added. Roles that stay or are taken away are not checked |
| Create an API key for someone else, or with another key | The roles the key carries |
| Create or change a [service account](service-accounts.md) | Its roles, cut down by its `scope` |
| Set another account's password, or reset its second step | Every role that account holds |

Permissions are compared one by one. Data is compared per index pattern: the caller's
roles must cover the whole pattern. If the caller reads those indexes through a
restriction filter, the grant must carry one of the same filters, and if fields are
masked for the caller, the grant must mask at least those fields.

```json
{
  "error": {
    "code": "grant_exceeds_own_rights",
    "message": "You cannot create a role that gives more than you hold (role all): it gives permissions you do not hold: agents:use, alerts:read, alerts:write, audit:read, cases:read, cases:write, connections:read, connections:write and 17 more. You can only hand out what you hold yourself; ask an administrator."
  }
}
```

Every refusal is in the audit log as `access.denied` with the reason
`grant exceeds the caller's own rights`, the role and the permissions that were missing.

A request that is refused changes nothing. `PATCH /v1/users/{id}` can change several
things at once, such as the roles, the email address and the password. When one of them
is refused, none of them is made, and the refusal is in the audit log all the same.

An administrator passes every one of these checks. So do the ways rights enter the
system in the first place: the first-run setup, `TRAILGREP_ADMIN_API_KEY`, the `trailgrep`
command on the server's own machine, single sign-on and SCIM.

> **Note** The comparison of data is on the text of patterns, filters and field globs.
> It refuses a grant it cannot prove to be inside the caller's scope, for example a
> filter that is narrower than the caller's but written differently. Changing a role
> that grants more than you hold is refused as a whole, also when the change would take
> a permission away; changing only its description is allowed.

## Changes take effect at once

Rights are read again on every request. Nothing is cached in a session or a key.

- Remove a role from a user and their next request is checked without it, even inside an
  open session.
- Delete or edit a custom role and every holder is affected on their next request.
- Disable a user and their sessions, API keys and already authenticated requests stop.
- A session does not carry a copy of roles or data scope, so there is nothing to revoke
  when they change. A password change, a disabled account and a reset of the second step
  do end the user's sessions.
- A role name on a user or key that matches no role grants nothing.

Every refusal is written to the [audit log](audit.md) as `access.denied`, with the
permission that was missing.

## The last administrator

The workspace always keeps an administrator, and it keeps a person who is one. A
request that would remove the last administrator, or the last person who is an
administrator, answers 409 `last_admin` and changes nothing: deleting them, disabling
them, taking the `admin` role from them, or revoking the last API key of a service
account that is the only administrator. A service account with the `admin` role does
not stand in for the last person. The one exception is a server that is started with
`TRAILGREP_ADMIN_API_KEY`: the holder of that key may remove the last person, and the
setup page, which then asks for the key, creates the next one.

The rule does not depend on how the change arrives:

| How the last administrator would go | What happens |
|---|---|
| `DELETE /v1/users/{id}`, `PATCH /v1/users/{id}` with `active: false` or without the `admin` role, the same through `/v1/service-accounts/{id}`, or the last API key of a service account is revoked | 409 `last_admin` |
| The identity provider deactivates or deletes them through SCIM, or takes away the role value or the group that makes them an administrator | 409. See [SCIM](scim.md#the-last-administrator) |
| The role mapping of SCIM no longer gives them the role (`PUT` or `DELETE /v1/settings/scim`) | 409 `last_admin` |
| The single sign-on connection they sign in through is turned off, deleted or pointed at another issuer | 409 `last_admin` |
| They sign in through single sign-on and the provider no longer gives the role | The sign-in goes through and the role stays. See [Single sign-on](sso.md#the-last-administrator) |

Roles given by hand and roles that a mapping gives count together. Someone who holds
`admin` through single sign-on, a SCIM value or a group is still an administrator when
the roles they were given directly change, so that change is not refused.

An account counts as an administrator while it holds the `admin` role and somebody can
act as it:

| Account | Counts while |
|---|---|
| A person | The account is not disabled, and it has a password or can sign in through an enabled single sign-on connection. An account that is linked to a provider needs an enabled connection to that provider |
| A service account | The account is not disabled and has an API key that has not expired |

An account that keeps the role and that nobody can use does not count. The account that
`TRAILGREP_ADMIN_API_KEY` made stops counting when its key is revoked, and a user who was
created with the role and never got a password does not count either. So after you
revoke the bootstrap key, the named administrators you created are the ones the rule
protects, also from a caller who may only manage users.

First-run setup asks the same rule whether anybody can get in, so the two always agree:
while the workspace has an administrator, setup stays closed. In an install that never
had a person (its owner has only an API key), the administrator is a service account:
use its key to create a user with a password (`POST /v1/users`); the setup page does
not open for the first caller on the machine. A server that is started with
`TRAILGREP_ADMIN_API_KEY` asks for that key on the setup page, as before.

## Deleting a role

`DELETE /v1/roles/{id}` deletes a custom role that nothing gives any more. While
something still gives it, the answer is 409 `role_in_use`, the role stays as it is, and
the error lists what is in the way:

```json
{
  "error": {
    "code": "role_in_use",
    "message": "The role night-shift is still in use: 1 service account (ci-deploy), 1 API key (pipeline of ci-deploy). Take it from them first.",
    "in_use": [
      {"kind": "service_account", "count": 1, "names": ["ci-deploy"]},
      {"kind": "api_key", "count": 1, "names": ["pipeline of ci-deploy"]}
    ]
  }
}
```

`count` is the whole number of that kind. `names` holds the first ten at most.

| `kind` | What gives the role | How to take it away |
|---|---|---|
| `user` | An administrator gave it to this person | `PATCH /v1/users/{id}` with the roles the person keeps |
| `service_account` | The [service account](service-accounts.md) holds it | `PUT /v1/service-accounts/{id}` with the roles the account keeps |
| `group` | A group has it, so every member holds it | Take it from the group |
| `sso_connection` | A [single sign-on](sso.md) connection names it in `default_roles`, `group_role_map` or `role_mappings` | Take it out of the connection |
| `sso_user` | A user got it from such a connection at their last sign-in | Nothing more. Once no connection names the role, deleting it takes it from these users |
| `scim_mapping` | The `role_map` of the setting `scim` maps a value of the identity provider to it. `names` are the values | Map the value to another role, or take the entry out |
| `scim_user` | A user holds it through a value the identity provider sends for them: a value that `role_map` maps to it, or the value after `scim:` in the role's own name | Change `role_map`, or let the identity provider stop sending the value |
| `api_key` | An [API key](api-keys.md) carries it, and the key's owner holds it in one of the ways above | Nothing more. Once the owner no longer holds the role, deleting it takes it off the key |

A deleted role leaves no name behind. In the same step the deletion takes the name off
every API key that still carried it and off every user who still had it from an earlier
sign-in. Each of these changes is in the audit log, as `api_key.update` or
`user.update` with the reason.

A role that is created is held by nobody, also when a role with the same name existed
before. If that name is still written on a user, a group or an API key, creating the
role takes it off them first. Earlier versions deleted a role without cleaning up, and
a restored backup can bring such a name back. Nobody holds a role that was not given to
them, and the audit log shows each record that was cleaned.

Two things name a role without holding it:

- **A role mapping**, of a single sign-on connection or in the `role_map` of the setting
  `scim`, may name a role that does not exist. It gives nothing until a role with that
  name is created. From then on it gives that role: single sign-on at the next sign-in,
  SCIM at once. So look at the mappings before you create a role under a name that was
  used before.
- **A dashboard or saved query** that was shared with the role keeps the name in its
  lists. See the limits of [sharing](../dashboards/sharing.md).


## Two changes at the same moment

A change of a user, a role or a service account looks at what is stored and writes in
one step. Two such requests that arrive together take turns, and the second one decides
on what the first one left. This holds between the requests of one server process and
between the server processes that share a data directory.

| Sent at the same moment | What you get |
|---|---|
| Two requests that would each remove an administrator (`DELETE /v1/users/{id}`, or `PATCH` with `active: false` or without the `admin` role), and only those two administrators exist | One answers 200. The other answers 409 `last_admin`. The workspace always keeps an administrator, and first-run setup does not open again |
| The same two administrators go in two different ways at once: one through the API and one through SCIM, a change of the SCIM role mapping or of a single sign-on connection, or a sign-in that no longer gives the role | One change is made. The other answers 409, and a sign-in goes through and keeps the role. It does not matter which server process each request reaches |
| An administrator takes a permission out of a role, and a holder of the role sends the role as it was | The holder's request is compared with the role as it is when it is written. After the administrator's change it gives more than it stores, so the ceiling applies: 403 `grant_exceeds_own_rights` |
| `DELETE /v1/roles/{id}` and a request that gives that role to a user, a new user or a service account | Either the role is given and the deletion answers 409 `role_in_use`, or the role is deleted and the other request answers 400 because the role does not exist. Nobody keeps the name of a role that is gone |
| `DELETE /v1/roles/{id}` and a sign-in through a single sign-on connection that maps to that role | Either the sign-in gives the role and the deletion answers 409 `role_in_use`, or the role is deleted and the sign-in goes on without it |
| `DELETE /v1/roles/{id}` and a change that makes a role mapping name that role (a single sign-on connection, the setting `scim`) or a SCIM request that gives a user a value for it | Either the mapping or the value is stored and the deletion answers 409 `role_in_use`, or the role is deleted first. Then the mapping or the value names a role that does not exist, which gives nothing |
| A request that changes several things of one user, and one of them is refused | Nothing of the request is made. A refusal by the grant ceiling is in the audit log with what was asked and why |
| An administrator disables a person or turns a service account off, deletes them, ends their session or revokes their key, and a request of that person or key is already on its way to change a user, a role, an API key, a service account, a setting, a single sign-on connection or a SCIM token, to end a session or to reset someone's second sign-in step | The request on its way is answered 401 and changes nothing: nobody turns their own account on again, and a session that was ended leaves no API key behind. Every request of the administration API that changes something asks again who its caller is when its turn comes |
| An administrator takes away the role that gave a person or a service account the permission for such a request (`users:manage`, `keys:manage`, `settings:write`), and the request is already on its way | The request on its way is answered 403 and changes nothing, and the refusal is in the audit log |
| A request for an API key (`POST /v1/api-keys`, `POST /v1/service-accounts/{id}/keys`) and a change of what the key depends on: the roles of its owner, a role that is deleted, what its maker may hand out, or `self_service_keys`, `keys_for_other_people`, `require_mfa` and `api_key_max_days` in the setting `auth` | The key is made on what is stored at the moment it is written. If the change comes first, the key follows it: it is refused, or it carries only the roles its owner holds then and lives no longer than is allowed then. If the key comes first, the change finds it |

A request that waits for its turn for too long answers 503 `busy`. It changed nothing;
send it again.

A new password is hashed before its request takes its turn. Hashing is slow on
purpose, and a request that creates a user or sets a password does not make sign-ins
and other changes wait for it. What the request is allowed to do is still decided when
its turn comes, on what is stored then.

The only administrator cannot be deleted, turned off or stripped of the `admin` role
through `/v1/service-accounts/{id}` either: an install whose owner has only the admin
API key has a service account as its only administrator, and these requests answer
409 `last_admin` as they do under `/v1/users/{id}`. The last person who can sign in
cannot be deleted or disabled, whatever their role: first-run setup would open again
for whoever reaches the server. Where `TRAILGREP_ADMIN_API_KEY` is set, setup asks for
that key, so the change is allowed there.

`PATCH /v1/users/{id}` takes the `version` that `GET /v1/users/{id}` gave. A change
that carries an older version answers 409 `version_conflict` and changes nothing, so a
page that was open for a while does not give back a role someone else took away.

## Checking access in code

```python
access = auth.access

access.authorize(principal, "sinks:write")          # True, or raises Forbidden
access.allowed(principal, "sinks:read")             # True or False, never raises
access.authorize(principal, "query:run", "prod-aws")  # also checks the index
access.authorize_rule_change(principal, "staging", "active")  # needs rules:promote

scope = access.data_scope(principal)
indexes, filters, masked = scope                    # the flat view
per_index = scope.for_index("prod-aws")             # exact: filter and masks for one index
groups = scope.partition(["prod-aws", "dev-1"])     # indexes that share a filter and masks
```

`access.me(principal)` builds the body of `GET /v1/me`.

## Limits

- There is no explicit deny. Roles only grant.
- Permissions are per resource type, not per object. You cannot give someone write
  access to one dashboard or one rule. The exception is data: the data scope is per
  index and per event.
- Data scope limits reads. Writes such as `rules:write` or `lookups:write` are not
  limited to an index.
- A restriction filter on a field that some events lack hides those events.
- Masking removes fields by path, together with the normalized `ecs.*` values computed
  from them. It does not find the same value under another path, in a field added by an
  enrichment step, or inside free text such as a raw message. A search for a bare word
  or on an `ecs.*` field is checked again after masking, so it cannot be used to probe a
  masked field. The four limits are listed in [Data scope](data-scope.md).
- Detection rules run as the system and are not limited by their author's data scope.
  The alerts they make are then shown or hidden by each reader's scope.
