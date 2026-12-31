---
title: Service accounts
description: Give a program an identity of its own, with its own roles, a narrower data scope if you want one, and API keys that say who made them.
order: 6.5
---

# Service accounts

A service account is an identity for a program: a pipeline that ships detection rules, a
collector that pushes events, a script, an agent. It holds roles like a person does and
acts only through API keys. It never signs in.

Use one whenever a key should outlive the person who set it up, or should do less than
that person can.

## The shortest example

Create the account, then a key for it. Both requests need an administrator's session or
key.

```bash
curl -X POST https://trailgrep.example.com/v1/service-accounts \
  -H "Authorization: Bearer $TRAILGREP_API_KEY" -H "Content-Type: application/json" \
  -d '{"name": "collector", "roles": ["ingest"], "description": "Pushes firewall events from the edge"}'
```

The answer, with status 201:

```json
{
  "id": "usr_01makqwh80e3c8x3zbsbq8wc9d",
  "name": "collector",
  "description": "Pushes firewall events from the edge",
  "roles": ["ingest"],
  "scope": null,
  "enabled": true,
  "created_by": "root@example.com",
  "created_by_id": "usr_01makqwh80mynz6trd5hf6n5a7",
  "created_at": "2026-12-24T10:00:00.000000Z",
  "updated_at": "2026-12-24T10:00:00.000000Z",
  "version": 1,
  "last_used_at": null,
  "last_used_from": null,
  "key_count": 0,
  "permissions": ["health:read", "ingest:write"],
  "data_scope": {
    "indexes": [],
    "restriction_filters": [],
    "masked_fields": [],
    "uniform": true,
    "grants": []
  }
}
```

```bash
curl -X POST https://trailgrep.example.com/v1/service-accounts/usr_01makqwh80e3c8x3zbsbq8wc9d/keys \
  -H "Authorization: Bearer $TRAILGREP_API_KEY" -H "Content-Type: application/json" \
  -d '{"name": "edge-01", "expires_in_days": 90, "allowed_cidrs": ["198.51.100.0/24"]}'
```

```json
{
  "id": "key_01makqwh802r20bxzqm4pdjrbd",
  "name": "edge-01",
  "prefix": "tgk_d832",
  "roles": ["ingest"],
  "user_id": "usr_01makqwh80e3c8x3zbsbq8wc9d",
  "owner": "collector",
  "created_by": "root@example.com",
  "created_at": "2026-12-24T10:00:00.000000Z",
  "last_used_at": null,
  "last_used_ip": null,
  "expires_at": "2027-03-24T10:00:00.000000Z",
  "created_by_id": "usr_01makqwh80mynz6trd5hf6n5a7",
  "created_by_name": "root@example.com",
  "created_by_other": true,
  "created_by_note": "created by root@example.com",
  "last_used_from": null,
  "allowed_cidrs": ["198.51.100.0/24"],
  "expired": false,
  "service_account": true,
  "key": "tgk_d83234c49a37e74cfbe97cbc9d7db600"
}
```

The `key` is in this answer and nowhere else. Trailgrep keeps only its hash.

> **Warning** The key in this example is made up. Treat a real key like a password.

## What sets a service account apart from a person

- It cannot sign in to the web app. It has no password, no second step and no session.
  Each of those is refused where it would happen: a password in the request that creates
  it (400), a password set later (403 `service_account`), a sign-in with its name (401,
  like any wrong sign-in), and single sign-on, which will not adopt an account of that
  name.
- It acts through API keys only.
- It can carry a data scope that is narrower than its roles give.
- It does not count as someone who can sign in. A new install with only a service
  account still asks you to create the first administrator. See
  [Authentication](authentication.md).
- It cannot approve its own playbook runs, and neither can the person who made its key.
  See the section on keys below.

A service account is stored as a user of type `service`, so its id starts with `usr_`
and it also appears in `GET /v1/users`. Identity providers do not see it: SCIM lists and
changes only the accounts that came from the provider.

## Fields

| Field | When you create or change | Meaning |
|---|---|---|
| `name` | Required to create, cannot change | 1 to 64 letters, digits, dots, dashes or underscores. It is what the audit log shows |
| `roles` | Required | The roles the account holds. Send the full list every time |
| `description` | Optional, at most 500 characters | What the account is for |
| `scope` | Optional | A narrower data scope: `indexes`, `restriction_filter`, `masked_fields` |
| `enabled` | Optional, default `true` | `false` stops every key of the account at once |
| `version` | Optional, only to change | The version you read. A change is refused with 409 when someone else changed the account since |

The answer adds these, which you cannot set:

| Field | Meaning |
|---|---|
| `id` | The account's id |
| `created_by`, `created_by_id` | The person who created it: name and user id. `system` for the account that `TRAILGREP_ADMIN_API_KEY` creates |
| `created_at`, `updated_at`, `version` | When it was created and last changed |
| `last_used_at`, `last_used_from` | The most recent use of any of its keys, and the address it came from. `null` when no key was ever used |
| `key_count` | How many keys it has |
| `permissions` | Every permission its roles give, as one sorted list |
| `data_scope` | What it can read, after `scope` is applied: the same object as in `GET /v1/me` |

A field that is not in the first table is refused with 400 and nothing is saved, so a
typing mistake such as `role` cannot quietly create an account with no roles.

## Endpoints

| Request | Permission | What it does |
|---|---|---|
| `GET /v1/service-accounts` | `users:read` | Every service account, oldest first |
| `POST /v1/service-accounts` | `users:manage` | Create one. Answers 201 |
| `GET /v1/service-accounts/{id}` | `users:read` | One account. 404 for the id of a person |
| `PUT /v1/service-accounts/{id}` | `users:manage` | Replace `roles`, `description`, `scope` and `enabled` |
| `DELETE /v1/service-accounts/{id}` | `users:manage` | Delete the account and all its keys |
| `GET /v1/service-accounts/{id}/keys` | `keys:read` | The account's keys, without the secret |
| `POST /v1/service-accounts/{id}/keys` | `keys:manage` | Create a key. The secret is in the answer once |
| `DELETE /v1/service-accounts/{id}/keys/{key_id}` | `keys:manage` | Revoke one key of this account |

`PUT` replaces. `roles` is required. `description` and `scope` that you leave out are
cleared. `enabled` that you leave out keeps its value, so a change of roles never turns a
stopped account back on by accident.

The value that is kept is the one the account has at the moment the change is written,
not the one it had when the request was sent. An account that someone turned off a
moment earlier stays off, and its keys stay stopped, whatever else is changed at the same
time. The same goes for the roles and the scope: what counts as newly given is measured
against the account as it is when the change is written, so roles that were taken away
a moment earlier cannot be sent back by someone who could not give them. A request
sent with a key of an account that was turned off or deleted a moment earlier is
answered 401 when its turn comes, so an account cannot turn itself on again. The only
administrator of the workspace cannot be deleted, turned off or stripped of the
`admin` role here: the answer is 409 `last_admin`.

Turning an account off keeps its keys. Turn it on again and the same keys work. To end a
key for good, revoke it. A key cannot turn off or delete the account it belongs to; that
answers 409 `self_change`.

## Keys

A key for a service account takes the same fields as any key: `name`, and optionally
`roles` (some of the account's roles), `expires_at` or `expires_in_days`, and
`allowed_cidrs`. See [API keys](api-keys.md) for each of them.

After `trailgrep restore` into a data directory without a store, the keys of service
accounts are held like every key of the backup, until an administrator has released
them: a pipeline gets 401 `credentials_held` and sends again after the release. See
"Keys, users and sessions after a restore" in
[Backup and restore](../operations/backup-and-restore.md).

Every key records who made it. `created_by_id` and `created_by_name` on the key are that
person, also when they made it with another key. What the key does is written to the
audit log under the service account's name, with the person who made the key next to it.

This is what the rule on playbook approval uses. A run that needs approval cannot be
approved by the one who asked for it. For that rule a key of a service account counts as
the service account **and** as the person who made the key:

- The service account asks for a run. The person who made its key cannot approve it.
  Someone else can.
- A person asks for a run. A key they made for a service account cannot approve it.
- Two keys of one service account count as the same requester.
- A key that was made with another key counts as the person behind that other key, also
  after that other key is revoked: the person is recorded on the key itself.

> **Note** These four cases were checked by tests that call the approval rule directly,
> not by running a playbook from start to end.

## A narrower data scope

A role says which indexes its holders read. `scope` on a service account cuts that down
for this one account, without a new role:

```json
{
  "name": "emea-reports",
  "roles": ["reader"],
  "scope": {
    "indexes": ["emea-*"],
    "restriction_filter": "cloud.region=eu-*",
    "masked_fields": ["user.email"]
  }
}
```

Every part is optional, and each can only take away:

| Part | Effect |
|---|---|
| `indexes` | Of a role's index pattern and a pattern here, the narrower one counts. A role pattern that only partly overlaps is dropped. Leave it out to keep the roles' indexes |
| `restriction_filter` | Events must match this filter and the role's own filter, if it has one |
| `masked_fields` | These fields are removed from results, in addition to the ones the roles mask |

The built-in indexes `_audit`, `_usage` and `_detections` follow permissions, not
patterns, so `scope` does not change them. Give the account a role without `audit:read`
if it should not read the audit log.

The filter in the example was parsed and applied in a test with other field names: an
account with the `reader` role and a scope of one index, one filter and one masked field
got only that index's matching events, without the field.

```query
cloud.region=eu-*
```

## You can give only what you hold

Whoever creates or changes a service account can give it only permissions and data they
hold themselves. The same rule covers roles, role assignments and keys; see
[Roles and permissions](roles-and-permissions.md). A request that asks for more is
refused with 403 and written to the audit log as `access.denied`:

```json
{
  "error": {
    "code": "grant_exceeds_own_rights",
    "message": "You cannot give a new account the roles admin (role admin): it gives permissions you do not hold: agents:use, alerts:read, alerts:write, audit:read, cases:read, cases:write, connections:read, connections:write and 17 more. You can only hand out what you hold yourself; ask an administrator."
  }
}
```

The rule applies to the result. Someone whose own roles read only `emea-*` can give a
service account the `reader` role if they also give it a `scope` that stays inside
`emea-*`, and cannot widen or drop that scope later.

## Accounts you already have

There is nothing to migrate.

- The account that `TRAILGREP_ADMIN_API_KEY` creates when the server first starts is a
  service account named `admin`. It is in the list with `created_by` set to `system` and
  one key, named after the variable.
- A user that was created with `"type": "service"` through `POST /v1/users` is in the
  list too, with an empty description.

## When the person who made a key leaves

Disabling or deleting a person revokes their own keys and ends their sessions at once.
Keys they made for service accounts keep working, because pipelines depend on them. The
person may still have a copy, so list those keys and replace them:

```bash
curl -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  "https://trailgrep.example.com/v1/api-keys?created_by=usr_01makqwh80mynz6trd5hf6n5a7"
```

## Audit

| Event | When |
|---|---|
| `user.create`, `user.update`, `user.delete` | A service account was created, changed or deleted. The record has `type: service` |
| `api_key.create`, `api_key.revoke` | A key was made or revoked. `api_key.create_for_other` is written as well, with the owner and the creator |
| `access.denied` | A request was refused, with the reason. For the rule above the reason is `grant exceeds the caller's own rights` |
| `auth.login` with outcome `failure` and reason `service account` | Someone tried to sign in with the account's name |

## Limits

- A service account cannot be renamed. Create a new one, make new keys for it, and
  delete the old one.
- `scope` narrows data only. To narrow what the account may do, give it a smaller role.
- There is no group of service accounts and no way to copy one.
- Deleting a person does not revoke keys they made for service accounts. Use the list
  above.
- The check that you give only what you hold compares index patterns, filters and masked
  fields as text. A grant that is narrower than yours in a way the text does not show is
  refused; ask an administrator to make it.
