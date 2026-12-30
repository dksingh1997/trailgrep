---
title: SCIM provisioning
description: Let your identity provider create, update, deactivate and delete Trailgrep users and groups through SCIM 2.0.
order: 4
---

# SCIM provisioning

SCIM lets your identity provider keep Trailgrep's user list in step with its own. When
someone joins a team, the provider creates their user. When they leave, the provider
deactivates it, and Trailgrep revokes their sessions and API keys at once. Use SCIM together
with [single sign-on](sso.md): SCIM manages who exists, single sign-on lets them in.

Trailgrep implements SCIM 2.0 Users and Groups under `/scim/v2`.

> **Note** No identity provider was connected while building or testing this feature.
> Every operation was tested by calling the handler with the requests that RFC 7644
> describes, plus the request shapes Okta and Entra ID are known to send. Expect to find
> provider quirks that are not handled yet.

## The shortest example

Create a SCIM token, then give your provider the base URL and the token.

```python
from trailgrep.auth.scim import Scim

scim = Scim(auth)
token, record = scim.create_token("okta", actor=principal)
print(token)   # pscim_... shown once; only a hash is stored
```

Your provider then calls Trailgrep. This is the same call made directly:

```python
status, body = scim.handle_scim("POST", "/Users", {}, {
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "bob@example.com",
    "name": {"givenName": "Bob", "familyName": "Example"},
    "emails": [{"value": "bob@example.com", "primary": True}],
    "active": True,
}, token)
```

It returns status 201 and this body:

```json
{
  "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
  "id": "usr_01majettrew0xqdfd5ha9278t1",
  "userName": "bob@example.com",
  "active": true,
  "meta": {
    "resourceType": "User",
    "created": "2026-12-23T22:02:32.590369Z",
    "lastModified": "2026-12-23T22:02:32.590369Z",
    "version": "W/\"1\"",
    "location": "/scim/v2/Users/usr_01majettrew0xqdfd5ha9278t1"
  },
  "displayName": "Bob Example",
  "name": {"formatted": "Bob Example", "givenName": "Bob", "familyName": "Example"},
  "emails": [{"value": "bob@example.com", "primary": true, "type": "work"}],
  "roles": [],
  "groups": []
}
```

The new user has no roles and no password. They sign in through single sign-on, and they
can do nothing until a role reaches them. See *Roles for provisioned users* below.

## Connect your provider

| Setting in the provider | Value |
|---|---|
| Base URL or tenant URL | `https://trailgrep.example.com/scim/v2` |
| Authentication | Bearer token (sometimes called secret token or OAuth bearer token) |
| Token | The `pscim_...` value from `create_token` |
| Unique identifier for users | `userName` |

Create one token per provider, so you can revoke one without the other. A token can have
an expiry: `scim.create_token("okta", expires_in_days=365)`. Revoke a token with
`scim.revoke_token(record.id)`.

A SCIM token only works on `/scim/v2`. It is not an API key and cannot call the rest of
the API. API keys and session tokens are refused on `/scim/v2`.

## Operations

| Request | Result |
|---|---|
| `POST /Users` | Create a user. 201. A `userName` that exists, in any letter case, is 409 |
| `GET /Users/{id}` | Read one user |
| `GET /Users?filter=userName eq "bob@example.com"` | List users, with an optional filter and paging |
| `PUT /Users/{id}` | Replace a user. Attributes you leave out are cleared |
| `PATCH /Users/{id}` | Change a user with `add`, `replace` and `remove` operations |
| `DELETE /Users/{id}` | Delete the user, their sessions, API keys and group memberships. 204 |
| `POST /Groups`, `GET /Groups/{id}`, `GET /Groups` | Create, read and list groups |
| `PUT /Groups/{id}`, `PATCH /Groups/{id}` | Replace a group, or add and remove members |
| `DELETE /Groups/{id}` | Delete a group. 204 |
| `GET /ServiceProviderConfig` | What this server supports |
| `GET /Schemas`, `GET /Schemas/{id}` | The User and Group schemas |
| `GET /ResourceTypes`, `GET /ResourceTypes/{id}` | The User and Group resource types |

Responses use the content type `application/scim+json`.

## User attributes

| SCIM attribute | Stored as | Notes |
|---|---|---|
| `userName` | `username` | Required. Unique without regard to letter case. No spaces |
| `externalId` | `external_id` | The provider's own ID for the user |
| `displayName`, `name.formatted` | `display_name` | When both are missing, the given and family names are joined |
| `name.givenName`, `name.familyName` | `given_name`, `family_name` | |
| `emails` | `email` | The primary address, or the first one. Only one address is stored |
| `active` | `active` | `false` deprovisions the user |
| `roles` | `scim_roles` | A list of objects such as `{"value": "soc"}`. See below |
| `groups` | read-only | Groups the user is a member of |
| `password` | ignored | SCIM cannot set or read passwords |

## Deprovisioning

Setting `active` to `false`, with `PATCH` or `PUT`, takes effect immediately:

- Every session of the user ends.
- Every API key of the user is deleted.
- Password and single sign-on attempts are refused.
- A principal that was authenticated a moment earlier is refused on its next request.

```python
status, body = scim.handle_scim("PATCH", "/Users/" + user_id, {}, {
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
    "Operations": [{"op": "replace", "path": "active", "value": False}],
}, token)
```

Setting `active` back to `true` lets the user sign in again. The old sessions and API
keys stay gone. `DELETE` does the same and removes the user.

Keys the user made for [service accounts](service-accounts.md) are not theirs and keep
working. That page shows how to list them.

The accepted forms of this operation are a path with a boolean, a path with the text
`"False"` (as Entra ID sends it), and no path with a value object such as
`{"active": false}` (as Okta sends it).

### The last administrator

SCIM does not take the last administrator away. A workspace whose people all come from
the provider has no local account to fall back on, so a request that would leave it
without an administrator answers 409 and changes nothing:

- `active` set to `false`, or a `DELETE`, for the last administrator;
- a `roles` value taken away, when that value is what makes them an administrator;
- a group membership taken away or a group deleted, when the group gives the `admin`
  role.

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
  "status": "409",
  "detail": "This change would leave the workspace without an administrator: nobody else holds the admin role and can act. Give another user the admin role first."
}
```

The rule is the one the API follows, with the same exception for a server that runs with
`TRAILGREP_ADMIN_API_KEY`; see
[The last administrator](roles-and-permissions.md#the-last-administrator). Make another
person an administrator, then let the provider send the request again. Two such requests
that arrive together take turns, and the second one is the one that is refused.

## Roles for provisioned users

SCIM creates users without roles. A role can reach a provisioned user in four ways.

- **Groups.** Push groups from the provider, then give each group roles in Trailgrep. Every
  member holds the group's roles. SCIM changes a group's name and members and never its
  roles.
- **Single sign-on mapping.** The connection's `default_roles` and `group_role_map` apply
  at each sign-in.
- **The SCIM `roles` attribute.** A value is only honored when an administrator has
  mapped it. Either add it to the `role_map` of the setting named `scim`, or create a
  role named `scim:` followed by the value.
- **Direct assignment** by an administrator in Trailgrep.

```python
store.set_setting("scim", {"role_map": {"soc": "analyst"}}, actor=principal)
```

With this setting, a user whose SCIM `roles` contain `{"value": "soc"}` holds the
`analyst` role. A value with no mapping grants nothing. In particular, a provider that
sends `{"value": "admin"}` does not make anyone an administrator.

A role that `role_map` names, or that a user holds through a value, cannot be deleted
while that is so. See [Deleting a role](roles-and-permissions.md#deleting-a-role).

The setting cannot be changed or deleted while that would take the `admin` role from
the last administrator: `PUT /v1/settings/scim` and `DELETE /v1/settings/scim` then
answer 409 `last_admin` and the mapping stays as it is.

## What SCIM cannot touch

SCIM sees users that it created or that single sign-on created, and groups that it
created. Local users and local groups are invisible to it: they are not listed, and a
request for one returns 404. A provisioning mistake therefore cannot disable or delete
the local administrator you keep for emergencies. Without such an account, the
[last administrator](scim.md#the-last-administrator) the provider manages stays as well.

## Filters and paging

`GET /Users` and `GET /Groups` accept `filter`, `startIndex` and `count`.

- Operators: `eq`, `ne`, `co`, `sw`, `ew`, `pr`, `gt`, `ge`, `lt`, `le`, joined with
  `and`, `or`, `not ( )` and parentheses.
- Text comparison ignores letter case.
- Sub-attributes and value filters work: `emails.value eq "bob@example.com"`,
  `emails[type eq "work"]`, `name.familyName eq "Example"`.
- `count` defaults to 100 and is capped at 200. `startIndex` starts at 1.
- A filter that cannot be read is a 400 with `scimType` `invalidFilter`. A filter on
  `password` is refused.

Filters are applied in memory after reading the user list. That is fine for thousands of
users and has not been measured beyond that.

## Errors

Errors use the SCIM error body:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
  "status": "404",
  "detail": "resource not found"
}
```

| Status | `scimType` | When |
|---|---|---|
| 400 | `invalidSyntax` | The body is not a JSON object, or a `PATCH` has no usable `Operations` |
| 400 | `invalidValue` | A required attribute is missing or a value has the wrong type |
| 400 | `invalidFilter` | The `filter` cannot be read |
| 400 | `invalidPath`, `noTarget` | A `PATCH` path cannot be read or matches nothing |
| 401 | | The bearer token is missing, wrong, expired or revoked. Also a token that is held since the workspace was restored from a backup into a data directory without a store: `detail` says so and how an administrator releases it. See [Backup and restore](../operations/backup-and-restore.md) |
| 404 | | Unknown resource, unknown endpoint, or a resource SCIM may not see |
| 405 | | The method is not allowed on that endpoint |
| 409 | `uniqueness` | The `userName` or the group name is taken |
| 409 | | The change would leave the workspace without an administrator. See [The last administrator](scim.md#the-last-administrator) |

A `PATCH` is all or nothing. If one operation is refused, none is applied.

A change reads what is stored and writes in one step. Two requests for the same user or
group that arrive together take turns, and the second one works on what the first one
left. A `PATCH` that renames a user does not undo a deactivation that was answered a
moment earlier, and a `PATCH` that adds a member to a group does not put back a member
who was just removed. `PUT` and `DELETE` decide in the same way: a `PUT` with `active`
set to `false` ends every session and key the user has at that moment.

## Audit

Every change made through SCIM is in the [audit log](audit.md) with the SCIM token as the
actor (`actor.type` is `scim` and `actor.name` is the token's name). Failed
authentication on `/scim/v2` is recorded as `auth.scim` with outcome `failure`. A request
that was refused because it would have taken the last administrator away is recorded as
`access.denied` with outcome `denied`, the token as the actor, the user or group it was
about, and `detail.code` `last_admin`.

## Limits

- No bulk operations, no sorting, no ETag preconditions, no `/Me` and no `/.search`.
  `GET /ServiceProviderConfig` says so.
- No custom schema extensions. The enterprise user extension is ignored.
- One email address per user.
- Group members must be users. Nested groups are not supported.
- Not tested against a real Okta or Entra ID provisioning client.
