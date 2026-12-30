---
title: Sharing dashboards and saved queries
description: Choose who can see a dashboard or a saved query and who can change it, take one over from its owner, and know what sharing never shares.
order: 30
---

# Sharing dashboards and saved queries

Every dashboard and every saved query has an owner, a list of who can see it and a list
of who can change it. Use them to keep a draft to yourself, to give one team its own
view, or to let a second team maintain a dashboard without owning it.

Sharing decides who sees the definition: the name, the panels and their queries. It
never decides who sees data. Every panel runs as the person looking at it, inside that
person's [data scope](../admin/data-scope.md).

## The shortest example

Show a dashboard to two roles and let one of them change it:

```bash
curl -X PATCH http://127.0.0.1:8280/v1/dashboards/dash_01makqwh80rn0zaq79s5k0qxs2 \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"visibility": "roles", "shared_with_roles": ["team-a", "looker"], "editors": ["team-a"]}'
```

The server answered 200. These are the sharing keys of the answer:

```json
{
  "id": "dash_01makqwh80rn0zaq79s5k0qxs2",
  "name": "Team activity",
  "owner": "ann@example.com",
  "owner_id": "usr_01makqwh80n49hstqknpzetabq",
  "visibility": "roles",
  "shared_with_roles": ["looker", "team-a"],
  "editors": ["team-a"],
  "is_owner": true,
  "can_edit": true
}
```

A person who holds neither role then read the same dashboard and got 404, the answer
for a dashboard that does not exist:

```json
{
  "error": {
    "code": "not_found",
    "message": "no dashboard with id 'dash_01makqwh80rn0zaq79s5k0qxs2'",
    "kind": "dashboards",
    "id": "dash_01makqwh80rn0zaq79s5k0qxs2"
  }
}
```

## Who can see a dashboard

Set `visibility` when you create a dashboard or later with `PATCH`.

| `visibility` | Who sees the dashboard |
|---|---|
| `workspace` | Everyone with `dashboards:read`. This is the default |
| `roles` | The holders of a role named in `shared_with_roles`. Name at least one role |
| `private` | Only you |

Three more rules apply to every value:

- The owner always sees the dashboard.
- The holders of a role in `editors` see it too.
- Someone who may change workspace settings (`settings:write`) sees every dashboard,
  private ones included, so that a dashboard is not lost when its owner leaves.

A dashboard that you cannot see is missing from the list, and reading, running,
exporting, copying, changing and deleting it all answer 404. Nothing tells you that it
exists.

| How the dashboard was made | Its `visibility` |
|---|---|
| Created, imported or installed from a built-in one | `workspace`. A request that creates one may name another value |
| Copied with `POST /v1/dashboards/{id}/clone` | `private`. A copy of a dashboard that a few roles see must not show it to everyone |
| Stored before sharing existed | `workspace`, which is how it behaved then |

A role name that does not exist is refused, and the message lists the roles there are.
When `visibility` is not `roles`, `shared_with_roles` is stored empty.

To list only the dashboards that you own, add `mine=true`:

```bash
curl "http://127.0.0.1:8280/v1/dashboards?mine=true" -H "Authorization: Bearer $API_KEY"
```

## Who can change a dashboard

Changing a dashboard always needs the permission `dashboards:write`. On top of that:

| Who | Can do |
|---|---|
| The owner | Everything: change it, delete it, and change who sees it and who edits it |
| A holder of a role in `editors` | Change the name, the panels, the variables and the other content. Not delete it, and not change `visibility`, `shared_with_roles` or `editors` |
| Anyone else who can see it | Run it, export it and copy it. To change it, take ownership first |

This holds for administrators too. Someone with `settings:write` sees every dashboard
and still takes ownership before changing one, so that the audit log shows who took
over what.

`is_owner` and `can_edit` in every answer say what you can do with that dashboard.
`can_edit` is false for a holder of an editor role who lacks `dashboards:write`.

A change that you may not make is refused with 403. Nothing is changed:

```json
{
  "error": {
    "code": "forbidden",
    "message": "Only ann@example.com, who owns this dashboard, and holders of a role listed as its editors can change it. Take ownership of it first, or make a copy of your own.",
    "owner": "ann@example.com"
  }
}
```

An API key acts as the user it belongs to. A key of the owner changes the dashboard,
and a key of anyone else is treated like that person.

### Take ownership

```bash
curl -X POST http://127.0.0.1:8280/v1/dashboards/dash_01makqwh80rn0zaq79s5k0qxs2/take-ownership \
  -H "Authorization: Bearer $API_KEY"
```

The request takes no body and needs `dashboards:write`. You can only take a dashboard
that you can see. The answer is the dashboard with you as `owner`. `visibility`,
`shared_with_roles` and `editors` stay as they were, so the previous owner keeps access
only if the sharing still covers them.

Taking ownership, deleting and, for a saved query, saving are decided on the
dashboard or the query as it is stored at the moment of the write. Two requests that
arrive together take turns: when two people take ownership at the same moment, the
second takes it from the first; a query that its owner makes private while someone
else saves it stays private; and the owner who deletes a dashboard at the moment
someone else takes it gets a 403 if the other came first. A change of a dashboard
that was made from a version that is no longer the stored one is refused with 409
`version_conflict`, also when the request named no `version`: read it again and send
the change again.

The [audit log](../admin/audit.md) records the request as `dashboard.take_ownership`,
with the person who took the dashboard and the person who owned it before. These are
some of the keys of that event, as the store wrote it:

```json
{
  "action": "dashboard.take_ownership",
  "outcome": "success",
  "actor": {"name": "bob@example.com", "type": "user", "via": "password"},
  "resource": {"kind": "dashboards", "id": "dash_01makqwh80ty9wj179w2jbt735", "name": "Team activity"},
  "detail": {"previous_owner": "ann@example.com", "previous_owner_id": "usr_01makqwh801xz0ge5ehfh25jr1"}
}
```

To find every dashboard that changed hands (in the `_audit` index, `resource` is named
`target`):

```query
_index=_audit action=dashboard.take_ownership | table _time, actor.name, target.name, detail.previous_owner
```

> **Note** This query was checked by the query parser. It was not run against a live
> `_audit` index while writing this page, because that needs the search engine running.

## What sharing does not share

A dashboard holds queries and no data. When you open one, each panel runs as you:

- Your data scope applies. A panel reads only the indexes that your roles include, a
  restriction filter removes the events you may not read, and masked fields stay masked.
- A panel whose query names an index outside your scope fails with "Your role cannot
  read the index" and the name. The other panels still run.
- This is the same for the owner, an editor, an administrator and an API key.
- Results are cached for 30 seconds, and two people share a cached result only when
  their data scopes are the same.
- An export holds the definition and never a result.

One dashboard with two panels, `team=a | count` and `msg:* | count`, was run by three
people over the same six events. Ann's role may read only the events of team a, Bob's
only those of team b, and Dee's role has no restriction:

| Who ran it | `team=a` panel | All events panel |
|---|---|---|
| Ann | 3 | 3 |
| Bob | 0 | 3 |
| Dee | 3 | 6 |

Sharing a dashboard with a team that cannot read its indexes gives that team empty
panels. To let them see the data, change their role; see
[roles and permissions](../admin/roles-and-permissions.md).

## Saved queries

A saved query has the same `visibility`, `shared_with_roles` and `editors`, and the
same way to take it over: `POST /v1/saved-queries/{id}/take-ownership`, recorded as
`saved_query.take_ownership`. Three things differ:

| | Dashboard | Saved query |
|---|---|---|
| Default `visibility` | `workspace` | `private` |
| Someone with `settings:write` | Sees every one, and takes ownership to change it | Sees what is shared with them like anyone else. Changes or deletes a `workspace` query without taking it over |
| A private one | Seen by its owner and by someone with `settings:write` | Seen by its owner only |

The requests and the older `sharing` and `shared` keys are described in
[saved queries](../query/saved-and-jobs.md).

## The sharing keys

| Key | In a request | Meaning |
|---|---|---|
| `visibility` | Yes | `private`, `workspace` or `roles` |
| `shared_with_roles` | Yes | Up to 50 role names. Used when `visibility` is `roles` |
| `editors` | Yes | Up to 50 role names whose holders may change the content |
| `owner` | No | The user name of the owner |
| `owner_id` | No | The id of the owner |
| `is_owner` | No | Whether you own it |
| `can_edit` | No | Whether you can change it now |

Only the owner can change the three keys that a request may hold. A `PATCH` or `PUT`
that leaves them out keeps the sharing as it is.

## Limits

- You share with roles and with the whole workspace. You cannot share with one named
  person; give that person a role.
- Ownership is taken, not handed over. There is no request that gives your dashboard to
  someone else.
- A dashboard has one owner. When the owner's account is deleted, the dashboard keeps
  the name in `owner`, and someone with `settings:write` takes it over.
- There is no public link, and nobody without an account can see a dashboard. To send
  one on a schedule, add it to a [scheduled report](../reports/index.md). A report runs
  with its own owner's access to data.
- Naming a role in `shared_with_roles` or `editors` does not give its holders
  `dashboards:read` or `dashboards:write`. Without the permission they see and change
  nothing.
- Deleting a role does not take its name out of `shared_with_roles` and `editors`.
  Nobody holds it, so it gives nothing, and you can still change the dashboard. Take the
  name out by setting the list again: a role created later with the same name would get
  what the lists give.
