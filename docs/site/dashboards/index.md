---
title: Dashboards
description: Install one of the dashboards that ship with Trailgrep, run it for a time range and a variable, and know where to go to build your own.
order: 1
---

# Dashboards

A dashboard is a grid of panels. Each panel is a query drawn as a chart. Use dashboards
for the questions you ask every day (how much arrived, who failed to sign in, what the
rules found), so that nobody has to type the query again.

Trailgrep ships eleven dashboards. Install one, look at it, change it. To build one from
nothing, see [Building a dashboard](building.md). The chart types are described in
[Panels and chart types](panels.md). To choose who can see a dashboard and who can
change it, see [Sharing dashboards and saved queries](sharing.md).

## The shortest example

Install a built-in dashboard and run it:

```bash
curl -X POST http://127.0.0.1:8280/v1/dashboards/builtin/identity-sign-ins/install \
  -H "Authorization: Bearer $API_KEY"
```

```bash
curl -X POST http://127.0.0.1:8280/v1/dashboards/dash_01ma9n7nqr15vdyenynkj3bamb/run \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"range": {"start": "-24h", "end": "now"}}'
```

Both calls were run in the server code, after four failed sign-ins and one MFA change
had been ingested from Okta. The install answered 201 with the stored dashboard. The run
returned one entry for each of the eight panels. Two of them, shortened:

```json
{
  "id": "pnl_02",
  "title": "Failures",
  "chart": "stat",
  "status": "ok",
  "data": {"kind": "stat", "value": 4, "label": "count", "unit": null, "sparkline": null},
  "meta": {"exact": true, "approximate": false, "partial": false, "matched": 4},
  "cached": false
}
```

```json
{
  "id": "pnl_03",
  "title": "Users with the most failures",
  "chart": "bar",
  "status": "ok",
  "data": {
    "kind": "bar",
    "categories": ["alice@example.com", "bob@example.com", "carol@example.com"],
    "x_label": "ecs.user.name",
    "series": [{"name": "count", "values": [2, 1, 1]}],
    "stacked": false,
    "truncated": false
  }
}
```

The web app draws these. The data is ready for a chart, so a script or another tool can
use the same call.

## Built-in dashboards

| Name | Title | Shows | Variables | Default range |
|---|---|---|---|---|
| `overview` | Overview | Everything that arrived: how much, from where, and what failed | none | 24 hours |
| `ingest-usage` | Ingest and usage | How much data arrives, from which sources, and how much is searched | none | 30 days |
| `detections-alerts` | Detections and alerts | What the rules found: how many, how serious, and which rules | `severity` | 7 days |
| `identity-sign-ins` | Identity sign-ins | Sign-in activity from the identity providers: failures, who and from where | `user` | 24 hours |
| `aws-activity` | AWS activity | API calls recorded by CloudTrail: who called what, and what was refused | `account`, `user` | 24 hours |
| `github-activity` | GitHub activity | The GitHub audit log: who did what in which repository | `user` | 24 hours |
| `kubernetes-audit` | Kubernetes audit | API server audit events: who asked for what, and what was refused | `namespace` | 24 hours |
| `network-flows` | Network flows | Flow logs: who talks to whom, on which ports, and what was rejected | `address` | 24 hours |
| `dns-activity` | DNS activity | DNS queries from Zeek, Route 53 Resolver and Cloudflare: response codes, the names asked for, who asks, and names that stand out | `client` | 24 hours |
| `web-traffic` | Web traffic | HTTP requests from load balancers, CDNs, web servers and Zeek: status, hosts, paths, clients and user agents | `host` | 24 hours |
| `product-audit` | Audit of this product | What people and API keys did in Trailgrep itself | `actor` | 7 days |

Each has 7 to 10 panels. All refresh every 5 minutes except `ingest-usage`, which does
not refresh by itself.

The built-in dashboards read the normalized `ecs.` fields and filter by source type, so
one dashboard covers every provider of its kind. `identity-sign-ins` reads Okta,
Entra ID, Google Workspace, Duo, Auth0 and 1Password events. A panel for a source you
have not connected stays empty.

| Call | Does |
|---|---|
| `GET /v1/dashboards/builtin` | Lists them, with the ids of the copies you installed |
| `GET /v1/dashboards/builtin/{name}` | Returns one in full, without installing it |
| `POST /v1/dashboards/builtin/{name}/install` | Copies it into your dashboards |

An installed dashboard is yours. Change its panels, rename it or delete it. A later
version of Trailgrep does not change your copy.

Installing the same one a second time is refused with 409 `conflict` and the id of the
copy you have. To keep your changes and also have the shipped version, clone your copy
first. To put the shipped version back over your copy, send `{"replace": true}` with the
install.

## Run a dashboard

The body of `POST /v1/dashboards/{id}/run` is optional. All of its keys are too:

| Key | Meaning |
|---|---|
| `range` | `{"start": ..., "end": ...}` with times or relative values such as `-7d` and `now`. Replaces the dashboard's own range |
| `start`, `end` | The same range as two top-level keys, the form `POST /v1/query` takes. `end` is `now` when only `start` is sent; `end` without `start` is refused. Send `range` or these two, not both: both together answer 400 |
| `variables` | A value for each variable: text, a list, or `{"all": true}` |
| `panels` | A list of panel ids, to run only those |
| `refresh` | `true` to skip the cache |

The answer holds the resolved `range`, the `variables` with their options and chosen
values, the `panels`, and `errors`, the number of panels that failed.

- Every panel runs as you. Your [data scope](../admin/data-scope.md) applies, so two
  people can see different numbers on the same dashboard.
- One failing panel does not stop the others. It comes back with `"status": "error"`
  and the reason.
- Results are cached for 30 seconds. Two people share a cached result only when their
  data scopes are the same. `cached` tells you whether a panel came from the cache.
- Each panel carries `meta`, and repeats two of its facts at the top level so that a
  page need not look inside: `partial: true` means a query hit a limit and the chart
  shows a lower bound, and `notes` holds the notes of the query. See
  [Limits](../overview/limits.md).
- A panel never shows a part of its result as the whole. A number is counted over
  everything, and a table, a chart or a list of choices that leaves something out says
  `truncated`. See [Panels and chart types](panels.md).
- An empty panel can carry `needs`: what the server lacks for it to show data. Today
  that is a GeoIP database for a panel that reads location fields. See
  [Panels and chart types](panels.md).

Running a stored dashboard needs `dashboards:read` and not `query:run`: a reader runs
what an author saved.

## Manage dashboards

| Action | Call |
|---|---|
| List | `GET /v1/dashboards`, with `q`, `tag`, `owner`, `sort` (newest change first when not set), `limit` and `offset` |
| Read | `GET /v1/dashboards/{id}` |
| Create | `POST /v1/dashboards` |
| Replace | `PUT /v1/dashboards/{id}` |
| Change some keys | `PATCH /v1/dashboards/{id}` |
| Copy | `POST /v1/dashboards/{id}/clone`, optionally with `{"name": "..."}` |
| Export to a file | `GET /v1/dashboards/{id}/export` |
| Import a file | `POST /v1/dashboards/import` |
| Delete | `DELETE /v1/dashboards/{id}` |

An export is a JSON document with `"format": "trailgrep.dashboard/v1"` and the dashboard.
Keep exports in git next to your rules, and import them into another workspace.

## Permissions

| Permission | Allows |
|---|---|
| `dashboards:read` | List, read, run and export dashboards |
| `dashboards:write` | Create, change, clone, import, install and delete |
| `query:run` | Needed with `dashboards:read` to preview a dashboard that is not saved, because a preview runs whatever queries you send |

See the [dashboards API reference](../api/reference/dashboards.md).

## Limits

- A new dashboard is visible to everyone with `dashboards:read`. Its owner can limit it
  to some roles or keep it private; see [Sharing](sharing.md). Sharing decides who sees
  the definition. The data each panel shows is still decided by the role of the person
  looking at it.
- A dashboard cannot be shared by a public link. To send one on a schedule, add it to
  a [scheduled report](../reports/index.md): every panel becomes a block of the report
  file.
- A dashboard does not alert. For that, write a
  [detection rule](../detections/writing-rules.md).
- The built-in dashboards were run against generated events in tests, not against a
  production volume of data.
