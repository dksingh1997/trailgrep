---
title: Building a dashboard
description: Build a dashboard with panels, a time range and variables, preview it before you save it, and keep it fast.
order: 10
---

# Building a dashboard

Build your own dashboard when the built-in ones do not answer your question: a view of
one application, one team's sources, one kind of incident. A dashboard is a JSON
document with a name, a time range, optional variables and a list of panels.

## The shortest example

```bash
curl -X POST http://127.0.0.1:8280/v1/dashboards \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d @okta-failures.json
```

The file:

```json
{
  "name": "Okta sign-in failures",
  "description": "Failed sign-ins by address and user.",
  "tags": ["okta"],
  "range": {"start": "-24h", "end": "now"},
  "refresh_seconds": 300,
  "variables": [
    {"name": "address", "label": "Address", "type": "text", "all": true}
  ],
  "panels": [
    {"title": "Failures", "chart": "stat", "w": 4, "h": 3,
     "query": "_type=okta:system outcome.result=FAILURE client.ipAddress=$address | stats count() as failures"},
    {"title": "Failures per hour", "chart": "line", "w": 8, "h": 3,
     "query": "_type=okta:system outcome.result=FAILURE client.ipAddress=$address | timechart span=1h count()"},
    {"title": "Accounts", "chart": "bar", "w": 6, "h": 4,
     "query": "_type=okta:system outcome.result=FAILURE client.ipAddress=$address | stats count() as failures by actor.alternateId | sort -failures | head 10"},
    {"title": "Events", "chart": "table", "w": 6, "h": 4,
     "query": "_type=okta:system client.ipAddress=$address | table _time, eventType, actor.alternateId, outcome.result | head 50"}
  ]
}
```

The server code answered 201. It gave the panels the ids `pnl_01` to `pnl_04` and
placed them on the grid: the first two side by side in the top row, the other two below.
Run with `{"variables": {"address": "203.0.113.80"}}`, the first panel returned the
value 4 and the query it had run:

```json
{
  "id": "pnl_01",
  "title": "Failures",
  "query": "_type=okta:system outcome.result=FAILURE client.ipAddress=$address | stats count() as failures",
  "resolved_query": "_type=okta:system outcome.result=FAILURE client.ipAddress=\"203.0.113.80\" | stats count() as failures",
  "status": "ok",
  "data": {"kind": "stat", "value": 4, "label": "failures", "unit": null, "sparkline": null}
}
```

## The document

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Shown in the list |
| `description` | none | One or two sentences |
| `tags` | none | Up to 30 labels, for filtering the list |
| `range` | the last 24 hours | `{"start": ..., "end": ...}`. Times, or relative values such as `-7d` and `now` |
| `refresh_seconds` | none | How often the web app runs the dashboard again: 10 to 86,400. Leave it out for no refresh |
| `variables` | none | Up to 20; see below |
| `panels` | none | Up to 60; see below |

An unknown key is refused, so a typing mistake does not pass silently.

## Panels

| Key | Default | Meaning |
|---|---|---|
| `title` | | Shown above the chart |
| `description` | none | A sentence about what the panel shows |
| `chart` | | `stat`, `table`, `bar`, `line`, `area`, `pie`, `heatmap` or `map-table`. See [Panels and chart types](panels.md) |
| `query` | | A query in the [query language](../query/index.md), up to 20,000 characters |
| `x`, `y` | placed for you | The panel's column (0 to 11) and row on the grid |
| `w`, `h` | 6 and 4 | Width in columns (1 to 12) and height in rows (up to 40) |
| `range` | the dashboard's | A time range for this panel only |
| `options` | none | Settings for the chart type, up to 8,192 bytes of JSON |
| `id` | assigned | Kept when you send it back, so that links to a panel stay valid |

The grid is 12 columns wide. A panel without `x` and `y` is placed after the ones
before it: to the right when it fits in the row, otherwise in a new row. Give panels a
width that divides 12 (3, 4, 6, 12) and you rarely need to set positions by hand.

Write the panel's query in the search page first. When the table of results looks
right, choose the chart: the chart draws the result of the query and does not change
it.

In the app, **Add to dashboard** in the **Actions** menu of the search page adds the
panel for you. The panel gets the query that gave the result on screen, with the chart
that fits that result, and the dialog shows the query. A text that you typed into the
editor and did not run is not what is added, and the dialog says so: run it first.
**Add to dashboard** and the two exports of that menu can be chosen only while a result
is on screen.

## Variables

A variable is a value the reader chooses at the top of the dashboard. Panels use it as
`$name` wherever a value goes.

| `type` | The reader | Extra keys |
|---|---|---|
| `text` | Types a value | |
| `list` | Picks from fixed values | `values`: up to 500 |
| `query` | Picks from the result of a query | `query`: its first column gives the options, at most 500 |

The run answer says when the choices of a `query` variable are a part of the values.
`truncated: true` with `total_options` means the query returned more than 500 values
and the first 500 are listed. `partial: true` with `notes` means the query was stopped
by a limit, so values may be missing. The dashboard page prints both next to the list.
Choosing "All" does not depend on the list: it takes the term out of the query.

A `query` variable whose query failed has `error` with the reason and no options. The
dashboard page then shows a box to type a value in, with the reason beside it. It says
so as well when the query ran and returned no values.

| Key | Meaning |
|---|---|
| `name` | The name used in queries. Letters, digits and underscores |
| `label` | The name shown to the reader |
| `multi` | `true` to allow several values |
| `all` | `true` to allow "all values" |
| `default` | The value before the reader chooses: text, a list, or `{"all": true}` |

A `query` variable that lists AWS accounts:

```json
{
  "name": "account",
  "label": "Account",
  "type": "query",
  "multi": true,
  "all": true,
  "query": "_type=aws:cloudtrail | stats count() by ecs.cloud.account.id",
  "default": {"all": true}
}
```

### How a value gets into a query

| The reader chose | `client.ipAddress=$address` becomes |
|---|---|
| One value | `client.ipAddress="203.0.113.80"` |
| Several values | `(client.ipAddress="198.51.100.7" or client.ipAddress="203.0.113.80")` |
| All, or nothing for a variable with `all` | The term is removed and stops filtering |

Several values and "all" work only where `$name` is the whole value of a filter term.
Anywhere else they are refused with a message that names the panel. In `where` and
`eval`, a variable is text; write `tonumber($n)` to calculate with it.

The value is never pasted into the query text. Trailgrep parses the query first, puts the
value into the parsed query as a literal, and writes the query back out. A value that
looks like query syntax is searched for as those characters. With the address set to
`x" or 1=1 | delete`, the first panel of the example ran this and returned 0:

```text
_type=okta:system outcome.result=FAILURE client.ipAddress="x\" or 1=1 | delete" | stats count() as failures
```

Field names, stage names and regular expressions are never taken from a variable.

## Preview before saving

`POST /v1/dashboards/preview` runs a dashboard that is not stored. Send it under
`dashboard`, with the same optional `variables` and `range` as a run:

```json
{
  "dashboard": {"name": "Draft", "panels": [{"title": "Failures", "chart": "stat", "query": "_type=okta:system outcome.result=FAILURE | stats count()"}]},
  "range": {"start": "-1h", "end": "now"}
}
```

A preview needs `dashboards:read` and `query:run`. It stores nothing.

Mistakes in the document are reported with the path to the field:

```json
{
  "error": {
    "code": "invalid_resource",
    "message": "panels.0.chart must be one of: stat, table, bar, line, area, pie, heatmap, map-table",
    "field": "panels.0.chart"
  }
}
```

## Keep a dashboard fast

A dashboard with eight panels runs eight queries each time it refreshes, for each
person who has it open and whose data scope differs.

- Start every panel's filter with `_type=` or an index, and put the most selective
  field filters first.
- Let `stats`, `timechart` and `top` do the counting. A panel that ends in `table` over
  raw events reads events; limit it with `head`.
- Prefer one `timechart ... by field` to several panels with one line each.
- Choose the default range to match the question. An overview of today does not need 30
  days.
- Set `refresh_seconds` no lower than the data changes. Results are cached for 30
  seconds, so a lower value only repeats work.
- Look at `meta` of each panel in the run answer. `"exact": false` or `"partial": true`
  shows a query that the engine could not answer alone. See
  [Why queries are fast](../overview/fast-queries.md).

At most four panel queries of one run are executed at the same time.

## Limits

| Limit | Value |
|---|---|
| Panels in a dashboard | 60 |
| Variables | 20 |
| Values of a `list` variable | 500 |
| Options a `query` variable lists | 500, or `TRAILGREP_DASHBOARD_VARIABLE_OPTIONS` (10 to 10,000) |
| Events a panel reads | 2,000, or `TRAILGREP_DASHBOARD_PANEL_EVENTS` (100 to 100,000) |
| Rows of a result a chart draws | 5,000, or `TRAILGREP_DASHBOARD_CHART_ROWS` (100 to 100,000) |
| Query length | 20,000 characters |
| Refresh interval | 10 seconds to 24 hours |

The three variables are environment variables of the server, read when it starts. A
value outside the range is held to it, and a value that is no whole number is ignored.

- A panel is one query. A chart cannot combine the results of two queries; use `join`
  or `union` in the query.
- There are no text panels and no images. Use the `description` of the dashboard and of
  each panel for explanation.
- A variable cannot depend on another variable's value.
- There is no drill-down configuration. In the web app, a value in a table can be
  opened in the search page.
