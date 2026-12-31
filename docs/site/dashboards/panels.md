---
title: Panels and chart types
description: Choose the chart type for a panel, write a query whose result fits it, and read the data a panel returns.
order: 20
---

# Panels and chart types

A panel is one query and one chart type. The server runs the query and turns the result
into the data that chart draws, so the web app and your own scripts receive the same
ready-made shape. This page lists the eight chart types, the result each one needs and
the options each one takes.

## The shortest example

A panel that draws failed and successful Okta sign-ins per hour:

```json
{
  "title": "Sign-ins per hour",
  "chart": "line",
  "query": "_type=okta:system | timechart span=1h count() by outcome.result"
}
```

Run in the server code over a six-hour range that held five events, it returned:

```json
{
  "kind": "line",
  "x": ["2026-12-20T06:00:00Z", "2026-12-20T07:00:00Z", "2026-12-20T08:00:00Z",
        "2026-12-20T09:00:00Z", "2026-12-20T10:00:00Z", "2026-12-20T11:00:00Z",
        "2026-12-20T12:00:00Z"],
  "series": [
    {"name": "FAILURE", "values": [0, 0, 0, 0, 0, 4, 0]},
    {"name": "SUCCESS", "values": [0, 0, 0, 0, 0, 1, 0]}
  ],
  "span_seconds": 3600,
  "stacked": false,
  "additive": true,
  "truncated": false
}
```

Every hour of the range is present, also the hours without events. `values` lines up
with `x`.

## Choose a chart

| Chart | Use it for | The query ends in |
|---|---|---|
| `stat` | One number | `stats` with one aggregate and no `by`, or `timechart` for a number with a small trend line |
| `table` | Rows to read | Anything |
| `bar` | Comparing named things | `stats ... by field` or `top`; over time, `timechart` |
| `line` | A value over time | `timechart` |
| `area` | A total over time, split into parts | `timechart ... by field` |
| `pie` | Shares of a whole, for a few values | `stats count() by field` |
| `heatmap` | Two dimensions at once | `stats ... by a, b`, or `timechart ... by field` |
| `map-table` | Counts per country | `stats count() by` a country code field |

`timechart` and `top` are also accepted as chart names. They are stored as written and
drawn as `line` and `bar`.

A panel whose result does not fit its chart is not an error. The result comes back as a
table with a `note` that says what the chart needs. The console prints the note under
the table. A bar chart over a query without `stats` returned:

```json
{
  "kind": "table",
  "total_rows": 4,
  "truncated": false,
  "note": "This query returns events, not a table; add a stage such as `| stats count() by field` to draw a chart."
}
```

## Chart types

### stat

One number. With a query that returns events and no table, the number is the count of
the events the query returns: every matching event, or what is left of them after a
stage such as `where`, `dedup` or `head`. A panel reads at most 2,000 events, so the
number is never taken from the events it read. The engine's own count is used when the
engine can count the matches of the filter. When it cannot, or when the query has
stages, and more events exist than the panel read, the server runs the query once more
with `| count` at its end and shows that number.

Only the scan limit can stop that count. The panel then says `partial: true` with the
note of the query, and the number carries `"at_least": true`: more events match than it
counts. The console prints it with a plus sign and the words "At least".

```query
_type=okta:system outcome.result=FAILURE | stats count() as failures
```

```json
{"kind": "stat", "value": 4, "label": "failures", "unit": null, "sparkline": null}
```

End the query in `timechart` to get a trend line as well. The value is then the sum of
every bucket for counts and sums, and the last bucket for other aggregates:

```json
{"kind": "stat", "value": 5, "label": "count", "unit": "events",
 "sparkline": [{"t": "2026-12-20T10:00:00Z", "v": 5}]}
```

The trend line holds at most 5,000 points. Over a longer result it keeps the last
5,000, and `sparkline_cut` says so, for example `{"kept": 5000, "of": 6000}`. The value
is still made from all 6,000 buckets.

A query that ends in `stats ... by field` returns a row for each group. The number is
then the first row's, and `total_rows` says how many rows there are. Sort the query so
that the row you mean comes first, or leave `by` out.

A `timechart ... by field` has several series. The number is then the value over all of
them: counts and sums are added, and a maximum or a minimum is taken over the series.
The trend line has one point for each bucket. An average, a distinct count or a
percentile cannot be made into one value across series. The number is then one series,
the one of the last row. `label` names it, `shown_series` says which of how many, for
example `{"name": "web-1", "of": 3}`, and `note` says the same in a sentence. Filter the
query to choose the series, or leave `by` out.

| Option | Meaning |
|---|---|
| `value` | The column to show, when the result has several numbers |
| `unit` | Text shown after the number |

### table

Rows and columns as the query returned them. Each column has a type, `time`, `number`
or `text`, so the web app can align and format it.

```query
_type=okta:system | stats count() as events, dc(actor.alternateId) as users by outcome.result
```

```json
{
  "kind": "table",
  "columns": [
    {"name": "outcome.result", "type": "text"},
    {"name": "events", "type": "number"},
    {"name": "users", "type": "number"}
  ],
  "rows": [["FAILURE", 4, 3], ["SUCCESS", 1, 1]],
  "total_rows": 2,
  "truncated": false
}
```

`total_rows` is how many rows there are, and `truncated` is `true` when `rows` holds
fewer. A table of events holds at most the 2,000 events a panel reads, whatever `rows`
asks for. When more events match, `truncated` is `true` and `total_rows` is the number
of matching events as the engine counted them. When the engine cannot count the matches
of the filter, or the query has stages, nobody knows the total: `total_rows` is then the
number of events read and `"at_least": true` says that more exist. The console writes
"Showing the first 2,000 of 3,000 rows." in the first case and "Showing the first 2,000
rows. More match; how many is not known." in the second.

| Option | Meaning |
|---|---|
| `rows` | How many rows to return: 100 when not set, at most 5,000 |
| `columns` | For a query that returns events: the fields to show. Without it, a table of events shows the time, the source type and a few normalized fields |

### bar

One bar for each named thing. With two `by` fields, the first gives the bars and the
second splits each bar into series. Over a `timechart` the bars follow time and the
data has `x` and `"time": true` in place of `categories`.

Every row of the result is drawn. `x` and `series` choose which field gives the bars
and which splits them; a `by` field that neither names is joined to the name of the
series, as in `failed / alice`. Two rows can still fall on one bar, for example when a
later stage removed a `by` field. Counts and sums are then added, and of maxima and
minima the largest and the smallest is kept. Any other aggregate has no value for two
rows together: the result is shown as a table and `note` says why. The same holds for
`line`, `area` and `heatmap`.

`additive` says whether the values of the series add up to something. It is `true` for
counts and sums. It stays `true` when a later stage renames one, multiplies or divides
it by a number, as in `eval gb = round(bytes / 1073741824, 1)`, or adds two of them, as
in `eval all = sent + received`. It is `false` for every other value: the averages of
two hosts do not add up to the average of both, and a sum divided by a count is an
average. A column that `eval` writes over in some other way, or that the `output` of a
`lookup` writes over, is no longer the count or the sum it was.

`stacked` is `true` only when `additive` is, because the height of a stack is a sum. A
panel that sets `stacked` for several series that cannot be stacked gets a `note` that
says why. A total of the series, and some of them added into one, are sums too: they
mean something only when `additive` is `true`. The same holds for `line` and `area`.

```query
_type=okta:system outcome.result=FAILURE | stats count() as failures by actor.alternateId | sort -failures | head 10
```

```json
{
  "kind": "bar",
  "categories": ["alice@example.com", "bob@example.com", "carol@example.com"],
  "x_label": "actor.alternateId",
  "series": [{"name": "failures", "values": [2, 1, 1]}],
  "stacked": false,
  "additive": true,
  "truncated": false
}
```

| Option | Meaning |
|---|---|
| `x` | The column that names the bars |
| `series` | The column that splits each bar |
| `y` | The numeric column or columns to draw |
| `limit` | How many bars: 20 when not set, at most 200 |
| `series_limit` | How many series: 10 when not set, at most 50 |
| `stacked` | `true` to stack the series. On by default when a second column splits the bars. Only counts and sums are stacked |

Bars come in the order of the query's result. Sort in the query.

### line and area

A value over time. An `area` chart is the same data, filled, and stacked by default
when its values are counts or sums. `span_seconds` is the width of a bucket.

A `by` field gives one series for each value. The 10 largest are kept. The rest are
added up into a series named `Other` when the aggregate is a count or a sum; for other
aggregates they are left out and `truncated` is `true`.

A bucket without events holds 0 for `count`, `sum` and `dc`, and null for other
aggregates, because an average of nothing is not 0. A column that a later stage
computes holds 0 there only when it adds up as counts and sums do (`additive`, under
`bar`). For any other expression nothing made a value for that bucket, and it is null.

A row whose `_time` cannot be read as a time has no place on the axis. This happens
when a later stage writes something else into `_time`, such as
`eval _time=strftime(_time, "%d %b")`. Such rows are counted in `untimed_rows`,
`truncated` is `true` and `note` says how many were not drawn. When no row has a time
that can be read, the result is shown as a table. Times that do not lie on the buckets
of the span are all drawn: the axis is then made of the times the result has.

| Option | Meaning |
|---|---|
| `y` | The numeric column or columns to draw |
| `series` | The column that splits the lines |
| `limit` | How many series: 10 when not set, at most 50 |
| `stacked` | `true` to stack. On by default for `area`. Only counts and sums are stacked |

### pie

Shares of a whole. Slices are sorted from largest to smallest, and a value of zero is
a slice like any other.

A pie shows parts that add up to a whole, so its value must be a count or a sum. The
averages, maxima or distinct counts of the groups add up to nothing, and a share of
their total would be a number about nothing. Such a result is shown as a table, and
`note` says why. So is a result with a value below zero, which is no part of a whole.
Use a `bar` chart to compare values like these.

`total` and the slices are made from every row of the result. A row without a number
has no slice: `truncated` is then `true` and `note` says how many rows are not shown.

```query
_type=okta:system | stats count() by _type
```

```json
{"kind": "pie", "slices": [{"name": "okta:system", "value": 5}], "label": "count",
 "total": 5, "truncated": false}
```

| Option | Meaning |
|---|---|
| `limit` | How many slices: 10 when not set, at most 50. With more values, the smallest are added up into one slice, `Other` |

Use a pie chart for up to about six values. Beyond that a bar chart is easier to read.

### heatmap

A grid of colored cells: two grouping fields, or time and one grouping field. Each cell
is `[x index, y index, value]`. Cells without a value are absent, and `fill` says what
an absent cell holds: 0 for `count`, `sum` and `dc`, where no events means none, and
null for other aggregates, where it means that there is no value.

```query
_type=okta:system | stats count() by actor.alternateId, outcome.result
```

```json
{
  "kind": "heatmap",
  "x": ["alice@example.com", "bob@example.com", "carol@example.com"],
  "y": ["FAILURE", "SUCCESS"],
  "cells": [[0, 0, 2], [0, 1, 1], [1, 0, 1], [2, 0, 1]],
  "fill": 0,
  "label": "count",
  "min": 1,
  "max": 2,
  "time": false,
  "span_seconds": null,
  "truncated": false
}
```

| Option | Meaning |
|---|---|
| `limit` | How many columns when both axes are fields: 50 when not set, at most 200 |
| `series_limit` | How many rows: 25 when not set, at most 100. The rows with the largest totals are kept |

`truncated` is `true` when the result has more columns or more rows than the grid
keeps. The cells of those columns and rows are not in `cells`. With a third `by` field,
the second and the third are joined into the name of a row, so every row of the result
has a cell of its own.

### map-table

Counts per country, as a ranked table with each country's share of the total. `code` is
the ISO country code the events carry, in upper case. The web app adds the country
names.

```query
_type=okta:system | stats count() by ecs.source.geo.country_iso_code
```

The example events had no country, so the run returned no rows:

```json
{"kind": "map-table", "rows": [], "label": "count",
 "code_column": "ecs.source.geo.country_iso_code", "total": 0, "max": null,
 "truncated": false}
```

With data, each row is `{"code": "DE", "value": 12, "share": 0.4}`. This row is an
illustration and not the output of a run.

Events whose country field is empty or null count too. They are one row,
`{"code": null, "name": "Unknown", ...}`, ranked with the others, and `total` and every
`share` are made with it. Rows of one country, such as `de` and `DE`, are one row.

A share is a part of a total, so the value must be a count or a sum, as for a `pie`.
Any other value, and a result with a value below zero, is shown as a table with a
`note`. `total` and every `share` are made from every row of the result. A row without
a number is not listed: `truncated` is then `true` and `note` says how many.

| Option | Meaning |
|---|---|
| `country` | The column that holds the country code. Without it, the first grouping column with `country` in its name |
| `limit` | How many countries: 50 when not set, at most 300 |

Country fields are present when the address enrichment is on. See
[GeoIP and ASN](../transform/geoip.md).

## What every panel returns

A run returns one entry for each panel:

| Key | Meaning |
|---|---|
| `id`, `title`, `chart` | As stored |
| `render` | The chart type the data is shaped for |
| `query` | The query as written |
| `resolved_query` | The query that ran, with the variables filled in |
| `status` | `ok` or `error` |
| `error` | The reason, when the panel failed |
| `data` | The shape described above |
| `meta` | How the query ran: `exact`, `approximate`, `partial`, `more`, `matched`, `scanned` and `notes`, as the query reported them. `more` is `true` when more events match than the panel read. `matched` is the number of matching events only for a query without stages whose `exact` is `true`. Otherwise it is the events read so far, or what the filter matched before a later stage took events away, or `null` when a `head` stopped the read before the events were counted (`meta.at_least` is then present and holds how many had matched). A page shows `data`, which is made with that in mind, and not `matched`. For a `stat` over events that was counted by a second query, `meta` is that of the count |
| `partial` | `true` when the query was stopped by a limit, so the chart shows a lower bound. The same value as `meta.partial` |
| `notes` | The notes of the query, as a list of sentences. Empty when there are none |
| `needs` | For a panel with no rows: what the server lacks for the panel to show data, as `code`, `message`, `action` and `setup`. Today the only code is `geoip_database`, for a panel that reads `ecs.*.geo.*` fields on a server without a GeoIP database. `null` otherwise |
| `range` | The start and end the panel used, and whether it inherited them from the dashboard |
| `cached` | `true` when the result came from the 30-second cache |
| `ms` | How long the panel took |

## The grid

The grid has 12 columns.

| Key | Range | Default |
|---|---|---|
| `x` | 0 to 11 | Placed after the panel before it |
| `y` | 0 and up | Placed after the panel before it |
| `w` | 1 to 12 | 6 |
| `h` | 1 to 40 | 4 |

`x + w` may be at most 12. A common layout is a row of three or four `stat` panels
(width 3 or 4, height 3), then charts at width 6, then a table at width 12.

## Limits

- A panel reads at most 2,000 events. A table of events that is cut there says
  `truncated`, and a `stat` over events is counted by the query, not from the events
  read. Aggregate in the query; a chart of more than a few dozen series or bars is
  unreadable anyway.
- A chart draws at most 5,000 rows of a table the query returns (`stats ... by`). With
  more, `truncated` is `true`. A number and `total_rows` are made from every row, and
  so are the slices and the total of a `pie` and the rows of a `map-table`.
- Both numbers are settings of the server. The section "Limits" of
  [Building a dashboard](building.md) has their variables and ranges.
- The console draws every row, slice and line that the data of a panel holds, and every
  bar of a chart with one series.
- A time chart has at most 2,000 buckets. With more, only the buckets that hold events
  are returned.
- There is no scatter plot, gauge or geographic map. `map-table` is a table.
- The server reads only the options listed on this page. Options are not validated by
  name: any other option is stored and returned unchanged, and the server does nothing
  with it.
- `options` of one panel may hold at most 8,192 bytes of JSON.
