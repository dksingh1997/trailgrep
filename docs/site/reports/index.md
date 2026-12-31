---
title: Scheduled reports
description: Turn queries and dashboards into a file that is built on a schedule, kept for download, and delivered by email, object storage or any alert destination.
order: 1
---

# Scheduled reports

A report runs a set of queries on a schedule and turns the results into one file. Use it
for the reviews you owe someone at a fixed time: the weekly sign-in review, the monthly
access review, the evidence an auditor asks for every quarter. The file is kept on the
server for download. It can also go out by email or into object storage, and a summary
of each run can go to a chat channel or any other sink.

## The shortest example

A report has a name, a schedule and at least one section. This one runs every Monday at
08:00 Berlin time and covers the seven days before that moment:

```json
{
  "name": "Weekly sign-in review",
  "schedule": "weekly monday 08:00",
  "timezone": "Europe/Berlin",
  "range": {"start": "-7d", "end": "now"},
  "sections": [
    {
      "title": "Sign-in events by action",
      "kind": "bar",
      "query": "_type=okta:system | stats count() as events by ecs.event.action | sort -events"
    },
    {
      "title": "Most active users",
      "kind": "table",
      "query": "_type=okta:system | stats count() as events by ecs.user.name | sort -events | head 10"
    }
  ],
  "format": "html"
}
```

Send it to `POST /v1/reports`. The answer repeats the report and adds what the server
worked out:

```json
{
  "id": "rep_01mak7n9js70stks58tr0aeay1",
  "schedule_text": "Every Monday at 08:00 Europe/Berlin",
  "next_run_at": "2026-12-28T07:00:00Z",
  "owner": "ana",
  "delivery": null,
  "enabled": true
}
```

To see the result without waiting for Monday, run it now with
`POST /v1/reports/{id}/run`. The call waits for the report and answers with the run:

```json
{
  "id": "rrun_01mac7j3g0kc5v1hnq497bj0qp",
  "trigger": "manual",
  "status": "succeeded",
  "ran_as": "ana",
  "period": {"start": "2026-12-14T12:00:00Z", "end": "2026-12-21T12:00:00Z"},
  "files": [
    {
      "name": "weekly-sign-in-review-20261221-1200.html",
      "content_type": "text/html; charset=utf-8",
      "bytes": 5740
    }
  ],
  "delivery": null
}
```

> **Note** These examples were run through the route handlers with the in-memory test engine and a transport that sends nothing. No HTTP server was started, no mail was sent and no object store was written to. The HTML output was read as text; it was not opened in a browser for this page.

## Schedules

A schedule is one of three forms. The time is a 24-hour wall-clock time in the report's
`timezone`, which is `UTC`, a fixed offset such as `+02:00`, or an IANA name such as
`Europe/Berlin`.

| Schedule | Runs |
|---|---|
| `daily 08:00` | Every day at 08:00 |
| `weekly monday 08:00` | Every Monday at 08:00. Days are `monday` to `sunday`, or `mon` to `sun` |
| `monthly 1 06:00` | On the first of every month at 06:00. The day is `1` to `31`, or `last` |

The awkward dates are handled like this:

- `monthly 31` in a shorter month runs on that month's last day, so a monthly report
  never skips a month. The same holds for `29` and `30` in February.
- On the day the clocks go forward, a time that does not exist runs once, as soon as the
  clocks have moved: 02:30 becomes 03:30 that day.
- On the day the clocks go back, a time that happens twice runs once, at the first of
  the two.
- After the server was down, a report runs once, for the latest scheduled time it
  missed. It does not run once for every time it missed.

The server checks once a minute, so a report starts within a minute of its time.

## The period a run covers

`range` has a `start` and an `end`, each a relative time (`-7d`, `-24h`, `now`) or an
RFC 3339 time. Relative times are measured from the scheduled time, not from the moment
the run starts. A run that starts three minutes late, or a day late after an outage,
still covers the period it was meant to cover.

When you leave `range` out, the report covers one schedule interval: the last 24 hours
for a daily report, 7 days for a weekly one, 30 days for a monthly one.

### Another period, once

"Run now" covers the report's own period unless you name another one for that run. Send
`range` in the body of `POST /v1/reports/{id}/run`, in the same forms:

```json
{"range": {"start": "2026-11-01T00:00:00Z", "end": "2026-12-01T00:00:00Z"}}
```

The report itself is not changed, and its scheduled runs keep their period. The run
records the `range` it was given, and `period` holds the times it covered. A `range`
whose start is not before its end is refused.

## Sections

Each section is exactly one of these:

| Section | Keys | What it becomes |
|---|---|---|
| A query | `query`, `kind`, `limit`, `options` | One table or chart |
| A dashboard | `dashboard_id` | One block for every panel of the stored dashboard |
| A compliance pack | `pack` | The evidence report of that pack. See [Compliance evidence](../compliance/index.md) |

`kind` is `table` (the default), `stat`, `bar`, `line`, `area`, `pie`, `heatmap` or
`map-table`. A `pie` section is drawn as horizontal bars with shares, because a pie is
hard to read on paper. `limit` is the largest number of rows a section keeps, from 1 to
5000, and 100 when you leave it out.

When a query returns more rows than the section's `limit`, the section keeps the first
`limit` rows in the order the query gave them, in every format. That holds for a table
of groups too, such as `stats count() by user`: sort it in the query (`| sort -count`)
to choose the rows that are kept.

The limit is applied once, to the result of the query, before anything is drawn. The
chart, the single number, the table on the page and the table behind them are all made
from the rows that were kept. No kind of chart and no option in `options` shows a row
past the limit: `rows` (how many rows of a table the page shows) can show fewer rows
than the limit and never more, and `limit` and `series_limit` (how many groups and
series a chart draws) choose among the kept rows. A chart over time that was cut draws
the buckets it kept, and does not draw the others as empty.

Each format says when rows were left out, with the numbers:

| Where | What it says |
|---|---|
| The HTML page | `Showing 10 of 250 rows.` under a table; `Drawn from the first 10 of 250 rows the query returned.` under a chart; `This number is taken from the first 10 of 250 rows the query returned.` under a single number |
| The JSON document | `cut` on the part: `kept`, `of`, `at_least`, `limit`. `total_rows` and `truncated` on the part's `table` |
| The CSV archive | A second file next to the part's, named `...-rows-left-out.csv`, with one row: `rows_kept`, `rows_returned`, `rows_left_out`. The file of the rows itself stays a plain table |
| The email | `Not every row is in this report.` and one line for each such part: `By user: 10 of 250 rows` |
| The summary | The line of the section reads `10 of 250 rows` |
| The run | `cut` lists each such part, and `complete` is `false` |

For a section that lists events, the second number is how many events match. When the
engine cannot count them, the numbers read `10 of at least 11 rows`: `at_least` is
`true`, and the columns of the CSV file are `rows_returned_at_least` and
`rows_left_out_at_least`.

When the query has a stage after its filter (`where`, `dedup`, `sort`, `eval`, `head`),
the second number is how many events the query returns after its stages, not how many
the filter matched before them. The section asks the query for that count
(`... | count`). With 300 events, `* | where n >= 290` and `limit: 5` read
`5 of 10 rows`. A single number over such events is that count too: `* | where n >= 10`
shown as a number prints 290, whatever the limit of rows. When the count cannot be had,
a list reads `5 of at least 6 rows`, and a single number is a lower bound, which fails
the run: see "Results that are not complete" below.

A drawing can leave groups out too, and the page says which it keeps, because that
differs by chart: `Not all of the result is drawn.` followed by the rule of the chart.
A chart over time keeps the series with the largest totals, a pie the largest slices
and a map table the countries with the largest values. A chart over names keeps the
first groups the query returned, and a heatmap the first columns the query returned
and the rows with the largest totals, so sort the query to choose them. The table
under the chart holds every row the section kept.

A single number made from a result with several rows is the number of the first row.
The page says `This number is from the first of the 8 rows the query returned.`, the
summary line reads `1 (the first of 8 rows)`, and `total_rows` on the part's data holds
the count. Where the section also kept its limit of the rows, the line reads
`1 (the first row, 3 of 8 rows kept)`. In a dashboard section such a panel is a part that keeps one row of
several, so it is listed in `cut` like a table that shows some of its rows.

A run that kept its limit of rows is not a failure. It is delivered, and it says so
everywhere. A result that does not cover every matching event is a failure: see
"Results that are not complete" under "Runs".

A query is checked when you save the report. A query that does not parse is refused
with the position of the mistake.

A section holds its own query text. It cannot name a saved query: a key such as
`saved_query_id` is refused as an unknown key. Copy the query text into the section.

### Dashboards in a report

A dashboard has an owner and is shared with the workspace, with some roles, or with
nobody. See "Who can see a dashboard" in
[Sharing dashboards and saved queries](../dashboards/sharing.md). A report follows that
sharing at three moments:

| When | Who is checked | What happens when they may not see the dashboard |
|---|---|---|
| You save the report | You, because you are or become its owner | The save is refused with 400 `invalid_resource` on `sections.N.dashboard_id` |
| A run is made | The account the run is made as: the owner for a scheduled run, the caller for "Run now" and preview | The section is left out of that run with a note. Nothing of the dashboard is rendered, not even its name |
| A run is read | The reader | `readable` is `false` and the download answers 403 `run_not_readable` |

The refusal on save is the same for a dashboard that does not exist and for one that
is not shared with you, so saving a report does not tell you which dashboards exist:

```json
{
  "error": {
    "code": "invalid_resource",
    "message": "sections.0 names a dashboard that does not exist, or that is not shared with you: dash_01makp69ct17tztrea3802v9g6. A report runs with its owner's access, so it can hold only dashboards its owner may see.",
    "field": "sections.0.dashboard_id"
  }
}
```

A dashboard can stop being shared after the report was saved. The next run then leaves
its section out. The run is not `failed`: the other sections are built and delivered,
and the run lists what was left out in `skipped`. This run was made after the owner of
a dashboard made it private again:

```json
{
  "status": "succeeded",
  "errors": 0,
  "skipped": [
    {
      "id": "sec_02",
      "note": "This dashboard is not visible to the report's owner (bob), so it was left out of this run. Ask the dashboard's owner to share it, or take the section out of the report.",
      "title": "Dashboard"
    }
  ],
  "readable": true
}
```

The file prints the same note in place of the section, and a summary sent to a chat
channel says `Dashboard: left out` with the note. The title of a section that was left
out is the title you gave the section, or `Dashboard`.

A dashboard that was deleted is different: its section fails, and so does the run, as
described under "Runs".

## Formats

| Format | What you get |
|---|---|
| `html` | One self-contained file. Styles are inline, charts are inline SVG, there is no script and no address of anything outside the file, so it can be mailed, archived and printed. Each chart is followed by the table it was drawn from |
| `csv` | One CSV file per block, bundled as a zip archive when there is more than one |
| `json` | One JSON document with every block's rows |

Rendering is deterministic: the same report over the same data gives the same bytes. The
file holds no run id and no timings. This is what lets you compare two runs, or store a
checksum next to the file; every run records the SHA-256 of each file.

In CSV, a text cell that a spreadsheet would read as a formula (it starts with `=`, `+`,
`-` or `@`) gets a leading apostrophe.

### What the HTML file holds

- The report's name as the page title and the heading, the description, the period it
  covers and the time it was generated, all in UTC.
- One part per section, in order. A section with no data says so in words: "No rows in
  this period." for a table or a chart, and "No value in this period: the query
  returned no rows." for a single number. A failed section prints the reason in its
  place.
- No address at all: no `http` link, no image, no font, no script. Nothing is fetched
  when the file is opened, so it reads the same offline and years later.
- Every value from your logs as text. A user agent that holds `<script>` shows up as
  those characters and runs nothing. Tests put a hostile value in every position of a
  five-section report and of an evidence report (titles, names, cells, chart labels,
  axis labels, tooltips) and parse the result: no element or attribute appears that
  the renderer does not write itself.
- Light and dark colors. The file follows the reader's system setting through
  `prefers-color-scheme`.
- A print stylesheet: black on white whatever the screen colors were, 15 mm page
  margins, table headers repeated on every page, and no chart or table row split across
  two pages where the printer can avoid it. The table under a chart is folded away on
  screen; it is printed only when you opened it before printing.

### Print a report or save it as a PDF

Trailgrep does not write PDF files. The HTML file is made to be printed instead: open it,
use your browser's Print command (Ctrl+P, or Cmd+P on a Mac) and choose "Save as PDF" as
the destination. The file says so itself in a note under its title, and the note is left
out of the printed page. It is a note and not a button, because a button that opens the
print dialog needs a script, and a report holds no script and is sent with a
`Content-Security-Policy` that would not let one run. On paper, each section after the
first starts on a new page, a long table repeats its header row on every page, and long
values wrap inside their cell so that a wide table is not cut off at the edge of the
paper. No paper size is fixed, so the choice in the print dialog (A4 or Letter) is kept
and the layout fits both. The file also asks for the report's name, its period and
"Page 1 of 9" at the foot of every page. That uses CSS page margin boxes. As far as we
know, current versions of Chrome and Edge print them and Firefox and Safari do not, so
there the name and the period are only at the top of the first page. An evidence report
from a compliance pack prints the same way. None of this was looked at on paper: the
tests read the style sheet and parse the page, and do not open a browser.

## Delivery

Leave `delivery` out to keep the output on the server for download. To send it, name a
[sink](../detections/sinks.md). There are three forms:

```json
{"delivery": {"type": "email", "sink": "security-mail", "subject": "Weekly sign-in review"}}
```

```json
{"delivery": {"type": "objstore", "sink": "audit-archive", "prefix": "reports/weekly"}}
```

```json
{"delivery": {"type": "sink", "sink_id": "secops-chat"}}
```

`sink` and `sink_id` take the id or the name of a stored sink. `email` and `objstore`
insist on a sink of that type. `sink` takes a sink of any type, so a report can go
where your alerts already go.

The sink supplies the destination and the credentials. The report supplies what is sent:

- **Email**: one message with a short plain-text summary and every file attached. When
  the run holds less than the report asks for, the subject ends in `rows left out`,
  `parts left out` or `rows and parts left out`, and the text names each such part.
- **Object storage**: one object per file under
  `<prefix>/<report name>/<generated time>/<file name>`.
- **Any other sink** (Slack, Teams, a webhook, a pager, a ticket system): one message
  with a summary of the run. These sinks cannot carry a file, so the message says where
  the file is.

With `"type": "sink"`, an email sink still gets the files attached and an object
storage sink still gets them stored, under the prefix `reports`. To choose the subject
or the prefix, use the `email` or `objstore` form.

### The summary

The summary has the title "Report: " and the report's name, and this text:

```text
Sign-ins of the last week
Period: 2026-12-14T12:00:00Z to 2026-12-21T12:00:00Z (UTC)
Run as: ana

Events: 30
By action: 2 rows

File: weekly-sign-in-review-20261221-1200.html (5.8 kB)
Download (sign in first): https://trailgrep.example.com/v1/reports/rep_01mak7n9js70stks58tr0aeay1/runs/rrun_01mac7j3g0kc5v1hnq497bj0qp/download
```

When the run holds less than the report asks for, the summary says so in a line of
its own above the sections: `Not every row is in this report: 1 part keeps the rows up
to its limit.` and `Not every part is in this report: 1 part was left out of this
run.` These lines are never among those that are dropped from a long summary.

There is one line per section, with the number a reader looks for first:

| Section | Its line |
|---|---|
| A single number | The number: `Events: 30` |
| A table or a chart | How many rows it has: `By action: 2 rows`, or `Root use: no rows` |
| A dashboard | `AWS overview: 2 panels, 3 rows` |
| A compliance pack | `SOC 2: 9 evidence items, 5 with evidence, 3 with no data, 1 not collected`, and `2 with rows left out` at the end when two items are over their limit |
| A failed section | `failed` and the reason |

The message links to the download when the server knows its own address, the
`public_url` setting. The link needs a signed-in reader with access to the run; it is
not a public link. Without `public_url` the message says where to find the output
instead: the report's name and the run id in the app, and the API path.

The text is cut at 3000 characters. A report with many sections lists as many as fit
and ends with "and N more sections".

Each sink shows the summary in its own way. A chat sink shows the title, the text, a
"View report" button that opens the report's page and a "Download the output" button.

A webhook sink sends a payload of its own for a report, not the one it sends for an
alert, so a receiver can tell the two apart. It has no `rule_id` and no `severity`:

| Key | Holds |
|---|---|
| `kind` | `report` |
| `id` | `report_` followed by the run id |
| `name` | The report's name |
| `title` | `Report:` followed by the name |
| `message` | The text of the summary. `trailgrep.text` holds the same text |
| `fields` | The period, the account the run was made as, and the run id, each as `label` and `value`. A run that holds less than the report asks for has a fourth, `Not complete`, that says what is missing |
| `period` | `start` and `end` of the period the run covered |
| `run` | The run as data: `id`, `report_id`, `complete`, and the lists `cut` and `skipped` as the run records them. Read `run.complete` to tell a run that holds everything from one that does not |
| `url`, `trailgrep.report_url` | The report's page. Left out when `public_url` is not set |
| `trailgrep.event` | `report.ready`. The `X-Trailgrep-Event` header says the same |

### What a run records

A run is `succeeded` when its output was kept, `delivered` when it was also sent, and
`failed` otherwise. Its `delivery` says what happened, and `output` says where the file
went:

| `output` | Meaning |
|---|---|
| `attached` | The files were attached to an email |
| `stored` | The files were written to object storage |
| `linked` | A summary was sent, with a link to the download |
| `kept` | A summary was sent that says where to download the output, because `public_url` is not set |

Delivery is tried once, also through a sink that retries alerts, so a summary that may
have arrived is never sent twice. When it fails the run says why, with secrets masked,
and the output stays on the server for download. Run the report again with
`POST /v1/reports/{id}/run` to send it again.

## Who a report runs as

A scheduled run runs as the report's **owner**: the person, or the API key, that created
it. The queries go through the same path as a search in the app, with the owner's
current roles: their allowed indexes, their restriction filter and their masked fields.
A report can never show its readers more than its owner can search.

This has three consequences:

- When the owner's account is deleted or disabled, their API key is revoked, or they
  lose the `dashboards:write` permission, the scheduled run fails and the run record says
  which of these happened.
- Only the owner can change a report. Anyone else with `dashboards:write` first takes
  ownership with `POST /v1/reports/{id}/take-ownership`; from then on it runs as them.
  Without this rule, editing someone else's report would let you run queries with their
  access.
- "Run now" and preview run as the person who calls them, not as the owner.

Anyone with `dashboards:read` can list a report's runs. The output of a run was made
with one account's data scope, so who may download it depends on the reader:

- A reader whose data scope is not limited downloads any run.
- A reader with a limited data scope downloads a run only when it was made under exactly
  the same scope as theirs: the same indexes, filters and masked fields. For any other
  run, `readable` is `false`, `not_readable_reason` says whose access the run used, and
  the download answers 403 with the code `run_not_readable`. They can still run the
  report themselves with "Run now".
- A run that holds a dashboard is downloaded only by readers who may see that dashboard
  as it is shared now. For anyone else `readable` is `false` and the download answers
  403 `run_not_readable` with `"reason": "dashboard"`. Someone who may change
  workspace settings (`settings:write`) sees every dashboard, so they read every such
  run. When the dashboard was deleted after the run, the sharing it had when the run
  was made decides.

A reader for whom `readable` is `false` is told that the run exists, what started it,
when, as which account and how it ended. Nothing that was made from its data is on the
record they get, in the list of runs or in a single run: no `cut`, `incomplete`,
`skipped`, `error`, `errors`, `complete`, `next_try`, `files`, `bytes` or `delivery`.
`withheld` lists the fields that were left out. The report says no more of that run
either: for this reader it comes without `last_complete`, `last_cut`, `last_incomplete`
and `last_skipped`, in the list of reports and on the report itself.

Give a report an owner whose data scope fits everyone who should read it, and put only
dashboards in it that those readers may see. The rules for data scope are in
[Data scope](../admin/data-scope.md).

## Runs

The last 20 runs of each report are kept, each with its status, the period it covered,
who it ran as, and its files. Older runs are removed together with their output.

A section that fails (a query that times out, a dashboard that was deleted) makes the
whole run `failed`. The output is still kept, with the reason printed in place of the
failed section, so you can see what went wrong. A failed report is not delivered.

A section that is left out because its dashboard is not shared with the account the
run is made as does not fail the run. See "Dashboards in a report" above.

A scheduled run is made once for its due time, and a report that went out is not sent
again for it. The run takes its due time in the run log before the report is sent, with
a record that says that what happened is not recorded yet, and what happened is then
written over that record. If the server stops in between, the record keeps saying so:
the run is `failed`, its `error` says that it is not known whether the report was
delivered, and the report is not sent again for that due time: when it did not arrive,
send it with "Run now". When only the last step fails, the writing of what happened,
the server keeps the outcome and writes it a minute later, or when it stops; the report
is not sent again. A second server process on the same data folder finds the due time
taken and sends nothing; while the first one is sending, it lists the run with that
same `error`. When the due time cannot be taken at all, as on a full disk, nothing is
sent and no run is listed: the server tries again every minute and says why in its log.

A run that failed is not made again every minute either. It is listed once for its due
time, and `next_try` on the run is the next due time, when the report is made again.

### Results that are not complete

A query does not always read every matching event. The scan limit stops a search that
has to check too many events one by one. A read of the engine can stop early or come
back short. Segments whose publication cannot be verified are left out. A list of
groups can be cut. The query says so itself (`partial` in its `meta`), and its figures
are then a lower bound.

A report with such a part is not a success:

- The run is `failed`. `error` names the first such part and gives the reason of the
  query, for example `Events: The result does not cover every matching event, so its
  figures are a lower bound. Read the newest 2 of 8 matching events (the scan limit is
  2); the result covers those only. Narrow the time range or the filter.`
- `incomplete` on the run lists every such part: `id`, `title`, `code` and `message`.
  `code` is `partial_result`, `unverified_publication` (segments were left out), or
  `lower_bound` (a single number that counts the events that were read, where more
  match and the engine cannot count them; or, for a query with a stage after its
  filter, where the query returns more and its count could not be had). The page prints
  `at least` above such a number and the summary line reads `at least 3`. End the
  query with `| count` and the number is the count. `errors` counts these parts too.
- The run is not delivered, as for any failed run.
- The output is kept and marked. The HTML page prints `Incomplete:` and the reason
  above the part, in the place and color of a failure. The JSON document carries
  `incomplete` on the part and the query's own `meta` (`exact`, `partial`, `more`,
  `matched`, `scanned`, `notes`, and `at_least` beside a `matched` of `null`: see
  "Read `meta`" in [Performance](../query/performance.md)). The CSV archive holds a
  file named `...-incomplete.csv` next to the part's, with the columns `incomplete`
  and `reason`.

The same holds for a panel of a dashboard in a report and for an item of a compliance
pack, each of which counts as a part. It holds for a scheduled run, for "Run now" and
for a preview, which answers with `incomplete`, `cut` and `complete` too.

An item of a pack is a part under each control that prints it, named after the
section, the control and the item (`SOC 2 evidence, CC6.1, Admin console sign-ins`).
Its state decides what it means for the run: `partial` is an incomplete part, `error`
is a part that failed, an item over its limit is a part that was cut, and an item
that was not collected is a part that was left out and is listed under `skipped`. See
"Install a pack as a scheduled report" in
[Compliance evidence](../compliance/index.md).

`complete` on a run is `true` only when no part failed, none is incomplete, none kept
fewer rows than its query returned, and none was left out. A run that is `succeeded`
or `delivered` with `complete: false` holds less than the report asks for, and `cut`
or `skipped` says what.

The app says the same beside the status of a run, in the list of runs, as the last run
of the report and after "Run now": **Incomplete result** with the parts of `incomplete`
and their reasons, **Rows left out** with the numbers of `cut` ("10 of 250 rows"),
**Section left out** for `skipped`, and **Not complete** for a run that says
`complete: false` and names no part. A preview says it in its notice. A run without
any of these marks holds everything the report asks for. The list of reports puts the
same marks beside the last run of each report. It has no runs to read there, so it goes
by what the report says of its last run, and it shows no mark for a report that does
not say: open the report to see its runs.

To get a complete run, narrow the period or the filter of the query, or count in the
query (`| count`, `| stats count() by ...`) where you listed events.

## Limits

- A report has at most 30 sections. A section keeps at most 5000 rows.
- The output of one run may be at most 32 MB; a larger run fails. Email delivery is
  refused above 20 MB of attachments.
- There is no PDF output. Print the HTML file to PDF; see "Print a report or save it
  as a PDF" above. The page footer with the name, the period and the page number
  appears only in browsers that print CSS page margin boxes.
- Charts are static SVG. There is no hover or drill-down in a report file.
- Delivery is not retried. A report that could not be sent stays available for download.
- Runs and their files are kept in a database of their own, `reports.db` in the data
  directory, not in the metadata store. `trailgrep backup` includes it, because it copies
  every SQLite database it finds in the data directory. A test backs up a data
  directory with a finished run, restores it into an empty folder, and reads the run
  and its file back. See [Backup and restore](../operations/backup-and-restore.md).
- Every delivery was tested with a transport that records the message: email, object
  storage, and summaries through Slack, Teams and webhook sinks. None was sent to a
  real mail server, bucket or chat workspace, so how a summary looks in a real channel
  was not seen.
- The summary is not a file. A chat channel gets a link, never the report itself.
- The headlines of a summary are taken from the finished run, which was built with the
  data scope of the account it ran as. Nothing is queried again for the summary. A test
  on the full server, with a role that hides a field and limits the rows, checks that
  the summary holds the limited counts and none of the hidden values. A channel can
  still be read by people with a wider or narrower scope than the report's owner, so
  choose the owner with the channel in mind.
- Taking ownership of a report does not check its dashboards again. A dashboard the new
  owner may not see is left out of the next run.
- A run made before dashboards could be shared has no record of the sharing at the time.
  Such a run is read by the rules for the dashboards the report names now.
- The HTML file was checked as text and by parsing it. It was not opened in a browser
  or printed, so the print layout and the dark colors were not looked at on a screen or
  on paper.

See [the API reference](api.md) for every route and field.
