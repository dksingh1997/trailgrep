---
title: Reports API
description: Create, change, run and preview reports over the REST API, list their runs and download the output, with the permission each call needs.
order: 20
---

# Reports API

Everything the app does with reports goes through these routes. Use them to manage
reports from a script, or to fetch the output of a run from another system.

## The shortest example

A report needs a name, a schedule and one query. Send this to `POST /v1/reports`:

```json
{
  "name": "Daily event count",
  "schedule": "daily 08:00",
  "query": "* | count",
  "kind": "stat"
}
```

The answer is 201 with the report in full. These are the keys the server filled in:

```json
{
  "id": "rep_01makp69c0vk85apj5tqzhg20h",
  "timezone": "UTC",
  "schedule_text": "Every day at 08:00 UTC",
  "format": "html",
  "delivery": null,
  "enabled": true,
  "next_run_at": "2026-12-22T08:00:00Z",
  "version": 1,
  "range": {"start": "-24h", "end": "now"},
  "sections": [
    {"id": "sec_01", "title": "", "query": "* | count", "kind": "stat", "limit": 100, "options": {}}
  ]
}
```

Run it once without waiting for 08:00 with `POST /v1/reports/{id}/run` and an empty
body. The answer is the finished run. Its `status` was `succeeded`, and `download` held
the path of the file:

```json
{
  "status": "succeeded",
  "ran_as": "system",
  "period": {"start": "2026-12-20T12:00:00Z", "end": "2026-12-21T12:00:00Z"},
  "files": [
    {
      "name": "daily-event-count-20261221-1200.html",
      "content_type": "text/html; charset=utf-8",
      "bytes": 4454,
      "sha256": "932418c53c13faafaac44025983bfb333b2d037989b25e91b690da41f78d69dc"
    }
  ],
  "download": "/v1/reports/rep_01makp69c0vk85apj5tqzhg20h/runs/rrun_01mac7j3g0vgnbajz8ft7sajh1/download"
}
```

Both answers are shortened here. "The report object" and "The run object" below show
every key. The calls were made as the server itself, which is why `ran_as` is `system`.

## Routes

| Method and path | What it does | Permission |
|---|---|---|
| `GET /v1/reports` | List reports. Filters: `q`, `enabled`. Paging: `limit`, and `offset` or `cursor` | `dashboards:read` |
| `POST /v1/reports` | Create a report. You become its owner | `dashboards:write` |
| `POST /v1/reports/preview` | Run a report that is not saved and return its files | `dashboards:write` and `query:run` |
| `GET /v1/reports/{id}` | One report in full | `dashboards:read` |
| `PUT /v1/reports/{id}` | Replace a report. Owner only | `dashboards:write` |
| `PATCH /v1/reports/{id}` | Change only the keys you send. Owner only | `dashboards:write` |
| `DELETE /v1/reports/{id}` | Delete a report and its kept runs | `dashboards:write` |
| `POST /v1/reports/{id}/run` | Run now, as you. The body may hold `range` and `deliver`. `?deliver=false` keeps the output without sending it | `dashboards:write` |
| `POST /v1/reports/{id}/take-ownership` | Make the schedule run as you from now on | `dashboards:write` |
| `GET /v1/reports/{id}/runs` | The kept runs, newest first. Paging: `limit`, and `offset` or `cursor` | `dashboards:read` |
| `GET /v1/reports/{id}/runs/{run_id}` | One run | `dashboards:read` |
| `GET /v1/reports/{id}/runs/{run_id}/download` | The output. Add `?file=<name>` for one file of several | `dashboards:read` |

Create, change, delete, take ownership, run and download each write an event to the
[audit log](../system-indexes/audit.md). The event of a run, `report.run`, carries
`status` and, in its detail, `complete` and how many parts of the run failed
(`errors`), are incomplete (`incomplete`), were cut (`cut`) or were left out
(`skipped`), so the audit log tells a run that was sent with less than the report asks
for from one that holds all of it.

For a run that failed, the detail has `code`: one word for what failed. It is the code
of the first part that failed (`invalid_query`, `partial_result`,
`unverified_publication`, `lower_bound`, `evidence_failed`, or an error code of the
API), `owner_cannot_run` when the account the report runs as could not run it,
`output_too_large`, `not_delivered` when the report was made and could not be sent, and
`run_failed` for anything else. For a run that did not fail it is null.

The event does not carry the run's `error`. That text is put together while the data is
read: it names the part that failed and gives the engine's message, the note of a query
with its counts, or the answer of a sink, so it can quote what the run read. The audit
log is read with `audit:read`, also by people whose
[data scope](../admin/data-scope.md) hides those events, and an event is the same for
every reader. The text is on the run (`GET /v1/reports/{id}/runs/{run_id}`), where it is
given to those who may read the run's output. The numbers stay in the event: they count
parts and copy nothing that was read, and a query that a run makes for an account is in
the audit log itself (`query.run`), with how many events it matched.

Every route refuses what it does not read. A query parameter or a body field that is
not listed for the route answers 400 `invalid_request`, names it in `field` and lists
what the route takes in `accepted`:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "period is not a field of this request; it accepts: range, deliver.",
    "field": "period",
    "accepted": ["range", "deliver"]
  }
}
```

A route that takes nothing, such as `take-ownership`, refuses any body field and any
query parameter the same way.

> **Note** The calls on this page were made against the route handlers in tests, with the in-memory test engine. They were not sent over HTTP to a running server.

## The report object

| Field | Type | Meaning |
|---|---|---|
| `name` | text, required | Shown in the list and used in file names |
| `description` | text | Printed under the title of the report |
| `schedule` | text, required | `daily HH:MM`, `weekly <day> HH:MM` or `monthly <day> HH:MM`. See [schedules](index.md) |
| `timezone` | text | `UTC` (the default), an offset such as `+02:00`, or an IANA name |
| `range` | object | `{"start": "-7d", "end": "now"}`, measured from the scheduled time |
| `sections` | list, required | One to 30 sections: a `query` with a `kind`, a `dashboard_id`, or a `pack` |
| `format` | text | `html` (the default), `csv` or `json` |
| `delivery` | object or null | `{"type": "email", "sink": "..."}`, `{"type": "objstore", "sink": "..."}` or `{"type": "sink", "sink_id": "..."}`; null keeps the output for download. See "Delivery" in [Scheduled reports](index.md) |
| `enabled` | boolean | A disabled report keeps its runs and does not run on schedule |

The keys of `delivery`:

| Type | Keys |
|---|---|
| `email` | `sink` (an email sink, by id or name), optional `subject` |
| `objstore` | `sink` (an object storage sink), optional `prefix` |
| `sink` | `sink_id` (a sink of any type, by id or name). No other key |

A sink that does not exist, or one of the wrong type for `email` or `objstore`, is
refused when you save the report. A key the type does not take is refused by name.

As a short form you can send `query` or `dashboard_id` at the top level in place of
`sections`; the server turns it into one section. When you send `sections` as well, the
short form must say the same as the sections, and a top-level `kind` is refused: it
would otherwise be dropped without a word.

The server adds these read-only fields: `id`, `version`, `owner`, `created_by`,
`schedule_text`, `next_run_at`, `last_run_at`, `last_status`, `last_run_id`,
`last_complete`, `last_cut`, `last_incomplete`, `last_skipped`, `section_count`,
`created_at` and `updated_at`. You can send a report back as you read it. A changed
`id`, `owner` or `created_by` is refused with 400, not ignored: the id never changes,
and the owner changes only through `take-ownership`.

`last_status` alone does not say whether the last run holds all of what the report
asks for: a run with rows or a part left out is `succeeded` or `delivered`. Read it
together with these four, in the list and on the report:

| Field | Meaning |
|---|---|
| `last_complete` | `complete` of the last run: `true` only when no part failed, none is incomplete, none is cut and none was left out |
| `last_cut` | How many parts of the last run keep fewer rows than their query returned |
| `last_incomplete` | How many parts of the last run did not read every matching event |
| `last_skipped` | How many parts of the last run were left out |

All four are null when the report has not run, and when its last run was recorded
before runs said this: whether such a run is complete is not known.

The four are made from the data the last run read. A caller who may not read the output
of that run (its `readable` is `false`, see below) gets the report without them, in the
list and on the report: `last_status`, `last_run_at` and `last_run_id` are all it says
of the run. A field that is absent was withheld; it does not mean that the run is
complete.

`PUT` and `PATCH` accept `version`, the version you read. When someone else changed the
report in between, the call answers 409 and changes nothing.

## The run object

```json
{
  "id": "rrun_01mac7j3g0kc5v1hnq497bj0qp",
  "report_id": "rep_01mak7n9js70stks58tr0aeay1",
  "report_name": "Weekly sign-in review",
  "trigger": "manual",
  "scheduled_for": null,
  "started_at": "2026-12-21T12:00:00Z",
  "finished_at": "2026-12-21T12:00:00Z",
  "status": "succeeded",
  "error": null,
  "ran_as": "ana",
  "period": {"start": "2026-12-14T12:00:00Z", "end": "2026-12-21T12:00:00Z"},
  "range": null,
  "format": "html",
  "errors": 0,
  "files": [
    {
      "name": "weekly-sign-in-review-20261221-1200.html",
      "content_type": "text/html; charset=utf-8",
      "bytes": 5740,
      "sha256": "c2d6ef9863428a26ad8447e8fe899631e19b099f4532f91d3a66dfd88868b5d5"
    }
  ],
  "bytes": 5740,
  "delivery": null,
  "skipped": [],
  "incomplete": [],
  "cut": [],
  "complete": true,
  "run_id": "rrun_01mac7j3g0kc5v1hnq497bj0qp",
  "readable": true,
  "download": "/v1/reports/rep_01mak7n9js70stks58tr0aeay1/runs/rrun_01mac7j3g0kc5v1hnq497bj0qp/download"
}
```

| Field | Meaning |
|---|---|
| `trigger` | `schedule` or `manual` |
| `scheduled_for` | The scheduled time this run stands for; null for a manual run |
| `status` | `succeeded` (kept for download), `delivered` (also sent) or `failed` |
| `error` | Why the run failed, in a sentence. A scheduled run takes its due time before the report is sent. When what happened after that was never written, the run stays `failed` and `error` says that it is not known whether the report was delivered: the server stopped during or after the send. Another server process on the same data folder reads the same words while the report is being sent |
| `ran_as` | The account whose access the queries ran with |
| `readable` | `true` when you may download the output. `false` when your data scope is limited and the run was made under another scope, or when the run holds a dashboard that is not shared with you; `download` is then null and `not_readable_reason` says why |
| `period` | The times the run covered |
| `range` | The one-off `range` sent with "Run now"; null when the run used the report's own period |
| `errors` | How many parts failed, counting the parts that are incomplete. A part is a query section, a panel of a dashboard, or an item of a compliance pack under one control |
| `incomplete` | The parts whose query did not read every matching event: `id`, `title`, `code` (`partial_result`, `unverified_publication` or `lower_bound`) and `message` for each. A run with one is `failed` and is not delivered; its output is kept and marked. See "Results that are not complete" in [Scheduled reports](index.md) |
| `cut` | The parts that keep fewer rows than their query returned: `id`, `title`, `kept`, `of`, `at_least` (true when `of` is a lower bound) and `limit` for each. Such a run is not a failure |
| `next_try` | For a scheduled run that failed, or whose outcome is not recorded: the next due time, when the report is made again. A failed run is made once for its due time, not again every minute. Null for every other run |
| `complete` | `true` only when no part failed, none is incomplete, none is cut and none was left out. A `succeeded` or `delivered` run with `complete: false` holds less than the report asks for, and `cut` or `skipped` says what. Null on a run recorded before runs said this: not known |
| `skipped` | The parts that were left out of this run: a section whose dashboard is not shared with the account the run was made as, and an item of a compliance pack that was not collected because that account may not read what it needs. `id`, `title` and `note` for each. Empty when nothing was left out. A part that was left out is not an error |
| `run_id` | The same value as `id` |
| `delivery` | What happened to the delivery; null when the report has none or the run was not sent |

One `delivery`:

```json
{
  "type": "sink",
  "sink": "secops-chat",
  "sink_type": "webhook",
  "output": "linked",
  "status": "delivered",
  "detail": "Sent a summary to the webhook sink secops-chat. It links to the download.",
  "sent": 1
}
```

| Field | Meaning |
|---|---|
| `type` | The delivery type of the report: `email`, `objstore` or `sink` |
| `sink`, `sink_type` | The name of the sink and its type |
| `output` | Where the file went: `attached`, `stored`, `linked` or `kept`. See "What a run records" in [Scheduled reports](index.md). Null when the delivery failed |
| `status` | `delivered` or `failed` |
| `detail` | What happened, in a sentence, with secrets masked |
| `sent` | How many messages or objects were sent |

## Running and previewing

`POST /v1/reports/{id}/run` waits until the report is built and answers with the run. It
does not queue anything: when the call returns, the output exists or the run has failed.

The body is optional. It takes two keys and refuses any other:

| Key | Meaning |
|---|---|
| `range` | A period for this run only: `{"start": "-30d", "end": "now"}`, with relative or RFC 3339 times as in the report's own `range`. The report is not changed |
| `deliver` | `false` keeps the output without sending it. `true` is the default |

```json
{
  "range": {"start": "2026-11-01T00:00:00Z", "end": "2026-12-01T00:00:00Z"},
  "deliver": false
}
```

`?deliver=false` in the address does the same as `"deliver": false`. When both are
sent and disagree, the call answers 400. `"range": null` is refused too: leave `range`
out to run the report's own period.

`POST /v1/reports/preview` takes a report object that is not saved and answers with the
files it would produce, without keeping a run and without delivering anything. It needs
`query:run` as well, because it runs whatever queries you send. The body is the report
object itself, or `{"report": {...}}` with nothing beside it. The answer carries
`errors`, `error`, `incomplete`, `cut`, `skipped` and `complete` with the meaning they
have on a run, so a preview shows that a result is not complete before the report is
saved.

## Downloading

`GET /v1/reports/{id}/runs/{run_id}/download` answers with the file itself when the run
has one file, and with a zip archive when it has several. The zip is stored without
compression and with a fixed date, so it is the same bytes for the same files.

The answer is sent as an attachment with `X-Content-Type-Options: nosniff` and a
`Content-Security-Policy` that sandboxes it. A report holds values from your logs, and a
browser must not run anything it finds in them.

The file may be all that a script keeps of a run, so the answer says in its headers
what the run says of itself:

| Header | Holds |
|---|---|
| `X-Trailgrep-Run-Status` | The `status` of the run: `succeeded`, `delivered` or `failed`. The output of a failed run is kept and can be downloaded |
| `X-Trailgrep-Complete` | `true`, `false`, or `unknown` for a run recorded before runs said this. `false` means that the file holds less than the report asks for |
| `X-Trailgrep-Partial` | `true` when a part of the run did not read every matching event. Left out otherwise. An export of a search sends the same header |

The same headers are sent with `?file=<name>`: one file of a run that is not complete
may be the one that is whole, and the header speaks for the run.

## Errors

| Status | Code | When |
|---|---|---|
| 400 | `invalid_resource` | A field of the report is wrong. `field` names it, for example `sections.0.query` or `delivery.sink_id`. `sections.N.dashboard_id` means that the dashboard does not exist or is not shared with you; the answer is the same for both |
| 400 | `invalid_request` | A query parameter or a body field the route does not read (`field` names it, `accepted` lists what it takes), or a value of the wrong type |
| 403 | `forbidden` | You lack the permission, or you tried to change a report you do not own |
| 403 | `run_not_readable` | You asked for the output of a run you may not read. `reason` is `scope` when the run was made under a data scope that is not yours (see [Data scope](../admin/data-scope.md)), and `dashboard` when the run holds a dashboard that is not shared with you |
| 404 | `not_found` | No such report, run or file |
| 409 | `version_conflict` | The `version` you sent is stale. Read the report again and retry |
| 409 | `duplicate` | Another report has that name |
| 503 | `service_unavailable` | The reports service is not running |

## Differences from the first web app draft

The web app was drafted against sample answers before this API existed. Where they
differ, this page is right:

- The schedule is `daily 08:00` style text with a separate `timezone`, not a free-form
  sentence.
- Delivery is `{"type", "sink"}` or `{"type": "sink", "sink_id"}` and names a stored
  sink. It does not hold an address or a path of its own.
- There is no PDF format.
- `run` answers with the finished run. There is no `queued` status.

## Limits

- A page of a list holds 50 reports or runs unless you send `limit`, and at most 500: a
  larger `limit` is read as 500. Only the last 20 runs of a report are kept, so older
  run ids answer 404.
- `run` and `preview` answer when the run has finished. There is no way to start a run
  and ask for it later, so a client must wait as long as the slowest section takes.
- A section cannot name a saved query. A key such as `saved_query_id` is refused as an
  unknown key of the section.
- The refusal for a dashboard that is not shared with you names the id you sent, and is
  the same as for an id that does not exist. It never says which of the two it was.
- A delivery of type `sink` reads and writes as `delivery` on every server. In the
  metadata store it is kept under `delivery` when the store accepts that type there. A
  store that accepts only `email` and `objstore` gets it as `sink_delivery` beside
  `"delivery": null`, and a report saved that way moves to `delivery` the next time it
  is saved on a store that accepts it. Only someone who reads the store directly, in an
  export or a backup, sees the difference.
- The calls on this page were made against the route handlers in tests, with the
  in-memory test engine. They were not sent over HTTP to a running server.
