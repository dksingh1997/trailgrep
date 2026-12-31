---
title: Compliance API
description: List compliance packs, read one, build an evidence report for a period as JSON or HTML, and install a pack as a scheduled report, with the permission each call needs.
order: 20
---

# Compliance API

Use these routes to build evidence from a script, for example to archive one report per
quarter, or to show the packs in your own tooling.

## The shortest example

`GET /v1/compliance/packs` lists the packs. With the eight packs that ship, the answer
was this (the items are left out here):

```json
{
  "items": ["..."],
  "total": 8,
  "next": null,
  "invalid": 0,
  "statement": "These packs collect evidence that can support an audit. They are not an audit opinion, not a certification, and not a statement that your organization meets any control. Whether a control is met is for your auditor to decide. The evidence comes only from the logs and settings Trailgrep holds and that the account building it may read."
}
```

The ids of the eight items were `cis-aws`, `cis-kubernetes`, `hipaa`, `iso27001`,
`nist-800-53`, `nist-csf`, `pci-dss` and `soc2`.
Put one in the path to build its evidence for the last 30 days:
`GET /v1/compliance/packs/soc2/evidence`. "Build evidence" below shows the answer.

## Routes

| Method and path | What it does | Permission |
|---|---|---|
| `GET /v1/compliance/packs` | List the packs, including any whose file is wrong | `dashboards:read` |
| `GET /v1/compliance/packs/{id}` | One pack with its controls and evidence items | `dashboards:read` |
| `GET /v1/compliance/packs/{id}/evidence` | Build the evidence for a period. Options as query parameters | `dashboards:read` |
| `POST /v1/compliance/packs/{id}/evidence` | The same, with the options in a JSON body | `dashboards:read` |
| `POST /v1/compliance/packs/{id}/install` | Create a scheduled report from the pack | `dashboards:write` |

Building evidence and installing a pack each write an event to the
[audit log](../system-indexes/audit.md), so there is a record of who collected what.

`dashboards:read` lets you call the evidence routes. What comes back still depends on
what else you may read: see [who the evidence is collected as](index.md).

Every route refuses what it does not read. A query parameter or a body field that is
not listed for the route answers 400 `invalid_request`, names it in `field` and lists
what the route takes in `accepted`:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "formt is not a query parameter of this route; it accepts: start, end, format, controls.",
    "field": "formt",
    "accepted": ["start", "end", "format", "controls"]
  }
}
```

> **Note** The calls on this page were made against the route handlers in tests, with the in-memory test engine and synthetic events. They were not sent over HTTP to a running server.

## List the packs

`GET /v1/compliance/packs` answers with `items`, `total`, `next`, `invalid` (the number
of packs whose file is wrong) and `statement`. It takes no query parameters and returns
every pack, sorted by id.

`statement` says what a pack is not: an audit opinion, a certification, or a statement
that a control is met. Show it wherever you show the list, in these words, so that your
own tooling does not promise more than the packs do. "The shortest example" above has
the text.

One item:

```json
{
  "id": "iso27001",
  "status": "ok",
  "reason": null,
  "file": "pack.iso27001.yaml",
  "title": "ISO/IEC 27001:2022, Annex A access and logging controls",
  "framework": "ISO/IEC 27001:2022 Annex A",
  "version": "2022",
  "summary": "Evidence for the Annex A controls that logs can speak to: ...",
  "controls": 11,
  "evidence_items": 39,
  "query_items": 19,
  "platform_items": 20
}
```

A pack whose file fails the checks in [Writing a compliance pack](packs.md) is in the
list too, with the same keys, so that it does not vanish without a word:

```json
{
  "id": "bad",
  "status": "invalid",
  "reason": "pack.bad.yaml: controls.0 (A1).evidence.0.query must end in a table: add `| stats ...` or `| fields ...`, so the evidence has named columns.",
  "file": "pack.bad.yaml",
  "title": "bad",
  "framework": null,
  "version": null,
  "summary": null,
  "controls": 0,
  "evidence_items": 0,
  "query_items": 0,
  "platform_items": 0
}
```

Its `id` is taken from the file name and its `title` repeats the id, because the file
could not be read far enough to trust what it says. A mistake in one file never fails
this route.

## Show a pack

`GET /v1/compliance/packs/{id}` adds `control_count`, `statement` and the `controls`
themselves. `statement` is the sentence of the list, naming the framework of this pack.
For the SOC 2 pack it was:

```text
This pack collects evidence that can support an audit against SOC 2 (Trust Services Criteria 2017, with the 2022 points of focus). It is not an audit opinion, not a certification, and not a statement that your organization meets any control. Whether a control is met is for your auditor to decide. The evidence comes only from the logs and settings Trailgrep holds and that the account building it may read.
```

Each control has `id`, `title`, `description`, `rule_tags`, `rule_ids` and `evidence`.
One evidence item of each kind:

```json
[
  {
    "id": "events-by-source",
    "title": "Events recorded, by log source",
    "type": "query",
    "why": "What was being recorded in the period: every source type that sent events with a normalized action, with its first and last event.",
    "query": "ecs.event.action:*\n| stats count() as events, earliest() as first_event, latest() as last_event by _type\n| sort -events",
    "source": null,
    "sources": [],
    "needs": null
  },
  {
    "id": "source-health",
    "title": "Gaps in log collection",
    "type": "platform",
    "why": "Times in the period when a connected source went quiet or its credentials were rejected.",
    "query": null,
    "source": "source_health",
    "sources": [],
    "needs": "alerts:read"
  }
]
```

`needs` is the permission a reader must hold for that item to be collected. `sources`
lists the source types a query item reads, such as `["aws:cloudtrail", "okta:system"]`;
it is empty for an item that reads whatever is connected and for platform items.

For a pack whose file is wrong, this route still answers 200, with `"status": "invalid"`,
the `reason`, `"control_count": 0` and an empty `controls` list. Its `statement` names
no framework, because the one in the file cannot be trusted.

## Build evidence

Options, as body keys of the `POST` or query parameters of the `GET`:

| Option | Meaning | Default |
|---|---|---|
| `range` | Body only: `{"start": "...", "end": "..."}` | The last 30 days |
| `start`, `end` | RFC 3339 times, or relative ones such as `-30d` and `now` | `-30d` and `now` |
| `format` | `json` or `html` | `json` |
| `controls` | Only these controls: a list in the body, or a comma-separated list in the URL | All controls |

The `POST` takes the query parameters as well. Give each option once: the same option
in the address and in the body with different values answers 400, and so does `range`
together with `start` or `end`. Nothing else is accepted, in the address or in the body.

```json
{
  "range": {"start": "-30d", "end": "now"},
  "controls": ["10.2.1.2"],
  "format": "json"
}
```

The JSON answer:

| Field | Meaning |
|---|---|
| `pack` | `id`, `title`, `framework`, `version` and `summary` of the pack |
| `period` | The resolved `start` and `end` |
| `generated_at` | When the evidence was collected |
| `collected_by` | The account whose access was used |
| `statement` | What the report is and is not. Keep it with the evidence wherever you store it |
| `summary` | Counts: `controls`, `items`, `collected`, `empty`, `partial`, `not_collected`, `error`, and `no_source`: how many of the empty items read only sources that are not connected |
| `controls` | Each control with its own `summary` and its `items` |

Each item carries `id`, `title`, `type`, `why`, the `query` or `source` it came from, a
`status`, a `note`, `columns`, `rows`, `truncated` and `total_rows`: how many rows there
were before the item's limit cut them, or null for an item that did not run. For a
query item, `meta` holds what the query said about its result: `partial`, `approximate`,
`exact`, `more`, `matched`, `scanned` and `notes`, and `at_least` beside a `matched`
of `null` (see "Read `meta`" in [Performance](../query/performance.md)). An item whose
query did not read every matching event has the `status` `partial`, whatever rows it
has; see "Evidence made from part of the events" in [Compliance evidence](index.md).

`truncated` says one thing: the item's limit cut the table, and `total_rows` says how
many rows there were. A table that lacks rows for another reason is `partial`: for the
tables of rule changes and of access changes, some changes still wait to be indexed, or
the search of the audit index stopped early. The `note` says which.

A query item also says whether the logs it reads are there at all. See "No events or
no logs" in [Compliance evidence](index.md) for what the values mean:

```json
{
  "id": "admin-console-signins",
  "status": "empty",
  "coverage": "partly_connected",
  "sources": [
    {
      "type": "aws:cloudtrail",
      "title": "AWS CloudTrail",
      "connected": true,
      "connections": 2,
      "active": 1,
      "since": "2026-02-24T12:00:00.000000Z"
    },
    {
      "type": "okta:system",
      "title": "Okta System Log",
      "connected": false,
      "connections": 0,
      "active": 0,
      "since": null
    }
  ],
  "note": "Connected, no matching events. AWS CloudTrail is connected (2 connections, 1 of them paused). No matching events were found for the period in the logs this account may read. Not connected: Okta System Log; activity there would not appear here."
}
```

| Field | Meaning |
|---|---|
| `coverage` | `connected`, `partly_connected`, `not_connected`, `unspecified` or `not_checked`. Null for a platform item |
| `sources` | One entry per source type the item reads. Null for a platform item |
| `sources[].connected` | Whether at least one connection of that type exists. Null when it was not checked |
| `sources[].connections`, `active` | How many connections of that type exist, and how many are not paused |
| `sources[].since` | When the oldest of them was created |

The check needs the `connections:read` permission. Without it the evidence is still
built, `coverage` is `not_checked`, and the note says that the permission is missing.

With `format` set to `html` the answer is one self-contained file, sent as an attachment
named like `hipaa-evidence-2026-12-14-to-2026-12-21.html`. It has no scripts and loads
nothing from the network. It is sent with `X-Content-Type-Options: nosniff` and a
`Content-Security-Policy` that sandboxes it, because it holds values from your logs.

## Install as a scheduled report

`POST /v1/compliance/packs/{id}/install` answers 201 with the new report and a
`Location` header that points at it. An empty body uses the defaults. This body changes
the schedule:

```json
{
  "schedule": "monthly 1 07:30",
  "timezone": "Europe/Berlin"
}
```

The answer (shortened):

```json
{
  "id": "rep_01mak86nj433xga79qycwvcv3s",
  "name": "HIPAA Security Rule, 164.312(b) audit controls evidence",
  "description": "Evidence to support an audit against HIPAA Security Rule (45 CFR 164.312(b)). Not a statement of compliance.",
  "schedule": "monthly 1 07:30",
  "timezone": "Europe/Berlin",
  "schedule_text": "On day 1 of every month at 07:30 Europe/Berlin",
  "format": "html",
  "delivery": null,
  "enabled": true,
  "owner": "ana2",
  "next_run_at": "2027-01-01T06:30:00Z",
  "range": {"start": "-30d", "end": "now"},
  "sections": [
    {"id": "sec_01", "title": "HIPAA Security Rule, 164.312(b) audit controls", "pack": "hipaa"}
  ]
}
```

The accepted keys are `name`, `description`, `schedule`, `timezone`, `range`, `format`,
`delivery` and `enabled`. From here on it is an ordinary report: change it, run it and
download its runs through the [reports API](../reports/api.md).

A pack section in a report with the `csv` format produces an index file, with one row
per evidence item, followed by one file for each item that returned rows. The columns of
the index are `control`, `control_title`, `evidence`, `evidence_title`, `type`, `state`,
`rows`, `sources` (the `coverage` value) and `note`. With `json` it produces the
evidence object described above.

An unknown key in the install body answers 400 with `field` and `accepted`, like every
other route here.

## Errors

| Status | Code | When |
|---|---|---|
| 400 | `invalid_request` | An unknown query parameter or body field (`field` names it, `accepted` lists what is taken), an option given twice with different values, an unknown control (the message lists the pack's controls), a `format` other than `json` or `html`, or a period longer than 400 days |
| 400 | `invalid_resource` | `range` is not an object, or its start is after its end |
| 403 | `forbidden` | You lack `dashboards:read`, or `dashboards:write` for install |
| 404 | `not_found` | No pack with that id. The message lists the packs |
| 409 | `duplicate` | Install only: a report with that name exists. Send another `name` |
| 409 | `invalid_pack` | Evidence and install only: the file of this pack is wrong. The message names the file and the place. The other packs are not affected, and the list and `GET /v1/compliance/packs/{id}` still answer 200 |
| 503 | `service_unavailable` | Install only: the reports service is not running |

## Limits

- Evidence is built while you wait. A pack with many query items over a long period can
  take as long as its slowest queries added together; there is no background job.
- A period is at most 400 days.
- A query item keeps at most 200 rows unless the pack sets another limit (at most 1000).
- There is no route to create or change a pack. See [writing a pack](packs.md).
