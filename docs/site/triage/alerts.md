---
title: Alerts
description: Read an alert, move it through its life cycle, and close it with a resolution that improves the rule.
order: 10
---

# Alerts

An alert is the record a person works on after a detection rule fired. It says what the
rule found, shows sample events, and keeps track of who looked at it and what they
decided. Trailgrep opens an alert for every detection that is not suppressed and comes from
an active rule.

## The shortest example

```bash
curl "http://127.0.0.1:8280/v1/alerts?status=open&severity=high,critical" \
  -H "Authorization: Bearer $API_KEY"
```

One alert from the server code, after four failed sign-ins from one address:

```json
{
  "id": "alr_01ma9n5v4rp83aptrpvx1cxr51",
  "detection_id": "d_hs4sdh65uk7i74g3sa7g5tvfjg",
  "rule_id": "docs.okta.failed-sign-ins-by-address",
  "rule_name": "Many failed Okta sign-ins from one address",
  "severity": "medium",
  "status": "open",
  "resolution": null,
  "title": "4 failed sign-ins for 3 accounts from 203.0.113.80",
  "group": {"client.ipAddress": "203.0.113.80"},
  "source_type": "okta:system",
  "count": 4,
  "first_event_at": "2026-12-20T11:51:00.000Z",
  "last_event_at": "2026-12-20T11:54:00.000Z",
  "window_start": "2026-12-20T11:45:00.000Z",
  "window_end": "2026-12-20T12:00:00.000Z",
  "created_at": "2026-12-20T12:00:15.000Z",
  "assignee": null,
  "tags": ["attack.credential-access", "attack.t1110.003"],
  "case_id": null,
  "entities": [
    {"kind": "ip", "field": "client.ipAddress", "value": "203.0.113.80"}
  ],
  "notes_count": 0
}
```

`GET /v1/alerts/{id}` adds the parts you need to judge it:

| Field | Holds |
|---|---|
| `why` | The rule's query and window, the count, and a sentence: "4 matching events in 15m for client.ipAddress = 203.0.113.80." |
| `sample_events` | Up to five of the newest matching events, in full |
| `fields` | The labeled values from the rule's `alert.fields` |

## The life cycle

```text
open ──> acknowledged ──> closed
  └───────────────────────> closed
closed ──> open   (reopen)
```

| Status | Meaning |
|---|---|
| `open` | Nobody has taken it yet |
| `acknowledged` | Someone is looking at it. The time and the person are recorded in `acknowledged_at` and `acknowledged_by` |
| `closed` | Work is finished. `closed_at` and `closed_by` are recorded |

Change an alert with `PATCH /v1/alerts/{id}`. One call can set several fields:

```bash
curl -X PATCH http://127.0.0.1:8280/v1/alerts/alr_01ma9n5v4rp83aptrpvx1cxr51 \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"status": "acknowledged", "assignee": "root2", "note": "Looking at the address."}'
```

| Field | Meaning |
|---|---|
| `status` | `open`, `acknowledged` or `closed` |
| `assignee` | A user name, or `null` to unassign |
| `note` | Text added to the alert's notes, with you as the author. At most 10,000 characters |
| `resolution` | How the alert was judged; see below. `verdict` is accepted as another name for it |
| `case_id` | Link the alert to a [case](cases.md), or `null` to take it out of the case it is in. Needs `cases:write` as well; see "Alerts and cases" below |

In the server code the call above returned the alert with `"status": "acknowledged"`,
`"assignee": "root2"`, an `acknowledged_at` time and `"notes_count": 1`.

### Close with a resolution

```json
{"status": "closed", "resolution": "false_positive", "note": "Load test from the office."}
```

| Resolution | Use it when |
|---|---|
| `true_positive` | The rule found what it was written to find, and it mattered |
| `false_positive` | The rule matched something it should not match |
| `benign` | The match is correct but the activity is allowed |
| `duplicate` | Another alert or case already covers it |

The resolution feeds the [noise report](../detections/tuning-and-exceptions.md): a
rule's false-positive rate is computed from the alerts that carry one.

> **Note** An alert can be closed without a resolution; the API does not refuse it. Such
> an alert says nothing about the quality of its rule. Make the resolution part of how
> your team closes alerts.

A closed alert can be reopened with `{"status": "open"}`. It keeps its resolution until
you set another.

Closing an alert tells the sinks that have such a notion: a pager resolves its incident
and a machine destination receives `alert.resolved`. See "Resolve notifications" in
[Sinks](../detections/sinks.md).

### Several alerts at once

`PATCH /v1/alerts` takes a list of ids and the same fields:

```json
{"ids": ["alr_01ma9n5v4rp83aptrpvx1cxr51"], "status": "acknowledged"}
```

The answer has `updated`, the number changed, `failed`, a list of ids that could not be
changed with the reason, and the changed alerts in `items`.

## Find alerts

`GET /v1/alerts` takes these filters. Values in a list are separated by commas.

| Parameter | Matches |
|---|---|
| `status` | One or more of `open`, `acknowledged`, `closed` |
| `severity` | One or more of `info`, `low`, `medium`, `high`, `critical` |
| `rule_id` | Alerts of one rule |
| `assignee` | Alerts assigned to one user |
| `tag` | Alerts whose rule carries the tag, such as `attack.t1110.003` |
| `start`, `end` | Alerts created in a time range. A time, or a relative value such as `-7d` |
| `limit`, `cursor` | Paging; see [Paging](../api/paging.md) |

Alerts come back newest first.

## From an alert to the events

An alert shows samples, not every event. To see them all, run the rule's query over the
alert's window. `why.query` is the query, and `window_start` and `window_end` are the
range. The range is not part of the query text: set it in the time picker, or pass it
as `start` and `end` beside the query. For the alert above, with the range from
`2026-12-20T11:45:00Z` to `2026-12-20T12:00:00Z`:

```query
_type=okta:system eventType=user.session.start outcome.result=FAILURE client.ipAddress=203.0.113.80 | table _time, actor.alternateId, outcome.reason
```

Then widen the view: the [entity page](entities.md) of the address or the user shows
what else it did, in every source.

## Alerts and cases

An alert belongs to at most one case. Link it by opening a case with the alert, by
adding it to a case, or by setting `case_id` on the alert. Closing a case does not close
its alerts, and closing an alert does not change its case; they are separate records
with separate permissions. See [Cases](cases.md).

The alert's `case_id` and the case's list of alerts are one fact, and the three ways
write both in one step. Setting `case_id` on an alert puts the alert on the page of
that case, and `null` takes it off the page of the case it was in. Because that
changes a case, it needs the permission `cases:write` as well as `alerts:write`; without
it the answer is 403. The other answers when `case_id` is in a change of an alert:

| Answer | When |
|---|---|
| 400 `invalid_alert_change`, `field` `case_id` | There is no case with that id, or none that you may see |
| 409 `conflict`, `field` `case_id` | The alert is in another case. Take it out there first (`"case_id": null`), or merge the two cases. Or the case was merged into another: the message names that one, link the alert there |
| 403 `forbidden` | Your role does not allow changing cases. With a limited data scope also: the alert is in a case that holds more than you may see, so you cannot take it out; or your role hides a part of the alert, so you cannot link it. A case is shown only to those who may see all of its alerts, so it would be gone for you. Somebody who sees all of the alert can link it |

Nothing of the change is kept then: a status or a note sent in the same request is
not written either. In `PATCH /v1/alerts`, an alert that is in another case is listed
in `failed` and the others are linked; for a case that was merged into another, every
alert is listed in `failed`.

With a limited data scope (see "Alerts and data scope" below), a case that you may not
see is answered as an id that names no case, in the same words. In `PATCH /v1/alerts`
that 400 and the 403 answers refuse the whole request, and no alert is changed. An
alert that you may not see is listed in `failed` as "No such alert.", whether or not
it is in a case.

An earlier release wrote `case_id` on the alert and left the case as it was. What it
stored that way is put right after a start of the server; "Alerts and cases from an
earlier release" in [Cases](cases.md) says how.

## What does not open an alert

- A detection of a rule in `staging`. It is recorded and searchable, and alerts nobody.
- A detection inside the rule's `dedup` period. See
  [Deduplication and alert grouping](../detections/deduplication.md).

Both are in the `_detections` index; see
[The detections index](../system-indexes/detections.md).

## Alerts and data scope

An alert keeps copies of events, so a role that limits what you may search also limits
the alerts you see:

- You see an alert only when you may read every index its events came from and every
  event it was made from passes your role's filter: the sample events it keeps, and the
  events it only counted. An alert with more events than it keeps shows that through
  its rule's filter or its group values. Any other alert answers 404 and is left out of
  lists and counts. The alert names every index its events came from, not only those
  of the five sample events it keeps; where that is not known, it names every index
  its rule names.
- Masked fields are removed from the sample events. Text the rule built from a masked
  field (a title, a summary field, a group value, the runbook link) is withheld, and
  `redacted` on the alert lists what was withheld.

The rules and a worked example are in [Data scope](../admin/data-scope.md).

## Limits

- An alert is a snapshot of the detection that opened it. Later detections for the same
  group inside the dedup period do not update its count or its samples.
- There are three statuses. A custom workflow with more steps is not available; use
  tags on a case, or your ticket system through a [sink](../detections/sinks.md).
- There is no service-level timer on alerts, such as "acknowledge within 15 minutes".
  Measure it from `created_at` and `acknowledged_at`, or let your paging system enforce
  it.
- Alerts are not deleted through the API.
