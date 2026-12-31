---
title: Cases
description: Open a case for an investigation, collect its alerts, notes, tasks and evidence in one place, and export the record when it is resolved.
order: 20
---

# Cases

A case is the record of one investigation. Use a case when an alert needs more than a
glance: several alerts that belong together, work shared between people, or anything
you will have to explain later. The case holds the alerts, what you wrote down, what
you decided to do, the evidence you pinned and a timeline of all of it.

## The shortest example

```bash
curl -X POST http://127.0.0.1:8280/v1/cases \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"title": "Password guessing against Okta from 203.0.113.80", "severity": "high", "alerts": ["alr_01ma9n5v4r4r9b2ayrjtwrzebq"]}'
```

The server code answered 201 with the case. These are its main fields:

```json
{
  "id": "case_01ma9n7nqry0e0q83ywjdd6agt",
  "title": "Password guessing against Okta from 203.0.113.80",
  "severity": "high",
  "status": "open",
  "owner": null,
  "tags": [],
  "resolution": null,
  "alert_count": 1,
  "note_count": 0,
  "task_count": 0,
  "pin_count": 0,
  "alerts": [
    {
      "id": "alr_01ma9n5v4r4r9b2ayrjtwrzebq",
      "title": "203.0.113.80: password guessing followed by an MFA factor change",
      "severity": "critical",
      "status": "open",
      "rule_id": "docs.correlation.guessing-then-factor-change"
    }
  ]
}
```

Only `title` is required. `severity` defaults to `medium` and `status` to `open`.

## What a case holds

| Part | Purpose | Calls |
|---|---|---|
| Alerts | The alerts under investigation | `POST /v1/cases/{id}/alerts`, `DELETE /v1/cases/{id}/alerts/{alert_id}` |
| Notes | What you found, in Markdown | `POST /v1/cases/{id}/notes`, `PATCH /v1/cases/{id}/notes/{note_id}`, `DELETE /v1/cases/{id}/notes/{note_id}` |
| Tasks | What has to be done, by whom | `POST /v1/cases/{id}/tasks`, `PATCH /v1/cases/{id}/tasks/{task_id}`, `DELETE /v1/cases/{id}/tasks/{task_id}` |
| Pins | Evidence: an event, a query or a saved query | `POST /v1/cases/{id}/pins`, `DELETE /v1/cases/{id}/pins/{pin_id}` |
| Timeline | Everything above in time order | `GET /v1/cases/{id}/timeline` |

`GET /v1/cases/{id}` returns the whole case with all parts and the timeline.
`PATCH /v1/cases/{id}` changes `title`, `description`, `severity`, `owner`, `status`,
`resolution` and `tags`.

`assignee` is accepted as another name for `owner`, when a case is created, changed or
listed. There is one stored field, and answers always call it `owner`:

```json
{"assignee": "ana"}
```

Sending both names with different values is refused with 400 `invalid_request`.

### Alerts

An alert belongs to at most one case. Linking an alert that is in another case is
refused with 409:

```json
{
  "error": {
    "code": "conflict",
    "message": "alert alr_01ma9n5v4rfy7vfszshrazy6jk is already in case case_01ma9n7nqry0e0q83ywjdd6agt; merge the two cases, or unlink the alert there first",
    "alert_id": "alr_01ma9n5v4rfy7vfszshrazy6jk",
    "case_id": "case_01ma9n7nqry0e0q83ywjdd6agt"
  }
}
```

Setting `case_id` on an alert (`PATCH /v1/alerts/{id}`) is the same as adding the
alert here: the case lists it, and the same 409 is given for an alert that is in
another case. See "Alerts and cases" in [Alerts](alerts.md).

#### Alerts and cases from an earlier release

An earlier release wrote a change of `case_id` on the alert and nothing on the case.
A database it worked on can hold an alert that names a case which does not list it, a
case that lists an alert which names no case or another one, and an alert that two
cases list. After every start the server reads through the cases and the alerts that
name a case, once, in the background, some thousand a minute, and puts each such
alert in one case:

| What is stored | What the server makes of it |
|---|---|
| No case lists the alert, and it names a case | That case lists it: the link that the change of `case_id` asked for |
| No case lists the alert, and the case it names does not exist or already holds 2,000 alerts | The alert names no case |
| One case lists the alert, and the alert names none, or another that does not list it | The alert names the case that lists it |
| The case the alert names lists it, and so do others | The others no longer list it |
| Several cases list the alert, and it names none of them | It stays in the case that linked it last, and the others no longer list it |
| The case that holds the alert by the rows above was merged into another | The case it was merged into lists the alert, and the alert names that one. This also moves an alert that was linked to a merged case, which an earlier release allowed. Where the other case does not exist or is full, an alert that the merged case lists stays there |

No link that either side recorded is dropped as long as the alert ends in one case. So
an alert whose `case_id` you had set to `null`, and which its case went on listing, is
in that case again: unlink it now, and both sides follow.

A case that gains or loses an alert this way shows it in its timeline as `alert_linked`
or `alert_unlinked` by `system`, with the reason in `detail.reason`. Every change is in
the audit log in the name of `system`, and the server log has a line for each alert:

```text
cases: alert alr_01ma9n5v4rfy7vfszshrazy6jk named case case_01ma9n7nqry0e0q83ywjdd6agt, which did not list it; case case_01ma9n7nqry0e0q83ywjdd6agt lists it now
```

A database without such alerts is read and not written, and nothing is logged.

`GET /v1/cases/{id}/suggestions` proposes alerts that share an entity with the alerts
already in the case. `window` sets how far around the case to look, `24h` by default.
For the case above it proposed the two alerts for the same address:

```json
{
  "alert": {
    "id": "alr_01ma9n5v4rfy7vfszshrazy6jk",
    "title": "4 failed sign-ins for 3 accounts from 203.0.113.80",
    "severity": "medium",
    "status": "open",
    "case_id": null
  },
  "shared": [{"kind": "ip", "value": "203.0.113.80"}],
  "score": 1
}
```

Link them with `{"alerts": ["alr_...", "alr_..."]}`.

The answer also has `total`, `partial` and `note`. `total` is how many alerts were
found; `items` holds the best `limit` of them (20 by default, at most 100). Trailgrep
looks through the alerts that fired in the window, newest first, up to 10,000 of them
(`TRAILGREP_CASES_SUGGEST_SCAN`, from 100 to 1,000,000). Alerts outside the window do
not count against that number, however many there are. When more alerts fired in the
window, `partial` is `true` and `note` says how many were looked through; ask for a
shorter `window`.

### Notes

A note is Markdown text. Editing a note keeps the earlier text, so the record shows
what was believed at each point:

```json
{
  "id": "note_01ma9n7nqrbw28dr98hepmd8zf",
  "author": "root2",
  "text": "Address belongs to a hosting provider, not an office.",
  "edited_at": "2026-12-20T12:01:15.000000Z",
  "edited_by": "root2",
  "history": [
    {
      "text": "Address belongs to a hosting provider. **Not** an office.",
      "author": "root2",
      "written_at": "2026-12-20T12:01:15.000000Z",
      "replaced_at": "2026-12-20T12:01:15.000000Z",
      "replaced_by": "root2"
    }
  ]
}
```

### Tasks

A task has a `text` and an optional `assignee`. Mark it done with `{"done": true}`; the
person and the time are recorded in `done_by` and `done_at`.

### Pins

A pin keeps a piece of evidence with the case. The kind of a pin follows from what you
send, so `kind` is optional:

| Send | `kind` | Keeps |
|---|---|---|
| `event` with the event itself, or `event_id` and `index` | `event` | A copy of the event. With `event_id`, the server looks the event up with your permissions and copies it. With `event`, the server looks for the same event under its `_id` and notes whether it found it |
| `query` and a `title` | `query` | The query text, to run again |
| `saved_query_id` | `saved_query` | A reference to the saved query, with a copy of its name and text |

```json
{"title": "Everything from the address", "query": "_type=okta:system client.ipAddress=203.0.113.80 | stats count() by eventType"}
```

A body with `kind` works as before. A body that holds nothing to pin, or the fields of
two kinds without a `kind`, is refused:

```json
{
  "error": {
    "code": "invalid_resource",
    "message": "a pin holds an event (`event` or `event_id`), a `query` or a `saved_query_id`; or say its kind: event, query, saved_query",
    "field": "kind"
  }
}
```

A pinned event is a copy. It stays in the case after the index has aged the event out,
which is why you pin the events your conclusion rests on.

Pin by `event_id` and `index` when you can. The server then reads the event from the
index itself, and the pin is known to be a stored event. An event sent under `event` is
known to be one only when it is exactly the event the server finds under its `_id`: as
a search returned it, with its `_id` and `_index`. A row that a query changed (`eval`,
`rename`, `fields`), an event edited by hand and an event that is past its retention
are kept as sent, and nothing more is known about them. That matters for who sees the
case, as the next section says.

#### Who sees a pin

A case does not widen what anyone may see. Each kind of pin follows the rule of the
thing it points at, when it is pinned and every time the case is read:

| Pin | To pin it | To read it |
|---|---|---|
| Event | With `event_id`, the event is looked up with your permissions, so you can pin only what you can search. If your role limits indexes, rows or fields, an event sent under `event` must be the event a search of yours returns; anything else is refused with status 400, because it could not be checked and the case would be hidden from you too | A reader whose data scope does not include the event in full does not see the case at all. For a reader with a limited data scope that also holds for a pinned event the server did not read from an index itself: a copy that was sent in may be a changed row or come from another index, so it cannot be checked against their role |
| Saved query | You must be able to see the saved query: it is yours, it is shared with the workspace, or it is shared with a role you hold, and your role may read saved queries. Otherwise the answer is 404, the same as for an id that does not exist | A reader who cannot see the saved query gets the pin without its name, text and id |
| Query | Anyone who can change the case | Everyone who can read the case. It is text you typed, like a note |

A pinned saved query that the reader may not see looks like this on the case page, in
the timeline and in the export:

```json
{
  "id": "pin_01JFZ3M0Q8R6Y5T4W3V2U1S0PB",
  "kind": "saved_query",
  "at": "2026-12-20T12:01:17.000Z",
  "pinned_by": "ana",
  "note": "",
  "hidden": true,
  "hidden_note": "Hidden by your role: this pin is a saved query that is not shared with you, or that no longer exists."
}
```

The reader learns that a saved query is pinned and who pinned it. They can remove the
pin. When the owner shares the saved query, the pin shows in full again; nothing has to
be pinned twice.

> **Warning** A pinned saved query that is deleted afterwards is hidden from everyone,
> because nobody can be checked against it any more. To keep a query with the case for
> good, pin it as a `query`.

#### Evidence integrity

When an event is pinned, the case records the SHA-256 of the event. The pin answers
with it. These are its main fields:

```json
{
  "id": "pin_01ma9n7nqrbesd82k7f9y38px1",
  "kind": "event",
  "event_id": "b7ad0a961e5a907a",
  "note": "The factor change the alert is about.",
  "pinned_by": "root2",
  "event": {
    "_time": "2026-12-20T11:56:00Z",
    "_type": "okta:system",
    "_id": "b7ad0a961e5a907a",
    "eventType": "user.mfa.factor.deactivate",
    "actor": {"alternateId": "alice@example.com"},
    "client": {"ipAddress": "203.0.113.80"}
  },
  "sha256": "1e89ec1a438aa741cffbfa349d23aa65355852d740c100878a0c3f919eaae1a6"
}
```

The hash is taken over the canonical JSON of the event, encoded as UTF-8: keys sorted,
no spaces between tokens, characters outside ASCII written as themselves. For the event
above that is this one line:

```text
{"_id":"b7ad0a961e5a907a","_time":"2026-12-20T11:56:00Z","_type":"okta:system","actor":{"alternateId":"alice@example.com"},"client":{"ipAddress":"203.0.113.80"},"eventType":"user.mfa.factor.deactivate"}
```

To check a copy yourself:

```python
import hashlib, json

canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
print(hashlib.sha256(canonical.encode("utf-8")).hexdigest())
```

The export prints the hash and says whether the copy in the case still matches it; see
"Export" below.

## Status and resolution

| Status | Meaning |
|---|---|
| `open` | New |
| `in_progress` | Someone is working on it |
| `resolved` | Finished. Needs a `resolution` |

A resolution is a sentence in your own words, not a choice from a list. Resolving
without one is refused:

```json
{
  "error": {
    "code": "invalid_resource",
    "message": "a resolved case needs a resolution: say in a sentence what was found and done",
    "field": "resolution"
  }
}
```

```json
{"status": "resolved", "resolution": "Factors reset for alice, address blocked at the identity provider."}
```

Reopening a case clears the resolution on the case and keeps the old one in the
timeline.

> **Note** Resolving a case does not close its alerts. In the run behind this page, the
> linked alert was still `open` after the case was resolved. Close the alerts with their
> own [resolution](alerts.md), which is what the noise report reads.

## Timeline

The timeline puts the alerts, status changes, notes, tasks and pins of a case in time
order. Each entry has a time, a kind (`alert`, `status`, `note`, `task` or `pin`), the
actor and a sentence:

```json
{
  "at": "2026-12-20T12:01:15.000Z",
  "kind": "note",
  "change": "note",
  "actor": "root2",
  "text": "Note: Address belongs to a hosting provider, not an office.",
  "ref": "note_01ma9n7nqrbw28dr98hepmd8zf"
}
```

An alert appears at the time it fired, not at the time it was linked, so the timeline
reads as the sequence of what happened and then what was done.

## Export

`GET /v1/cases/{id}/export?format=markdown` returns the case as a document:
`{"format", "filename", "content"}`. With `download=true` the answer is the file itself.
`format=json` gives the same content as data, with the keys `case`, `alerts`, `notes`,
`tasks`, `pins` and `timeline`.

The beginning of the Markdown export of the example case:

```text
# Password guessing against Okta from 203.0.113.80

| Field | Value |
|---|---|
| Case | `case_01ma9n7nqry0e0q83ywjdd6agt` |
| Status | resolved |
| Severity | high |
| Owner | unassigned |
| Opened | 2026-12-20T12:01:15.000Z by root2 |
| Resolved | 2026-12-20T12:01:15.000Z |

## Timeline

| Time (UTC) | What happened | Who |
|---|---|---|
| 2026-12-20T12:00:15.000Z | Alert fired: 203.0.113.80: password guessing followed by an MFA factor change (critical) |  |
| 2026-12-20T12:01:15.000Z | Case opened | root2 |
| 2026-12-20T12:01:15.000Z | Note: Address belongs to a hosting provider, not an office. | root2 |
| 2026-12-20T12:01:15.000Z | Task done: Reset alice's factors | root2 |
```

The same case exports to the same text every time, so you can keep exports under
version control or attach them to a ticket.

Every pinned event is printed with its hash. The export computes the hash of the copy
again and compares:

```text
1. Event at 2026-12-20T11:56:00.000Z, source `okta:system`
   Pinned 2026-12-20T12:01:15.000Z by root2.
   The factor change the alert is about.
   SHA-256 `1e89ec1a438aa741cffbfa349d23aa65355852d740c100878a0c3f919eaae1a6`, recorded when the event was pinned; this copy matches it.
```

When the copy was changed after it was pinned, the line says `THIS COPY DOES NOT MATCH
IT` and prints both hashes. An event pinned before hashes were recorded gets the hash
of its copy, marked as computed for the export.

### Text from outside stays text

Titles, notes, alert titles and pinned events can hold text that an attacker chose: a
user agent, a file name, a DNS name. In the Markdown export every value is printed as
plain text. It cannot add a heading, a table column, a link, an image or HTML to the
document:

| In a value | In the export |
|---|---|
| A pipe, a backtick, `*`, `_`, `#`, `[`, `]`, `~`, `$`, `{`, `}` or a backslash | Written with a backslash in front, so it shows as the character |
| The characters that start HTML or a character reference | Written as character references |
| A line that begins like a list item, a quote or a heading | The marker is escaped, so the line stays a line of text |
| A line break in a one-line value | A space |
| A control character or a character that reverses the reading direction | Its code point, for example U+202E, in angle brackets |
| An identifier or a rule id | A code span |
| A pinned event or a query | A fenced block, with a fence longer than any run of backticks inside |

Notes, the description and the resolution are printed line for line, as they were
typed. Markdown in a note is not rendered in the export; it shows as the characters.
`format=json` holds every value unchanged.

A web address in a value is printed as text. A viewer that turns bare addresses into
links will still do so.

## Merge two cases

When two cases turn out to be one investigation, merge them:

```json
{"source": "case_01ma9n7nqrd9j8ww4ysp004fw9"}
```

Sent to `POST /v1/cases/{id}/merge`, this moves the alerts, notes, tasks and pins of
the source case into the case in the path, together with its tags and history. The
target takes the higher of the two severities. The source case is kept, marked `resolved`, with `merged_into` pointing at
the target; the target lists it in `merged_from`.

The source case takes no alert after that. Linking one to it, here or by setting
`case_id` on the alert, is refused with 409 `conflict`: the message says where the case
went, and through this route `case_id` in the error is the id of that case. Link the
alert there. An alert can still be unlinked from a merged case.

```json
{
  "error": {
    "code": "conflict",
    "message": "case case_01ma9n7nqrd9j8ww4ysp004fw9 was merged into case_01ma9n7nqry0e0q83ywjdd6agt; link the alert there",
    "case_id": "case_01ma9n7nqry0e0q83ywjdd6agt"
  }
}
```

## Find cases

`GET /v1/cases` lists cases, newest first. Filters: `status`, `severity`, `owner` (or
`assignee`), `tag`, `q` for text in the title or the description, and `alert_id` to find
the case of an alert. A case that was stored without a status (one written into the
database by another program) is shown as `open` everywhere, and `status=open` lists and
counts it.

## Case figures

`GET /v1/cases/metrics` answers how the team is doing: how many cases were opened and
resolved in a period, what is open now, and how long resolving takes.

```bash
curl "http://127.0.0.1:8280/v1/cases/metrics?start=-30d" \
  -H "Authorization: Bearer $API_KEY"
```

The answer from the server code, with one case resolved after three hours and one still
open:

```json
{
  "window": {"start": "2026-11-20T15:02:16Z", "end": "2026-12-20T15:02:16Z"},
  "cases": 2,
  "merged": 0,
  "opened": 2,
  "resolved": 1,
  "open_now": {
    "total": 1,
    "by_status": {"open": 1, "in_progress": 0},
    "by_severity": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0}
  },
  "time_to_resolve": {"cases": 1, "median_seconds": 10800, "p90_seconds": 10800},
  "by_owner": [
    {"owner": "ben", "opened": 1, "resolved": 0, "open_now": 1, "median_seconds_to_resolve": null},
    {"owner": "ana", "opened": 1, "resolved": 1, "open_now": 0, "median_seconds_to_resolve": 10800}
  ],
  "by_resolution": [
    {"resolution": "Factors reset for alice, address blocked at the identity provider.", "cases": 1}
  ],
  "other_resolutions": 0,
  "partial": false,
  "note": null
}
```

| Field | Meaning |
|---|---|
| `opened`, `resolved` | Cases opened and cases resolved in the period |
| `open_now` | Cases that are not resolved at this moment, whenever they were opened |
| `time_to_resolve` | Over the cases resolved in the period: the median and the 90th percentile of the seconds from opened to resolved |
| `by_owner` | The same counts for each owner, most open cases first. `null` is unassigned |
| `by_resolution` | Cases resolved in the period for each resolution. A resolution is free text, so cases are grouped when their sentence is the same apart from letter case and spacing. The 20 most common are listed; `other_resolutions` counts the rest |
| `merged` | Cases that were merged into another case. They are left out of every other figure |

The period is the last 30 days unless you pass `start` and `end`, in the forms the
query API takes (`-7d`, `-2w`, an RFC 3339 time, `now`). `start=all` counts from the
first case. The call needs `cases:read`, and it counts only the cases you may see.

The figures are made of the newest cases, at most 20,000 of them
(`TRAILGREP_CASES_METRICS_SCAN`, from 100 to 1,000,000). When there are more cases than
that, `partial` is `true` and `note` says how many were read, and the app prints that
sentence under the figures. Every figure is then of the cases that were read: a case
opened before them is in none of the figures, also when it is still open or was resolved
in the period. Raise the setting to count them. The cases are read for each call, so a
larger number takes time and memory in proportion.

## Parameters that are not known

Every case route refuses a query parameter or a body field it does not know. The error
names it and lists what the route accepts:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "state is not a query parameter of this route; it accepts: status, severity, owner, assignee, tag, q, alert_id, limit, cursor.",
    "field": "state",
    "accepted": ["status", "severity", "owner", "assignee", "tag", "q", "alert_id", "limit", "cursor"]
  }
}
```

## Delete a case

`DELETE /v1/cases/{id}` removes the case. Its alerts are unlinked, not deleted.

## Limits

| Limit | Value |
|---|---|
| Alerts in one case | 2,000 |
| Notes | 1,000, each at most 50,000 characters |
| Tasks | 500 |
| Pins | 200, each at most 256 KiB |
| Tags | 50 |

- A case has three statuses and no custom fields. Use tags for your own categories.
- There are no case templates and no automatic case creation from a rule. Open a case
  from the alert, or let a [sink](../detections/sinks.md) create a ticket in your own
  system.
- A case has no access list of its own. Everyone with `cases:read` whose data scope is
  not limited reads every case. A caller with a limited data scope sees a case only when
  they may see every linked alert and every pinned event in full; any other case answers
  404. See [Data scope](../admin/data-scope.md). A pinned saved query follows its own
  sharing and is hidden pin by pin, as described under Pins.
- Files cannot be attached. Pin events and queries, and link outside documents in
  notes.
- The case figures read the newest 20,000 cases, or the number set with
  `TRAILGREP_CASES_METRICS_SCAN`. With more, `partial` is `true` and `note` says how
  many were read.
- The hash of a pinned event shows that the copy in the case is the one that was
  pinned. It is stored in the case next to the copy, so it does not protect against
  someone who can change both.
