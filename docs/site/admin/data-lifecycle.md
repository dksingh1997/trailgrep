---
title: Data lifecycle
description: Set how long an index keeps events, place a legal hold, delete the events that match a filter and cap what is ingested in a month, and know what takes effect at once and what the search engine does later.
order: 10
---

# Data lifecycle

Four controls decide how long data stays and how much comes in:

| Control | What it does | Request |
|---|---|---|
| Retention | The search engine removes events older than a number of days, per index | `PATCH /v1/indexes/{name}` |
| Legal hold | Nothing in the index is removed, by anyone, until the hold is released | `POST /v1/indexes/{name}/legal-hold` |
| Delete matching events | Remove the events of one index that match a filter, for an erasure request or a leaked secret | `POST /v1/indexes/{name}/deletions` |
| Ingest budget | A ceiling on the GB ingested in a calendar month, with warnings and an optional pause | `PUT /v1/usage/budget` |

All four are for administrators. Each change is written to the
[audit log](audit.md) with who made it and why.

## The shortest example

Keep the events of the index `identity` for 90 days. The index kept everything before,
so this removes data, and the request must repeat the name of the index in `confirm`:

```bash
curl -X PATCH http://127.0.0.1:8280/v1/indexes/identity \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"retention_days": 90, "confirm": "identity"}'
```

The server code answered 200 (the size and time span of the index are left out here):

```json
{
  "name": "identity",
  "retention_days": 90,
  "retention_engine_days": 90,
  "retention_applied": true,
  "retention_applied_at": "2026-12-24T12:00:00Z",
  "legal_hold": {"on": false, "reason": null, "reference": null, "by": null, "at": null, "until": null},
  "applied": true
}
```

`applied: true` means the search engine was asked, read back, and holds 90 days now.

> **Note** The examples on this page were run on 24 December 2026 through the server
> code with the in-memory test engine: an index named `identity` with twelve Okta
> sign-in events of three people. No HTTP socket was opened and no search engine was
> running. The requests the search engine receives for retention and for deletions
> (reading and changing its index configuration, creating and listing delete tasks,
> reading its index files) were measured against a Quickwit 0.9.3 node. The query text
> inside a delete task, with its time range, follows the Quickwit 0.9 documentation.
> The integration test `tests/lifecycle/test_lifecycle_live.py` runs this page's flow
> against a Quickwit 0.9.3 node.

## Retention

Retention is set for each index: a whole number of days from 1 to 36,500, or `null` to
keep events for ever.

| Request | Body | Answer |
|---|---|---|
| `PATCH /v1/indexes/{name}` | `{"retention_days": 90, "confirm": "<index name>"}` | 200, the index with `applied` and, when something needs saying, `notes` |
| `POST /v1/indexes` | `{"name": "netflow", "retention_days": 30}` | 201, the index |
| `GET /v1/indexes` | | `{"items": [...], "next": null}`, each index with the fields below |

What an index shows about its retention:

| Field | Meaning |
|---|---|
| `retention_days` | The period that was asked for. `null`: keep for ever |
| `retention_engine_days` | The period the search engine holds now. `null`: it keeps everything |
| `retention_applied` | `true` when the engine enforces `retention_days`. `false` while a change has not reached the engine, and while a legal hold suspends the period. `null` when no period was ever set through this API |
| `retention_applied_at` | When the engine last took a change |

Rules:

- **A shorter period deletes data, so it needs `confirm`.** When the new period is
  shorter than the one in force, or the index kept everything before, the request must
  carry `confirm` equal to the name of the index. Without it the answer is 400
  `confirm_required` and nothing changes. A longer period, and `null`, need no `confirm`.
- **The change is in the engine when the request answers.** The server reads the index
  configuration from the engine, writes it back with the new period, and reads it
  again. If the engine refuses or cannot be reached, the period is saved, the answer
  has `applied: false` with the reason in `notes`, and the server tries again every
  minute until it succeeds.
- **Once a day the server compares every index with the engine** and puts back a period
  that was changed behind its back, for example with the engine's own API.
- **An index whose period was never set here is left alone.** A connection may have
  created it with its own period. `retention_engine_days` still shows what the engine
  holds.
- **A restore never cuts a period back.** The databases of a backup hold the period
  as it was when the backup was written. Where the engine keeps events longer than
  that when the restored server starts, because the period was made longer or taken
  off since, the engine's period stays in force and becomes `retention_days`. The
  index shows what the backup asked for as `retention_restored` (`days`,
  `engine_days`, `restored_at`, `backup`), the health answer lists it as
  `retention_restored`, and the audit event `index.update` records it. To get the
  shorter period, set it, with `confirm` as for any shorter period; that also ends
  the notice. Until the server has made this comparison, it removes no old event.
- The audit event `index.update` records the old and the new period.

Retention counts from the time of the event (`_time`). With the built-in engine, the
default, the server applies it once an hour and removes the events that are past the
period. Quickwit applies it once a day and removes whole index files, so an event can
stay searchable somewhat longer than the period. On no engine is an event removed
before its period is over. More on where other kinds of data live is in
[Retention and deletion](../operations/retention-and-deletion.md).

## Legal hold

A legal hold says: nothing in this index may be removed until someone releases the
hold. Place one when a litigation notice, a regulator or an investigation requires
data to be preserved.

```bash
curl -X POST http://127.0.0.1:8280/v1/indexes/identity/legal-hold \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"reason": "Litigation notice received 24 December", "reference": "MATTER-2026-17", "until": "2027-06-30T00:00:00Z"}'
```

```json
{
  "name": "identity",
  "legal_hold": {
    "on": true,
    "reason": "Litigation notice received 24 December",
    "reference": "MATTER-2026-17",
    "by": "morgan",
    "at": "2026-12-24T12:00:00Z",
    "until": "2027-06-30T00:00:00Z"
  },
  "retention": {"days": 90, "engine_days": null, "applied": true}
}
```

| Field of the request | Required | Meaning |
|---|---|---|
| `reason` | Yes | Why, in a sentence of at most 500 characters. It is written to the audit log |
| `reference` | No | A case or matter number, at most 200 characters |
| `until` | No | A date in the future on which the hold is to be reviewed. The hold does **not** end on that date |

Release it with a reason, in the body or as `?reason=`:

```bash
curl -X DELETE http://127.0.0.1:8280/v1/indexes/identity/legal-hold \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"reason": "Matter closed"}'
```

```json
{
  "name": "identity",
  "legal_hold": {"on": false, "reason": null, "reference": null, "by": null, "at": null, "until": null},
  "retention": {"days": 90, "engine_days": 90, "applied": true}
}
```

### What a hold blocks

| While the hold is on | What happens |
|---|---|
| The engine's retention | Removed from the engine when the hold is placed, so the engine keeps every event. `retention.engine_days` is `null` in the answer. Put back when the hold is released |
| `DELETE /v1/indexes/{name}` | Refused with 409 `legal_hold` |
| `POST /v1/indexes/{name}/deletions`, preview or real | Refused with 409 `legal_hold` |
| Removing the demo data, `DELETE /v1/demo` or `trailgrep demo --remove`, while one of the demo's own indexes is held | Refused with 409 `legal_hold`. Nothing of the demo is removed |
| `PATCH /v1/indexes/{name}` with a new `retention_days` | Saved, not applied: `applied` is `false` and `notes` says why. The new period reaches the engine when the hold is released |
| A second `POST /v1/indexes/{name}/legal-hold` | Refused with 409 `legal_hold`. Release and place again to change the reason |
| The daily comparison with the engine | Removes a retention period that someone put back in the engine |
| An index made again under the same name, by a connection, by `POST /v1/indexes` or, for a built-in index, by the start of the server | Made without a retention period, whatever period was asked for. The hold stays on |

A 409 `legal_hold` answer carries the hold, so the caller sees who placed it and why:

```json
{
  "error": {
    "code": "legal_hold",
    "message": "The index identity is under legal hold since 2026-12-24T12:00:00Z, so no event in it can be deleted. Release the hold first (DELETE /v1/indexes/identity/legal-hold) if it no longer applies.",
    "index": "identity",
    "legal_hold": {
      "on": true,
      "reason": "Litigation notice received 24 December",
      "reference": "MATTER-2026-17",
      "by": "morgan",
      "at": "2026-12-24T12:00:00Z",
      "until": "2027-06-30T00:00:00Z"
    }
  }
}
```

Everyone who can see the index sees the hold: `GET /v1/indexes` shows `legal_hold` as
`{"on", "reason", "reference", "by", "at", "until"}` for each index.

A hold is kept in two places: in the record of the index, in `trailgrep.db`, and as
a mark with the index itself, in its settings, where the events are. The built-in
engine writes the mark when the hold is placed and takes it off when the hold is
released, for an index in a folder and in a bucket alike, and while an index carries
it the engine removes nothing from that index, whoever asks: no old event, no
matching event and not the index. So a hold outlives the databases. When they are
restored from a backup that was written before the hold, or replaced, the server
finds the mark before it removes anything, puts the hold back into the record with
the reason, the reference, the person and the time it was placed with, and writes
the audit event `index.hold` with `recovered: true`. A request that reaches the
index before that (its deletion, a deletion of its events, a second hold, a release)
meets the hold as well. If the engine cannot say whether an index carries a mark,
such a request answers 503 `hold_unknown` and nothing is removed. If the mark cannot
be written when a hold is placed, the hold is recorded, the answer says so in
`notes`, and the mark is written within a minute. A release needs the engine: when
the mark cannot be taken off, the release answers 503 `hold_unknown` and the hold
stays.

Quickwit keeps no such mark. There a hold is known to the databases alone, and one
that was placed after a backup is not known after a restore of that backup:
`trailgrep restore` says so, and the hold has to be placed again. The events are
still there at that point, because a restore never cuts a retention period back
(see "Retention" above), and a hold removes the period of its index. A hold that was
released after the backup is back after a restore, and is released again.

The built-in indexes can be held too, under their names `_audit`, `_usage` and
`_detections`. Placing a hold writes the audit event `index.hold`, releasing one
`index.hold_release`, each with the person, the time and the reason; the release also
names who placed the hold and since when.

A request that is refused because of a hold is in the audit log as well: the event
`access.denied` with the outcome `denied`, who sent it, the request, the index and the
code `legal_hold`. So the log shows who tried to remove held data, and when.

If the answer to placing a hold has `notes`, read them: the hold is recorded and
deletions are refused, but the engine could not be told to stop its retention, so it
still removes old events until the server's next attempt succeeds.

A hold outlives its index. When the search engine loses an index, or is replaced by an
empty one while the store is kept, the record of the index is still there with its
hold. Whatever makes an index of that name again reads the record first, with the same
lock on the index that a hold takes, and makes the index without a retention period:
the engine is never given a period for a held index, not even until the next
comparison. A period that was set for the index through the API and is not under hold
is used in the same way, in place of the period a connection asks for.

### A hold and another request at the same moment

For one index, these take turns: placing and releasing a hold, deleting the index,
creating it, deleting matching events, the removal of old events, and every change of
its description or retention. Removing the demo data takes the turn of each of the
demo's own indexes before it removes anything. One of them decides at a time, and it
reads the index's record again when its turn comes. This holds between the threads of
one server process and between the server processes that share a data directory. So a
hold that answered 200 is in force from that moment, whatever was sent together with
it:

| Sent at the same moment | The hold | The other request |
|---|---|---|
| `DELETE /v1/indexes/{name}`, and the deletion is first | 404 `not_found`. The index is gone and no hold is recorded | 200 |
| `DELETE /v1/indexes/{name}`, and the hold is first | 200 | 409 `legal_hold`. The index and its events are kept |
| `DELETE /v1/demo` for a demo index, and the removal is first | 404 `not_found`. The index is gone with the demo | 200 |
| `DELETE /v1/demo` for a demo index, and the hold is first | 200 | 409 `legal_hold`. The whole demo is kept |
| `PATCH /v1/indexes/{name}` with a description or `retention_days` | 200 | 200. The hold stays. A new period is saved and reaches the engine when the hold is released |
| `DELETE /v1/indexes/{name}/legal-hold` and a `PATCH` | 200. The hold stays released | 200. A new period is in the record and in the search engine afterwards, whichever of the two was first |
| `DELETE /v1/indexes/{name}/legal-hold` twice | 200 for one of them, with one `index.hold_release` in the audit log | 409 `no_legal_hold` |

A hold never answers 200 for an index whose deletion also answered 200, and a change of
another setting never removes a hold or puts a released one back. A retention period
that was saved while the hold was on, or at the moment it is released, is in the record
and in the search engine once both requests have answered: the release never writes
back an older copy of the record. An index that is created under a name whose record
is still held, because the index was removed in the search engine itself, is held from
its first event.

A request waits for its turn for up to 30 seconds. Then it answers 503 `index_busy`:
nothing was changed and nothing was sent to the engine, so send it again. A deletion of
matching events that got this answer is listed as `failed` with a note that says so,
and hides no event. No delete request is sent for it later either: the once-a-minute
check looks at a deletion again when its own turn comes, and sends only for one that
is still pending. Set `TRAILGREP_INDEX_GATE_WAIT_SECONDS` (0 to 3600; 0 does not
wait) where the deletion of a very large index takes longer than that.

The check can also be first. A deletion is stored, and its events are hidden, before
its request takes its turn, and the once-a-minute check may send the delete request
while the request is still waiting. That deletion is not listed as `failed`, whatever
stops its request afterwards: the turn of the request does not come in time, a hold is
placed, or the search engine refuses the delete request the request sends itself. In
the first two cases the request answers 201 with the deletion as it stands, which is
`pending`, and the `events.delete` it writes has `sent_by_check: true`. In the third
it answers 502 `deletion_unconfirmed`, as for any delete request that the search
engine did not confirm: the events stay hidden and the check goes on with the
deletion. A deletion that the check ended in the meantime, because the index is gone
or nothing is left to remove, stays `applied`.

409 `index_changed` means that the record of the index was changed by something that
does not take turns, for example a server of an older version during an upgrade, while
this request was deciding. Nothing was written. Read the index and repeat the request.

The turns are kept with one empty lock file for each index, in the folder
`.index-gates` beside the server's database. Leave the files where they are; they hold
no data and a backup does not need them. A server process that stops or is killed gives
its turn back at once. On a system without POSIX file locks, which is Windows, the
turns hold inside one server process only: run one server process for a data directory
there.

## Delete matching events

Use this for a privacy erasure request, or to remove a secret that was logged by
mistake. It works in two steps: a preview that counts and shows, then the deletion,
which must repeat the count.

### Step 1: preview

```bash
curl -X POST http://127.0.0.1:8280/v1/indexes/identity/deletions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query": "actor.alternateId=\"dana@example.com\"", "dry_run": true}'
```

The server code answered 200 (three of the four sample events are left out here):

```json
{
  "index": "identity",
  "query": "actor.alternateId=\"dana@example.com\"",
  "start": null,
  "end": "2026-12-24T12:10:01Z",
  "count": 4,
  "already_pending": 0,
  "samples": [
    {
      "_time": "2026-12-24T11:00:00Z",
      "_id": "evt-0000",
      "_type": "okta:system",
      "eventType": "user.session.start",
      "actor": {"alternateId": "dana@example.com", "displayName": "dana"},
      "client": {"ipAddress": "203.0.113.20"},
      "outcome": {"result": "SUCCESS"},
      "_index": "identity"
    }
  ],
  "copies": {"alerts": 0, "detections": 0, "cases": 0, "events_checked": 0, "complete": true},
  "engine_query": "(_all:\"dana example com\" AND actor.alternateId:[dana@example.com TO dana@example.com]) AND _time:[* TO 1798114201}",
  "dry_run": true
}
```

| Field of the request | Meaning |
|---|---|
| `query` | A filter in the query language, without `_index` and without stages (`\| stats ...`). Required |
| `start`, `end` | Limit the deletion to events with `_time` in this range. Times as in a search: `-30d`, an RFC 3339 time, epoch seconds. `end` defaults to the moment of the request and is never later: events that arrive afterwards are not deleted |
| `dry_run` | `true` for the preview. Nothing is deleted |
| `reason` | Why. Required for a real deletion; written to the audit log |
| `confirm` | The count the preview returned. Required for a real deletion |

`samples` holds up to five of the matching events, newest first. `copies` is explained
under "Copies in alerts and cases" below. `engine_query` is the request the search
engine will receive. It carries the time range, as `_time` in epoch seconds: the engine
uses the time range of a delete task itself only to choose which index files it
rewrites, so the range has to be part of the filter. `already_pending` counts matching
events that an earlier deletion of this index already hides; they are not counted again.

### Step 2: delete

```bash
curl -X POST http://127.0.0.1:8280/v1/indexes/identity/deletions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query": "actor.alternateId=\"dana@example.com\"", "reason": "Erasure request ER-88", "confirm": 4}'
```

The answer is 201 with the deletion: the fields of the preview, plus

```json
{
  "id": "del_01makzaje0en0g9ykzgpy3n5vz",
  "reason": "Erasure request ER-88",
  "count": 4,
  "state": "pending",
  "opstamp": 1,
  "rounds": 1,
  "created_at": "2026-12-24T12:10:00Z",
  "created_by": "morgan",
  "applied_at": null,
  "note": null,
  "attempts": 0,
  "stuck": false
}
```

`attempts` and `stuck` are explained under "When the engine does not confirm a
deletion" below.

If the number of matching events changed since the preview, the answer is 409
`confirm_mismatch` with the count now, and nothing is deleted. Preview again.

### What is immediate and what the engine does later

**At once:** the events are gone from every search. The same search that showed three
people before now shows two:

```query
_index=identity | stats count() as events by actor.displayName
```

```text
actor.displayName  events
lee                4
sam                4
```

This holds for every caller, whatever their role and data scope, and for the search
page, `POST /v1/query`, the histogram, exports, background query jobs, "show
surrounding events", autocomplete and the field sidebar.

**Later:** the search engine removes the events from its storage. The built-in engine,
the default, removes them before the request returns.
Quickwit applies a
deletion only to index files that are no longer being merged, which by default is
48 hours after they were written. Until then the events are still in the engine's
storage and are left out of every query by the server. The deletion is `pending` during
that time and becomes `applied` when the engine reports that every index file that
existed at the time of the deletion has had it applied. The server checks once a
minute.

```bash
curl http://127.0.0.1:8280/v1/indexes/identity/deletions -H "Authorization: Bearer $API_KEY"
```

returns `{"items": [...], "next": null}`, newest first, each item as above. States:

| `state` | Meaning |
|---|---|
| `pending` | Hidden from every query; the engine has not removed the events from all its files yet. `progress` shows `{"splits", "splits_done"}` once the server has looked |
| `applied` | The engine has removed them. `applied_at` says when |
| `failed` | The engine turned the request down before it did anything: it answered 400, 401, 403, 404 or 405. Nothing is hidden and nothing was deleted; `note` says why |

A deletion whose index is deleted meanwhile becomes `applied`, with a `note` that says
so.

### When the engine does not confirm a deletion

The engine can fail to answer, lose its answer, or fail while it removes the events.
The server then cannot tell whether the events are gone. On the built-in engine none
or all of them are, because a deletion there is one step: one commit record takes
every matching event out. The events are never shown again on a guess:

- The request answers 502 `deletion_unconfirmed`. The error carries `deletion_id` and
  `index`, and its message says to follow the deletion with
  `GET /v1/indexes/{name}/deletions`.
- The deletion is stored as `pending`, and its events are hidden from every query.
  Do not make the deletion again: the same request finds nothing left to delete and
  answers 409.
- Once a minute the server counts what is left. When a complete count is zero, the
  deletion becomes `applied`. Otherwise the server sends the request again.
- `attempts` counts the requests in a row that the engine did not confirm, and `note`
  has the last reason.
- After 5 such requests the deletion has `stuck: true`. It stays hidden, the health
  answer and Home list it as `deletion_stuck` for a caller who reads the whole index,
  and the request is sent again once an hour.

The built-in engine does not confirm a deletion in three cases, and its message says
which: the index is damaged, another writer rewrote the index while the deletion ran,
or the index was deleted and created again while the deletion waited.
[The chunk engine](../operations/chunk-engine.md) explains the first two. A pending
deletion follows the name of its index: its events are hidden and removed in an index
that was deleted and created again under the same name too.

Events that match the filter and were ingested late, after the engine took the
request but with an event time before `end`, are covered too: when the first pass is
done and such events remain, the server sends a further request (`rounds` goes up) and
keeps hiding them meanwhile.

### A deletion that was pending in a backup

The databases of a backup hold every deletion as it was when the backup was written.
A deletion that was `pending` then may have been `applied` since, and then the events
that match it now came in afterwards and are new events. So a restore never sends
such a deletion again by itself. `trailgrep restore` marks every pending deletion of
the backup as waiting, in the databases it restores, and says how many there are:

```json
{
  "id": "del_01JG4Z0V7M8K2Q5R9T3W6X1Y4B",
  "state": "pending",
  "restored": {"at": "2026-12-24T11:00:00.000000Z", "backup": "trailgrep-backup.tar.gz"},
  "would_remove": 7,
  "note": "This deletion was pending in the backup the server was restored from ..."
}
```

- The matching events stay hidden from every query, as they were: showing them would
  be a guess too. No delete request is sent.
- Once a minute the server counts what the deletion would remove now and shows it as
  `would_remove`. When a complete count is zero, or the index is gone, the deletion
  becomes `applied`: that removes nothing.
- The health answer and Home list it as `deletion_waiting` until someone answers it.
- To see what it would remove, send its id as `again` with `dry_run`:
  `{"again": "del_...", "dry_run": true}` to `POST /v1/indexes/{name}/deletions`.
- To send it, send `again`, a `reason` and `confirm` with that count. It is then a
  pending deletion like any other, and its delete request leaves within a minute. A
  legal hold refuses this with 409 `legal_hold`.
- To end it without deleting anything, send `again`, a `reason` and `keep: true`. The
  deletion becomes `failed` with a note, and the events that match are shown again.

Both answers need `events:delete` and are audited (`events.delete_again`,
`events.delete_kept`). A deletion that is made on the restored server is not held
back.

### Filters that can be used

A deletion must remove exactly the events its preview counted. So the filter has to be
one the search engine answers by itself, with no second check by the server:

| Works | Example |
|---|---|
| A field equal to a value | `actor.alternateId="dana@example.com"`, `status=500` |
| A comparison | `status>=500` |
| A word or a quoted phrase anywhere in the event | `"AKIAIOSFODNN7EXAMPLE"` |
| A field that is present | `user.name=*` |
| These joined with `and`, `or`, `not` and parentheses | `user.name=dana not eventName=GetObject` |

| Refused | Code | Why |
|---|---|---|
| A wildcard inside a value (`eventName=Console*`) | 400 `unsupported_filter` | The engine's delete request has no form for it |
| A word inside one field (`actor.alternateId:dana`) on the `lean`, `compact` and `slim` index profiles | 400 `inexact_filter` | Those profiles keep no words per field, so the server checks each hit after the engine. A deletion cannot do that |
| Any term on a field outside `ecs.*` on the `slim` index profile, such as `user.name=dana` or `status>=500` | 400 `inexact_filter` | That profile keeps a value column for the normalized `ecs.*` fields only, so the server checks each hit after the engine. A deletion cannot do that. A word anywhere in the event and a filter on an `ecs.*` field work as they do on `compact` |
| Stages, subqueries, `_index` | 400 `unsupported_filter` | The index is in the path; a deletion is a filter |
| Every event (`*`) without `start` or `end` | 400 `invalid_request` | Delete the index instead, or give a time range |
| A filter the engine counts differently in its delete form | 409 `filter_mismatch` | The server counts the events three ways before it accepts a deletion. If the counts differ, nothing is deleted |

### Copies in alerts and cases

An alert stores sample events at the time it fired, and a case can pin an event. Those
are copies outside the index. A deletion does **not** remove them. The preview and the
deletion count them in `copies`:

| Field | Meaning |
|---|---|
| `alerts` | Alerts whose stored sample events include one of the deleted events |
| `detections` | Detection records, which are what a rule stored when it fired, that include one of them |
| `cases` | Cases with a pinned copy of one of them |
| `events_checked`, `complete` | How many of the matching events were compared, and whether everything was looked at. At most 10,000 events and 5,000 alerts, detection records and cases each are compared; beyond that `complete` is `false` |

When a count is above zero, open those alerts and cases and decide what to do with
them: close and delete the case, or record why the copy is kept.

## Ingest budget

A budget is a ceiling on the GB ingested in a calendar month (UTC). It exists so that
the bill has a known upper bound.

```bash
curl -X PUT http://127.0.0.1:8280/v1/usage/budget \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"monthly_gb": 500, "warn_at": [0.8, 1.0], "on_exceed": "pause"}'
```

The server code answered 200, the same body `GET /v1/usage/budget` returns:

```json
{
  "budget": {
    "monthly_gb": 500.0,
    "warn_at": [0.8, 1.0],
    "on_exceed": "pause",
    "budget_sink_id": null,
    "connection_caps": []
  },
  "version": 1,
  "month": "2026-12",
  "month_to_date_gb": 412.0,
  "projected_gb": 543.3,
  "used_fraction": 0.824,
  "state": "warning",
  "thresholds": [
    {"at": 0.8, "gb": 400.0, "crossed": true, "crossed_at": "2026-12-24T12:11:00Z"},
    {"at": 1.0, "gb": 500.0, "crossed": false, "crossed_at": null}
  ],
  "paused_connections": [],
  "pause_unavailable": false,
  "connection_caps": [],
  "checked_at": "2026-12-24T12:11:00Z"
}
```

| Field of the request | Default | Meaning |
|---|---|---|
| `monthly_gb` | | GB for a calendar month. 1 GB is 1,000,000,000 bytes, as on the usage page. `null` removes the monthly budget |
| `warn_at` | `[0.8, 1.0]` | Fractions of the budget that are announced, at most ten |
| `on_exceed` | `notify` | `notify`: announce only. `pause`: also pause every active connection when the budget is reached |
| `budget_sink_id` | `null` | The alert destination that is told; `GET /v1/sinks` lists them |
| `connection_caps` | `[]` | `[{"connection_id": "...", "daily_gb": 20}]`: a daily ceiling for single connections |

`PUT` replaces the whole budget: a field that is left out goes back to its default.

Because of that, a change is made from a budget you read: read it, change one part and
send every part back. Send the `version` of the answer you read along with it. The
budget is then replaced only while it is still at that version. If someone else saved
it in between, the answer is 409 `version_conflict` with `expected` and `actual`, the
same answer [the other settings give](../api/idempotency.md#concurrent-changes), and
nothing is stored, announced or paused: read the budget again and make the change on
what is there now. `version` is 0 while no budget was ever saved, so `"version": 0`
sets the first budget only if nobody else did. Without `version` the budget replaces
whatever is there. The Usage page and `trailgrep usage budget set` and `clear` send
the version they read; when it is no longer the current one they say that someone
else changed the budget and save nothing.

In the answer, `month_to_date_gb` comes from the usage counters the
[usage page](../operations/usage-and-cost.md) reads. `projected_gb` is the month to
date scaled to the length of the month, the same projection Home shows. `state` is
`ok`, `warning` (the lowest threshold is reached) or `exceeded`.

### When a threshold is crossed

The server compares usage with the budget once a minute. Each threshold is announced
once in a month:

- an audit event `budget.threshold` with the figures;
- an item for the health page and Home (the last section, Limits, says where it shows);
- a notification through `budget_sink_id`, when one is set. It is sent directly: the
  destination's routing rules, digest and rate limit do not apply to it.

A new month starts from nothing and every threshold can be announced again.

### Pausing

With `on_exceed: "pause"`, reaching the budget pauses every active connection, the
same way `POST /v1/connections/{id}/pause` does, and writes the audit event
`budget.pause` with the connections it paused. **No data is dropped silently:**

- A paused connection that reads a bucket, a queue or a vendor API keeps its position
  and catches up from there when it is resumed. The data waits at the source. Mind the
  source's own retention: a vendor API that keeps seven days of logs loses what is
  older than that by the time the connection resumes.
- A paused push connection (HTTP event collector and the other push endpoints) refuses
  events with status 503 and the code `paused`. The sender has to keep and retry them.
  A sender that does not retry loses those events, so check what yours does before
  choosing `pause`.

The connections are resumed, with the audit event `budget.resume`, when the next
month begins or when the budget is raised above what was used (the `PUT` resumes them
before it answers). A connection that was paused by hand before the budget was reached
is not resumed by the budget. A connection that somebody resumes by hand while the
budget is used up stays resumed for the rest of the month.

If the connections service is not running, nothing can be paused. The answer then has
`pause_unavailable: true`, the audit event `budget.pause` has the outcome `failure`,
and the notification says that the connections are still collecting.

### Daily caps for single connections

A cap pauses one connection for the rest of the UTC day once it has ingested
`daily_gb`, and resumes it the next day. `connection_caps` in the answer shows
`today_gb`, `state` (`ok`, `exceeded` or `unknown`) and `paused` for each cap. The
audit event is `budget.cap`.

Usage is counted for each index and source type, not for each connection. A cap
therefore works when its connection is the only one that writes its source type to its
index. When two connections share both, the state is `unknown` and the cap pauses
nothing.

## Permissions

| Request | Permission |
|---|---|
| `GET /v1/indexes` | `indexes:read` |
| `GET /v1/indexes/{name}/deletions` | `indexes:read`, and the caller must be able to read the whole index |
| `PATCH /v1/indexes/{name}` (retention) | `settings:write` |
| `POST` and `DELETE /v1/indexes/{name}/legal-hold` | `indexes:hold` |
| `POST /v1/indexes/{name}/deletions` with `dry_run` | `settings:write` or `events:delete`, and the caller must be able to read the whole index |
| `POST /v1/indexes/{name}/deletions` | `events:delete`, and the caller must be able to read the whole index |
| `GET /v1/usage/budget` | `usage:read` |
| `PUT /v1/usage/budget` | `settings:write` |

`indexes:hold` and `events:delete` are separate permissions so that placing a hold and
deleting events can be given to fewer people than other settings. A server whose
permission list does not have them asks for `settings:write` instead. Among the
built-in roles only `admin` holds any of the three; see
[Roles and permissions](roles-and-permissions.md).

A caller whose [data scope](data-scope.md) hides part of the index, through a
restriction filter, through masked fields or because the index is outside the role's
indexes, cannot delete from it: the answer is 403. A deletion would otherwise remove
events its author cannot see.

The preview is refused for that caller in the same way. Both are refused before
anything is counted, and the answer is the same whatever the filter matches: a count,
or a refusal only where hidden events match, would tell the caller that those events
exist.

The list of an index's deletions follows the same rule, because a deletion keeps its
filter and how many events of the whole index it matched:
`GET /v1/indexes/{name}/deletions` answers 403 for a caller whose roles hide rows or
fields of the index, whether or not anything was deleted. A deletion that does not
finish (`deletion_stuck`) is listed in the health answer and on Home only for a
caller who reads the whole index it was made in.

The same caller sees the index in `GET /v1/indexes` with figures of their own. Under a
restriction filter `events`, `earliest_at` and `latest_at` are counted by searches run
as the caller, `size_bytes` is null and `pending_deletion_events` is 0.

## Audit events

| Action | When | Detail |
|---|---|---|
| `index.update` | Retention or description changed | `changed`, `before` and `after` with the old and the new `retention_days`; `detail`: `retention_in_force`, `applied`, `legal_hold` |
| `index.hold` | Hold placed | `reason`, `reference`, `until`, `retention_days`; `mark: false` when the engine could not keep the mark of the hold with the index. For a hold that the index carried the mark of and the databases did not know (after a restore): `recovered: true`, `held_since`, `held_by`, `why`, written by the system |
| `index.hold_release` | Hold released | `reason`, `held_since`, `held_by`, `hold_reason`, `reference` |
| `events.delete_preview` | Preview | `query`, `start`, `end`, `count` |
| `events.delete` | Deletion created | `deletion_id`, `query`, `start`, `end`, `count`, `reason`, `copies`; `recovered` and `asked_at` when it was written late; `sent_by_check` when the once-a-minute check sent the delete request while the request was waiting for its turn |
| `events.delete_applied` | The engine has removed the events | `deletion_id`, `query`, `count`, `rounds` |
| `events.delete_again` | A deletion that waited since a restore was sent again | `deletion_id`, `query`, `start`, `end`, `count`, `reason`, `restored_at`, `backup` |
| `events.delete_kept` | A deletion that waited since a restore was ended without a delete request | The same |
| `budget.update` | Budget changed | `from`, `to` |
| `budget.threshold` | A threshold was crossed | `threshold`, `month`, `month_to_date_gb`, `monthly_gb`, `projected_gb` |
| `budget.pause`, `budget.resume`, `budget.cap` | Connections paused or resumed | The connection ids |

One request leaves one `index.update`. A hold and its release leave their own event
and, beside it, one `index.update` for the change of the stored index record, whose
`detail` says `legal_hold: placed` or `released`. The first change of an index that
the server has stored nothing about also leaves one `index.create`.

Every deletion that hides or removes events has its `events.delete`, with the person
who asked and the reason. The request writes it once the search engine has the delete
request. If the server stops before that, or the audit log cannot be written at that
moment, the deletion still goes on, because it is stored. The check that runs once a
minute then writes the event:

- its detail has `recovered: true` and `asked_at`, the time the deletion was asked for;
- its actor is the one who asked, without the address and the session of the request;
- it is written once, whichever server process writes it.

The check does not write it at once. It cannot see whether the request is still at
work, in its own process or in another one on the same data directory, so it leaves
the event to the request for 3 minutes from the moment the deletion was asked for. A
deletion that the engine has finished in that time is `applied` before its
`events.delete` is written: `events.delete_applied` then comes first in the audit log,
and `asked_at` says when the deletion was asked for. Set
`TRAILGREP_DELETION_AUDIT_WAIT_SECONDS` (0 to 86400; with 0 the next check writes the
event) to change the 3 minutes. They are the longest a request takes with the other
settings as they come, and a minute, so raise them together with
`TRAILGREP_INDEX_GATE_WAIT_SECONDS`. A request that takes longer than the wait still
leaves one event: it finds the event of the check and writes none.

A request that made the deletion and could not write its audit event is answered 201,
not 500: the events are hidden and the engine has the request. `events.delete_applied`
is written together with the end of the deletion, in one change of the store. A
deletion that failed before a delete request was sent hides nothing and has no
`events.delete`: its request was answered with the error.

The query text of a deletion is in the audit log. When the filter itself is the
sensitive value, for example a leaked key, restrict who holds `audit:read`.

## Limits

- **The engine removes deleted events up to 48 hours later**, and longer when its
  index files take longer to settle. Until then they are in its storage, hidden by the
  server. A backup or a copy of the engine's storage taken in that time contains them.
- **Hidden at once covers every reader the server has**: searches, dashboard panels,
  entity pages, MCP tools, backtests and scheduled detection rules. Two readers lag. A
  dashboard panel keeps its answer for 30 seconds unless it is refreshed. A rule that
  runs as events arrive may already have counted an event when its deletion is
  requested, and can still raise an alert within that rule's window.
- **The event count and size of an index are the engine's storage figures.** They
  include events whose deletion is `pending`, until the engine has removed them.
  `pending_deletion_events` on the index (`GET /v1/indexes`) says how many of `events`
  those are: the sum of the counts of its pending deletions.
- **Copies in alerts, detection records and cases are counted, not removed.** Copies in
  the built-in `_detections` index, in reports that were already rendered, in exports
  somebody downloaded and in notifications that were already sent are neither counted
  nor removed. The same holds for the sample events that a rule running as events
  arrive keeps in `detect.db`, up to five for each rule, group value and minute. They
  leave when the rule drops that minute; see
  [The detection engine](../overview/detection-engine.md).
- **A deletion the engine did not confirm is hidden, not finished.** Its events stay
  out of every query while some of them may still be in the engine's storage. After 5
  requests in a row that the engine did not confirm, the server sends the request once
  an hour only, and a person has to look at the engine.
- **Events cannot be deleted from the built-in indexes** `_audit`, `_usage` and
  `_detections` (409 `builtin_index`). They are the record of what happened here.
- **The retention of the built-in indexes cannot be changed through the API.**
  `PATCH /v1/indexes/_audit` with `retention_days` is refused with 409
  `builtin_index`, and so it is for `_usage` and `_detections`: a period removes
  events as surely as a deletion, a little later. How long they keep events is the
  `sysindex` setting, which applies when an index is created. Their description can
  still be changed.
- **Source files are never touched.** Objects in your S3 buckets, messages in your
  queues and logs at a vendor are yours. A deletion removes events from the index
  only; a backfill of the same objects brings them back.
- **A legal hold covers the index, not the copies listed above** and not the source
  files. `until` is a reminder; nothing ends a hold but a release.
- **On Quickwit a hold is known to the databases alone.** A hold that was placed
  after a backup is not known after a restore of that backup and has to be placed
  again; see "Legal hold". The built-in engine keeps the hold with the index.
- **A data directory that was restored with an older release has no note of the
  restore**, and nothing waits on it: its pending deletions are sent and its periods
  are pushed as the backup has them. A hold that the built-in engine carries the mark
  of is still found. See [Backup and restore](../operations/backup-and-restore.md).
- **Retention is per index.** There is no retention per source type or per field.
- **Deleting is for the occasional request, not for housekeeping.** The search engine
  rewrites index files to remove events and is built for a few deletions a day. At
  most 20 can be pending for one index, because each one adds a clause to every search
  of that index; wait for the engine or combine filters with `or`. To drop old data,
  use retention.
- **While a deletion is pending, a search over several indexes can be slower.** When
  the deletion's filter also matches events of another index in the same search, the
  indexes are read apart, and a search with subqueries over them is refused with 400
  `deletion_pending` and the advice to name one index.
- **The budget counts GB ingested, not money**, and is checked once a minute: a burst
  can pass the ceiling by what arrives in that minute before connections are paused.
- **The budget item for the health page** is produced by the lifecycle service
  (`health_items`); the health page shows it once it reads that list.
- **Daily caps need one connection for each index and source type**, as described
  above.
