---
title: Retention and deletion
description: Set how long each index keeps events, know where every other kind of data lives and how long it stays, and know what you can and cannot delete.
order: 30
---

# Retention and deletion

Retention is how long an index keeps events before the search engine removes them.
You set it for each index, in days. This page covers retention for your own indexes and
for the built-in ones, lists every other place Trailgrep keeps data, and says plainly what
cannot be deleted.

## The shortest example

Create an index that keeps events for 30 days:

```bash
curl -X POST http://127.0.0.1:8280/v1/indexes \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "netflow", "profile": "lean", "retention_days": 30, "description": "VPC flow logs"}'
```

The server code answered 201, with the in-memory test engine in place of Quickwit:

```json
{
  "name": "netflow",
  "builtin": false,
  "profile": "lean",
  "retention_days": 30,
  "retention_engine_days": 30,
  "retention_applied": true,
  "retention_applied_at": "2026-12-21T12:00:00Z",
  "legal_hold": {"on": false, "reason": null, "reference": null, "by": null, "at": null, "until": null},
  "description": "VPC flow logs",
  "created_at": "2026-12-21T12:00:00.000000Z",
  "events": 0,
  "size_bytes": null,
  "earliest_at": null,
  "latest_at": null,
  "pending_deletion_events": 0,
  "sources": []
}
```

Creating, changing and deleting an index needs `settings:write`. Listing needs
`indexes:read`.

## Retention of an index

| `retention_days` | Meaning |
|---|---|
| A whole number from 1 to 36,500 | Events older than this many days are removed |
| `null`, or left out | Events are kept for ever |

Retention counts from the time of the event (`_time`), not from the time it was
ingested. A backfill of events older than the retention period is ingested, metered,
and then removed at the next retention run.

With the built-in engine, the default, the server applies retention once an hour and
removes the events that are past the period. Quickwit
applies retention by itself, once a day, and removes whole index files: an index file
leaves when its newest event is past the period, so an event can remain searchable
somewhat longer than the period says. On no engine is an event removed before its
period is over.

The hourly run removes old events by the period in force. It passes over an index,
and the server log says so, when the period could not be brought in line with the
engine in that round, when the engine does not hold the period the index asks for,
and when the index is under legal hold. An index for which the run fails is logged
and the other indexes still run. That is what happens to an index of the built-in
engine that is damaged, which means that a segment its commit record or a receipt
names is not stored: nothing is removed from it until you put the segment back or run
`trailgrep engine repair`. Each such index is asked again an hour later.
[The chunk engine](chunk-engine.md) has the commit record and the command.

> **Note** The daily schedule and the period are what Trailgrep hands to Quickwit when it
> creates the index. The removal itself is done by Quickwit and was not observed for
> this page. The hourly removal of the built-in engine is covered by its tests.

### Choose a period

- Give data with different retention needs different indexes. Retention is a property
  of the index, not of the source or the event.
- A high-volume, low-value source (flow logs, DNS) in its own index with a short period
  and the `lean` or `compact` profile costs a fraction of the same data in the main
  index. See [Index profiles](../ingestion/index-profiles.md).
- The raw logs stay in your bucket whatever the index does. An index can be rebuilt
  from them with a [backfill](../ingestion/backfill.md) for as long as you keep them.
  Set a lifecycle rule on the bucket for the raw logs; Trailgrep never deletes them.

### Change the period of an existing index

```bash
curl -X PATCH http://127.0.0.1:8280/v1/indexes/netflow \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"retention_days": 90}'
```

The server writes the new period to the engine before it answers. The answer shows
what was asked for, what the engine holds and whether the two agree (shortened here):

```json
{
  "name": "netflow",
  "retention_days": 90,
  "retention_engine_days": 90,
  "retention_applied": true,
  "applied": true
}
```

When the engine refuses or cannot be reached, the period is saved, the answer has
`applied: false` with the reason in `notes`, and the server tries again every minute.

A shorter period deletes data, so it must be confirmed. Sent with
`{"retention_days": 7}` alone, the same index answered 400:

```json
{
  "error": {
    "code": "confirm_required",
    "message": "A retention period of 7 days is shorter than the one in force (90 days), so the search engine will remove every event older than that. This cannot be undone. Send `confirm` with the name of the index (netflow) to go ahead.",
    "field": "confirm"
  }
}
```

With `"confirm": "netflow"` added it answered 200. Both answers are from the server
code with the in-memory test engine. The rules for retention, and what a legal hold
does to it, are in [Data lifecycle](../admin/data-lifecycle.md).

Only `retention_days` and `description` can be changed. The name and the profile are
fixed for the life of the index; trying to change them is refused:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "Only retention_days and description can be changed; an index keeps its name and its profile for life. Remove: profile.",
    "field": "profile"
  }
}
```

## The built-in indexes

| Index | Holds | Default retention |
|---|---|---|
| `_audit` | What people and API keys did | 2,555 days (7 years) |
| `_usage` | What was ingested and searched | 1,095 days (3 years) |
| `_detections` | Every rule match | 1,095 days (3 years) |

To choose other periods, save the `sysindex` setting before the server creates these
indexes, which it does the first time it reaches the engine:

```bash
curl -X PUT http://127.0.0.1:8280/v1/settings/sysindex \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"value": {"retention_days": {"audit": 400}}}'
```

The keys are `audit`, `usage` and `detections`. `0` or `null` keeps events for ever.
The server code stored the setting and answered 200. As with your own indexes, the
period applies when the index is created; saving the setting later does not change an
index that exists.

The built-in indexes cannot be deleted:

```json
{
  "error": {
    "code": "builtin_index",
    "message": "_audit is a built-in index and cannot be deleted."
  }
}
```

## Delete an index

```bash
curl -X DELETE http://127.0.0.1:8280/v1/indexes/netflow \
  -H "Authorization: Bearer $API_KEY"
```

```json
{"deleted": true, "name": "netflow"}
```

This removes the index and every event in it, and cannot be undone. The deletion is
recorded in the audit log as `index.delete`. The raw logs in your bucket are not
touched. Change or delete the index rules that point at the index first. What an index
rule does when its index is gone was not tested.

On the built-in engine every creation of an index has an identity of its own. An
index that you delete and create again under the same name is another index: events
that a writer of the deleted one stores late are not read by the new one, and the
engine removes them. A deletion of the index waits for a merge, a deletion of events
or a retention run that is rewriting it. In a bucket the engine does not delete the
settings object of the index. It writes 25 bytes over it that say the index is
deleted, and those stay until the name is used again: a request to delete that the
bucket carries out late could otherwise take the settings of an index you created
since.

## Where everything else is kept

| Data | Where | How long |
|---|---|---|
| Events | The index, in the engine's storage | The index's retention |
| Raw log files | Your buckets | Yours to decide. Trailgrep only reads them |
| Objects written by API pull collectors, push receivers and stream readers | The object store of the deployment (`objstore_url`), under `collect/` | Kept forever by default. Set `landed_retention_days` to have Trailgrep delete the ones that are older and already indexed; see [Landed objects](../ingestion/landed-objects.md) |
| Rules, sinks, dashboards, saved queries, lookup tables, users, roles, keys | The metadata database | Until you delete them |
| Alerts, with their sample events | The metadata database | Kept. There is no call that deletes an alert |
| Cases, notes, pins, entity notes | The metadata database | Until you delete them |
| Which files were ingested | `connections.db` in the data directory | Kept, so that a file is never ingested twice |
| Hourly ingest counts for each connection | `connections.db` | Pruned automatically |
| Query jobs and their results | The metadata database | Until the job expires |
| Sessions | The metadata database | Purged after they end |
| Health history | Memory | Until the server restarts |

Alerts hold copies of the events that caused them. Those copies outlive the index's
retention. Take that into account when a short retention period is a legal
requirement and not only a cost decision.

## Delete selected events

The events of one index that match a filter can be deleted: one user's events, one
time range, a secret that leaked into a log. The request is previewed first, the
events are hidden from every query at once, and the search engine removes them
afterwards. An index under legal hold refuses it. The steps, the filters that can be
used and what is immediate are in [Data lifecycle](../admin/data-lifecycle.md).

The built-in engine removes the events before it answers the server. Every machine
that searches the index leaves them out from its next search on, also one that keeps
its listing of a bucket index with `TRAILGREP_CHUNK_LIST_SECONDS`. A deletion is one
step there, and so is a retention run: one commit record takes every matching event
out, so a search sees the index with all of them or with none of them. A deletion
that fails before that record removes nothing.
[The chunk engine](chunk-engine.md) has the commit record.

## What you cannot delete

- **An alert.** Close it; it stays.
- **The copies of events in alerts and cases.** A deletion request removes events
  from the index, not the samples an alert or a case took from them.
- **Audit events**, and the events of the other built-in indexes. A deletion request
  is refused on `_audit`, `_usage` and `_detections`; only their retention period
  removes events from them.

If you must be able to erase data about a person, plan for it before ingesting:

1. Remove or hash the fields at ingest with a
   [redaction step](../transform/redaction.md). What is never indexed needs no
   deletion.
2. Keep data that falls under such rules in its own index with a short retention
   period.
3. Hide fields from most readers with masked fields in a role. This restricts reading
   and deletes nothing. See [Roles and permissions](../admin/roles-and-permissions.md).

## Limits

- The answers on this page are from the server code with the in-memory test engine.
  That Quickwit takes a changed retention period was not observed for this page.
- Legal hold, deleting selected events and the ingest budget are described in
  [Data lifecycle](../admin/data-lifecycle.md), not here.
- An index of the built-in engine that is damaged keeps its old events: retention and
  deletions of events fail for it until it is repaired. An index that the hourly run
  passes over or fails for is named in the server log only.
- There are no storage tiers managed by Trailgrep. To move old index files to a cheaper
  storage class, use a lifecycle rule on the index bucket; the cost model assumes a
  class that still answers reads immediately. See [Usage and cost](usage-and-cost.md).
- There is no archive-and-rehydrate feature. The raw logs in your bucket are the
  archive, and a backfill is the rehydration.
