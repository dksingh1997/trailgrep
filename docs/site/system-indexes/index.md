---
title: Built-in indexes
description: Query Trailgrep's own record of who did what, how much data you used and which detections fired.
order: 1
---

# Built-in indexes

Trailgrep keeps three indexes about itself. `_audit` records who did what, `_usage` records
how much data was collected, ingested and scanned, and `_detections` records every time a
detection rule fired. You query them with the same language as your logs. Use them to
review activity, to check a bill and to measure your detection rules.

## The shortest example

What has been happening in this workspace, by action?

```query
_index=_audit | stats count() by action | sort -count
```

On a test workspace with four audit events this returned:

```text
action          count
query.run       2
access.denied   1
rule.update     1
```

> **Note** Every query on these pages was checked by the query parser, and was run against
> the in-memory test engine with events written by the `sysindex` service. In that run the
> indexes were addressed by their engine names (`audit`, `usage`, `detections`). A
> separate test runs `_index=_audit` and `_index=_usage` queries through the server in one
> process, without a network. Nothing here was run against a Quickwit node.

## The three indexes

| Query name | What it holds | Event type | Permission | Default retention |
|---|---|---|---|---|
| [`_audit`](audit.md) | Changes, sign-ins, refusals and queries, with the actor | `trailgrep:audit` | `audit:read` | 2555 days (7 years) |
| [`_usage`](usage.md) | One event per measured amount: bytes and events collected, ingested, scanned | `trailgrep:usage` | `usage:read` | 1095 days (3 years) |
| [`_detections`](detections.md) | One event per detection, including suppressed ones | `trailgrep:detection` | `alerts:read` | 1095 days (3 years) |

A caller whose role limits indexes, rows or fields cannot search `_detections` at all,
because a detection carries text and sample events from any index. Such a caller reads
alerts through the alert list, which applies the limit alert by alert. See
[Data scope](../admin/data-scope.md).

A built-in index is granted by its permission, never by an index pattern in a role. A
role with `indexes: ["*"]` and no `audit:read` cannot read `_audit`. See
[Roles and permissions](../admin/roles-and-permissions.md).

You never write to these indexes. Trailgrep writes to them, and there is no API to add,
change or delete an event in them.

## Fields every event has

| Field | Meaning |
|---|---|
| `_time` | When the thing happened, in UTC, as RFC 3339 with milliseconds |
| `_type` | `trailgrep:audit`, `trailgrep:usage` or `trailgrep:detection` |
| `_id` | 16 hexadecimal characters that identify the event. It is the same every time the event is sent, so a retry does not create a second copy |
| `_ingest_time` | When Trailgrep accepted the event for writing |

## How events get there

Events are buffered in memory and written in batches.

- A batch is written every 5 seconds, and sooner when 500 events or 2 MB are waiting for
  one index.
- Audit events for changes to stored records are first saved in the metadata store, in the
  same transaction as the change. They are copied to `_audit` every 5 seconds, up to
  10,000 events per pass, and are removed from the store only after the search engine
  accepts them.
- If the search engine does not answer, events stay in the buffer and are sent again on
  the next pass. Nothing is lost while the buffer has room.

So an event can take a few seconds to appear in a query. Allow for that when you look for
something that just happened.

## Limits

- **The buffer is bounded.** Each index buffers at most 50,000 events or 64 MB while the
  search engine is unreachable. Past that, the oldest buffered events are dropped. Audit
  events for record changes are not affected, because they wait in the metadata store
  instead of in memory.
- **Drops are counted and reported.** When events are dropped, or the search engine
  refuses them, Trailgrep writes an `_audit` event with the action `sysindex.drop` once the
  engine accepts writes again. It names the index and the number of events. See
  [`_audit`](audit.md).
- **Buffered events do not survive a restart.** Usage and detection events that are still
  in memory when the server stops are sent on shutdown. If the engine is unreachable at
  that moment, they are lost. The usage counters behind `GET /v1/usage/summary` are kept
  in the metadata store and are not affected.
- **Delivery is at least once.** If the search engine stores a batch but its answer is
  lost, the batch is sent again. Trailgrep remembers the last 20,000 event IDs per index and
  skips those, but a restart in between can leave two copies with the same `_id`.
- **An event is at most 256 KB.** A larger event is shortened and marked with
  `truncated: true`. Samples of a detection and the `before` and `after` bodies of an
  audit event are cut first.
- **Retention is long by default** and can be changed per index with the `sysindex`
  setting, for example `{"retention_days": {"audit": 400}}`. A value of `0` keeps events
  for ever. A changed value applies when the index is created. It does not change an
  index that already exists.

## Not tested

The buffering, retry, drop accounting and event shapes are covered by unit tests against
an in-memory engine that can be made to fail. Writing to a real Quickwit node, and the
retention settings taking effect there, were not tested.
