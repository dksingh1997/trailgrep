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

## When the search engine is slow or silent

The writer waits for the search engine for a limited time only. A request that serves
the API, the scheduler and the shutdown of the server are never held by an engine that
does not answer.

| Variable | Default | Range | What it limits |
|---|---|---|---|
| `TRAILGREP_SYSINDEX_REQUEST_SECONDS` | 30 | 1 to 3600 | How long a pass waits for one write request, or for the creation of an index. A request that is not answered by then goes on by itself: its events are kept and not sent a second time, and nothing else is sent to that index until it ends |
| `TRAILGREP_SYSINDEX_FLUSH_SECONDS` | 60 | 1 to 86400 | How long one pass waits in all for the buffers of all three indexes, and how long for the audit events from the metadata store, however many write requests that takes. What is not written by then goes on being written behind the pass, once, and the next pass picks up from there |
| `TRAILGREP_SYSINDEX_INLINE_SECONDS` | 2 | 0 to 3600 | How long an API request waits when its event made the buffer large enough to send. `0`: it never waits |
| `TRAILGREP_SYSINDEX_UNSURE_SECONDS` | 60 | 0 to 2592000 | How long nothing else is written to an index while the engine cannot say whether one batch was stored. After that the batch stays held, is asked about on every pass and is never sent again on a guess, and newer events are written again. At most 8 such batches are held for one index |
| `TRAILGREP_SYSINDEX_STOP_SECONDS` | 10 | 0 to 600 | How long the server waits for its last pass when it stops |

The variables are read once, when the server starts. The server log says when a request
is not answered, when a pass ran out of time, when a batch is held, and when writes work
again. The
[metrics page](../operations/metrics.md) shows it as `trailgrep_sysindex_request_seconds`,
`trailgrep_sysindex_stalls_total`, `trailgrep_sysindex_timeouts_total` (a pass that ran
out of `TRAILGREP_SYSINDEX_FLUSH_SECONDS`) and `trailgrep_sysindex_held_events`.

## Limits

- **The buffer is bounded.** Each index buffers at most 50,000 events or 64 MB while the
  search engine is unreachable. Past that, the oldest buffered events are dropped. Audit
  events for record changes are not affected, because they wait in the metadata store
  instead of in memory.
- **Drops are counted and reported.** When events are dropped, or the search engine
  refuses them, Trailgrep writes an `_audit` event with the action `sysindex.drop` once the
  engine accepts writes again. It names the index and the number of events. See
  [`_audit`](audit.md).
- **Buffered events survive a stop.** Usage and detection events that are still in
  memory when the server stops are sent on shutdown. If the engine is unreachable at
  that moment, they are written to the metadata store, and the server that runs next
  writes them to their index from there. A message leaves the store only when the
  engine has its events. Before the built-in search engine makes them part of the
  index, the request is written down in the store beside the message, as for the audit
  events below, so a kill at any step, or a second server that takes the work over,
  neither loses the events nor stores them twice. A batch the engine could not confirm
  is kept with what the engine needs to say later whether it stored it, so it is not
  sent again on a guess. The count of events that were dropped and not reported yet is
  kept too, and reaches `_audit` after the restart. The usage counters behind
  `GET /v1/usage/summary` are kept in the metadata store and are not affected by a
  stop or a kill.
- **A server without the writer keeps its usage events at a stop too.** If the part of
  the server that writes these indexes did not load (the log says
  `service trailgrep.sysindex.service was skipped`), usage events wait in memory, at
  most 10,000 of them, and the oldest are dropped past that. When such a server stops
  it writes them to the metadata store, and a server that runs with the writer writes
  them to `_usage`. What it cannot write there is counted in
  `trailgrep_usage_events_lost_total` and said in the log.
- **A kill loses what is still in memory.** A server that is killed, or loses power,
  has no moment to write its buffer to the store. While the engine answers, that is
  the usage and detection events recorded since the last pass: a pass runs every 5
  seconds, so at most 5 seconds of events plus the time the pass takes. While the
  engine does not answer, it is everything buffered since then, up to the size of the
  buffer. Audit events for record changes wait in the store and are not affected.
- **A batch that is with the engine when the server stops and gets no answer is not
  kept.** The last pass waits `TRAILGREP_SYSINDEX_STOP_SECONDS` for it. If the engine
  has not answered by then, the server cannot tell whether the batch is stored and has
  nothing to ask the engine with later, so it does not write it to the store: the
  batch may be in the index or not. The server log says how many events that is.
- **Audit events from the metadata store are stored once, also across a restart.**
  Before the built-in search engine makes a batch of them part of `_audit`, Trailgrep
  writes the request down in the metadata store. A server that starts after a stop or
  a kill, or a second server that takes the work over, asks the engine about every
  request that is written down before it sends anything, so a batch that is already
  stored is not stored again, and a batch two servers hold is published by one of
  them. The record is removed in the same transaction as the events.
- **What waited when a server started is looked for in the index before it is sent.**
  The metadata store does not always know what the index has. A server may have stored
  a batch and been killed before it took the events out of the store, and only the
  built-in engine, on an index with receipts, leaves a written request to ask about:
  a release before this one wrote none, and neither does an engine that cannot name a
  request before it stores it (Quickwit, or an index the built-in engine created with
  `TRAILGREP_CHUNK_RECEIPTS` turned off). So the first pass of a server searches
  `_audit` for the audit events that waited in the store when it started, by their
  `_id` and within the seconds of their times. An event the index has leaves the store
  without being sent; the others are sent. What a stopped server left in the store for
  one of the three indexes is looked for in the same way. Events recorded after the
  start are not searched for, so the usual writing costs no search. While the index
  cannot be searched those events wait, and the server log says so. An engine that
  shows an event only some time after it accepted it is asked when three commit
  timeouts of the index and 10 seconds have passed since that first pass (40 seconds
  with the default timeout), and what waited at the start is written then. Two things
  this does not cover, both with an engine or an index that cannot name a request:
  two servers that write the same events at the same moment (one that lost the worker
  lease and has not noticed, and the one that took it) can both store them, and an
  event that such an engine accepted and does not show within that time is sent again.
- **After a restore the audit events of the restored store are compared with
  `_audit`.** A backup holds the metadata store, and the events stay in the engine. An
  audit event that waited in the store when the backup was made was written a moment
  later, and after `trailgrep restore` the store says again that it waits. A restore
  leaves a note in the store it puts back, and while its part `audit` is open nothing
  in that store is taken on trust: every audit event a pass reads is searched for in
  `_audit` before it is sent, also one recorded since the server started. The pass
  that reaches the end of what waits with every search answered closes the part, in
  the same transaction that takes its last events out of the store, so a server that
  is killed in that pass leaves the part open for the next one. Until then health
  lists the restore as not settled. A search that fails closes nothing, and the next
  pass searches again. With an engine that cannot run the search the events are sent
  without it and the part stays open.
- **A batch the engine cannot confirm does not keep later audit events out of
  `_audit`.** While the engine cannot say whether a batch of audit events from the
  metadata store was stored, those events stay in the store, are asked about on every
  pass and are never sent again on a guess. For `TRAILGREP_SYSINDEX_UNSURE_SECONDS`
  nothing else is written to `_audit`. After that every pass reads on behind them and
  copies the later events, oldest first, and each of those leaves the store when the
  engine has it. When the engine can say what became of the batch, its events leave
  the store too (it was stored), or are sent once, before anything newer (it was not).
  A restart changes none of this: the request is written down in the store with the
  places of its events, and the next server asks about it. An event that cannot be put
  into the shape of the index stays in the same way, and what is behind it is copied.
  A pass reads at most 10,000 events from the store, counting the ones that stay:
  10,000 of those or more at the front would keep the later events waiting.
- **Buffered events are sent at least once.** If the search engine stores a batch of
  usage or detection events but its answer is lost, the batch is sent again. Trailgrep
  remembers the last 20,000 event IDs per index and skips those.
- **A text that cannot be encoded is repaired, not dropped.** A JSON string may carry
  half of a surrogate pair, for example a text that was cut in the middle of an emoji.
  The event is stored with the replacement character U+FFFD in its place. An audit
  event that cannot be put into the shape of the index for another reason is not sent
  and stays in the metadata store, and the server log says so at every pass. The
  events recorded after it are copied all the same: the pass reads on behind it, as
  it does behind a batch the engine cannot confirm.
- **An event is at most 256 KB.** A larger event is shortened and marked with
  `truncated: true`. Samples of a detection and the `before` and `after` bodies of an
  audit event are cut first.
- **Retention is long by default** and can be changed per index with the `sysindex`
  setting, for example `{"retention_days": {"audit": 400}}`. A value of `0` keeps events
  for ever. A changed value applies when the index is created. It does not change an
  index that already exists.

## Not tested

The buffering, retry, drop accounting and event shapes are covered by unit tests against
an in-memory engine that can be made to fail. The search for events that waited at a
start is tested against the built-in engine and the in-memory one. Writing to a real
Quickwit node, that search on one, and the retention settings taking effect there, were
not tested.
