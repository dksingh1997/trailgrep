---
title: Index profiles
description: Choose the index profile for a source by weighing index size against what the search engine can answer on its own, and create an index with it.
order: 90
---

# Index profiles

An index profile decides how much the search engine indexes for each event. A richer
profile answers more kinds of filters without reading events; a smaller profile costs
less to store and to ingest. You choose the profile when you create an index, and it is
fixed for the life of that index.

## The shortest example

Create the index before the connection that writes to it:

```bash
curl -X POST http://127.0.0.1:8280/v1/indexes \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "app-audit", "profile": "lean", "retention_days": 90, "description": "App audit"}'
```

The answer, from the server code with an in-memory search engine:

```json
{
  "name": "app-audit",
  "builtin": false,
  "profile": "lean",
  "retention_days": 90,
  "legal_hold": false,
  "description": "App audit",
  "created_at": "2026-12-20T12:00:00.000000Z",
  "events": 0,
  "size_bytes": null,
  "earliest_at": null,
  "latest_at": null,
  "sources": []
}
```

Then name that index in the connection's draft. A connection that names an index that
does not exist creates it with the `lean` profile, or with the one its draft names in
`profile`. An index that already exists keeps its profile; the answer to the create
request then carries a note that says so.

## The four profiles

| Profile | What is indexed | Good for |
|---|---|---|
| `full` | Every field as tokens with positions and as a value column, plus the catch-all text | Sources that people search by hand every day: identity, cloud audit |
| `lean` | Every field as a value column, plus the catch-all text with positions | High-volume sources searched by exact value: flow logs, DNS, proxy, load balancer |
| `compact` | Every field as a value column, plus the catch-all text without positions | Long retention kept mostly for compliance and rare lookups |
| `slim` | A value column for the normalized `ecs.*` fields only, plus the catch-all text without positions | Very large sources that you search and count through their normalized fields |

Query results are the same on every profile. What differs is which filters the engine
answers alone and which ones Trailgrep finishes by checking events. The table of query
forms for `full`, `lean` and `compact` is in
[Why queries are fast](../overview/fast-queries.md).

### What `slim` gives up

On `slim` a source field, such as `eventName` or `status`, has no value column and no
words of its own in the index. Only the `ecs.*` fields and the built-in fields `_time`,
`_ingest_time` and `_type` have a value column. Every value is still a word in the
catch-all text, and the event itself is stored. For a field outside `ecs.*` this means:

| Query form on a field outside `ecs.*` | What happens on `slim` |
|---|---|
| `eventName=CreateAccessKey`, `eventName in (GetObject, PutObject)` | The engine finds the events that hold the words of the value anywhere, and Trailgrep checks each one |
| `status>=500`, `user.name=*`, `eventName!=GetObject`, `not eventName=GetObject` | The engine cannot narrow the search by this term. Trailgrep checks every event in the time range that the rest of the filter leaves |
| `stats`, `timechart` or `top` that groups by or aggregates the field | The engine does not aggregate. Trailgrep reads the events and counts them itself |
| A deletion of selected events by a filter on the field | Refused with 400 `inexact_filter`. See [Data lifecycle](../admin/data-lifecycle.md) |

Checking and reading events stops at the scan limit, and the answer then says
`partial`. The same forms on an `ecs.*` field are answered by the engine, as on
`compact`:

```query
_index=flow ecs.destination.port=443 | stats count() as flows by ecs.source.ip
```

Give `slim` only to sources whose searches, dashboards and scheduled rules use the
normalized fields. On the Quickwit engine, an event whose `ecs` field holds anything but
an object is rejected on a `slim` index.

> **Note** The table above comes from compiling these query forms for each profile with
> the server's own query compiler. The queries were not run against a `slim` index on a
> live engine for this page.

## Measured size and speed

These numbers come from the project's benchmark tool and are recorded in
`bench/results/measured.json`. The first three columns are one run. The `slim` column
is a later run.

| | `full` | `lean` | `compact` | `slim` |
|---|---|---|---|---|
| Index size as a share of raw JSON | 57.6% | 35.6% | 27.8% | 24.1% |
| Index size for the data set | 1.38 GB | 0.85 GB | 0.66 GB | 0.58 GB |
| Ingest speed, MB of raw JSON per second | 42.2 | 40.3 | 45.0 | Not recorded |
| Ingest CPU seconds per GB of raw JSON | 151.8 | 118.3 | 111.8 | 116.3 |

What was measured, and on what:

- Data: the public flaws.cloud CloudTrail data set, 20 files, 1,939,207 events,
  2,389,223,452 bytes of raw JSON (251.7 MB as gzip).
- Machine: one laptop (Apple M4 Pro, 14 cores, 48 GB of memory, local SSD) with a
  single-node Quickwit 0.9.3.
- Method: a backfill with 8 worker processes into a fresh index. No object failed and
  no event was rejected.

> **Warning** This is one data set on one laptop, not cloud hardware. CloudTrail events
> are deeply nested JSON with many distinct field names. Flat, repetitive logs such as
> flow logs behave differently. Measure your own data before you commit to a retention
> plan; [Capacity planning](../operations/capacity-planning.md) shows how.

The `slim` figures come from a later run on the same data set and the same Quickwit
version, and were added to the file afterward. The file records no ingest speed for
`slim`, and the notes above on the machine and the method describe the first run.

The project's target for index size is under 25% of raw JSON. Only `slim` is under it
on this data set, at 24.1%, and it gets there by keeping value columns for the
normalized fields alone. `full`, `lean` and `compact` did not meet it.

These sizes are Quickwit's. On the built-in
[chunk engine](../operations/chunk-engine.md) a profile is only a label: every index
answers every query form, and the same data set measured 9.5% of raw JSON under any
profile.

## How to choose

Work through these questions for each source:

1. **Do people search this source with words inside a field?** Filters such as
   `userAgent:*curl*` or `message:"access denied"` are answered by the engine alone only
   on `full`. If analysts do this daily, choose `full`.
2. **Is the source searched by exact value?** Filters such as `dstaddr=203.0.113.80` or
   `status>=500`, and `stats` over fields, are answered by the engine on every profile.
   If that covers the use, choose `lean`.
3. **Is the source kept mainly because a rule says so?** Choose `compact`. Exact-value
   filters and single-word searches still work at full speed; a phrase search is
   narrowed by the engine and finished by Trailgrep.
4. **Is the source very large, and do you search and count it only through `ecs.*`
   fields?** Then `slim` is the smallest index. Read "What `slim` gives up" first: a
   filter or a group-by on a source field reads events.

Detection rules work on every profile. A rule that the planner can run as a stream does
not query the index at all; see
[Streaming and scheduled evaluation](../detections/streaming-and-scheduled.md).

On `lean`, `compact` and `slim`, write `field=value` instead of `field:value` where you
can. On `slim` that helps only for `ecs.*` fields.
Both find the same events when the value is the whole field:

```query
_index=flow dstaddr=203.0.113.80 dstport=443 | stats count() as flows by srcaddr
```

## Cost

The list price of the hosted service does not depend on the profile. The Startup plan
is $20 a month for a workspace plus $0.10 per GB ingested with the index in your own
bucket, the same for `full`, `lean`, `compact` and `slim`. When the index is kept for
you, add $0.005 per GB for each month of retention. No GB is free. Self-hosted is free;
you pay your own cloud bill, where on the Quickwit engine the profile decides the size
of the index you store.

The price is defined in `docs/spec/pricing.md` in the repository.
[Usage and cost](../operations/usage-and-cost.md) has the full table and the formula,
and says which inputs are measured and which are assumed.

## Change the profile of a source

A profile cannot be changed in place:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "Only retention_days and description can be changed; an index keeps its name and its profile for life. Remove: profile.",
    "field": "profile"
  }
}
```

To move a source to another profile:

1. Create a new index with the new profile.
2. Create a new connection, or a new [index rule](index-rules.md), that writes to it.
3. [Backfill](backfill.md) the history you need into the new index.
4. Search both indexes with `_index=old-name OR _index=new-name` until the old one
   ages out, or delete the old index.

## Limits

- The profile is fixed when the index is created.
- A query over several indexes uses only what all of their profiles can answer in the
  engine. Mixing a `compact` index into a daily search over `full` indexes makes counts
  over phrase filters read events. Mixing in a `slim` index makes every filter and
  group-by on a field outside `ecs.*` read events, for all of the indexes in the query.
- `slim` was measured on one data set only. It is not in the second benchmark run on
  generated data, and its ingest speed is not recorded.
- A connection's draft can name the `profile` of an index it creates. It cannot change
  the profile of an index that exists.
- An index name is 1 to 63 characters: lowercase letters, digits and hyphens, starting
  with a letter.
