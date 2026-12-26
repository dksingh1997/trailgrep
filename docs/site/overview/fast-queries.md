---
title: Why queries are fast
description: Understand what the index does for a search over object storage, which queries the engine answers alone, which ones Trailgrep re-checks, and which shapes are slow.
order: 3
---

# Why queries are fast

Searching logs in object storage is slow when every query has to read every file in the
time range. Trailgrep avoids that with an inverted index that is itself stored on object
storage. This page explains what the index saves, what is pushed down to the engine,
what Trailgrep verifies in its own code, and where a query is slow anyway. Read it before
you write queries for a dashboard or a detection rule that runs often.

## The shortest example

A lookup by access key, counted by service and call:

```query
_index=cloud userIdentity.accessKeyId=AKIAIOSFODNN7EXAMPLE
| stats count() as calls by eventSource, eventName
| sort -calls
```

Every part of this query is cheap. The index is named, the filter is an exact term, and
the `stats` stage can run inside the engine on column data. Look at `meta` in the
result: `exact` and `pushdown` are both `true` and `scanned` is `0`, which means no
event was fetched to compute the answer.

## Why object storage is the hard part

A read from object storage is a network request. Its cost is dominated by the round
trip, not by the number of bytes. A design that works well on a local disk, with many
small reads, is slow on S3. A scan engine has the opposite problem: it makes few, large
reads, but it has to read all of the data.

The index is built to need a small number of ranged reads per query, each of which
fetches something useful.

## What is in a split

The engine stores an index as immutable files called splits. One split holds the events
of one commit, or of several commits after a background merge. Inside a split:

| Part | Used for |
|---|---|
| Term dictionary | Sorted list of every token of every field. Finding a token is a seek, not a scan |
| Posting lists | For each token, the events that contain it, with positions so that phrases can be checked |
| Column data ("fast fields") | Values stored by column, for sorting, time ranges, `exists`, range filters and aggregations |
| Document store | The compressed events, read only for the hits you ask to see |
| Footer | Offsets of the parts above, and a small pre-built cache described below |

Because a split never changes, a searcher takes no locks, can cache any part of it
without invalidation, and any number of searchers can read the same bucket.

## Footer and hot-cache reads

Opening an index file normally takes many small reads to find out where things are.
The engine avoids them. When it writes a split, it stores the pieces a searcher needs to
open it, such as file offsets and the top level of each term dictionary, in a block
called the hot cache, inside the split footer.

A searcher fetches the footer with one ranged read and keeps it in memory. After that,
answering a term query in that split takes a few ranged reads: the dictionary block that
holds the term, its posting list, and its positions if the query is a phrase. Column
data that a query touches is cached in memory as well.

Two engine settings control this: `split_footer_cache_capacity` and
`fast_field_cache_capacity`. An optional `split_cache` keeps whole splits on local disk.
The first query after a restart pays for the footers. Benchmarks therefore report cold
and warm latency separately.

## Pruning before any read

The cheapest split is one that is never opened.

- **Time.** Each split records the smallest and largest `_time` it holds. Every query
  carries a time range, and splits outside it are dropped from the plan before any
  request is made. This is the largest single saving. A query over one hour of a year
  of data touches a small fraction of the splits.
- **Index.** A query that names its index with `_index=` skips every other index.
  Without it, all indexes your role may read are searched.
- **Tags.** The engine can record, per split, which values of a declared tag field the
  split contains, and skip splits that lack the value you filter on. The current index
  template declares no tag fields, so this is not in use yet. Until it is, put data sets
  you query separately into separate indexes.

## What is pushed down, and what Trailgrep verifies

The engine is treated as a candidate generator. Trailgrep's row matcher defines what a
query means. For each filter the compiler produces an engine query and marks it exact or
not.

- **Exact** means the engine returns precisely the events the matcher would accept.
  Nothing is re-checked.
- **Not exact** means the engine query returns a superset. Trailgrep fetches each hit and
  passes it through the matcher, the same code the detection engine uses.

| Filter form | Engine query | Exact |
|---|---|---|
| Bare term `203.0.113.80` | Phrase on the catch-all field `_all` | Yes |
| `f:v` with no wildcard | Phrase on `f` | Yes |
| `f:v`, one token with a wildcard | Wildcard on `f` | Yes |
| `f:*` | Field exists | Yes |
| `f=v` | Phrase on `f` and an equality check on the stored column | Yes |
| `f=prefix*` | Range on the stored column | Yes, unless an event in range holds a value of 255 bytes or more in `f` |
| `f>v` and the other comparisons | Range | Yes, with the same exception |
| `f:v` with several tokens and a wildcard | Phrase of the longest part without a wildcard | No |
| `f=v` with a glob that is not a trailing `*` | The whole tokens and token starts of the glob (three characters or more) on `f`. Its longest run behind a leading `*` is added as a wildcard only when there is nothing else, or when more than 2,000 events are candidates without it. Without a usable run: field exists, plus any whole token | No |
| CIDR, IPv4 `/8`, `/16` or `/24`, unquoted | String prefix range | No |
| CIDR, any other prefix length, and IPv6 | Field exists | No |
| Field glob such as `**.arn:alice` | Never exact | No |
| `f in $set` with more than 256 values, or CIDR values | Field exists | No |
| `not x`, `and`, `or` | Boolean query | Only if every child is |

This table describes an index with the `full` profile. New indexes get `lean` unless
you choose otherwise. The other profiles keep less in the index, so the engine answers
fewer forms alone. See "Index profiles" below.

Two things turn a "No" into a "Yes" without any change to your query:

- **Field kinds.** Before it compiles a filter, Trailgrep asks the engine which kinds of
  value each field holds in the indexes and time range searched: text, whole numbers,
  floats, booleans, dates. A field that holds only text needs no numeric form, and a
  wildcard on it is exact.
- **Value expansion.** When a term on a text field is not exact, Trailgrep lists the
  distinct values of that field among the candidate events with one aggregation. If
  there are at most 1,000, it tests each value itself and asks the engine for exactly
  the values that passed. A token, a wildcard, a CIDR range or a `not` on a field with
  few distinct values, such as `eventName` or `awsRegion`, is then answered by the
  engine on every profile. For a glob with a run of three or more letters and digits,
  the candidates are only the events that hold a token with that run, so
  `eventName=*AccessKey*` can be answered by the engine on a field with many values
  too. At most 8 terms of one query are expanded.

`meta.notes` says when a filter stayed inexact, and why.

Aggregations follow a similar rule. A pipeline is pushed down when all of these hold:

- the first stage is `stats`, `count`, `timechart`, `top` or `rare`;
- the filter is exact;
- every aggregate is `count`, `sum`, `avg`, `min`, `max`, `dc` or a percentile;
- there are at most two `by` fields.

Otherwise Trailgrep pages through the matching events, up to `max_scan` of them (200,000
by default), and runs the stages in memory. Later stages such as `sort`, `where` and
`eval` always run in memory on the table the first stage produced.

### Reading `meta`

Every result says how it was produced.

```json
{
  "exact": true, "pushdown": true, "approximate": false, "partial": false,
  "matched": 7, "scanned": 0, "engine_ms": 11, "total_ms": 14, "notes": []
}
```

| Field | Meaning |
|---|---|
| `exact` | The engine filter needed no re-check |
| `more` | Matching events remain beyond the ones returned. Always `false` for a table |
| `engine_queries` | Requests made to the engine for this query, searches and metadata alike |
| `pushdown` | The first stage ran inside the engine |
| `approximate` | A distinct count or percentile is an engine estimate, or the engine cut a grouped result short |
| `partial` | The scan stopped at `max_scan`. The answer covers only the newest events |
| `scanned` | Events fetched and processed in Trailgrep |
| `notes` | Why a filter was not exact or a stage was not pushed down |

If `partial` is `true`, narrow the filter or the time range and run the query again.
Do not treat the result as complete.

### Engine results are checked

Quickwit 0.9.3 has an open upstream issue in which a query of the shape
`(A or B) and (x or y or z)` can drop matches. It did not reproduce in this project's
checks, but it has not been closed. For that reason benchmark B0 answers every benchmark
query a second time with a brute-force scan of the same events, and the counts must
agree before any number is published.

## Index profiles

An index is created with one of four profiles. The profile decides how much the engine
indexes, and it is fixed for the life of the index. A query over several indexes uses
the capabilities they all share.

| Profile | Named fields | Catch-all field `_all` |
|---|---|---|
| `full` | Token index with positions, value column, stored event | Tokens with positions |
| `lean` | Value column and stored event only | Tokens with positions |
| `compact` | Value column and stored event only | Tokens without positions |
| `slim` | Stored event only. The normalized `ecs.*` fields, and `_time`, `_ingest_time` and `_type`, also have a value column | Tokens without positions |

Results are the same on every profile, because the gateway checks each row against the
filter whenever the engine form is not exact. What changes is what the engine can
answer alone, and therefore what can be counted or grouped without reading rows.

| Query form | `full` | `lean` | `compact` |
|---|---|---|---|
| `f=v`, `f!=v`, `f=*`, `f in $set` | Engine | Engine, from the value column | Engine, from the value column |
| `f=v*` and comparisons | Engine | Engine | Engine |
| `stats`, `timechart`, `top` over fields | Engine | Engine | Engine |
| One bare token, such as `alice` | Engine | Engine | Engine |
| A bare phrase, or a value with several tokens such as `198.51.100.24` | Engine | Engine | Engine narrows, gateway checks rows |
| `f:v` and `f:"a phrase"`, tokens inside one field | Engine | Engine narrows through `_all`, gateway checks rows | Same as `lean` |
| `f:v*` and `f:*v*`, wildcard tokens inside one field | Engine, when the field holds only text | Gateway checks rows | Gateway checks rows |
| `f=*value*`, a glob over the whole value with a run of three or more letters or digits | Engine narrows through the tokens of `f`, gateway checks the candidates | Engine narrows through `_all`, gateway checks the candidates | Same as `lean` |
| `f=*ab*` and `f=a*b`, a glob without such a run, or one that could match a number or a boolean | Gateway checks rows | Gateway checks rows | Gateway checks rows |
| CIDR ranges and field globs | Gateway checks rows | Gateway checks rows | Gateway checks rows |

Four notes on the table:

- A glob over the whole value that is not a trailing `*` is no range in the value
  column: the column is sorted, so a prefix is a range in it and a suffix is not. The
  gateway narrows such a glob instead. A run of three or more letters and digits in it
  has to lie inside one token of a matching value. Whole tokens and token starts are
  always sent to the engine: `backup*` for `user=*svc-backup*`. A run behind a leading
  `*` makes the engine walk its term dictionary, so it is sent only when the glob has
  nothing else (`*accesskey*` for `eventName=*AccessKey*`), or when one count request
  shows more than 2,000 candidates without it (`*svc` in the example before). Only the
  longest such run is sent, and it is sent when the count fails. A `?` only says that
  the token may go on. On `lean` and `compact` the tokens are those of `_all`, together
  with "the field exists". The gateway then checks the candidates, so the row check has
  the final word.
- A run of one or two characters is used only when it is a whole token. A glob with no
  usable run, such as `f=*Ke*` or `f=a*b`, and a glob that could match a number or a
  boolean in the field, make every event that has the field a candidate.
- The `f=v*` and comparison row has one exception on every profile: a value of 255
  bytes or more is in no value column. When an event in the time range holds one in
  that field, Trailgrep checks rows.
- Value expansion, described above, moves the "gateway checks" cells to "engine" for a
  text field with at most 1,000 distinct values among the candidates. A narrowed glob
  has few candidates when its run is distinctive, and the answer is then exact. When a
  run behind a leading `*` is left out, the candidates are every event with the
  cheaper tokens, up to 2,000. They are checked row by row when they hold more than
  1,000 distinct values: complete, not `partial`, and not `exact`. Field globs are
  never expanded.

"Gateway checks rows" means the query is still correct. A count or a group-by over it
reads the matching rows, up to the scan limit, and reports `partial` when the limit is
reached.

The table has no column for `slim`. For an `ecs.*` field, `slim` answers as `compact`
does. A field outside `ecs.*` has no value column and no tokens of its own there, so
the first three rows of the table change for it:

- `f=v` and `f in $set` are narrowed through the tokens of `_all`, and the gateway
  checks rows.
- `f!=v`, `f=*` and comparisons cannot be narrowed by the engine. The gateway checks
  every row that the rest of the filter leaves.
- `stats`, `timechart` and `top` that group by or aggregate such a field are not
  aggregated by the engine. The executor reads the events instead.

This comes from compiling those forms with the query compiler for the `slim` profile.
They were not timed on a live engine.

How to choose:

- `full` for sources that people search by hand every day with words inside a field,
  such as identity and cloud audit logs.
- `lean`, the default for a new index, for sources that are searched by exact value,
  such as flow logs, DNS, proxy and load balancer logs.
- `compact` for long retention that is kept mostly for compliance and rare lookups.
- `slim` for very large sources that are searched and counted only through their
  normalized `ecs.*` fields.

On `lean`, `compact` and `slim`, prefer `=` to `:`. This filter is answered by the
engine on `full`, `lean` and `compact`. On `slim` it reads events, because `dstaddr`,
`dstport` and `srcaddr` are not `ecs.*` fields:

```query
_index=flow dstaddr=203.0.113.80 dstport=443
| stats count() as flows by srcaddr
```

The profile also decides the size of the index. Measured after the engine's merges had
settled, on the public flaws.cloud CloudTrail data set (1,939,207 events, 2.39 GB of raw
JSON), on one laptop:

| Profile | Index size, share of raw JSON | Ingest speed, 8 worker processes |
|---|---|---|
| `full` | 57.6% | 42.2 MB/s |
| `lean` | 35.6% | 40.3 MB/s |
| `compact` | 27.8% | 45.0 MB/s |
| `slim` | 24.1% | Not recorded |

The figures are recorded in `bench/results/measured.json` in the repository. The `slim`
row comes from a later run on the same data set. The plan's target for index size, B2,
is under 25%. Only `slim` is under it on this data set; the other three profiles did
not meet it. The built-in [chunk engine](../operations/chunk-engine.md) measured 9.5%
on the same data set, and pays for it in search time: a count by a field over all
events took 450 ms with 8 worker processes there, and 10 ms on Quickwit `lean`.
[Index profiles](../ingestion/index-profiles.md) has the method and the price of each
profile.

## Where it is slow, and why

### Leading wildcards

```query
_type=aws:cloudtrail userAgent:*cli
```

The term dictionary is sorted, so `userAgent:boto*` is a seek to a prefix. A pattern
that starts with `*` has no prefix to seek to. The engine has to walk the whole
dictionary of that field in every split in the time range. The answer is correct. It is
slow in proportion to the number of distinct tokens, not the number of matches.

What to do: search for the whole token (`userAgent:cli`), or anchor the pattern at the
start of a token.

### Substrings inside a token

Tokens are runs of letters and digits. `userAgent:aws-cl` does not match
`aws-cli/2.15.30` because `cl` is not a whole token. Matching inside a token needs
wildcards on both sides, which is the leading-wildcard case again.

### Globs over a whole value

```query
_type=aws:cloudtrail eventName=*AccessKey*
```

This glob is fast, because the engine can pick the candidates: only events with a token
that contains `accesskey`. Measured on a `lean` index with the public CloudTrail data
set (1,939,207 events), on one laptop:

| Query | First run | Warm | Result |
|---|---|---|---|
| `eventName=*AccessKey*`, the newest 100 events | 613 ms | 104 ms | Exact, 4 requests to the engine |
| `eventName=*AccessKey* \| stats count()` | 251 ms | 30 ms | 1,189, exact |
| `eventName=*Key*`, the newest 100 events | 585 ms | 279 ms | 100 events |
| `eventName=*Key* \| stats count()` | 128 ms | 27 ms | 14,405, exact |

Before globs were narrowed, the first query took 34.5 seconds and 89 requests, and the
second one stopped at the scan limit of 200,000 rows after 9.1 seconds with a partial
count of 294.

What is still checked row by row, over every event that has the field:

- A glob without a run of three letters or digits: `eventName=*Ke*`, `userAgent=a*b`.
- A glob that could match a number or a boolean in the field: `dstport=*43`.
- A narrowed glob whose candidates hold more than 1,000 distinct values is checked row
  by row too, but only over the candidates.

What to do: give the glob one run of three or more letters or digits, or anchor it at
the start (`f=prefix*`), which is a range in the value column.

### Filters that are not exact

```query
_type=aws:cloudtrail sourceIPAddress=198.51.100.16/28
```

The engine has no CIDR operator for schemaless fields. A `/28` compiles to "the field
exists", so every CloudTrail event in the time range that has a `sourceIPAddress` is a
candidate, and each one is fetched and tested in Python. A `/24` is much cheaper,
because it compiles to a string prefix range and only the events in that range are
re-checked.

The same applies to the other rows marked "No" in the table above. What to do: add an
exact term that narrows the candidates first, and keep the time range short.

```query
_type=aws:cloudtrail eventName=ConsoleLogin sourceIPAddress=198.51.100.16/28
```

Here the engine returns only console logins, and the matcher checks the address range
on those.

### Very high-cardinality group-bys

```query
_type=aws:cloudtrail
| stats count() as n by requestID
| sort -n
| head 10
```

`requestID` is different on almost every event. The engine computes the groups per split
and merges them, shipping the group keys between nodes. Memory is bounded, so the engine
truncates, and a truncated grouped result is marked `approximate`. With three or more
`by` fields, or an aggregate that cannot be pushed down (`values`, `first`, `last`,
`stdev`, or an expression), the query takes the scan path and is limited by `max_scan`.

What to do: filter first, group by a field with fewer values, and use `top` when you
want the most frequent values.

```query
_type=aws:cloudtrail eventSource=s3.amazonaws.com
| top 10 userIdentity.arn
```

### Other things that cost time

- **Many small splits.** Data ingested in the last few minutes sits in small splits
  until they are merged. A query over recent data opens more files per gigabyte than a
  query over last month's data.
- **Deep paging.** Event queries return the newest events first and page with a cursor.
  The engine returns at most 10,000 hits per page.
- **Long values.** The engine drops a token longer than 255 bytes. Trailgrep also writes
  such tokens into `_all` in 200-byte pieces, so a bare-term search for the start of the
  value finds the event. A search inside a named field does not. A whole value of 255
  bytes or more is in no value column either. Trailgrep records which fields of an event
  hold one, so `f=*` still finds the event, and a prefix or a comparison on that field
  is checked row by row.
- **Timestamps in your own fields.** A string in full RFC 3339 form, such as
  `2026-12-20T09:00:00Z`, is stored by the engine as a date, not as text. It has no
  tokens in its field. Trailgrep adds a date range for a term that such a value could
  satisfy and checks the rows, so the answer is right, and a count over it reads rows.
  A group key of such a field is shown in UTC.
- **Very common terms.** A bare term such as `true` matches a large share of all
  events. Counting them is fine. Fetching them is not. Combine it with a selective term.

## What was measured, and the targets

Two figures were measured on one laptop with the public CloudTrail data set: the index
sizes and ingest speeds in the table above. Two more come from development runs on the
same 1,939,207 events and are not in a result file. A group-by over all of them took 8
to 36 ms. That is a pushed-down aggregation on a warm, local index. The glob timings
under "Globs over a whole value" are single runs on a `lean` index. Neither is a search
latency benchmark.

The latency targets in the build plan are still targets. No measurement has been
published for them.

| Benchmark | Target |
|---|---|
| B4, search latency | Warm 95th percentile under 300 ms for lookups and under 1.5 s for aggregations, on 10 GB and 100 GB of raw logs on one machine |
| B5, baselines on the same machine | 50 times faster on lookups than DuckDB on Parquet, DuckDB on gzipped JSON, and ripgrep on gzip |
| B9, scale on AWS | Lookups under 2 s at 10 TB. Not possible until the project runs on AWS |

The six query classes to be measured are: lookup by IP, user or access key; a rare token
anywhere; a substring; a count by field; a time histogram; and an entity timeline across
sources. Results will include the slow classes, not only the lookups. The current status
is in [Limits and status](limits.md).
