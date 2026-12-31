# Spec: event model and engine mapping

Status: v0, 24 Dec 2026. Every statement about Quickwit below was checked against a live
0.9.3 node with `bench/spikes/engine_semantics.py` unless marked *unverified*.

## 1. Event

An event is one JSON object. Ingest keeps the source fields untouched and adds reserved
fields, all starting with an underscore.

| Field | Type | Meaning |
|---|---|---|
| `_time` | RFC 3339 UTC string, millisecond precision | Event time. Quickwit `datetime`, fast, the index timestamp field |
| `_type` | string | Source type, for example `aws:cloudtrail`, `okta:system`, `github:audit`, `custom:json` |
| `_id` | 16 hex chars | First 16 hex of SHA-1 over `"<object key>#<record ordinal>"`. Stable across re-ingest |
| `_file` | string | Object key or path the event came from |
| `_ingest_time` | RFC 3339 UTC string | When ingest processed the event |
| `_all` | list of strings | One entry per leaf value, used for search without a field name. Indexed, not stored. Leaves of `_time`, `_id`, `_file` and `_ingest_time` are left out, so a bare term never matches them. A value that occurs several times in one event is stored once |
| `_long` | list of strings | Only on an event that holds a string of 255 bytes or more: the path of every field with such a value, and every parent of such a path. Such a value is in no value column, so `_long` is how the engine knows the field exists and how the compiler knows which filters must be checked after the engine (section 7). One raw term per path, no positions, not a value column |
| `ecs` | object | Normalised fields using Elastic Common Schema names (section 4) |

`_index` is virtual. It names the Trailgrep index and maps to the Quickwit index
`trailgrep-<name>`. It is never stored in the event. Every event a query returns carries it,
set by the executor to the index the event was read from; bare terms and field globs do
not see it.

Source field names beginning with `_` are renamed with a `src` prefix (`_foo` becomes
`src_foo`) so they cannot collide with reserved fields.

## 2. Flattening

`flatten(event) -> dict[path, list[leaf]]` is the single definition of "the value of a
field". The row matcher, the ingest layer and the tests all use it.

- Nested object keys join with `.`: `{"a": {"b": 1}}` gives `a.b -> [1]`.
- A key that itself contains dots is treated as nested: `{"a.b": 1}` gives `a.b -> [1]`.
- Arrays add no path segment. Every element contributes to the same path:
  `{"r": [{"t": "x"}, {"t": "y"}]}` gives `r.t -> ["x", "y"]`.
- Leaves are strings, integers, floats and booleans. `null`, empty objects and empty
  arrays produce no leaf, so the field does not exist.
- Booleans match as the strings `true` and `false`.
- `_all` is excluded from flattening output.

## 3. Tokens

`tokenize(text) -> list[str]` must agree with Quickwit's `default` tokenizer:

1. Lowercase the text (Unicode aware).
2. A token is a maximal run of alphanumeric characters. Everything else, including `_`,
   `.`, `-`, `/`, `:` and `@`, is a boundary.
3. Tokens of 255 UTF-8 bytes or more are dropped by Quickwit and cannot be found.

Examples: `deploy_bot` gives `deploy`, `bot`. `185.220.101.4` gives `185`, `220`, `101`,
`4`. `aws-cli/2.0.1` gives `aws`, `cli`, `2`, `0`, `1`. `foo123bar` is one token.

Long tokens: when ingest builds `_all`, any token over 200 bytes is also written as
consecutive 200-byte chunks, so a search for a prefix of it still finds the event. Search
inside a named field cannot find such values; the query layer reports this as a known gap.

## 4. Normalised fields

Each source maps what it can into `ecs`. Sources leave a field out when they have no value.

| Field | Meaning |
|---|---|
| `ecs.event.action` | What happened, for example `CreateAccessKey`, `user.session.start` |
| `ecs.event.outcome` | `success`, `failure` or `unknown` |
| `ecs.event.provider` | Service that emitted it, for example `iam.amazonaws.com` |
| `ecs.user.name` | Acting user or principal, lowest-level name available |
| `ecs.user.id` | Stable id of the acting principal (ARN, Okta id, GitHub login id) |
| `ecs.user.email` | Email when the source has one |
| `ecs.user.access_key.id` | Id of the access key or API token the call was made with: the access key id in CloudTrail, GuardDuty and Amazon EKS audit events, the token id in GitHub, Okta and OpenAI audit events, the service account key name in GCP audit events |
| `ecs.user.target.name` | User acted upon |
| `ecs.source.ip` | Client IP as a string. When an event names several addresses, the first one |
| `ecs.related.ip` | Every address the event names, a list. Kubernetes audit events fill it from `sourceIPs`: the client first, then each proxy or load balancer |
| `ecs.source.port` | Client port, an integer |
| `ecs.source.geo.country_iso_code` | Two-letter country, when enrichment is on |
| `ecs.destination.ip` | Server IP as a string: the far end of a connection, or the origin behind a proxy |
| `ecs.destination.port` | Server port, an integer |
| `ecs.network.transport` | Transport protocol in lower case: `tcp`, `udp`, `icmp`; the IANA number as a string when it has no common name |
| `ecs.dns.question.name` | Name that was queried, without the trailing dot |
| `ecs.dns.question.type` | Record type that was queried: `A`, `AAAA`, `TXT` |
| `ecs.dns.response_code` | DNS response code by name: `NOERROR`, `NXDOMAIN`, `SERVFAIL` |
| `ecs.url.domain` | Host name of the URL requested, without a port |
| `ecs.url.port` | Port of the URL requested, an integer, when the request names one. Zeek HTTP events split the `Host` header into `ecs.url.domain` and `ecs.url.port` |
| `ecs.url.path` | Path of the URL requested, without the query string |
| `ecs.http.request.method` | HTTP method in upper case: `GET`, `POST` |
| `ecs.http.response.status_code` | HTTP status code of the response, an integer |
| `ecs.user_agent.original` | User agent string |
| `ecs.cloud.provider`, `ecs.cloud.account.id`, `ecs.cloud.region` | Cloud context |
| `ecs.resource.name`, `ecs.resource.type` | Main object acted upon (not in ECS proper) |
| `ecs.error.code`, `ecs.error.message` | Failure detail |

## 5. Quickwit index template

One Quickwit index per Trailgrep index. Index id: `trailgrep-<name>`, where `<name>` matches
`[a-z][a-z0-9-]{0,62}`. System indexes: `trailgrep-detections`, `trailgrep-audit`, `trailgrep-usage`.

```json
{
  "version": "0.8",
  "index_id": "trailgrep-<name>",
  "doc_mapping": {
    "mode": "dynamic",
    "dynamic_mapping": {
      "indexed": true, "stored": true, "tokenizer": "default",
      "record": "position", "expand_dots": true, "fast": true
    },
    "field_mappings": [
      {"name": "_time", "type": "datetime", "input_formats": ["rfc3339"],
       "fast": true, "fast_precision": "milliseconds"},
      {"name": "_ingest_time", "type": "datetime", "input_formats": ["rfc3339"],
       "fast": true, "fast_precision": "seconds"},
      {"name": "_type", "type": "text", "tokenizer": "raw", "fast": true},
      {"name": "_id", "type": "text", "tokenizer": "raw", "fast": false},
      {"name": "_file", "type": "text", "tokenizer": "raw", "fast": false},
      {"name": "_all", "type": "array<text>", "tokenizer": "default",
       "record": "position", "stored": false, "fast": false},
      {"name": "_long", "type": "array<text>", "tokenizer": "raw",
       "record": "basic", "fast": false}
    ],
    "timestamp_field": "_time"
  },
  "search_settings": {"default_search_fields": ["_all"]},
  "indexing_settings": {"commit_timeout_secs": 10}
}
```

This is the `full` profile. On `lean` and `compact` the `dynamic_mapping` is
`{"indexed": false, "stored": true, "expand_dots": true, "fast": true}` (no tokens per
field), and on `compact` the `record` of `_all` is `basic` (no positions). On `slim` the
`dynamic_mapping` has `"fast": false` as well (no value column per field), `_all` is as
on `compact`, and one more field mapping keeps the columns of the normalized fields:
`{"name": "ecs", "type": "json", "indexed": false, "stored": true, "fast": true,
"expand_dots": true}`. Quickwit takes an object for `ecs` and nothing else, so an event
with another kind of value there is refused and counted as rejected. See section 7.
`trailgrep.engine.index_config(name, profile=...)` builds all four.

## 6. What the engine does and does not do

Verified behaviour that the query compiler relies on:

| Need | Engine form | Exact? |
|---|---|---|
| Token or phrase anywhere | `match_phrase` on `_all` | Exact. Phrases do not span list entries |
| Token or phrase in a field | `match_phrase` on the field; case-insensitive | Exact for "contains these tokens in order" |
| Whole value equals, case-sensitive | `range` with `gte` = `lte` = value on the field (reads the stored column), AND-ed with `match_phrase` to use the index | Exact |
| Value starts with a string, case-sensitive | `range` `gte` prefix, `lt` prefix with last character incremented | Exact |
| Any of several tokens | `terms` with lowercased values | Exact for single-token values |
| Numeric compare | `range` on the field | Exact |
| Field exists | `exists`, OR-ed with a `term` on `_long` for the path | Exact. True for an object when any leaf below it has a value, a long one included (`_long` lists the parents too). An empty object and `null` are no value |
| Wildcard inside one token | `wildcard` with `case_insensitive` | Exact per token; slow with a leading `*` |
| Regex on one token | `regexp` | Per token only |
| Time range | `start_timestamp`, `end_timestamp` in seconds, or `range` on `_time` | Exact |
| Sort and paging | `sort` on `_time` with `search_after` | 10,000 hits per page maximum |
| Group and count | `terms`, nested `terms`, `composite` | Whole original-case values; approximate across splits when truncated |
| Time buckets | `date_histogram` with `fixed_interval` | No calendar intervals |
| Distinct count, percentiles, stats | `cardinality`, `percentiles`, `stats` | Estimates. Percentiles were wrong on a two-value set |

How values are typed. A dynamic field keeps a string as text (tokens on `full`, and the
value column), a number or a boolean as a typed value with no tokens, and a string in
full RFC 3339 form (`2026-12-20T09:00:00Z`) as a **date**: no tokens in its field, no text
comparison reaches it, and a group key shows it in UTC. The matcher sees the string in
every case. The compiler therefore adds a numeric `range` to a term a number could
satisfy and a date `range` to a term a timestamp string could satisfy; the date form is
narrowed through `_all` and always checked after the engine.

`Engine.field_types(indexes, fields, start, end)` returns
`{field: frozenset of kinds}` from the index metadata (`_field_caps`), with the kinds
`trailgrep.engine.FIELD_KINDS`: `text`, `int`, `float`, `bool`, `date`, `ip`, `bytes`,
`other`. The executor asks once per query and per subquery, and the compiler leaves out
the forms a field cannot need: a field without numbers needs no numeric form, a field
without dates no date clause. The answer may name a kind that only events outside the
range hold; it never misses one inside. The method is optional: without it every kind is
assumed possible.

Gaps the query layer must cover itself:

- No CIDR operator and no typed IP on schemaless fields.
- No whole-value case-insensitive match and no multi-token wildcard.
- No search inside values that are one token of 255 bytes or more.
- No value column for a string of 255 bytes or more: `range` forms pass such a leaf over.
  `_long` names the fields, so a prefix or a text comparison lets those events through
  and is checked after the engine, unless no event in range has a long value in the
  field. A comparison with a number against a long string stays unseen.
- No joins, sorting on computed columns, or expressions.
- Issue #7006 (boolean queries dropping hits) did not reproduce in 600 checks on 300,000
  documents, but it is open upstream, so every benchmark run re-checks counts.

All engine calls go through `trailgrep.engine`, using
`POST /api/v1/_elastic/<index>/_search` for search and `POST /api/v1/<index>/ingest` for
writes.

## 7. Index profiles

An index is created with one of four profiles. The profile is fixed for the life of the
index and is read back from the engine (`engine.index_caps(name)`), so no separate record
of it exists. A query over several indexes uses the capabilities they all share
(`weakest_caps`).

Which profile a new index gets: `lean`, when the index is created through the product
(the indexes API, a connection that names a new index, the CLI's `--profile` default),
from `trailgrep.queryapi.indexes.NEW_INDEX_PROFILE`. The list price is the same for
every profile (`pricing.md`). `trailgrep.engine.index_config(name)` called with no profile
builds `full`
(`trailgrep.engine.DEFAULT_PROFILE`); that is the library default, not the product's.

| Profile | Fields | `_all` | Index size against raw JSON | Ingest, 8 workers | CPU seconds per GB |
|---|---|---|---|---|---|
| `full` | Token index with positions, value column, stored | Tokens with positions | 57.6% | 42.2 MB/s | 151.8 |
| `lean` | Value column and stored only | Tokens with positions | 35.6% | 40.3 MB/s | 118.3 |
| `compact` | Value column and stored only | Tokens without positions | 27.8% | 45.0 MB/s | 111.8 |
| `slim` | Stored only; a value column for the fields under `ecs` (`SLIM_COLUMNS`) and for `_time`, `_ingest_time` and `_type` | Tokens without positions | 24.1% | Not recorded | 116.3 |

Measured after merges on the public flaws.cloud CloudTrail set (1,939,207 events,
2,389,223,452 raw bytes) on one laptop with the bench tool; the record is
`bench/results/measured.json`. The `slim` row comes from a later run on the same set;
the file records no ingest speed for it. From development runs on the same set that are not in a
result file: the server's backfill, which uses one worker, 12.8 MB/s; a group-by over all
events, 8 to 36 ms.

Results are the same on every profile, because the gateway checks each row against the
filter whenever the engine form is not exact. What changes is what the engine can answer
alone, and so what can be counted or grouped without reading rows:

| Query form | `full` | `lean` | `compact` |
|---|---|---|---|
| `f=v`, `f!=v`, `f=*`, `f=(a b)`, `f in <set>` | Engine | Engine (value column) | Engine (value column) |
| `f=v*` and comparisons | Engine, when no event in range holds a string of 255 bytes or more in `f` | Same | Same |
| `stats`, `timechart`, `top` over fields, with a filter the engine answers | Engine | Engine | Engine |
| One bare token, such as `alice` | Engine | Engine | Engine |
| A bare phrase or a value with several tokens, such as `198.51.100.7` | Engine | Engine | Engine narrows, gateway checks rows |
| `f:v`, `f:"a phrase"` (tokens inside one field) | Engine | Engine narrows through `_all`, gateway checks rows | Same as `lean` |
| `f:v*`, `f:*v*` (wildcard tokens inside one field) | Engine, when `f` holds only text or only whole numbers | Gateway checks rows | Gateway checks rows |
| `f=*v`, `f=a*b` (a glob over the whole value that is not a trailing `*`) | Gateway checks rows | Gateway checks rows | Gateway checks rows |
| CIDR membership, field globs | Gateway checks rows | Gateway checks rows | Gateway checks rows |

`f=*v` reads rows on every profile: the value column is sorted by value, so only a prefix
is a range in it, and no profile indexes suffixes.

**Value expansion** moves cells of this table to "Engine". A term that is not exact (a
token, wildcard tokens, a glob over the whole value, CIDR membership, and a `not` over
any of them) on a field that holds only text is replaced by the values that satisfy it:
the executor lists the distinct values of the field among the events the query narrows
to with one `terms` aggregation, tests each with the matcher's own test, and turns the
term into its narrowing AND one `range` per value that passed (runs of neighbouring
values when there are more than 64). It applies on every profile when the field has at
most 1,000 distinct values there (`execute.MAX_EXPANDED_VALUES`), no event in range holds
a string of 255 bytes or more in the field, and fewer than 8 expansions were already made
for the query (`execute.MAX_EXPANSIONS`). Otherwise the term stays as it was. Field globs
are never expanded.

"Gateway checks rows" means the query is still correct, but a count or a group-by over it
reads the matching rows, up to the scan limit, and reports `partial` when the limit is hit.

**`slim`** (`IndexCaps.columns`) is `compact` for a field under `ecs` and for the
reserved fields. Any other field has nothing of its own in the index: no tokens and no
value column. Measured on Quickwit 0.9.3, a `range`, a `match_phrase` and an aggregation
on such a field are refused with 400, and `exists` finds nothing, so the compiler asks
nothing of the field itself (`trailgrep.query.enginefilter`, "Fields without a value
column"):

- `f=v`, `f:v`, `f=(a b)`, `f in <set>` and a glob are narrowed through the tokens of
  `_all` and are never exact; the gateway checks rows.
- `f!=v`, `not f=v`, `f=*`, comparisons and a value that is written like a number but
  not as a plain integer have no tokens to ask for: they match every event, and the
  row check decides.
- `stats`, `timechart` and `top` that group by or aggregate such a field are not
  pushed down (`plan_pushdown` returns None); the executor reads the events.
- Value expansion does not apply: the engine cannot list the values of the field.
- A delete by filter on such a field is refused (`inexact_filter`), because a deletion
  needs an exact engine form.
- `weakest_caps` keeps the roots every index has, so one `slim` index in a query makes
  the whole query `slim`.

Choosing: `full` for sources that people search by hand every day with words inside a
field (identity, cloud audit), `lean` for sources that are searched by exact value or by
low-cardinality fields (flow logs, DNS, proxy, load balancer), `compact` for long
retention kept mostly for compliance and rare look-ups, `slim` for very large sources
that are searched and counted through their normalized fields alone. The list price per
GB does not depend on the profile (`docs/spec/pricing.md`); a price table that a
deployment saves may give a rate for each profile.

`trailgrep.engine` exposes `PROFILES`, `DEFAULT_PROFILE`,
`IndexCaps(profile, field_tokens, all_positions, long_paths=True, columns=None)`,
`SLIM_COLUMNS`, `has_column(caps, name)`, `caps_for(profile)`,
`caps_of_config(config)`, `weakest_caps(many)`, `index_config(..., profile=None)`,
`Engine.index_caps(name)`, `FIELD_KINDS` and `field_kinds(caps)`. `long_paths` is false
for an index made before `_long` existed: every value-column form then passes long
values over, and nothing can be recompiled as exact on their account.
