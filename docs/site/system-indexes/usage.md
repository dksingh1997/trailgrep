---
title: The _usage index
description: See how much data each index, source type and connection used, and work out what it costs with a calculation you can repeat.
order: 20
---

# The `_usage` index

`_usage` holds one event for every amount Trailgrep measures: bytes and events collected,
ingested and indexed, queries run, and bytes and events scanned. Use it to see which
source is growing, who scans the most data, and to check a bill by adding up the same
numbers yourself.

Reading it needs the `usage:read` permission. Of the built-in roles, `admin` and
`detection_engineer` have it.

## The shortest example

How much did each index ingest?

```query
_index=_usage metric=bytes_ingested | stats sum(amount) as bytes by index | eval gb = bytes / 1000000000 | sort -bytes
```

On a test workspace with 2.5 GB of CloudTrail and 0.5 GB of Okta events in `main`, this
returned:

```text
index  bytes       gb
main   3000000000  3
```

> **Note** This query and the others on this page were run against the in-memory test
> engine, with the index addressed by its engine name `usage`. The API calls were made
> in-process against a test store, not over HTTP to a running server.

## What an event looks like

```json
{
  "_time": "2026-12-24T10:05:00Z",
  "_type": "trailgrep:usage",
  "_id": "51183dda77391485",
  "metric": "bytes_ingested",
  "amount": 52000,
  "event_id": "example",
  "index": "main",
  "source_type": "aws:cloudtrail",
  "connection_id": "con_example"
}
```

## Fields

| Field | Meaning |
|---|---|
| `_time` | When the amount was measured, in UTC |
| `_type` | Always `trailgrep:usage` |
| `_id` | Identifies the event. A retry of the same write has the same `_id` |
| `metric` | What was measured. See the list below |
| `amount` | How much: a number that is never negative |
| `index` | The index the data went to or was read from |
| `source_type` | The source type of the data, for collection and ingestion |
| `connection_id` | The connection the data came through, when known |
| `actor.id`, `actor.type` | Who caused it, for queries. `actor.name` is present when the writer knows it |
| `source` | Where a query came from: `api`, `app`, `cli`, `mcp` or `system` |
| `detail` | Anything else the writer recorded |

A field is left out when it does not apply. An ingest event has no `actor`. A query event
has no `source_type`.

### Metrics

| Metric | Unit | Counted when |
|---|---|---|
| `bytes_collected`, `events_collected` | bytes, events | Data is received by a collector or a receiver |
| `bytes_ingested`, `events_ingested` | bytes, events | Events are parsed and written to an index. This is what the cost estimate uses |
| `bytes_indexed` | bytes | The size of the index data that was produced |
| `queries_run` | queries | A query is run |
| `bytes_scanned`, `events_scanned` | bytes, events | A query reads data |

A query records `queries_run`, `events_scanned` when it read events after the engine, and
`bytes_scanned` when the bytes are known. The bytes are the executor's own figure when it
gives one. Otherwise the server estimates them: the events read times the mean event
size of the indexes read, from the engine's index statistics. In a run of the server in
one process, a query produced `queries_run` and `events_scanned` and no `bytes_scanned`,
because the in-memory test engine reports no index size.

## Useful queries

Ingested bytes per source type and connection:

```query
_index=_usage metric=bytes_ingested | stats sum(amount) as bytes by source_type, connection_id | sort -bytes
```

Ingested bytes per day and source type:

```query
_index=_usage metric=bytes_ingested | timechart span=1d sum(amount) by source_type
```

Who scans the most, and from where:

```query
_index=_usage metric=events_scanned | stats sum(amount) as events, count() as queries by actor.id, source | sort -events
```

Every metric at a glance:

```query
_index=_usage | stats sum(amount) by metric
```

## Usage roll-ups from the API

`GET /v1/usage/summary` adds up the daily usage counters that Trailgrep keeps in its
metadata store. It answers without the search engine, so it also works while the engine
is down. It needs `usage:read`.

| Parameter | Meaning |
|---|---|
| `start`, `end` | The first and last UTC day, both included, as `2026-12-01`, an RFC 3339 time or a relative form such as `-7d`. The default is the last 30 days |
| `by` | `day` (default), `index`, `source_type` or `connection`. Or `day` with one other, as `day,source_type` |

`GET /v1/usage/summary?by=index&start=2026-12-01&end=2026-12-24` returned this on a test
store (the counters that were zero are left out here to keep the example short):

```json
{
  "start": "2026-12-01",
  "end": "2026-12-24",
  "by": "index",
  "items": [
    {
      "index": "main",
      "retention_days": 90,
      "retention_tier": "90d",
      "profile": "full",
      "bytes_ingested": 3000000000,
      "events_ingested": 1010,
      "gb_ingested": 3.0
    },
    {
      "index": "netflow",
      "retention_days": 30,
      "retention_tier": "30d",
      "profile": "lean",
      "bytes_ingested": 12345678901,
      "events_ingested": 5000,
      "gb_ingested": 12.345679
    }
  ],
  "totals": {
    "bytes_ingested": 15345678901,
    "events_ingested": 6010,
    "gb_ingested": 15.345679
  },
  "next": null
}
```

Each item has all eight metrics, and `gb_ingested`, which is `bytes_ingested` divided by
1,000,000,000 and rounded to 6 decimal places.

A grouping that does not exist is refused with a 400:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "Cannot group usage by 'team'. Use one of: day, index, source_type, connection.",
    "field": "by"
  }
}
```

### Usage by connection

The daily counters are kept per index and source type, not per connection. For
`by=connection`, Trailgrep matches each index and source type to the connections that send
that source type to that index.

- When exactly one connection matches, the item has its `connection_id` and
  `connection_name`.
- When several connections match, the item lists them in `connection_ids` and has
  `shared: true`. The amount is not split between them.
- When none matches, `connection_id` is `null`.

For an exact figure per connection, query the `_usage` index, where each event carries
its own `connection_id`.

## The cost estimate

`GET /v1/usage/estimate` prices the ingested bytes of each index and adds the base fee
of the price table. The default range is this month to date. It needs `usage:read`.

Unless you save a price table of your own, the estimate uses the list price of the
hosted Startup plan: a base fee of $20 for each calendar month, plus $0.10 per GB
ingested with the index in your own bucket. The rate is the same for every index
profile, and no GB is free. `basis` in the answer says which prices were used. The list
price is defined in one place, `docs/spec/pricing.md` in the repository, and
[Usage and cost](../operations/usage-and-cost.md) explains it. A self-hosted deployment
is not charged this amount. It shows what the same usage would cost on the hosted
service, and it is a figure for internal chargeback.

`GET /v1/usage/estimate?start=2026-12-01&end=2026-12-24` returned this for three
indexes with different profiles:

```json
{
  "currency": "USD",
  "bytes_per_gb": 1000000000,
  "lines": [
    {
      "index": "archive",
      "profile": "compact",
      "retention_days": 400,
      "retention_tier": "2y",
      "bytes_ingested": 80000000000,
      "gb": 80.0,
      "free_bytes": 0,
      "billable_bytes": 80000000000,
      "rate_per_gb": 0.1,
      "amount": 8.0
    },
    {
      "index": "cloud",
      "profile": "full",
      "retention_days": 90,
      "retention_tier": "90d",
      "bytes_ingested": 60000000000,
      "gb": 60.0,
      "free_bytes": 0,
      "billable_bytes": 60000000000,
      "rate_per_gb": 0.1,
      "amount": 6.0
    },
    {
      "index": "netflow",
      "profile": "lean",
      "retention_days": 30,
      "retention_tier": "30d",
      "bytes_ingested": 212345678901,
      "gb": 212.345679,
      "free_bytes": 0,
      "billable_bytes": 212345678901,
      "rate_per_gb": 0.1,
      "amount": 21.23
    }
  ],
  "bytes_ingested": 352345678901,
  "gb_ingested": 352.345679,
  "free_bytes": 0,
  "free_bytes_used": 0,
  "base_per_month": 20.0,
  "base_months": 1,
  "base_amount": 20.0,
  "usage_amount": 35.23,
  "total": 55.23,
  "complete": true,
  "unpriced": [],
  "rounding": "1 GB is 1,000,000,000 bytes. The amount of each index is its billable bytes x rate_per_gb / 1,000,000,000, rounded to 2 decimal places, half away from zero. The total is the sum of the rounded amounts plus the base fee, which counts once for each calendar month billed. When the price table has a free allowance, the allowance of a month is taken from the indexes with the highest rate first.",
  "notes": [],
  "start": "2026-12-01",
  "end": "2026-12-24",
  "priced": true,
  "basis": "hosted_price",
  "free_gb_per_month": 0.0,
  "note": "Amounts use the list price of the hosted Startup plan: 20 USD a month for the workspace, counted once for each calendar month in the range, plus 0.10 USD per GB ingested with the index in your own bucket. Nothing else is charged. A self-hosted deployment pays only its own cloud bill. Save your own table in the `pricing` setting to use other rates, for example for internal chargeback."
}
```

> **Note** This answer was produced on 26 December 2026 by calling the route in the
> server code with a temporary metadata store and usage counters written by hand. No
> HTTP socket was opened.

### The fields of the answer

| Field | Meaning |
|---|---|
| `basis` | Where the prices come from: `hosted_price` for the list price, `price_table` for a table you saved, `unpriced` when amounts are turned off |
| `base_per_month` | The base fee of the price table in force, for each calendar month. 20.0 under the list price, 0.0 when a table of your own has none |
| `base_months` | The number of calendar months the range touches. Each counts whole, also the month that is not over and a month with no ingest |
| `base_amount` | `base_per_month` times `base_months` |
| `usage_amount` | The sum of the line amounts: what the GB cost |
| `total` | `usage_amount` plus `base_amount` |
| `free_gb_per_month` | The free allowance of the price table in force, in GB for each calendar month. 0.0 under the list price |
| `free_bytes` | At the top level: the allowance for the months the range covers, in bytes. On a line: the part of the allowance that this index used |
| `free_bytes_used` | How much of the allowance the usage consumed |
| `billable_bytes` | On a line: `bytes_ingested` minus `free_bytes`. This is what the rate is applied to |
| `rate_per_gb`, `amount` | The rate and the amount of the line. Both are `null` on a line that has no price |
| `priced` | `false` only when amounts are turned off |
| `complete`, `unpriced` | `complete` is `false` when a line has no amount. `unpriced` names those indexes, and `total` leaves them out |
| `note` | Present when the list price was used or amounts are off. It says so in a sentence |

### How the amount is worked out

The same usage and the same price table always give the same numbers. The rules are:

1. One line per index, in order of index name.
2. 1 GB is 1,000,000,000 bytes.
3. The amount of a line is `billable_bytes` times `rate_per_gb`, divided by
   1,000,000,000. It is calculated exactly, in decimal arithmetic, and then rounded to 2
   decimal places. A half rounds away from zero: 1.005 becomes 1.01.
4. `usage_amount` is the sum of the rounded line amounts, so the lines always add up to
   it.
5. `base_amount` is the base fee times the number of calendar months the range touches.
   A month counts its base fee whole, so an estimate for this month to date already
   shows all of it, and a month with no ingest costs the base fee.
6. `total` is `usage_amount` plus `base_amount`.
7. A range that spans calendar months is estimated month by month.

You can check the example by hand. For `netflow`: 212,345,678,901 bytes times 0.1,
divided by 1,000,000,000, is 21.2345678901, which rounds to 21.23. The three lines add
up to 35.23, and with the base fee of 20.00 the total is 55.23.

The list price has no free allowance, so `free_bytes` is 0 and `billable_bytes` equals
`bytes_ingested`. A table of your own may have one; see "Your own price table" below.

The retention tier of an index is `30d` for up to 30 days, `90d` for up to 90 days, and
then whole years: `1y` for up to 365 days, `2y` for up to 730 days, and so on. The list
price does not depend on the tier when the index is in your own bucket. A table of your
own may.

### A quote before you ingest

`GET /v1/usage/quote` answers what a steady ingest would cost, before any data exists.
It prices one index over a year of 365 days in 12 equal months, with the same function
that prices real usage, so a quote and an estimate for the same bytes agree. It needs
`usage:read`.

| Parameter | Meaning | Default |
|---|---|---|
| `gb_per_day` | GB of logs a day. Required | none |
| `profile` | `full`, `lean`, `compact` or `slim`. The list price is the same for all four; a table of your own may price each | `lean` |
| `retention_days` | How long the index keeps events, in whole days | 30 |
| `hosted_index` | `true` when the hosted service keeps the index instead of your bucket. This adds a storage rate for each month the retention needs | `false` |

`GET /v1/usage/quote?gb_per_day=250` returned:

```json
{
  "gb_per_day": 250.0,
  "profile": "lean",
  "retention_days": 30,
  "retention_tier": "30d",
  "hosted_index": false,
  "currency": "USD",
  "basis": "hosted_price",
  "priced": true,
  "rate_per_gb": 0.1,
  "base_per_month": 20.0,
  "free_gb_per_month": 0.0,
  "month": {
    "bytes_ingested": 7604166666667,
    "gb": 7604.166667,
    "free_bytes": 0,
    "billable_bytes": 7604166666667,
    "billable_gb": 7604.166667,
    "usage_amount": 760.42,
    "base_amount": 20.0,
    "amount": 780.42
  },
  "year": {
    "gb": 91250.0,
    "usage_amount": 9125.04,
    "base_amount": 240.0,
    "amount": 9365.04
  },
  "effective_rate_per_gb": 0.1026,
  "assumptions": [
    "One index. A year is 365 days in 12 equal months.",
    "The year is 12 times the month, so the base fee counts 12 times.",
    "Only the base fee and GB ingested are charged: not queries, scanned bytes, users, rules, alerts, sources or agents."
  ],
  "rounding": "1 GB is 1,000,000,000 bytes. The amount of each index is its billable bytes x rate_per_gb / 1,000,000,000, rounded to 2 decimal places, half away from zero. The total is the sum of the rounded amounts plus the base fee, which counts once for each calendar month billed. When the price table has a free allowance, the allowance of a month is taken from the indexes with the highest rate first."
}
```

> **Note** This answer came from the route handler called in a test process. No server
> was listening.

- `month.amount` is `month.usage_amount` plus `month.base_amount`, and `year.amount` is
  12 times `month.amount`. `effective_rate_per_gb` is the year's amount, base fee
  included, divided by the year's GB.
- With `gb_per_day=0` the month is the base fee alone, 20.0.
- A parameter the route does not know is refused by name with status 400, so a typing
  mistake cannot give you a quote for something else.
- With a price table of your own the quote uses it, `basis` is `price_table` and
  `hosted_index` is ignored. With `{"off": true}` the quote uses the list price and says
  so in `note`.
- The quote assumes one index and the same volume every day. Real usage is priced by
  `GET /v1/usage/estimate`.

### The rates in use

`GET /v1/usage` answers for the usage page of the web app: totals, a line for each index
and a series for each day. Its `rates` list has one entry for each rate in use, with
`profile`, `retention_days`, `retention_tier` and `rate_per_gb`. The entries are ordered
by profile, then by retention, so the same usage always gives the same list.

### Your own price table

Save a table as the `pricing` setting to use your own rates, for example to charge
teams internally. It has the same shape as the list price table, which is:

```json
{
  "name": "list",
  "currency": "USD",
  "base_per_month": "20",
  "free_gb_per_month": 0,
  "rates": {"full": "0.10", "lean": "0.10", "compact": "0.10", "slim": "0.10"}
}
```

The list price table holds a rate for each profile, and the four are the same. A table
of your own may tell them apart. It is used as it is: an index whose profile has no
rate in it gets no amount and is listed under `unpriced`. A table without
`base_per_month` has no base fee, and one without `free_gb_per_month` has no allowance.

When a table has a free allowance, the allowance of a month is taken from the indexes
with the highest rate first, indexes with the same rate in order of name. Each month
gets its allowance once, and none of it moves to another month. With this table saved:

```json
{
  "currency": "USD",
  "base_per_month": "50",
  "free_gb_per_month": 100,
  "rates": {"full": "0.25", "lean": "0.15", "compact": "0.10", "slim": "0.10"}
}
```

the estimate of the same three indexes answered this. The fields that did not change
are left out:

```json
{
  "lines": [
    {
      "index": "archive",
      "profile": "compact",
      "free_bytes": 0,
      "billable_bytes": 80000000000,
      "rate_per_gb": 0.1,
      "amount": 8.0
    },
    {
      "index": "cloud",
      "profile": "full",
      "free_bytes": 60000000000,
      "billable_bytes": 0,
      "rate_per_gb": 0.25,
      "amount": 0.0
    },
    {
      "index": "netflow",
      "profile": "lean",
      "free_bytes": 40000000000,
      "billable_bytes": 172345678901,
      "rate_per_gb": 0.15,
      "amount": 25.85
    }
  ],
  "free_bytes": 100000000000,
  "free_bytes_used": 100000000000,
  "base_per_month": 50.0,
  "base_months": 1,
  "base_amount": 50.0,
  "usage_amount": 33.85,
  "total": 83.85,
  "basis": "price_table",
  "free_gb_per_month": 100.0
}
```

`cloud` (`full`) has the highest rate and is free in full, `netflow` (`lean`) gets the
remaining 40 GB, and `archive` (`compact`) gets none. For `netflow`: 172,345,678,901
billable bytes times 0.15, divided by 1,000,000,000, is 25.85185..., which rounds to
25.85.

A rate may also be an object with one rate for each retention tier, keyed `30d`, `90d`,
`1y` and so on. Write rates as text or whole numbers, so that no binary rounding gets
in. With a table of your own, `basis` is `price_table`.

To show no amounts at all, save `{"off": true}`. The lines then carry GB only, `priced`
is `false` and `basis` is `unpriced`.

### Lines without an amount

A line has `amount: null` and a `reason` when the price table has no rate for its
profile and tier, when the table prices by tier and the index has no retention period,
or when usage was recorded without an index. Its bytes are still
shown. The response then has `complete: false` and names the indexes in `unpriced`, and
the `total` covers only the priced lines.

## Limits

- **The estimate is an estimate.** It prices ingested bytes and the base fee of the
  price table only. It does not include
  storage, compute or network charges from your cloud provider, and it is not an invoice.
- **Retention is read when you ask.** A line uses the index's retention and profile as
  they are now, for the whole range, even if they were changed during the range.
- **Counters and events are separate records.** The API reads the daily counters in the
  metadata store. Queries read the `_usage` events in the search engine. If usage events
  were dropped while the engine was down (see [Built-in indexes](index.md)), a query can
  show less than the API. The counters are the figure to trust.
- **Not tested against a live deployment.** The roll-ups, the estimate and its rounding
  are covered by unit tests. Whether every part of the server reports its usage was not
  tested here.
