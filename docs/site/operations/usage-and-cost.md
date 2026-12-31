---
title: Usage and cost
description: Know exactly what Trailgrep meters, read the price table, and tell the measured numbers behind it from the assumed ones.
order: 20
---

# Usage and cost

Trailgrep meters one thing: gigabytes ingested. This page defines that number precisely,
shows where to read it, gives the price table, and prints the cost model behind the
price with every measured and every assumed input named. Use it to forecast a bill, to
charge teams internally, or to check the arithmetic yourself.

## The shortest example

```bash
curl http://127.0.0.1:8280/v1/usage/estimate -H "Authorization: Bearer $API_KEY"
```

The answer of the server code, after five Okta events had been ingested. The fields
that do not matter here are left out:

```json
{
  "currency": "USD",
  "lines": [
    {
      "index": "okta-system",
      "profile": "full",
      "bytes_ingested": 916,
      "gb": 1e-06,
      "billable_bytes": 916,
      "rate_per_gb": 0.1,
      "amount": 0.0
    }
  ],
  "bytes_ingested": 916,
  "base_per_month": 20.0,
  "base_months": 1,
  "base_amount": 20.0,
  "usage_amount": 0.0,
  "total": 20.0,
  "start": "2026-12-01",
  "end": "2026-12-20",
  "basis": "hosted_price"
}
```

The total is the base fee of the month, $20.00, which is counted whole, plus $0.00 for
916 bytes. `"basis": "hosted_price"` says the amounts use the list price of the hosted
Startup plan. On a self-hosted deployment nobody is owed that amount: it is what the
plan would charge for the same usage.

The default range is this month to date. Reading usage needs `usage:read`.

## What is metered

**A gigabyte ingested is 1,000,000,000 bytes of event source fields, counted when the
search engine accepts the event.**

The size of one event is the length of its source fields written as compact JSON in
UTF-8.

| Counted | Not counted |
|---|---|
| Every field the source sent, after your transform steps ran | The reserved fields Trailgrep adds, whose names start with `_`: `_time`, `_type`, `_id`, `_file`, `_ingest_time` |
| Fields a transform step added | The normalized `ecs` fields Trailgrep adds |
| | Fields a transform step removed |
| | Events a transform step dropped |
| | Events the engine refused |
| | Compression: a gzip file counts at its uncompressed event size |

Consequences worth knowing:

- Dropping noisy events and removing bulky fields in a
  [transform](../transform/index.md) lowers the metered volume.
- The size on disk in your bucket says little about the metered size. The five Okta
  events of the example are 916 bytes.
- An event that is ingested twice is counted twice. Files from object storage are
  ingested once; an HTTP push that your sender repeats is not. See
  [Replay and exactly-once behavior](../ingestion/replay.md).
- An event that is stored is counted, also when the request that carried it failed.
  When the search engine stores a part of a request and then fails, that part is
  counted at once, and the rest when it is sent again and accepted. When the engine
  cannot say whether a request was stored, nothing is counted until it can. The
  request is counted when the engine says that it is stored, which may be a later
  run of the connection or the server after a restart, and it is not counted when
  the engine says that it is not. Such a request is counted once, however many files
  its events came from. The usage record carries the time of the count, which is
  then later than the time the events were stored.
- An answer of the engine that does not account for every event of a request is not
  counted. The events are sent again, and are counted with the request that is
  accepted.
- An event that a server process stored and did not count, because the process
  stopped before the search engine answered, is counted by the process that starts
  next. With the built-in engine the record of finished files holds a receipt for
  every request that was on its way. The next process asks the engine about it, and
  counts the events when the engine says that they are in the index: once, with the
  time of that count. It does not count them when the engine says that they are not;
  they are then sent again and counted with that request. This holds for a
  connection that reads a bucket, polls an API or reads a stream, and for a
  [backfill](../ingestion/backfill.md), under "A server that stops".

Not metered at all: queries, scanned bytes, users, API calls, rules, alerts, sources
and agents. The usage API says so itself, in the `not_metered` list of `GET /v1/usage`.

## Where to read usage

| Call | Gives |
|---|---|
| `GET /v1/usage` | Totals, a line per index and a series per day, for the usage page of the web app |
| `GET /v1/usage/summary` | Counters grouped by `day`, `index`, `source_type` or `connection` |
| `GET /v1/usage/estimate` | The amount for each index and the total, with the rounding rule |
| The `_usage` index | One event per measurement, to query and chart |

`GET /v1/usage/summary?by=source_type` returned:

```json
{
  "start": "2026-11-21",
  "end": "2026-12-20",
  "by": "source_type",
  "items": [
    {
      "source_type": "okta:system",
      "bytes_ingested": 916,
      "events_ingested": 5,
      "gb_ingested": 1e-06
    }
  ]
}
```

The counters that were zero are left out here. The parameters, the grouping by
connection and the full estimate are described in
[The usage index](../system-indexes/usage.md). The built-in dashboard `ingest-usage`
charts the same numbers.

The counters are kept for each UTC day, index and source type in the metadata
database, so these calls answer while the search engine is down.

### What a query records

Queries are not charged, but each one is counted, so you can see who reads how much
before it becomes a capacity problem. A query a person or an API key runs writes one
`query.run` event to the audit log, with this under `detail`:

| Field | Holds |
|---|---|
| `query`, `start`, `end`, `indexes` | The query text, its time range and the indexes it read |
| `rows` | Events or rows returned |
| `events_scanned` | Events the query read |
| `bytes_scanned` | Bytes those events hold. Left out when it is not known |
| `bytes_scanned_estimated` | `true` when `bytes_scanned` is an estimate; see below |
| `duration_ms` | How long the query took |
| `request_id`, `source` | The request and where it came from; see [Request limits](request-limits.md) |

The same numbers are added to three usage counters: `queries_run`, `events_scanned`
and `bytes_scanned`. Queries the server runs for itself, such as rule evaluation, are
counted in the usage counters and not written to the audit log.

`bytes_scanned` is an estimate unless the query executor reports the bytes it read,
which the built-in executor does not do today. The estimate is the number of events
scanned times the average size of an event in each index, taken from the engine's
index statistics and remembered for a while. The statistics are read apart from the
query, so a slow store does not hold an answer back: a size that is remembered is
used while it is read again, and the first query of an index waits for its statistics
only until the search deadline (`TRAILGREP_SEARCH_TIMEOUT_SECONDS`). When they are
not there by then, or the engine gives none for an index, the field is left out and
nothing is invented. Treat it as a guide to which queries are heavy, not as a bill.

A refused query is recorded too, as `access.denied` with the query text. In the tests
a query over two indexes of 250-byte events recorded `events_scanned` times 250 as
`bytes_scanned`, marked as estimated.

## The price table

The price is defined in one place, `docs/spec/pricing.md` in the repository. This page
follows it. There are three plans:

| Plan | Price | What it is |
|---|---|---|
| Open source, self-hosted | Free | You run Trailgrep. You pay your own cloud bill and nothing else |
| Startup, hosted | $20 a month for a workspace, plus $0.10 per GB ingested | The hosted service, on infrastructure shared with other workspaces |
| Enterprise | Talk to us | Volume pricing, a dedicated deployment, single sign-on and support terms, by agreement |

The list price of the Startup plan, in US dollars:

| Item | Price |
|---|---|
| Base fee, for each calendar month of a workspace | $20 |
| Per GB ingested, index in your bucket | $0.10 |
| Index kept for you: add per GB for each month of retention | $0.005 |

- The base fee is flat. It is charged for every calendar month in UTC, also a month
  with no ingest.
- The rate is the same for every index, whatever its
  [profile](../ingestion/index-profiles.md).
- No GB is free. The list price has no free allowance.
- Nothing else is charged: not queries, scanned bytes, users, API calls, rules, alerts,
  sources, AI agents, dashboards or seats.
- Self-hosted is free. You pay your own cloud bill. The amounts the API shows are then
  a reference, or a basis for internal chargeback.
- With the index in your own bucket the rate does not depend on retention: you pay your
  cloud provider for the storage.
- The Enterprise plan has no list price. No page of this documentation states a number
  for it.

When the index is kept for you, months of retention are counted by tier: 1 month for
up to 30 days, 3 for up to 90 days, 12 for up to a year, then 12 for each further year
or part of one.

| Index kept for you for | 30 days | 90 days | 1 year |
|---|---|---|---|
| Per GB ingested | $0.105 | $0.115 | $0.16 |

An index kept for a year is $0.10 + 12 x $0.005 = $0.16 per GB.

### The formula

For each calendar month in UTC:

1. Add up the bytes ingested for each index.
2. Each index has one rate per GB: the rate of the table, and of its retention tier
   when the table prices retention.
3. The amount of an index is its bytes x rate / 1,000,000,000, in exact decimal
   arithmetic, rounded to cents, half away from zero.
4. The usage amount is the sum of the rounded amounts.
5. The total of the month is the base fee plus the usage amount.

A range that spans months is computed month by month. Every calendar month the range
touches counts its base fee whole, also a month the range covers only in part. An
estimate for this month to date therefore shows the base fee of the whole month. The
same usage and the same table always give the same amount.

One month at 250 GB a day: 250 x 365 / 12 = 7,604.17 GB; x $0.10 = $760.42; plus the
base fee of $20.00 is **$780.42**. Twelve such months are **$9,365.04**.

A month with no ingest is **$20.00**.

> **Note** The list prices are a proposal. They are set against costs measured on one
> laptop and public cloud prices, and they are not final until a run on cloud hardware
> confirms the cost. No hosted service exists and nobody has been charged them; see
> [Deployment models](../overview/deployment-models.md). `GET /v1/usage/estimate`
> prices a deployment without a table of its own at the list price with the index in
> your bucket, base fee included, and says so with `"basis": "hosted_price"`.

The index profile is chosen when an index is created. All four profiles return the
same results for every query, and the list price is the same for all four. See
[Index profiles](../ingestion/index-profiles.md).

### Use your own rates

Save a price table as the `pricing` setting. This needs `settings:write`:

```bash
curl -X PUT http://127.0.0.1:8280/v1/settings/pricing \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"value": {"currency": "USD", "free_gb_per_month": 0, "rates": {"full": "0.25", "lean": "0.15", "compact": "0.10"}}}'
```

The server code answered 200, and the next estimate carried `"basis": "price_table"`
and `"rate_per_gb": 0.25` for the `full` index. A table of your own is used as it is:
this one names no rate for `slim`, so an index on the `slim` profile would get no
amount, and the estimate would list it under `unpriced`. Add a `slim` rate when you
have such an index.

This table has no `base_per_month`, so the estimate has no base fee: `base_amount` is
0.0 and `total` is the amount for the GB alone. Add `"base_per_month": "20"` to charge
a flat amount for each calendar month, and a `free_gb_per_month` above zero to give an
allowance. A table can also give a rate for each retention tier (`30d`, `90d`, `1y`,
`2y` and so on); see [The usage index](../system-indexes/usage.md).

To show volumes without amounts, save `{"off": true}` as the setting. The estimate then
carries `"basis": "unpriced"`, and each line has `rate_per_gb` and `amount` of null.

| `basis` | The amounts use |
|---|---|
| `hosted_price` | The list price above. The default |
| `price_table` | The table in the `pricing` setting |
| `unpriced` | Nothing. Amounts are turned off |

## The cost model

`bench/costmodel.py` works out what one ingested gigabyte costs to process and store on
AWS, self-hosted and hosted, and what the list price leaves over that cost. Run it from
the project folder:

```bash
/usr/bin/python3 -m bench.costmodel
```

Its output on 26 December 2026, unchanged:

```text
BUILT-IN ENGINE (chunk, the default)

Measured on one machine (Apple M4 Pro, 14 cores, 48 GB RAM, macOS, local SSD; CPython 3.9.6,
standard library only), 2026-12-25. Not measured on cloud hardware.
source type     data set                         events     raw GB
--------------  -------------------------------  ---------  ------
aws:cloudtrail  flaws.cloud CloudTrail (public)  1,939,207  2.39
k8s:audit       Kubernetes audit log (public)    94,287     0.09
zeek:dns        Zeek DNS, MACCDC 2012 (public)   427,935    0.06
zeek:http       Zeek HTTP, MACCDC 2012 (public)  2,048,442  1.38

source type     bytes per event  index, share of raw  CPU s per GB  CPU s per million events
--------------  ---------------  -------------------  ------------  ------------------------
aws:cloudtrail  1,232            9.49%                190.4         234.6
k8s:audit       984              4.47%                231.1         227.4
zeek:dns        145              10.85%               917.6         133.1
zeek:http       673              3.42%                344.6         232.1

Bucket requests of one ingest (2.39 GB of aws:cloudtrail): 1,239 PUT and 2,913 LIST, 1,738 per GB. A
LIST is billed at the PUT price. This count is applied to every data set. It is the highest on
record, so the cautious one: 4 other recorded ingests made 284 to 354 per GB.

Variable cost per GB ingested, by part (on-demand prices, 2026-12-24)
source type     ingest CPU  search CPU  bucket requests  index storage, each month
--------------  ----------  ----------  ---------------  -------------------------
aws:cloudtrail  $0.00959    $0.00959    $0.00949         $0.00218
k8s:audit       $0.01164    $0.01164    $0.00949         $0.00103
zeek:dns        $0.04620    $0.04620    $0.00949         $0.00250
zeek:http       $0.01735    $0.01735    $0.00949         $0.00079

1. Self-hosted: your own cloud bill per GB ingested (compute, bucket requests and the index kept
this long), before $98.11 a month of fixed instances
source type     30 days   90 days   1 year
--------------  --------  --------  --------
aws:cloudtrail  $0.03081  $0.03512  $0.05485
k8s:audit       $0.03377  $0.03580  $0.04510
zeek:dns        $0.10435  $0.10927  $0.13183
zeek:http       $0.04496  $0.04652  $0.05363

2. Hosted, index in your bucket: our cost per GB ingested (compute and the requests we make; the
storage is on your bill)
source type     cost
--------------  --------
aws:cloudtrail  $0.02866
k8s:audit       $0.03276
zeek:dns        $0.10189
zeek:http       $0.04419

3. Hosted, index kept by us: our cost per GB ingested (2 and the index kept this long; the same
parts as 1, on our bill)
source type     30 days   90 days   1 year
--------------  --------  --------  --------
aws:cloudtrail  $0.03081  $0.03512  $0.05485
k8s:audit       $0.03377  $0.03580  $0.04510
zeek:dns        $0.10435  $0.10927  $0.13183
zeek:http       $0.04496  $0.04652  $0.05363

List price of the Startup plan: $20.00 a month, plus $0.10 per GB ingested with the index in your
bucket. Index kept by us: add $0.005 per GB for each month of retention ($0.105 for 30 days, $0.115
for 90 days, $0.16 for 1 year). No free allowance.

Gross margin of the rate per GB over variable cost (the base fee and the fixed cost are on neither
side)
source type     your bucket  30 days  90 days  1 year
--------------  -----------  -------  -------  ------
aws:cloudtrail  71%          71%      69%      66%
k8s:audit       67%          68%      69%      72%
zeek:dns        -2%          1%       5%       18%
zeek:http       56%          57%      60%      66%

How low the rate can go: price per GB (index in your bucket) at a gross margin
source type     cost floor  at 50%  at 70%  at 80%  list price
--------------  ----------  ------  ------  ------  ----------
aws:cloudtrail  $0.0287     $0.057  $0.096  $0.143  $0.10
k8s:audit       $0.0328     $0.066  $0.109  $0.164  $0.10
zeek:dns        $0.1019     $0.204  $0.340  $0.509  $0.10
zeek:http       $0.0442     $0.088  $0.147  $0.221  $0.10

What the base fee covers: one small dedicated deployment has a fixed cost of $98.11 a month, and the
base fee is $20.00, so $78.11 of it is not covered. The Startup plan therefore works only on shared
infrastructure. The base fees of 5 workspaces add up to that fixed cost; whether one such deployment
can serve that many is not measured.
A dedicated deployment pays for itself at the list price (index in your bucket) from this many GB a
month:
source type     GB a month  GB a day
--------------  ----------  ------------------------------
aws:cloudtrail  1,095       36
k8s:audit       1,162       38
zeek:dns        never       a GB costs more than its price
zeek:http       1,400       46

QUICKWIT ENGINE (second engine), by index profile

Measured on one machine (Apple M4 Pro, 14 cores, 48 GB RAM, macOS, local SSD; Quickwit 0.9.3 single
node; CPython 3.9.6), 2026-12-24, on flaws.cloud CloudTrail (public). The price does not follow
these figures: they show what the same list price leaves on this engine.

Cost floor per GB ingested (variable cost, on-demand prices, 2026-12-24)
profile  index kept   ingest CPU  search CPU  requests  storage   total     cold after 30 d
-------  -----------  ----------  ----------  --------  --------  --------  ---------------
full     your bucket  $0.00764    $0.00764    $0.00100  $0.00000  $0.01629  $0.01629
full     ours, 30 d   $0.00764    $0.00764    $0.00100  $0.01306  $0.02934  $0.02934
full     ours, 90 d   $0.00764    $0.00764    $0.00100  $0.03917  $0.05546  $0.03388
full     ours, 365 d  $0.00764    $0.00764    $0.00100  $0.15887  $0.17515  $0.05470
lean     your bucket  $0.00596    $0.00596    $0.00100  $0.00000  $0.01291  $0.01291
lean     ours, 30 d   $0.00596    $0.00596    $0.00100  $0.00808  $0.02099  $0.02099
lean     ours, 90 d   $0.00596    $0.00596    $0.00100  $0.02423  $0.03715  $0.02380
lean     ours, 365 d  $0.00596    $0.00596    $0.00100  $0.09828  $0.11120  $0.03668
compact  your bucket  $0.00563    $0.00563    $0.00100  $0.00000  $0.01226  $0.01226
compact  ours, 30 d   $0.00563    $0.00563    $0.00100  $0.00630  $0.01855  $0.01855
compact  ours, 90 d   $0.00563    $0.00563    $0.00100  $0.01889  $0.03115  $0.02075
compact  ours, 365 d  $0.00563    $0.00563    $0.00100  $0.07662  $0.08888  $0.03078
slim     your bucket  $0.00586    $0.00586    $0.00100  $0.00000  $0.01271  $0.01271
slim     ours, 30 d   $0.00586    $0.00586    $0.00100  $0.00548  $0.01819  $0.01819
slim     ours, 90 d   $0.00586    $0.00586    $0.00100  $0.01644  $0.02915  $0.02009
slim     ours, 365 d  $0.00586    $0.00586    $0.00100  $0.06665  $0.07936  $0.02883

List price per GB ingested, and gross margin over variable cost
profile  index kept   price    margin
-------  -----------  -------  ------
full     your bucket  $0.1000  84%
full     ours, 30 d   $0.1050  72%
full     ours, 90 d   $0.1150  52%
full     ours, 365 d  $0.1600  -9%
lean     your bucket  $0.1000  87%
lean     ours, 30 d   $0.1050  80%
lean     ours, 90 d   $0.1150  68%
lean     ours, 365 d  $0.1600  31%
compact  your bucket  $0.1000  88%
compact  ours, 30 d   $0.1050  82%
compact  ours, 90 d   $0.1150  73%
compact  ours, 365 d  $0.1600  44%
slim     your bucket  $0.1000  87%
slim     ours, 30 d   $0.1050  83%
slim     ours, 90 d   $0.1150  75%
slim     ours, 365 d  $0.1600  50%

How low the rate can go: price per GB (index in your bucket) at a gross margin
profile  cost floor  at 50%  at 70%  at 80%  list price
-------  ----------  ------  ------  ------  ----------
full     $0.0163     $0.033  $0.054  $0.081  $0.10
lean     $0.0129     $0.026  $0.043  $0.065  $0.10
compact  $0.0123     $0.025  $0.041  $0.061  $0.10
slim     $0.0127     $0.025  $0.042  $0.064  $0.10

A dedicated deployment on this engine pays for itself at the list price from 934 / 897 / 891 / 895
GB a month (full / lean / compact / slim).

A year at the list price beside the competitor's published examples (12 base fees included; their
price also leaves the index in your bucket)
GB/day  competitor  ours, index in your bucket  ours, index kept 12 months
------  ----------  --------------------------  --------------------------
250     $50,000     $9,365.04                   $14,840.04
500     $95,000     $18,489.96                  $29,439.96
2,000   $275,000    $73,239.96                  $117,039.96

Assumed, not measured: compute_headroom = 0.5; compute_price_factor = 1.0; fixed_nodes_t4g_medium =
4; laptop_core_in_c7g_vcpus = 2.5; s3_gets_per_gb_ingested = 2000; s3_puts_per_gb_ingested = 40;
search_cpu_per_ingest_cpu = 1.0
```

The model has two parts. The first is the built-in engine, which is the default and
the one the list price is checked against. The second is the Quickwit engine, by index
profile; the price does not follow its figures.

In the first part, cost 1 is what a self-hosted deployment pays its cloud provider for
each GB. Costs 2 and 3 are what the hosted service would pay: 2 with the index in your
bucket, 3 with the index kept for you. Costs 1 and 3 have the same parts and the same
figures. The difference is who pays them.

### Where each number comes from

Three kinds of input go into the model. Keep them apart when you quote a figure.

**Measured, built-in engine.** From `bench/results/chunk-engine.json` and
`bench/results/chunk-engine-bucket.json`, recorded on 25 December 2026:

| Fact | Value |
|---|---|
| Data | Four public data sets: flaws.cloud CloudTrail, a Kubernetes audit log, and Zeek DNS and Zeek HTTP logs of MACCDC 2012. Events and sizes are in the first table of the output |
| Machine | One laptop: Apple M4 Pro, 14 cores, 48 GB RAM, local SSD |
| Software | The built-in `chunk` engine; CPython 3.9.6, standard library only; an ingest with 8 worker processes |
| CPU seconds per GB ingested | `aws:cloudtrail` 190.4, `k8s:audit` 231.1, `zeek:dns` 917.6, `zeek:http` 344.6 |
| Index size as a share of the raw size | `aws:cloudtrail` 9.49%, `k8s:audit` 4.47%, `zeek:dns` 10.85%, `zeek:http` 3.42% |
| Bucket requests | One ingest of the CloudTrail set straight into a bucket: 1,239 PUT and 2,913 LIST, 1,738 for each GB |

The bucket of that ingest was a local stand-in for object storage that adds 15 ms and
a limit of 100 MB a second to each request. It was not a cloud bucket. The request
count was measured on CloudTrail only, and the model applies it to all four data sets.

**Measured, Quickwit engine.** From `bench/results/measured.json`. The figures for
`full`, `lean` and `compact` come from one run on 24 December 2026 on the CloudTrail
set, on the same laptop, with a single Quickwit 0.9.3 node. The `slim` figures come
from a later run on the same data set and the same Quickwit version:

| Fact | Value |
|---|---|
| CPU seconds per GB ingested | `full` 151.8, `lean` 118.3, `compact` 111.8, `slim` 116.3 |
| Index size as a share of the raw size | `full` 57.6%, `lean` 35.6%, `compact` 27.8%, `slim` 24.1% |
| Failed objects, rejected events | 0 and 0 |

**AWS list prices.** us-east-1, on demand, read from the public price list on
24 December 2026: S3 Standard $0.023 per GB-month for the first 50 TB, S3 Standard-IA
$0.0125, PUT and LIST requests $0.000005 each, GET requests $0.0000004 each, a
`c7g.xlarge` instance at $0.145 an hour for 4 vCPUs, and a `t4g.medium` instance at
$0.0336 an hour.

**Assumed.** Nothing below was measured. Each is a constant in `bench/costmodel.py`
that you can change:

| Assumption | Value | Meaning |
|---|---|---|
| `laptop_core_in_c7g_vcpus` | 2.5 | One core of the test laptop does the work of this many cloud vCPUs. No cloud run was made |
| `search_cpu_per_ingest_cpu` | 1.0 | CPU for searches and scheduled rules, as a multiple of the ingest CPU |
| `compute_headroom` | 0.5 | The share of capacity kept idle for bursts |
| `compute_price_factor` | 1.0 | The share of the on-demand price paid. Reserved or spot capacity lowers it |
| `s3_puts_per_gb_ingested` | 40 | Quickwit only: index files written per GB, counting merges. The writes of the built-in engine are measured |
| `s3_gets_per_gb_ingested` | 2000 | Reads from storage per GB ingested, for searches. Both engines |
| `fixed_nodes_t4g_medium` | 4 | Small nodes for the control plane and its database, whatever the volume |

### Check one line by hand

`aws:cloudtrail` on the built-in engine, cost 2, hosted with the index in your bucket:

1. Ingest CPU: 190.4 CPU seconds x 2.5 = 476.0 vCPU seconds = 0.1322 vCPU hours.
2. One vCPU hour costs $0.145 / 4 = $0.03625, so the work costs $0.00479.
3. With half the capacity idle, divide by 0.5: **$0.00959**.
4. Search CPU is assumed equal: **$0.00959**.
5. Bucket requests: 1,738 writes and lists x $0.000005, plus 2,000 reads x $0.0000004:
   **$0.00949**.
6. Total: $0.02866 per GB (the model rounds after adding).

The index of that data set is 9.49% of the raw size, so keeping it costs 0.0949 GB x
$0.023 = **$0.00218** for each GB ingested and month kept. A year is twelve of those,
which makes cost 3 for a year $0.05485.

The margin of that line is ($0.10 - $0.02866) / $0.10 = 71%.

The fixed cost is 4 x $0.0336 x 730 hours = **$98.11** a month.

The last table follows the formula above. At 250 GB a day, twelve months of $780.42 are
**$9,365.04**.

### What the model shows

- **Small events leave nothing.** A `zeek:dns` event is 145 bytes against 1,232 for
  `aws:cloudtrail`, so a GB of it holds about eight times as many events, and the
  ingest path costs CPU time for each event: 133.1 to 234.6 CPU seconds per million
  events on the four data sets. A GB of `zeek:dns` costs $0.10189 with the index in
  your bucket, more than the $0.10 it is charged.
- **The base fee does not pay for a deployment.** One small dedicated deployment has a
  fixed cost of $98.11 a month before any GB, and the base fee is $20.00, so $78.11 of
  it is not covered. The Startup plan therefore works only on infrastructure shared
  between workspaces. A dedicated deployment pays for itself from 1,095 GB a month of
  CloudTrail, which is 36 GB a day.
- **The storage rate fits the built-in engine only.** A `full` Quickwit index kept for
  a year costs $0.17515 for each GB against a price of $0.16, a margin of -9%.

### What the model does not tell you

- The measurements are four data sets on one laptop. Measure your own data: ingest a
  day of it and read the index size.
- No run on cloud hardware was made. The cost of compute rests on the assumption that
  one laptop core does the work of 2.5 cloud vCPUs.
- Search cost is an assumption, and it is the least certain one. A deployment with
  hundreds of scheduled rules or heavy dashboards uses more.
- The bucket requests were counted for CloudTrail only, against a local stand-in. Data
  with smaller events may write more objects for each GB.
- Whether one small deployment can serve five workspaces, whose base fees add up to its
  fixed cost, is not measured.
- The competitor's prices in the last table are that vendor's published examples as
  read by the authors of the model; check the current figures yourself. Its figures are
  the prices of a running service. Ours are a proposal for one that does not exist.
- Staff, support, payment fees and network transfer between regions or out of the cloud
  are not in the model. Keep the compute in the region of the buckets.

## Forecast your own cost

For a self-hosted deployment on AWS with the built-in engine:

1. Find your volume in GB per day from `GET /v1/usage/summary`, and multiply by 365 / 12
   for the GB of a month. At 250 GB a day that is 7,604.17 GB.
2. Multiply by the figure of table 1 for the data set most like yours and for your
   retention. For CloudTrail kept 90 days: 7,604.17 x $0.03512 = $267.06 a month.
3. Add the fixed cost of the small nodes, $98.11 a month: $365.17.

Table 1 holds compute, bucket requests and index storage once the retention period is
full. These are planning figures built on the assumptions above. See
[Capacity planning](capacity-planning.md) for node sizes.

## Limits

- A monthly ingest budget and daily caps for single connections exist, with a
  notification when a threshold is crossed and, if you choose, a pause of the
  connections; see [Data lifecycle](../admin/data-lifecycle.md). They count GB
  ingested, not money: there is no budget in a currency and no alert on spend. To be
  told when a source grows, write a [detection rule](../detections/writing-rules.md)
  over the `_usage` index.
- Usage is counted for each index and source type. Per-connection figures are exact
  only in the `_usage` index.
- With the built-in engine the server writes down what a part of a request is billed
  before the engine stores it, and counts it by taking that note out, in one change
  with the count. A server process that is killed at any moment leaves either the
  note or the count: the next run of the connection or of the backfill, or the server
  itself once the note is `TRAILGREP_METERING_SETTLE_SECONDS` old (5 minutes unless
  set), asks the engine and counts what is stored, once. This also holds when the
  files of the request are gone by then, when the connection was deleted, and when
  the count failed while the events were stored. Events of an index that was deleted
  before they were counted are not counted. With an engine that gives no receipt
  (Quickwit, or an index of the built-in engine that was created before segments had
  receipts) the events of a request that was on its way when the process was killed
  are sent again by the next run and counted with that request. A request that
  fails, or whose outcome the engine can only tell later, is counted as described
  under "What is metered".
- `trailgrep ingest` and the ingest nodes of a cluster (`trailgrep node ingest`) do
  not count what they store: it is in the index and not in these figures.
- Usage cannot be attributed to a team except through the index or the source type. Give
  each team its own index when you need chargeback.
- The estimate rounds each index to cents and adds the rounded amounts and the base
  fee.
- The base fee is counted once for each calendar month a range touches. A range of 30
  days that crosses the end of a month therefore shows two base fees.
- The hosted service does not exist. The Startup price is a proposal, and the Enterprise
  plan has no price to quote.
- `bytes_scanned` of a query is an estimate from index statistics, and is missing when
  the engine gives none or they are not there before the search deadline. No price is
  attached to it.
