# Price

This page is the one place the price is defined. The product (`trailgrep.sysindex.usage`), the
cost model (`bench/costmodel.py`), the marketing site and the docs all follow it.

The hosted service does not exist yet, so the hosted prices are a proposal. They are set
against costs measured on one laptop and public cloud prices, and they are not final
until a run on cloud hardware confirms the cost.

## 1. What is charged

There are three plans.

| Plan | Price | What it is |
|---|---|---|
| Open source, self-hosted | Free | You run the platform. You pay your own cloud bill and nothing to us |
| Startup, hosted | $20 a month for a workspace, plus $0.10 per GB ingested | We run it, on infrastructure shared with other workspaces |
| Enterprise | Talk to us | Volume pricing, a dedicated deployment, single sign-on and support terms, by agreement |

On the Startup plan two things are charged:

- **The base fee**, $20 for each calendar month (UTC) of a workspace. It is flat: it does
  not depend on usage, and a month with no ingest is charged it too.
- **GB ingested**. A GB is 1,000,000,000 bytes. The bytes of an event are the
  uncompressed size of its source fields as indexed, before normalised fields are added.
  The meter is written to the `_usage` index for every batch, so a customer can add it up
  with one query and get the number on the invoice.

Nothing else is charged: not queries, scanned bytes, users, API calls, rules, alerts,
sources, AI agents, dashboards or seats. There is no free allowance: every GB is charged
from the first one.

Self-hosted is free under the open-source licence. The customer pays their own cloud bill.

The Enterprise plan has no list price. Nothing on this page, in the product or on the
site states a number for it.

## 2. The list price of the hosted service

The Startup plan, in US dollars:

| Item | Price |
|---|---|
| Base fee, for each calendar month of a workspace | $20 |
| Per GB ingested, index in your bucket | $0.10 |
| Index kept by us: add per GB for each month of retention | $0.005 |

- **One rate for every index.** The rate does not depend on the index profile (`full`,
  `lean`, `compact` or `slim`; see `docs/spec/event-model.md`, §7). The product's list
  table holds a rate for each profile, and the four are the same
  (`trailgrep.sysindex.usage.LIST_PRICE_TABLE` and `HOSTED_INDEX_PER_GB_MONTH`).
- With the index in your own bucket the rate does not depend on retention: you pay your
  cloud provider for the storage. This is the model the competitor uses, so it is the one
  to compare.
- When we keep the index, months of retention are counted by tier: 1 month for up to 30
  days, 3 for up to 90 days, 12 for up to a year, then 12 for each further year or part of
  one. An index kept for a year is $0.10 + 12 × $0.005 = $0.16 per GB.

| Index kept by us for | 30 days | 90 days | 1 year |
|---|---|---|---|
| Per GB ingested | $0.105 | $0.115 | $0.16 |

## 3. The formula, exactly

For each calendar month (UTC):

1. Add up the bytes ingested by index.
2. Each index has one rate per GB: the rate of the table, and of its retention tier when
   the table prices retention.
3. Amount of an index = bytes × rate ÷ 1,000,000,000, in exact decimal arithmetic,
   rounded to cents, half away from zero.
4. The usage amount is the sum of the rounded amounts, so the lines add up to it.
5. The total of the month is the base fee plus the usage amount.

A range that spans months is computed month by month. Every calendar month the range
touches counts its base fee whole, also a month the range covers only in part and a month
with no ingest. A month-to-date estimate therefore shows the base fee of the whole month.

The same usage and the same table always give the same bill, in any order of input. There
is no estimate, no sampling and no usage-dependent discount curve in the formula.
`trailgrep.sysindex.estimate_cost` implements it; `GET /v1/usage/estimate` returns the
lines, the usage amount, the base amount and the total; `bench/costmodel.py` calls the
same function for every example below.

A price table that an administrator saves may also give a free allowance
(`free_gb_per_month`) and a rate for each profile. The allowance of a month is then
taken from the indexes with the highest rate first, indexes with the same rate in order
of name, before step 3, and an allowance that is not used in a month does not carry
over. The list price uses neither.

## 4. In the product

- A deployment with no price table of its own is estimated at this list price (index in
  your bucket), so the usage page and the Home page show an amount from the first day.
  `basis` in the response says `hosted_price`. On a self-hosted deployment that amount is
  what the Startup plan would charge, base fee included. It is not owed to anyone.
- An administrator can save another table in the `pricing` setting, for example internal
  chargeback rates. `basis` is then `price_table`. A table is
  `{"currency", "base_per_month", "free_gb_per_month", "rates"}`; a rate is given per
  profile, or per profile and retention tier (`30d`, `90d`, `1y`, `2y`, ...). A table
  without `base_per_month` has no base fee, and one without `free_gb_per_month` has no
  allowance.
- `{"off": true}` as the `pricing` setting turns amounts off.
- The projection for the month prices the projected usage again and counts the base fee
  once. It does not scale the amount so far.

### Ask the product

`GET /v1/usage/quote` answers "what would a steady ingest cost" before any data exists.
It needs `usage:read`. It prices one index over a year of 365 days in 12 equal months
with `trailgrep.sysindex.usage.quote`, which calls `estimate_cost` for the month, so a quote
and a bill for the same bytes cannot differ. The bytes of the month are
`gb_per_day` × 365 ÷ 12 × 1,000,000,000, rounded to the nearest byte, half a byte to the
even byte; the year is 12 times the month. The calculator of the public site
(`site/assets/js/pricing.js`) is a port of this function in whole numbers, and
`tests/site/test_site_pricing.py` runs both over a grid of inputs and requires the same
bytes and the same cents.

| Parameter | Meaning | Default |
|---|---|---|
| `gb_per_day` | GB of logs a day, 0 to 10,000,000. Required | none |
| `profile` | `full`, `lean`, `compact` or `slim`. The list price is the same for all four; a saved table may price each | `lean` |
| `retention_days` | Whole days above zero. Sets `retention_tier` | 30 |
| `hosted_index` | `true` when the hosted service keeps the index instead of your bucket. Adds the storage rate of section 2 for each month of storage the retention tier needs: 1 month up to 30 days, 3 up to 90 days, then 12 for each year or part of one | `false` |

Any other parameter is refused by name with 400 `invalid_request`. When the deployment
has saved its own `pricing` table, the quote uses it, `basis` is `price_table` and
`hosted_index` is ignored. With `{"off": true}` the quote uses the list price and says so
in `note`.

```bash
curl -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  "$TRAILGREP_API_URL/v1/usage/quote?gb_per_day=250"
```

The answer, from the route handler called in-process (no server was listening):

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

`month.amount` is `month.usage_amount` plus `month.base_amount`, and `year.amount` is 12
times `month.amount`. `effective_rate_per_gb` is `year.amount` divided by `year.gb`, to
four places, so it includes the base fee. With
`gb_per_day=250&retention_days=365&hosted_index=true` the same call answers
`rate_per_gb` 0.16, `month.amount` 1236.67 and `year.amount` 14840.04. Every Trailgrep
figure in section 5 is what this route answers.

## 5. Examples

One index, 365 days a year in 12 equal months, list price, the base fee included.

| GB a day | A month, index in your bucket | A year, index in your bucket | A year, index kept by us for a year | Competitor's published example, a year |
|---|---|---|---|---|
| 250 | $780.42 | $9,365.04 | $14,840.04 | $50,000 |
| 500 | $1,540.83 | $18,489.96 | $29,439.96 | $95,000 |
| 2,000 | $6,103.33 | $73,239.96 | $117,039.96 | $275,000 |

The competitor's numbers are the examples on their public pricing page on 2026-12-24.
Their price also leaves the index in the customer's bucket. Our figures are a proposal
for a service that does not exist yet; theirs are the published prices of a running
service.

One month at 250 GB a day: 250 × 365 ÷ 12 = 7,604.17 GB; × $0.10 = $760.42; plus the
base fee of $20.00 is **$780.42**.

At the volumes of a small team the base fee is most of the bill:

| GB a day | GB in a month | For the GB | Base fee | A month | A year |
|---|---|---|---|---|---|
| 1 | 30.42 | $3.04 | $20.00 | $23.04 | $276.48 |
| 10 | 304.17 | $30.42 | $20.00 | $50.42 | $605.04 |
| 50 | 1,520.83 | $152.08 | $20.00 | $172.08 | $2,064.96 |

## 6. What it costs us

Every figure in this section is printed by `python3 -m bench.costmodel` and recorded in
`bench/results/costmodel.json`. Three kinds of input are kept apart.

- **Measured**: the built-in `chunk` engine, which is the default, on one laptop (Apple
  M4 Pro, 14 cores, 48 GB RAM, macOS, local SSD; CPython 3.9.6, standard library only),
  on 2026-12-25, on four public data sets. Index size and CPU seconds per GB are read
  from `bench/results/chunk-engine.json`; the bucket requests of one ingest from
  `bench/results/chunk-engine-bucket.json`. Not measured on cloud hardware.
- **AWS list prices**: us-east-1 on-demand prices with no discount, of 2026-12-24.
- **Assumed**, and named in the model so they can be replaced: one laptop core does the
  work of 2.5 cloud vCPUs; searches and detections use as much CPU as ingest; half of the
  compute capacity is headroom; 2,000 object reads per GB; four small instances as the
  fixed part of one dedicated deployment.

| Source type | Data set | Events | Raw GB | Bytes per event | Index, share of raw | CPU seconds per GB | CPU seconds per million events |
|---|---|---|---|---|---|---|---|
| `aws:cloudtrail` | flaws.cloud CloudTrail | 1,939,207 | 2.39 | 1,232 | 9.49% | 190.4 | 234.6 |
| `k8s:audit` | Kubernetes audit log | 94,287 | 0.09 | 984 | 4.47% | 231.1 | 227.4 |
| `zeek:dns` | Zeek DNS, MACCDC 2012 | 427,935 | 0.06 | 145 | 10.85% | 917.6 | 133.1 |
| `zeek:http` | Zeek HTTP, MACCDC 2012 | 2,048,442 | 1.38 | 673 | 3.42% | 344.6 | 232.1 |

One ingest of the CloudTrail set straight into a bucket made 1,239 PUT and 2,913 LIST
requests, 1,738 for each GB. A LIST is billed at the PUT price. The model applies this
count to every data set. It is the highest on record: four other recorded ingests made
284 to 354 for each GB. It was measured on CloudTrail only; data with smaller events may
write more chunks for each GB, and that is not measured.

### The three costs, per GB ingested

Variable cost, by part:

| Source type | Ingest CPU | Search CPU | Bucket requests | Index storage, each month |
|---|---|---|---|---|
| `aws:cloudtrail` | $0.00959 | $0.00959 | $0.00949 | $0.00218 |
| `k8s:audit` | $0.01164 | $0.01164 | $0.00949 | $0.00103 |
| `zeek:dns` | $0.04620 | $0.04620 | $0.00949 | $0.00250 |
| `zeek:http` | $0.01735 | $0.01735 | $0.00949 | $0.00079 |

1. **Self-hosted**: your own cloud bill for each GB ingested, with the index kept this
   long. On top of it come the fixed instances of the deployment, $98.11 a month for the
   small one of the model.
2. **Hosted, index in your bucket**: our cost for each GB ingested. It is the compute and
   the requests we make; the storage is on your bill.
3. **Hosted, index kept by us**: our cost for each GB ingested with the index kept this
   long. It is cost 2 plus the storage, so it has the same parts as cost 1 and the same
   figures. The difference is who pays them.

| Source type | 2. Hosted, index in your bucket | 1 and 3. Index kept 30 days | 90 days | 1 year |
|---|---|---|---|---|
| `aws:cloudtrail` | $0.02866 | $0.03081 | $0.03512 | $0.05485 |
| `k8s:audit` | $0.03276 | $0.03377 | $0.03580 | $0.04510 |
| `zeek:dns` | $0.10189 | $0.10435 | $0.10927 | $0.13183 |
| `zeek:http` | $0.04419 | $0.04496 | $0.04652 | $0.05363 |

### Margin at the list price

Gross margin of the rate per GB over the variable cost. The base fee and the fixed cost
are on neither side.

| Source type | Index in your bucket, $0.10 | Kept 30 days, $0.105 | Kept 90 days, $0.115 | Kept 1 year, $0.16 |
|---|---|---|---|---|
| `aws:cloudtrail` | 71% | 71% | 69% | 66% |
| `k8s:audit` | 67% | 68% | 69% | 72% |
| `zeek:dns` | -2% | 1% | 5% | 18% |
| `zeek:http` | 56% | 57% | 60% | 66% |

Data made of very small events leaves nothing. A Zeek DNS event is 145 bytes, so a GB
holds about eight times as many events as a GB of CloudTrail, and the ingest path is
Python, whose cost is for each event: 133 to 235 CPU seconds per million events on all
four data sets. A GB of Zeek DNS costs us $0.10189 with the index in your bucket, more
than the $0.10 it is charged. This is what limits how low the rate per GB can go.

How low the rate could go, per GB with the index in your bucket:

| Source type | Cost floor | Price at 50% margin | at 70% | at 80% | List |
|---|---|---|---|---|---|
| `aws:cloudtrail` | $0.0287 | $0.057 | $0.096 | $0.143 | $0.10 |
| `k8s:audit` | $0.0328 | $0.066 | $0.109 | $0.164 | $0.10 |
| `zeek:dns` | $0.1019 | $0.204 | $0.340 | $0.509 | $0.10 |
| `zeek:http` | $0.0442 | $0.088 | $0.147 | $0.221 | $0.10 |

### What the base fee covers

One small dedicated deployment has a fixed cost of $98.11 a month (four `t4g.medium`
instances for 730 hours). The base fee is $20.00, so $78.11 of that is not covered. The
Startup plan therefore works only on shared infrastructure. The base fees of 5 workspaces
add up to that fixed cost; whether one such deployment can serve that many is not
measured.

A dedicated deployment pays for itself at the list price, with the index in your bucket,
from this many GB a month. It is (fixed cost − base fee) ÷ (rate − variable cost):

| Source type | GB a month | GB a day |
|---|---|---|
| `aws:cloudtrail` | 1,095 | 36 |
| `k8s:audit` | 1,162 | 38 |
| `zeek:dns` | never | a GB costs more than its price |
| `zeek:http` | 1,400 | 46 |

### The second engine, Quickwit

Trailgrep can run on Quickwit instead of the built-in engine. Its index is larger and
does depend on the profile. Measured on 2026-12-24 on the same laptop with a single
Quickwit 0.9.3 node, on the CloudTrail set (`bench/results/measured.json`). The price
does not follow these figures: they show what the same list price leaves on this engine.

| Profile | Index size, share of raw | CPU seconds per GB | Variable cost per GB, index in your bucket | Margin, index in your bucket | Kept 30 days | Kept 90 days | Kept 1 year |
|---|---|---|---|---|---|---|---|
| `full` | 57.6% | 151.8 | $0.0163 | 84% | 72% | 52% | -9% |
| `lean` | 35.6% | 118.3 | $0.0129 | 87% | 80% | 68% | 31% |
| `compact` | 27.8% | 111.8 | $0.0123 | 88% | 82% | 73% | 44% |
| `slim` | 24.1% | 116.3 | $0.0127 | 87% | 83% | 75% | 50% |

A `full` Quickwit index kept by us for a year costs $0.17515 for each GB ingested against
a price of $0.16: the storage rate of $0.005 covers the index of the built-in engine and
not this one. A hosted service on Quickwit would need its own storage rate. The model
assumes 40 object writes per GB for this engine; they are not measured.

A second Quickwit run, on 20.04 GB of generated CloudTrail, Okta and GitHub events
(13,836,286 events) on the same laptop while other work ran on it, is in
`bench/results/measured-20gb.json` and `bench/results/costmodel-20gb.json`
(`python3 -m bench.costmodel --measured bench/results/measured-20gb.json`).

Not included anywhere in this section: staff, support, egress to the customer, payment
fees. A run on cloud hardware has not been done.

## 7. Why the numbers are what they are

The shape, a base fee of $20 a month plus a rate per GB with one rate for every index
and no free allowance, was chosen by the owner. The model above was then run against it.
What it shows:

- **$0.10 per GB.** With the index in your bucket it leaves a gross margin of 71% on
  CloudTrail, 67% on Kubernetes audit logs and 56% on Zeek HTTP, and a loss of 2% on Zeek
  DNS. A margin of 70% on CloudTrail needs $0.096, so the rate has almost no room to go
  lower on the measured cost.
- **$0.005 per GB for each month we keep the index.** The index of the built-in engine is
  3.42% to 10.85% of the raw bytes, which costs us $0.00079 to $0.00250 for each GB
  ingested and month kept. The rate is two to six times that.
- **$20 a month.** It is not the cost of a deployment: a small dedicated one costs $98.11
  a month before any GB. It is a floor, so a workspace that ingests little still pays a
  share of shared instances.
- **No free allowance.** Every GB costs CPU time and bucket requests from the first one,
  $0.029 to $0.102 on the measured data sets.
- **One rate for every profile.** On the built-in engine a profile is a label: every
  index is stored the same way, so the profile does not change what a GB costs us.
- **Enterprise is by agreement** because what it adds cannot be priced from this model:
  a dedicated deployment has a fixed cost that depends on its size, and volume and
  support terms differ for each customer.

What would change these numbers: a run on cloud hardware in place of the assumed 2.5
vCPUs for a laptop core, a measured search load in place of the assumption that search
uses as much CPU as ingest, bucket request counts for data other than CloudTrail, and an
ingest path that costs less CPU for each event.
