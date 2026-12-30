---
title: "SIEM pricing explained with two quotes for the same logs"
description: "Compare daily ingestion commitments, per-GB pricing and EPS limits with a worked monthly bill. See how bursty logs can reverse the cheaper quote."
order: 590
---

# SIEM pricing explained with two quotes for the same logs

Two SIEM quotes cover 1,500 GB of logs a month. One costs $630. The other starts at $525. Which would you sign?

Ask for the daily volumes first. If unused capacity expires at midnight, a few busy days can make the $525 quote more expensive. The following example uses hypothetical rates so you can substitute the terms on your own quote.

## The same monthly volume, two different bills

Quote A charges $0.42 per GB. Quote B charges $525 a month for up to 50 GB each day, plus $0.60 per additional GB on that day. Both examples use a 30-day month and the same definition of a gigabyte.

| Daily traffic | Total GB | Quote A | Quote B |
|---|---:|---:|---:|
| 50 GB every day | 1,500 | $630 | $525 |
| 40 GB on 25 days and 100 GB on five days | 1,500 | $630 | $675 |

On each of the five busy days, 50 GB falls outside the allowance. The 250 excess GB add $150. The unused allowance on the other days is worth nothing under these terms.

Quote B starts $105 ahead. At $0.60 per excess GB, that advantage disappears after 175 excess GB across the month. If the supplier pools the allowance monthly, all 1,500 GB fit in either traffic pattern. Check which time zone sets the daily cutoff and which day gets billed when a backlog arrives after midnight.

## What if the quote uses events per second?

At 1,000 events per second for a whole day, you receive 86.4 million events. At an average 500 bytes each, that's 43.2 GB in decimal units. If the team starts collecting extra context and each event averages 800 bytes, the same event rate produces 69.12 GB.

Before converting a quote, check whether the provider measures sustained throughput, a peak or an average over a particular interval. Ask what happens to records above that rate. A queue that drains tomorrow can cost you time on an incident today. Use a [burst sizing exercise](siem-eps-sizing.md) to test it.

## Compare a month you could actually have

Export daily totals for a normal month and one that includes a major release or an incident. Price both using each supplier's meter. Add charges for searchable history, archive retrieval, query scans, data transfer, support and any staffing you must provide. Use that total as the cost side of your [SIEM return on investment](siem-roi.md) calculation.

For a Trailgrep pilot, [usage measurements](../operations/usage-and-cost.md) count the accepted event's source fields as compact JSON after transforms. A compressed bucket file and its search index are different measurements. For self-hosting, price the infrastructure and operating time separately.

Give each supplier the busiest day's export and ask them to show the metered volume and charge. Trace one large feed from the file you sent to the line on the invoice. If the figures differ, find out whether the meter runs before or after filtering, enrichment and compression.
