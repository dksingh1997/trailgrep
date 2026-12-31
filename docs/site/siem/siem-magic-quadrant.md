---
title: "Using the Gartner Magic Quadrant to shortlist SIEM vendors"
description: "Turn a SIEM vendor shortlist into concrete tests for historical search, access rights and the support included in your quote."
order: 280
---

# Using the Gartner Magic Quadrant to shortlist SIEM vendors

Use the Gartner Magic Quadrant for SIEM to identify vendors worth a closer look. Its two axes, Ability to Execute and Completeness of Vision, describe vendors at a market level. A position on the chart leaves open which edition, deployment model and support package will meet your requirements.

Start by recording the edition year and the product each vendor is offering today. If the product has changed names or the quoted bundle leaves out a capability you need, resolve that difference before scheduling a trial.

## Can the on-call analyst search 90 days back?

Give each vendor the same trial. The on-call analyst has ten minutes to identify the principal behind an API call from 90 days ago. Production logs must keep arriving during the search.

Ask the vendor to demonstrate what “retains logs for a year” means. Start the clock when the analyst receives the case. If they have to request an archive restore, wait for approval and rebuild an index, those minutes count. Have them repeat the search once the records are online so you can see how much of the delay came from retrieval.

| Ask about the quoted configuration | Keep it on the shortlist if |
| --- | --- |
| Who can start a historical search? | The on-call role can retrieve the record without waiting for an administrator. |
| When does the ten-minute clock start? | The timed exercise includes any restore, indexing and approval steps. |
| Which costs are outside the quote? | The team can price storage, retrieval, compute and support for a month with several incidents. |
| What evidence proves the search worked? | The analyst can produce the expected event ID and principal while new records continue to arrive. |

## Look for differences within a product

You can apply the same test to [open-source SIEMs](open-source-siem-comparison.md) on your shortlist. In a trial using Quickwit, create two indexes with the same retention period and load identical CloudTrail records. Choose the `lean` [index profile](../ingestion/index-profiles.md) for one and `slim` for the other. Keep the older test events comfortably inside the [retention period](../operations/retention-and-deletion.md).

Run this query against each index separately, changing the index name to match your setup. Set the time picker to cover the old records.

```query
_index=trial-lean _type=aws:cloudtrail eventName=CreateAccessKey
| stats count() as attempts by userIdentity.arn
```

On Quickwit, `slim` keeps value columns for normalized fields but omits them for source fields such as `userIdentity.arn`. Trailgrep may have to read individual events to group by that field. Compare index size, elapsed time and [query metadata](../query/performance.md), especially `meta.scanned` and `meta.partial`. Open the matching events to verify the known ID and inspect `errorCode`. This search counts attempted key creations, including requests that failed. A fast partial result leaves the requirement unproven.

## Record the reason for each decision

An eight-minute result including the restore clears the timing requirement. Now check the price of three such restores in a busy week. Ask the buyer to [price that month under each contract](siem-pricing.md) before the [hands-on SIEM trial](choosing-a-siem.md).
