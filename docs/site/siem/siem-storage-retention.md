---
title: "How much storage does your SIEM retention plan need?"
description: "Size searchable indexes and archived logs separately, account for overlapping copies and test how quickly an old event can be recovered."
order: 910
---

# How much storage does your SIEM retention plan need?

“We keep a year of logs” could mean an analyst can search last March immediately or that someone can request a restore. Before [moving older records into a security data lake](siem-vs-security-data-lake.md), ask how quickly an analyst must be able to retrieve them. A four-hour restore won't help a responder who has twenty minutes to decide whether a credential was used before.

## Measure a day in three places

Use the same set of records for each measurement. Count the input after decompression, the space one searchable copy uses after indexing settles and the size of the archived files. Measure several representative days per source. Repeated firewall fields and long application messages can compress very differently.

For a worked estimate, start with 100 GB of uncompressed events per day. Assume each day takes 42 GB in a searchable copy, including index structures, and 18 GB as compressed originals. The plan calls for two searchable copies covering 30 days and one year of original files. All units below are decimal.

| Storage | Calculation | Steady usage |
| --- | --- | --- |
| Primary searchable copy | 42 GB × 30 days | 1,260 GB |
| Second searchable copy | 42 GB × 30 days | 1,260 GB |
| Originals archived from day one | 18 GB × 365 days | 6,570 GB |
| Total | 1,260 + 1,260 + 6,570 | **9,090 GB** |

Here the two searchable copies add 2,520 GB on top of 6,570 GB of originals. That's about 38% more storage than the archive alone. Check whether your service already counts replicas in the reported index size before multiplying by two.

## Are the first 30 days in the archive?

In this design they are. Subtracting the searchable month from the archive would understate storage by 540 GB. In a design that first creates an archive copy on day 31, the archive holds 335 days, or 6,030 GB. That design needs some way to recover the first month if both search copies fail.

Changing the searchable period from 30 to 60 days adds 2,520 GB across the two copies. The archive stays the same. If only identity logs need instant access for the extra month, repeat the calculation with just their daily index size.

Keep operating space separate. For example, if the 2,520 GB search tier must stay at or below 80% utilization, provision at least 3,150 GB for that tier. Check that the remaining space covers actual merge, repair and restore peaks. Include temporary restore storage, retrieval fees and [replay throughput](siem-eps-sizing.md) in the recovery plan.

## Restore a record that has already expired

Choose a known event from 90 days ago that has expired from search but remains in the archive. Give the responder its account, time and original event ID. Start the clock when they request the archive and stop when they open the matching record with their usual permissions. Include retrieval, loading field mappings and verification.

In Trailgrep, [index retention](../operations/retention-and-deletion.md) counts from event time. Importing a 90-day-old record into a 30-day index makes it eligible for removal on the next retention run. Use a restricted recovery index with a suitable period and a fresh [backfill rule](../ingestion/backfill.md). Set a cleanup date for the restored copy.

The source bucket has its own lifecycle. Confirm that the team can still read the originals and any keys needed to open them. A [metadata backup](../operations/backup-and-restore.md) alone cannot restore those files.
