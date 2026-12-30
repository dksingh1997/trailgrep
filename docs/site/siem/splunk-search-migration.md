---
title: "How to migrate a Splunk SPL search and verify the results"
description: "Translate a Splunk SPL search into Trailgrep, compare the same time range in both systems and resolve ties before moving the schedule."
order: 300
---

# How to migrate a Splunk SPL search and verify the results

Translate the SPL, run both searches against the same events and time range, then compare the results before any sorting or limits. If a report shows five hosts, check the sixth one too. A tie there can change the published list even when every count is correct.

## Translate a saved search

The report lists the five hosts with the most HTTP responses carrying a status of 500 or higher in the previous four hours. It relies on a numeric `status` and a `host` field that identifies the server handling the request.

Run the [Trailgrep SPL translator](../query/migrating.md) in an environment with Trailgrep installed.

```sh
python3 -m trailgrep.translate query --from spl 'index=web status>=500 earliest=-4h | stats count by host | sort - count | head 5'
```

Trailgrep prints the search on standard output.

```query
_index=web status>=500
| stats count() by host
| sort -count
| head 5
```

Two things are easy to miss in the command's diagnostics. The time range travels separately as `start=-4h`. Trailgrep also uses text ordering for numbers stored as strings. A stray string such as `"99"` can sort above `"500"`. Inspect the parsed fields before trusting that filter.

For a longer search, add `--json` and check `complete`, `warnings` and `unsupported`. If the translator hits an unsupported command such as `transaction`, it can return just the part before that command. If `complete` is false, withhold the translated search from the schedule until you've verified a replacement for the missing stages. A working prefix can still produce a plausible report.

## Freeze the four hours

Pick a completed window, say 08:00 through 12:00 UTC on the same date. In Splunk replace the relative bound with fixed bounds. Set the same [time range in Trailgrep](../query/time.md), which includes 08:00 and excludes 12:00. Two searches run five minutes apart with a rolling four-hour window are answering different questions.

Use the same redacted logs on both sides. The example needs a `web` index with those fields. Verify that `host` in the new data names the web server. A collector hostname in that field can collapse an entire fleet into one row.

Run just the filter first. Compare request IDs and the number of copies of each, with test events for 499, 500, a missing status and a string value. Add requests at exactly 08:00 and 12:00 to catch a time boundary mismatch. If the results differ, trace the first disputed ID back to the original event and each system's extracted fields.

## Settle a tie at fifth place

Add the count by host in each system, leaving off the sort and limit. In this example four hosts have more than 12 errors. Here are the next three.

| Host | Splunk count | Trailgrep count |
| --- | ---: | ---: |
| web-e | 12 | 12 |
| web-f | 12 | 12 |
| web-g | 9 | 9 |

Either `web-e` or `web-f` can take fifth place under the original ordering. If the report must have exactly five rows, agree on a secondary sort with its owner and apply it in both systems. To put `web-e` first in Trailgrep, use the host name in ascending order.

```query
_index=web status>=500
| stats count() by host
| sort -count, host
| head 5
```

If the report drives remediation for every host at or above the cutoff, both tied hosts belong on the list. Keep the full table and apply the fifth-highest count as the threshold. A five-row limit would hide a server that needs work.

## Switch the schedule last

Run the replacement under the intended reader's permissions. Check the saved search's macros, lookups, field extractions and schedule against the actual report. For a Splunk Enterprise Security correlation search, also verify suppression and which queue receives the finding.

Keep one live notification path during [parallel testing](siem-migration-reconciliation.md). If an unexplained missing event changes who gets paged, leave the original schedule in charge. You can still [offload a separate log source](../use-cases/splunk-offload.md) whose dependent searches have passed their checks.
