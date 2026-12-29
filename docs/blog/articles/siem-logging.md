# A quiet SIEM dashboard can mean two different things

At noon the authentication failure chart falls to zero. The help desk still has reports of people being locked out. Before celebrating a clean hour, find out whether the chart could have seen a failure at all.

## Check the denominator

Look for all authentication events in the period. If successes and failures disappear together, inspect the export schedule and source health. If successes continue, open a recently delivered record and check where the producer now stores the outcome.

A parser can still accept valid JSON after the source changes a field from a string to an object. The record remains searchable while a rule that expects the former shape stops matching.

## Reconcile a small window

Start with four synthetic identifiers, A through D. Let D arrive late and send B twice. Before D arrives you can see four rows, A, B, B and C. That is exactly the expected total with the wrong evidence.

Compare source IDs with accepted IDs, then accepted IDs with searchable IDs. Keep duplicates as a separate count. If a source lacks stable IDs, record the fields used for comparison and the risk of treating two genuine events as one. Check rejected records and the time zone of the search before replaying data.

## Turn the check into a routine

Agree on the longest normal delay for each source. A nightly export and an interactive login feed should have different thresholds. Put a person in charge of checking a breach and give them access to the delivery evidence. A rule that only runs on arriving events cannot by itself prove a silent source is healthy.

## Check a source in Trailgrep

In the [demo](../../site/getting-started/demo-data.md), select 14 days and run the following.

```query
_type=okta:system | stats count() as events by eventType | sort -events | head 5
```

Remove the final limit to inspect the less common types. For your own data, compare [source health](../../site/ingestion/source-health.md) with [rejected records](../../site/ingestion/rejected-records.md) before requesting a replay.
