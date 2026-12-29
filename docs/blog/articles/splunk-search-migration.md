# Moving a Splunk search without changing the answer

A saved Splunk search feeds the Monday operations review. It ranks five hosts by server errors. The replacement runs cleanly, but a different host now occupies fifth place. Do you have a broken translation or a tie?

Treat the search as a small contract. Write down the input indexes, time bounds, field types, grouping, ordering and final use of the result before moving anything.

## Compare before the final limit

Use one completed UTC window and the same redacted records in both systems. Keep the search identity and its permissions equivalent. Start by comparing the set of matching event IDs. Then compare the count per host before the final sort and limit.

If the raw sets differ, inspect the filter. A numeric comparison on `status` deserves a fixture with a missing value, a string and a valid number. If the counts agree but the displayed top five differ, check ties. Decide whether the consumer needs a deterministic secondary order or all hosts tied at the boundary.

## Migrate the dependency as well

For Splunk Enterprise Security workloads, list every lookup, scheduled job, field extraction and notification the search depends on. Translating a query says little about the schedule or the responder who receives the result.

Keep the existing schedule authoritative while comparing runs. Let only one side send notifications. Set a rollback trigger, such as one unexplained missing high-priority record, and name the person who can switch back.

## Try a small translation in Trailgrep

The [SPL migration guide](../../site/query/migrating.md) walks through this example.

```sh
python3 -m trailgrep.translate query --from spl 'index=web status>=500 earliest=-4h | stats count by host | sort - count | head 5'
```

Read the diagnostics as well as the output. Apply the same time bounds when you run the result, then remove the limit and compare all hosts. For a gradual rollout, the [offload guide](../../site/use-cases/splunk-offload.md) describes how to keep a narrower workload separate.
