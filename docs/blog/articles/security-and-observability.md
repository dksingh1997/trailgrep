# Which logs can security and observability safely share?

A deployment fails. The application team wants a graph of error rates by release. Security wants to know who changed a permission just before the first failure. A common collection pipeline can serve both teams, provided each retains the evidence it needs.

Teams evaluating Datadog Cloud SIEM, Sumo Logic, Rapid7 or a separate security store can start with a single change request. Trace that request through the telemetry each team intends to keep.

## Follow two consumers

For operations, a count of failures per minute and service may answer the immediate question. For an investigation, a single successful administrative action can be more valuable than thousands of identical errors. Decide which records must survive sampling and aggregation before applying either.

Use a synthetic trace containing one permission change, a hundred failed calls and one successful retry. After each transformation, ask whether you can still recover the actor, target, outcome, time and request identifier of the change. Record which copy has the answer.

## Put a number on the extra copy

Assume a source produces 10 GB per day and you retain two full raw copies for 30 days. That is 600 GB of logical input before compression, indexes, versioning or replication. Keeping the second copy for only seven days would reduce that figure to 370 GB. Whether that is safe depends on how long it takes someone to discover a problem.

Use measured object sizes and retention policies to estimate billed storage. Add retrieval, query compute and transfer separately. A shorter retention policy is a poor trade if it erases the only useful audit trail.

## Compare workloads in Trailgrep

Try the following on the [demo](../../site/getting-started/demo-data.md) over 14 days.

```query
_type=aws:cloudtrail | stats count() as events by eventName | sort -events | head 10
```

Compare frequent operations with the rare changes on your investigation checklist. Review [index profiles](../../site/ingestion/index-profiles.md) and test the queries each team needs before choosing a lower-footprint configuration.
