# Where does a cloud SIEM keep your logs?

Ask a team to draw its cloud SIEM and someone will draw a bucket. Then ask which files you need to recover a search at 03:00. That drawing usually gets larger.

A deployment has at least three kinds of state. Source records tell you what happened. An index tells the reader where to look. Operational state tells you which inputs have been processed and which rules, identities and permissions apply. A backup plan needs a position on all three.

## Follow a record across the system

Imagine a record created at 10:00, delivered to storage at 10:04 and visible to readers at 10:07. A five-minute rule evaluated at 10:05 could miss it if the next evaluation only searches events after 10:05. Write down each clock, the lookback window and what suppresses repeated alerts when windows overlap.

Now put the service boundary on the diagram. If someone else operates the search servers, ask how they report delayed indexing and who can replay a missing interval. If your team operates them, assign those checks to a named person. “Cloud native” alone tells you little about either responsibility.

## Run a recovery drill before estimating capacity

Use an isolated prefix with a manifest of known record IDs. Stop one writer during ingestion. At the same time, keep searching a previously completed interval through a second reader. Note errors, incomplete responses and the time until the new interval catches up.

Reconcile IDs and multiplicity after recovery. A successful HTTP response and a matching total can hide a missing record paired with a duplicate. Count raw storage, index objects, metadata and old versions independently when estimating the bill.

## Inspect the data path in Trailgrep

Start with the [chunk engine guide](../../site/operations/chunk-engine.md). In a workspace with data, run the following over a fixed period.

```query
* | stats count() as events, latest() as last_event by _type | sort -events
```

Compare each source’s latest event with its expected reporting cadence. Use the [source health checks](../../site/ingestion/source-health.md) to investigate gaps before trusting a quiet interval.
