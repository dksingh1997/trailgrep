# When is a SIEM search ready to become an alert?

A search for denied cloud API requests returns fourteen rows from one deployment. Sending fourteen notifications would give the on-call engineer fourteen interruptions and one problem to solve. The first design decision is what should count as a problem.

## Write the response before the rule

For a denied attempt to read a configuration value, an analyst needs to know which identity made the call, which resource it wanted and whether a later call succeeded. A deployment owner may already know about a missing permission. A new human identity using the same operation could warrant a different response.

Choose a grouping key that preserves those distinctions. Grouping solely by error code combines unrelated people. Grouping by a unique request identifier removes any opportunity to combine retries.

## Make a tiny regression set

| Fixture | Expected treatment |
| --- | --- |
| One known deployment retries the same operation | One investigation candidate |
| Two identities touch different resources | Preserve both identities |
| The action succeeds after repeated denials | Bring the success into the timeline |
| An identity field is absent | Record an unknown identity and flag the data gap |
| A delayed delivery crosses a rule boundary | Check the next run and count duplicate notifications |

Run the same fixtures after a parser or rule change. Measure the fraction of candidates someone actually acts on, and keep a list of known scenarios the rule missed. A quieter queue can be a sign of lost coverage.

## Rehearse in Trailgrep

Use the [demo logs](../../site/getting-started/demo-data.md) over 14 days.

```query
_type=aws:cloudtrail errorCode:* | stats count() by errorCode, eventName
```

In our small demo, a single row grouped 14 denied GetParameter calls. Open the events to choose a key, then [test the rule](../../site/detections/testing-rules.md) and review its [staging results](../../site/detections/staging-and-promotion.md) before enabling notifications.
