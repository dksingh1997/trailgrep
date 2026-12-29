# How to choose a SIEM with a one-hour trial

Two products return 10,000 events. One gives you an answer in two seconds and the other takes six. Which one should you buy? Begin by checking whether those 10,000 events are the same.

A small trial can eliminate an unsuitable tool before anyone invests in a month-long rollout. Bring your own anonymized records and have the person who will be on call drive the keyboard.

## Prepare the answer key

Choose a complete hour of identity and application activity. Make a manifest of stable IDs and expected counts by source. Mark one interesting user, one identical retry and a late delivery whose timestamp belongs inside the hour. Record the expected treatment of that retry. Include a restricted record a reader must never see.

| Minutes | Exercise | Evidence to keep |
| --- | --- | --- |
| 0–15 | Import the data and find the late record | Accepted, rejected and searchable IDs |
| 15–30 | Ask a reader to trace the user across sources | Exact query, visible fields and access decision |
| 30–45 | Repeat one search while new data arrives | Complete responses, failures and elapsed times |
| 45–60 | Give the investigation to a second analyst | Time to reproduce it without assistance |

## Decide in the right order

Make unauthorized access, unexplained missing records and silently incomplete results disqualifying. Rank the remaining platforms on time to investigate, operating effort and cost. Record cold and repeated searches separately. One fast repeat says very little about an unfamiliar incident.

For cost, ask each provider to price the same daily input, retention, expected query volume, replicas and support. Write the units alongside each figure. A price per compressed gigabyte cannot be compared directly with a price per gigabyte received.

## Put Trailgrep through the same trial

Use the [local quick start](../../site/getting-started/local-quick-start.md) and compare this first result with your manifest.

```query
* | stats count() as events by _type
```

Then [validate the installation](../../site/getting-started/validate.md) and compare individual records. Keep the same acceptance criteria for every candidate.
