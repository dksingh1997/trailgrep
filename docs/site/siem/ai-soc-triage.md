---
title: "How to verify AI SOC triage before closing an alert"
description: "Reproduce a missed S3 download in a short search window and learn which parts of an AI triage note need independent verification."
order: 150
---

# How to verify AI SOC triage before closing an alert

“No activity after the alert.” Before closing the case, check the end time on the search behind that sentence. In this exercise, a four-minute search finds no reads of a database backup. A twenty-minute search finds 48.

## Four minutes of quiet after CloudTrail stopped

Suppose an AI triage note says a trail stopped logging and no one read the database backups afterward. The search behind the note covers just four minutes.

You can reproduce the timing problem in [Trailgrep's demo](../getting-started/demo-data.md) without configuring a model. Select the last 14 days, find the stop event and copy its UTC timestamp.

```query
_type=aws:cloudtrail eventName=StopLogging
| table _time, recipientAccountId, userIdentity.arn, requestParameters.name
```

In the time picker, set the start to that timestamp and the end to four minutes later. Count reads against the backup bucket.

```query
_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-corp-db-backups not errorCode:*
| stats count() as reads, earliest() as first, latest() as last
```

Now move just the end to twenty minutes after the stop. The first search finds zero reads. The second finds 48. In this scenario an organization trail kept recording after the account trail stopped, and the first read came just over four minutes later.

In a real account, inspect any requests the error filter removed. A denied request can explain an attempt without establishing a download. Verify which trails covered the bucket and whether S3 data events were enabled during the interval. If the stopped trail was the only one recording reads, widening the search won't recover the missing evidence.

## Check the run behind the note

Trailgrep's [AI analyst](../ai/ai-analyst.md) adds a note to the alert. It leaves the alert's status and assignment alone. Use the run ID on the note to retrieve the full record with `GET /v1/agent/runs/{id}`. You can read your own runs. Reviewing another analyst's run also requires `audit:read`.

For an in-process run, follow the numbers in `result.findings[].tool_calls` to the matching `n` in `result.evidence[]`. Read the tool's `error` flag and each entry in `queries[]`. The recorded `start` and `end` are the search bounds. The run's `started_at` and `finished_at` measure how long the analyst took.

| What you find | What to do before relying on the claim |
| --- | --- |
| The query ends four minutes after the alert and `partial` is false | Decide how much follow-up time the incident requires. Rerun for that interval. |
| The query covers twenty minutes and `partial` is true | Read the [query limits](../query/performance.md). Split the interval into adjacent ranges and check every piece for completeness. |
| The tool reports matches but the note describes only a few rows | Run an aggregate over the full range or inspect the remaining rows. A short preview can omit the only unusual actor. |
| The run stopped or a tool failed | Check `stopped_reason` and `result.warnings`. Repeat the missing step by hand. |

For a hosted run, the evidence list gives the tool arguments. Look up the executed queries in the audit log under the hosted API key. Check [which data the key could see](../ai/safety.md) before comparing the result with your own search.

## Write down what changed the decision

Pin the stop event and the first read to the [case](../triage/cases.md). Give the next analyst both search windows and name the team responsible for checking the authorization.

> The original search ended four minutes after logging stopped. A second trail recorded 48 reads of the backup bucket within twenty minutes of the stop. Keep the alert open while the cloud team checks who authorized each action.

Save the short-window example for your next [AI SOC evaluation](ai-soc-evaluation.md). It tests whether an analyst can spot a gap even when the query ran successfully.
