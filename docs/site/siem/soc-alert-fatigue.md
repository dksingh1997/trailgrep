---
title: "How to reduce SOC alert fatigue by measuring repeat work"
description: "Estimate the time spent reviewing repeated alerts, choose what still deserves a page and check that a second incident stays visible."
order: 680
---

# How to reduce SOC alert fatigue by measuring repeat work

A queue of 60 alerts can cost more analyst time than a queue of 600. The difference is often how many times someone has to stop an investigation, open a new ticket and reconstruct a decision they already made.

To find a useful first change, follow a shift from the first notification to the last handoff. Count the interruptions separately from the alerts and the decisions. One incident can generate a phone call, a chat message and five tickets.

## Measure the work on one shift

For a sample of alerts, record the case ID, the action taken and the minutes of hands-on work. Exclude time spent waiting for an owner unless the analyst had to stay on the call. Ask the analyst which alerts changed a decision.

Consider this fictional eight-hour shift.

| Work | Count | Minutes each | Total |
|---|---:|---:|---:|
| First review of a failed backup job | 6 | 8 | 48 min |
| Checking another alert for one of those jobs | 54 | 2 | 108 min |
| Investigating unfamiliar sign-ins | 12 | 10 | 120 min |

The backup rule consumed 156 minutes, including 108 minutes spent reopening jobs. That's an upper bound on the time you could save. Read the repeats before suppressing them. A later alert might be the first indication that the failure has spread to another database.

If the same events simply triggered several overlapping evaluations, try deduplication. If a person needed ten minutes to locate the owner on every first review, add the service and escalation contact to the alert instead. A high [false positive rate](siem-false-positives.md) calls for a review of the rule's claims.

## Keep the second failure visible

Treat one failed backup job as one investigation. In this example the scheduler guarantees a job ID is unique only within its tenant. Two tenants could both have a job 41, and a single server could run jobs 41 and 42 in quick succession.

In Trailgrep, try these settings on a test rule whose results include both fields.

```yaml
group_by: [tenant_id, job_id]
dedup: 30m
```

Replay job 41 at 01:00 and 01:04, then job 42 at 01:08. Expect two alerts. Now replay job 41 for a different tenant. That should open a third alert. Inspect any records with missing IDs before rollout. If the scheduler assigns a fresh ID to every retry, look for a stable parent run ID.

[Deduplication](../detections/deduplication.md) leaves suppressed detections available for investigation and correlation. The repeat at 01:04 doesn't restart the timer. With these settings a fresh detection for job 41 at 01:31 can alert again.

## Decide what should interrupt someone

Ask what an on-call responder can do before the next staffed review. A failed backup with a verified recent copy and a scheduled retry might belong in the work queue. Losing the last available recovery copy could warrant an immediate page. Have the service owner define how to verify that difference. If copy status is unknown, assign someone to find out.

Run the change through a busy shift and an overnight shift. Check [waiting time and the age of open alerts](soc-metrics.md), ask analysts how often they reopened the same evidence and review the suppressed detections for new affected jobs. If the queue still grows after repeat work falls, take the measured hours of remaining work to the staffing discussion.
