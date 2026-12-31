---
title: "Managed SIEM vs. managed SOC for after-hours response"
description: "Check who takes responsibility for an after-hours security incident, how long a response takes and whether the backup contact can see the case."
order: 260
---

# Managed SIEM vs. managed SOC for after-hours response

A managed SIEM service typically covers the platform, including log collection, parsing and rule upkeep. A managed security operations center (SOC) takes on analyst work such as reviewing alerts and coordinating a response. The agreement determines who can interrupt a production job, disable a credential or declare an incident.

Test that agreement on the shift with the fewest people available. During a drill, let the first call go unanswered.

## Who can stop a suspicious restore?

At 02:10 UTC, a provider sees a burst of reads from the database backup bucket. The service account has permission to read those files. A scheduled restore could explain every request. So could someone using a new key for that account.

Give the provider a test contact list and ask them to run the incident as they would on a Sunday. Let the primary contact miss the page and record what happens next.

- **The provider's analyst** should identify the bucket, caller, key ID, source address and time range. Ask which records show successful reads and whether the analyst can see when the key was issued.
- **The backup operator** should check the restore schedule and job logs. A job ID, expected address and matching object names give the analyst a way to check the explanation. If the operator also finds an unexplained [change to backup retention](ransomware-early-warning.md), escalate it immediately.
- **The incident lead** should decide whether to suspend the key if the restore cannot be verified. Name a deputy with the same authority and agree on how long the provider waits before calling them.

Use a test credential for any containment exercise. If the provider can only recommend action, the customer needs an authorized responder on every shift.

## Measure the wait the customer experiences

Suppose the first read happened at 02:02, the alert opened at 02:10 and the provider acknowledged it at 02:12. The deputy accepted the handoff at 02:26.

The provider acknowledged the alert in two minutes. The customer waited **24 minutes** from the first read to reach someone who could act. Eight minutes went to detection and another fourteen to escalation. If you can renegotiate one part of the agreement, start with how quickly the provider moves to the deputy.

For a Trailgrep deployment, [alert response times](../detections/alert-response-times.md) cover opening, acknowledgment and resolution. Use the source record for the first read and the paging log for the deputy's acceptance. Ask each team to own the delay it can change.

## Can the deputy open the evidence?

In the [Trailgrep demo](../getting-started/demo-data.md), select the last 14 days and find the backup reads.

```query
_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-corp-db-backups
| stats count() as requests by userIdentity.arn, sourceIPAddress
```

The demo returns 48 requests from `203.0.113.66`. Check [what the reads transferred](aws-siem-cloudtrail.md) before estimating impact. Remove the `stats` line and pin one event to a [case](../triage/cases.md). Assign the restore check as a task.

Have the deputy open the case under their own account. If their permissions exclude any part of the pinned event, Trailgrep hides the whole case from them. Arrange a handoff to a suitably authorized responder and repeat the drill.

Turn the drill into a handoff clause in the service agreement. Specify who gets the second call, when to place it, what evidence travels with it and which actions the deputy can authorize. Include who investigates a [silent log source](../ingestion/source-health.md). An empty queue during a broken overnight feed can otherwise look like a quiet shift.
