---
title: "GuardDuty flagged an AI worker's EC2 credentials. Now what?"
description: "Investigate an OutsideAWS finding for an agent worker, match the temporary key to CloudTrail calls and check whether containment worked."
order: 490
---

# GuardDuty flagged an AI worker's EC2 credentials. Now what?

A GuardDuty finding says credentials from an EC2 instance were used outside AWS. The image-processing agent on that host is quiet. The only operation shown in the alert was denied. Is it safe to let the next batch start?

Treat the credential as potentially exposed. A denied operation tells you the outcome of one request. It leaves open what else the session could do, which process used it and whether another worker has the same problem.

## Read the times on the finding

In Trailgrep's [GuardDuty sample](../ingestion/sources/aws-guardduty.md), the role is called `web-server-role`. Imagine that the inventory shows an AI worker sharing its instance. Start with the finding ID and widen the search through the latest export.

```query
_type=aws:guardduty type="UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"
| table _time, id, service.eventFirstSeen, service.eventLastSeen, service.count, ecs.user.access_key.id, ecs.source.ip
```

The sample has four timestamps worth keeping. They answer different questions.

| Time, UTC | What happened |
| --- | --- |
| 09:58 | GuardDuty first observed the activity. Start the CloudTrail investigation before this time. |
| 10:02 | GuardDuty created the finding. |
| 10:10 | GuardDuty last observed activity included in this copy of the finding. |
| 10:14 | GuardDuty updated the finding. Trailgrep uses this time first when indexing it. |

A search ending at 10:05 could miss this copy even though the underlying activity had already started.

Open the event. Its action shows `ListBuckets`, `AccessDenied` and `203.0.113.80`. The finding count is four. Check the individual calls before reporting four denied bucket listings.

## Follow the temporary key

Substitute the temporary key ID from your finding and search the logs for the issuing account. Start before the first observed activity and extend past containment. This second query needs your [CloudTrail export](../ingestion/sources/aws-cloudtrail.md). The sample finding alone contains no matching API history.

```query
_type=aws:cloudtrail userIdentity.accessKeyId=ASIAIOSFODNN7EXAMPLE
| sort _time
| table _time, eventName, userIdentity.principalId, userIdentity.arn, sourceIPAddress, errorCode, requestID
```

The CloudTrail samples contain an apparent match at 10:03:44 UTC. A denied `DeleteBucket` request has the same illustrative key ID and IP address. Check the role before adding it to the case. That request belongs to a `Developer` session, while the GuardDuty sample names `web-server-role` and an EC2 instance session. The two examples reuse placeholder values. They describe different callers.

For a real finding, reconcile the issuing account, session principal and key ID before attributing calls. Check whether any successful call created another session, changed a permission or accessed data.

Verify coverage for the relevant accounts and operations. For example, excluding S3 data events leaves an open question about [object reads](aws-siem-cloudtrail.md). If calls stop appearing unexpectedly, [check the trail's configuration and delivery](cloudtrail-log-tampering.md) before relying on the gap.

## Was the agent responsible?

Ask the network owner whether that address was an approved exit for the instance at the time. Compare the request IDs with the worker's [tool history](ai-agent-audit-logs.md) and check which other processes shared its role. A matching IP alone can't identify the process.

Have the incident owner isolate affected work and restrict the exposed session under your response procedure. Record when the change became effective. Check for subsequent successful calls by that key and any new sessions it obtained.

If the worker called Bedrock, [separate new calls from completed streams](bedrock-agent-cloudtrail.md) that began before containment. Before resuming the batch, run one harmless job with a dedicated worker identity and confirm its requests follow the expected network path.
