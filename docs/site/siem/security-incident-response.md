---
title: "Security incident response for a suspected account takeover"
description: "Trace a compromised employee session to a second credential, verify containment and hand over the investigation with a clear case note."
order: 20
---

# Security incident response for a suspected account takeover

The identity team reset Maya's password five minutes ago. Someone is still downloading a database backup. What did the incident team miss?

In this exercise, someone used a compromised employee session to create an access key for a service account. Changing the employee's password leaves that key in circulation. An effective response has to account for every identity that gained access during the incident.

## Decide who needs to act now

When a user reports a sign-in they don't recognize, capture the report time, account, device and last known legitimate activity. Contact them through a trusted channel. If a privileged session is active or a transfer is in progress, escalate immediately under your incident plan. Have one responder coordinate containment while another preserves the logs.

Give one person ownership of the incident record. Start with the actual report, even if the first entry is simply “Maya says the sign-in wasn't hers.” Record the time zone and separate what Maya remembers from what the systems recorded.

## Follow the second identity

Try this in the last 14 days of [Trailgrep's demo](../getting-started/demo-data.md). The [sign-in investigation](what-is-siem.md) identified a suspicious session from `203.0.113.66`. Look at the first few minutes of cloud activity from that address.

```query
_type=aws:cloudtrail sourceIPAddress=203.0.113.66
| sort _time
| table _time, eventName, userIdentity.arn, requestParameters.userName
| head 8
```

Find `CreateAccessKey`. The principal in `userIdentity.arn` made the request. The user in `requestParameters.userName` received the key. If you keep filtering on Maya's name, you'll miss subsequent calls by `svc-backup`.

Open the full event and copy the new key ID from `responseElements.accessKey.accessKeyId`. The `userIdentity.accessKeyId` on that same record belongs to the caller. To trace the new key, compare its ID with the signing key on the [S3 reads](aws-siem-cloudtrail.md). Drop the original IP filter so a change of address won't hide the activity.

```query
_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-corp-db-backups
| stats count() as reads, dc(requestParameters.key) as objects by userIdentity.accessKeyId, sourceIPAddress
```

In the demo, the new key signed requests for 48 different backup parts. Look at `reads` and `objects` separately. A second request for the same part raises the first count while the second stays put. Before reporting a complete download, check for failed requests, byte ranges and the volume returned.

Also look for `StopLogging`. In this exercise, an organization trail kept recording. In a real case, identify which accounts, regions and operations were still covered before estimating the impact.

## Verify containment from both ends

Ask the identity team to confirm which sessions were invalidated. Have the cloud owner contain the unauthorized credential, check for other grants made during the incident and confirm that the legitimate backup job still has a safe way to run.

Write down the effective time of each change. Search for successful calls by the affected identities after that time. Compare [event time with arrival time](log-ingestion-latency.md) so a delayed log doesn't look like fresh activity. Check that a known, authorized test event arrives through the same logging path.

## A handoff the next shift can use

A useful [case note](../triage/cases.md) gives the next analyst a decision to make. For the exercise, an interim note might read like this.

> Maya denied initiating the session. The new key issued to svc-backup appears on the backup reads. We have a password reset confirmation for Maya. Cloud operations still needs to confirm when the key was disabled and check for successful calls after that time. Keep the case open pending that check.

Attach the key creation event, a matching read and the query interval. If the backup job must keep running, give the next shift the replacement key ID as well. A successful read by `svc-backup` after containment could be the first healthy backup or another use of the compromised key. The signing ID is how the next analyst will tell.
