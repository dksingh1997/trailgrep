---
title: "Ransomware early warning signs on a shared file server"
description: "Recognize changes to recovery settings before file damage spreads, locate the client writing to a share and verify that containment worked."
order: 820
---

# Ransomware early warning signs on a shared file server

A backup administrator gets a notification that retention changed on the finance file server. The overnight job is still green. Should anyone wake the on-call team?

Check what changed and who authorized it now. A successful backup job tells you little about how many older recovery points remain. An unexplained reduction in retention can give responders time to protect those copies before users report unreadable files.

## Put the backup event on the same clock as the file changes

Imagine this sequence on a weekday morning. The times are when the systems recorded the activity, in UTC.

| Time | Observation | Decision |
| --- | --- | --- |
| 04:06 | The backup service records a successful change from 30 days of retention to one. | Contact the backup owner through a trusted channel. Check the actor, affected policies and recovery point inventory. |
| 04:09 | One workstation opens files across three department shares. | Identify the client and check for an approved indexing or migration job. |
| 04:11 | A normally idle decoy document changes, followed by rapid overwrites in unrelated folders. | Start incident response and isolate the affected client under the containment plan. |

The first event earns attention before the file activity starts. The last one indicates that damage may already be happening. If you see destructive changes first, act on them without waiting for a backup alert or a ransom note.

## Find the writer before disconnecting a shared server

Start with a changed file and the file server's active or recorded SMB sessions. Collect the server, share, path, account, client address and time. Match the address to its device at that time. A server-side process handling remote writes can make the file server look like the origin.

On Windows, Security event `5145` records a share access check. A request for write access can appear even when no bytes change. If file system auditing and the object's audit settings cover the operation, event `4663` can show that a particular right was used. Check for writes and deletions, then confirm the effect with file versions or storage change records.

Match the account and logon ID on the same server to a successful network logon, event `4624` with type `3`, where available. On the client, inspect the [process history](windows-ai-agent-processes.md) and open connections. If the same account appears on another device, check that device independently. Containing one workstation may leave another writer active.

## Make a rule that survives the nightly backup

Compare distinct files changed per client over short intervals with the same share's normal workload. Count directories and operation types as well. For instance, 6,000 reads and two writes by a backup client call for a different response from 600 overwrites by one laptop in the same minute. A migration may rewrite them all, but its owner should be able to identify the runner, window and destination.

[Replay the rule](../detections/testing-rules.md) with a sample of routine backup reads, an authorized migration and a synthetic sequence of changes to disposable files. Check when the page would have arrived relative to the first changed file. A rule that fires at 04:11 but reaches the responder at 04:26 leaves fifteen minutes of additional exposure.

Have the storage owner confirm that destructive writes stopped across all affected shares and protect surviving recovery points. Preserve the relevant logs while responders contain the incident. Verify a known good copy through an isolated restore before reconnecting recovered systems. Investigate [possible data theft](data-exfiltration-detection.md) separately, even if recovery succeeds.
