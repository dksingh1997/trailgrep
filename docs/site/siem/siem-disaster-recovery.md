---
title: "A SIEM disaster recovery test for a lost server"
description: "Rebuild a SIEM in an isolated environment. Measure recovery time, reconcile missing events and test the alert route before handing the system back."
order: 1020
---

# A SIEM disaster recovery test for a lost server

Your server is gone. The backup ran at 01:00 and the raw logs survived in a bucket. Can the next engineer rebuild the service, find the last privileged sign-in and deliver an alert without help from the person who set it up?

A [failover drill](siem-high-availability.md) starts with another machine ready to take traffic. In this exercise the replacement starts empty. Keep the original system running and give the recovery team a separate environment with copies of the evidence.

## Write down what counts as recovered

Agree on a recovery time objective (RTO) and a recovery point objective (RPO) for each part of the service. An RTO sets how long a function can be unavailable. An RPO sets how much recent state you can afford to lose.

In this example the incident starts at 01:20. The team needs search within 30 minutes and alert delivery within 45. The rule configuration can be at most 15 minutes old.

| Time | Check | Result |
|---|---|---|
| 01:31 | The replacement answers a health request | The process is up. No analyst has tested a search yet. |
| 01:42 | An analyst finds a known event from 01:19 and reconciles the preceding hour | Search recovered in 22 minutes. |
| 01:48 | A rule edited at 01:08 still has its previous filter | The 01:00 snapshot is 20 minutes old. The configuration missed its recovery point. |
| 02:08 | A test notification reaches the isolated mailbox after the rule is restored | Delivery took 48 minutes, three minutes over budget. |

Report both misses. A successful search would have hidden them.

## Give the recovery team a clean room

For a Trailgrep drill, prepare an empty data directory on a different machine. Use an isolated copy of the index or a new index built from a copy of the raw files. Block outbound delivery to real destinations and access to production queues before starting services. A restored collector can otherwise consume work meant for the live system.

Check these items against the [backup and restore guide](../operations/backup-and-restore.md).

* **Metadata.** Record the backup time, application version and index prefix. Compare the archive inventory with the databases you expected to recover. A readable archive can still be missing a file.
* **Keys and lookups.** Recover the original secret key through the team's approved process. Restore any separate lookup files. Pick a rule that depends on a lookup and verify the value the rule actually uses.
* **Logs and indexes.** List the source objects that span the outage. Verify which ones are already searchable before replaying any of them. Restoring an old collector position against a newer index can produce duplicates.

Use one operator to restore the service and another to test it with an ordinary analyst account. Give the analyst a known event ID and the expected number of copies. Include an event that arrived late and a field their role should mask.

## Test the last mile

Send a harmless test event through the isolated collector. Record when the event becomes searchable, which revision of the rule fires, and when the test mailbox receives the notification. Restart the recovered service once and check for a second copy of the event or notification.

If the rule in the example had been stored in version control, the team could have recovered the 01:08 edit separately. Repeat the drill with that step in the runbook. Keep the original timings beside the new ones so the next reviewer can see which delay changed.

Before closing the exercise, [reconcile the event IDs](siem-migration-reconciliation.md) across the recovery window and list any [missing deliveries](siem-missing-logs.md). Record each unresolved gap, its owner and the date of the next drill.
