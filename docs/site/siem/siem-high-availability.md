---
title: "How to test SIEM high availability during a failover"
description: "Run a failover drill that measures search recovery, missing events, duplicate pages and the time it takes detection to catch up."
order: 980
---

# How to test SIEM high availability during a failover

Twenty seconds after the active server failed, an analyst could search yesterday's records. Six minutes passed before a new alert reached the duty phone. Which recovery time should the SIEM team report?

Report both. During those six minutes the collector could have been offline, the rule worker could have been waiting to take over, or a notification could have been stuck in a queue. Time each handoff so the team knows which one to fix.

## What does the standby protect?

A second collector can keep receiving traffic if a sender knows how to reach it. A second search node can keep older data available. Neither automatically takes over rule evaluation. Trace one event from its producer to the person who receives the alert and mark each dependency the two paths share.

In Trailgrep, two server processes using [local failover](../operations/running-more-than-one.md) on the same POSIX host can share one listening address. In `--failover` mode the waiting process starts serving when the active process exits and releases its lock. A hung process can keep the lock. Have the supervisor check `/healthz` and verify during the drill that it can stop an unresponsive process. Both processes still depend on the same host and disk.

The ordinary worker lease handles a different situation. A standby can serve requests while one process owns background work. The lease alone cannot stop a stalled job from finishing after another worker takes over. Check for duplicate effects as well as downtime. [Distributed search and ingest nodes](../operations/several-machines.md) still rely on a server to plan searches and run detections.

## Set a recovery target for each path

For this drill, set two recovery time objectives. A responder must be able to open a known record within one minute, and the test destination must receive an alert within three. For accepted audit records, set a recovery point objective of zero data loss. Define acceptance precisely, such as a durable receipt from the collector. Keep the sender's list as well so you can detect losses before acceptance.

Use an isolated installation with external response actions disabled. Send notifications to a test destination that logs receipt times and IDs. Synchronize the clocks first. Keep a copy of the timing log outside the system you're about to interrupt.

1. Send a numbered event every five seconds. Record send times and acknowledgments outside the SIEM. Confirm that a designated marker produces one notification before the test.
2. Stop the active process. Continue sending. From another machine, repeat a search for an older known event and a separate search for each new marker.
3. Send a fresh alert marker during the interruption. Use a distinct group so an earlier alert cannot suppress it. Record the first successful search, the latest contiguous sequence number and when the test destination receives the notification.
4. Restore the original process as a standby. Confirm which worker owns the next evaluation. Run a planned switch back and repeat the checks.

## Read a drill result

| Elapsed since failure | Observation | Decision |
| --- | --- | --- |
| 20 seconds | An older record is searchable | Search target met |
| 70 seconds | A new marker appears, with two earlier IDs still absent | Collection resumed, gap unresolved |
| 150 seconds | All acknowledged IDs are searchable once | No acknowledged records missing in this run |
| 360 seconds | The test destination receives the marker alert | Notification target missed |

Compare the full sent list too. A [syslog sender](syslog-to-siem.md) without a retry queue may lose events while the listener is down, even when every acknowledged record survives. Count duplicate notifications at the destination, where a retry can have a real effect.

Interrupt a scheduled evaluation after it starts and check for the corresponding detection when the worker returns. Trailgrep records a job's interval at the start, so a standby can skip the rest of that interrupted interval. If both servers lose access to their only disk, follow the [recovery procedure](cloud-siem-architecture.md) in a separate [disaster recovery drill](siem-disaster-recovery.md). A process failover gives you no timing estimate for rebuilding the index.
