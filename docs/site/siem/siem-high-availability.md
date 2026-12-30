---
title: "How to test SIEM high availability during a failover"
description: "Run a failover drill that measures search recovery, missing events, duplicate pages and the time it takes detection to catch up."
order: 980
---

# How to test SIEM high availability during a failover

The search page came back in 20 seconds. The first new alert arrived six minutes later. For a team watching a live incident, which number belongs in the availability report?

Report both. A SIEM can keep serving yesterday's events while collection has stopped, a rule worker is waiting to take over or a notification is stuck in a queue. Test each part against the failure it is meant to survive.

## What does the standby protect?

A second collector can keep receiving traffic if a sender knows how to reach it. A second search node can keep older data available. Neither automatically takes over rule evaluation. Trace one event from its producer to the person who receives the alert and mark each dependency the two paths share.

In Trailgrep, two server processes using [local failover](../operations/running-more-than-one.md) on the same POSIX host can share one listening address. In `--failover` mode the waiting process starts serving when the active process exits and releases its lock. A hung process can keep that lock. Both processes still depend on the same host and disk.

The ordinary worker lease handles a different situation. A standby can serve requests while one process owns background work. The lease alone cannot stop a stalled job from finishing after another worker takes over. Check for duplicate effects as well as downtime. [Distributed search and ingest nodes](../operations/several-machines.md) still rely on a server to plan searches and run detections.

## Set a recovery target for each path

Suppose the team needs searches back within one minute and a test notification within three. Those are recovery time objectives. Its recovery point objective for accepted audit records is zero data loss. Agree on what qualifies as accepted, such as a durable receipt from the collector, and keep the sender's own list to find messages lost before that point.

Run this drill in an isolated installation with external response actions disabled. Route notifications to a test destination that records receipt times and IDs.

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

Repeat with a stuck process and an unavailable storage dependency. If both servers lose access to their only disk, move to the [recovery procedure](cloud-siem-architecture.md) and measure that separately. A process failover gives you no timing estimate for rebuilding the index.
