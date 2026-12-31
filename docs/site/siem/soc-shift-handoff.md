---
title: "SOC shift handoff template for an open investigation"
description: "Use a worked handoff note to transfer an unresolved case, explain a gap in the logs and confirm the incoming analyst can act before the next deadline."
order: 730
---

# SOC shift handoff template for an open investigation

“Waiting for cloud ops” looks like a reasonable shift note until the next analyst discovers that the request went to an unstaffed queue. The time to find that out is while both analysts are still available.

A SOC shift handoff should leave a named person responsible for the next decision. For each urgent case, have the incoming analyst open the evidence, explain what would change the response and accept ownership. Keep the routine queue summary separate so an approaching deadline is easy to find.

## A handoff note you can reuse

A storage administrator has removed an external sharing grant on a payroll export. The audit feed is running behind, leaving the next shift to work out whether any downloads succeeded after removal.

> **Case 184, external access to the May payroll export.** Handoff at 18:00 UTC on June 3. Sam owns the investigation until Priya accepts. Rene remains incident lead.
>
> **Confirmed.** Storage operations confirmed in the admin console that grant G7 was removed at 17:42 UTC. A direct permission check at 17:46 denied the test identity. One download at 17:38 still needs attribution.
>
> **Evidence.** The case contains the admin's confirmation, the test result and the download event. The saved search covers 17:30 through 18:00 UTC. The latest event visible from this feed is dated 17:40.
>
> **Decision due at 18:10 UTC.** Priya will check the provider's export and rerun the search through the current time. Page Rene immediately for a successful read using G7 after 17:42. If any part of the interval after removal is still unverified at 18:10, call the storage duty engineer and keep the exposure window open.
>
> **Next update.** Rene will brief the privacy team at 18:15 UTC, even if attribution is pending.

The test answers one narrow question. That identity could no longer read the file at 17:46. Another identity might still have access, and the test says nothing about the four minutes after the administrator removed G7. Even if a new event appears at 17:47, check the provider's export for missing earlier reads.

## Rehearse the first action together

Have Priya run the search with her own permissions. Ask her to find the 17:38 download and state which interval remains unverified. A link that opens to an empty result can be more misleading than one that fails outright.

In [Trailgrep cases](../triage/cases.md), an event pin keeps a copy. A reader whose data scope excludes part of a pinned event can lose access to the entire case. A saved search can also be hidden from a reader who lacks permission to see it. Route restricted evidence to an authorized responder and keep sensitive values out of the general shift log.

Record the acceptance in the case. For example, “18:02 UTC. Priya accepted case 184, reproduced the 17:38 read and set the 18:10 follow-up.” If nobody accepts, use the duty escalation path and confirm who is covering. Changing the case assignee alone doesn't establish that someone saw it.

## Leave a short queue summary

List unassigned urgent alerts, the oldest overdue item, temporary rule exceptions about to expire and any [delayed log sources](../ingestion/source-health.md). For planned maintenance, record the owner and end time. A read outside the approved resource scope still needs [triage](siem-alert-triage.md) during the window.

At the next shift change, check whether the 18:10 action happened. If it slipped, look for the missing contact, permission or reminder and fix that part of the handoff.
