---
title: "SIEM alert triage when two alerts need attention at once"
description: "Prioritize a production account change alongside a burst of denied requests, verify the evidence and write a disposition another analyst can reproduce."
order: 740
---

# SIEM alert triage when two alerts need attention at once

A high-severity alert reports 120 denied administrator requests. A medium-severity alert reports one change to a recovery address. You have one analyst free. Which alert gets the first call?

The count and severity give you a starting order. For SIEM alert triage, check whether the action succeeded, what is exposed and how long you have to intervene. A confirmed change to a production account can be more urgent than a large set of requests that a test system refused.

## Make the first decision explicit

Suppose these alerts arrive at 10:04 UTC. Your team requires prompt acknowledgment of both and permits the duty lead to change their investigation priority.

| What you can verify immediately | Alert A | Alert B |
|---|---|---|
| Resource | Isolated training tenant | Production administrator account |
| Outcome | All 120 requests denied | Recovery address changed |
| Expected activity | An approved exercise is in progress | No linked support ticket |
| Next event to watch for | A success or any activity outside the exercise | Account recovery or a new session |

Start with B. Ask the duty lead to assign A to the exercise contact and confirm the training tenant, test identity and time range. If the contact is unavailable, keep A assigned within the SOC and set a follow-up deadline. A training schedule alone can't explain a successful request against production.

## Reproduce the change from the underlying records

Read the rule's original query, time bounds and grouping. A sample in a [Trailgrep alert](../triage/alerts.md) contains up to five of the newest matching events. It might omit the support action that started the sequence.

Here are three fictional events from a support application. To try the search, load them as [custom JSON lines](../ingestion/custom-sources.md) and select 09:50 to 10:10 UTC on June 3, 2026.

```text
{"time":"2026-06-03T09:58:00Z","tenant":"prod","account":"admin-7","actor":"support-4","action":"recovery_change","result":"denied","request_id":"r1"}
{"time":"2026-06-03T10:02:00Z","tenant":"prod","account":"admin-7","actor":"support-9","action":"recovery_change","result":"saved","request_id":"r2"}
{"time":"2026-06-03T10:03:00Z","tenant":"prod","account":"admin-7","actor":"admin-7","action":"recovery_started","result":"accepted","request_id":"r3"}
```

```query
_type=custom:json tenant=prod account=admin-7
| sort _time
| table _time, actor, action, result, request_id
```

Two support identities attempted the change. Only `support-9` saved it. The service then accepted a recovery request. Look for the separate completion and session records. The account name on `r3` doesn't establish who was at the keyboard.

## Escalate, hold or close

Escalate B to the identity responder now. Ask them to check the recovery destination and pending requests under the team's [incident response playbook](incident-response-playbooks.md). Contact the administrator through an established channel independent of the changed address. Trace `r2` to the support session and approval.

If a log delay prevents you from checking for new sessions, record the last verified event time, assign the provider check and set a deadline. Leave the alert open. For A, a matching exercise record and confirmed denials confined to the agreed scope support a benign disposition. A rule that claimed the requests succeeded would need a [false positive review](siem-false-positives.md).

## Leave the next analyst a decision

A note for B could read, “At 10:02 UTC support-9 changed the recovery address for admin-7 under r2. Recovery request r3 was accepted at 10:03. Completion remains unverified. Identity response accepted the case at 10:05 and will confirm recovery status by 10:10.”

Attach both requests, the search interval and the contact record. If the deadline crosses a [shift handoff](soc-shift-handoff.md), confirm who will act on the answer.
