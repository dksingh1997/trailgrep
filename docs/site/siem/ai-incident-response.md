---
title: "AI incident response when an agent takes the wrong action"
description: "Contain an AI agent that issued unexpected refunds, reconcile retries against the payment ledger and decide when to resume processing."
order: 210
---

# AI incident response when an agent takes the wrong action

Imagine you ask an AI agent to draft a refund. Two receipts land in the customer's inbox. The agent says the request timed out.

A notification worker can send the same receipt twice. A payment worker can also retry a refund that already went through. Before anyone attempts a reversal, find out how many refunds actually posted.

## Stop the repeat without losing the evidence

Pause the affected workflow and its retry queue if your incident procedure allows it. Check for scheduled jobs and work already handed to another service. Closing a conversation won't cancel a job that a worker has already accepted.

Ask the payment owner to check the transaction ledger. Have the application owner preserve the agent run ID, tool call IDs, policy version, deployment, approval record and queue entries. Save the relevant time range in UTC. Keep any necessary conversation content in restricted storage and put its reference in the case.

## Reconstruct the transaction

Here's a fictional timeline. The payment service in this example accepts an idempotency key, a value a caller can reuse to identify retries of the same operation.

| Time, UTC | Record | Detail |
|---|---|---|
| 14:03:10 | Support workflow | Run 73 starts with permission to prepare a draft. |
| 14:03:15 | Tool gateway | Refund request 81 passes the gateway with key A. |
| 14:03:17 | Payment ledger | Refund R1 is posted for order 420. |
| 14:03:20 | Agent runtime | The wait for request 81 expires. |
| 14:03:23 | Worker | Request 82 retries the same refund with key B. |
| 14:03:24 | Payment ledger | Refund R2 is posted for order 420. |

There are two failures to fix. A draft workflow reached a payment operation. The retry also supplied a fresh key, so the payment service saw a second operation. Either issue can survive a model upgrade.

If the ledger showed only R1, the duplicate receipts would send you to the notification queue. The single payment would still exceed the draft permission. Preserve that distinction in the incident report. Two emails don't justify reversing a payment.

## Find the rest of the affected orders

Start with the last deployment known to enforce the draft restriction. If you can't establish when the behavior changed, record the earliest date you can check. Search through containment for other runs of the workflow and for other workflows using the same gateway policy or credential. Include failed and cancelled runs. For each business operation, reconcile accepted requests with the downstream transaction IDs. Separate duplicate actions, single unauthorized actions and requests whose outcome remains unknown.

If your application emits [structured agent logs](ai-agent-audit-logs.md), bring those events and the payment audit feed into the same time window. In a [Trailgrep case](../triage/cases.md), pin a redacted example of each outcome and assign unresolved transactions to the service owner.

## Decide when to resume

Add two recovery checks to the [incident response playbook](incident-response-playbooks.md) and rehearse them with a simulated payment service. A draft-only run must be denied at the gateway before it can change a balance. An approved test refund must still produce exactly one ledger entry when the service commits the refund and the first response is deliberately delayed.

Match each pending job to the ledger before releasing the queue. Set aside jobs with a posted refund or an unresolved payment status. Have the payment owner confirm the ledger after the first resumed batch, and leave a named operator ready to pause it again.
