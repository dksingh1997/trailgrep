---
title: "AI agent audit logs that explain what a tool actually did"
description: "Follow three JSON events through an AI tool retry to see how run, operation and attempt IDs connect to a single saved ticket revision."
order: 170
---

# AI agent audit logs that explain what a tool actually did

An AI agent run can finish with an error after its tool has already changed a customer record. To reconstruct the action, log the request, the authorization decision and the result recorded by the receiving system. Give each step an identifier you can follow across services.

Take a support ticket. The assistant says it updated the customer's address. Open the revision history to see which fields actually changed.

## Give each identifier one job

In this example the assistant updates ticket 481. It makes one decision, sends a request, waits too long and sends it again. You need to count one intended update, two attempts and however many revisions the ticket service saved.

| Field | What it identifies | What happens on retry |
|---|---|---|
| `run_id` | One execution of the assistant | Stays the same for a retry within that run |
| `operation_id` | One intended change to the ticket | Stays the same even if a new worker takes over |
| `attempt_id` | A particular request to the tool | Changes for every attempt |
| `revision_id` | A change committed by the ticket service | A second revision merits investigation |

Generate these identifiers in trusted application code. Record the initiating user and the [service identity](ai-agent-identity.md) that exercised the permission. If an approval was required, preserve its ID, the approved action and resource, the policy version and when the approval expired.

## A minimal log you can try

These are example records for an application you control. The gateway writes the first and third lines. The ticket service writes the middle line after saving the change. Each line is a separate JSON object.

```text
{"time":"2026-01-12T09:00:00Z","run_id":"r7","operation_id":"op4","attempt_id":"a1","event":"allowed","ticket":481}
{"time":"2026-01-12T09:00:01Z","run_id":"r7","operation_id":"op4","attempt_id":"a1","event":"saved","ticket":481,"revision_id":"v8"}
{"time":"2026-01-12T09:00:05Z","run_id":"r7","operation_id":"op4","attempt_id":"a2","event":"deduplicated","ticket":481,"revision_id":"v8"}
```

For a local exercise, use a [custom JSON Lines feed](../ingestion/custom-sources.md) in Trailgrep. Map `time` to the event timestamp and select a range covering 09:00 UTC on January 12, 2026. Keep the field names above.

```query
run_id=r7 operation_id=op4
| sort _time
| table _time, attempt_id, event, ticket, revision_id
```

The first attempt saved revision `v8`. The retry returned that same revision. To test the failure case, replace the last event with a second `saved` event for attempt `a2` and revision `v9`. Check which fields changed between revisions before blaming the retry. The ticket history should show one change. If the gateway had timed out and you had no ticket record, the outcome would still be unknown. Search by the operation ID across runs before authorizing another attempt.

## What to leave out

Avoid copying entire prompts, tool arguments and responses into a general-purpose log index. A single ticket can contain a private address, an attachment and an access token. A field allowlist lets you record that a particular revision was read without copying its contents into a second system.

Keep detailed records only where a designated responder can retrieve them under your retention policy. Test the design by handing a colleague the operation ID alone. Can they identify the caller, check the approval and reconcile the saved revisions without reading the customer's conversation?
