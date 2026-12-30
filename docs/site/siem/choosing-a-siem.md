---
title: "How to choose a SIEM with a one-hour investigation trial"
description: "Run a one-hour SIEM trial with a known answer, compare the evidence each analyst finds and decide which products deserve a pilot."
order: 250
---

# How to choose a SIEM with a one-hour investigation trial

Choose a SIEM by asking two analysts to solve the same incident on each candidate. Check the answer against the original logs, compare results across roles and time the handoff. Compare cost and speed only among systems that pass those checks.

An hour is enough to spot a deal breaker. Reserve a longer pilot for sustained ingest, peak search load and recovery from outages.

If you used a [SIEM Magic Quadrant](siem-magic-quadrant.md) to draw up the shortlist, write the edition and deployment model next to each name. Ask the supplier to run the trial on the configuration in its quote.

## Set up a case with a known answer

Before the trial, connect a test source and create the roles your team would actually use. Record how long setup takes.

If the same analysts test several products, vary the account, key IDs and event times between trials. Reverse the product order for the second pair of reviewers if you have one. That makes it harder to answer from memory.

Give the analyst a ticket that asks, “A new access key appeared on the backup account this morning. Who created it, and did anyone use it?”

Prepare a small batch of sanitized CloudTrail events. Include a failed attempt to create a key, a successful attempt and an object read using the new key. Hold back the read until the analyst starts searching. Add an unrelated key creation from an account the analyst cannot access.

Keep the answer sheet private. Record the event IDs, the caller who created the key, the user who received it and the key ID on the read. The distinction between caller and recipient matters when an administrator creates a key for a service user.

## Give the analyst the keyboard

| Time | Task | What to check |
| --- | --- | --- |
| First 15 minutes | Find the successful key creation | The analyst can distinguish the caller from the recipient and explain why the failed attempt does not count. |
| Next 15 minutes | Deliver the late read and repeat the search | The read appears in the original event window. The analyst links it to the key ID. |
| Next 15 minutes | Export the evidence with the analyst role | The restricted account stays out of the rows and totals. An administrator can confirm the control event arrived. |
| Final 15 minutes | Hand the ticket to the second analyst | They reproduce the answer with their own access and no coaching. |

On a [local Trailgrep install](../getting-started/local-quick-start.md), set the time picker to the test window and run this search under both roles.

```query
_type=aws:cloudtrail eventName=CreateAccessKey
| table _time, eventID, userIdentity.arn, requestParameters.userName, errorCode, responseElements.accessKey.accessKeyId
```

For the successful call, copy the returned key ID and look for it in `userIdentity.accessKeyId` on later events. If the analyst cannot find the read, repeat the search as an administrator. Compare `_time` and `_ingest_time` on the event once it appears. Then check the analyst's [data scope](../admin/data-scope.md). Those checks separate late delivery from an access restriction.

## Decide which products get a longer pilot

Stop the trial for an unexplained missing event or a disclosure across accounts. If the second analyst needed administrator help, record what they needed and repeat the handoff after correcting the role. A system that requires permanent administrator access for routine work fails this test.

If a vendor promises automatic incident grouping, [test its correlation](next-gen-siem.md) with two unrelated users behind the same address.

For each remaining option, keep the setup hours, time to a correct answer, [handoff time](soc-shift-handoff.md) and number of interventions. Price the same daily input, searchable history, query volume and support coverage. Ask which byte count drives the bill and include staff time for upgrades and on-call work. If a provider will handle investigations, run a [missed-page drill](managed-siem-and-soc.md) before you price that service as full coverage.
