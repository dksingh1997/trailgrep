---
title: "How to write SIEM correlation rules that match the right events"
description: "Build a rule for temporary access followed by an export and test how different grant IDs, event order and delayed logs affect the result."
order: 640
---

# How to write SIEM correlation rules that match the right events

An analyst grants a contractor temporary access to the billing workspace. Six minutes later the same contractor exports a customer list. Should the SIEM connect the two?

Check which permission the export used. The contractor may already have access to a smaller list in the support workspace. Matching the two events by email would give you a convincing timeline and the wrong explanation.

## Pick the fact the events must share

A SIEM correlation rule combines observations using a common value and a time limit. For this example, the authorization service records a globally unique `grant_id` when it issues temporary access. The export service records which grant authorized the job. Both logs carry the same ID.

If your export log records only the user, ask for the authorization decision associated with the export request. Until you can join those records, call the alert “Export by a recently elevated user.” A responder can investigate that lead without assuming the grant was used.

An export service may log a request, a retry and a completion for a single job. Decide what counts as one occurrence before choosing how to combine the events.

| Question | What to evaluate |
|---|---|
| Did one grant authorize five exports? | Count distinct export jobs per grant over a window. |
| Did two independent checks flag the same job? | Require both detections for the job in either order. |
| Was temporary access issued and then used for an export? | Require an ordered sequence for the grant. |

## Write the sequence

A Trailgrep [correlation rule](../detections/rule-types.md) works on detections produced by other rules. For this example, supply two application rules. Have `billing.temporary-grant` match successful grants and `billing.export-started` match accepted export jobs. Group each by `grant_id` and exclude events that lack it.

```yaml
id: billing.export-on-temporary-grant
name: Export authorized by a new temporary grant
type: correlation
status: staging
severity: high
entity: grant_id
within: 15m
sequence:
  - billing.temporary-grant
  - billing.export-started
dedup: 30m
```

This rule asks whether someone used a grant soon after it was issued. A one-hour grant used at minute 40 will escape the 15-minute window. If the policy covers every export under temporary access, have the export service record the grant type with each job so a responder can find those later exports too.

## Test at an exact time

For an evaluation at 10:15 UTC, the window starts at 10:00 and excludes 10:15. Use a separate pair of detections for each test. Keep these cases with the rule in [version control](detection-as-code.md) so a change to the window gets the same checks.

| Grant | Export | Expected result |
|---|---|---|
| G7 at 10:00 | G7 at 10:06 | Match |
| G7 at 10:00 | G8 at 10:06 for the same user | No match |
| G7 at 10:08 | G7 at 10:06 | No match |
| G7 at 10:06 | G7 at 10:06 | Match. Equal timestamps satisfy the sequence. |
| G7 at 10:00 | G7 at 10:15 | No match. At 10:16 the grant has already left the window. |

Trailgrep uses the detection's event time when available. For a member detection covering several events, that can be the newest sample. Inspect the original records before claiming which action happened first, especially when timestamps tie.

## Replay a late arrival

Hold back the 10:00 grant until 10:16. A search after delivery can show both events even if the live rule never saw the pair together. Test each member's lookback as well as the correlation window. A longer correlation window cannot restore a grant the first rule missed.

Finally, repeat the export with the same grant. [Deduplication](../detections/deduplication.md) can suppress a second alert for G7 while the detection remains searchable. If a responder must review every exported list, include a search for all jobs under the grant in the [triage instructions](siem-alert-triage.md).
