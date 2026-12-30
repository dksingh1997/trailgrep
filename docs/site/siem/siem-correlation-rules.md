---
title: "How to write SIEM correlation rules that match the right events"
description: "Build a rule for temporary access followed by an export and test how different grant IDs, event order and delayed logs affect the result."
order: 640
---

# How to write SIEM correlation rules that match the right events

An analyst grants a contractor temporary access to the billing workspace. Six minutes later the same contractor exports a customer list. Should the SIEM connect the two?

It depends which permission the export used. The contractor may already have permission to export a smaller list from the support workspace. A rule that joins the two events by email would have a convincing timeline and the wrong explanation.

## Pick the fact the events must share

A SIEM correlation rule combines observations using a common value and a time limit. For this example, the authorization service records a globally unique `grant_id` when it issues temporary access. The export service records which grant authorized the job. Both logs carry the same ID.

If your export log records only the user, ask for the authorization decision associated with the export request. Until you can join those records, call the alert “Export by a recently elevated user.” A responder can investigate that lead without assuming the grant was used.

Choose the rule type by the question you want to answer.

| Question | What to evaluate |
|---|---|
| Did one grant authorize five exports? | Count distinct export jobs per grant over a window. |
| Did two independent checks flag the same job? | Require both detections for the job in either order. |
| Was temporary access issued and then used for an export? | Require an ordered sequence for the grant. |

## Write the sequence

In Trailgrep a [correlation rule](../detections/rule-types.md) reads detections from other rules. Suppose `billing.temporary-grant` matches successful grants and `billing.export-started` matches accepted export jobs. Configure both to group by `grant_id` and reject events without it. These are example application rules you'll need to supply.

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

Fifteen minutes is a review choice. If the grant lasts an hour, an export at minute 40 falls outside this rule. Decide whether you care about immediate use or every export for the lifetime of a grant.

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
