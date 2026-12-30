---
title: "How to prepare SIEM audit evidence a reviewer can reproduce"
description: "Reconcile a month of SIEM role changes with approvals, separate late reviews from missing evidence and preserve the exact search a reviewer can repeat."
order: 970
---

# How to prepare SIEM audit evidence a reviewer can reproduce

An auditor asks whether every change to a production SIEM role received an independent review within 24 hours. The team has 20 completed review tickets. How many changes were there?

Count the changes in the SIEM first. A list of closed tickets excludes every change that never received one. For this example, the 24-hour deadline is the team's own control, and the scope is edits to role definitions in one production workspace.

## Define the population before counting tickets

Include successful role creations, updates and deletions from June 1 at 00:00 UTC up to, but excluding, July 1 at 00:00 UTC. Include automated edits and emergency changes. Document any exception process separately. A user added to an existing role is a different action. If the request covers all grants of access, add user assignments, group membership and identity provider mappings to the review.

In Trailgrep, set those fixed dates in the time picker. An account with `audit:read` can query the [audit index](../system-indexes/audit.md).

```query
_index=_audit action=(role.create role.update role.delete) outcome=success
| sort _time
| table _time, event_id, action, actor.id, actor.name, target.id, changed, request_id
```

Keep the workspace identifier and export time with the results. Check for partial results, export caps and gaps in the audit feed. Compare the event list with deployment records and the change system. Investigate IDs found on only one side. A current role list alone cannot show a role created and deleted during June.

## Test one change at the boundary

Consider a role update at 23:50 UTC on June 30. The ticket closed at 10:00 on July 1, just 10 hours and 10 minutes later. A June-only ticket export would make the review look missing. Keep the update in the June count and collect its review history through 23:50 UTC on July 1.

Open the ticket history. Find the reviewer's decision time, identity and the version or exact change they inspected. A ticket can close automatically hours after the decision. Check independence against the person responsible for the change, including the operator behind a deployment account.

## Account for every outcome

In this example the SIEM and deployment records account for 23 changes. The 20 tickets each cover a different change and document an independent review within the deadline. What should the auditor hear about the remaining three?

| Change | What the reviewer found | How to report it |
| --- | --- | --- |
| A | Independent review after 27 hours | Late review |
| B | Approval by the same person who edited the role | Independence requirement missed |
| C | A ticket mentions the role but lists no revision or event ID | Evidence insufficient to match the change |

Report 20 of 23 with verified timely independent review, two confirmed exceptions and one unresolved item. Give each exception an owner. If new evidence resolves C, preserve the earlier result and record what changed.

## Hand over enough to repeat the check

Save the control wording, fixed UTC bounds, exact query, collecting account and permissions, event IDs, ticket references and decision worksheet. Include the relevant before and after values in a restricted copy. Share only the fields needed to review the conclusion and [record how the export was produced](log-integrity.md).

If you also use a [Trailgrep compliance pack](../compliance/index.md), inspect each item's status. An empty search, an item the account could not collect and a truncated table require different follow-up. The report can show the recorded change. The independent review still needs its own evidence.
