---
title: "How to test SIEM access control across roles and reports"
description: "Give a contractor access to one account, test field masks and exports, and catch a second role that silently widens access."
order: 990
---

# How to test SIEM access control across roles and reports

A contractor needs to count failed sign-ins for one customer. The saved dashboard already filters to that customer and hides email addresses. What happens when the contractor opens Search, removes the filter and exports the results?

Write down exactly what the contract allows. May the contractor open individual failures, or only see a count? May they download results? Test those decisions with the account they'll use on shift, including the roles picked up through groups and single sign-on.

## Build a test small enough to count by hand

Create an isolated index named `support-demo` with four synthetic sign-in failures. Give two events `customer_id=amber` and one `customer_id=birch`. Omit the customer ID on the fourth. Put a different invented address in `contact.email` on each event. Keep the timestamps within one fixed search interval.

The administrator should count four events. The contractor should see only the two Amber events, with both addresses hidden. The fourth event represents a common parser failure. If a producer renames `customer_id`, records with no recognized owner must stay out of the contractor's results.

This example [Trailgrep role](../admin/roles-and-permissions.md) grants search access for the exercise.

```json
{
  "name": "amber-support",
  "permissions": ["query:run", "indexes:read"],
  "indexes": ["support-demo"],
  "restriction_filter": "customer_id=amber",
  "masked_fields": ["contact.email"]
}
```

In Trailgrep, `query:run` also permits exports of readable results. If your policy allows only aggregate counts, this role is too broad. Give that audience an approved aggregate output without access to the event index.

## Run the same search as both users

```query
_index=support-demo | stats count() as failures
```

This index contains only the four test failures. Count all rows first. A group-by on customer ID could hide the unassigned record from the administrator's baseline.

| Contractor test | Expected result |
| --- | --- |
| Remove the customer filter from a saved search | Still two rows |
| Ask for `customer_id=birch` | Zero rows |
| Name a separate, unauthorized index | Access refused |
| Filter or group by `contact.email` | Query refused |
| Export the two allowed events | Neither address appears |

Inspect the records for copies in free text or another field. A path mask on `contact.email` cannot recognize the same address in `message`. If nobody needs those copies, [remove them before indexing](sensitive-log-redaction.md).

## Add the role people overlook

In the lab, grant the same test user a second role that can read `support-demo` without a filter or mask. Repeat the count and export. All four rows and their addresses can now appear.

Trailgrep combines [data scopes](../admin/data-scope.md) per index. A row is visible if any covering role admits it, and a field stays masked only if every covering role masks it. Adding a restrictive role to a broad reader leaves the broad access in place. Remove the extra grant and repeat the checks in the existing session.

## Check who runs the report

A scheduled Trailgrep report uses its owner's current access. A preview uses the person requesting it. If a manager owns the schedule, testing only the contractor's preview tells you little about the resulting file.

Use test recipients and inspect the scheduled output before enabling delivery. Verify who can download past runs and where exported copies live. Removing a role changes future requests. It cannot recall a file someone already downloaded. Keep the results with the [access review evidence](siem-audit-evidence.md).
