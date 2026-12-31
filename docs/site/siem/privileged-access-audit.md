---
title: "Privileged access audits for production changes"
description: "Connect a production change to an approval and a privileged session, then find actions that lack a matching session record."
order: 100
---

# Privileged access audits for production changes

Start with the change on the target system and work backward. Find the session that made it, then use the session's request ID to retrieve the approval. Check who was allowed to do what, on which resource and for how long. A matching account name and an open approval window leave room for another operator or an automated job to have made the change.

## Two administrators, one shared account

A database timeout changed at 10:17 UTC. Two administrators were signed in to the same host through the same maintenance account. Both approvals were still valid.

| Evidence | First administrator | Second administrator |
| --- | --- | --- |
| Approved work | Inspect replication lag | Change the replication timeout |
| Approval window | 10:00 to 10:30 | 10:10 to 10:40 |
| Privileged session | A | B |
| Database connection recorded by the gateway | 71 | 83 |

The database audit log records a successful timeout change on connection **71**. Follow that connection through the gateway and you arrive at session A, approved for inspection only. The administrator who had permission to make the change used connection 83.

Report the change under session A and flag the mismatch in scope. A reviewer who searched the tickets for “replication timeout” could easily attach the second administrator's approval and miss the exception.

That conclusion depends on the gateway mapping. Verify that the connection ID belongs to the same database instance and session lifetime. A server restart may allow an ID to be reused. If all you have is the shared account and the timestamp, keep both sessions open as candidates and check for scheduled jobs using the account.

## What to export from a privileged access manager

For CyberArk or another privileged access management system, inspect an approved export before choosing the fields to join. The gateway and the target may assign different session IDs. Look for a record that pairs them.

- **Approval.** Keep the request ID, requester, approver, permitted action, target, decision and validity period. Check for an early revocation.
- **Session.** Keep the request ID, operator, privileged account, gateway session ID, destination and opening and closing times.
- **Target.** Keep the change ID, connection or session reference, resource, operation, result and timestamp. Verify that the operation completed.

Use the clock offset recorded for each system when comparing events near an expiry boundary. Keep credentials, bearer tokens, sensitive configuration values and session recordings out of the general search index. [Test redaction on the original export](sensitive-log-redaction.md) as well as on the parsed fields.

## Find changes with no matching session

This Trailgrep example assumes you've mapped sanitized [custom JSON exports](../ingestion/custom-sources.md) to a shared `session_id` using a verified gateway mapping. The field names and `record_kind` values below are illustrative. Choose a time range that includes the start of any session still active when the change occurred.

```query
_type=custom:json record_kind=target_change
| join type=anti {{
    _type=custom:json record_kind=pam_session session_id:*
    | stats count() by session_id
  }} on session_id
| table _time, change_id, target, session_id
```

Test the search with two changes and one session record. Give the changes session IDs A and B and include only the session for A. The result should contain B alone. Remove the ID on B and verify the change still appears, this time with a blank session column.

For each unmatched change, look for a missing identifier, an earlier session start, a delayed export or a separate automation path. If the result is empty, run the first line alone. An empty set of target changes would also produce an empty result.

Once every change has a session, compare the action with the approval. For a [supervised Teleport session](teleport-ai-sessions.md), verify who actually joined and when.

Trailgrep's [join](../query/joins.md) takes the first matching row on the right. Before adding an operator's name to a report, check that each session ID resolves to one operator and request in the selected scope. Keep the unmatched changes in the [audit evidence](siem-audit-evidence.md) with the reason each one was cleared or escalated.
