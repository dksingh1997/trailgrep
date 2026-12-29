# How to trace a privileged action back to its approval

An administrator had permission to use a privileged account from 10:00 until 10:30. A production setting changed at 10:17. The overlap is worth investigating. It still leaves a critical question open. Which session made the change?

Privileged access management controls access to elevated capabilities. A SIEM helps an investigator compare the resulting audit records with activity on the destination. Keep the permission decision and the evidence of use separate.

## Build a timeline without copying secrets

Start with three records from a test environment or a redacted export.

| Record | Keep for the investigation | Keep out of a general-purpose search index |
| --- | --- | --- |
| Approval | Request ID, requester, target and expiry | Free-text fields that contain credentials |
| Session | Session ID, account, start and end | Passwords, tokens and authentication material |
| Target action | Actor, resource, change ID, outcome and time | Sensitive configuration values |

For a CyberArk deployment, confirm which identifiers your actual audit export supplies. A shared account name alone cannot distinguish two people using different sessions. If there is no common identifier between the session and the target, preserve that uncertainty in the report.

## Try to disprove the link

Add a second authorized session for the same account and time window. Then add a known automated change. An attribution method that identifies the original administrator in all three cases is too broad. Check clock offsets and decide which additional audit source can separate the sessions.

## Review the evidence in Trailgrep

Use a [custom source](../../site/ingestion/custom-sources.md) for an approved, sanitized export if its format needs mapping. Check both sources individually and review [how joins work](../../site/query/joins.md) before linking records. Verify the sample contains no secret values. Keep password rotation, approval and session enforcement in the privileged access system.
