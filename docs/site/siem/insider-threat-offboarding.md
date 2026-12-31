---
title: "Insider threat checks during employee offboarding"
description: "Verify when access ended, distinguish a handover from an unauthorized transfer and investigate activity that appears after a departure."
order: 800
---

# Insider threat checks during employee offboarding

The identity team disables an account at 17:00. At 17:11 a security alert reports a download by the departing employee. Before attributing it to the employee, check when the service recorded the download, when the alert arrived and which client made the request.

Track two findings separately. Did the files reach an approved destination? Could anyone still use the account after the cutoff? An approved handover can expose a session revocation problem.

## Agree on the cutoff and the scope

Get the effective cutoff, time zone and account identifiers from the authorized offboarding process. Record the approved handover destination and the owner taking responsibility for each shared resource. If the request says only “last day Friday,” confirm the hour with the person who authorized the access change before classifying any activity as late.

Use the review window and systems approved for the case. Start with work account IDs, file identifiers and transfer metadata. Keep personnel details out of general alerts and limit access to the case. If the investigation requires document contents or wider monitoring, involve the designated privacy or HR reviewer.

## Resolve the 17:11 alert

For a SharePoint example, select a short interval on both sides of the cutoff. Replace the sign-in name with the one used during the review. Trailgrep uses `CreationTime` for [Microsoft 365 audit events](../ingestion/sources/m365-audit.md).

```query
_type=m365:audit Workload=SharePoint UserId=bob@example.com Operation=(FileDownloaded FileSyncDownloadedFull)
| sort _time
| table _time, Operation, SiteUrl, SourceFileName, ClientIP, UserAgent, Id
```

A `FileDownloaded` record at 16:52 places the activity eight minutes before the cutoff. The alert arrived eleven minutes after it. Check that the file was part of the approved handover.

To establish where the copy went, look for a matching upload in the receiving workspace. Compare file versions or a content hash when available. A matching filename alone is weak evidence.

A second event at 17:04 showing `FileSyncDownloadedFull` calls for a different check. Check the sync client's device identity, last successful token renewal and local sync history. A background client can request files without anyone at the keyboard. Find out how the client still had access four minutes after the cutoff, regardless of the person's intent.

## Check what survived the account change

Ask each service owner for the effective time of their action and evidence that it worked.

- **Identity provider.** Check the disable and session revocation results, including failures in downstream provisioning.
- **Applications.** Review sessions managed by the application itself, local accounts and personal access tokens. An application can maintain its own session after the identity provider blocks new sign-ins.
- **Shared resources.** Transfer ownership of jobs and documents. Review [external links and inherited permissions](google-drive-ai-sharing.md), and replace shared credentials the departing user could still use.

Recheck for successful access once the feeds have caught up. If a restricted file reached an unapproved destination, follow the [data transfer investigation](data-exfiltration-detection.md). If the only evidence is a delayed alert for an approved handover, record the original event time and close that finding. Keep any unresolved access gap assigned to the service owner.
