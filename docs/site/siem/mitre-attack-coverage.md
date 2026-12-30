---
title: "How to measure MITRE ATT&CK coverage beyond rule counts"
description: "Test one ATT&CK sub-technique across AWS, Microsoft Entra and Google Cloud to see which credential changes would reach an analyst."
order: 660
---

# How to measure MITRE ATT&CK coverage beyond rule counts

A coverage report shows green for “Additional Cloud Credentials.” Ask the on-call analyst if they'd hear about a new certificate added to a Microsoft Entra application. The answer could be no, even if the report is correct. The rule behind that green square might only look for access keys in AWS.

MITRE ATT&CK groups related behaviors under techniques and sub-techniques. A tag helps you find relevant rules. When you [import a Sigma rule](sigma-rules-siem.md), its technique tag can arrive before you've verified a single match. To measure detection coverage, decide which versions of the behavior matter to your organization and test each one through to the person expected to act.

## Give the coverage claim a denominator

Take `T1098.001`, Additional Cloud Credentials. A company runs production workloads in three clouds. Its identity team chooses four changes to existing accounts that merit review. Here's the result of a fictional exercise.

| Change under test | What the exercise found | Next step |
|---|---|---|
| An administrator creates an AWS access key for a service user | The alert reaches the cloud team with both identities. | Keep the event and alert IDs for the next test. |
| An Entra application gains a certificate | The audit event arrives, but the rule watches service principal changes only. | Add a test for the application object. |
| An Entra service principal gains a secret | The rule matches in staging. | Review the matches and confirm where the alert should go. |
| A Google Cloud service account gains a key | The project is missing from the log export. | Repair collection before changing the rule. |

The team can demonstrate one of four paths end to end. It has searchable evidence for three. Saying “25% of ATT&CK covered” would lose the entire scope of the exercise. All four rows describe one sub-technique.

Keep a dated list of in-scope services, account types and environments. If the organization adopts another cloud, add its relevant scenarios before the next comparison. Mark untested rows explicitly so they don't disappear from the count.

## Trace the first missing step

Use a sanitized audit record from an approved change or a controlled exercise. Record the provider's event ID, affected identity and time. Find the same record with the permissions the analyst uses. If you inject a sample directly into the SIEM, mark collection as untested.

Check which field represents the account receiving the credential. In [AWS](aws-siem-cloudtrail.md) a caller can create a key for another user. In [Microsoft Entra](entra-agent-credentials.md) the application and its service principal have different object IDs. In [Google Cloud](google-secops-audit.md) the caller's signing key can appear in the record for a newly issued key. A detection can fire and still send the responder to the wrong account.

Repeat with a failed request. Decide in advance whether a denial deserves a separate alert. It should never appear in a count of credentials successfully added.

## Read the heat map alongside the test results

Trailgrep's [ATT&CK coverage report](../detections/attack-coverage.md) counts a technique as covered when an active rule names it. Its list comes from rule tags. A technique that nobody has tagged can be absent altogether. Compare that inventory with the scenarios you chose before opening the report.

For each verified row, save the rule version, last test date, delivery route and the decision the analyst made. Retest after a parser change or a routing change. If only one improvement fits this week, the missing project export might restore evidence for several other detections too.
