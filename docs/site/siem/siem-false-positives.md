---
title: "How to reduce SIEM false positives without hiding real activity"
description: "Sort mistaken alerts from legitimate activity and duplicates, then test a narrow exception against a mixed batch of file exports."
order: 670
---

# How to reduce SIEM false positives without hiding real activity

A data export rule opened 40 alerts last week. Only two needed an incident responder. Calling the other 38 false positives would lead the rule author toward a risky fix.

The rule description promises to flag an account that **completed exports of at least five distinct customer datasets in ten minutes**. The query counts every record named `export`. A single job can produce five status updates and trigger the rule before a single file leaves.

## Read the rule as a claim you can check

| What the job history shows | Alerts | Disposition |
|---|---:|---|
| Five or more status updates for one dataset | 12 | False positive. The claimed behavior never happened. |
| Scheduled exports of five or more datasets with approval | 18 | Benign. The behavior happened as planned. |
| Another alert for work already under investigation | 8 | Duplicate. Link it to the original review. |
| Unapproved exports confirmed by the data owner | 2 | True positive. Investigate the recipients. |

These categories assume the team reviewed all 40 alerts and assigned one outcome to each. Trailgrep's [noise report](../detections/tuning-and-exceptions.md) would show a false positive rate of 12 divided by 40, or 30%. That figure describes judged alerts. It can't tell you how many unapproved exports the rule missed.

Start with the twelve incorrect matches. Save one as a [regression test](detection-as-code.md). Filter for completed jobs, then count distinct dataset IDs for each account and tenant. If a job can contain multiple datasets, make sure the export log records every member. One row per job with only a total file count won't answer the question.

## Decide whether the scheduled job deserves an exception

The nightly job runs under `reporter` in tenant `north`. A broad exception for that account would also excuse a manual export under the same identity. Ask the scheduler for a run ID and compare it with an approved manifest of datasets and destinations. Check that the export service records the run ID from a trusted source.

What if the job ID is missing? Keep the match visible and send it to the scheduler owner for reconciliation. Where you can identify the approved rows, test an exception with an owner, an expiry date and a link to the approval. Include the destination in the check. A scheduled run that sends the right files to a new recipient deserves a second look.

## Try the mixed batch before you ship

Feed the rule ten completed exports in one window. Use the same tenant and account throughout, with five distinct datasets in the approved run and five different datasets in an unrelated manual run.

The expected outcome depends on where the exception applies. Removing only the five approved events before counting leaves five manual exports and one alert for this evaluation. Dropping the account's entire result row loses the alert. Trailgrep can apply an exception both before counting and to result rows that contain all the fields it names. Inspect what survives at each stage.

Now reduce the manual run to four datasets. With this policy it should stay quiet. If even one manual export of the payroll dataset needs attention, give it a separate rule. Lowering the bulk threshold for everyone answers a different question.

## Check what disappeared

Replay the same interval before and after the change. Match the two known incidents by job ID and review a sample of the alerts that vanished. Include the first scheduled run after the exception expires. Handle the eight repeats through [alert grouping](soc-alert-fatigue.md) so a change to notification frequency doesn't alter which exports qualify.
