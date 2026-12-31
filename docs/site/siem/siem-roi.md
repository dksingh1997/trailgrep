---
title: "How to calculate SIEM ROI without counting savings twice"
description: "Build a first-year SIEM business case that separates reduced spending, analyst capacity and uncertain incident losses, with a worked example."
order: 600
---

# How to calculate SIEM ROI without counting savings twice

A SIEM can give analysts hours back without reducing the payroll bill. That distinction matters when a budget owner asks whether a deployment paid for itself.

Use a fixed period and compare the proposed system with what the organization would otherwise pay. For a simple first-year calculation, subtract the new costs from the benefits you can substantiate. Divide the difference by those new costs and multiply by 100.

## Build two views of the same project

In this worked example a team replaces its log service just as the old contract expires. The timing lets the team claim a full year of avoided charges.

| First-year item | Amount | How to verify it |
|---|---:|---|
| New software, infrastructure and support | $30,000 | Quote plus a measured traffic profile |
| Migration, overlap and team training | $12,000 | Project budget and invoices |
| Retired log service | $32,000 saved | Cancellation date and old invoice |
| External incident support no longer needed | $6,000 saved | Removed hours from the new support agreement |

The project costs $42,000 and avoids $38,000 in spending. The cash return is negative $4,000, or **−9.5%** in year one.

The operations team also expects to free 20 staff hours per month. At a loaded internal rate of $55 per hour, those 240 hours represent $13,200 of capacity. Including that value produces a **21.9%** return. Both figures can go in the decision memo if you say what they measure and what the team will do with the time.

Trace each saving back to a budget line. If the 20 hours came from the contractor whose invoice you already reduced, counting them again inflates the return. Contract dates matter just as much. Six months left to pay on the old service would cut the first-year saving on that line to $16,000 and widen the cash gap to $20,000, assuming the other costs stay fixed.

## Check the twenty hours

Take a sample of closed investigations from the queue you plan to change. Give analysts comparable cases with the same evidence available at decision time. Include time spent verifying results, reopening mistakes and maintaining the new rules.

For example, 300 cases a month at six minutes saved per case free 30 hours. Ten hours of extra tuning, feed checks and corrections leave 20. If the exercise missed critical incidents, correct the workflow before counting the improvement.

[Trailgrep's alert response metrics](../detections/alert-response-times.md) can show elapsed time to acknowledgment. An alert waiting overnight contributes hours to that measure even if nobody was working on it. Measure hands-on effort separately.

## Leave room for risk without inventing a breach

Keep a separate scenario for avoiding an incident. With a $4,000 first-year cash gap, ask what evidence would support at least that much reduction in expected losses. Test a specific control, such as whether the team can stop a [fraudulent payment change](business-email-compromise.md) before the bank cutoff.

If you can't support a loss estimate, report the drill result and the remaining uncertainty. The person funding the system can weigh that improvement alongside the cash figure and the available staff time.
