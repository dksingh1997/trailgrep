---
title: "What is UEBA in a SIEM? A worked example of user behavior"
description: "Compare one user's activity with their own history and a peer group. Learn when a first-seen alert, a risk score and a behavioral anomaly disagree."
order: 620
---

# What is UEBA in a SIEM? A worked example of user behavior

User and entity behavior analytics (UEBA) looks for activity that differs from the usual behavior of a person, device or other identity. In a SIEM, it can help an analyst decide which events deserve a closer look when every individual action was permitted.

Take 400 downloads in one hour. A backup service might do that every afternoon. For a payroll analyst the same count might justify a call to the team lead. How do you pick a fair comparison?

## Three ways to interpret 400 downloads

Imagine a team looking at the same hour from three angles.

| Comparison | What the analyst finds | What to check next |
|---|---|---|
| The person's previous activity | They usually download fewer than 20 files an hour. | Did their duties change recently? |
| People doing the same job | Six colleagues also downloaded hundreds of files today. | Was there a scheduled payroll migration? |
| The objects they accessed | The colleagues downloaded payslips. This user downloaded bank change forms. | Did the approved migration include these forms? |

Colleagues also moved hundreds of files, so the volume looks less unusual. The bank change forms still need explaining. Narrow the peer group to people doing the same job with similar access. A department-wide average could mix payroll analysts, contractors and the automated export account.

## Start with a smaller question you can reproduce

In the last 14 days of [Trailgrep's demo](../getting-started/demo-data.md), look at successful sessions on one finance account.

```query
_type=okta:system eventType=user.session.start outcome.result=SUCCESS actor.alternateId=olivia.brown@example.com
| stats count() as sessions by client.geographicalContext.country
```

The demo includes a sign-in from Brazil alongside routine US activity. A count by country doesn't show the order of those sessions or whether an approved network explains the change. Open the events in time order and follow the [travel alert investigation](impossible-travel-alerts.md).

Now imagine that the identity feed was disconnected for the previous week. A location that looks new may simply be missing from the history. Check the learning period, collection gaps and changes of account ownership before relying on novelty.

## Is a risk score the same as UEBA?

A [first-seen rule](../detections/first-seen-rules.md) can answer whether a value appeared during the history it remembers. Trailgrep's [entity risk score](../triage/entities.md) summarizes recent alerts with explicit weights. An analyst acknowledging an alert can change that score without the person doing anything new.

If you need models that learn peer groups, compare those features in a product such as Microsoft Sentinel UEBA. Ask to see the peers assigned to a newly transferred employee and how much history contributed to the result. Test the payroll example twice, first with the expected files and then with the unexpected ones. Which part of the explanation changed?
