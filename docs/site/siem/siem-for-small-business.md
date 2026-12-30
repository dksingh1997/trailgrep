---
title: "Does a small business need a SIEM?"
description: "Use a half-hour exercise with email and payroll records to decide whether your small business needs a SIEM, better logging or an on-call service."
order: 570
---

# Does a small business need a SIEM?

A small business needs a SIEM when important security questions cross several systems and the team can't answer them reliably with the tools it has. The number of employees is a poor way to make that decision. A ten-person payroll bureau and a ten-person design studio have different evidence to protect.

Set aside half an hour with whoever looks after IT and the person who can approve payroll changes. Have a deputy join for the last ten minutes. You can run this exercise with tools you already pay for.

## A request arrives just before payroll closes

Imagine that a member of staff reports an unexpected bank details change. An email in the payroll inbox appears to authorize it. Use a past training exercise or test accounts. Leave real payment details out of the drill.

**For the first ten minutes, work in the payroll system.** Can you find the change, the person or integration that submitted it, and a separate approval? Ask who can put a pending change on hold. If the application keeps no change history, ask the provider what audit export is available.

**Spend the next ten minutes on the email account.** Can you find the original message, recent sign-ins and any new forwarding rules? If an external IT company runs email, try its normal support channel. Record when somebody with the right access responds.

**Give the final ten minutes to a colleague.** Hand over the event IDs and times. Ask them to explain what changed and what remains uncertain. Can they open a similar record from six weeks ago? A retention limit can stay hidden until someone reports a discrepancy on a later pay slip.

## Use the result to choose your next purchase

| What slowed you down | Where to spend first |
|---|---|
| Nobody can stop a payment change | Establish a trusted verification route and backup approver with the payroll owner. |
| The application never recorded who made the change | Get the necessary audit feature or export from the provider. |
| Email history disappears too soon | Arrange secure collection and test retrieval by date. |
| The evidence exists but takes hours to match | Pilot a SIEM with just these two feeds. |
| Nobody can investigate until Monday | Compare [managed response coverage](siem-vs-mdr.md) and verify that the service covers the relevant applications. |

If both people reconstructed the change in time to stop the payment, save the procedure where the deputy can find it. Repeat the drill when the payroll provider or IT contractor changes. The most useful first purchase may be a longer audit history on the payroll plan you already have.

## Keep a first pilot small

For a local trial, use [Trailgrep's sample data](../getting-started/demo-data.md) to practice a [mailbox investigation](email-investigation.md). For a pilot with your own data, check which fields leave the payroll system and restrict access to the people who need them. Names, timestamps and opaque change IDs may be enough.

Track the time someone spends each week checking collection, updating credentials and reviewing alerts. Put those hours beside the [software and storage costs](siem-pricing.md). If you [go ahead with a rollout](siem-implementation-plan.md), that's the maintenance commitment you'll be making after the trial.
