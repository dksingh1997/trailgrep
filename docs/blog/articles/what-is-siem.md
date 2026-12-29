# What is SIEM? Follow one sign-in from event to investigation

At 09:12 a colleague gets a push notification asking them to approve a sign-in. They dismiss it. Eleven more requests arrive before breakfast. Which team should know, and what evidence would help them decide whether to intervene?

**SIEM stands for security information and event management.** It brings records from different systems together so people can search them, detect patterns and investigate what happened. If you searched for “security incident and event management,” the word *incident* describes one possible outcome of that work.

## Three things happened at different levels

An **event** is one observation. The identity provider sent a prompt, a device declined it or an application accepted a session. A useful record includes a timestamp, a stable identity and an outcome.

An **alert** gives a person a reason to look. A rule might flag repeated prompts for the same person within ten minutes. A single sign-in can emit multiple records, so count distinct requests before calling them separate attempts.

An **incident** is a decision that something needs a coordinated response. An analyst might verify that a successful session followed the prompts, confirm the person was asleep and ask the identity team to contain that session. A retrying phone client could produce a very different outcome.

## What the first chart cannot tell you

Suppose the totals show twelve prompts, four failures and one success. The success could have occurred an hour earlier on a familiar laptop. Open the records in time order. Compare session identifiers, devices and where each request originated. Check whether the next application actually accepted the session. If those logs are missing, say so in the case.

## Investigate the example in Trailgrep

Load the fictional [demo workspace](../../site/getting-started/demo-data.md), select the last 14 days and run this query in Search.

```query
_type=okta:system actor.alternateId=maya.patel@example.com | stats count() by eventType, outcome.result
```

Find the push request row. Remove the pipeline after the vertical bar to see the underlying records. Use [Trailgrep cases](../../site/triage/cases.md) to save one supporting event and write down what you still need to confirm.
