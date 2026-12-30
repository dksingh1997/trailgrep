---
title: "SIEM detection engineering for failed AWS parameter reads"
description: "Build a CloudTrail alert for denied AWS parameter reads, test the threshold against retries and give responders a search to check what happened next."
order: 50
---

# SIEM detection engineering for failed AWS parameter reads

A SIEM search is ready to become an alert when you can describe the behavior worth investigating, show a nearby case that should stay quiet and name the action a responder will take. For AWS Parameter Store, a useful distinction is how many different parameters a caller tried to read.

A service that retries the same denied read fourteen times may need a deployment fix. A caller denied access to the database URL, signing key and payroll token within ten minutes gives the on-call engineer a different question. Was this caller supposed to be looking across those applications?

## Look at the field you intend to count

Start with denied `GetParameter` requests. In [Trailgrep's demo](../getting-started/demo-data.md), select the last 14 days to see routine failures.

```query
_type=aws:cloudtrail eventSource=ssm.amazonaws.com eventName=GetParameter errorCode=AccessDenied
| sort _time
| table _time, recipientAccountId, awsRegion, userIdentity.arn, requestParameters.name
```

The failures in the demo are spread over days. Running a threshold over that whole table would lump unrelated attempts together. Inspect the rows for missing parameter names and caller identities, too. A parser that drops either field can make a working rule go quiet.

## Count distinct names within one caller's window

This example uses three names in ten minutes as a starting point. It groups by destination account and region because the same path can refer to different parameters in different accounts or regions. Within each group it keeps callers separate by ARN.

```yaml
id: example.aws.denied-parameter-reads
name: Caller denied access to several SSM parameters
status: staging
severity: medium
window: 10m
every: 1m
dedup: 30m
group_by: [recipientAccountId, awsRegion, userIdentity.arn]
query: |
  _type=aws:cloudtrail eventSource=ssm.amazonaws.com eventName=GetParameter errorCode=AccessDenied
  recipientAccountId:* awsRegion:* userIdentity.arn:* requestParameters.name:*
  | stats dc(requestParameters.name) as names, count() as attempts by recipientAccountId, awsRegion, userIdentity.arn
  | where names >= 3
alert:
  title: "{{ userIdentity.arn }} denied access to {{ names }} parameter names in {{ awsRegion }}"
```

The count of attempts gives the responder context. Only the distinct name count decides whether the rule matches. The same group can match again during the next 30 minutes, but [deduplication](../detections/deduplication.md) suppresses another alert for that group.

This rule covers the exact operation and error code shown. Check your own logs for other failure codes and batch reads. Also inspect how clients pass a parameter name. If one records a full ARN and another uses a path for the same parameter, this rule counts two strings. Test both forms before treating the number as a count of resources.

A caller that rotates role session names can also spread requests across several ARNs. Grouping by the issuing role instead may combine multiple people, so test that change with two users of the same role.

## Try to break the rule

Copy a denied event, sanitize the identifiers and vary only the fields under test. Give each copy a different event ID and a timestamp inside the window. For an evaluation at 10:10 UTC, the window starts at 10:00 and excludes 10:10.

| Input for one evaluation | Expected result |
| --- | --- |
| Fourteen attempts against `/billing/db` | No match |
| One caller tries `/billing/db`, `/orders/db` and `/payroll/db` | One matching group with three names |
| The third request comes from a different caller | No match for either caller |
| The third request occurs at exactly 10:10 | No match yet. Check the next evaluation while the earlier requests are still in range |
| The third event lacks the parameter name | No match. Flag the missing field in a separate [logging check](siem-logging.md) |

Add one delivery test outside the table. Hold the third event until just after the first evaluation, then release it with its original timestamp. Check [how the rule handles late events](../detections/streaming-and-scheduled.md) and whether the next evaluation records the group once.

[Inline tests](../detections/testing-rules.md) check one evaluation at a time. Backtest over a release cycle to see how often groups repeat. Check for partial results, then [run in staging](../detections/staging-and-promotion.md) through a real deployment. Staging records detections without opening alerts for this rule. Inspect any active correlation rules that use those detections, since they can still notify responders.

## Give the responder a second search

When a group fires, go back to the original search, remove the error filter and narrow it to that caller, account and region. Inspect the results for later reads of the same names and verify the outcome. Check the deployment history with the service owner. An unexpected successful read warrants a review of what the caller could access, even if the burst of denials has stopped.
