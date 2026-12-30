---
title: "Three SIEM use cases you can test with sample logs"
description: "Try detections for external email forwarding, new cloud credentials and bulk repository access. See what to check before sending each alert."
order: 560
---

# Three SIEM use cases you can test with sample logs

A good first SIEM use case has a recognizable event, someone who can judge it and an action that person is authorized to take. External mailbox forwarding, new cloud credentials and unusual repository access each fit that description in the right organization.

Try the searches below on the last 14 days of [Trailgrep's fictional demo](../getting-started/demo-data.md). They show what to investigate. Turning one into a production rule takes an additional check against ordinary activity at your company.

## A mailbox starts forwarding outside the company

```query
_type=google:workspace events.name=email_forwarding_out_of_domain
| table _time, actor.email, ipAddress, id.applicationName
```

You'll find a change for `olivia.brown@example.com` from `203.0.113.201`. Open the original event and inspect the forwarding destination. Check whether the account owner requested the change and whether the destination belongs to an approved service.

Give this alert to someone who can inspect mail settings and message delivery. A forwarding change proves a setting changed. Establish which messages actually left before reporting a [mailbox compromise](business-email-compromise.md).

## An administrator creates a key for a different account

```query
_type=aws:cloudtrail eventName=CreateAccessKey not errorCode:*
| table _time, userIdentity.arn, requestParameters.userName
```

In the demo, the caller's role session ends in Maya's email address. The recipient is `svc-backup`. The two names answer different questions. Check who was allowed to issue a key, then match the returned key ID to [later cloud activity](aws-siem-cloudtrail.md).

Test an approved rotation as well. If the rule would page for every planned change, use the rotation identity, target account and approved window together to narrow it. Exempting every action by an administrator would also hide the example.

## One GitHub account clones 28 repositories

```query
_type=github:audit action=git.clone
| stats dc(repository) as repos, count() as clones by actor
| sort -repos
| head 5
```

The demo's `dkim-example` account stands out with 28 distinct repositories. Would you page? A new developer setting up a workstation and an automated mirror can both produce a burst. Look at the time span, token and repository set. Check whether an approved job was due and whether Git events were collected throughout the comparison period.

A two-week total is useful for finding examples. An alert needs a window short enough to catch the burst and a threshold tested against the busiest legitimate job.

## Which one should go live first?

Have the responder open one example and one benign lookalike without coaching. Pick the use case where the logs are complete and the responder can explain the difference and act on it. Save the other two as searches until the missing information is available. Then [test the rule in staging](../detections/staging-and-promotion.md) before connecting it to a pager.
