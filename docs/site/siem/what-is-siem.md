---
title: "What is SIEM? From a sign-in event to a security incident"
description: "Learn what a SIEM does by following ten MFA prompts through a sign-in, an alert and a suspected account takeover."
order: 10
---

# What is SIEM? From a sign-in event to a security incident

**SIEM stands for security information and event management.** A SIEM collects security logs from different systems, makes them searchable and checks them for patterns that may need attention. When a phone keeps asking someone to approve a sign-in, an analyst can use the SIEM to find out whether anyone got in and what they did next.

The hard part of that investigation is a word that appears in perfectly ordinary logs. *Success* can mean the service sent a notification. It can also mean someone signed in.

## What counts as an event, an alert or an incident?

Imagine Maya calls the help desk. She declined several sign-in requests during a meeting. She's back at her desk and her account still works. Should the help desk escalate the report now?

| Term | What it means | In Maya's case |
|---|---|---|
| Security event | A recorded observation | The identity service sent a push notification at 09:12. |
| Alert | A signal that meets a rule or other detection criterion | Ten pushes went to one user in a short period. |
| Security incident | A security issue that calls for a coordinated response | Maya confirms she didn't initiate the new session. That session had access to production. |

A single incident can generate dozens of alerts. Conversely, a person can report an incident before any rule fires. The help desk call belongs in the timeline either way.

## How a SIEM connects two systems

An identity service knows when someone signs in. A cloud provider knows which account requested a file. The SIEM keeps both sets of records so the analyst can follow a user, role or session across that boundary.

First, the team needs to [collect the right events](siem-logging.md). A sign-in log alone will never tell you which files a role read. Then a [detection rule](siem-detection-engineering.md) can bring a suspicious sequence to an analyst. The analyst opens the underlying records, checks their order and decides whether to involve the account owner or incident team.

## Read the two kinds of success yourself

In Trailgrep's fictional [demo workspace](../getting-started/demo-data.md), select the last 14 days and run this search. It narrows Maya's activity to the address involved in the exercise.

```query
_type=okta:system actor.alternateId=maya.patel@example.com client.ipAddress=203.0.113.66
| stats count() as events by eventType, outcome.result
```

You'll find ten successful `system.push.send_factor_verify_push` events. Those are ten sends. Find the rows for `user.authentication.auth_via_mfa`. Four failed and one succeeded. A separate `user.session.start` record shows that a session began.

Replace the line starting with `| stats` with `| sort _time | table _time, eventType, outcome.result`. The last push, successful verification and new session now appear in sequence. The four denials and four failed verifications refer to the same four attempts. Adding them together would double the number you report.

## When does incident management begin?

If Maya says she didn't sign in, follow your team's containment procedure while someone checks the cloud activity. A shared network address can connect unrelated people, so match the identity and session details before assigning actions to her account.

Follow the [CloudTrail investigation](aws-siem-cloudtrail.md) to check what happened to the backups. The [incident response walkthrough](security-incident-response.md) shows how to hand the case to the next analyst without losing the remaining questions.
