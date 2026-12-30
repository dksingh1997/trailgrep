---
title: "Password spraying detection in Microsoft Entra sign-in logs"
description: "Count distinct sign-in names behind failed credentials, separate shared office traffic from a spray and check which accounts need attention."
order: 770
---

# Password spraying detection in Microsoft Entra sign-in logs

One IP address generates 48 invalid sign-ins in 15 minutes. How many accounts were involved? If 47 failures belong to one account, check its devices and saved credentials. For a matching Windows lockout, [trace event 4625 back to the caller](windows-event-4625.md). When the same 48 failures span 41 different sign-in names, investigate a possible password spray.

Password spraying involves trying a small set of passwords across many accounts. Sign-in logs don't show the passwords. You can measure how the failures spread across names and look for independent evidence that a password worked.

## Rank sources by how many names they tried

Select one tenant and a 15-minute interval in Trailgrep. This search uses the [Entra sign-in feed](../ingestion/sources/entra-signin.md) from Microsoft Graph. Code `50126` means an invalid username or password. Counting every failed sign-in would mix those attempts with other problems, including failed MFA challenges.

```query
_type=entra:signin status.errorCode=50126
| stats dc(userPrincipalName) as names, dc(id) as attempts by ipAddress
| sort -names
```

The sample feed contains one such attempt from `203.0.113.77`. Use your own results for the comparison. Inspect records with missing names separately and check for aliases before equating names with directory accounts. The Graph connection here omits non-interactive sign-ins. Include those separately if you collect them in an [Azure export](microsoft-sentinel-and-azure.md).

Pick an address near the top of the list and substitute it below. Look for names that recur, then check whether the retries cluster around one application. An outdated saved password in a single client can dominate the total.

```query
_type=entra:signin status.errorCode=50126 ipAddress=203.0.113.77
| stats dc(id) as attempts, earliest() as first, latest() as last by userPrincipalName, appDisplayName
| sort -attempts
```

## Would an ordinary workday produce this result?

Suppose the 41 names all came through the office gateway just after a password change campaign. Compare the same weekday and hour over several weeks. Check whether these are familiar devices making ordinary retries and whether the help desk saw the same issue. A familiar address can also hide a compromised workstation.

In the 48-attempt example, 34 names failing once and seven failing twice account for every attempt. If one unfamiliar client reached all 41 in a few minutes, ask the application owner whether a scheduled job explains the pattern. Repeat the search over a longer interval and compare the targeted names across addresses. A rule grouped only by IP can miss a campaign spread over several networks.

## Prioritize the accounts where a password may have worked

Remove the failure filter and search the targeted identities across **all** addresses. Include the interval before the burst. Inspect authentication details for a successful password step followed by an MFA challenge, an issued session and activity in the application. A routine success from a user's usual phone is weak evidence that the source of the failures got in.

Prioritize any account that Microsoft Entra ID Protection also flags for password spray. That risk detection indicates successful password validation during a spray. Further controls may still have blocked access. Treat the password as exposed, follow your credential response procedure and check for [unrequested MFA prompts](mfa-fatigue-detection.md).

In the handoff, distinguish accounts with failed attempts, accounts with evidence of password exposure and accounts with unauthorized application activity. The identity team may need to act on the second group before you finish investigating the third.
