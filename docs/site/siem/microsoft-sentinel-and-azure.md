---
title: "Why Entra sign-ins go missing in Microsoft Sentinel"
description: "Find an Entra sign-in using Microsoft Sentinel, check the event category and compare the result with an Azure storage export."
order: 120
---

# Why Entra sign-ins go missing in Microsoft Sentinel

Start with the sign-in's category in Microsoft Entra ID. For an interactive user sign-in, check that the Microsoft Sentinel workspace receives `SignInLogs`, then search its `SigninLogs` table without a failure filter. An Azure Activity Log connection can show subscription changes even when the workspace has no sign-in data.

## Find the attempt before counting failures

In Entra, open a known sign-in and copy its UTC time, request ID, correlation ID, application and user ID. Confirm that you're searching the workspace for the right tenant. Set a time range around the attempt and run this KQL query in Sentinel, replacing the sample correlation ID.

```kusto
SigninLogs
| where CorrelationId == "6e3a7b2d-9f4c-4d8e-8b21-3c4d5e6f7a81"
| project TimeGenerated, CreatedDateTime, Id, UserId, AppDisplayName, IPAddress, ResultType, ResultDescription
| order by TimeGenerated asc
```

If several rows share the correlation ID, compare `Id` with the sign-in request ID, then check `CreatedDateTime`, the application and the user. If the correlation search misses the event, try filtering on `Id` alone. Entra derives the correlation ID from client parameters and can't guarantee its accuracy.

Once you've found the attempt, add your alert's filters one at a time. The first filter that drops the row tells you which field to inspect.

If the row is still missing, widen the interval and look for another known interactive sign-in from the same tenant. If both are absent, check workspace access, connector configuration and delivery. If the second sign-in appears, return to Entra and confirm the category of the missing one. Non-interactive user sign-ins, service principals and managed identities have separate categories.

## Two failures from one IP address

In Trailgrep's sample Azure export, `203.0.113.80` appears on two failures less than two minutes apart. A search for failed passwords by IP could easily group them together.

| Time in UTC | Category | Identity and result |
| --- | --- | --- |
| 12:21:40 | `SignInLogs` | `alice@example.com` tried Exchange Online. Code `50126` indicates an invalid username or password. |
| 12:23:05 | `ServicePrincipalSignInLogs` | `ci-deployer` tried Azure Key Vault. Code `7000215` indicates an invalid client secret. |

The first row belongs in a user sign-in investigation. Include it in a [password spray search](password-spraying-detection.md) if other names appear from that address. For the second, check the deployment's credential configuration. A search limited to interactive users should return only the first attempt.

## Compare the storage export with Sentinel

If you also archive sign-ins to Azure Blob Storage, connect the relevant [Entra sign-in containers](../ingestion/sources/azure-signin.md) to Trailgrep. Use the same UTC interval and inspect the individual rows.

```query
_type=azure:signin ecs.event.outcome=failure
| table _time, category, correlationId, ecs.user.name, ecs.source.ip, ecs.error.code
```

Trailgrep reads a standard hourly `PT1H.json` blob once the hour has ended and ten more minutes have passed. For example, a record written to the 12:00 UTC blob at 12:21 becomes eligible for collection at 13:10. That wait applies to this storage reader. Check Sentinel's delivery separately.

To see which identities account for the failures, group the same events by the normalized user name. Keep the detail query handy so you can trace a spike back to the category and error code.

```query
_type=azure:signin ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

Trailgrep treats a nonzero `resultType` as a failure. Some codes indicate an interruption such as a prompt for more information. Check the code and description before calling every row a rejected password. These queries expect the storage export. A [Microsoft Graph connection](../ingestion/sources/entra-signin.md) uses `entra:signin`, and [Azure resource activity](../ingestion/sources/azure-activity.md) uses `azure:activity`.
