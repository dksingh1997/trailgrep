---
title: "Retroactive threat hunting with a newly reported IP address"
description: "Search past GitHub activity for a new indicator, follow the credential to other addresses and report which parts of the suspected exposure you could verify."
order: 710
---

# Retroactive threat hunting with a newly reported IP address

On Friday a partner reports that an address was involved in unauthorized repository access earlier in the week. The address is quiet now. The question for your engineers is which repositories someone may have copied before the report arrived.

Retroactive threat hunting applies a new lead to events you already collected. Start with the partner's IP address to identify a credential. Then follow that credential across every address. Keeping the IP filter in both searches would hide activity from a second location.

## Establish how far back you can see

Write down the partner's observation window, when you received the report and when you ran the search. Ask whether the address was shared or reassigned. For an [indicator from a feed](threat-intelligence-integration.md), keep the report version and the date it became available. Include time before the reported activity to find earlier use of the same credential.

Check the [GitHub audit connection](../ingestion/sources/github-audit.md) for each organization. An export of administrative actions can contain plenty of events and no Git operations. Find a known clone from each day under review, or reconcile the delivered Git files with the provider's export. Mark the days you can't verify.

Suppose the report covers Monday through Thursday. You have web audit events for the whole week, but Git streaming started on Wednesday. Search the provider's retained Git events for the missing days while they're still available. Keep Monday and Tuesday open as gaps until you recover them.

## Start with the address, then remove it

Try this with the last 14 days of [Trailgrep's demo](../getting-started/demo-data.md). Use the fictional address `203.0.113.141` as the partner's indicator.

```query
_type=github:audit action=git.clone actor_ip=203.0.113.141
| stats count() as clones, dc(repository) as repos, earliest() as first, latest() as last by actor, token_id
```

The demo shows 28 repositories cloned under `dkim-example` with token ID `900006`. Remove the address and the clone filter. Look at the same credential shortly before, during and after that burst.

```query
_type=github:audit actor=dkim-example token_id=900006
| sort _time
| table _time, action, actor_ip, repository, user_agent
```

A fetch from `198.51.100.105` falls between the first and last clones from the reported address. Ask the repository owner which jobs were scheduled during that interval, then compare the runner address and checkout list with the fetch. A matching build record could explain the second address. Without one, investigate whether another workstation held a copy of the token. Keep the credential value out of the case.

If some Git records lack a token ID, search the actor's activity separately. List those operations as unattributed to a specific token. Also check other ways the code could have been read, including [existing checkouts and API access](github-coding-agent-access.md).

## Would a new rule have spotted it?

Use a [historical rule check](../detections/retro-hunt.md) to estimate how often the proposed rule would have alerted. Leave `open_alerts` off during review. Before interpreting a zero, verify that the rule completed, its lookup tables were available and its result covers the full interval.

For a [correlation](siem-correlation-rules.md), include its member rules in the same multi-rule check. Trailgrep can use their replayed detections. For a member outside the check it uses detections recorded at the time, which may be empty if the rule didn't exist. Backtests also use current lookups and exceptions. Reconstructing why a live rule stayed quiet requires its historical inputs and run records.

## Report the limit of the finding

A useful interim answer might read, “We found 28 distinct repositories cloned from the reported address with one token. A second address used that token during the burst. We are verifying the job owner and recovering two days of missing Git records.”

Attach the repository list with restricted access. A clone record alone cannot tell you where the checkout went afterward.
