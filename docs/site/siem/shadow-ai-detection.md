---
title: "Shadow AI detection with DNS, proxy and sign-in logs"
description: "Investigate an unapproved meeting assistant with DNS, proxy and identity logs, and distinguish a website visit from access to a meeting."
order: 220
---

# Shadow AI detection with DNS, proxy and sign-in logs

Shadow AI is the use of AI tools or accounts outside an organization's approved arrangements. To find it, compare the services people reach with the applications and workspaces your organization allows. DNS can surface a candidate domain. A proxy can show whether a connection got through. A sign-in record may identify the account and workspace involved.

The distinction matters when a company approves one enterprise workspace and employees can also use personal accounts on the same domain. A domain allowlist treats both visits alike.

## Start with one service you can recognize

Build a short inventory with the application's web and API hostnames, approved tenant or workspace IDs, sign-in application IDs, permitted teams and any exceptions. Note which hosts also serve unrelated products. A match on a shared content delivery domain gives you little basis for opening a case.

Suppose a team flags an AI meeting assistant at `scribe.example`. Replace that fictional domain with a verified one from your inventory. In Trailgrep, this [Zeek DNS](../ingestion/sources/zeek-dns.md) query covers the domain itself and its subdomains.

```query
_type=zeek:dns (query=scribe.example or query=*.scribe.example)
| stats count() as lookups, earliest() as first_seen, latest() as last_seen by ecs.source.ip, query, rcode_name
| sort -lookups
```

Run the first line on its own before relying on the table. A DNS record without a response code or a normalized client address can match the domain and disappear when you group by those fields. Inspect those records separately.

A browser can resolve a name while previewing a link. Check the response code and inspect the answers before following up. If the address belongs to a shared resolver, find the client-facing DNS record. Use the device assignment at the time of the lookup. A cached answer or a resolver outside your monitoring coverage can leave no DNS event at all.

## Did the meeting assistant actually join?

A lookup just after the meeting invitation arrived looks promising, especially if the proxy allowed a connection to the assistant's website. But a visit to its privacy page could explain both records. Check the meeting's participant log for a bot joining and the calendar integration's audit history for [a grant to that service](oauth-consent-investigation.md).

Use the meeting ID to connect the invitation, participant list and any export. Recurring meetings can share a title and host, so check the occurrence time as well.

| What you can verify | What to do next |
| --- | --- |
| The proxy blocked the connection | Record the blocked attempt. Check for a later successful connection before escalating. |
| The service authenticated to the approved workspace | Check whether this team and meeting type are covered by the approval. |
| A bot joined through an unapproved integration | Identify the grant owner, review its permissions and follow the process for removing the integration. |
| A transcript export completed | Match the meeting ID, destination workspace and export result. Involve the data owner to assess exposure. |

For encrypted traffic, check which details your proxy actually records. A successful tunnel can leave you with just the destination and traffic totals. Even a large outbound byte count can't identify a transcript.

## Check the sign-in application

If your organization uses [Okta](../ingestion/sources/okta-system.md), look at successful application sign-ins in the same interval. Narrow the results to the relevant user or known application ID once you've inspected the target fields.

```query
_type=okta:system eventType=user.authentication.sso outcome.result=SUCCESS
| table _time, actor.alternateId, client.ipAddress, target.id, target.displayName
```

An event can have several targets. Open the record and compare the `AppInstance` ID with the approved integration. A personal login may never appear in corporate single sign-on. If the bot joins from the provider's servers, meeting audio may never pass through the employee's laptop on its way to the bot.

Keep the policy finding separate from the [investigation into possible data disclosure](llm-data-leakage.md). A participant record can establish that the bot attended. To say it received a transcript, look for a matching transfer or provider record. Keep the identifiers and result in the case so reviewers can check the finding without copying meeting content into the SIEM.
