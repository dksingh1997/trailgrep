---
title: "How to investigate a phishing email in a SIEM"
description: "Trace a suspicious email from delivery to account activity, including mailbox changes and file downloads that warrant a closer look."
order: 80
---

# How to investigate a phishing email in a SIEM

Start with the mail delivery record. Find out which mailboxes received a copy and when, then check those accounts for unfamiliar sessions, forwarding changes and file access. If a recipient gave away credentials before the message was removed, someone else may still have an active session.

## Which recipients need a closer look?

Suppose the mail gateway lists ten recipients. It blocked eight copies and delivered two at 09:12 UTC. An administrator removed both at 10:05. Start with those two mailboxes, then check for forwards and releases from quarantine that might put someone else on the list.

Keep the provider's message ID, the recipient and the delivery action together. A subject line can match a whole week of legitimate invoices. If the recipient is a shared mailbox, identify who had access during those 53 minutes before looking up sign-ins.

A link in the message was fetched at 09:13. Did a recipient click it? Look at the eight blocked copies. If the same client fetched their links too, check the gateway's automated inspection log before contacting the employee. Match the request to browser or proxy history and leave the actor unknown if you can't establish who made it.

## Check what the account did next

Start a little before delivery so you can see sessions already in progress. Extend the search past removal to catch changes made with a session that stayed open. Some of the most useful records come from the mailbox itself, even when there's no fresh sign-in.

You can practice this part with the finance account in [Trailgrep's demo](../getting-started/demo-data.md). It includes Okta and Google Workspace activity. The mail delivery example above is separate, so you'll need your mail system's own records to establish exposure in a real case.

Select the last 14 days and put successful Okta sessions in time order.

```query
_type=okta:system eventType=user.session.start outcome.result=SUCCESS actor.alternateId=olivia.brown@example.com
| sort _time
| table _time, client.ipAddress, client.geographicalContext.city, client.userAgent.browser
```

Near the end of the demo, a session from Boston is followed about twenty minutes later by one from São Paulo. A corporate VPN could explain a change of location. Check whether the new address also appears in the mailbox audit log.

```query
_type=google:workspace actor.email=olivia.brown@example.com events.name=email_forwarding_out_of_domain
```

Find `email_forwarding_destination_address` under `events.parameters`. Use message traces to establish whether anything went to that address. The forwarding change came from `203.0.113.201`, which also appears on the second sign-in. The next search looks for Drive downloads by the same account from that IP.

```query
_type=google:workspace actor.email=olivia.brown@example.com ipAddress=203.0.113.201 id.applicationName=drive events.name=download
| stats count() as downloads, earliest() as first, latest() as last
```

The demo records 64 download events. To scope a possible disclosure, inspect the document identifiers and permissions with the [Workspace audit logs](../ingestion/sources/google-workspace.md). Repeated downloads can refer to the same file. To see whether this account also accessed stored credentials, [check the vault activity](threat-hunting-with-siem.md) in the same interval.

## When to escalate

If the account owner denies setting up forwarding, involve the identity and mail teams immediately. Preserve the rule and its destination, follow your [account takeover procedure](security-incident-response.md) to revoke sessions and disable unauthorized forwarding, and check which messages could have been forwarded while the rule was active.

[Pin the relevant events in a case](../triage/cases.md). Record whether the account was used without authorization and whether you can link that activity to this message. A confirmed forwarding change can justify containment while the link to the email is still uncertain. Keep the original message and live links in the restricted mail investigation.
