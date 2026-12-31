---
title: "Did a Microsoft 365 agent draft an email or send it?"
description: "Check a Microsoft Graph draft, trace a delegated Exchange send and verify the delivery outcome for each recipient of an AI agent's email."
order: 390
---

# Did a Microsoft 365 agent draft an email or send it?

A venue coordinator asks an assistant to draft a schedule change from the events mailbox. A colleague finds a copy in Drafts. The touring band's stage manager reports getting the new schedule twice. Before anyone clicks Send again, check Exchange message trace for the stage manager's address. A saved draft and a sent message can exist at the same time.

Ask the stage manager for the Internet Message-ID and arrival time of each copy. Pair those values with the recipient address. The crew might have reused the subject line for every stop on the tour, so a subject search can mix several days of messages.

## What did Microsoft Graph accept?

Open the [agent's tool history](ai-agent-audit-logs.md) and check the actual method, mailbox, request ID and response for each attempt. Creating a message with `POST /me/messages` saves a draft by default. Sending an existing draft is a separate operation. A client can also call `sendMail` directly.

A `202 Accepted` response to `sendMail` means Graph accepted the request for processing. You still need the message trace to verify delivery. Keep a row for each attempt, including a timeout followed by a retry. Use the draft item ID to track the mailbox item, the Graph request ID to trace the API call and the Internet Message-ID to follow a copy through mail transport.

## Who used the events mailbox?

Check that the [Microsoft 365 audit feed](../ingestion/sources/m365-audit.md) includes `Audit.Exchange`. In Trailgrep, use a short interval around the suspected sends. Start with all send operations in that interval so an unexpected delegate can surface.

```query
_type=m365:audit Workload=Exchange Operation=(Send SendAs SendOnBehalf)
| sort _time
| table _time, Operation, UserId, MailboxOwnerUPN, ResultStatus, Item.InternetMessageId, Id
```

Read the result status alongside the operation. On a successful `SendAs`, the message appears to come from the mailbox owner. With `SendOnBehalf`, the recipient can see the delegate too.

Compare the actor and mailbox with the application's signed-in user and [OAuth grant](oauth-consent-investigation.md). For delegated Graph sends from another mailbox, check both `Mail.Send.Shared` and the user's Exchange sending rights.

Which mailbox holds a sent copy depends on the endpoint and mailbox settings. With `/me/sendMail`, look first in the signed-in user's Sent Items. A delegated send through `/users/{id}/sendMail` targeting the events mailbox also requires Full Access to that mailbox. By default the sent copy goes there. Exchange can save an additional copy for the mailbox owner, so two saved copies can describe one send.

Some records omit the message ID or mailbox owner. A delegate could also have used Outlook manually. Look for matching application and request details before attributing a send to the agent. Check audit coverage and delays if a known send is missing.

## Count deliveries per recipient

In Exchange message trace, inspect each matching message's events for the stage manager's address. One failed submission followed by one successful handoff can explain two attempts. Two successful handoffs warrant checking the receiving system for both copies. An external server can accept a message that later goes to a spam folder. Neither handoff proves anyone read it.

For a draft-only assistant, withhold send permissions and isolate any approved sending worker behind a separate credential. Use a test mailbox to confirm the assistant can save a draft and gets denied when it tries to send. Then have the reviewer send one approved draft and verify a single copy arrives. That last check also tests the [mail investigation trail](email-investigation.md).
