---
title: "SIEM vs EDR vs XDR for a real incident"
description: "Follow a suspicious invoice from an inbox to a laptop and a cloud account to see what EDR, XDR and SIEM can each establish."
order: 520
---

# SIEM vs EDR vs XDR for a real incident

EDR monitors and responds to activity on endpoints such as laptops and servers. XDR connects related activity across the security tools it supports. A SIEM lets you collect, search and detect patterns across logs you choose to retain, including records from your own applications.

For a finance team, the buying decision can come down to three questions. Who opened the invoice? What ran on their device? Who changed the supplier's bank account afterward?

## The invoice went to three people

In this exercise the email team finds the invoice in three inboxes. One recipient opened the attachment on a managed laptop. The second read the message on a personal phone. The third was on leave. An hour later the supplier's payment details changed.

Start a separate timeline for each recipient. A process on the laptop and a payment change an hour later are worth investigating together, but you still need to identify the session that submitted the change.

| Tool | Question it can help answer | What to verify first |
|---|---|---|
| Endpoint detection and response (EDR) | Did opening the attachment start a program or create a file? | The laptop sensor was healthy, recorded the event and still has the history. |
| Extended detection and response (XDR) | Did a mailbox alert, endpoint finding and unusual sign-in belong to the same incident? | Your email, device and identity integrations supply those signals and agree on the user. |
| Security information and event management (SIEM) | Which user or service changed the supplier record, and who approved it? | The finance application records both steps and sends them to the SIEM. |

The analyst who investigates the personal phone may have mail and identity logs but no device telemetry. Document that gap. A green laptop dashboard tells you little about the other two recipients.

## Ask for two demonstrations

First, ask the endpoint team to find the program that opened a harmless sample file on a managed test machine. Check whether analysts can follow the [parent process](windows-ai-agent-processes.md) and contact the device. Isolating a device requires an endpoint product or another control with that authority.

Then make a benign change to a test supplier in a sandbox. Ask the investigator to identify the transaction, the session, the account that submitted it and the second person who approved it. See which records the XDR incident already contains and which ones need another search.

[Trailgrep can ingest custom application events](../ingestion/custom-sources.md) alongside mail and identity records. Include an opaque supplier ID, transaction ID, actor and approval outcome. Keep bank details out of the search index.

## Which gap should you fund first?

If you can't see what ran on a laptop, start with endpoint coverage. If analysts spend the morning grouping findings from connected products, test XDR against a known incident. If the last step of the [payment investigation](business-email-compromise.md) lives in an application nobody can search, bring that audit trail into the SIEM first.
