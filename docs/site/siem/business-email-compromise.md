---
title: "Business email compromise and a change of bank details"
description: "Stop a diverted payment, trace the beneficiary change and check for mailbox rules that could hide the supplier's replies."
order: 790
---

# Business email compromise and a change of bank details

A supplier calls about an overdue invoice. Accounts payable has a bank confirmation and a reply in the original email thread asking for payment to a new account. Treat the discrepancy as possible business email compromise (BEC). The first record to check is the payment instruction the bank received.

If money has moved, have an authorized finance contact call the bank's fraud team immediately using a verified number. Ask the bank to contact the receiving institution about a hold or recall. Record the case number, the transfer references and the next contact time. Keep each payment open in the incident record until the bank confirms its disposition. The mail team can investigate in parallel.

## Is another payment about to go out?

Ask finance to hold pending transfers to the disputed beneficiary. Verify the change with the supplier using contact details that predate the request. A phone number in the latest email, invoice or recently edited vendor record could lead back to the sender.

For example, a supplier confirms that its account still ends in `4812`. The payment confirmation shows `0936`. Compare the history of the vendor record with the files already sent to the bank.

| Time | Finance record | Action |
| --- | --- | --- |
| Monday 09:12 | A clerk changed the supplier's account to `0936`. | Preserve the change history and approval record. |
| Monday 10:00 | Two invoices went into a payment file using `0936`. | Get the bank's status for each transfer reference. |
| Tuesday 08:25 | The clerk restored `4812` in the vendor record. | Check queued batches and recurring instructions for any remaining payments to `0936`. |

Restoring `4812` on Tuesday fixes the vendor record. It may leave Monday's payment file untouched. Ask the person who releases that batch to check the beneficiary in the file itself. Search for the disputed beneficiary across other vendors as well. Use internal references in the incident case and keep full bank details with the authorized finance team.

## Why did nobody see the supplier's follow-up?

Preserve the original messages with headers from both sides where available. Compare the actual sender and reply addresses with earlier correspondence. A lookalike domain points to impersonation. A message that passed domain authentication may still have come from a compromised supplier mailbox. Verify [which recipients received each message](microsoft-365-agent-mail.md). If someone opened an invoice attachment, [compare the laptop and cloud account activity](siem-vs-edr-xdr.md) around that time.

For Exchange Online, select the period from before the first change request through the supplier's call. Search the [Microsoft 365 audit feed](../ingestion/sources/m365-audit.md) for rule and forwarding changes. Leave the actor unrestricted so a delegate or administrator can appear.

```query
_type=m365:audit Workload=Exchange Operation=(New-InboxRule Set-InboxRule UpdateInboxRules Remove-InboxRule Set-Mailbox)
| sort _time
| table _time, Operation, UserId, MailboxOwnerUPN, ObjectId, ResultStatus, Id
```

Open each relevant event and check which mailbox and settings changed. A `Set-Mailbox` entry alone tells you little. Look for a forwarding address or a rule that moves replies from the supplier into a rarely read folder. Compare the rule's creation and removal times with the arrival of the missing reply. The mailbox may look normal by the time the supplier calls.

If a rule looks unauthorized, preserve its settings, stop the forwarding and contain the affected account. Review [OAuth grants](oauth-consent-investigation.md) as well as interactive sessions. Track bank recovery, outstanding transfers and mailbox access separately. The bank can return one payment while another is still scheduled.
