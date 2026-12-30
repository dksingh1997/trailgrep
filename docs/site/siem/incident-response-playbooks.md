---
title: "How to write incident response playbooks a team can rehearse"
description: "Build a playbook for an exposed download link, assign who can contain it and test what happens when a transfer is already in progress."
order: 750
---

# How to write incident response playbooks a team can rehearse

A support engineer pastes a private download link into a public ticket. The engineer removes it two minutes later. At the incident review someone asks whether the link still worked after the edit.

An incident response playbook tells the next responder who can restrict access, how to verify that it stopped and who assesses exposure when the logs are incomplete.

For an exposed download link, include the storage team's runbook for the commands. Before [automating a response](siem-vs-soar.md), specify who approves it and how the team will recognize a failed action.

## Start with a trigger and an owner

For this exercise, use an Amazon S3 presigned URL for a customer export. Anyone holding the link may be able to retrieve the object while the request remains authorized. Treat the link itself as a secret.

**Trigger the playbook** when a link intended for a restricted recipient appears in a public location or reaches an unintended person. The duty analyst opens the case, notifies the incident lead and asks the ticket owner to restrict the post. The storage owner checks whether access is still possible. Do those tasks in parallel if the link may be live.

Record the ticket ID, publication and removal times, bucket, object key, version if known, expected expiry and signer. Keep sensitive evidence in restricted storage. Avoid copying the signed query string into chat, a search bar or the general case note.

## Give each branch a decision

| Finding | Who acts and what they do | Evidence to keep |
|---|---|---|
| New requests could still succeed | The authorized storage owner restricts access to the affected object under the incident plan. | Effective time, affected scope and the result of a fresh access check. |
| The proposed change would interrupt other customers | The incident lead brings in the service owner to choose the narrowest workable restriction and an alternative delivery path. | Approval, expected disruption and who can reverse the change. |
| A read occurred while the link was exposed | The analyst checks the requester and timing with the intended recipient and involves the data owner. | Request IDs, object version and bytes reported where available. |
| Read logging was absent | The lead records the uncertainty and asks the privacy and data owners to assess exposure. | Which records were unavailable and which alternative records were checked. |

For every approval, name a backup and say when to call them. Rehearse the case where the person who signed the link has gone off shift and the storage owner needs authorization to interrupt a customer download.

## Verify containment separately from impact

S3 checks a presigned URL's expiry when a request begins. A large download that starts just before expiry can continue afterward. Record when a fresh request first failed. Keep earlier transfers on the timeline and record how much data the service says it sent. If you lack transfer logs, leave the amount unknown.

Check [CloudTrail object reads](aws-siem-cloudtrail.md) if data events covered the object. The signing identity can appear on a request made by someone else holding the URL. Compare delivery records, time, client details and any application download audit before attributing a read. A request by the intended customer and a second request from an unknown client need separate explanations.

## Rehearse recovery with a harmless file

Use a test object and a test ticket in a private exercise. Have one participant report that a transfer began before expiry. Tell the next participant that the audit export is delayed. Can the team verify that new access stopped, arrange authorized delivery for the customer and keep the impact assessment open?

Record who verified each outcome and when the next update is due. Give the playbook an owner and a review date. If a decision stalls during the drill, update the relevant branch and repeat it with the [next shift](soc-shift-handoff.md).
