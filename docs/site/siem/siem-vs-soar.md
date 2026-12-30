---
title: "SIEM vs SOAR and when to automate incident response"
description: "Compare SIEM detection with SOAR response by following a stolen laptop alert through device identification, approval and confirmed isolation."
order: 510
---

# SIEM vs SOAR and when to automate incident response

A SIEM collects security events and helps analysts detect and investigate threats. SOAR coordinates what happens next, from gathering context to requesting approval and calling a response tool. The initials stand for security orchestration, automation and response.

A team can have both capabilities in one product. The buying decision gets easier once you know which part of a real incident takes the longest.

## The laptop with two device IDs

An employee reports a stolen laptop. Your SIEM shows an unusual sign-in from the same user. The device inventory lists two laptops under that person's name. One is the stolen machine. The other is the replacement the help desk just issued.

This is a poor time to automate “isolate the user's laptop.” The system could do exactly what you asked and interrupt the employee's only secure way to contact you.

| Question | Where to look | What the workflow should do |
|---|---|---|
| Which device went missing? | Asset record and help desk report | Match the serial number to the endpoint tool's device ID. |
| Which session looks suspicious? | Sign-in records and device history | Preserve the session ID and event times. Leave any uncertain match open. |
| May we isolate that device? | Response policy and current asset owner | Present the exact target and expected impact to the approver. |
| Did isolation take effect? | Endpoint management console | Record the confirmed state or escalate if the device is offline. |

A successful isolation request still leaves the identity question open. Someone could reuse a cloud session from another device.

## Where does your team lose time?

Take five recent incidents of the same kind. For each, record when the alert appeared, the analyst identified the target, someone approved the action and the receiving system confirmed it.

If identifying a device takes forty minutes because the sign-in feed lacks a stable device ID, fix collection and the inventory lookup first. If the analyst spends twenty minutes copying the same four IDs into three consoles, automate that handoff. If approvals wait until morning, name a deputy with the authority to act.

## Try a response without isolating anything

Trailgrep includes a [host containment playbook](../respond/index.md) for CrowdStrike Falcon. Configure a test copy and use the dry run with an alert from a lab device. Inspect the proposed target before giving the workflow permission to make changes.

Repeat with the device identifier missing. The run should stop before sending a containment request. Repeat once more with a valid but stale ID. A required-field check can catch a blank value. Only a current inventory check can catch the second mistake.

In Trailgrep, a run pauses at its first required approval. Approval covers the remaining steps, so read the entire sequence. If your policy requires a separate decision to restore access, put that action in a [separate playbook](incident-response-playbooks.md).
