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

After the endpoint console confirms isolation, check the cloud session separately. Isolating a laptop leaves a session already in use on another device outside that control.

## Where does your team lose time?

For five recent incidents of the same kind, put four times on the case timeline. When did the alert appear? When did the analyst identify the target? When did someone approve the action? When did the receiving system confirm it?

If identifying a device takes forty minutes because the sign-in feed lacks a stable device ID, fix collection and the inventory lookup first. If the analyst spends twenty minutes copying the same four IDs into three consoles, automate that handoff. If approvals wait until morning, name a deputy with the authority to act.

## Try a response without isolating anything

Trailgrep includes a [host containment playbook](../respond/index.md) template for CrowdStrike Falcon. Create a test copy from the template and request a dry run with an alert from a lab device. Inspect the proposed target before giving the workflow permission to make changes.

Try the dry run again with a blank device ID, then with the replacement laptop's valid ID. The first run should stop at input validation. The second is the harder test. If the preview proposes isolating the replacement, add a check against the serial number on the theft report before enabling the action.

In Trailgrep, a run pauses at its first required approval. Approval covers the remaining steps, so read the entire sequence. If your policy requires a separate decision to restore access, put that action in a [separate playbook](incident-response-playbooks.md).
