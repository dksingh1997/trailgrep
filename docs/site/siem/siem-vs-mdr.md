---
title: "SIEM vs MDR and what your security team still owns"
description: "Decide whether you need a SIEM, managed detection and response or both by testing what a provider can investigate and what evidence you can keep."
order: 550
---

# SIEM vs MDR and what your security team still owns

A SIEM gives you a system for collecting security events, detecting suspicious activity and investigating incidents. Managed detection and response (MDR) gives you a team contracted to investigate threats and take agreed actions. Some MDR providers operate their own platform. Others work with a SIEM you already run.

A useful dividing line is the first question the provider can't answer without your help.

## A contained laptop and an open question

An MDR analyst spots suspicious activity on a sales laptop and isolates it. The provider sends a timeline with the process name, file details and isolation time. The sales director asks whether the user exported the customer list before the device went offline.

The answer may be in the customer management application's audit log. If the application runs in a browser, the [endpoint record alone](siem-vs-edr-xdr.md) may tell you little about the export. A second operating system event feed won't fix that.

Ask the provider to walk through this case with you. Give them a synthetic export with a known transaction ID. Keep a copy of the event so you can compare their answer.

| Question to put in the trial | What a useful answer includes |
|---|---|
| Can you investigate the export? | The application, subscription tier, event types and retention included in the service. |
| Who checks activity from a second device? | An owner for the identity and application searches, even after the first laptop is isolated. |
| What can you do without calling us? | A list of approved actions and exclusions, including critical devices. |
| What do we get after closure? | A usable timeline, event references, actions taken and what remains unknown. |

## When does each option make sense?

**A SIEM with your own team** can work well if you have people to maintain detections, investigate alerts and authorize response. Budget for staff absences and changes to application logs.

**MDR on its own** may cover the immediate problem for a [small business](siem-for-small-business.md) that needs people to investigate endpoint alerts around the clock. Verify that the service covers your important systems and that the evidence will remain accessible when you need it.

**Both** can be useful when the provider covers common threats and your organization must investigate business-specific activity. Assign one owner to the incident. Decide which queue receives each alert so both teams don't independently call the same employee.

## Run an exit test before signing

Ask for a closed test case and its underlying event identifiers. Have someone on your side reconstruct it without using the provider's console. Can they still identify the file, account and export time?

You can retain your own [application logs](../ingestion/custom-sources.md) and investigate them in Trailgrep. Your team still needs a responder or a contracted service. Run a separate [after-hours handoff drill](managed-siem-and-soc.md) to see who picks up the work when the first contact is unavailable.
