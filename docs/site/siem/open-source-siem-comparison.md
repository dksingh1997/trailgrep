---
title: "Open-source SIEM tools compared by the evidence you need"
description: "Compare Wazuh, OpenSearch Security Analytics and Trailgrep on one investigation, and see when a network monitoring platform fills a different gap."
order: 610
---

# Open-source SIEM tools compared by the evidence you need

If you need to spot changes on a server, start your open-source SIEM evaluation with Wazuh. If your logs already live in OpenSearch, test Security Analytics on an existing index. If the investigation starts with files in object storage, try Trailgrep against a copy of one day's exports.

If you already have a log platform, [check which security tasks it can handle today](siem-vs-log-management.md). Give it the same incident as the three candidates below. You may find the missing piece is a single feed.

## A configuration file changed before a restart

A customer portal began sending traffic to an unfamiliar address. The application owner suspects a configuration change. The change ticket approved a restart, and the previous version of the file is available in version control.

Your responder needs to know whether the file changed on the server, which identity could have changed it and whether the new destination received traffic.

| Starting point | First thing to test | Evidence you still need |
|---|---|---|
| Wazuh | Configure file integrity monitoring on a test host and verify a change to the watched path appears. | Check whether your configuration captures who made the change. Compare it with the authorized deployment. |
| OpenSearch Security Analytics | Map the incoming file-change fields to a detector and inspect the resulting finding and alert settings. | The host must supply the event. Check that the detector can read both the original and renamed fields after a parser update. |
| Trailgrep | Connect the audit export, locate the change by host and time, and search related network events. | A host sensor needs to record the change. The search engine can't recreate evidence the host never collected. |

If you need packet-level evidence, evaluate a network monitoring platform such as Security Onion where you can place a sensor. Check visibility into the network segment and what encryption leaves observable. Review component licenses separately. Security Onion includes components under Elastic License 2.0, which matters if your shortlist requires exclusively open-source licenses.

## Run the same acceptance test

In a disposable environment, change a harmless setting through the approved deployment process. Repeat with a second test identity during the same maintenance window. Give the analyst only the host name, the approved ticket and the time of the restart.

Ask them to identify both changes, distinguish the approved actor and show what the host contacted next. Withhold the network feed for one run. A good investigation should say when it can't answer the last question.

For the Trailgrep part, start with the [Wazuh alerts connector](../ingestion/sources/wazuh-alerts.md). It lets you reuse a host alert alongside [network records](network-siem-investigation.md). Check whether the original event has enough detail for your investigator before choosing to keep alerts alone.

## What will you maintain?

Record how many components you installed, who updates the agents and rules, which features require another license and how long a restore takes. Rehearse the [lab recovery test](open-source-siem-lab.md) with a second operator. If only the person who installed the system can recover it, include that dependency in your decision.
