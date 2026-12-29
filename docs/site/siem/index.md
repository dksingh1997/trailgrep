---
title: "SIEM and AI security guides"
description: "Investigate security incidents, audit AI agents, test detection rules and compare SIEM tools with worked examples and local exercises."
order: 1
---

# SIEM and AI security guides

A sign-in succeeded. An alert fired. An AI assistant says the activity looks routine. Which records would you check before closing the case?

Start with [what a SIEM does](what-is-siem.md), then follow the same account through a [security incident response exercise](security-incident-response.md). You can run the searches on [Trailgrep's fictional demo data](../getting-started/demo-data.md) without connecting a production account.

## Investigate a security alert

| What happened? | Where to start |
|---|---|
| A phishing campaign targeted ten addresses | [Identify who received it and check their accounts](email-investigation.md) |
| A server connected to an unfamiliar address | [Trace AWS network traffic to a process](network-siem-investigation.md) |
| Two administrators used the same privileged account | [Match a production change to the right approval](privileged-access-audit.md) |
| Someone downloaded a backup from S3 | [Find the access key and measure the reads in CloudTrail](aws-siem-cloudtrail.md) |
| An Entra sign-in is missing from Microsoft Sentinel | [Check the event category and compare the storage export](microsoft-sentinel-and-azure.md) |
| A new Google Cloud service account key appeared | [Separate the creator from the recipient in Google SecOps](google-secops-audit.md) |

## Respond to an AI security incident

When an agent acts twice, check the system that accepted the request. The [AI incident response playbook](ai-incident-response.md) follows a duplicate refund from the payment ledger back to the retry that caused it. Use [agent audit logs](ai-agent-audit-logs.md) to connect attempts to a single operation and [trace the service account](ai-agent-identity.md) to the run that used it.

For a suspected data leak, start at the boundary the information may have crossed.

- [Shadow AI detection](shadow-ai-detection.md) checks whether a meeting assistant actually joined a call.
- [LLM data leakage](llm-data-leakage.md) follows a confidential value through redaction and a retry.
- [RAG security testing](rag-security.md) checks what a user can still retrieve after losing document access.

## Evaluate an AI analyst before it handles real alerts

[What is an agentic SOC?](agentic-soc.md) explains how an investigation changes when software chooses the next step. Before connecting an assistant, [test its MCP permissions](mcp-security.md) and see how it treats [instructions hidden in logs](prompt-injection-detection.md).

Once it handles alerts, [check one AI triage note](ai-soc-triage.md) against the original events. Then [compare assisted and manual triage](ai-soc-evaluation.md) across a queue, including the cases a fast reviewer might close too soon.

## Build and operate a SIEM

- [Start an open-source SIEM lab](open-source-siem-lab.md) and rehearse recovery with two user roles.
- [Find gaps in SIEM logging](siem-logging.md) when a duplicate hides a missing record.
- [Write and test a detection rule](siem-detection-engineering.md) for failed secret reads.
- [Map a cloud SIEM's storage and recovery path](cloud-siem-architecture.md) before restoring an index.
- [Decide which logs security and observability teams can share](security-and-observability.md) without losing evidence to sampling.

## Choose a platform or plan a migration

If you're comparing vendors, use the [SIEM Magic Quadrant guide](siem-magic-quadrant.md) to narrow the list. Give each candidate the [same one-hour trial](choosing-a-siem.md) and [test its event correlation](next-gen-siem.md). For [managed SIEM and SOC services](managed-siem-and-soc.md), run the handoff outside business hours.

When you change systems, [translate a Splunk search](splunk-search-migration.md) and [reconcile the old and new event exports](siem-migration-reconciliation.md) before switching the on-call route.
