---
title: "SIEM and AI security guides"
description: "Investigate security incidents, audit AI agents, test detection rules and compare SIEM tools with worked examples and local exercises."
order: 1
---

# SIEM and AI security guides

New to security monitoring? Start with [what a SIEM does](what-is-siem.md) or try [three detection use cases](siem-use-cases.md) on [Trailgrep's fictional demo data](../getting-started/demo-data.md). If you're already handling an alert, the [incident response exercise](security-incident-response.md) follows a compromised sign-in to a second account and a backup download.

## Choose a SIEM

Which part of an investigation is your team struggling to finish?

| If you need to... | Compare |
|---|---|
| Turn logs you already collect into alerts | [SIEM vs log management](siem-vs-log-management.md) |
| Keep years of evidence available for a new case | [SIEM vs a security data lake](siem-vs-security-data-lake.md) |
| Follow an attack from a mailbox to a laptop | [SIEM vs EDR vs XDR](siem-vs-edr-xdr.md) |
| Automate a response that still needs approval | [SIEM vs SOAR](siem-vs-soar.md) |
| Have someone investigate overnight | [SIEM vs managed detection and response](siem-vs-mdr.md) |

For a small team, start with [a half-hour exercise to decide whether you need a SIEM](siem-for-small-business.md). If you decide to buy, use the [SIEM Magic Quadrant guide](siem-magic-quadrant.md) to narrow the list and [compare open-source alternatives](open-source-siem-comparison.md) on the same case.

Give each candidate [the same one-hour trial](choosing-a-siem.md) and [test its event correlation](next-gen-siem.md). When evaluating [managed SIEM and SOC services](managed-siem-and-soc.md), try handing off a case outside business hours.

## Budget, deploy and migrate

- [Compare SIEM quotes](siem-pricing.md) against a month of traffic, including the busiest day.
- [Calculate SIEM return on investment](siem-roi.md) and separate analyst hours from cash savings.
- [Start an open-source SIEM lab](open-source-siem-lab.md) and rehearse recovery with two user roles.
- [Plan the rollout](siem-implementation-plan.md) with a go-live checklist and a named owner for rollback.
- [Translate a Splunk search](splunk-search-migration.md) and [reconcile event exports](siem-migration-reconciliation.md) before switching the on-call route.

## Investigate a security alert

### Accounts and email

| What happened? | Where to start |
|---|---|
| One user signed in from two countries | [Investigate impossible travel and check the VPN](impossible-travel-alerts.md) |
| Many users had one failed sign-in each | [Look for password spraying in Entra](password-spraying-detection.md) |
| An employee received repeated sign-in prompts | [Identify MFA fatigue in Okta and Duo](mfa-fatigue-detection.md) |
| A Windows account keeps locking | [Read event 4625 and trace the caller](windows-event-4625.md) |
| A supplier sent new bank details | [Respond to a possible business email compromise](business-email-compromise.md) |
| A phishing campaign targeted ten addresses | [Identify who received it and check their accounts](email-investigation.md) |
| A user granted a new app access | [Check OAuth consent and subsequent API calls](oauth-consent-investigation.md) |
| Activity continued after an employee left | [Check the offboarding timeline against actual access](insider-threat-offboarding.md) |
| Two administrators used the same privileged account | [Match a production change to the right approval](privileged-access-audit.md) |

### Hosts, networks and cloud accounts

| What happened? | Where to start |
|---|---|
| Files on a shared drive started changing rapidly | [Check for early signs of ransomware](ransomware-early-warning.md) |
| A privileged command ran on Linux | [Trace sudo to a login and a system change](linux-sudo-audit.md) |
| A workstation sent hundreds of long domain names | [Test for DNS tunneling in Zeek](dns-tunneling-detection.md) |
| A server connected to an unfamiliar address | [Trace AWS network traffic to a process](network-siem-investigation.md) |
| A sensitive export left the network | [Check whether the destination received the file](data-exfiltration-detection.md) |
| An S3 bucket appears public | [Evaluate effective access to one object](s3-public-access-audit.md) |
| Someone downloaded a backup from S3 | [Find the access key and measure the reads in CloudTrail](aws-siem-cloudtrail.md) |
| An AWS trail went quiet | [Distinguish a logging change from a delivery failure](cloudtrail-log-tampering.md) |
| An Entra sign-in is missing from Microsoft Sentinel | [Check the event category and compare the storage export](microsoft-sentinel-and-azure.md) |
| A new Google Cloud service account key appeared | [Separate the creator from the recipient in Google SecOps](google-secops-audit.md) |

## Hunt for threats and test detections

[Threat hunting with a SIEM](threat-hunting-with-siem.md) starts with a question about normal activity. [User and entity behavior analytics](ueba-in-siem.md) can help you pick a comparison group. If you already have a suspicious IP address, [search past activity](retroactive-threat-hunting.md) and [test a threat intelligence feed](threat-intelligence-integration.md) for future matches.

| Rule design question | Worked example |
|---|---|
| Would this alert fire at all? | [Write and test a detection for failed secret reads](siem-detection-engineering.md) |
| Did the same grant authorize both actions? | [Build a correlation rule for temporary access and an export](siem-correlation-rules.md) |
| Did the translated rule keep its meaning? | [Test a converted Sigma rule on five events](sigma-rules-siem.md) |
| Will a rule update break existing alerts? | [Review a detection as code before rollout](detection-as-code.md) |
| Which attacks would reach an analyst? | [Measure MITRE ATT&CK coverage across three clouds](mitre-attack-coverage.md) |

## Run the security operations center

- [Practice SIEM alert triage](siem-alert-triage.md) and decide which of two alerts to investigate first.
- [Reduce false positives](siem-false-positives.md) without hiding a second incident.
- [Measure repeat work behind alert fatigue](soc-alert-fatigue.md) and [find where alerts wait](soc-metrics.md).
- [Hand off an open investigation](soc-shift-handoff.md) with a deadline and a clear next action.
- [Rehearse an incident response playbook](incident-response-playbooks.md) while a file transfer is still in progress.

## Collect and protect security logs

| Task | Practical guides |
|---|---|
| Decide what to collect | [Prioritize log sources](siem-log-sources.md) and [decide what security and observability can share](security-and-observability.md). |
| Plan capacity | [Size for peak events per second](siem-eps-sizing.md) and [estimate storage for your retention period](siem-storage-retention.md). |
| Connect a device | [Trace syslog through a relay](syslog-to-siem.md) and [measure ingestion latency](log-ingestion-latency.md). |
| Logs stopped arriving | [Find the last file that reached the SIEM and account for the gap](siem-missing-logs.md). |
| Map fields | [Compare OCSF and ECS](ocsf-vs-ecs.md) and [test log normalization against the original event](log-normalization.md). |
| Limit exposure | [Redact sensitive data](sensitive-log-redaction.md) and [test who can search and export it](siem-access-control.md). |
| Check the evidence | [Find missing events and duplicates](siem-logging.md), [verify file integrity](log-integrity.md) and [prepare a reproducible audit record](siem-audit-evidence.md). |
| Recover after an outage | [Map a cloud SIEM's storage and recovery path](cloud-siem-architecture.md), [run a failover drill](siem-high-availability.md) or [rebuild a lost server from a backup](siem-disaster-recovery.md). |

## Respond to an AI security incident

When an agent acts twice, check the system that accepted the request. The [AI incident response playbook](ai-incident-response.md) follows a duplicate refund from the payment ledger back to the retry that caused it. Use [agent audit logs](ai-agent-audit-logs.md) to connect attempts to a single operation and [trace the service account](ai-agent-identity.md) to the run that used it.

For a suspected data leak, start at the boundary the information may have crossed.

- [Shadow AI detection](shadow-ai-detection.md) checks whether a meeting assistant actually joined a call.
- [LLM data leakage](llm-data-leakage.md) follows a confidential value through redaction and a retry.
- [RAG security testing](rag-security.md) checks what a user can still retrieve after losing document access.

## Evaluate an AI analyst before it handles real alerts

[What is an agentic SOC?](agentic-soc.md) explains how an investigation changes when software chooses the next step. Before connecting an assistant, [test its MCP permissions](mcp-security.md) and see how it treats [instructions hidden in logs](prompt-injection-detection.md).

Once it handles alerts, [check one AI triage note](ai-soc-triage.md) against the original events. Then [compare assisted and manual triage](ai-soc-evaluation.md) across a queue, including the cases a fast reviewer might close too soon.

## AI agent security by connector

Start with the system that can confirm the action. An agent's conversation might say it sent an email. The mailbox audit can identify the sender, and a message trace can show which recipients received it.

To check a new connector, use two harmless test records. Let the agent read one and deny access to the other. Run both requests from the same worker, then find the authorization decisions in the logs. Record the delay before each event becomes searchable. If the connector records only successes, choose a second place to verify denials before using a quiet dashboard as evidence.

### Code, deployments and endpoints

| Connector | What to check |
|---|---|
| GitHub | [Which private repositories could the coding agent read?](github-coding-agent-access.md) |
| GitLab | [Review the permissions of a pipeline an agent changed](gitlab-agent-pipeline.md) |
| Kubernetes | [Distinguish a denied request from an open exec session](kubernetes-agent-permissions.md) |
| AWS Lambda | [Separate a slow start from a tool timeout](lambda-agent-tools.md) |
| Windows Sysmon | [Trace a PowerShell process to a desktop assistant](windows-ai-agent-processes.md) |

### Messages, documents and data

| Connector | What to check |
|---|---|
| Slack | [Find out what an AI app could read in a private channel](slack-ai-app-access.md) |
| Notion | [Recheck inherited access after a page moves](notion-ai-connector.md) |
| Google Drive | [Investigate a file shared outside the organization](google-drive-ai-sharing.md) |
| Microsoft 365 | [Trace an email from draft to delivery](microsoft-365-agent-mail.md) |
| Snowflake | [Identify the columns behind an assistant's answer](snowflake-ai-query-audit.md) |

### Identity, secrets and remote access

| Connector | What to check |
|---|---|
| Okta | [Verify OAuth grants and test revocation](okta-ai-oauth-grants.md) |
| Microsoft Entra | [Investigate a new credential on an agent identity](entra-agent-credentials.md) |
| 1Password | [Match vault item retrieval to actual use](1password-agent-vault.md) |
| Teleport | [Supervise a remote session and reconcile its commands](teleport-ai-sessions.md) |
| Tailscale | [Test network isolation from the agent's host](tailscale-agent-network.md) |

### Model requests and cloud infrastructure

| Connector | What to check |
|---|---|
| OpenAI | [Identify who changed the key an agent uses](openai-agent-key-audit.md) |
| Amazon Bedrock | [Count streaming calls without counting their completions twice](bedrock-agent-cloudtrail.md) |
| Vertex AI | [Find missing Gemini requests in Google Cloud audit logs](vertex-ai-audit-logs.md) |
| Amazon GuardDuty | [Check a warning about an EC2 worker's credentials](guardduty-agent-credentials.md) |
| Cloudflare | [Determine whether an export request reached the application](cloudflare-ai-agent-requests.md) |
