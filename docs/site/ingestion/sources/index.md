---
title: "Source types"
description: "Find the source type for each kind of log Trailgrep reads, see how it arrives and open its setup page."
order: 1
---

# Source types

A source type tells Trailgrep how one kind of log is recognized, parsed, timestamped and normalized. You choose it when you add a source. Its id is stored in the `_type` field of every event, so one kind of log can be searched on its own.

Trailgrep has 81 source types. Each page has the setup steps, a sample event, the normalized `ecs` fields and three example queries.

## Cloud

| Source | Source type | Arrives by | Default format |
|---|---|---|---|
| [Amazon GuardDuty findings](aws-guardduty.md) | `aws:guardduty` | Object storage | `jsonl` |
| [AWS Aurora and RDS audit logs](aws-rdsaudit.md) | `aws:rdsaudit` | Object storage | `json_concat` |
| [AWS CloudTrail](aws-cloudtrail.md) | `aws:cloudtrail` | Object storage | `cloudtrail` |
| [AWS CloudWatch Logs](aws-cloudwatch.md) | `aws:cloudwatch` | Object storage | `json_concat` |
| [AWS Config](aws-config.md) | `aws:config` | Object storage | `json_concat` |
| [AWS ECS container logs](aws-ecs.md) | `aws:ecs` | Object storage | `json_concat` |
| [AWS EKS audit logs](aws-eksaudit.md) | `aws:eksaudit` | Object storage | `json_concat` |
| [AWS Lambda logs](aws-lambda.md) | `aws:lambda` | Object storage | `json_concat` |
| [AWS S3 server access logs](aws-s3access.md) | `aws:s3access` | Object storage | `text` |
| [AWS Security Hub findings](aws-securityhub.md) | `aws:securityhub` | Object storage, Push | `json_concat` |
| [Azure Activity Log](azure-activity.md) | `azure:activity` | Object storage, Push | `jsonl` |
| [Google Cloud audit logs](gcp-audit.md) | `gcp:audit` | Object storage, Push | `jsonl` |
| [Kubernetes audit log](k8s-audit.md) | `k8s:audit` | Object storage, Push | `jsonl` |
| [Lacework alerts](lacework-alerts.md) | `lacework:alerts` | API polling, files of the same records | `jsonl` |
| [Lacework audit logs](lacework-audit.md) | `lacework:audit` | API polling, files of the same records | `jsonl` |
| [Wiz audit log](wiz-audit.md) | `wiz:audit` | API polling, files of the same records | `jsonl` |
| [Wiz issues](wiz-issues.md) | `wiz:issues` | API polling, Push, files of the same records | `jsonl` |

## Identity

| Source | Source type | Arrives by | Default format |
|---|---|---|---|
| [1Password events](1password-events.md) | `1password:events` | API polling, files of the same records | `jsonl` |
| [Auth0 logs](auth0-logs.md) | `auth0:logs` | Push | `jsonl` |
| [Cisco Duo administrator activity](duo-admin.md) | `duo:admin` | API polling, files of the same records | `jsonl` |
| [Cisco Duo authentication logs](duo-auth.md) | `duo:auth` | API polling, files of the same records | `jsonl` |
| [Google Workspace activity](google-workspace.md) | `google:workspace` | API polling, files of the same records | `jsonl` |
| [Google Workspace Alert Center](google-alerts.md) | `google:alerts` | API polling, files of the same records | `jsonl` |
| [Microsoft Entra ID audit logs](entra-audit.md) | `entra:audit` | API polling, files of the same records | `jsonl` |
| [Microsoft Entra ID sign-in logs](entra-signin.md) | `entra:signin` | API polling | `jsonl` |
| [Microsoft Entra ID sign-in logs (storage export)](azure-signin.md) | `azure:signin` | Object storage, Push | `jsonl` |
| [Okta System Log](okta-system.md) | `okta:system` | API polling, files of the same records | `jsonl` |
| [Teleport audit events](teleport-audit.md) | `teleport:audit` | Object storage, Push | `jsonl` |

## Code

| Source | Source type | Arrives by | Default format |
|---|---|---|---|
| [GitHub audit log](github-audit.md) | `github:audit` | Object storage, API polling, Push | `jsonl` |
| [GitLab audit events](gitlab-audit.md) | `gitlab:audit` | API polling, files of the same records | `jsonl` |

## Endpoint

| Source | Source type | Arrives by | Default format |
|---|---|---|---|
| [CrowdStrike Falcon Data Replicator](crowdstrike-fdr.md) | `crowdstrike:fdr` | Object storage | `jsonl` |
| [CrowdStrike Falcon Event Streams](crowdstrike-events.md) | `crowdstrike:events` | API polling | `jsonl` |
| [Falco alerts](falco-alerts.md) | `falco:alerts` | Object storage, Push | `jsonl` |
| [Jamf audit events](jamf-audit.md) | `jamf:audit` | API polling, files of the same records | `jsonl` |
| [Jamf Pro computer inventory](jamf-inventory.md) | `jamf:inventory` | API polling, files of the same records | `jsonl` |
| [Linux auditd](linux-auditd.md) | `linux:auditd` | Object storage, Push | `text` |
| [Microsoft Defender Antivirus events](windows-defender.md) | `windows:defender` | Object storage, Push | `jsonl` |
| [osquery results](osquery-results.md) | `osquery:results` | Object storage, Push | `jsonl` |
| [OSSEC alerts](ossec-alerts.md) | `ossec:alerts` | Object storage, Push | `jsonl` |
| [SentinelOne activities](sentinelone-activities.md) | `sentinelone:activities` | API polling, files of the same records | `jsonl` |
| [SentinelOne threats](sentinelone-threats.md) | `sentinelone:threats` | API polling, files of the same records | `jsonl` |
| [Sophos Central alerts](sophos-alerts.md) | `sophos:alerts` | API polling, files of the same records | `jsonl` |
| [Sophos Central events](sophos-events.md) | `sophos:events` | API polling, files of the same records | `jsonl` |
| [Syslog (RFC 3164)](syslog-rfc3164.md) | `syslog:rfc3164` | Object storage, Push | `text` |
| [Syslog (RFC 5424)](syslog-rfc5424.md) | `syslog:rfc5424` | Object storage, Push | `text` |
| [Wazuh alerts](wazuh-alerts.md) | `wazuh:alerts` | Object storage, Push | `jsonl` |
| [Windows Security event log](windows-security.md) | `windows:security` | Object storage, Push | `jsonl` |
| [Windows Sysmon](windows-sysmon.md) | `windows:sysmon` | Object storage, Push | `jsonl` |

## Network

| Source | Source type | Arrives by | Default format |
|---|---|---|---|
| [Amazon Route 53 Resolver query logs](aws-route53resolver.md) | `aws:route53resolver` | Object storage | `jsonl` |
| [Apache HTTP Server access logs](apache-access.md) | `apache:access` | Object storage | `text` |
| [AWS Application Load Balancer access logs](aws-alb.md) | `aws:alb` | Object storage | `text` |
| [AWS CloudFront access logs](aws-cloudfront.md) | `aws:cloudfront` | Object storage | `text` |
| [AWS Transit Gateway Flow Logs](aws-tgwflow.md) | `aws:tgwflow` | Object storage | `text` |
| [AWS VPC Flow Logs](aws-vpcflow.md) | `aws:vpcflow` | Object storage | `text` |
| [AWS WAF logs](aws-waf.md) | `aws:waf` | Object storage | `jsonl` |
| [Cloudflare DNS logs](cloudflare-dns.md) | `cloudflare:dns` | Object storage, Push | `jsonl` |
| [Cloudflare HTTP requests](cloudflare-http.md) | `cloudflare:http` | Object storage, Push | `jsonl` |
| [Fastly request logs](fastly-http.md) | `fastly:http` | Object storage, Push | `text` |
| [Google Cloud VPC Flow Logs](gcp-vpcflow.md) | `gcp:vpcflow` | Object storage, Push | `jsonl` |
| [nginx access logs](nginx-access.md) | `nginx:access` | Object storage | `text` |
| [Suricata EVE](suricata-eve.md) | `suricata:eve` | Object storage, Push | `jsonl` |
| [Tailscale configuration audit logs](tailscale-audit.md) | `tailscale:audit` | API polling, files of the same records | `jsonl` |
| [Tailscale network flow logs](tailscale-network.md) | `tailscale:network` | API polling, files of the same records | `jsonl` |
| [Zeek connection log](zeek-conn.md) | `zeek:conn` | Object storage | `text` |
| [Zeek DNS log](zeek-dns.md) | `zeek:dns` | Object storage | `text` |
| [Zeek HTTP log](zeek-http.md) | `zeek:http` | Object storage | `text` |
| [Zeek notices](zeek-notice.md) | `zeek:notice` | Object storage | `text` |
| [Zeek TLS log](zeek-ssl.md) | `zeek:ssl` | Object storage | `text` |

## SaaS

| Source | Source type | Arrives by | Default format |
|---|---|---|---|
| [Atlassian organization audit log](atlassian-audit.md) | `atlassian:audit` | API polling, files of the same records | `jsonl` |
| [Microsoft 365 unified audit log](m365-audit.md) | `m365:audit` | API polling, files of the same records | `jsonl` |
| [Notion audit log](notion-audit.md) | `notion:audit` | Push | `jsonl` |
| [OpenAI audit logs](openai-audit.md) | `openai:audit` | API polling, files of the same records | `jsonl` |
| [Slack audit logs](slack-audit.md) | `slack:audit` | API polling, files of the same records | `jsonl` |
| [Snowflake access history](snowflake-access.md) | `snowflake:access` | API polling, files of the same records | `jsonl` |
| [Snowflake login history](snowflake-login.md) | `snowflake:login` | API polling, files of the same records | `jsonl` |
| [Snowflake query history](snowflake-query.md) | `snowflake:query` | API polling, files of the same records | `jsonl` |
| [Sublime Security audit log](sublime-audit.md) | `sublime:audit` | API polling, files of the same records | `jsonl` |
| [Sublime Security flagged message groups](sublime-messages.md) | `sublime:messages` | API polling, files of the same records | `jsonl` |

## Custom

| Source | Source type | Arrives by | Default format |
|---|---|---|---|
| [Custom CSV logs](custom-csv.md) | `custom:csv` | Object storage | `csv` |
| [Custom JSON logs](custom-json.md) | `custom:json` | Object storage, Push | `jsonl` |
| [Custom text logs](custom-text.md) | `custom:text` | Object storage | `text` |

## How these pages are made

The pages in this folder are generated from the source registry. Run this from the repository root after you add or change a source type:

```bash
PYTHONPATH=src python3 -m trailgrep.sources.docgen --out docs/site/ingestion/sources
```

The sample events, the field tables and the example queries come from running each source type's parser and normalizer on its sample events. No page was checked against a live vendor account.
