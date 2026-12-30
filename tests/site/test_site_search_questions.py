"""The site search answers a question typed the way it is asked.

The search used to need every typed word at the start of a word of the page, "how", "my"
and "does" included, so "why is my search slow" found one unrelated page and "what happens
when a writer crashes" found none. Then it left the question words out and ranked a page
by how many of the other words its title had, and "what is a SIEM" put a guide to SIEM
augmentation before the page "What is SIEM?": of that question only the word "siem" was
left, and forty titles have it.

These tests ask real questions of the index built from the real `docs/site`. A table names
the page a reader wants for each question: it must be the first result, or, where two pages
answer equally well, one of the two that the table names. Every page of the site has a
question in the table, so a page that cannot be found by its own subject fails here. The
questions are then asked in other words and with their words in another order, which must
change nothing; every page is asked for by its own title; and the search is given queries
that are empty, endless or full of markup. The tests run the real script under node and
are skipped where node is not installed."""

import json
import os
import re
import shutil
import subprocess

import pytest

import site_testlib as lib
from sitegen import search

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")

SCRIPT = """
const s = require('./site/assets/js/20-search.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = {found: Object.create(null), forms: Object.create(null), asked: Object.create(null)};
for (const q of input.queries || []) {
  out.found[q] = s.search(input.index, q, 12).map(r => r.page.u);
}
for (const w of input.words || []) { out.forms[w] = s.forms(w); }
for (const q of input.asked || []) { out.asked[q] = s.asked(q); }
process.stdout.write(JSON.stringify(out));
"""

# The questions of the first table: a question, and the page that answers it, which must be
# among the first three results.
FAILED_BEFORE = [
    ("why is my search slow", "docs/query/performance/"),
    ("what happens when a writer crashes", "docs/operations/several-machines/"),
    ("how are users and roles managed", "docs/admin/roles-and-permissions/"),
    ("how to write a detection rule", "docs/detections/writing-rules/"),
    ("send logs from okta", "docs/ingestion/sources/okta-system/"),
    ("how do I ingest cloudtrail logs", "docs/ingestion/sources/aws-cloudtrail/"),
    ("which metrics should I alert on", "docs/operations/metrics/"),
    ("how do I delete old data", "docs/operations/retention-and-deletion/"),
    ("how to upgrade trailgrep", "docs/operations/upgrading/"),
]
RIGHT_BEFORE = [
    ("set up alerts to slack", "docs/detections/sinks/slack/"),
    ("how much does it cost", "docs/operations/usage-and-cost/"),
    ("rotate api keys", "docs/admin/api-keys/"),
    ("legal hold", "docs/admin/data-lifecycle/"),
    ("restore from backup", "docs/operations/backup-and-restore/"),
    ("does it support s3", "docs/ingestion/storage/s3-compatible/"),
]
# Searches for a term, and the page that must be first. "cloudtrail" used to put an article
# first, "How to investigate S3 downloads with AWS CloudTrail", only because a title that
# few other titles share words with was preferred. The page named "AWS CloudTrail" is the
# one about CloudTrail; the article must stay among the first three.
TERMS = [
    ("cloudtrail", "docs/ingestion/sources/aws-cloudtrail/"),
    ("backup", "docs/operations/backup-and-restore/"),
    ("metrics", "docs/operations/metrics/"),
    ("api keys", "docs/admin/api-keys/"),
    ("pricing", "pricing/"),
    ("stats", "docs/query/pipeline/"),
    ("retention", "docs/operations/retention-and-deletion/"),
    ("sigma", "docs/detections/sigma/"),
    ("kafka", "docs/ingestion/streams/kafka/"),
    ("roles", "docs/admin/roles-and-permissions/"),
    ("audit log", "docs/admin/audit/"),
    ("detection rules", "docs/cli/rules/"),
]

# The second table: a question, and the page that must be the first result. Each answer was
# chosen by reading the pages; a question with no single right page is not in it.
FIRST = [
    ("what is a SIEM", "docs/siem/what-is-siem/"),
    ("what is siem", "docs/siem/what-is-siem/"),
    ("What is SIEM?", "docs/siem/what-is-siem/"),
    ("what is trailgrep", "docs/overview/"),
    ("what is an agentic soc", "docs/siem/agentic-soc/"),
    ("what is ueba", "docs/siem/ueba-in-siem/"),
    ("what is a security data lake", "docs/overview/security-data-lake/"),
    ("what is the chunk engine", "docs/operations/chunk-engine/"),
    ("what is live tail", "docs/query/live-tail/"),
    ("what is a sink", "docs/detections/sinks/"),
    ("what are index profiles", "docs/ingestion/index-profiles/"),
    ("what is the detection engine", "docs/overview/detection-engine/"),
    ("what is a threat model", "docs/operations/threat-model/"),
    ("how do I ingest cloudtrail logs", "docs/ingestion/sources/aws-cloudtrail/"),
    ("how do I rotate an api key", "docs/admin/api-keys/"),
    ("how do I set up single sign-on", "docs/admin/sso/"),
    ("send logs from okta", "docs/ingestion/sources/okta-system/"),
    ("how do I build a dashboard", "docs/dashboards/building/"),
    ("how do I test a rule", "docs/detections/testing-rules/"),
    ("how do I import sigma rules", "docs/detections/sigma/"),
    ("how do I run trailgrep in docker", "docs/getting-started/docker/"),
    ("how do I enable tls", "docs/operations/tls/"),
    ("how do I send alerts to pagerduty", "docs/detections/sinks/pagerduty/"),
    ("set up alerts to slack", "docs/detections/sinks/slack/"),
    ("how do I backfill old logs", "docs/ingestion/backfill/"),
    ("how do I search from the terminal", "docs/cli/search/"),
    ("how do I join two indexes", "docs/query/joins/"),
    ("how do I use regular expressions", "docs/query/regex/"),
    ("how do I deploy with terraform", "docs/getting-started/aws-terraform/"),
    ("how do I use the python sdk", "docs/sdk/"),
    ("how do I connect my first source", "docs/getting-started/first-source/"),
    ("how do I tune a noisy rule", "docs/detections/tuning-and-exceptions/"),
    ("how do I move to another search engine", "docs/operations/move-engines/"),
    ("how do I run on several machines", "docs/operations/several-machines/"),
    ("why are queries fast", "docs/overview/fast-queries/"),
    ("what happens when a writer crashes", "docs/operations/several-machines/"),
    ("which metrics should I alert on", "docs/operations/metrics/"),
    ("restore from backup", "docs/operations/backup-and-restore/"),
    ("rotate api keys", "docs/admin/api-keys/"),
    ("siem vs soar", "docs/siem/siem-vs-soar/"),
    ("siem vs edr", "docs/siem/siem-vs-edr-xdr/"),
    ("siem vs log management", "docs/siem/siem-vs-log-management/"),
    ("siem vs security data lake", "docs/siem/siem-vs-security-data-lake/"),
    ("siem vs mdr", "docs/siem/siem-vs-mdr/"),
    ("ocsf vs ecs", "docs/siem/ocsf-vs-ecs/"),
    ("difference between siem and soar", "docs/siem/siem-vs-soar/"),
    ("managed siem vs managed soc", "docs/siem/managed-siem-and-soc/"),
    ("open source siem comparison", "docs/siem/open-source-siem-comparison/"),
    ("siem pricing", "docs/siem/siem-pricing/"),
    ("trailgrep rules backtest", "docs/cli/rules/"),
    ("cloudtrail", "docs/ingestion/sources/aws-cloudtrail/"),
    ("backup", "docs/operations/backup-and-restore/"),
    ("metrics", "docs/operations/metrics/"),
    ("api keys", "docs/admin/api-keys/"),
    ("pricing", "pricing/"),
    ("stats", "docs/query/pipeline/"),
    ("retention", "docs/operations/retention-and-deletion/"),
    ("sigma", "docs/detections/sigma/"),
    ("kafka", "docs/ingestion/streams/kafka/"),
    ("roles", "docs/admin/roles-and-permissions/"),
    ("audit log", "docs/admin/audit/"),
    ("detection rules", "docs/cli/rules/"),
    ("glossary", "docs/overview/glossary/"),
    ("mfa", "docs/admin/mfa/"),
    ("sso", "docs/admin/sso/"),
    ("scim", "docs/admin/scim/"),
    ("syslog", "docs/ingestion/forwarders/syslog/"),
    ("okta", "docs/ingestion/sources/okta-system/"),
    ("docker", "docs/getting-started/docker/"),
    ("redaction", "docs/transform/redaction/"),
    ("geoip", "docs/transform/geoip/"),
    ("backfill", "docs/ingestion/backfill/"),
    ("terraform", "docs/getting-started/aws-terraform/"),
    ("opentelemetry", "docs/ingestion/forwarders/opentelemetry/"),
    ("guardduty", "docs/ingestion/sources/aws-guardduty/"),
    ("sysmon", "docs/ingestion/sources/windows-sysmon/"),
    ("upgrading", "docs/operations/upgrading/"),
    ("backups", "docs/operations/backup-and-restore/"),
    ("sinks", "docs/detections/sinks/"),
    ("writing rules", "docs/detections/writing-rules/"),
    ("authenticat", "docs/admin/authentication/"),
    ("glossar", "docs/overview/glossary/"),
    ("limits", "docs/overview/limits/"),
    ("compare siem search with sql on a data lake", "compare/"),
    ("incident response", "docs/use-cases/incident-response/"),
    # Asked after the ranking was changed, to see what it still got wrong.
    ("sizing", "docs/getting-started/sizing/"),
    ("how do I share a dashboard", "docs/dashboards/sharing/"),
    ("playbook actions", "docs/respond/actions/"),
    ("what is the _audit index", "docs/system-indexes/audit/"),
    ("how do I validate my install", "docs/getting-started/validate/"),
    ("first seen rules", "docs/detections/first-seen-rules/"),
    ("how do I deduplicate alerts", "docs/detections/deduplication/"),
    ("attack coverage", "docs/detections/attack-coverage/"),
    ("how do I format an alert", "docs/detections/alert-formatting/"),
    ("retro hunt", "docs/detections/retro-hunt/"),
    ("what is a retro hunt", "docs/detections/retro-hunt/"),
    ("security hardening", "docs/operations/security-hardening/"),
    ("how do I plan capacity", "docs/operations/capacity-planning/"),
    ("how do I write a plugin", "docs/operations/plugins/"),
    ("what is the mcp server", "docs/ai/mcp/"),
    ("how do I create a service account", "docs/admin/service-accounts/"),
    ("how do I store secrets", "docs/admin/secrets/"),
    ("what is data scope", "docs/admin/data-scope/"),
    ("time ranges", "docs/query/time/"),
    ("boolean logic", "docs/query/boolean/"),
    ("aggregation functions", "docs/query/aggregations/"),
    ("cheat sheet", "docs/query/cheat-sheet/"),
    ("cookbook", "docs/query/cookbook/"),
    ("how do I export results", "docs/query/saved-and-jobs/"),
    ("deployment models", "docs/overview/deployment-models/"),
    ("what is the data model", "docs/overview/data-model/"),
    ("aws troubleshooting", "docs/getting-started/aws-troubleshooting/"),
    ("cloudformation", "docs/getting-started/aws-cloudformation/"),
    ("quick start", "docs/getting-started/local-quick-start/"),
    ("transform language", "docs/transform/script-language/"),
    ("how do I promote a rule", "docs/detections/staging-and-promotion/"),
    ("rule health", "docs/detections/rule-health/"),
    ("two-step sign-in", "docs/admin/mfa/"),
    ("how do I set up two-step sign-in", "docs/admin/mfa/"),
    ("scim provisioning", "docs/admin/scim/"),
    ("streaming rules", "docs/detections/streaming-and-scheduled/"),
    ("request limits", "docs/operations/request-limits/"),
    ("openapi", "docs/operations/openapi/"),
    ("how do I filter on a field", "docs/query/fields/"),
    ("how do I search for a phrase", "docs/query/search/"),
    ("alert response times", "docs/detections/alert-response-times/"),
    ("detection recall", "docs/detections/recall/"),
    ("chart types", "docs/dashboards/panels/"),
    ("reverse proxy", "docs/operations/tls/"),
    ("how do I run more than one process", "docs/operations/running-more-than-one/"),
    ("playbooks api", "docs/respond/api/"),
    ("reports api", "docs/reports/api/"),
    ("compliance api", "docs/compliance/api/"),
    ("how do I group alerts", "docs/detections/deduplication/"),
    ("what are rule types", "docs/detections/rule-types/"),
    ("self-monitoring", "docs/operations/health/"),
    ("how do I check past data against my rules", "docs/detections/retro-hunt/"),
    ("scalar functions", "docs/query/functions/"),
    ("subqueries", "docs/query/joins/"),
]

# The third table: one question for every page that the tables above do not name, the one a
# reader would type for it, taken from its title. With it every page of the site is the
# answer to a question, or one of the two answers, so a page that cannot be found by its own
# subject fails a test, and a new page needs a row here before the count of pages passes.
PAGES = [
    ("how do I ingest Amazon GuardDuty findings", "docs/ingestion/sources/aws-guardduty/"),
    ("how do I ingest AWS Aurora and RDS audit logs", "docs/ingestion/sources/aws-rdsaudit/"),
    ("how do I ingest AWS CloudWatch Logs", "docs/ingestion/sources/aws-cloudwatch/"),
    ("how do I ingest AWS Config logs", "docs/ingestion/sources/aws-config/"),
    ("how do I ingest AWS ECS container logs", "docs/ingestion/sources/aws-ecs/"),
    ("how do I ingest AWS EKS audit logs", "docs/ingestion/sources/aws-eksaudit/"),
    ("how do I ingest AWS Lambda logs", "docs/ingestion/sources/aws-lambda/"),
    ("how do I ingest AWS S3 server access logs", "docs/ingestion/sources/aws-s3access/"),
    ("how do I ingest AWS Security Hub findings", "docs/ingestion/sources/aws-securityhub/"),
    ("how do I ingest Azure Activity Log", "docs/ingestion/sources/azure-activity/"),
    ("how do I ingest Google Cloud audit logs", "docs/ingestion/sources/gcp-audit/"),
    ("how do I ingest Kubernetes audit log", "docs/ingestion/sources/k8s-audit/"),
    ("how do I ingest Lacework alerts", "docs/ingestion/sources/lacework-alerts/"),
    ("how do I ingest Lacework audit logs", "docs/ingestion/sources/lacework-audit/"),
    ("how do I ingest Wiz audit log", "docs/ingestion/sources/wiz-audit/"),
    ("how do I ingest Wiz issues", "docs/ingestion/sources/wiz-issues/"),
    ("how do I ingest 1Password events", "docs/ingestion/sources/1password-events/"),
    ("how do I ingest Auth0 logs", "docs/ingestion/sources/auth0-logs/"),
    ("how do I ingest Cisco Duo administrator activity", "docs/ingestion/sources/duo-admin/"),
    ("how do I ingest Cisco Duo authentication logs", "docs/ingestion/sources/duo-auth/"),
    ("how do I ingest Google Workspace activity", "docs/ingestion/sources/google-workspace/"),
    ("how do I ingest Google Workspace Alert Center", "docs/ingestion/sources/google-alerts/"),
    ("how do I ingest Microsoft Entra ID audit logs", "docs/ingestion/sources/entra-audit/"),
    ("how do I ingest Microsoft Entra ID sign-in logs", "docs/ingestion/sources/entra-signin/"),
    ("how do I ingest Microsoft Entra ID sign-in logs storage export",
     "docs/ingestion/sources/azure-signin/"),
    ("how do I ingest Teleport audit events", "docs/ingestion/sources/teleport-audit/"),
    ("how do I ingest GitHub audit log", "docs/ingestion/sources/github-audit/"),
    ("how do I ingest GitLab audit events", "docs/ingestion/sources/gitlab-audit/"),
    ("how do I ingest CrowdStrike Falcon Data Replicator",
     "docs/ingestion/sources/crowdstrike-fdr/"),
    ("how do I ingest CrowdStrike Falcon Event Streams",
     "docs/ingestion/sources/crowdstrike-events/"),
    ("how do I ingest Falco alerts", "docs/ingestion/sources/falco-alerts/"),
    ("how do I ingest Jamf audit events", "docs/ingestion/sources/jamf-audit/"),
    ("how do I ingest Jamf Pro computer inventory", "docs/ingestion/sources/jamf-inventory/"),
    ("how do I ingest Linux auditd", "docs/ingestion/sources/linux-auditd/"),
    ("how do I ingest Microsoft Defender Antivirus events",
     "docs/ingestion/sources/windows-defender/"),
    ("how do I ingest osquery results", "docs/ingestion/sources/osquery-results/"),
    ("how do I ingest OSSEC alerts", "docs/ingestion/sources/ossec-alerts/"),
    ("how do I ingest SentinelOne activities", "docs/ingestion/sources/sentinelone-activities/"),
    ("how do I ingest SentinelOne threats", "docs/ingestion/sources/sentinelone-threats/"),
    ("how do I ingest Sophos Central alerts", "docs/ingestion/sources/sophos-alerts/"),
    ("how do I ingest Sophos Central events", "docs/ingestion/sources/sophos-events/"),
    ("how do I ingest Syslog RFC 3164 logs", "docs/ingestion/sources/syslog-rfc3164/"),
    ("how do I ingest Syslog RFC 5424 logs", "docs/ingestion/sources/syslog-rfc5424/"),
    ("how do I ingest Wazuh alerts", "docs/ingestion/sources/wazuh-alerts/"),
    ("how do I ingest Windows Security event log", "docs/ingestion/sources/windows-security/"),
    ("how do I ingest Windows Sysmon logs", "docs/ingestion/sources/windows-sysmon/"),
    ("how do I ingest Amazon Route 53 Resolver query logs",
     "docs/ingestion/sources/aws-route53resolver/"),
    ("how do I ingest Apache HTTP Server access logs", "docs/ingestion/sources/apache-access/"),
    ("how do I ingest AWS Application Load Balancer access logs",
     "docs/ingestion/sources/aws-alb/"),
    ("how do I ingest AWS CloudFront access logs", "docs/ingestion/sources/aws-cloudfront/"),
    ("how do I ingest AWS Transit Gateway Flow Logs", "docs/ingestion/sources/aws-tgwflow/"),
    ("how do I ingest AWS VPC Flow Logs", "docs/ingestion/sources/aws-vpcflow/"),
    ("how do I ingest AWS WAF logs", "docs/ingestion/sources/aws-waf/"),
    ("how do I ingest Cloudflare DNS logs", "docs/ingestion/sources/cloudflare-dns/"),
    ("how do I ingest Cloudflare HTTP requests", "docs/ingestion/sources/cloudflare-http/"),
    ("how do I ingest Fastly request logs", "docs/ingestion/sources/fastly-http/"),
    ("how do I ingest Google Cloud VPC Flow Logs", "docs/ingestion/sources/gcp-vpcflow/"),
    ("how do I ingest nginx access logs", "docs/ingestion/sources/nginx-access/"),
    ("how do I ingest Suricata EVE", "docs/ingestion/sources/suricata-eve/"),
    ("how do I ingest Tailscale configuration audit logs",
     "docs/ingestion/sources/tailscale-audit/"),
    ("how do I ingest Tailscale network flow logs", "docs/ingestion/sources/tailscale-network/"),
    ("how do I ingest Zeek connection log", "docs/ingestion/sources/zeek-conn/"),
    ("how do I ingest Zeek DNS log", "docs/ingestion/sources/zeek-dns/"),
    ("how do I ingest Zeek HTTP log", "docs/ingestion/sources/zeek-http/"),
    ("how do I ingest Zeek notices", "docs/ingestion/sources/zeek-notice/"),
    ("how do I ingest Zeek TLS log", "docs/ingestion/sources/zeek-ssl/"),
    ("how do I ingest Atlassian organization audit log", "docs/ingestion/sources/atlassian-audit/"),
    ("how do I ingest Microsoft 365 unified audit log", "docs/ingestion/sources/m365-audit/"),
    ("how do I ingest Notion audit log", "docs/ingestion/sources/notion-audit/"),
    ("how do I ingest OpenAI audit logs", "docs/ingestion/sources/openai-audit/"),
    ("how do I ingest Slack audit logs", "docs/ingestion/sources/slack-audit/"),
    ("how do I ingest Snowflake access history", "docs/ingestion/sources/snowflake-access/"),
    ("how do I ingest Snowflake login history", "docs/ingestion/sources/snowflake-login/"),
    ("how do I ingest Snowflake query history", "docs/ingestion/sources/snowflake-query/"),
    ("how do I ingest Sublime Security audit log", "docs/ingestion/sources/sublime-audit/"),
    ("how do I ingest Sublime Security flagged message groups",
     "docs/ingestion/sources/sublime-messages/"),
    ("how do I ingest Custom CSV logs", "docs/ingestion/sources/custom-csv/"),
    ("how do I ingest Custom JSON logs", "docs/ingestion/sources/custom-json/"),
    ("how do I ingest Custom text logs", "docs/ingestion/sources/custom-text/"),
    ("query api endpoints", "docs/api/reference/query/"),
    ("saved queries api endpoints", "docs/api/reference/saved/"),
    ("indexes api endpoints", "docs/api/reference/indexes/"),
    ("connections api endpoints", "docs/api/reference/connections/"),
    ("collect and push api endpoints", "docs/api/reference/collect/"),
    ("rules, alerts and sinks api endpoints", "docs/api/reference/detections/"),
    ("translation api endpoints", "docs/api/reference/translate/"),
    ("cases api endpoints", "docs/api/reference/cases/"),
    ("compliance packs api endpoints", "docs/api/reference/compliance/"),
    ("health api endpoints", "docs/api/reference/health/"),
    ("usage api endpoints", "docs/api/reference/sysindex/"),
    ("sign-in and identity api endpoints", "docs/api/reference/auth/"),
    ("mcp endpoint", "docs/api/reference/mcp/"),
    ("status and home api endpoints", "docs/api/reference/core/"),
    ("intake api endpoints", "docs/api/reference/intake/"),
    ("lifecycle api endpoints", "docs/api/reference/lifecycle/"),
    ("entities api endpoints", "docs/api/reference/entities/"),
    ("dashboards api endpoints", "docs/api/reference/dashboards/"),
    ("contact", "about/"),
    ("benchmarks", "benchmarks/"),
    ("open source license", "open-source/"),
    ("product tour", "product/"),
    ("security use cases", "use-cases/"),
    ("trailgrep documentation", "docs/"),
    ("how it works", "docs/overview/how-it-works/"),
    ("boundaries and plug points", "docs/overview/boundaries/"),
    ("what is the security model", "docs/overview/security-model/"),
    ("how does trailgrep compare with other approaches", "docs/overview/comparison/"),
    ("getting started", "docs/getting-started/"),
    ("aws setup", "docs/getting-started/aws-setup/"),
    ("aws setup with the aws cli", "docs/getting-started/aws-manual-cli/"),
    ("upgrade and back up", "docs/getting-started/upgrade-and-backup/"),
    ("how does ingestion work", "docs/ingestion/"),
    ("source types", "docs/ingestion/sources/"),
    ("read logs from cloud storage", "docs/ingestion/storage/"),
    ("how do I read logs from amazon s3", "docs/ingestion/storage/amazon-s3/"),
    ("s3-compatible storage", "docs/ingestion/storage/s3-compatible/"),
    ("how do I read logs from google cloud storage",
     "docs/ingestion/storage/google-cloud-storage/"),
    ("how do I read logs from azure blob storage", "docs/ingestion/storage/azure-blob-storage/"),
    ("streams", "docs/ingestion/streams/"),
    ("how do I read from amazon kinesis", "docs/ingestion/streams/amazon-kinesis/"),
    ("amazon msk", "docs/ingestion/streams/amazon-msk/"),
    ("confluent cloud", "docs/ingestion/streams/confluent-cloud/"),
    ("redpanda", "docs/ingestion/streams/redpanda/"),
    ("cribl", "docs/ingestion/streams/cribl/"),
    ("guided setup of a connection", "docs/ingestion/connections/"),
    ("open-source collectors", "docs/ingestion/open-source-collectors/"),
    ("what are index rules", "docs/ingestion/index-rules/"),
    ("formats and compression", "docs/ingestion/formats/"),
    ("timestamps and event time", "docs/ingestion/timestamps/"),
    ("http push", "docs/ingestion/http-push/"),
    ("forwarders", "docs/ingestion/forwarders/"),
    ("elasticsearch-compatible", "docs/ingestion/forwarders/elastic/"),
    ("api pull collectors", "docs/ingestion/api-pull/"),
    ("replay and exactly-once", "docs/ingestion/replay/"),
    ("landed objects", "docs/ingestion/landed-objects/"),
    ("how do I add a custom source", "docs/ingestion/custom-sources/"),
    ("threat feeds", "docs/ingestion/threat-feeds/"),
    ("ingestion troubleshooting", "docs/ingestion/troubleshooting/"),
    ("rejected records", "docs/ingestion/rejected-records/"),
    ("source health", "docs/ingestion/source-health/"),
    ("transform and enrich", "docs/transform/"),
    ("transform steps", "docs/transform/steps/"),
    ("transform performance", "docs/transform/performance/"),
    ("query language", "docs/query/"),
    ("lookups and enrichment", "docs/query/lookups/"),
    ("indexes and the built-in indexes", "docs/query/indexes/"),
    ("query performance", "docs/query/performance/"),
    ("query limits and errors", "docs/query/errors/"),
    ("detections", "docs/detections/"),
    ("triage", "docs/triage/"),
    ("alerts", "docs/triage/alerts/"),
    ("compliance evidence", "docs/compliance/"),
    ("built-in indexes", "docs/system-indexes/"),
    ("what is the _usage index", "docs/system-indexes/usage/"),
    ("what is the _detections index", "docs/system-indexes/detections/"),
    ("operations", "docs/operations/"),
    ("production checklist", "docs/operations/production-checklist/"),
    ("server configuration", "docs/operations/configuration/"),
    ("which search engines are supported", "docs/operations/search-engines/"),
    ("logs", "docs/operations/logs/"),
    ("usage and cost", "docs/operations/usage-and-cost/"),
    ("mcp and ai security operations", "docs/ai/"),
    ("tools", "docs/ai/tools/"),
    ("skills", "docs/ai/skills/"),
    ("safety", "docs/ai/safety/"),
    ("api", "docs/api/"),
    ("api authentication", "docs/api/authentication/"),
    ("api errors", "docs/api/errors/"),
    ("paging", "docs/api/paging/"),
    ("rate limits", "docs/api/rate-limits/"),
    ("idempotency and safe retries", "docs/api/idempotency/"),
    ("rest api reference", "docs/api/reference/"),
    ("command line", "docs/cli/"),
    ("collect logs", "docs/cli/collect/"),
    ("alerts, cases and sinks", "docs/cli/alerts/"),
    ("lookup tables, users and api keys", "docs/cli/admin/"),
    ("mcp, benchmarks and completion", "docs/cli/tools/"),
    ("command reference", "docs/cli/reference/"),
    ("sdk worked examples", "docs/sdk/examples/"),
    ("detection engineering", "docs/use-cases/detection-engineering/"),
    ("siem augmentation", "docs/use-cases/siem-augmentation/"),
    ("primary siem for a small team", "docs/use-cases/primary-siem/"),
    ("cloud audit and compliance evidence", "docs/use-cases/compliance-and-audit/"),
    ("insider and saas activity review", "docs/use-cases/insider-and-saas-activity/"),
    ("splunk offload", "docs/use-cases/splunk-offload/"),
    ("ai agent investigations", "docs/use-cases/ai-agent-investigations/"),
    ("send alerts to a webhook", "docs/detections/sinks/webhook/"),
    ("send alerts to jira", "docs/detections/sinks/jira/"),
    ("send alerts to microsoft teams", "docs/detections/sinks/teams/"),
    ("send alerts by email", "docs/detections/sinks/email/"),
    ("send alerts to opsgenie", "docs/detections/sinks/opsgenie/"),
    ("send alerts to splunk hec", "docs/detections/sinks/splunk_hec/"),
    ("send alerts to tines", "docs/detections/sinks/tines/"),
    ("send alerts to torq", "docs/detections/sinks/torq/"),
    ("open a github issue for an alert", "docs/detections/sinks/github/"),
    ("send alerts to amazon sns", "docs/detections/sinks/sns/"),
    ("write alerts to object storage", "docs/detections/sinks/objstore/"),
    ("send alerts as syslog or cef", "docs/detections/sinks/syslog/"),
    ("incident response for a suspected account takeover", "docs/siem/security-incident-response/"),
    ("siem logging guide", "docs/siem/siem-logging/"),
    ("build an open-source siem lab", "docs/siem/open-source-siem-lab/"),
    ("siem detection engineering", "docs/siem/siem-detection-engineering/"),
    ("cloud siem architecture", "docs/siem/cloud-siem-architecture/"),
    ("which logs can a siem and an observability platform share",
     "docs/siem/security-and-observability/"),
    ("investigate a phishing email", "docs/siem/email-investigation/"),
    ("investigate suspicious outbound traffic", "docs/siem/network-siem-investigation/"),
    ("privileged access audit", "docs/siem/privileged-access-audit/"),
    ("investigate s3 downloads with cloudtrail", "docs/siem/aws-siem-cloudtrail/"),
    ("entra sign-ins missing in microsoft sentinel", "docs/siem/microsoft-sentinel-and-azure/"),
    ("who created a service account key", "docs/siem/google-secops-audit/"),
    ("verify ai soc triage", "docs/siem/ai-soc-triage/"),
    ("evaluate ai soc triage against human review", "docs/siem/ai-soc-evaluation/"),
    ("ai agent audit logs", "docs/siem/ai-agent-audit-logs/"),
    ("trace a service account action to an ai agent", "docs/siem/ai-agent-identity/"),
    ("mcp security checks", "docs/siem/mcp-security/"),
    ("detect indirect prompt injection", "docs/siem/prompt-injection-detection/"),
    ("ai incident response", "docs/siem/ai-incident-response/"),
    ("shadow ai detection", "docs/siem/shadow-ai-detection/"),
    ("llm data leakage", "docs/siem/llm-data-leakage/"),
    ("rag security", "docs/siem/rag-security/"),
    ("how to choose a siem", "docs/siem/choosing-a-siem/"),
    ("event correlation in a next-gen siem", "docs/siem/next-gen-siem/"),
    ("gartner magic quadrant for siem", "docs/siem/siem-magic-quadrant/"),
    ("siem migration reconciliation", "docs/siem/siem-migration-reconciliation/"),
    ("migrate a splunk spl search", "docs/siem/splunk-search-migration/"),
    ("which github repositories can a coding agent read", "docs/siem/github-coding-agent-access/"),
    ("gitlab pipeline changed by a coding agent", "docs/siem/gitlab-agent-pipeline/"),
    ("did an ai agent open a kubernetes exec session", "docs/siem/kubernetes-agent-permissions/"),
    ("lambda timeouts and cold starts", "docs/siem/lambda-agent-tools/"),
    ("powershell launches by desktop ai agents", "docs/siem/windows-ai-agent-processes/"),
    ("what can an ai app read in a private slack channel", "docs/siem/slack-ai-app-access/"),
    ("notion ai connector access", "docs/siem/notion-ai-connector/"),
    ("external google drive links in ai meeting notes", "docs/siem/google-drive-ai-sharing/"),
    ("did a microsoft 365 agent send an email", "docs/siem/microsoft-365-agent-mail/"),
    ("which snowflake columns did an ai assistant read", "docs/siem/snowflake-ai-query-audit/"),
    ("ai app oauth grants in okta", "docs/siem/okta-ai-oauth-grants/"),
    ("ai agent credential rotation in entra", "docs/siem/entra-agent-credentials/"),
    ("ai agent access to 1password vault items", "docs/siem/1password-agent-vault/"),
    ("ai agent ssh session in teleport", "docs/siem/teleport-ai-sessions/"),
    ("isolate an ai agent host with tailscale", "docs/siem/tailscale-agent-network/"),
    ("who changed the openai api key", "docs/siem/openai-agent-key-audit/"),
    ("bedrock request appears twice in cloudtrail", "docs/siem/bedrock-agent-cloudtrail/"),
    ("missing vertex ai audit logs", "docs/siem/vertex-ai-audit-logs/"),
    ("guardduty flagged ec2 credentials", "docs/siem/guardduty-agent-credentials/"),
    ("did an ai agent request get past cloudflare", "docs/siem/cloudflare-ai-agent-requests/"),
    ("siem use cases", "docs/siem/siem-use-cases/"),
    ("does a small business need a siem", "docs/siem/siem-for-small-business/"),
    ("siem implementation plan", "docs/siem/siem-implementation-plan/"),
    ("how do I calculate siem roi", "docs/siem/siem-roi/"),
    ("threat hunting with a siem", "docs/siem/threat-hunting-with-siem/"),
    ("siem correlation rules", "docs/siem/siem-correlation-rules/"),
    ("test sigma rules after conversion", "docs/siem/sigma-rules-siem/"),
    ("reduce siem false positives", "docs/siem/siem-false-positives/"),
    ("reduce soc alert fatigue", "docs/siem/soc-alert-fatigue/"),
    ("integrate threat intelligence into a siem", "docs/siem/threat-intelligence-integration/"),
    ("retroactive threat hunting", "docs/siem/retroactive-threat-hunting/"),
    ("soc metrics", "docs/siem/soc-metrics/"),
    ("soc shift handoff template", "docs/siem/soc-shift-handoff/"),
    ("siem alert triage", "docs/siem/siem-alert-triage/"),
    ("write incident response playbooks", "docs/siem/incident-response-playbooks/"),
    ("investigate an impossible travel alert", "docs/siem/impossible-travel-alerts/"),
    ("password spraying detection", "docs/siem/password-spraying-detection/"),
    ("mfa fatigue detection", "docs/siem/mfa-fatigue-detection/"),
    ("business email compromise", "docs/siem/business-email-compromise/"),
    ("insider threat checks during offboarding", "docs/siem/insider-threat-offboarding/"),
    ("suspicious oauth consent grant", "docs/siem/oauth-consent-investigation/"),
    ("ransomware early warning signs", "docs/siem/ransomware-early-warning/"),
    ("dns tunneling detection", "docs/siem/dns-tunneling-detection/"),
    ("data exfiltration detection", "docs/siem/data-exfiltration-detection/"),
    ("windows event 4625", "docs/siem/windows-event-4625/"),
    ("audit sudo commands on linux", "docs/siem/linux-sudo-audit/"),
    ("cloudtrail log tampering", "docs/siem/cloudtrail-log-tampering/"),
    ("audit an s3 bucket for public access", "docs/siem/s3-public-access-audit/"),
    ("which siem log sources should I onboard first", "docs/siem/siem-log-sources/"),
    ("size a siem for peak events per second", "docs/siem/siem-eps-sizing/"),
    ("how much storage does siem retention need", "docs/siem/siem-storage-retention/"),
    ("log normalization", "docs/siem/log-normalization/"),
    ("send syslog to a siem", "docs/siem/syslog-to-siem/"),
    ("redact sensitive logs", "docs/siem/sensitive-log-redaction/"),
    ("verify log integrity", "docs/siem/log-integrity/"),
    ("prepare siem audit evidence", "docs/siem/siem-audit-evidence/"),
    ("siem high availability", "docs/siem/siem-high-availability/"),
    ("test siem access control", "docs/siem/siem-access-control/"),
    ("measure log ingestion latency", "docs/siem/log-ingestion-latency/"),
    ("why did logs stop arriving in my siem", "docs/siem/siem-missing-logs/"),
    ("siem disaster recovery test", "docs/siem/siem-disaster-recovery/"),
]

# Two pages answer these equally well, a guide and its reference or a guide and an article
# on the same subject: the first result must be one of the two, and the other must follow
# among the first three.
EITHER = [
    ("siem", ("docs/siem/", "docs/siem/what-is-siem/")),
    ("what is a legal hold", ("docs/admin/data-lifecycle/", "docs/cli/search/")),
    ("what is detection as code",
     ("docs/detections/detection-as-code/", "docs/siem/detection-as-code/")),
    ("detection as code", ("docs/detections/detection-as-code/", "docs/siem/detection-as-code/")),
    ("how do I redact sensitive fields",
     ("docs/transform/redaction/", "docs/siem/sensitive-log-redaction/")),
    ("rule packs", ("docs/detections/rule-packs/", "docs/api/reference/rulepacks/")),
    ("dashboards", ("docs/dashboards/", "docs/api/reference/dashboards/")),
    ("lookup tables", ("docs/transform/lookup-tables/", "docs/api/reference/lookups/")),
    ("scheduled reports", ("docs/reports/", "docs/api/reference/reports/")),
    ("migrate splunk searches", ("docs/query/migrating/", "docs/siem/splunk-search-migration/")),
    ("threat hunting", ("docs/use-cases/threat-hunting/", "docs/siem/threat-hunting-with-siem/")),
    ("trailgrep engine repair", ("docs/cli/server/", "docs/cli/reference/")),
    ("trailgrep doctor", ("docs/cli/server/", "docs/cli/reference/")),
    ("how to upgrade trailgrep",
     ("docs/operations/upgrading/", "docs/getting-started/upgrade-and-backup/")),
    ("upgrade", ("docs/operations/upgrading/", "docs/getting-started/upgrade-and-backup/")),
    ("how to write a detection rule", ("docs/detections/writing-rules/", "docs/cli/rules/")),
    ("threat intelligence",
     ("docs/transform/threat-intelligence/", "docs/siem/threat-intelligence-integration/")),
    ("what are entities", ("docs/triage/entities/", "docs/api/reference/entities/")),
    # Two pages that both answer the question were a few points apart, or level, and new
    # text on either of them would have turned them round.
    ("why is my search slow", ("docs/query/performance/", "docs/overview/fast-queries/")),
    ("how are users and roles managed",
     ("docs/admin/roles-and-permissions/", "docs/api/reference/admin/")),
    ("how do I delete old data",
     ("docs/operations/retention-and-deletion/", "docs/admin/data-lifecycle/")),
    ("what is a rule pack", ("docs/detections/rule-packs/", "docs/api/reference/rulepacks/")),
    ("how do I open a case", ("docs/triage/cases/", "docs/api/reference/cases/")),
    ("ai analyst", ("docs/ai/ai-analyst/", "docs/api/reference/agent/")),
    ("how do I load demo data", ("docs/getting-started/demo-data/", "docs/api/reference/demo/")),
    ("how do I write a compliance pack",
     ("docs/compliance/packs/", "docs/api/reference/compliance/")),
    ("detection as code from a failing test",
     ("docs/siem/detection-as-code/", "docs/detections/detection-as-code/")),
    ("measure mitre att&ck coverage",
     ("docs/siem/mitre-attack-coverage/", "docs/detections/attack-coverage/")),
    ("response playbooks api endpoints", ("docs/api/reference/playbooks/", "docs/respond/")),
    ("ai analyst api endpoints", ("docs/api/reference/agent/", "docs/ai/ai-analyst/")),
    ("rule packs api endpoints", ("docs/api/reference/rulepacks/", "docs/detections/rule-packs/")),
    ("demo data api endpoints", ("docs/api/reference/demo/", "docs/getting-started/demo-data/")),
    ("administration api endpoints", ("docs/api/reference/admin/", "docs/admin/")),
    ("scheduled reports api endpoints", ("docs/api/reference/reports/", "docs/reports/")),
    ("lookup tables api endpoints",
     ("docs/api/reference/lookups/", "docs/transform/lookup-tables/")),
    ("open-source security data lake", ("", "docs/overview/security-data-lake/")),
    ("response playbooks", ("docs/respond/", "docs/api/reference/playbooks/")),
    ("administration", ("docs/admin/", "docs/api/reference/admin/")),
    ("use cases", ("docs/use-cases/", "use-cases/")),
    # How-to questions with two answers. The page that is named for the thing comes before
    # the page that has a part on the action: "Rate limits" says what a caller meets and
    # "Request limits" how to set them, and a reader who asks how to set the rate limits
    # finds both at the top. The others are answered in two places of the documentation.
    ("how do I set the rate limits", ("docs/api/rate-limits/", "docs/operations/request-limits/")),
    ("how do I keep threat feeds fresh",
     ("docs/ingestion/threat-feeds/", "docs/transform/threat-intelligence/")),
    ("how do I rotate the secret key", ("docs/admin/secrets/", "docs/operations/configuration/")),
    ("how do I measure detection latency",
     ("docs/overview/detection-engine/", "docs/detections/streaming-and-scheduled/")),
    ("how do I check detection rules in ci",
     ("docs/cli/rules/", "docs/detections/detection-as-code/")),
    ("how do I install a compliance pack as a scheduled report",
     ("docs/api/reference/compliance/", "docs/compliance/api/")),
    ("how do I use a lookup table at ingest",
     ("docs/transform/lookup-tables/", "docs/api/reference/lookups/")),
    ("how do I mask a field", ("docs/admin/roles-and-permissions/", "docs/admin/data-scope/")),
    ("compare trailgrep with a siem", ("docs/overview/comparison/", "compare/")),
]

# The fourth table: how to do one thing, an action or a setting, and the page that tells
# how, which must be the first result. The answer is a part of a page more often than a
# page: a heading, or a clause of the description, which lists what the page is for. "how
# do I set retention" used to give a guide for small teams first, for its heading "8. Set
# retention, access and backup", before the page on retention. The first half was written
# while the rule was made; the second half, from "rebuild an index", was written from the
# headings and descriptions of other pages before any rule was tried on it.
HOW_TO = [
    ("how do I set retention", "docs/operations/retention-and-deletion/"),
    ("how do I change the retention period", "docs/operations/retention-and-deletion/"),
    ("how do I choose a retention period", "docs/operations/retention-and-deletion/"),
    ("how do I delete an index", "docs/operations/retention-and-deletion/"),
    ("how do I turn on two-step sign-in", "docs/admin/mfa/"),
    ("how do I reset a lost authenticator", "docs/admin/mfa/"),
    ("how do I rotate the encryption key", "docs/admin/secrets/"),
    ("how do I create the first administrator", "docs/admin/authentication/"),
    ("how do I set up sso with okta", "docs/admin/sso/"),
    ("how do I install a rule pack", "docs/detections/rule-packs/"),
    ("how do I upgrade a rule pack", "docs/detections/rule-packs/"),
    ("how do I change the profile of a source", "docs/ingestion/index-profiles/"),
    ("how do I limit a backfill to a time range", "docs/ingestion/backfill/"),
    ("how do I fix events at the wrong time", "docs/ingestion/timestamps/"),
    ("how do I save a query", "docs/query/saved-and-jobs/"),
    ("how do I run a long query as a job", "docs/query/saved-and-jobs/"),
    ("how do I check a query without running it", "docs/query/saved-and-jobs/"),
    ("how do I make a slow query fast", "docs/query/performance/"),
    ("how do I set the scan limit", "docs/query/performance/"),
    ("how do I make a rule run as a stream", "docs/detections/streaming-and-scheduled/"),
    ("how do I fix a slow rule", "docs/detections/rule-health/"),
    ("how do I fix a rule with errors", "docs/detections/rule-health/"),
    ("how do I close an alert", "docs/triage/alerts/"),
    ("how do I delete a case", "docs/triage/cases/"),
    ("how do I choose a chart", "docs/dashboards/panels/"),
    ("how do I keep a dashboard fast", "docs/dashboards/building/"),
    ("how do I verify the webhook signature", "docs/detections/sinks/webhook/"),
    ("how do I change the webhook body", "docs/detections/sinks/webhook/"),
    ("how do I choose a redaction mode", "docs/transform/redaction/"),
    ("how do I add the geoip database", "docs/transform/geoip/"),
    ("how do I create a key for an agent", "docs/ai/mcp/"),
    ("how do I change the entity weights", "docs/triage/entities/"),
    ("how do I set up the s3 notification", "docs/ingestion/storage/amazon-s3/"),
    ("how do I create a read-only sas token", "docs/ingestion/storage/azure-blob-storage/"),
    ("how do I use my own rates", "docs/operations/usage-and-cost/"),
    ("how do I connect my monitoring system", "docs/operations/health/"),
    ("how do I change an index rule", "docs/ingestion/index-rules/"),
    ("how do I replay rejected records", "docs/ingestion/rejected-records/"),
    ("how do I set the cadence of a source", "docs/ingestion/source-health/"),
    ("how do I place a legal hold", "docs/admin/data-lifecycle/"),
    ("how do I set an ingest budget", "docs/admin/data-lifecycle/"),
    ("how do I choose the deduplication period", "docs/detections/deduplication/"),
    ("how do I run the rule tests", "docs/detections/testing-rules/"),
    ("how do I write my own skill", "docs/ai/skills/"),
    ("how do I configure the pagerduty sink", "docs/detections/sinks/pagerduty/"),
    ("how do I move a deployment to the chunk engine", "docs/operations/chunk-engine/"),
    ("how do I start a playbook from a template", "docs/respond/"),
    ("how do I rebuild an index from the lake", "docs/overview/security-data-lake/"),
    ("how do I remove the demo data", "docs/getting-started/demo-data/"),
    ("how do I load sample data in docker", "docs/getting-started/docker/"),
    ("how do I create the hmac key", "docs/ingestion/storage/google-cloud-storage/"),
    ("how do I connect a google cloud storage bucket",
     "docs/ingestion/storage/google-cloud-storage/"),
    ("how do I set up guardduty", "docs/ingestion/sources/aws-guardduty/"),
    ("how do I set up the okta system log", "docs/ingestion/sources/okta-system/"),
    ("how do I set up windows sysmon", "docs/ingestion/sources/windows-sysmon/"),
    ("how do I run a reader on the server", "docs/ingestion/streams/"),
    ("how do I encrypt the connection to kafka", "docs/ingestion/streams/kafka/"),
    ("how do I send from cribl to s3", "docs/ingestion/streams/cribl/"),
    ("how do I keep landed objects in my own bucket", "docs/ingestion/landed-objects/"),
    ("how do I read the notification queue", "docs/ingestion/troubleshooting/"),
    ("how do I run my own code in a transform", "docs/transform/steps/"),
    ("how do I compare numbers and text", "docs/query/fields/"),
    ("how do I group by hour of the day", "docs/query/time/"),
    ("how do I write a regular expression", "docs/query/regex/"),
    ("how do I extract one value", "docs/query/regex/"),
    ("how do I filter by the result of another query", "docs/query/joins/"),
    ("how do I keep only rows without a match", "docs/query/joins/"),
    ("how do I add columns with lookup", "docs/query/lookups/"),
    ("how do I save a rule", "docs/detections/writing-rules/"),
    ("how do I find the rules that need tuning", "docs/detections/tuning-and-exceptions/"),
    ("how do I test a sink", "docs/detections/sinks/"),
    ("how do I configure the slack sink", "docs/detections/sinks/slack/"),
    ("how do I close an opsgenie alert on resolve", "docs/detections/sinks/opsgenie/"),
    ("how do I filter sns messages by attribute", "docs/detections/sinks/sns/"),
    ("how do I take ownership of a dashboard", "docs/dashboards/sharing/"),
    ("how do I restore a backup", "docs/operations/backup-and-restore/"),
    ("how do I connect my scim provider", "docs/admin/scim/"),
    ("how do I configure the ai analyst", "docs/ai/ai-analyst/"),
    ("how do I read a whole list from the api", "docs/api/paging/"),
    ("how do I install the python sdk", "docs/sdk/"),
    ("how do I test my own code without a server", "docs/sdk/examples/"),
    ("how do I choose where trailgrep runs", "docs/getting-started/aws-setup/"),
    ("how do I check my size after a week", "docs/getting-started/sizing/"),
    ("how do I delete matching events from the terminal", "docs/cli/search/"),
    ("how do I use an idempotency key", "docs/api/idempotency/"),
    ("how do I read the rate headers", "docs/api/rate-limits/"),
    ("how do I change the sign-in settings", "docs/admin/authentication/"),
    ("how do I set the session lifetime", "docs/admin/authentication/"),
    ("how do I set an expiry on an api key", "docs/admin/api-keys/"),
    ("how do I limit an api key to a network range", "docs/admin/api-keys/"),
    ("how do I revoke an api key", "docs/admin/api-keys/"),
    ("how do I set a daily cap for a connection", "docs/admin/data-lifecycle/"),
    ("how do I pause ingestion when the budget is used up", "docs/admin/data-lifecycle/"),
    ("how do I set a server setting", "docs/operations/configuration/"),
    ("how do I review settings before production", "docs/operations/configuration/"),
    ("how do I write a restriction filter", "docs/admin/roles-and-permissions/"),
    ("how do I delete a role", "docs/admin/roles-and-permissions/"),
    ("how do I map provider groups to roles", "docs/admin/sso/"),
    ("how do I set up entra id for single sign-on", "docs/admin/sso/"),
    ("how do I choose the indexes for a query", "docs/query/indexes/"),
]

# The name of an error, a setting, a variable or a metric, and a page that defines it. The
# index holds the words of a page, not which page defines a name, so every page that writes
# the name is a result of equal rank: the defining page must be among the first three.
NAMES = [
    ("job_elsewhere", "docs/query/errors/"),
    ("scope_conflict", "docs/query/errors/"),
    ("csrf_failed", "docs/api/errors/"),
    ("search_max_concurrent", "docs/operations/configuration/"),
    ("TRAILGREP_CHUNK_UNACKED_SECONDS", "docs/operations/chunk-engine/"),
    ("TRAILGREP_CHUNK_RECEIPTS", "docs/operations/chunk-engine/"),
    ("trailgrep_writer_unsettled_publication_seconds", "docs/operations/metrics/"),
]

# The title of this page is the question itself, so its question words are not filler:
# without them the question is the one word "siem", which the hub of the guides answers.
THE_TITLE_IS_THE_QUESTION = ("what is a SIEM", "what is siem", "What is SIEM?")

# Questions as a reader writes them: with the apostrophe of "what's", with a sign in the
# middle of a name, and with the dashes or the underscore that a name has in a
# configuration file. Each used to find nothing, or pages that only mention the name.
AS_WRITTEN = [
    ("what's a SIEM", "docs/siem/what-is-siem/"),
    ("what\u2019s a SIEM?", "docs/siem/what-is-siem/"),
    ("whats a siem", "docs/siem/what-is-siem/"),
    ("ATT&CK coverage", "docs/detections/attack-coverage/"),
    ("att&ck", "docs/detections/attack-coverage/"),
    ("aws-cloudtrail", "docs/ingestion/sources/aws-cloudtrail/"),
    ("okta-system", "docs/ingestion/sources/okta-system/"),
    ("splunk_hec", "docs/detections/sinks/splunk_hec/"),
    ("what-is-siem", "docs/siem/what-is-siem/"),
    ("s3-compatible", "docs/ingestion/storage/s3-compatible/"),
]

EMPTY = ["", "   ", "?", "...", "\t\n", "!?", "-"]
ONLY_FILLER = ["how do I", "what is the", "of the", "where", "the"]
AWKWARD = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", ".*", "c.*trail",
           "cloudtrail)", "(cloudtrail", "\"cloudtrail\"", "CloudTrail?!", "back\\slash", "\\",
           "[a-z]+", "^$", "a&b", "%00", "100%", "'; drop table pages; --", "{{7*7}}", "${x}",
           "constructor", "__proto__", "hasOwnProperty", "toString", "\u00fcn\u00efc\u00f6d\u00e9",
           "\u0000", "\u65e5\u5fd7", "a/b/c", "useridentity.arn", "s3://bucket/key"]


def run_node(payload, script=SCRIPT):
    # The limit is only there to end a search that never returns: some calls ask many
    # hundred questions, which takes seconds, and much longer on a machine that is busy.
    completed = subprocess.run([NODE, "-e", script], input=json.dumps(payload),
                               capture_output=True, text=True, timeout=600, cwd=lib.REPO)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


@pytest.fixture(scope="module")
def real_index(tmp_path_factory):
    real = os.path.join(lib.REPO, "docs", "site")
    if not os.path.isdir(real):
        pytest.skip("docs/site has not been written yet")
    built = lib.build(tmp_path_factory.mktemp("real"), real, write=False, allow_broken_links=True)
    return json.loads(built.files["search-index.json"].decode("utf-8"))


@pytest.fixture(scope="module")
def answers(real_index):
    queries = [question for question, _page in
               FAILED_BEFORE + RIGHT_BEFORE + TERMS + FIRST + PAGES + EITHER + NAMES + AS_WRITTEN
               + HOW_TO]
    queries += ["syntax zzzz", "zzzz", "legal zzzz", "restore backup zzzz", "zzzz qqqq backup"]
    queries += ["script alert 1 script", "c trail", "a b", "I can't sign in", "sign in",
                "I don't see my logs", "I see my logs"]
    queries += EMPTY + ONLY_FILLER + AWKWARD
    return run_node({"index": real_index, "queries": queries})["found"]


@pytest.mark.parametrize("question,page", FAILED_BEFORE)
def test_a_question_finds_the_page_that_answers_it(answers, question, page):
    assert page in answers[question][:3], (question, answers[question][:5])


@pytest.mark.parametrize("question,page", RIGHT_BEFORE)
def test_a_question_that_was_answered_still_is(answers, question, page):
    assert page in answers[question][:3], (question, answers[question][:5])


@pytest.mark.parametrize("term,page", TERMS)
def test_a_search_for_a_term_keeps_its_first_result(answers, term, page):
    assert answers[term][0] == page, (term, answers[term][:5])


def test_the_article_on_cloudtrail_follows_the_page_named_for_it(answers):
    assert "docs/siem/aws-siem-cloudtrail/" in answers["cloudtrail"][:3], answers["cloudtrail"][:5]


@pytest.mark.parametrize("question,page", FIRST + PAGES)
def test_the_page_a_reader_wants_is_the_first_result(answers, question, page):
    assert answers[question][:1] == [page], (question, answers[question][:5])


@pytest.mark.parametrize("question,page", HOW_TO)
def test_a_how_to_question_finds_the_page_that_tells_how(answers, question, page):
    assert answers[question][:1] == [page], (question, answers[question][:5])


def test_the_how_to_table_asks_about_settings_and_about_actions():
    questions = [question for question, _page in HOW_TO]
    assert len(questions) >= 60 and len(set(questions)) == len(questions)
    assert all(question.startswith("how do I ") for question in questions)
    settings = [question for question in questions
                if question.split()[3] in ("set", "change", "choose", "configure", "limit")]
    assert len(settings) >= 20, "questions about a setting"
    assert len(set(page for _question, page in HOW_TO)) >= 50, "pages that answer"


@pytest.mark.parametrize("question,page", AS_WRITTEN)
def test_a_question_is_read_as_a_reader_writes_it(answers, question, page):
    assert answers[question][:1] == [page], (question, answers[question][:5])


def test_a_word_joined_with_an_apostrophe_is_read_without_its_ending(answers):
    assert answers["I can't sign in"] == answers["sign in"], "\"can't\" is no word of its own"
    assert answers["I don't see my logs"][:1] == answers["I see my logs"][:1] != []


def test_every_page_has_a_question(real_index):
    """A page is in the table when a question names it as the first result or as one of two
    that answer equally well. A new page gets a row in PAGES: the question a reader would
    type for it, taken from its title."""
    named = set(page for _question, page in FIRST + PAGES)
    named |= set(page for _question, pages in EITHER for page in pages)
    site = set(page["u"] for page in real_index["pages"])
    assert sorted(site - named) == [], "pages without a question in the table"
    assert sorted(named - site) == [], "the table names pages that the site does not have"


@pytest.mark.parametrize("question,pages", EITHER)
def test_one_of_two_pages_that_answer_equally_well_is_first(answers, question, pages):
    assert answers[question][:1] and answers[question][0] in pages, (question, answers[question][:5])
    assert set(pages) <= set(answers[question][:3]), (question, answers[question][:5])


@pytest.mark.parametrize("name,page", NAMES)
def test_a_name_finds_the_page_that_defines_it(answers, name, page):
    assert page in answers[name][:3], (name, answers[name][:5])


def test_the_table_has_sixty_questions_and_none_twice():
    strict = [question for question, _page in FIRST + PAGES + EITHER]
    assert len(strict) >= 60, len(strict)
    assert len(set(question.lower() for question in strict)) == len(strict)
    kinds = {"what is": 0, "how do i": 0, " vs ": 0}
    for question in strict:
        for kind in kinds:
            kinds[kind] += kind in question.lower()
    assert kinds["what is"] >= 10 and kinds["how do i"] >= 20 and kinds[" vs "] >= 5, kinds
    assert sum(" " not in question for question in strict) >= 20, "questions of one word"


def other_ways(question, words):
    """The same question with other question words around it, by the name of each way."""
    bare = " ".join(words)
    return {"only the words": bare, "in capitals": question.upper(),
            "how do I": "how do I %s?" % bare, "what is": "what is %s" % bare,
            "can you tell me": "can you tell me about %s" % bare,
            "where can I find": "Where can I find %s?" % bare,
            "please show me": "please show me the %s" % bare}


def test_a_question_asked_in_other_words_has_the_same_answer(real_index):
    table = [(question, (page,)) for question, page in FIRST
             if question not in THE_TITLE_IS_THE_QUESTION] + EITHER
    asked = run_node({"asked": [question for question, _pages in table]})["asked"]
    ways = {question: other_ways(question, asked[question]) for question, _pages in table}
    queries = sorted(set(query for each in ways.values() for query in each.values()))
    found = run_node({"index": real_index, "queries": queries})["found"]
    wrong = [(question, way, query, found[query][:2])
             for question, pages in table for way, query in sorted(ways[question].items())
             if found[query][:1] == [] or found[query][0] not in pages]
    assert wrong == [], wrong
    assert len(queries) > 500, "the table is asked in several hundred ways"


ORDER_SCRIPT = """
const s = require('./site/assets/js/20-search.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = Object.create(null);
for (const q of input.queries) {
  out[q] = s.search(input.index, q, 12).map(r => [r.page.u, r.score]);
}
process.stdout.write(JSON.stringify(out));
"""


def test_the_order_of_the_words_changes_nothing(real_index):
    """The same words in another order are the same question: every page gets the same
    score, so the results are the same pages in the same order. Each question of the tables
    is typed backwards and with its first word last, question words included. It used to
    lose its answer to the second or third place in 7 of 132 cases."""
    questions = [question for question, _page in FIRST + PAGES + EITHER + HOW_TO]
    orders = {}
    for question in questions:
        words = question.split()
        if len(words) > 1:
            orders[question] = [" ".join(reversed(words)), " ".join(words[1:] + words[:1])]
    said = {"why is my search slow": "slow search why", "how do I set up alerts to slack":
            "slack alerts set up how", "what is a SIEM": "SIEM what is",
            "how do I set retention": "retention set how"}
    queries = sorted(set(orders) | set(query for each in orders.values() for query in each)
                     | set(said) | set(said.values()))
    found = run_node({"index": real_index, "queries": queries}, ORDER_SCRIPT)
    wrong = [(question, query, found[question][:2], found[query][:2])
             for question in sorted(orders) for query in orders[question]
             if found[query] != found[question]]
    assert wrong == [], wrong[:5]
    assert sum(len(each) for each in orders.values()) > 900, "the tables in two other orders"
    for question, other in sorted(said.items()):
        assert found[other][:1] == found[question][:1] != [], (question, other)


# A first place must not hang on a hair. Every new page changes how many pages have each
# word, and with that how much the word counts: fifty pages more moved the lead of a first
# result by up to seven hundredths of its score. Below a twentieth a question is not found
# by what its page is about: it gets a more exact question, or a row in EITHER when two
# pages answer it. A higher bar would refuse rows that are first for a plain reason, the
# lowest of which lead by a twelfth.
LEAD = 0.05
# How many pages the site gains in the test below: about an eighth more than it has.
NEW_PAGES = 50


def strict_questions():
    return sorted(set(question for question, _page in TERMS + FIRST + PAGES + HOW_TO + AS_WRITTEN))


def test_no_answer_is_first_by_a_hair(real_index):
    found = run_node({"index": real_index, "queries": strict_questions()}, ORDER_SCRIPT)
    close = [(question, found[question][:2]) for question in strict_questions()
             if len(found[question]) > 1
             and found[question][0][1] - found[question][1][1] < LEAD * found[question][0][1]]
    assert close == [], close[:5]


def grown(index, text_of):
    """The index with NEW_PAGES pages more, under titles that no question asks for."""
    more = [{"u": "docs/new/page-%d/" % number, "t": "Qqqq %d" % number, "s": "New", "d": "",
             "h": [], "x": text_of(number)} for number in range(NEW_PAGES)]
    return {"v": index["v"], "pages": index["pages"] + more}


def test_new_pages_change_no_first_answer(real_index, answers):
    """New documentation must not turn a table round: the site gains fifty empty pages, which
    makes every word rarer by a share that differs from word to word, and then fifty pages
    that repeat the text of pages it has, which makes their words more common."""
    def repeated(number):
        page = real_index["pages"][(number * 8 + 3) % len(real_index["pages"])]
        text = [page["t"], page["d"], page["x"]] + [heading[0] for heading in page["h"]]
        return " ".join(search.words(" ".join(text)))

    for name, text_of in (("empty pages", lambda number: ""), ("repeated text", repeated)):
        found = run_node({"index": grown(real_index, text_of),
                          "queries": strict_questions()})["found"]
        changed = [(question, answers[question][:1], found[question][:1])
                   for question in strict_questions()
                   if found[question][:1] != answers[question][:1]]
        assert changed == [], (name, changed[:5])


def other_number(word):
    """The plural of a singular word and the singular of a plural one, None for a word
    whose other number is not made with an "s": "status", "analysis", "proxy", "openapi"."""
    if not re.match(r"^[a-z]{4,}$", word):
        return None
    if word.endswith("s"):
        return None if word.endswith(("ss", "us", "is")) else word[:-1]
    return None if word.endswith(("x", "y", "h", "z", "i")) else word + "s"


def test_one_or_many_of_the_last_word_has_the_same_answer(real_index):
    """"sink" and "sinks", "api key" and "api keys". Only a word that the title of the answer
    has is changed: "stats" is the name of a command, and "stat" is another word."""
    titles = {page["u"]: set(re.findall(r"[a-z0-9]+", page["t"].lower()))
              for page in real_index["pages"]}
    table = [(question, (page,)) for question, page in FIRST
             if question not in THE_TITLE_IS_THE_QUESTION] + EITHER
    asked = run_node({"asked": [question for question, _pages in table]})["asked"]
    changed = {}
    for question, pages in table:
        words = asked[question]
        other = other_number(words[-1])
        if other and {words[-1], other} & titles[pages[0]]:
            changed[question] = " ".join(words[:-1] + [other])
    found = run_node({"index": real_index, "queries": sorted(set(changed.values()))})["found"]
    wrong = [(question, changed[question], found[changed[question]][:2])
             for question, pages in table if question in changed
             and (found[changed[question]][:1] == [] or found[changed[question]][0] not in pages)]
    assert wrong == [], wrong
    assert len(changed) >= 40, len(changed)


def test_every_page_is_the_first_answer_to_its_own_title(real_index):
    """Typed in plain words, without the punctuation, typed as a question, and typed as the
    title is written: "ATT&CK coverage" used to find nothing."""
    count = {}
    for page in real_index["pages"]:
        count[page["t"].lower()] = count.get(page["t"].lower(), 0) + 1
    plain = {page["u"]: " ".join(re.findall(r"[a-z0-9]+", page["t"].lower()))
             for page in real_index["pages"] if count[page["t"].lower()] == 1}
    assert len(plain) > 300
    written = {page["u"]: page["t"] for page in real_index["pages"] if page["u"] in plain}
    queries = sorted(set(plain.values()) | set("how do I %s?" % title for title in plain.values())
                     | set(written.values()))
    found = run_node({"index": real_index, "queries": queries})["found"]
    wrong = [(query, found[query][:2]) for address, title in sorted(plain.items())
             for query in (title, "how do I %s?" % title, written[address])
             if found[query][:1] != [address]]
    assert wrong == [], wrong[:10]


def test_a_word_no_page_has_still_finds_nothing(answers):
    assert answers["zzzz"] == []
    assert answers["syntax zzzz"] == [], "both words of a query of two must match"
    assert answers["legal zzzz"] == []
    assert answers["zzzz qqqq backup"] == [], "a query of three may miss one word, not two"


def test_a_query_of_three_words_may_miss_one(answers):
    assert answers["restore backup zzzz"][0] == "docs/operations/backup-and-restore/"


def test_an_empty_query_finds_nothing(answers):
    for query in EMPTY:
        assert answers[query] == [], repr(query)


def test_filler_words_alone_are_searched_as_typed(answers):
    assert answers["where"], "`where` is a word of the query language"
    assert answers["the"]
    for query in ONLY_FILLER:
        assert 0 < len(answers[query]) <= 12, query


def test_characters_that_mean_something_elsewhere_are_only_text(answers):
    for query in AWKWARD:
        assert isinstance(answers[query], list) and len(answers[query]) <= 12, repr(query)
    assert answers["<script>alert(1)</script>"] == answers["script alert 1 script"]
    assert answers[".*"] == [] and answers["^$"] == [] and answers["\\"] == []
    assert answers["c.*trail"] == answers["c trail"], "not a regular expression"
    assert answers["a&b"] == answers["a b"], "a sign between two words parts them"
    for query in ("cloudtrail)", "(cloudtrail", "\"cloudtrail\"", "CloudTrail?!"):
        assert answers[query] == answers["cloudtrail"], query
    assert answers["useridentity.arn"], "a dotted name is a word"


def test_the_words_that_are_searched():
    out = run_node({"asked": ["how do I ingest cloudtrail logs", "where", "What is a segment?",
                              "stats by", "  ", "where can I find the legal hold",
                              "please show me the metrics", "difference between siem and soar",
                              "constructor injection", "__proto__ hold", "what's a SIEM",
                              "what\u2019s a SIEM?", "I don't see my logs", "ATT&CK coverage",
                              "users,roles", "index=main", "aws-cloudtrail", "s3://bucket/key",
                              "na\u00efve", "the server's own TLS"]})["asked"]
    assert out["how do I ingest cloudtrail logs"] == ["ingest", "cloudtrail", "logs"]
    assert out["where"] == ["where"]
    assert out["What is a segment?"] == ["segment"]
    assert out["stats by"] == ["stats"]
    assert out["  "] == []
    assert out["where can I find the legal hold"] == ["legal", "hold"]
    assert out["please show me the metrics"] == ["metrics"]
    assert out["difference between siem and soar"] == ["siem", "soar"]
    assert out["constructor injection"] == ["constructor", "injection"], "a word like any other"
    assert out["__proto__ hold"] == ["__proto__", "hold"]
    assert out["what's a SIEM"] == ["siem"] and out["what\u2019s a SIEM?"] == ["siem"]
    assert out["I don't see my logs"] == ["logs"]
    assert out["ATT&CK coverage"] == ["att", "ck", "coverage"], "cut where a page is cut"
    assert out["users,roles"] == ["users", "roles"] and out["index=main"] == ["index", "main"]
    assert out["aws-cloudtrail"] == ["aws-cloudtrail"], "a name keeps its dashes"
    assert out["s3://bucket/key"] == ["s3://bucket/key"]
    assert out["na\u00efve"] == ["na\u00efve"], "not the letters around the one it does not know"
    assert out["the server's own TLS"] == ["server", "own", "tls"]


def test_other_forms_of_a_word():
    out = run_node({"words": ["crashes", "stored", "writing", "write", "logs", "policies",
                              "running", "deletion", "access", "status", "syntax", "quer",
                              "useridentity.arn", "s3", "aws", "_type", "tune", "tuning", "size",
                              "string"]})["forms"]
    assert {"crash", "crashed", "crashing"} <= set(out["crashes"])
    assert {"store", "stores", "storing"} <= set(out["stored"])
    assert {"write", "writes"} <= set(out["writing"])
    assert "writing" in out["write"]
    assert out["logs"] == ["log"]
    assert "policy" in out["policies"]
    assert {"run", "runs"} <= set(out["running"])
    assert {"delete", "deleted", "deleting"} <= set(out["deletion"])
    assert out["tune"] == ["tuning"] and out["size"] == ["sizing"], "a short word and its -ing form"
    assert {"tune", "tuned"} <= set(out["tuning"])
    for word in ("access", "status", "syntax", "quer", "useridentity.arn", "s3", "aws", "_type",
                 "string"):
        assert out[word] == [], word
    for word, forms in out.items():
        assert word not in forms and len(forms) == len(set(forms)), word


def test_a_very_long_query_is_searched_by_its_first_words(real_index):
    """Every searched word costs a pass over every page, so a page of text pasted into the
    box is searched by its first twelve words: what follows them changes nothing."""
    page = next(page for page in real_index["pages"] if page["u"] == "docs/operations/metrics/")
    words = [word for word in page["x"].split() if re.match(r"^[a-z]{6,}$", word)]
    assert len(words) > 300
    twelve = " ".join(words[:12])
    pasted = " ".join(words)
    other = twelve + " " + " ".join("zzzz%d" % number for number in range(5000))
    endless = "a" * 50000
    repeated = " ".join(["logs"] * 5000)
    found = run_node({"index": real_index,
                      "queries": [twelve, pasted, other, endless, repeated, "logs"]})["found"]
    assert "docs/operations/metrics/" in found[twelve]
    assert found[pasted] == found[twelve] and found[other] == found[twelve]
    assert found[endless] == []
    assert len(found[repeated]) == 12 and found[repeated][0] == found["logs"][0]


RENDER_SCRIPT = """
const s = require('./site/assets/js/20-search.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const made = [];
function node(tag) {
  let text = '';
  const self = {tag: tag, children: [], listeners: {}, className: '', href: '', attrs: {},
    classList: {toggle() {}}, scrollIntoView() {}, focus() {}, select() {},
    addEventListener(name, listener) { self.listeners[name] = listener; },
    appendChild(child) { self.children.push(child); return child; },
    getAttribute(name) { return self.attrs[name] || null; },
    querySelectorAll(wanted) {
      const out = [];
      (function walk(parent) {
        (parent.children || []).forEach(child => {
          if (child.tag === wanted) { out.push(child); }
          walk(child);
        });
      })(self);
      return out;
    }};
  Object.defineProperty(self, 'textContent', {
    get() { return text; }, set(value) { text = String(value); self.children = []; }});
  return self;
}
const dialog = node('dialog');
dialog.open = false;
dialog.showModal = () => { dialog.open = true; };
dialog.close = () => { dialog.open = false; };
const box = node('input');
box.value = '';
const list = node('ul'), status = node('p'), button = node('button'), html = node('html');
html.attrs = {'data-root': '/', 'data-search-index': 'search-index.json'};
const doc = {documentElement: html,
  getElementById(id) {
    return {'search-dialog': dialog, 'search-input': box, 'search-results': list,
            'search-status': status}[id] || null;
  },
  querySelectorAll() { return [button]; },
  createElement(tag) { made.push(tag); return node(tag); },
  createTextNode(value) { return {tag: '#text', text: String(value)}; },
  addEventListener() {}};
globalThis.__searchIndex = input.index;
s.init(doc);
button.listeners.click();
setTimeout(() => {
  const out = {};
  for (const query of input.queries) {
    box.value = query;
    box.listeners.input();
    out[query] = {status: status.textContent, links: list.querySelectorAll('a').map(link => ({
      href: link.href, title: link.children[0].textContent,
      section: link.children[1].children[0].textContent,
      detail: link.children[1].children.slice(1).map(child => child.text).join('')}))};
  }
  process.stdout.write(JSON.stringify({made: made, shown: out}));
}, 0);
"""


def test_results_are_written_as_text_and_never_as_markup():
    """A title, a section, a heading or a description that looks like markup is shown as the
    characters it is: the page makes its own elements and puts the text into them."""
    title = "<img src=x onerror=\"alert(1)\">Alerts & <b>rules</b>"
    section = "<i>Guides</i>"
    description = "<script>alert(2)</script> about \"alerts\" & more"
    heading = "<a href=\"javascript:alert(3)\">Alert</a> sinks"
    index = {"v": 1, "pages": [
        {"u": "docs/alerts/", "t": title, "s": section, "d": description, "h": [], "x": ""},
        {"u": "docs/other/", "t": "Other", "s": section, "d": "Nothing here.",
         "h": [[heading, "alert-sinks"]], "x": ""}]}
    out = run_node({"index": index, "queries": ["alert", "<script>", "zzzz"]}, RENDER_SCRIPT)
    assert set(out["made"]) == {"li", "a", "span"}, "only the elements of a result are made"
    shown = out["shown"]["alert"]
    assert shown["status"] == "2 results"
    first, second = shown["links"]
    assert first == {"href": "/docs/alerts/", "title": title, "section": section,
                     "detail": " \u00b7 " + description}
    assert second == {"href": "/docs/other/#alert-sinks", "title": "Other", "section": section,
                      "detail": " \u00b7 " + heading}
    assert out["shown"]["zzzz"] == {"status": "No pages match.", "links": []}
    assert out["shown"]["<script>"]["links"][0]["title"] == title, "the query is only searched"
    script = os.path.join(lib.REPO, "site", "assets", "js", "20-search.js")
    with open(script, encoding="utf-8") as handle:
        source = handle.read()
    for writer in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                   "new Function", "RegExp("):
        assert writer not in source, writer


def test_a_long_name_is_indexed_whole():
    """A metric or a setting is searched by its whole name, and some names are long."""
    name = "trailgrep_writer_unsettled_publication_seconds"
    assert len(name) > 40
    assert search.words("the metric %s counts" % name)[:3] == ["metric", name, "trailgrep"]
    longest = "x" * search.MAX_WORD_LENGTH
    assert search.words(longest) == [longest]
    assert search.words(longest + "x") == [], "a longer run of characters is no name"
    assert search.words("first/" + longest + "x") == ["first"], "its parts are still words"
    assert search.MAX_WORD_LENGTH >= 64, "the longest names of the site are about 60 characters"
    many = " ".join("word%d" % number for number in range(search.MAX_WORDS + 50))
    assert len(search.words(many)) == search.MAX_WORDS
    assert len(search.words(many, 10)) == 10


def test_no_page_of_the_site_loses_words_to_the_cap(real_index):
    """A page that reached the cap would have words that cannot be found. The body words of
    an entry leave out those of the title, the headings and the description, so a page is
    below the cap when both counts together are."""
    for page in real_index["pages"]:
        named = " ".join([page["t"], page["d"]] + [heading[0] for heading in page["h"]])
        count = len(page["x"].split()) + len(search.words(named, 100000))
        assert count < search.MAX_WORDS, (page["u"], count)
