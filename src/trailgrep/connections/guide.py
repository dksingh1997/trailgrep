"""What a person who has never connected a source needs to be told, per source type.

The catalog (`catalog.py`) is built from the source and collector registries. Those say
how a log is parsed and which settings a collector takes; they do not say what the
source is, what to do on the vendor's side first, what a value looks like, where it is
found, or how long the first event takes. This module holds that guidance:

    about(source)                 one or two sentences: what these logs are
    prepare(source, method)       the vendor-side steps, in order
    field_guide(source_id, name)  an example value and where to find it
    first_event(source, method)   how long until the first event, and why

Everything here is text for people. Nothing here is read by the pipeline, so a wrong
sentence can never break ingestion; a missing one falls back to a generic sentence, and
`tests/connections/test_connections_guide.py` fails when an entry has no guidance.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

# -- what the source is ----------------------------------------------------------------

ABOUT: Dict[str, str] = {
    "1password:events": "Sign-in attempts, item usage and audit events of a 1Password "
                        "Business account, read from the Events API.",
    "apache:access": "The access log of an Apache HTTP Server: one line per request with "
                     "client address, path, status and size.",
    "atlassian:audit": "The organisation audit log of Atlassian Cloud: admin changes, user "
                       "and group management, product access and API token activity.",
    "auth0:logs": "Tenant logs of Auth0: logins, failed logins, sign-ups, token exchanges "
                  "and management API calls, sent by an Auth0 log stream.",
    "aws:alb": "Access logs of an Application Load Balancer: one line per request with "
               "client, target, status, timings and TLS details.",
    "aws:cloudfront": "Standard access logs of a CloudFront distribution: one line per "
                      "viewer request with edge location, status and bytes.",
    "aws:cloudtrail": "The record of API calls and console sign-ins in an AWS account or "
                      "organisation: who did what, from where and whether it worked.",
    "aws:cloudwatch": "Log events exported from CloudWatch Logs to S3 (through a "
                      "subscription and Firehose), with their log group and stream.",
    "aws:config": "Configuration history and snapshots from AWS Config: what each resource "
                  "looked like and when it changed.",
    "aws:ecs": "Container logs of ECS tasks delivered to S3 by FireLens or Firehose.",
    "aws:eksaudit": "Kubernetes API server audit events of an EKS cluster, exported from "
                    "CloudWatch Logs to S3.",
    "aws:guardduty": "Findings of Amazon GuardDuty: suspected compromise, reconnaissance "
                     "and policy violations, exported to S3.",
    "aws:lambda": "Function logs of AWS Lambda exported from CloudWatch Logs to S3, with "
                  "the platform's START, END and REPORT lines.",
    "aws:rdsaudit": "Database audit logs of Amazon RDS and Aurora (connections, queries, "
                    "privilege changes), exported from CloudWatch Logs to S3.",
    "aws:route53resolver": "DNS queries made from inside your VPCs, as logged by Route 53 "
                           "Resolver query logging.",
    "aws:s3access": "Server access logs of an S3 bucket: one line per request to the "
                    "bucket, with requester, operation, key and status.",
    "aws:securityhub": "Findings of AWS Security Hub in the AWS Security Finding Format, "
                       "from GuardDuty, Inspector, Config and partner products.",
    "aws:tgwflow": "Flow logs of an AWS Transit Gateway: traffic between attachments with "
                   "addresses, ports, bytes and packets.",
    "aws:vpcflow": "Flow logs of a VPC, subnet or network interface: accepted and rejected "
                   "traffic with addresses, ports, protocol and bytes.",
    "aws:waf": "Web ACL logs of AWS WAF: every inspected request with the rule that "
               "matched and the action taken.",
    "azure:activity": "The Azure Activity log: control-plane operations on subscriptions "
                      "and resources, exported by a diagnostic setting.",
    "azure:signin": "Microsoft Entra sign-in logs exported by a diagnostic setting: "
                    "interactive, non-interactive and service-principal sign-ins.",
    "cloudflare:dns": "DNS query logs of Cloudflare (authoritative DNS or Gateway), "
                      "delivered by Logpush.",
    "cloudflare:http": "HTTP request logs of a Cloudflare zone, delivered by Logpush: "
                       "client, path, status, cache and firewall outcome.",
    "crowdstrike:events": "Detections, incidents and audit events of CrowdStrike Falcon, "
                          "read from the Event Streams API.",
    "crowdstrike:fdr": "Raw endpoint telemetry of CrowdStrike Falcon Data Replicator: "
                       "process, network, file and DNS events from every sensor.",
    "custom:csv": "Your own CSV files with a header row. Columns become fields.",
    "custom:json": "Your own JSON events: one object per line, an array, or objects one "
                   "after another. Use it for an application or a tool Trailgrep has no "
                   "source type for.",
    "custom:text": "Your own text logs, one event per line. Fields are extracted with "
                   "transform steps.",
    "duo:admin": "The administrator log of Cisco Duo: changes made in the Duo Admin Panel.",
    "duo:auth": "Authentication logs of Cisco Duo: every second-factor attempt with user, "
                "device, factor and result.",
    "entra:audit": "The Microsoft Entra audit log: changes to users, groups, applications, "
                   "roles and policies, read from Microsoft Graph.",
    "entra:signin": "Microsoft Entra sign-in logs read from Microsoft Graph: who signed in "
                    "to what, from where, with which result and risk.",
    "falco:alerts": "Runtime security alerts of Falco: rule matches on system calls and "
                    "Kubernetes audit events.",
    "fastly:http": "Request logs of a Fastly service, delivered by real-time log streaming.",
    "gcp:audit": "Google Cloud audit logs: admin activity, data access, system events and "
                 "policy denials, routed by a log sink.",
    "gcp:vpcflow": "VPC flow logs of Google Cloud: sampled traffic between VM interfaces "
                   "with addresses, ports and bytes.",
    "github:audit": "The audit log of a GitHub enterprise or organisation: repository, "
                    "team, permission, secret and workflow changes, and Git activity.",
    "gitlab:audit": "Audit events of GitLab groups, projects or a whole instance: "
                    "membership, permission, token and setting changes.",
    "google:alerts": "Alerts of the Google Workspace Alert Center: suspicious logins, "
                     "phishing reports, device compromise and government-backed attacks.",
    "google:workspace": "Activity reports of Google Workspace: logins, admin changes, "
                        "OAuth token grants, Drive sharing and group changes.",
    "jamf:audit": "The platform audit log of Jamf: administrator and API activity.",
    "jamf:inventory": "The computer inventory of Jamf Pro, read on a schedule so device "
                      "state (OS version, encryption, owner) can be searched and joined.",
    "k8s:audit": "Kubernetes API server audit events: every request to the API with user, "
                 "verb, resource and response code.",
    "lacework:alerts": "Alerts of Lacework (FortiCNAPP): anomalies, policy violations and "
                       "composite alerts.",
    "lacework:audit": "The audit log of Lacework (FortiCNAPP): user and API activity in "
                      "the console.",
    "linux:auditd": "Records of the Linux audit daemon: system calls, logins, privilege "
                    "use and file access that the audit rules select.",
    "m365:audit": "The Microsoft 365 unified audit log (Entra, Exchange, SharePoint, Teams "
                  "and more), read from the Office 365 Management Activity API.",
    "nginx:access": "The access log of nginx in the combined format: one line per request.",
    "notion:audit": "The audit log of a Notion Enterprise workspace: page access and "
                    "sharing, member and permission changes, exports and logins.",
    "okta:system": "The Okta System Log: sign-ins, MFA events, application access, and "
                   "changes to users, groups, policies and API tokens.",
    "openai:audit": "The audit log of an OpenAI organisation: API key, project, user and "
                    "setting changes.",
    "osquery:results": "Query results of osquery agents: scheduled and differential "
                       "results about processes, users, packages and more.",
    "ossec:alerts": "Alerts of OSSEC: log analysis, file integrity and rootkit checks.",
    "sentinelone:activities": "The activity log of SentinelOne: agent, user and policy "
                              "events in the management console.",
    "sentinelone:threats": "Threats detected by SentinelOne agents, with classification, "
                           "mitigation status and the endpoint concerned.",
    "slack:audit": "The audit log of a Slack Enterprise Grid organisation: logins, app "
                   "installs, channel and file actions, and admin changes.",
    "snowflake:access": "Snowflake access history: which user's query read or changed "
                        "which table and column.",
    "snowflake:login": "Snowflake login history: every sign-in attempt with client, "
                       "address, factor and error.",
    "snowflake:query": "Snowflake query history: who ran which statement, in which "
                       "warehouse, and what it cost.",
    "sophos:alerts": "Alerts of Sophos Central that need attention, with severity and the "
                     "device or user concerned.",
    "sophos:events": "Events of Sophos Central: detections, policy violations and device "
                     "activity from endpoints, servers and firewalls.",
    "sublime:audit": "The audit log of Sublime Security: rule, policy and user changes.",
    "sublime:messages": "Email messages flagged by Sublime Security, with the rules that "
                        "matched and the action taken.",
    "suricata:eve": "The EVE JSON output of Suricata: alerts, flows, DNS, HTTP and TLS "
                    "records from network inspection.",
    "syslog:rfc3164": "Syslog messages in the older BSD format (RFC 3164), as most network "
                      "devices and Unix daemons send them.",
    "syslog:rfc5424": "Syslog messages in the structured format of RFC 5424.",
    "tailscale:audit": "Configuration audit logs of a Tailscale tailnet: changes to "
                       "devices, users, ACLs and keys.",
    "tailscale:network": "Network flow logs of a Tailscale tailnet: which device talked to "
                         "which, on which port, and how much.",
    "teleport:audit": "Audit events of Teleport: logins, session starts and ends, access "
                      "requests, and changes to roles and resources.",
    "wazuh:alerts": "Alerts of the Wazuh manager: rule matches on logs, file integrity, "
                    "vulnerability and configuration checks.",
    "windows:defender": "Operational events of Microsoft Defender Antivirus: detections, "
                        "remediation and configuration changes.",
    "windows:security": "The Windows Security event log: logons, account and group "
                        "changes, privilege use and process creation.",
    "windows:sysmon": "Sysmon events: process creation with command lines and hashes, "
                      "network connections, file and registry changes.",
    "wiz:audit": "The audit log of Wiz: sign-ins, and changes to users, integrations, "
                 "policies and settings in the Wiz portal.",
    "wiz:issues": "Issues raised by Wiz: toxic combinations and risks on cloud resources, "
                  "with severity, status and the resource concerned.",
    "zeek:conn": "The Zeek connection log: one record per network flow with addresses, "
                 "ports, service, duration and bytes.",
    "zeek:dns": "The Zeek DNS log: queries and answers seen on the network.",
    "zeek:http": "The Zeek HTTP log: requests and responses seen on the network.",
    "zeek:notice": "Zeek notices: things Zeek's scripts found worth attention.",
    "zeek:ssl": "The Zeek SSL log: TLS handshakes with server name, version and "
                "certificate details.",
}


def about(source: Any) -> str:
    """What these logs are, in one or two sentences."""
    found = ABOUT.get(source.id)
    if found:
        return found
    return "%s: %s logs that Trailgrep parses and normalises as `%s`." % (
        source.title, source.category, source.id)


# -- how long until the first event ----------------------------------------------------

# How often the vendor writes a new file, for sources that arrive in a bucket.
DELIVERY: Dict[str, str] = {
    "aws:cloudtrail": "CloudTrail writes a file about every 5 minutes",
    "aws:alb": "the load balancer writes a file every 5 minutes",
    "aws:cloudfront": "CloudFront delivers files several times an hour, sometimes later",
    "aws:config": "AWS Config writes history files every 6 hours and snapshots as scheduled",
    "aws:guardduty": "GuardDuty exports a new finding within 5 minutes and updates every "
                     "6 hours unless you change the frequency",
    "aws:route53resolver": "Resolver writes a file every 5 minutes",
    "aws:s3access": "S3 delivers access logs within a few hours, best effort",
    "aws:tgwflow": "the transit gateway writes a file every minute or every 10 minutes",
    "aws:vpcflow": "VPC flow logs write a file every 10 minutes, or every minute when "
                   "the aggregation interval is set to 1 minute",
    "aws:waf": "WAF writes a file every 5 minutes",
    "aws:securityhub": "the export you set up decides; an EventBridge rule delivers within "
                       "minutes of a finding",
    "cloudflare:http": "Logpush writes a batch about every minute",
    "cloudflare:dns": "Logpush writes a batch about every minute",
    "crowdstrike:fdr": "Falcon Data Replicator writes batches every few minutes",
    "gcp:audit": "a log sink writes files hourly to Cloud Storage",
    "gcp:vpcflow": "a log sink writes files hourly to Cloud Storage",
    "azure:activity": "a diagnostic setting writes blobs hourly, appended every few minutes",
    "azure:signin": "a diagnostic setting writes blobs hourly, appended every few minutes",
    "github:audit": "GitHub's audit log stream writes a file every few minutes",
}
#: Seconds until the first event is searchable once events exist on the vendor's side:
#: the 10-second tick, one read and the engine's commit (10 seconds by default).
FIRST_EVENT_SECONDS = {"s3": 60, "pull": 60, "push": 30, "stream": 30}


def first_event(source: Any, method: str) -> Dict[str, Any]:
    """`{"seconds", "text"}`: how long until the first event is searchable, and what it
    depends on."""
    seconds = FIRST_EVENT_SECONDS[method]
    if method == "s3":
        cadence = DELIVERY.get(source.id, "the tool that writes the files decides how often "
                                          "a new one arrives")
        text = ("Under a minute when the prefix already holds a file written in the last "
                "24 hours: Trailgrep reads the newest file first. Otherwise the first event "
                "arrives with the next file; %s. Older files are read only by a backfill."
                % (cadence,))
    elif method == "pull":
        text = ("Under a minute. The first poll runs within 10 seconds of saving and reads "
                "the last 24 hours (`lookback_hours`), so events appear even when the "
                "account is quiet right now.")
    elif method == "push":
        text = ("Within 30 seconds of the first request the sender makes. The reply to "
                "creating the connection holds a ready `curl` command that sends one test "
                "event.")
    else:
        text = ("Within 30 seconds of the first new record on the stream. Reading starts "
                "at the newest record; records that are already on the stream are not "
                "read unless `start` says so.")
    return {"seconds": seconds, "text": text}


# -- each field: an example and where to find it ---------------------------------------

# (source id or vendor prefix, field name) -> (example, where to find it).
# A secret's example shows its shape, never a value that could be mistaken for a real one.
FIELDS: Dict[Tuple[str, str], Tuple[str, str]] = {
    ("okta", "domain"): ("example.okta.com",
                         "The address of your Okta organisation, without https:// and "
                         "without -admin: the admin console at example-admin.okta.com "
                         "belongs to example.okta.com."),
    ("okta", "api_token"): ("00… (42 characters, shown once)",
                            "Okta admin console: Security > API > Tokens > Create token."),
    ("github", "scope"): ("enterprise",
                          "enterprise when the name below is an enterprise slug, "
                          "organization when it is an organisation."),
    ("github", "name"): ("example-corp",
                         "The slug in the address bar: github.com/enterprises/<slug>, or "
                         "github.com/<organization>."),
    ("github", "token"): ("ghp_… (40 characters after the prefix)",
                          "GitHub: Settings > Developer settings > Personal access tokens "
                          "> Tokens (classic) > Generate new token, scope read:audit_log."),
    ("github", "base_url"): ("https://github.example.com/api/v3",
                             "Only for GitHub Enterprise Server: your server's address "
                             "followed by /api/v3."),
    ("github", "include"): ("all", "web for web and API events, git for Git events, all "
                                   "for both."),
    ("gitlab", "token"): ("glpat-… (20 characters after the prefix)",
                          "GitLab: the group's Settings > Access tokens (role Owner, scope "
                          "read_api); for an instance, an administrator's User settings > "
                          "Access tokens."),
    ("gitlab", "groups"): ("example-org, example-org/platform",
                           "The group's path as it appears in its URL, or its numeric "
                           "Group ID from the group's overview page."),
    ("gitlab", "base_url"): ("https://gitlab.example.com",
                             "Only for a self-managed or dedicated instance: its address."),
    ("slack", "token"): ("xoxp-… (a user token of the organisation owner)",
                         "Slack API: Your Apps > your app > OAuth & Permissions > User "
                         "OAuth Token, after the app is installed on the organisation with "
                         "the auditlogs:read scope."),
    ("atlassian", "org_id"): ("1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
                              "Atlassian Administration: the id in the address bar after "
                              "admin.atlassian.com/o/."),
    ("atlassian", "api_key"): ("A long key shown once when it is created",
                               "Atlassian Administration: Settings > API keys > Create "
                               "API key."),
    ("duo", "api_host"): ("api-1a2b3c4d.duosecurity.com",
                          "Duo Admin Panel: Applications > your Admin API application > "
                          "API hostname."),
    ("duo", "integration_key"): ("DI… (20 characters)",
                                 "Duo Admin Panel: Applications > your Admin API "
                                 "application > Integration key."),
    ("duo", "secret_key"): ("40 characters, shown on the same page",
                            "Duo Admin Panel: Applications > your Admin API application > "
                            "Secret key."),
    ("1password", "token"): ("A bearer token (a long JWT, shown once)",
                             "1Password: Integrations > Directory > Events Reporting > "
                             "Add integration > Issue token."),
    ("1password", "base_url"): ("https://events.1password.eu",
                                "Matches where your account is hosted: .com, .ca, .eu, or "
                                "events.ent.1password.com for Enterprise."),
    ("1password", "feeds"): ("signinattempts,itemusages,auditevents",
                             "The feeds the token was issued for."),
    ("crowdstrike", "base_url"): ("https://api.us-2.crowdstrike.com",
                                  "Falcon console: Support and resources > API clients "
                                  "and keys shows the base URL of your cloud."),
    ("crowdstrike", "client_id"): ("32 hexadecimal characters",
                                   "Falcon console: Support and resources > API clients "
                                   "and keys > Create API client."),
    ("crowdstrike", "client_secret"): ("40 characters, shown once",
                                       "Shown once when the API client is created."),
    ("crowdstrike", "app_id"): ("trailgrep", "Any short name; it identifies this reader."),
    ("sentinelone", "console_host"): ("example.sentinelone.net",
                                      "The host name in the address bar of your "
                                      "SentinelOne console."),
    ("sentinelone", "api_token"): ("A long token, shown once",
                                   "SentinelOne console: Settings > Users > Service Users "
                                   "> Create service user (role Viewer) > API token."),
    ("entra", "tenant_id"): ("1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
                             "Microsoft Entra admin center: Identity > Overview > "
                             "Tenant ID."),
    ("entra", "client_id"): ("9f8e7d6c-5b4a-3c2d-1e0f-a1b2c3d4e5f6",
                             "Entra admin center: App registrations > your app > "
                             "Application (client) ID."),
    ("entra", "client_secret"): ("About 40 characters, shown once (the Value, not the "
                                 "Secret ID)",
                                 "Entra admin center: App registrations > your app > "
                                 "Certificates & secrets > New client secret."),
    ("m365", "tenant_id"): ("1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
                            "Microsoft Entra admin center: Identity > Overview > "
                            "Tenant ID."),
    ("m365", "client_id"): ("9f8e7d6c-5b4a-3c2d-1e0f-a1b2c3d4e5f6",
                            "Entra admin center: App registrations > your app > "
                            "Application (client) ID."),
    ("m365", "client_secret"): ("About 40 characters, shown once (the Value, not the "
                                "Secret ID)",
                                "Entra admin center: App registrations > your app > "
                                "Certificates & secrets > New client secret."),
    ("m365", "content_types"): ("Audit.AzureActiveDirectory,Audit.Exchange",
                                "The workloads to read; leave the default for all "
                                "standard ones."),
    ("google", "service_account_json"): (
        "{\"type\": \"service_account\", \"client_email\": "
        "\"trailgrep@example-project.iam.gserviceaccount.com\", \"private_key\": \"…\"}",
        "Google Cloud console: IAM & Admin > Service accounts > your account > Keys > "
        "Add key > JSON. Paste the whole downloaded file."),
    ("google", "admin_email"): ("security-reader@example.com",
                                "A Workspace administrator the service account acts as. "
                                "Admin console: Account > Admin roles shows who holds the "
                                "Reports privilege."),
    ("google", "applications"): ("login,admin,token,drive",
                                 "The Reports API applications to read; leave the default "
                                 "for the usual seven."),
    ("google", "customer_id"): ("01abcd2ef",
                                "Admin console: Account > Account settings > Customer ID, "
                                "without the leading C."),
    ("jamf:audit", "region"): ("us", "The region of your Jamf platform environment."),
    ("jamf:audit", "environment_id"): ("1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
                                       "Jamf Account: Integrations > your integration > "
                                       "Environment ID."),
    ("jamf:inventory", "server"): ("example.jamfcloud.com",
                                   "The host name in the address bar of Jamf Pro."),
    ("jamf", "client_id"): ("A UUID shown when the client is created",
                            "Jamf Account: Integrations (audit), or Jamf Pro: Settings > "
                            "API roles and clients (inventory)."),
    ("jamf", "client_secret"): ("A long secret, shown once",
                                "Generated on the same page as the client ID."),
    ("lacework", "account"): ("example.lacework.net",
                              "The host name in the address bar of the Lacework console."),
    ("lacework", "key_id"): ("EXAMPLE_1A2B3C… (the keyId of the downloaded key file)",
                             "Lacework console: Settings > API keys > Add new; download "
                             "the key file and copy keyId."),
    ("lacework", "secret"): ("The secret of the downloaded key file",
                             "The same key file: the secret value."),
    ("openai", "admin_key"): ("sk-admin-… (shown once)",
                              "OpenAI platform: Organization settings > Admin keys > "
                              "Create new admin key."),
    ("snowflake", "account"): ("exampleorg-account1",
                               "Snowsight: your account menu > Account > View account "
                               "details > Account identifier."),
    ("snowflake", "token"): ("A programmatic access token, shown once",
                             "Snowsight: Governance & security > Users & roles > the "
                             "service user > Programmatic access tokens > Generate."),
    ("snowflake", "warehouse"): ("TRAILGREP_WH", "Snowsight: Compute > Warehouses."),
    ("snowflake", "role"): ("TRAILGREP_READER",
                            "A role with IMPORTED PRIVILEGES on the SNOWFLAKE database."),
    ("sophos", "client_id"): ("A UUID shown when the credential is created",
                              "Sophos Central: Global Settings > API Credentials "
                              "Management > Add credential (role Service Principal "
                              "ReadOnly)."),
    ("sophos", "client_secret"): ("About 100 characters, shown once",
                                  "Shown once on the same page as the client ID."),
    ("sublime", "api_key"): ("A long key, shown once",
                             "Sublime Security: Automate > API > New key."),
    ("sublime", "base_url"): ("https://platform.sublime.security",
                              "The address you sign in to Sublime at."),
    ("tailscale", "client_id"): ("k123ABC4CNTRL (the id of an OAuth client)",
                                 "Tailscale admin console: Settings > OAuth clients > "
                                 "Generate OAuth client."),
    ("tailscale", "client_secret"): ("tskey-client-… (shown once)",
                                     "Shown once when the OAuth client is generated."),
    ("tailscale", "api_key"): ("tskey-api-… (shown once)",
                               "Tailscale admin console: Settings > Keys > Generate "
                               "access token. Prefer an OAuth client."),
    ("tailscale", "tailnet"): ("example.com",
                               "Tailscale admin console: Settings > General > Tailnet "
                               "name; - means the tailnet of the credentials."),
    ("wiz", "client_id"): ("53 characters, shown when the service account is created",
                           "Wiz portal: Settings > Access management > Service accounts "
                           "> Add service account (type Custom integration)."),
    ("wiz", "client_secret"): ("64 characters, shown once",
                               "Shown once when the service account is created."),
    ("wiz", "api_url"): ("https://api.us17.app.wiz.io/graphql",
                         "Wiz portal: your user menu > Tenant info > API endpoint URL."),
    ("wiz", "auth_url"): ("https://auth.app.wiz.io/oauth/token",
                          "Leave the default unless Wiz support gave you another token "
                          "URL (gov tenants use auth.gov.wiz.io)."),
}
# Used when a source has no entry of its own for a field of this name.
COMMON_FIELDS: Dict[str, Tuple[str, str]] = {
    "lookback_hours": ("24", "Your choice: how much history the first poll reads. Later "
                             "polls continue where the last one stopped."),
    "base_url": ("https://api.example.com",
                 "Leave the default unless your account is in another region or on a "
                 "private deployment; the vendor's API documentation names the address."),
    "graph_url": ("https://graph.microsoft.us",
                  "Change only for a national cloud; otherwise leave the default."),
    "login_url": ("https://login.microsoftonline.us",
                  "Change only for a national cloud; otherwise leave the default."),
}

S3_FIELD_GUIDE: Dict[str, Tuple[str, str]] = {
    "bucket": ("example-org-cloudtrail", "AWS console: S3 > Buckets. The name only, not "
                                         "an ARN and not s3://."),
    "prefix": ("AWSLogs/", "AWS console: S3 > the bucket > the folder the logs are under. "
                           "POST /v1/connections/discover lists the prefixes and what "
                           "each holds."),
    "region": ("us-east-1", "AWS console: S3 > Buckets, the AWS Region column of the "
                            "bucket."),
    "external_id": ("0f1e2d3c4b5a69788796a5b4c3d2e1f0",
                    "Generated by Trailgrep: POST /v1/storage-accounts/link returns it. Do "
                    "not invent one."),
    "role_arn": ("arn:aws:iam::111122223333:role/trailgrep-example-org-cloudtrail-1a2b",
                 "AWS console: CloudFormation > the stack the launch link created > "
                 "Outputs > RoleArn."),
    "queue_url": ("https://sqs.us-east-1.amazonaws.com/111122223333/"
                  "trailgrep-example-org-cloudtrail-1a2b-events",
                  "AWS console: CloudFormation > the same stack > Outputs > QueueUrl."),
}
STREAM_FIELD_GUIDE: Dict[str, Tuple[str, str]] = {
    "kind": ("kinesis", "kinesis for Amazon Kinesis Data Streams; kafka for Apache Kafka, "
                        "Amazon MSK, Confluent Cloud and Redpanda."),
    "stream": ("app-logs", "AWS console: Kinesis > Data streams, the stream's name."),
    "region": ("us-east-1", "AWS console: the region selector while the stream or the "
                            "cluster is shown."),
    "role_arn": ("arn:aws:iam::111122223333:role/trailgrep-read-app-logs",
                 "AWS console: IAM > Roles, a role that trusts the Trailgrep service role "
                 "and may read the stream."),
    "external_id": ("0f1e2d3c4b5a69788796a5b4c3d2e1f0",
                    "AWS console: IAM > Roles > the role > Trust relationships, the value "
                    "of sts:ExternalId. Leave it out when the policy has no such "
                    "condition."),
    "bootstrap": ("b-1.example.kafka.us-east-1.amazonaws.com:9096,"
                  "b-2.example.kafka.us-east-1.amazonaws.com:9096",
                  "MSK console: the cluster > View client information > Bootstrap "
                  "servers; Confluent Cloud: Cluster settings > Bootstrap server."),
    "topics": ("audit-logs,app-logs", "The topic names exactly as the cluster lists them."),
    "mechanism": ("SCRAM-SHA-512", "The sign-in method of the listener on the port you "
                                   "gave: PLAIN for Confluent Cloud, SCRAM-SHA-512 or "
                                   "AWS_MSK_IAM for MSK."),
    "start": ("earliest", "Your choice. It only matters the first time: afterwards "
                          "reading continues where it stopped."),
    "username": ("trailgrep-reader", "The Kafka user or, for Confluent Cloud, the API key."),
    "password": ("The user's password or, for Confluent Cloud, the API secret",
                 "Where the user was created: MSK keeps SCRAM users in Secrets Manager; "
                 "Confluent Cloud shows the API secret once."),
}
_EXAMPLE_IN_HELP = re.compile(r"[Ff]or example[,:]? `([^`]+)`")
_BACKTICKED = re.compile(r"`([^`]+)`")


def field_guide(source_id: str, name: str, help_text: str = "", default: Any = None,
                secret: bool = False, fallback_where: Optional[str] = None
                ) -> Tuple[str, str]:
    """`(example, where)` of one Authorize field of a pull source. Never empty."""
    vendor = source_id.split(":", 1)[0]
    for key in ((source_id, name), (vendor, name)):
        if key in FIELDS:
            return FIELDS[key]
    if name in COMMON_FIELDS:
        return COMMON_FIELDS[name]
    found = _EXAMPLE_IN_HELP.search(help_text or "")
    if found is None and not secret:
        found = _BACKTICKED.search(help_text or "")
    if found is not None:
        example = found.group(1)
    elif default not in (None, ""):
        example = str(default)
    elif secret:
        example = "Shown once by the vendor when the credential is created"
    else:
        example = "As shown in the vendor's console"
    where = fallback_where or (
        "Where the credential is created in the vendor's console." if secret else
        "The vendor's console, on the page that shows the credential or the account.")
    return example, where


# -- what to prepare on the vendor's side, in order -------------------------------------

#: For a source type that is pulled from an API and connected as files instead
#: (`trailgrep.sources.reads_files`): the vendor writes no files, a collector does.
API_FILES_STEP = ("Run a collector that reads the %(vendor)s API and writes every record "
                  "it gets as one JSON object on a line of its own, unchanged, to a bucket "
                  "or a folder you own. The files may be gzipped. GET "
                  "/v1/sources/%(id)s/recipes shows an open-source collector for it when "
                  "one is known.")
API_FILES_FOLDER = ("Note the bucket name and the folder (prefix) the files land under. "
                    "Keep other files out of that folder: every file under it is read as "
                    "this source type.")
_STEP = re.compile(r"^\s*\d+\.\s+(.*)$")
_HEADING = re.compile(r"^\*\*(.+?)\*\*")
_OURS = re.compile(r"^(In Trailgrep\b|Trailgrep (polls|reads|re-reads|keeps|takes|accepts)\b)")
_ROLE_STEP = re.compile(r"^Allow the role that Trailgrep ingests with\b")
LINK_STEP = ("Let Trailgrep read the bucket: POST /v1/storage-accounts/link with the bucket "
             "name returns an external ID and a launch link that creates a read-only role "
             "(and, if you want new files within seconds, a notification queue). Create "
             "the stack in the AWS account that owns the bucket, then copy its RoleArn and "
             "QueueUrl outputs.")
GENERIC_PREPARE: Dict[str, List[str]] = {
    "s3": ["Have %(vendor)s write these logs to an S3 bucket you own. Note the bucket "
           "name and the folder (prefix) the files land under.", LINK_STEP],
    "pull": ["Create a dedicated, read-only credential for Trailgrep in %(vendor)s%(where)s. "
             "Do not reuse a person's own credential: it stops working when they leave.",
             "Give it only what is listed under permissions, then copy each value into "
             "the fields below. Secrets are usually shown once."],
    "push": ["Nothing has to exist on the %(vendor)s side first. Create the connection: "
             "Trailgrep answers with the endpoint URL and a token that is shown once.",
             "In %(vendor)s (or the forwarder that ships these logs) add an HTTPS "
             "destination with that URL and the header `Authorization: Bearer <token>`. "
             "A Splunk HEC output works too: use the `hec` settings of the same reply.",
             "Send one event. The reply to creating the connection holds a `curl` command "
             "that does it."],
    "stream": ["Have these events on a Kafka topic or an Amazon Kinesis data stream, one "
               "JSON event (or one text line) per record.",
               "Kinesis: create an IAM role Trailgrep may assume that allows "
               "kinesis:ListShards, kinesis:GetShardIterator and kinesis:GetRecords on "
               "the stream. Kafka: create a user that may Describe and Read the topics.",
               "Kafka only: allow the Trailgrep server to reach every broker on the port of "
               "the listener you use."],
}


def _one_line(text: str) -> str:
    return " ".join(text.split())


def setup_sections(setup: str) -> List[Tuple[Optional[str], List[str]]]:
    """The numbered steps of a source's `setup` Markdown, grouped under the bold heading
    that precedes them (None for steps before any heading)."""
    sections: List[Tuple[Optional[str], List[str]]] = [(None, [])]
    current: Optional[List[str]] = None  # the lines of the step being read
    for line in (setup or "").splitlines():
        heading = _HEADING.match(line.strip())
        step = _STEP.match(line)
        if heading is not None and step is None and not line.startswith(" "):
            sections.append((heading.group(1).strip(" .:"), []))
            current = None
        elif step is not None:
            current = [step.group(1)]
            sections[-1][1].append("")       # filled below, through `current`
            sections[-1][1][-1] = step.group(1)
        elif line.strip() and current is not None and line.startswith(" "):
            current.append(line.strip())
            sections[-1][1][-1] = _one_line(" ".join(current))
        else:
            current = None
    return [(heading, steps) for heading, steps in sections if steps]


def _method_of_heading(heading: str) -> Optional[str]:
    text = heading.lower()
    if "pull" in text or "api" in text:
        return "pull"
    if "s3" in text or "bucket" in text or "storage" in text:
        return "s3"
    if any(word in text for word in ("http", "receiver", "push", "webhook", "hec")):
        return "push"
    return None


def prepare(source: Any, method: str, vendor: str, where: Optional[str] = None
            ) -> List[str]:
    """The steps to take on the vendor's side before (for push: around) connecting, in
    order. Steps that only describe what Trailgrep does afterwards are left out; an S3
    source always ends with the step that creates the read-only role."""
    steps: List[str] = []
    for heading, found in setup_sections(source.setup):
        # Steps under a heading describe one way of connecting; steps without one
        # describe the source however it connects.
        if (_method_of_heading(heading) == method) if heading \
                else method in source.connection:
            steps = found
            break
    else:
        # Headings that name no way of connecting are alternatives of the same way
        # (GitLab: "Groups" and "Instance"): keep them all, each step under its heading.
        if method in source.connection:
            steps = ["%s: %s" % (heading, step)
                     for heading, found in setup_sections(source.setup)
                     if heading and _method_of_heading(heading) is None for step in found]
    kept = [step for step in steps
            if not _OURS.match(step) and not _ROLE_STEP.match(step)]
    if kept:
        return kept + [LINK_STEP] if method == "s3" else kept
    if method == "s3" and "s3" not in source.connection:
        # A source type that is read from an API, connected as files of its records.
        return [API_FILES_STEP % {"vendor": vendor, "id": source.id}, API_FILES_FOLDER,
                LINK_STEP]
    values = {"vendor": vendor, "where": " (%s)" % (where,) if where else ""}
    return [step % values if "%(" in step else step for step in GENERIC_PREPARE[method]]


# -- Google Cloud Storage and Azure Blob Storage ------------------------------------------
#
# A bucket connection (method `s3`) can also read a Cloud Storage bucket or an Azure
# container. The texts below are what the Authorize step shows for those two storage
# types: each field with an example and where to find it, what to prepare, and what
# does not work. `catalog.storage_types` puts them together.

GCS_FIELD_GUIDE: Dict[str, Tuple[str, str]] = {
    "bucket": ("example-org-audit-logs",
               "Google Cloud console: Cloud Storage > Buckets. The name only, not gs:// "
               "and no folder."),
    "prefix": ("cloudaudit.googleapis.com/",
               "Google Cloud console: Cloud Storage > the bucket > the folder the logs "
               "are under. POST /v1/connections/discover lists the prefixes and what each "
               "holds."),
    "access_key_id": ("GOOG1E… (61 characters)",
                      "The accessId line that gcloud storage hmac create prints, or Google "
                      "Cloud console: Cloud Storage > Settings > Interoperability > Access "
                      "keys for service accounts."),
    "secret_access_key": ("40 characters, shown once",
                          "The secret line that gcloud storage hmac create prints. Google "
                          "shows it only when the key is created; create a new key when "
                          "it is lost."),
    "endpoint": ("https://storage.googleapis.com",
                 "Leave empty. Your network team names another address only when Cloud "
                 "Storage is reached through a private endpoint."),
}
AZURE_FIELD_GUIDE: Dict[str, Tuple[str, str]] = {
    "account": ("exampleorglogs",
                "Azure portal: Storage accounts. The name only, without https:// and "
                "without .blob.core.windows.net."),
    "container": ("insights-activity-logs",
                  "Azure portal: the storage account > Data storage > Containers. Azure "
                  "Monitor creates one container per log category."),
    "prefix": ("resourceId=/SUBSCRIPTIONS/",
               "Azure portal: the container > the folder the blobs are under. POST "
               "/v1/connections/discover lists the prefixes and what each holds."),
    "sas_token": ("sv=2022-11-02&sr=c&sp=rl&se=2027-06-30T00:00:00Z&sig=…",
                  "The output of az storage container generate-sas, or Azure portal: the "
                  "container > Shared access tokens with the permissions Read and List."),
    "account_key": ("88 characters ending in ==",
                    "Azure portal: the storage account > Security + networking > Access "
                    "keys, or az storage account keys list."),
    "endpoint": ("https://exampleorglogs.blob.core.usgovcloudapi.net",
                 "Leave empty for the public Azure cloud. For a sovereign cloud: Azure "
                 "portal > the storage account > Settings > Endpoints > Blob service."),
}
GCS_LINK_STEP = ("Let Trailgrep read the bucket: POST /v1/storage-accounts/link with \"type\": "
                 "\"gcs\" and the bucket name returns the gcloud commands (and Terraform) "
                 "that create a service account which may only read this bucket, and an "
                 "HMAC key for it. Run them in the project that owns the bucket and keep "
                 "the access ID and the secret that the last command prints.")
AZURE_LINK_STEP = ("Let Trailgrep read the container: POST /v1/storage-accounts/link with "
                   "\"type\": \"azure\", the storage account and the container returns the "
                   "az commands (and Terraform) that create a SAS token which may only "
                   "read and list this container. Keep the token that the last command "
                   "prints.")
# What to do on the vendor's side when the logs stay in the vendor's own storage.
NATIVE_PREPARE: Dict[Tuple[str, str], List[str]] = {
    ("gcp:audit", "gcs"): [
        "In the Google Cloud console open Logging > Log router at the organization or "
        "folder level and create a sink. Turn on \"include logs from child resources\" so "
        "one sink covers every project.",
        "Use the inclusion filter `logName:\"cloudaudit.googleapis.com\"`. Admin Activity "
        "logs are always written; enable Data Access logs under IAM & Admin > Audit Logs "
        "for the services you care about.",
        "Choose a Cloud Storage bucket as the sink's destination and grant the sink's "
        "writer identity the role Storage Object Creator on it. The sink writes a file an "
        "hour under cloudaudit.googleapis.com/, one folder per log and day."],
    ("gcp:vpcflow", "gcs"): [
        "Turn on flow logs for each subnet you want covered: VPC network > VPC networks > "
        "the subnet > Edit > Flow logs: On. Choose the aggregation interval and the "
        "sample rate there.",
        "In Logging > Log router create a sink with the inclusion filter "
        "`log_id(\"compute.googleapis.com/vpc_flows\")` and a Cloud Storage bucket as its "
        "destination. Grant the sink's writer identity the role Storage Object Creator "
        "on the bucket."],
    ("azure:activity", "azure"): [
        "In the Azure portal open Monitor > Activity log > Export Activity Logs and add a "
        "diagnostic setting for each subscription. Select at least the Administrative, "
        "Security and Policy categories.",
        "Choose Archive to a storage account. Azure creates the container "
        "insights-activity-logs in it and writes one blob per hour, named PT1H.json, "
        "under a folder per subscription and hour, with one JSON record per line."],
    ("azure:signin", "azure"): [
        "In the Microsoft Entra admin center open Monitoring & health > Diagnostic "
        "settings and add a setting. Sign-in logs need a Microsoft Entra ID P1 or P2 "
        "license on the tenant.",
        "Tick SignInLogs. Add NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs "
        "and ManagedIdentitySignInLogs if you want token refreshes and workload sign-ins "
        "as well; they are much larger.",
        "Choose Archive to a storage account. Azure writes one container per category "
        "(insights-logs-signinlogs, insights-logs-noninteractiveusersigninlogs, ...) "
        "with one blob per hour. Create one connection per container."],
}
_STORAGE_PREPARE = {
    "gcs": ("Have %(vendor)s write these logs to a Cloud Storage bucket you own, or copy "
            "them there. Note the bucket name and the folder (prefix) the files land "
            "under.", GCS_LINK_STEP),
    "azure": ("Have %(vendor)s write these logs to a container of an Azure storage account "
              "you own, or copy them there. Note the storage account, the container and "
              "the folder (prefix) the blobs land under.", AZURE_LINK_STEP),
}
GROWING_BLOB = (
    "Azure Monitor adds to its hourly blobs (.../h=11/m=00/PT1H.json) until the hour is "
    "over. A connection reads such a blob once, ten minutes after its hour, so these "
    "events are searchable 10 to 70 minutes after Azure wrote them. For less delay, "
    "stream the logs to an event hub and forward them to a push connection. Any other "
    "blob that changes after it was read is read again from its start, and the events "
    "it already held are indexed a second time with the same `_id`.")
STORAGE_LIMITS: Dict[str, List[str]] = {
    "gcs": ["Only an HMAC key can sign in. A service-account JSON key file, workload "
            "identity and the metadata server are not built.",
            "New objects are found by listing the prefix once a minute. Pub/Sub "
            "notifications are not read.",
            "A bucket with Requester Pays cannot be read.",
            "Tested against a fake of the service, not run against a real Google Cloud "
            "Storage bucket."],
    "azure": ["Only a SAS token or the storage account key can sign in. Microsoft Entra "
              "ID, managed identities and user delegation are not built.",
              "New blobs are found by listing the prefix once a minute. Event Grid "
              "notifications are not read.",
              GROWING_BLOB,
              "Discover reads the first 2,000 blob names under the prefix instead of "
              "walking the folders.",
              "Tested against a fake of the service, not run against a real Azure storage "
              "account."],
}


def prepare_storage(source: Any, kind: str, vendor: str) -> List[str]:
    """The vendor-side steps when the logs are read from a Cloud Storage bucket (`gcs`)
    or an Azure container (`azure`). They end with the step that creates the read-only
    credential."""
    native = NATIVE_PREPARE.get((source.id, kind))
    if native:
        return list(native) + [_STORAGE_PREPARE[kind][1]]
    first, link = _STORAGE_PREPARE[kind]
    return [first % {"vendor": vendor}, link]


__all__ = ["ABOUT", "DELIVERY", "about", "field_guide", "first_event", "prepare",
           "prepare_storage", "setup_sections", "S3_FIELD_GUIDE", "STREAM_FIELD_GUIDE",
           "GCS_FIELD_GUIDE", "AZURE_FIELD_GUIDE", "STORAGE_LIMITS"]
