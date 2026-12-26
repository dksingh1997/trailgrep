"""Cloud, network and SaaS sources: GitHub, Kubernetes, GCP, Azure, Cloudflare, Slack, Atlassian."""

import copy

import pytest

from trailgrep.core import flatten
from trailgrep.sources import get_source

github = get_source("github:audit")
k8s = get_source("k8s:audit")
gcp = get_source("gcp:audit")
azure = get_source("azure:activity")
cf_http = get_source("cloudflare:http")
cf_dns = get_source("cloudflare:dns")
slack = get_source("slack:audit")
atlassian = get_source("atlassian:audit")


def flat(source, event):
    return {path: leaves[0] for path, leaves in flatten(source.normalize(event)).items()}


# -- GitHub --------------------------------------------------------------------------------


def test_github_member_added():
    assert github.normalize(github.samples[0]) == {
        "event": {"action": "org.add_member", "outcome": "success", "provider": "github"},
        "user": {"name": "alice-example", "id": "1000001", "email": "alice@example.com",
                 "target": {"name": "bob-example"}},
        "source": {"ip": "198.51.100.24", "geo": {"country_iso_code": "IE"}},
        "user_agent": {"original": github.samples[0]["user_agent"]},
        "resource": {"name": "example-org", "type": "organization"},
    }


def test_github_rejected_push_is_a_failure_on_the_repository():
    got = flat(github, github.samples[1])
    assert got["event.outcome"] == "failure"
    assert got["resource.name"] == "example-org/payments-api"
    assert got["resource.type"] == "repository"


def test_github_git_event_without_ip():
    got = flat(github, github.samples[2])
    assert got["event.action"] == "git.clone"
    assert got["resource.name"] == "example-org/infrastructure"
    assert "source.ip" not in got and "user.target.name" not in got


@pytest.mark.parametrize("action,outcome", [
    ("user.failed_login", "failure"), ("user.login", "success"),
    ("workflows.rejected_workflow_job", "failure"), ("repo.access", "success"),
])
def test_github_outcome_from_action_name(action, outcome):
    assert flat(github, {"action": action})["event.outcome"] == outcome


# -- Kubernetes ----------------------------------------------------------------------------


def test_k8s_allowed_secret_read():
    assert k8s.normalize(k8s.samples[0]) == {
        "event": {"action": "get", "outcome": "success", "provider": "kubernetes"},
        "user": {"name": "alice@example.com", "email": "alice@example.com",
                 "id": "aws-iam-authenticator:111122223333:AROACKCEVSQ6C2EXAMPLE"},
        "source": {"ip": "198.51.100.24"},
        "related": {"ip": ["198.51.100.24"]},
        "user_agent": {"original": "kubectl/v1.31.2 (darwin/arm64) kubernetes/5864a46"},
        "resource": {"name": "payments/db-credentials", "type": "secrets"},
    }


def test_k8s_every_source_address_is_kept_and_the_first_is_the_client():
    # A request that came through a proxy: the client first, then the proxy.
    got = k8s.normalize(k8s.samples[1])
    assert got["source"] == {"ip": "10.42.3.17"}
    assert got["related"] == {"ip": ["10.42.3.17", "203.0.113.80"]}
    # Values that are not addresses are left out; none at all leaves both fields out.
    event = dict(k8s.samples[1], sourceIPs=["not-an-address", "198.51.100.9", "198.51.100.9"])
    got = k8s.normalize(event)
    assert got["source"] == {"ip": "198.51.100.9"} and got["related"] == {"ip": ["198.51.100.9"]}
    got = k8s.normalize(dict(k8s.samples[1], sourceIPs=[]))
    assert "source" not in got and "related" not in got


def test_sources_that_carry_a_key_or_token_id_write_the_acting_credential():
    from trailgrep.sources import get_source

    def key_of(source_id, sample):
        source = get_source(source_id)
        return (source.normalize(source.samples[sample]).get("user") or {}).get("access_key")

    # GitHub: the hash of the token; Okta: the API token; OpenAI: the API key;
    # Google Cloud: the service account key; EKS: the AWS key of the caller.
    assert key_of("github:audit", 1) == {"id": "ZXhhbXBsZS1oYXNoZWQtdG9rZW4tbm90LXJlYWw="}
    assert key_of("github:audit", 0) is None                     # a browser session
    assert key_of("openai:audit", 0) == {"id": "key_Zx81TtQ0aB"}
    assert key_of("gcp:audit", 1) == {"id": "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567"}
    assert key_of("aws:eksaudit", 0) == {"id": "ASIAIOSFODNN7EXAMPLE"}
    okta = get_source("okta:system")
    event = dict(okta.samples[0], transaction={"type": "WEB", "id": "abc", "detail": {
        "requestApiTokenId": "00T1abcdEFGHijklm5d7"}})
    assert okta.normalize(event)["user"]["access_key"] == {"id": "00T1abcdEFGHijklm5d7"}
    assert "access_key" not in okta.normalize(okta.samples[0])["user"]
    # A GitHub entry with only the token's number still names the token.
    github = get_source("github:audit")
    entry = {k: v for k, v in github.samples[1].items() if k != "hashed_token"}
    assert github.normalize(entry)["user"]["access_key"] == {"id": "900001"}


def test_k8s_forbidden_exec():
    got = flat(k8s, k8s.samples[1])
    assert got["event.outcome"] == "failure"
    assert got["error.code"] == "Forbidden"
    assert "forbidden" in got["error.message"]
    assert got["resource.type"] == "pods/exec"
    assert got["source.ip"] == "10.42.3.17"  # the first address in the chain


def test_k8s_request_received_stage_and_impersonation():
    got = flat(k8s, k8s.samples[2])
    assert got["event.outcome"] == "unknown"
    assert got["user.name"] == "system:anonymous"
    assert got["user.target.name"] == "bob@example.com"
    assert got["resource.name"] == "default" and got["resource.type"] == "pods"


def test_k8s_failure_without_reason_uses_the_status_code():
    event = copy.deepcopy(k8s.samples[1])
    event["responseStatus"] = {"code": 500}
    got = flat(k8s, event)
    assert got["event.outcome"] == "failure" and got["error.code"] == "500"


# -- GCP -----------------------------------------------------------------------------------


def test_gcp_success():
    assert gcp.normalize(gcp.samples[0]) == {
        "event": {"action": "google.iam.admin.v1.CreateServiceAccountKey", "outcome": "success",
                  "provider": "iam.googleapis.com"},
        "user": {"name": "alice@example.com", "id": "user:alice@example.com",
                 "email": "alice@example.com"},
        "source": {"ip": "198.51.100.24"},
        "user_agent": {"original": "google-cloud-sdk gcloud/502.0.0 command/"
                                   "gcloud.iam.service-accounts.keys.create"},
        "cloud": {"provider": "gcp", "account": {"id": "example-project"}},
        "resource": {"name": "projects/-/serviceAccounts/100000000000000000101",
                     "type": "service_account"},
    }


def test_gcp_permission_denied():
    got = flat(gcp, gcp.samples[1])
    assert got["event.outcome"] == "failure"
    assert got["error.code"] == "7"
    assert got["error.message"].startswith("Permission 'storage.buckets.setIamPolicy' denied")
    assert got["cloud.region"] == "europe-west1"


def test_gcp_internal_caller_and_project_from_log_name():
    event = copy.deepcopy(gcp.samples[0])
    event["protoPayload"]["requestMetadata"]["callerIp"] = "gce-internal-ip"
    del event["resource"]["labels"]["project_id"]
    got = flat(gcp, event)
    assert "source.ip" not in got
    assert got["cloud.account.id"] == "example-project"


# -- Azure ---------------------------------------------------------------------------------


def test_azure_success():
    got = flat(azure, azure.samples[0])
    assert got["event.action"] == "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE"
    assert got["event.provider"] == "MICROSOFT.NETWORK"
    assert got["event.outcome"] == "success"
    assert got["user.name"] == got["user.email"] == "alice@example.com"
    assert got["user.id"] == "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c"
    assert got["cloud.account.id"] == "00000000-1111-2222-3333-444444444444"
    assert got["resource.type"] == "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS"
    assert "error.code" not in got


def test_azure_failure_by_service_principal_strips_the_port():
    got = flat(azure, azure.samples[1])
    assert got["event.outcome"] == "failure"
    assert got["error.code"] == "Failed.Forbidden"
    assert "AuthorizationFailed" in got["error.message"]
    assert got["source.ip"] == "203.0.113.80"
    assert got["user.name"] == "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f"  # the app id
    assert got["cloud.region"] == "westeurope"


def test_azure_rest_api_shape_and_in_progress_result():
    event = {
        "caller": "alice@example.com",
        "eventTimestamp": "2026-12-20T10:10:00Z",
        "operationName": {"value": "Microsoft.Compute/virtualMachines/start/action",
                          "localizedValue": "Start Virtual Machine"},
        "status": {"value": "Started"},
        "subscriptionId": "00000000-1111-2222-3333-444444444444",
        "httpRequest": {"clientIpAddress": "198.51.100.24", "method": "POST"},
    }
    got = flat(azure, event)
    assert got["event.action"] == "Microsoft.Compute/virtualMachines/start/action"
    assert got["event.outcome"] == "unknown"
    assert got["user.email"] == "alice@example.com"
    assert got["source.ip"] == "198.51.100.24"
    assert got["cloud.account.id"] == "00000000-1111-2222-3333-444444444444"


# -- Cloudflare ----------------------------------------------------------------------------


def test_cloudflare_http_success():
    assert cf_http.normalize(cf_http.samples[0]) == {
        "event": {"action": "POST", "outcome": "success", "provider": "cloudflare"},
        "source": {"ip": "198.51.100.24", "port": 51822, "geo": {"country_iso_code": "IE"}},
        "user_agent": {"original": cf_http.samples[0]["ClientRequestUserAgent"]},
        "destination": {"ip": "192.0.2.10"},
        "url": {"domain": "app.example.com", "path": "/api/v1/login"},
        "http": {"request": {"method": "POST"}, "response": {"status_code": 200}},
        "resource": {"name": "app.example.com", "type": "host"},
    }


def test_cloudflare_http_blocked_request():
    got = flat(cf_http, cf_http.samples[1])
    assert got["event.outcome"] == "failure" and got["error.code"] == "403"
    assert "destination.ip" not in got  # the request never reached the origin


def test_cloudflare_http_minimal_field_list_and_unix_status_string():
    got = flat(cf_http, {"ClientIP": "198.51.100.24", "ClientRequestURI": "/a?b=1",
                         "EdgeResponseStatus": "301"})
    assert got == {"event.outcome": "success", "event.provider": "cloudflare",
                   "source.ip": "198.51.100.24", "url.path": "/a",
                   "http.response.status_code": 301}


def test_cloudflare_dns_authoritative():
    assert cf_dns.normalize(cf_dns.samples[0]) == {
        "event": {"action": "dns.query", "outcome": "success", "provider": "cloudflare"},
        "source": {"ip": "198.51.100.24"},
        "dns": {"question": {"name": "app.example.com", "type": "A"}, "response_code": "NOERROR"},
        "resource": {"name": "app.example.com", "type": "domain"},
    }
    nxdomain = flat(cf_dns, cf_dns.samples[1])
    assert nxdomain["event.outcome"] == "failure"
    assert nxdomain["dns.question.type"] == "TXT"
    assert nxdomain["error.code"] == "NXDOMAIN"


def test_cloudflare_dns_gateway_block():
    got = flat(cf_dns, cf_dns.samples[2])
    assert got["event.outcome"] == "failure"
    assert got["error.code"] == "blockedByCategory"
    assert got["user.email"] == "bob@example.com"
    assert got["source.ip"] == "192.0.2.61"
    assert got["dns.question.type"] == "AAAA"


def test_cloudflare_dns_unknown_numeric_codes_pass_through():
    got = flat(cf_dns, {"QueryName": "example.com.", "QueryType": 9999, "ResponseCode": 23})
    assert got["dns.question.name"] == "example.com"
    assert got["dns.question.type"] == "9999"
    assert got["dns.response_code"] == "23" and got["event.outcome"] == "failure"


# -- Slack ---------------------------------------------------------------------------------


def test_slack_login():
    assert slack.normalize(slack.samples[0]) == {
        "event": {"action": "user_login", "outcome": "success", "provider": "slack"},
        "user": {"name": "Alice Example", "id": "W0EXAMPLE01", "email": "alice@example.com",
                 "target": {"name": "alice@example.com"}},
        "source": {"ip": "198.51.100.24"},
        "user_agent": {"original": slack.samples[0]["context"]["ua"]},
        "resource": {"name": "Alice Example", "type": "user"},
    }
    assert flat(slack, slack.samples[1])["event.outcome"] == "failure"


def test_slack_channel_entity_is_a_resource_not_a_target_user():
    got = flat(slack, slack.samples[2])
    assert got["resource.name"] == "incident-2026-12"
    assert got["resource.type"] == "channel"
    assert "user.target.name" not in got
    assert got["source.ip"] == "2001:db8:1f0a::4c2"


# -- Atlassian -----------------------------------------------------------------------------


def test_atlassian_group_change():
    assert atlassian.normalize(atlassian.samples[0]) == {
        "event": {"action": "user_added_to_group", "outcome": "success",
                  "provider": "atlassian"},
        "user": {"name": "admin@example.com", "email": "admin@example.com",
                 "id": "557058:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
                 "target": {"name": "bob@example.com"}},
        "source": {"ip": "198.51.100.77", "geo": {"country_iso_code": "IE"}},
        "resource": {"name": "site-admins", "type": "groups"},
    }


def test_atlassian_failed_login_falls_back_to_the_container():
    got = flat(atlassian, atlassian.samples[1])
    assert got["event.outcome"] == "failure"
    assert got["resource.name"] == "Example Corp"
    assert got["resource.type"] == "organizations"
    assert "user.target.name" not in got
