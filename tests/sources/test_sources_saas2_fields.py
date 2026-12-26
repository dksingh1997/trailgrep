"""What the second batch of SaaS and identity sources put into the normalised fields."""

import pytest

from trailgrep.core import flatten
from trailgrep.sources import get_source


def fields(source_id, event):
    """The normalised fields of one event as a flat `{path: value}` dict."""
    return {path: leaves[0] for path, leaves in flatten(get_source(source_id).normalize(event))
            .items()}


def sample(source_id, index):
    return fields(source_id, get_source(source_id).samples[index])


@pytest.mark.parametrize("source_id,index,expected", [
    ("google:alerts", 0, {"event.action": "Suspicious login", "source.ip": "203.0.113.80",
                          "user.email": "alice@example.com"}),
    ("jamf:audit", 0, {"http.request.method": "POST", "url.path": "/api/v1/blueprints"}),
    ("jamf:inventory", 0, {"resource.name": "alice-mbp", "resource.type": "computer"}),
    ("sophos:events", 2, {"destination.ip": "203.0.113.80", "destination.port": 8443}),
    ("sophos:alerts", 0, {"event.outcome": "failure", "error.code": "CLEANUP_FAILED"}),
    ("sublime:audit", 1, {"event.action": "message_group.trash",
                          "resource.type": "message_group"}),
    ("sublime:messages", 0, {"user.target.name": "bob@example.com",
                             "url.domain": "example.net"}),
    ("lacework:alerts", 1, {"event.action": "UnauthorizedAPICall", "event.provider": "AWS"}),
    ("lacework:audit", 1, {"event.outcome": "failure", "user.name": "bob@example.com"}),
    ("entra:signin", 1, {"event.outcome": "failure", "error.code": "50126",
                         "source.geo.country_iso_code": "FR", "source.ip": "203.0.113.77",
                         "resource.name": "Windows Azure Service Management API"}),
    ("entra:audit", 0, {"event.action": "Update user", "user.target.name": "carol@example.com",
                        "source.ip": "198.51.100.61", "resource.type": "User"}),
    ("entra:audit", 1, {"event.outcome": "failure",
                        "user.name": "Example Provisioning Service",
                        "user.id": "7f6e5d4c-3b2a-4190-8f7e-6d5c4b3a2910"}),
    ("m365:audit", 1, {"event.action": "Add user.", "user.target.name": "user001@example.com",
                       "event.outcome": "success"}),
    ("m365:audit", 2, {"resource.type": "File", "source.ip": "203.0.113.18",
                       "event.outcome": "unknown"}),
    ("gitlab:audit", 1, {"event.outcome": "failure", "resource.name": "example-org",
                         "user.email": "bob@example.com", "source.ip": "203.0.113.9"}),
    ("gitlab:audit", 2, {"event.action": "change email address",
                         "user.target.name": "Carol Example"}),
    ("tailscale:audit", 0, {"event.action": "NODE.UPDATE.KEY_EXPIRY_TIME",
                            "resource.name": "build-server.example.ts.net"}),
    ("tailscale:audit", 2, {"event.outcome": "failure", "event.action": "TAILNET.UPDATE.ACL"}),
    ("tailscale:network", 1, {"source.ip": "10.64.10.33", "source.port": 60022,
                              "destination.ip": "10.20.0.15", "destination.port": 22,
                              "network.transport": "tcp", "event.action": "subnet-traffic"}),
    ("openai:audit", 2, {"event.outcome": "failure", "error.code": "invalid_credentials",
                         "source.geo.country_iso_code": "DE", "user.id": "user-1Zx4cVb7"}),
    ("snowflake:login", 1, {"event.outcome": "failure", "error.code": "390100",
                            "user_agent.original": "PYTHON_DRIVER 3.12.4"}),
    ("snowflake:query", 0, {"event.action": "SELECT", "resource.name": "SALES.PUBLIC",
                            "resource.type": "schema"}),
    ("snowflake:access", 1, {"event.action": "WRITE", "resource.name": "SALES.RAW.ORDERS"}),
    ("snowflake:access", 2, {"event.action": "ALTER", "resource.type": "Table"}),
])
def test_sample_fields(source_id, index, expected):
    found = sample(source_id, index)
    assert {path: found.get(path) for path in expected} == expected


def test_m365_sign_in_outcome_follows_the_operation_not_result_status():
    # Microsoft: for sign-ins `ResultStatus: Succeeded` only says the HTTP call worked.
    failed = sample("m365:audit", 0)
    assert failed["event.outcome"] == "failure" and failed["error.code"] == "50126"
    assert failed["error.message"] == "InvalidUserNameOrPassword"
    ok = fields("m365:audit", {"Operation": "UserLoggedIn", "ResultStatus": "Succeeded",
                               "ErrorCode": "0", "UserId": "alice@example.com",
                               "ActorIpAddress": "198.51.100.9"})
    assert ok["event.outcome"] == "success" and "error.code" not in ok
    assert ok["source.ip"] == "198.51.100.9"
    admin = fields("m365:audit", {"Operation": "Set-Mailbox", "ResultStatus": "False",
                                  "ClientIP": "[2001:db8::7]:443"})
    assert admin["event.outcome"] == "failure" and admin["source.ip"] == "2001:db8::7"
    assert fields("m365:audit", {"Operation": "New-InboxRule",
                                 "ResultStatus": True})["event.outcome"] == "success"


def test_entra_sign_in_without_status_is_unknown():
    found = fields("entra:signin", {"userDisplayName": "Alice Example", "ipAddress": "n/a",
                                    "location": {"countryOrRegion": "Germany"}})
    assert found == {"event.action": "sign-in", "event.outcome": "unknown",
                     "event.provider": "entra", "user.name": "Alice Example"}
    timeout = fields("entra:audit", {"activityDisplayName": "Add user", "result": "timeout"})
    assert timeout["event.outcome"] == "failure"
    assert fields("entra:audit", {"result": "unknownFutureValue"})["event.outcome"] == "unknown"


def test_gitlab_instance_scope_and_events_without_a_type():
    found = fields("gitlab:audit", {
        "author_id": 43, "entity_type": "Gitlab::Audit::InstanceScope",
        "event_name": "audit_events_streaming_instance_headers_create",
        "details": {"author_name": "Administrator", "target_details": "unknown",
                    "target_type": "AuditEvents::Streaming::InstanceHeader",
                    "ip_address": "10.0.0.7", "entity_path": "gitlab_instance"}})
    assert found["resource.type"] == "AuditEvents::Streaming::InstanceHeader"
    assert found["user.id"] == "43" and found["source.ip"] == "10.0.0.7"
    scope = fields("gitlab:audit", {"entity_type": "Gitlab::Audit::InstanceScope",
                                    "event_name": "x", "details": {"entity_path": "inst"}})
    assert scope["resource.type"] == "Instance" and scope["resource.name"] == "inst"
    assert fields("gitlab:audit", {"details": {"remove": "user_access"}})["event.action"] == (
        "remove user_access")
    assert get_source("gitlab:audit").normalize({"id": 1}) == {"event": {"provider": "gitlab"}}


def test_tailscale_failed_requests_and_empty_flow_messages():
    denied = fields("tailscale:audit", {"action": "UPDATE", "actor": {"id": "k1", "type":
                                                                      "OAUTH_CLIENT"},
                                        "target": {"type": "FAILED_REQUEST", "name": "acl"}})
    assert denied["event.action"] == "FAILED_REQUEST.UPDATE"
    assert denied["event.outcome"] == "failure" and denied["user.id"] == "k1"
    quiet = fields("tailscale:network", {"nodeId": "nBLYviWLGB21DEVEL", "virtualTraffic": []})
    assert quiet["event.action"] == "no-traffic" and "source.ip" not in quiet
    v6 = fields("tailscale:network", {"nodeId": "n1", "physicalTraffic": [
        {"proto": "udp", "src": "[fd7a:115c:a1e0::1]:41641", "dst": "198.51.100.3:3478"}]})
    assert v6["source.ip"] == "fd7a:115c:a1e0::1" and v6["source.port"] == 41641
    assert v6["network.transport"] == "udp" and v6["event.action"] == "physical-traffic"
    assert get_source("tailscale:network").normalize({"unrelated": 1}) == {}


def test_openai_actor_can_be_a_service_account_key():
    found = fields("openai:audit", {
        "id": "audit_log-1", "type": "service_account.deleted", "effective_at": 1797760000,
        "actor": {"type": "api_key", "api_key": {"id": "key_1", "type": "service_account",
                                                 "service_account": {"id": "svc_acct_abc"}}},
        "service_account.deleted": {"id": "svc_acct_old"}})
    assert found["user.name"] == "svc_acct_abc" and found["user.id"] == "svc_acct_abc"
    assert found["resource.name"] == "svc_acct_old"
    assert found["resource.type"] == "service_account" and found["event.outcome"] == "success"
    assert "error.code" not in sample("openai:audit", 0)


def test_snowflake_rows_with_lower_case_columns_and_json_text():
    login = fields("snowflake:login", {"event_id": "1", "event_type": "LOGIN",
                                       "user_name": "JSMITH", "is_success": "NO",
                                       "client_ip": "INTERNAL_SNOWFLAKE_IP/0.0.0.0",
                                       "error_code": 390144})
    assert login["event.outcome"] == "failure" and login["error.code"] == "390144"
    assert login["user.name"] == "JSMITH" and "source.ip" not in login
    incident = fields("snowflake:query", {"QUERY_ID": "q1", "EXECUTION_STATUS": "incident",
                                          "DATABASE_NAME": "SALES"})
    assert incident["event.outcome"] == "failure" and incident["event.action"] == "UNKNOWN"
    assert incident["resource.type"] == "database"
    text_columns = fields("snowflake:access", {
        "QUERY_ID": "q2", "USER_NAME": "JSMITH",
        "DIRECT_OBJECTS_ACCESSED": '[{"objectDomain": "View", "objectName": "DB.S.V1"}]',
        "OBJECTS_MODIFIED": "[]", "OBJECT_MODIFIED_BY_DDL": None})
    assert text_columns["event.action"] == "READ" and text_columns["resource.name"] == "DB.S.V1"
    assert fields("snowflake:access", {"QUERY_ID": "q3"})["event.action"] == "QUERY"
    for source_id in ("snowflake:login", "snowflake:query", "snowflake:access"):
        assert get_source(source_id).normalize({"other": 1}) == {}
        assert "Key-pair (JWT) authentication is not supported" in get_source(source_id).setup


@pytest.mark.parametrize("source_id,needle", [
    ("entra:signin", "AuditLog.Read.All"), ("entra:audit", "AuditLog.Read.All"),
    ("m365:audit", "ActivityFeed.Read"), ("gitlab:audit", "read_api"),
    ("tailscale:audit", "logs:configuration:read"), ("tailscale:network", "logs:network:read"),
    ("openai:audit", "Admin API key"), ("snowflake:login", "SNOWFLAKE.SECURITY_VIEWER"),
    ("snowflake:query", "SNOWFLAKE.GOVERNANCE_VIEWER"),
    ("snowflake:access", "SNOWFLAKE.GOVERNANCE_VIEWER"), ("google:alerts", "apps.alerts"),
    ("jamf:audit", "audit:read"), ("sophos:events", "Service Principal ReadOnly"),
    ("sublime:audit", "read_audit_log"), ("lacework:audit", "read-only"),
])
def test_setup_names_the_exact_permission(source_id, needle):
    assert needle in get_source(source_id).setup
