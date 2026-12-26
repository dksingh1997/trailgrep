"""Identity sources: Okta, Google Workspace, Auth0, Duo and 1Password."""

import copy

import pytest

from trailgrep.core import flatten
from trailgrep.sources import get_source

okta = get_source("okta:system")
workspace = get_source("google:workspace")
auth0 = get_source("auth0:logs")
duo_auth = get_source("duo:auth")
duo_admin = get_source("duo:admin")
onepassword = get_source("1password:events")


def flat(source, event):
    return {path: leaves[0] for path, leaves in flatten(source.normalize(event)).items()}


# -- Okta ----------------------------------------------------------------------------------


def test_okta_session_start_success():
    got = okta.normalize(okta.samples[0])
    assert got["event"] == {"action": "user.session.start", "outcome": "success",
                            "provider": "okta"}
    assert got["user"] == {"name": "alice@example.com", "id": "00u1abcdEFGHijklm5d7",
                           "email": "alice@example.com"}
    assert got["source"] == {"ip": "198.51.100.24", "geo": {"country_iso_code": "IE"}}
    assert got["user_agent"]["original"].startswith("Mozilla/5.0")
    assert "resource" not in got and "error" not in got


def test_okta_failure_carries_the_reason_and_non_user_target():
    got = flat(okta, okta.samples[1])
    assert got["event.outcome"] == "failure"
    assert got["error.code"] == "INVALID_CREDENTIALS"
    assert got["resource.name"] == "Okta Verify"
    assert got["resource.type"] == "AuthenticatorEnrollment"
    assert "user.target.name" not in got


def test_okta_splits_user_and_group_targets():
    got = flat(okta, okta.samples[2])
    assert got["user.name"] == "admin@example.com"
    assert got["user.target.name"] == "bob@example.com"
    assert got["resource.name"] == "Production Admins"
    assert got["resource.type"] == "UserGroup"


@pytest.mark.parametrize("result,outcome", [
    ("SUCCESS", "success"), ("ALLOW", "success"), ("FAILURE", "failure"), ("DENY", "failure"),
    ("SKIPPED", "unknown"), ("CHALLENGE", "unknown"), ("UNKNOWN", "unknown"), (None, "unknown"),
])
def test_okta_outcome_values(result, outcome):
    event = copy.deepcopy(okta.samples[0])
    event["outcome"] = {"result": result, "reason": None}
    assert flat(okta, event)["event.outcome"] == outcome


def test_okta_falls_back_to_ip_chain_and_display_name():
    event = copy.deepcopy(okta.samples[0])
    event["client"]["ipAddress"] = None
    event["actor"]["alternateId"] = None
    got = flat(okta, event)
    assert got["source.ip"] == "198.51.100.24"
    assert got["user.name"] == "Alice Example"
    assert "user.email" not in got


# -- Google Workspace ----------------------------------------------------------------------


def test_workspace_login_success_and_failure():
    assert workspace.normalize(workspace.samples[0]) == {
        "event": {"action": "login_success", "outcome": "success", "provider": "login"},
        "user": {"name": "alice@example.com", "id": "100000000000000000001",
                 "email": "alice@example.com"},
        "source": {"ip": "198.51.100.24"},
    }
    failure = flat(workspace, workspace.samples[1])
    assert failure["event.outcome"] == "failure"
    assert failure["error.code"] == "login_failure_invalid_password"
    assert failure["source.ip"] == "2001:db8:1f0a::4c2"


def test_workspace_admin_event_names_the_target_user():
    got = flat(workspace, workspace.samples[2])
    assert got["event.action"] == "GRANT_ADMIN_PRIVILEGE"  # the first inner event
    assert got["event.provider"] == "admin"
    assert got["user.target.name"] == "carol@example.com"


def test_workspace_drive_event_names_the_document():
    got = flat(workspace, workspace.samples[3])
    assert got["event.action"] == "download"
    assert got["resource.name"] == "Customer export Q4.xlsx"
    assert got["resource.type"] == "spreadsheet"


def test_workspace_login_challenge_status_decides_outcome():
    event = copy.deepcopy(workspace.samples[0])
    event["events"][0]["name"] = "login_challenge"
    event["events"][0]["parameters"] = [
        {"name": "login_challenge_status", "value": "Challenge Failed"}]
    assert flat(workspace, event)["event.outcome"] == "failure"
    event["events"][0]["parameters"][0]["value"] = "Challenge Passed"
    assert flat(workspace, event)["event.outcome"] == "success"


def test_workspace_service_caller_without_email():
    event = {"id": {"applicationName": "token", "time": "2026-12-20T10:00:00Z"},
             "actor": {"callerType": "KEY", "key": "example-consumer-key"},
             "events": [{"name": "authorize",
                         "parameters": [{"name": "app_name", "value": "Example App"}]}]}
    got = flat(workspace, event)
    assert got["user.name"] == "example-consumer-key"
    assert "user.email" not in got and "source.ip" not in got
    assert got["resource.name"] == "Example App" and got["resource.type"] == "application"


# -- Auth0 ---------------------------------------------------------------------------------


def test_auth0_success_from_a_log_stream_record():
    assert auth0.normalize(auth0.samples[0]) == {
        "event": {"action": "s", "outcome": "success", "provider": "auth0"},
        "user": {"name": "alice@example.com", "id": "auth0|64a0b1c2d3e4f5a6b7c8d9e0",
                 "email": "alice@example.com"},
        "source": {"ip": "198.51.100.24", "geo": {"country_iso_code": "IE"}},
        "user_agent": {"original": auth0.samples[0]["data"]["user_agent"]},
        "resource": {"name": "Example Customer Portal", "type": "application"},
    }


def test_auth0_accepts_the_management_api_shape():
    inner = auth0.samples[1]["data"]
    assert auth0.normalize(inner) == auth0.normalize(auth0.samples[1])
    got = flat(auth0, inner)
    assert got["event.outcome"] == "failure"
    assert got["error.message"] == "Wrong email or password."


@pytest.mark.parametrize("code,outcome", [
    ("s", "success"), ("ss", "success"), ("seacft", "success"), ("slo", "success"),
    ("f", "failure"), ("fp", "failure"), ("fu", "failure"), ("feacft", "failure"),
    ("limit_wc", "failure"), ("limit_mu", "failure"), ("pwd_leak", "failure"),
    ("sys_os_update_start", "unknown"), ("w", "unknown"), ("gd_enrollment_complete", "unknown"),
])
def test_auth0_type_codes(code, outcome):
    assert flat(auth0, {"data": {"type": code}})["event.outcome"] == outcome


# -- Duo -----------------------------------------------------------------------------------


def test_duo_auth_success():
    assert duo_auth.normalize(duo_auth.samples[0]) == {
        "event": {"action": "authentication", "outcome": "success", "provider": "duo"},
        "user": {"name": "alice", "id": "DUEXAMPLE0000000001", "email": "alice@example.com"},
        "source": {"ip": "198.51.100.24", "geo": {"country_iso_code": "IE"}},
        "resource": {"name": "Example VPN", "type": "application"},
    }


def test_duo_auth_fraud_is_a_failure_with_its_reason():
    got = flat(duo_auth, duo_auth.samples[1])
    assert got["event.outcome"] == "failure"
    assert got["error.code"] == "user_marked_fraud"


def test_duo_auth_unrecognised_result_is_unknown():
    event = dict(duo_auth.samples[0], result="pending")
    got = flat(duo_auth, event)
    assert got["event.outcome"] == "unknown" and "error.code" not in got


def test_duo_admin_activity_record():
    assert duo_admin.normalize(duo_admin.samples[0]) == {
        "event": {"action": "user_update", "outcome": "success", "provider": "duo"},
        "user": {"name": "Erin Admin", "id": "DEEXAMPLE0000000001", "target": {"name": "bob"}},
        "source": {"ip": "198.51.100.77", "geo": {"country_iso_code": "IE"}},
        "resource": {"name": "bob", "type": "user"},
    }
    failure = flat(duo_admin, duo_admin.samples[1])
    assert failure["event.outcome"] == "failure"
    assert failure["event.action"] == "admin_login_error"
    assert failure["user.email"] == "admin@example.com"


def test_duo_admin_legacy_record():
    got = flat(duo_admin, duo_admin.samples[2])
    assert got == {"event.action": "integration_create", "event.outcome": "success",
                   "event.provider": "duo", "user.name": "Erin Admin",
                   "resource.name": "Example SSO"}


# -- 1Password -----------------------------------------------------------------------------


def test_onepassword_signin_attempts():
    assert onepassword.normalize(onepassword.samples[0]) == {
        "event": {"action": "credentials_ok", "outcome": "success", "provider": "1password"},
        "user": {"name": "alice@example.com", "id": "EXAMPLEUSERALICE00000000A1",
                 "email": "alice@example.com"},
        "source": {"ip": "198.51.100.24", "geo": {"country_iso_code": "IE"}},
    }
    failed = flat(onepassword, onepassword.samples[1])
    assert failed["event.outcome"] == "failure"
    assert failed["error.code"] == "password_secret_bad"


def test_onepassword_item_usage():
    got = flat(onepassword, onepassword.samples[2])
    assert got["event.action"] == "reveal"
    assert got["resource.name"] == "EXAMPLEITEM0000000000000C3"
    assert got["resource.type"] == "item"
    assert got["user.email"] == "alice@example.com"


def test_onepassword_audit_event():
    got = flat(onepassword, onepassword.samples[3])
    assert got["event.action"] == "join"
    assert got["user.name"] == "admin@example.com"
    assert got["user.target.name"] == "bob@example.com"
    assert got["resource.name"] == "Owners" and got["resource.type"] == "gm"
    assert got["source.ip"] == "198.51.100.77"


def test_onepassword_audit_event_without_actor_details():
    event = {"uuid": "X", "action": "delete", "actor_uuid": "EXAMPLEUSERERIN000000000D4",
             "object_type": "vault", "object_uuid": "EXAMPLEVAULT000000000000C3"}
    got = flat(onepassword, event)
    assert got["user.name"] == got["user.id"] == "EXAMPLEUSERERIN000000000D4"
    assert got["resource.name"] == "EXAMPLEVAULT000000000000C3"
