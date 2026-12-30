"""The client hands back the version a setting was read at.

Three routes read and write one stored value each, and take the `version` the read
gave so that a save made from an older copy is refused: the ingest budget, the playbook
settings and the response targets of alerts. A script could not use that through the
client, which had no way to send the version.
"""

import pytest

from trailgrep.sdk import ApiError, Client

from sdk_testlib import FakeTransport, error_body

KEY = "tgk_" + "ab" * 16


def client_of(*answers):
    transport = FakeTransport(*answers)
    return Client(transport=transport, api_key=KEY), transport


def test_the_budget_is_saved_from_the_version_that_was_read():
    client, transport = client_of((200, {"budget": {"monthly_gb": 500.0}, "version": 3}), (200, {}))
    read = client.usage.budget()
    client.usage.set_budget(600, on_exceed="pause", version=read["version"])
    assert (transport.last["method"], transport.last["path"]) == ("PUT", "/v1/usage/budget")
    assert transport.last["body"] == {"monthly_gb": 600, "on_exceed": "pause", "version": 3}
    # Version 0 is a version: "no budget was saved yet".
    client.usage.set_budget(600, version=0)
    assert transport.last["body"] == {"monthly_gb": 600, "version": 0}


def test_the_playbook_settings_are_changed_from_the_version_that_was_read():
    client, transport = client_of((200, {}))
    client.playbooks.update_settings(approval_expiry_hours=24, version=2)
    assert (transport.last["method"], transport.last["path"]) == ("PUT", "/v1/playbooks/settings")
    assert transport.last["body"] == {"approval_expiry_hours": 24, "version": 2}
    client.playbooks.update_settings(enabled=False, reason="Incident", version=0)
    assert transport.last["body"] == {"enabled": False, "reason": "Incident", "version": 0}


def test_the_response_targets_are_set_from_the_version_that_was_read():
    client, transport = client_of((200, {}))
    client.alerts.set_sla({"critical": {"resolve_minutes": 240}}, version=5)
    assert (transport.last["method"], transport.last["path"]) == ("PUT", "/v1/alerts/sla")
    assert transport.last["body"] == {"value": {"critical": {"resolve_minutes": 240}},
                                      "version": 5}


def test_without_a_version_none_is_sent():
    """A caller that gives no version did not ask for the check; an older server would
    refuse a field it does not know."""
    client, transport = client_of((200, {}))
    client.usage.set_budget(600)
    assert transport.last["body"] == {"monthly_gb": 600}
    client.playbooks.update_settings(approval_expiry_hours=24)
    assert transport.last["body"] == {"approval_expiry_hours": 24}
    client.alerts.set_sla(None)
    assert transport.last["body"] == {"value": None}


def test_a_stale_version_is_raised_with_both_versions():
    client, _ = client_of((409, error_body(
        "version_conflict", "setting lifecycle.budget was changed by someone else: you sent "
        "version 3, the current version is 4; read it again and retry", expected=3, actual=4)))
    with pytest.raises(ApiError) as caught:
        client.usage.set_budget(600, version=3)
    assert (caught.value.status, caught.value.code) == (409, "version_conflict")
