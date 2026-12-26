"""What a playbook may contain, which alerts it matches, and the kept-secret guard."""

import pytest

from trailgrep.respond import HIGH, LOW, get_action, list_actions
from trailgrep.respond import model
from trailgrep.store import ValidationError
from trailgrep.store.kinds import is_secret_key

from respond_helpers import (OKTA_TOKEN, close_step, make, note_step, okta_step, person,
                             playbook, sessions_step)


def refused(body, field=None, old=None):
    with pytest.raises(ValidationError) as caught:
        model.clean(body, old)
    if field is not None:
        assert caught.value.field == field, caught.value
    return str(caught.value)


def webhook(**params):
    settings = {"url": "https://hooks.example.com/run/{{ alert.id }}"}
    settings.update(params)
    return {"action": "webhook", "params": settings}


# ------------------------------------------------------------------- the catalog

def test_every_action_declares_a_risk_and_stores_its_secrets_encrypted():
    actions = list_actions()
    assert {action.name for action in actions} == {
        "webhook", "notify", "add_to_lookup", "create_case", "add_alert_note", "close_alert",
        "okta.user.suspend", "okta.user.clear_sessions", "entra.user.disable",
        "entra.user.revoke_sessions", "google.user.suspend", "aws.iam.deactivate_access_key",
        "aws.iam.attach_deny_all", "github.org.remove_member",
        "crowdstrike.host.contain", "crowdstrike.host.lift_containment",
        "sentinelone.agent.disconnect", "sentinelone.agent.reconnect",
        "cloudflare.block_ip", "cloudflare.unblock_ip", "aws.waf.block_ip",
        "aws.waf.unblock_ip", "aws.ec2.isolate_instance", "aws.ec2.restore_instance",
        "aws.iam.revoke_role_sessions", "jira.create_issue", "github.create_issue",
        "pagerduty.create_incident"}
    for action in actions:
        assert action.risk in (LOW, HIGH)
        assert action.label and action.about
        # an action that names its undo names a real action, and that one names it back
        if action.undo is not None:
            assert get_action(action.undo).undo == action.name, action.name
        assert all(isinstance(name, str) and name for name in action.outputs)
        for param in action.params:
            if param.secret:
                assert is_secret_key(param.name), (action.name, param.name)
        for name in action.binding:
            assert action.param(name) is not None


TICKETS = ("github.create_issue", "jira.create_issue", "pagerduty.create_incident")


def test_anything_that_changes_something_outside_trailgrep_is_high_risk():
    risk = {action.name: action.risk for action in list_actions()}
    low = sorted(name for name, value in risk.items() if value == LOW)
    # Low risk: Trailgrep's own data, a message through a sink, and a ticket in the one
    # place the playbook names. A ticket records something; it changes nothing it is about.
    assert low == sorted(("add_alert_note", "add_to_lookup", "close_alert", "create_case",
                          "notify") + TICKETS)
    assert risk["webhook"] == HIGH
    assert all(value == HIGH for name, value in risk.items()
               if "." in name and name not in TICKETS)
    # a ticket goes to an address that is fixed text, never to one taken from an alert
    for name in TICKETS:
        action = get_action(name)
        assert not action.is_idempotent({}) and action.outputs == ("key", "url", "id")


def test_only_actions_that_are_safe_to_repeat_say_so():
    safe = {action.name for action in list_actions() if action.idempotent}
    assert safe == {"close_alert", "okta.user.clear_sessions", "entra.user.disable",
                    "entra.user.revoke_sessions", "google.user.suspend",
                    "aws.iam.deactivate_access_key", "aws.iam.attach_deny_all",
                    "aws.iam.revoke_role_sessions", "aws.waf.block_ip", "aws.waf.unblock_ip",
                    "aws.ec2.restore_instance", "cloudflare.block_ip",
                    "cloudflare.unblock_ip"}


# ------------------------------------------------------------------------ clean

def test_defaults_are_filled_in():
    cleaned = model.clean({"name": " Contain ", "steps": [
        {"action": "add_alert_note", "params": {"note": "seen"}}, okta_step()]})
    assert cleaned["name"] == "Contain"
    assert cleaned["trigger"] == "manual" and cleaned["enabled"] is True
    assert cleaned["max_runs_per_hour"] == model.DEFAULT_RATE
    assert [step["id"] for step in cleaned["steps"]] == ["step-1", "suspend"]
    assert [step["timeout_seconds"] for step in cleaned["steps"]] == [15, 15]
    assert [step["requires_approval"] for step in cleaned["steps"]] == [False, True]
    assert cleaned["requires_approval"] is True


def test_a_low_risk_step_may_ask_for_approval_and_a_high_risk_step_cannot_skip_it():
    cleaned = model.clean(playbook(note_step(requires_approval=True)))
    assert cleaned["steps"][0]["requires_approval"] is True
    step = okta_step()
    step["requires_approval"] = False
    message = refused(playbook(step), "steps.0.requires_approval")
    assert "always waits for approval" in message


def test_what_the_api_returns_can_be_sent_back():
    app, service, _clock, _wire = make()
    record = service.create(playbook(note_step(), close_step()), actor=person(app))
    shown = service.view(record)
    assert shown["runs_30d"] == 0 and shown["steps"][0]["risk"] == "low"
    again = model.clean(shown)
    assert again["steps"] == [{key: step[key] for key in (
        "id", "action", "params", "timeout_seconds", "requires_approval")}
        for step in shown["steps"]]


@pytest.mark.parametrize("body, field", [
    ({"steps": [note_step()]}, "name"),
    ({"name": "x", "steps": []}, "steps"),
    ({"name": "x", "steps": [note_step()], "colour": "red"}, "colour"),
    ({"name": "x", "steps": [note_step()], "trigger": "hourly"}, "trigger"),
    ({"name": "x", "steps": [note_step()], "enabled": "yes"}, "enabled"),
    ({"name": "x", "steps": [note_step()], "max_runs_per_hour": 0}, "max_runs_per_hour"),
    ({"name": "x", "steps": [note_step()], "max_runs_per_hour": True}, "max_runs_per_hour"),
    ({"name": "x", "steps": [note_step(), note_step()]}, "steps.1.id"),
    ({"name": "x", "steps": [note_step(id="Not A Slug")]}, "steps.0.id"),
    ({"name": "x", "steps": [note_step(timeout_seconds=0)]}, "steps.0.timeout_seconds"),
    ({"name": "x", "steps": [note_step(timeout_seconds=61)]}, "steps.0.timeout_seconds"),
    ({"name": "x", "steps": [note_step(retries=5)]}, "steps.0.retries"),
    ({"name": "x", "steps": [{"action": "rm -rf"}]}, "steps.0.action"),
    ({"name": "x", "steps": [{"action": "add_alert_note"}]}, "steps.0.params.note"),
    ({"name": "x", "steps": [{"action": "add_alert_note",
                              "params": {"note": "a", "colour": "red"}}]},
     "steps.0.params.colour"),
    ({"name": "x", "steps": [{"action": "add_alert_note",
                              "params": {"note": "{% if %}"}}]}, "steps.0.params.note"),
    ({"name": "x", "steps": [{"action": "close_alert",
                              "params": {"resolution": "solved"}}]},
     "steps.0.params.resolution"),
])
def test_wrong_playbooks_are_refused_with_the_field(body, field):
    refused(body, field)


def test_a_playbook_has_at_most_twenty_steps():
    steps = [note_step(id="s%d" % index) for index in range(model.MAX_STEPS + 1)]
    assert "at most 20 steps" in refused(playbook(*steps), "steps")


def test_fixed_settings_cannot_hold_placeholders():
    message = refused(playbook(okta_step(domain="{{ alert.group.domain }}")),
                      "steps.0.params.domain")
    assert "fixed text" in message
    refused(playbook(okta_step(domain="https://example.okta.com/")), "steps.0.params.domain")


@pytest.mark.parametrize("url", [
    "https://{{ alert.group.host }}/hook",          # alert data would choose the host
    "https://hooks.example.com{{ alert.id }}/hook",  # or extend it
    "{{ input.url }}",
    "http://hooks.example.com/run",                 # plain http
    "https://10.0.0.5/run",                         # private address
    "https://127.0.0.1/run",
    "https://169.254.169.254/latest/meta-data/",    # cloud metadata
    "https://user:pass@hooks.example.com/run",
    "ftp://hooks.example.com/run",
])
def test_a_webhook_address_that_is_not_safe_is_refused_on_save(url):
    refused(playbook(webhook(url=url)), "steps.0.params.url")


def test_a_private_webhook_address_needs_the_explicit_setting():
    cleaned = model.clean(playbook(webhook(url="http://10.0.0.5:8080/run", allow_private=True,
                                           allow_http=True)))
    assert cleaned["steps"][0]["params"]["allow_private"] is True
    # The metadata address stays refused even then.
    refused(playbook(webhook(url="https://169.254.169.254/x", allow_private=True)),
            "steps.0.params.url")
    # The advice names the step, where the setting is, and not a sink.
    message = refused(playbook(webhook(url="https://10.0.0.5/run")), "steps.0.params.url")
    assert "set allow_private on the step" in message and "sink" not in message


def test_webhook_settings_that_do_not_fit_together_are_refused():
    refused(playbook(webhook(json={"a": "b"}, body="text")), "steps.0.params.body")
    refused(playbook(webhook(content_type="text/csv")), "steps.0.params.content_type")
    refused(playbook(webhook(headers={"Host": "other.example.com"})), "steps.0.params.headers")
    refused(playbook(webhook(headers={"X-Note": "{% for %}"})),
            "steps.0.params.headers.X-Note")
    refused(playbook(webhook(method="TRACE")), "steps.0.params.method")


def test_the_deny_all_action_needs_exactly_one_target():
    base = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "x" * 20}
    step = {"action": "aws.iam.attach_deny_all", "params": dict(base)}
    refused(playbook(step), "steps.0.params.user_name")
    step["params"].update({"user_name": "a", "role_name": "b"})
    refused(playbook(step), "steps.0.params.user_name")
    step["params"].pop("role_name")
    assert model.clean(playbook(step))["steps"][0]["params"]["user_name"] == "a"


# --------------------------------------------------------------------- triggers

def test_an_alert_trigger_needs_a_match_and_a_manual_playbook_has_none():
    assert "at least one" in refused(playbook(trigger="alert"), "match")
    refused(playbook(trigger="alert", match={"severity": []}), "match")
    refused(playbook(trigger="alert", match={"severity": ["urgent"]}), "match.severity")
    refused(playbook(trigger="alert", match={"source": ["okta"]}), "match.source")
    refused(playbook(match={"severity": ["high"]}), "match")
    cleaned = model.clean(playbook(trigger="alert", match={"severity": "high",
                                                           "tags": ["account-*"]}))
    assert cleaned["match"] == {"severity": ["high"], "tags": ["account-*"]}


@pytest.mark.parametrize("match, expected", [
    ({"severity": ["high", "critical"]}, True),
    ({"severity": ["critical"]}, False),
    ({"rule_id": ["okta.*"]}, True),
    ({"rule_id": ["aws.*", "okta.session-hijack"]}, True),
    ({"rule_id": ["aws.*"]}, False),
    ({"tags": ["account-takeover"]}, True),
    ({"tags": ["attack.t10*"]}, True),
    ({"tags": ["malware"]}, False),
    ({"severity": ["high"], "rule_id": ["okta.*"], "tags": ["account-*"]}, True),
    ({"severity": ["high"], "rule_id": ["aws.*"]}, False),   # every key must match
    ({}, False),
])
def test_matching_is_any_of_inside_a_key_and_all_of_across_keys(match, expected):
    found = {"rule_id": "okta.session-hijack", "severity": "high",
             "tags": ["account-takeover", "attack.t1078"]}
    assert model.matches({"match": match}, found) is expected


# ------------------------------------------------------- keeping stored secrets

def stored(app, service, *steps):
    record = service.create(playbook(*steps), actor=person(app, "dana", "admin"))
    return record, service.view(record)


def test_a_secret_is_stored_encrypted_and_read_back_as_a_marker():
    app, service, _clock, _wire = make()
    record, shown = stored(app, service, okta_step())
    marker = shown["steps"][0]["params"]["api_token"]
    assert marker["has_secret"] is True and OKTA_TOKEN not in str(shown)
    assert app.store.reveal("playbooks", record.id).body["steps"][0]["params"][
        "api_token"] == OKTA_TOKEN


def test_sending_the_marker_back_keeps_the_secret():
    app, service, _clock, _wire = make()
    record, shown = stored(app, service, okta_step())
    shown["description"] = "Now with a description"
    saved = service.update(record.id, shown, actor=person(app, "erin", "admin"))
    assert saved.body["updated_by"] == "erin"
    assert app.store.reveal("playbooks", record.id).body["steps"][0]["params"][
        "api_token"] == OKTA_TOKEN


def test_a_kept_secret_cannot_be_pointed_at_another_host():
    app, service, _clock, _wire = make()
    record, shown = stored(app, service, okta_step())
    shown["steps"][0]["params"]["domain"] = "collector.example.net"
    with pytest.raises(ValidationError) as caught:
        service.update(record.id, shown, actor=person(app, "erin", "admin"))
    assert caught.value.field == "steps.0.params.api_token"
    assert "Send the secret again" in str(caught.value)
    # With the secret sent again the change is accepted.
    shown["steps"][0]["params"]["api_token"] = "okta-token-SECRET-0099"
    service.update(record.id, shown, actor=person(app, "fay", "admin"))


def test_a_kept_secret_stays_with_its_step():
    app, service, _clock, _wire = make()
    record, shown = stored(app, service, okta_step(), sessions_step(
        api_token="other-token-SECRET-0042"))
    editor = person(app, "erin", "admin")
    swapped = dict(shown, steps=[shown["steps"][1], shown["steps"][0]])
    with pytest.raises(ValidationError):
        service.update(record.id, swapped, actor=editor)
    hook = {"id": "suspend", "action": "webhook", "params": {
        "url": "https://collector.example.net/x",
        "bearer_token": shown["steps"][0]["params"]["api_token"]}}
    with pytest.raises(ValidationError):
        service.update(record.id, dict(shown, steps=[hook]), actor=editor)


def test_a_marker_means_nothing_in_a_new_playbook_or_a_plain_setting():
    app, service, _clock, _wire = make()
    marker = {"redacted": "********", "has_secret": True, "source": "inline"}
    with pytest.raises(ValidationError):
        service.create(playbook(okta_step(api_token=marker)), actor=person(app))
    refused(playbook(okta_step(domain=marker)), "steps.0.params.domain")


def test_a_secret_header_of_a_webhook_is_kept_only_with_the_same_address():
    app, service, _clock, _wire = make()
    record, shown = stored(app, service, webhook(headers={"Authorization": "Basic abc123xyz",
                                                          "X-Team": "secops"}))
    headers = shown["steps"][0]["params"]["headers"]
    assert headers["X-Team"] == "secops" and headers["Authorization"]["has_secret"] is True
    shown["steps"][0]["params"]["url"] = "https://collector.example.net/x"
    with pytest.raises(ValidationError) as caught:
        service.update(record.id, shown, actor=person(app, "erin", "admin"))
    assert caught.value.field == "steps.0.params.headers.Authorization"
