"""Host containment and address blocks: the exact requests, through a transport that
sends nothing. CrowdStrike, SentinelOne and Cloudflare were not called; the answers here
are written from their API references."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from trailgrep.respond import get_action
from trailgrep.respond import model
from trailgrep.sinks.model import Response as Sent
from trailgrep.store import ValidationError

from respond_helpers import ACCESS_TOKEN
from test_respond_actions import ALERT, fails, run, shown

CS_SECRET = "falcon-client-SECRET-0101"
S1_TOKEN = "sentinelone-token-SECRET-0102"
CF_TOKEN = "cloudflare-token-SECRET-0103"
DEVICE = "0123456789abcdef0123456789abcdef"
HOST_ALERT = dict(ALERT, group={"host": "web-07.example.com"}, group_value="web-07.example.com")
IP_ALERT = dict(ALERT, group={"source_ip": "203.0.113.9"}, group_value="203.0.113.9")
FALCON = {"client_id": "falcon-client-0001", "client_secret": CS_SECRET}
S1 = {"console": "example.sentinelone.net", "api_token": S1_TOKEN}
CF = {"api_token": CF_TOKEN, "account_id": "0123456789abcdef0123456789abcdef",
      "address": "{{ alert.group_value }}"}
RULES = "https://api.cloudflare.com/client/v4/accounts/%s/firewall/access_rules/rules" \
    % CF["account_id"]


def answer(status, body):
    return Sent(status, {}, json.dumps(body).encode("utf-8"))


def scripted(*pairs):
    """An app and a wire whose answers are set before the action runs."""
    from respond_helpers import make
    app, _service, _clock, wire = make()
    for needle, reply in pairs:
        wire.on(needle, reply)
    return {"app": app, "wire": wire}


# ------------------------------------------------------------------ CrowdStrike

def test_crowdstrike_contain_signs_in_then_posts_the_device_action():
    env, detail, wire, _app = run("crowdstrike.host.contain",
                                  dict(FALCON, device_id="{{ input.device }}"),
                                  inputs={"device": DEVICE.upper()},
                                  **scripted(("devices-actions", answer(202, {
                                      "resources": [{"id": DEVICE}], "errors": []}))))
    token, action = wire.requests
    assert (token.method, token.url) == ("POST", "https://api.crowdstrike.com/oauth2/token")
    assert parse_qs(token.body.decode("ascii")) == {
        "client_id": ["falcon-client-0001"], "client_secret": [CS_SECRET]}
    assert (action.method, action.url) == (
        "POST", "https://api.crowdstrike.com/devices/entities/devices-actions/v2"
                "?action_name=contain")
    assert action.headers["Authorization"] == "Bearer %s" % ACCESS_TOKEN
    assert json.loads(action.body) == {"ids": [DEVICE]}
    assert detail == {"device_id": DEVICE, "hostname": None, "cloud": "us-1"}
    assert CS_SECRET not in shown(env) and ACCESS_TOKEN not in shown(env)
    assert env.summary.startswith("Contain the CrowdStrike host %s" % DEVICE.upper())


def test_crowdstrike_lift_is_the_same_request_with_the_other_action_and_cloud():
    _env, detail, wire, _app = run("crowdstrike.host.lift_containment",
                                   dict(FALCON, cloud="eu-1", device_id=DEVICE))
    assert wire.urls() == [
        "POST https://api.eu-1.crowdstrike.com/oauth2/token",
        "POST https://api.eu-1.crowdstrike.com/devices/entities/devices-actions/v2"
        "?action_name=lift_containment"]
    assert detail["cloud"] == "eu-1"
    assert get_action("crowdstrike.host.contain").undo == "crowdstrike.host.lift_containment"


def test_crowdstrike_looks_a_host_name_up_and_acts_only_on_exactly_one_device():
    one = scripted(("devices/queries", answer(200, {"resources": [DEVICE]})))
    _env, detail, wire, _app = run("crowdstrike.host.contain",
                                   dict(FALCON, hostname="{{ alert.group_value }}"),
                                   found=HOST_ALERT, **one)
    lookup = wire.requests[1]
    assert lookup.method == "GET"
    assert parse_qs(urlsplit(lookup.url).query) == {
        "filter": ["hostname:'web-07.example.com'"], "limit": ["2"]}
    assert json.loads(wire.requests[2].body) == {"ids": [DEVICE]}
    assert detail["device_id"] == DEVICE and detail["hostname"] == "web-07.example.com"
    for resources, words in (([], "no device"), ([DEVICE, "f" * 32], "more than one device")):
        error, _env, wire = fails("crowdstrike.host.contain",
                                  dict(FALCON, hostname="{{ alert.group_value }}"),
                                  found=HOST_ALERT,
                                  script=[("devices/queries", answer(200, {
                                      "resources": resources}))])
        assert words in error.message and "nothing was changed" in error.message
        assert not any("devices-actions" in url for url in wire.urls())


@pytest.mark.parametrize("params, found, words", [
    (dict(FALCON, device_id="{{ input.device }}"), ALERT, "device_id cannot be filled in"),
    (dict(FALCON, device_id="not-a-device"), ALERT, "not a Falcon device id"),
    (dict(FALCON, hostname="{{ alert.group_value }}"),
     dict(ALERT, group_value="web 07'; drop"), "not a host name"),
])
def test_crowdstrike_never_acts_on_a_target_it_cannot_use(params, found, words):
    error, _env, wire = fails("crowdstrike.host.contain", params, found=found)
    assert words in error.message
    assert not any("devices-actions" in url for url in wire.urls())


def test_crowdstrike_errors_in_a_2xx_answer_fail_the_step_and_are_not_retried():
    error, _env, wire = fails("crowdstrike.host.contain", dict(FALCON, device_id=DEVICE),
                              script=[("devices-actions", answer(202, {"errors": [
                                  {"code": 409, "message": "Device is already contained"}]}))])
    assert "already contained" in error.message and error.retryable is False
    assert get_action("crowdstrike.host.contain").idempotent is False
    error, _env, wire = fails("crowdstrike.host.contain", dict(FALCON, device_id=DEVICE),
                              script=[("oauth2/token", Sent(401, {}, b'{"errors":[]}'))])
    assert "CrowdStrike sign-in answered 401" in error.message and len(wire.requests) == 1


def test_a_crowdstrike_step_names_one_target():
    for extra in ({}, {"device_id": DEVICE, "hostname": "web-07"}):
        with pytest.raises(ValidationError) as caught:
            model.clean({"name": "x", "steps": [{"action": "crowdstrike.host.contain",
                                                  "params": dict(FALCON, **extra)}]})
        assert "exactly one of device_id and hostname" in str(caught.value)


# ------------------------------------------------------------------ SentinelOne

def test_sentinelone_disconnect_and_reconnect_post_a_filter_for_one_agent():
    env, detail, wire, _app = run(
        "sentinelone.agent.disconnect", dict(S1, agent_id="{{ input.agent }}"),
        inputs={"agent": "1234567890123456789"},
        **scripted(("actions/disconnect", answer(200, {"data": {"affected": 1}}))))
    sent = wire.requests[0]
    assert (sent.method, sent.url) == (
        "POST", "https://example.sentinelone.net/web/api/v2.1/agents/actions/disconnect")
    assert sent.headers["Authorization"] == "ApiToken %s" % S1_TOKEN
    assert json.loads(sent.body) == {"filter": {"ids": ["1234567890123456789"]}}
    assert detail == {"agent": "1234567890123456789", "console": "example.sentinelone.net",
                      "affected": 1}
    assert S1_TOKEN not in shown(env)
    _env, _detail, wire, _app = run(
        "sentinelone.agent.reconnect",
        dict(S1, uuid="0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"),
        **scripted(("actions/connect", answer(200, {"data": {"affected": 1}}))))
    assert wire.urls() == [
        "POST https://example.sentinelone.net/web/api/v2.1/agents/actions/connect"]
    assert json.loads(wire.requests[0].body) == {
        "filter": {"uuids": ["0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"]}}


def test_sentinelone_fails_when_no_agent_was_changed_or_the_id_is_not_one():
    error, _env, _wire = fails("sentinelone.agent.disconnect",
                               dict(S1, agent_id="1234567890123456789"),
                               script=[("actions/", answer(200, {"data": {"affected": 0}}))])
    assert "changed no agent" in error.message
    error, _env, wire = fails("sentinelone.agent.disconnect", dict(S1, agent_id="web-07"))
    assert "not a SentinelOne agent id" in error.message and wire.requests == []
    with pytest.raises(ValidationError) as caught:
        model.clean({"name": "x", "steps": [{"action": "sentinelone.agent.disconnect",
                                              "params": dict(S1, console="https://x.example")}]})
    assert "must be a host name" in str(caught.value)


# ------------------------------------------------------------------- Cloudflare

def test_cloudflare_block_looks_for_a_rule_then_creates_one():
    env, detail, wire, _app = run(
        "cloudflare.block_ip", CF, found=IP_ALERT,
        **scripted((RULES, [answer(200, {"success": True, "result": []}),
                            answer(200, {"success": True, "result": {"id": "rule-0001"}})])))
    looked, made = wire.requests
    assert looked.method == "GET" and looked.url.startswith(RULES + "?")
    assert parse_qs(urlsplit(looked.url).query) == {
        "configuration.target": ["ip"], "configuration.value": ["203.0.113.9"],
        "mode": ["block"], "per_page": ["50"]}
    assert (made.method, made.url) == ("POST", RULES)
    assert made.headers["Authorization"] == "Bearer %s" % CF_TOKEN
    assert json.loads(made.body) == {
        "mode": "block", "configuration": {"target": "ip", "value": "203.0.113.9"},
        "notes": "Trailgrep playbook Contain a taken-over account, run run_test"}
    assert detail == {"address": "203.0.113.9", "rule_id": "rule-0001"}
    assert CF_TOKEN not in shown(env)


def test_cloudflare_block_leaves_an_address_that_is_already_blocked():
    held = {"success": True, "result": [
        {"id": "rule-0009", "mode": "block",
         "configuration": {"target": "ip", "value": "203.0.113.9"}}]}
    _env, detail, wire, _app = run("cloudflare.block_ip", CF, found=IP_ALERT,
                                   **scripted((RULES, answer(200, held))))
    assert [request.method for request in wire.requests] == ["GET"]
    assert detail == {"address": "203.0.113.9", "rule_id": "rule-0009",
                      "already_blocked": True}
    assert get_action("cloudflare.block_ip").idempotent is True


def test_cloudflare_unblock_deletes_the_rules_it_finds_and_none_is_not_an_error():
    held = {"success": True, "result": [
        {"id": "rule-0009", "mode": "block",
         "configuration": {"target": "ip", "value": "203.0.113.9"}},
        {"id": "rule-0010", "mode": "challenge",
         "configuration": {"target": "ip", "value": "203.0.113.9"}}]}
    zone = dict(CF, zone_id="fedcba9876543210fedcba9876543210")
    zone.pop("account_id")
    _env, detail, wire, _app = run(
        "cloudflare.unblock_ip", zone, found=IP_ALERT,
        **scripted(("/zones/", [answer(200, held), answer(200, {"success": True})])))
    assert wire.urls()[1] == ("DELETE https://api.cloudflare.com/client/v4/zones/%s/firewall/"
                              "access_rules/rules/rule-0009" % zone["zone_id"])
    assert len(wire.requests) == 2 and detail["removed"] == 1
    _env, detail, wire, _app = run(
        "cloudflare.unblock_ip", CF, found=IP_ALERT,
        **scripted((RULES, answer(200, {"success": True, "result": []}))))
    assert detail == {"address": "203.0.113.9", "already_unblocked": True}
    assert [request.method for request in wire.requests] == ["GET"]


@pytest.mark.parametrize("value, target", [
    ("2001:db8::7", {"target": "ip6", "value": "2001:db8::7"}),
    ("198.51.100.0/24", {"target": "ip_range", "value": "198.51.100.0/24"}),
    ("198.51.100.77/24", {"target": "ip_range", "value": "198.51.100.0/24"}),
])
def test_cloudflare_names_an_address_or_a_range_the_way_it_expects(value, target):
    _env, _detail, wire, _app = run("cloudflare.block_ip", CF,
                                    found=dict(ALERT, group_value=value), dry=True)
    assert json.loads(bytes(wire_body(_env, 1)))["configuration"] == target
    assert wire.requests == []


def wire_body(env, index):
    return env.requests[index]["body"].encode("utf-8")


@pytest.mark.parametrize("value, words", [
    ("not-an-address", "not an IP address"),
    ("0.0.0.0/0", "wider than /16"),
    ("198.51.0.0/15", "wider than /16"),
    ("127.0.0.1", "not an address a block list is for"),
    ("169.254.169.254", "not an address a block list is for"),
    ("198.51.100.0/22", "a range of /16 or /24"),
    ("", "address cannot be filled in"),
])
def test_an_address_that_must_not_be_blocked_stops_the_step_before_anything_is_sent(
        value, words):
    found = dict(ALERT, group_value=value) if value else ALERT
    error, _env, wire = fails("cloudflare.block_ip", CF, found=found)
    assert words in error.message, error.message
    assert wire.requests == []


def test_cloudflare_refuses_an_answer_that_is_not_a_success_and_a_step_without_one_scope():
    error, _env, _wire = fails("cloudflare.block_ip", CF, found=IP_ALERT, script=[
        (RULES, answer(200, {"success": False, "errors": [{"message": "Invalid token"}]}))])
    assert "Cloudflare did not accept the request: Invalid token" in error.message
    both = dict(CF, zone_id="fedcba9876543210fedcba9876543210")
    for params, words in ((both, "exactly one of account_id and zone_id"),
                          (dict(CF, account_id="short"), "32 hex characters")):
        with pytest.raises(ValidationError) as caught:
            model.clean({"name": "x", "steps": [{"action": "cloudflare.block_ip",
                                                  "params": params}]})
        assert words in str(caught.value)


# --------------------------------------------------- every one of them, dry run

@pytest.mark.parametrize("name, params, found, urls", [
    ("crowdstrike.host.contain", dict(FALCON, hostname="{{ alert.group_value }}"), HOST_ALERT,
     ["POST https://api.crowdstrike.com/oauth2/token",
      "GET https://api.crowdstrike.com/devices/queries/devices/v1"
      "?filter=hostname%3A%27web-07.example.com%27&limit=2",
      "POST https://api.crowdstrike.com/devices/entities/devices-actions/v2"
      "?action_name=contain"]),
    ("sentinelone.agent.disconnect", dict(S1, agent_id="1234567890123456789"), ALERT,
     ["POST https://example.sentinelone.net/web/api/v2.1/agents/actions/disconnect"]),
    ("cloudflare.unblock_ip", CF, IP_ALERT,
     ["GET " + RULES + "?configuration.target=ip&configuration.value=203.0.113.9"
      "&mode=block&per_page=50", "DELETE " + RULES + "/id-from-the-request-above"]),
])
def test_a_dry_run_builds_every_request_and_sends_none(name, params, found, urls):
    env, _detail, wire, _app = run(name, params, found=found, dry=True)
    assert wire.requests == []
    assert ["%s %s" % (item["method"], item["url"]) for item in env.requests] == urls
    assert all(item["sent"] is False for item in env.requests)
    for secret in (CS_SECRET, S1_TOKEN, CF_TOKEN):
        assert secret not in shown(env)
