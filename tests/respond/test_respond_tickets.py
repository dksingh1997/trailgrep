"""Ticket actions, what a step gives back to later steps, and the shipped templates.

Jira, GitHub and PagerDuty were not called: every request goes to a transport that
records it and answers from a script written from each service's API reference."""

import base64
import json

import pytest

from trailgrep.respond import get_action, model
from trailgrep.sinks.errors import UrlNotAllowed
from trailgrep.sinks.model import Response as Sent
from trailgrep.store import ValidationError

from respond_helpers import make
from test_respond_actions import ALERT, KEY, fails, run, shown

JIRA_TOKEN = "jira-token-SECRET-0021"
GH_TOKEN = "github-issue-token-SECRET-0022"
PD_KEY = "pagerduty-key-SECRET-0023"
JIRA = {"base_url": "https://example.atlassian.net/", "project": "SEC",
        "email": "soc@example.com", "api_token": JIRA_TOKEN,
        "summary": "Contain {{ alert.group.user }}",
        "description": "Alert {{ alert.id }}:\n{{ alert.title }}"}
GITHUB = {"owner": "example", "repo": "security-ops", "token": GH_TOKEN,
          "title": "Contain {{ alert.group.user }}", "body": "Alert `{{ alert.id }}`"}
PAGERDUTY = {"api_key": PD_KEY, "from_email": "soc@example.com", "service_id": "PWIXJZS",
             "title": "Contain {{ alert.group.user }}"}
CREATED = Sent(201, {}, json.dumps({
    "id": "10024", "key": "SEC-24",
    "self": "https://example.atlassian.net/rest/api/2/issue/10024"}).encode("utf-8"))


def answer(body, status=201):
    return Sent(status, {}, json.dumps(body).encode("utf-8"))


def scripted(*pairs):
    app, _service, _clock, wire = make()
    for needle, reply in pairs:
        wire.on(needle, reply)
    return {"app": app, "wire": wire}


# ------------------------------------------------------------------------- Jira

def test_jira_creates_an_issue_and_gives_back_its_key_and_address():
    env, detail, wire, _app = run("jira.create_issue", JIRA,
                                  **scripted(("atlassian.net", CREATED)))
    request = wire.requests[0]
    basic = base64.b64encode(("soc@example.com:%s" % JIRA_TOKEN).encode("utf-8")).decode("ascii")
    assert (request.method, request.url) == (
        "POST", "https://example.atlassian.net/rest/api/2/issue")
    assert request.headers["Authorization"] == "Basic %s" % basic
    assert request.headers["Content-Type"] == "application/json"
    assert request.meta == {"allow_private": False}
    assert json.loads(request.body) == {"fields": {
        "project": {"key": "SEC"}, "issuetype": {"name": "Task"},
        "summary": "Contain alice@example.com",
        "description": "Alert alr_test:\nSession used from two countries"}}
    assert detail == {"key": "SEC-24", "url": "https://example.atlassian.net/browse/SEC-24",
                      "id": "10024", "project": "SEC"}
    assert env.summary == "Create a Jira issue in SEC: Contain alice@example.com"
    assert JIRA_TOKEN not in shown(env) and basic not in shown(env)
    assert env.requests[0]["headers"]["Authorization"] == "[redacted]"


def test_jira_without_an_email_sends_a_bearer_token_and_the_optional_fields():
    params = dict(JIRA, project="10001", issue_type="Incident", labels=["trailgrep", "takeover"],
                  priority="High")
    del params["email"], params["description"]
    _env, _detail, wire, _app = run("jira.create_issue", params,
                                    **scripted(("atlassian.net", CREATED)))
    request = wire.requests[0]
    assert request.headers["Authorization"] == "Bearer %s" % JIRA_TOKEN
    assert json.loads(request.body)["fields"] == {
        "project": {"id": "10001"}, "issuetype": {"name": "Incident"},
        "summary": "Contain alice@example.com", "labels": ["trailgrep", "takeover"],
        "priority": {"name": "High"}}


def test_a_title_is_one_line_however_the_alert_wrote_it():
    found = dict(ALERT, group={"user": "alice@example.com\r\nX-Injected: 1\x00\n" + "a" * 400})
    _env, _detail, wire, _app = run("jira.create_issue", JIRA, found=found,
                                    **scripted(("atlassian.net", CREATED)))
    summary = json.loads(wire.requests[0].body)["fields"]["summary"]
    assert "\n" not in summary and "\r" not in summary and len(summary) == 255
    assert summary.startswith("Contain alice@example.com X-Injected: 1 aaa")


def test_jira_answers_that_name_no_issue_fail_the_step():
    for reply, words in ((answer({"id": "10024"}), "without the key"),
                         (answer({"key": "<script>"}), "without the key"),
                         (Sent(201, {}, b"created"), "not a JSON object"),
                         (answer({"errors": {"project": "project is required"}}, 400),
                          "Jira answered 400")):
        error, _env, wire = fails("jira.create_issue", JIRA, script=[("atlassian.net", reply)])
        assert words in error.message and len(wire.requests) == 1
        assert JIRA_TOKEN not in error.message


def test_a_ticket_goes_to_a_private_address_only_when_the_playbook_says_so():
    inside = dict(JIRA, base_url="https://10.1.2.3")
    for name, params, field in (
            ("jira.create_issue", inside, "base_url"),
            ("github.create_issue", dict(GITHUB, api_url="https://10.1.2.3/api/v3"), "api_url")):
        with pytest.raises(ValidationError) as caught:
            model.clean({"name": "x", "steps": [{"action": name, "params": params}]})
        assert "steps.0.params.%s" % field in str(caught.value)
        allowed = dict(params, allow_private=True)
        model.clean({"name": "x", "steps": [{"action": name, "params": allowed}]})
        _env, _detail, wire, _app = run(name, allowed, **scripted(
            ("10.1.2.3", answer({"key": "SEC-24", "number": 7}))))
        assert wire.requests[0].url.startswith("https://10.1.2.3/")
        assert wire.requests[0].meta == {"allow_private": True}
    # the check that runs before anything is sent is the one the webhook action uses
    error, _env, wire = fails("jira.create_issue", JIRA, script=[
        ("atlassian.net", UrlNotAllowed("the address resolves to a private address"))])
    assert error.retryable is False and len(wire.requests) == 1
    for change, words in (({"base_url": "http://example.atlassian.net"}, "base_url"),
                          ({"base_url": "https://{{ alert.group.host }}"},
                           "cannot hold a placeholder"),
                          ({"base_url": "https://example.atlassian.net/?x=1"}, "without a query"),
                          ({"project": "sec ops"}, "project key"),
                          ({"email": "soc"}, "email address"),
                          ({"labels": ["two words"]}, "no spaces")):
        with pytest.raises(ValidationError) as caught:
            model.clean({"name": "x", "steps": [{"action": "jira.create_issue",
                                                  "params": dict(JIRA, **change)}]})
        assert words in str(caught.value), change


# ----------------------------------------------------------------------- GitHub

def test_github_creates_an_issue_and_gives_back_its_number_and_address():
    reply = answer({"id": 4455667788, "number": 7,
                    "html_url": "https://github.com/example/security-ops/issues/7"})
    params = dict(GITHUB, labels=["security"], assignees=["tomas-example"])
    env, detail, wire, _app = run("github.create_issue", params,
                                  **scripted(("api.github.com", reply)))
    request = wire.requests[0]
    assert (request.method, request.url) == (
        "POST", "https://api.github.com/repos/example/security-ops/issues")
    assert request.headers["Authorization"] == "Bearer %s" % GH_TOKEN
    assert request.headers["Accept"] == "application/vnd.github+json"
    assert request.headers["X-GitHub-Api-Version"] == "2022-11-28"
    assert json.loads(request.body) == {
        "title": "Contain alice@example.com", "body": "Alert `alr_test`",
        "labels": ["security"], "assignees": ["tomas-example"]}
    assert detail == {"key": "example/security-ops#7", "number": 7, "id": "4455667788",
                      "url": "https://github.com/example/security-ops/issues/7",
                      "repository": "example/security-ops"}
    assert GH_TOKEN not in shown(env)


def test_github_keeps_an_address_only_when_the_answer_holds_one():
    for link in ("javascript:alert(1)", "https://github.com/x y", 7, None):
        _env, detail, _wire, _app = run("github.create_issue", GITHUB, **scripted(
            ("api.github.com", answer({"number": 7, "html_url": link}))))
        assert detail["url"] is None and detail["key"] == "example/security-ops#7"
    for body in ({"number": 0}, {"number": True}, {"number": "7"}, {}):
        error, _env, _wire = fails("github.create_issue", GITHUB,
                                   script=[("api.github.com", answer(body))])
        assert "without the number" in error.message
    server = dict(GITHUB, api_url="https://github.example.com/api/v3/")
    _env, _detail, wire, _app = run("github.create_issue", server, **scripted(
        ("github.example.com", answer({"number": 7}))))
    assert wire.requests[0].url == \
        "https://github.example.com/api/v3/repos/example/security-ops/issues"
    for change, words in (({"owner": "example/other"}, "GitHub login"),
                          ({"repo": ".."}, "name of a repository"),
                          ({"repo": "ops/../../orgs"}, "name of a repository"),
                          ({"allow_private": True}, "goes with api_url")):
        with pytest.raises(ValidationError) as caught:
            model.clean({"name": "x", "steps": [{"action": "github.create_issue",
                                                  "params": dict(GITHUB, **change)}]})
        assert words in str(caught.value), change


# -------------------------------------------------------------------- PagerDuty

def test_pagerduty_opens_an_incident_in_someones_name_with_a_key_of_its_own():
    reply = answer({"incident": {
        "id": "Q1ABCDEFGH2JKL", "incident_number": 1234,
        "html_url": "https://example.pagerduty.com/incidents/Q1ABCDEFGH2JKL"}})
    params = dict(PAGERDUTY, details="{{ alert.title }}", urgency="high",
                  escalation_policy_id="PT20YPA")
    env, detail, wire, _app = run("pagerduty.create_incident", params,
                                  **scripted(("pagerduty.com", reply)))
    request = wire.requests[0]
    assert (request.method, request.url) == ("POST", "https://api.pagerduty.com/incidents")
    assert request.headers["Authorization"] == "Token token=%s" % PD_KEY
    assert request.headers["From"] == "soc@example.com"
    assert request.headers["Accept"] == "application/vnd.pagerduty+json;version=2"
    assert json.loads(request.body) == {"incident": {
        "type": "incident", "title": "Contain alice@example.com",
        "service": {"id": "PWIXJZS", "type": "service_reference"},
        "incident_key": "trailgrep-%s" % KEY, "urgency": "high",
        "body": {"type": "incident_body", "details": "Session used from two countries"},
        "escalation_policy": {"id": "PT20YPA", "type": "escalation_policy_reference"}}}
    assert detail == {"key": "#1234", "id": "Q1ABCDEFGH2JKL", "service_id": "PWIXJZS",
                      "url": "https://example.pagerduty.com/incidents/Q1ABCDEFGH2JKL"}
    assert PD_KEY not in shown(env)


def test_pagerduty_in_the_eu_region_and_answers_without_an_incident():
    _env, detail, wire, _app = run(
        "pagerduty.create_incident", dict(PAGERDUTY, region="eu"),
        **scripted(("pagerduty.com", answer({"incident": {"id": "Q1ABCDEFGH2JKL"}}))))
    assert wire.requests[0].url == "https://api.eu.pagerduty.com/incidents"
    assert detail["key"] == "Q1ABCDEFGH2JKL" and detail["url"] is None
    for body in ({}, {"incident": []}, {"incident": {"id": 5}}):
        error, _env, _wire = fails("pagerduty.create_incident", PAGERDUTY,
                                   script=[("pagerduty.com", answer(body))])
        assert "without the new incident" in error.message
    for change, words in (({"from_email": "soc"}, "email address"),
                          ({"service_id": "my service"}, "PagerDuty id"),
                          ({"escalation_policy_id": "../x"}, "PagerDuty id"),
                          ({"region": "apac"}, "region")):
        with pytest.raises(ValidationError) as caught:
            model.clean({"name": "x", "steps": [{"action": "pagerduty.create_incident",
                                                  "params": dict(PAGERDUTY, **change)}]})
        assert words in str(caught.value), change


@pytest.mark.parametrize("name, params", [
    ("jira.create_issue", JIRA), ("github.create_issue", GITHUB),
    ("pagerduty.create_incident", PAGERDUTY)])
def test_a_ticket_dry_run_shows_the_request_and_sends_nothing(name, params):
    env, detail, wire, _app = run(name, params, dry=True)
    assert wire.requests == [] and len(env.requests) == 1
    assert env.requests[0]["sent"] is False and env.requests[0]["method"] == "POST"
    assert env.requests[0]["headers"]["Authorization"] == "[redacted]"
    assert not set(detail) & {"key", "url", "id"}
    for secret in (JIRA_TOKEN, GH_TOKEN, PD_KEY):
        assert secret not in shown(env)
    action = get_action(name)
    assert action.risk == "low" and action.idempotent is False
    assert action.outputs == ("key", "url", "id")


def test_an_id_a_service_returns_is_kept_only_when_it_looks_like_one():
    long_text = "x" * 5000
    for odd in (long_text, "10024\nX-Injected: 1", "<script>", {"a": 1}, None, True):
        _env, detail, _wire, _app = run("jira.create_issue", JIRA, **scripted(
            ("atlassian.net", answer({"key": "SEC-24", "id": odd}))))
        assert detail["id"] is None and detail["key"] == "SEC-24"
        error, _env, _wire = fails("pagerduty.create_incident", PAGERDUTY, script=[
            ("pagerduty.com", answer({"incident": {"id": odd}}))])
        assert "without the new incident" in error.message
    _env, detail, _wire, _app = run("github.create_issue", GITHUB, **scripted(
        ("api.github.com", answer({"number": 7, "id": 4455667788}))))
    assert detail["id"] == "4455667788"
