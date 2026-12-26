"""Golden request tests for the ticket sinks: Jira (REST API v3) and GitHub issues."""

import base64

import pytest

from trailgrep.sinks import SinkConfigError, get_sink_type
from trailgrep.sinks.model import Response
from sinks_fakes import ALERT_URL, RUNBOOK, TITLE, build, detection, rule

JIRA_CONFIG = {"base_url": "https://example.atlassian.net", "project": "SEC",
               "issue_type": "Task", "email": "alerts@example.com",
               "api_token": "example-api-token"}


def text(value, *marks):
    node = {"type": "text", "text": value}
    if marks:
        node["marks"] = list(marks)
    return node


def fact(label, value):
    return {"type": "listItem", "content": [{"type": "paragraph", "content": [
        text(label + ": ", {"type": "strong"}), text(value)]}]}


def link(label, href):
    return text(label, {"type": "link", "attrs": {"href": href}})


CODE = {"type": "code"}
JIRA_DESCRIPTION = {"type": "doc", "version": 1, "content": [
    {"type": "paragraph", "content": [text(
        "A principal created an access key for a different IAM user, a common persistence "
        "step.")]},
    {"type": "paragraph", "content": [
        text("1 matching event in 5m for "), text("userIdentity.arn", CODE), text(" = "),
        text("arn:aws:iam::111122223333:user/alice", CODE), text(".")]},
    {"type": "bulletList", "content": [
        fact("Severity", "High"),
        fact("Rule", "aws.iam.access-key-created-for-another-user"),
        fact("Events", "1"),
        fact("Time", "2026-12-20 10:05 UTC"),
        fact("Source IP", "198.51.100.7")]},
    {"type": "paragraph", "content": [
        link("View alert in Trailgrep", ALERT_URL), text(" | "), link("Runbook", RUNBOOK)]},
]}
JIRA_ISSUE = {"fields": {
    "project": {"key": "SEC"},
    "issuetype": {"name": "Task"},
    "summary": "[HIGH] %s" % TITLE,
    "description": JIRA_DESCRIPTION,
    "labels": ["trailgrep", "severity-high", "attack.persistence", "attack.t1098.001"],
    "priority": {"name": "High"},
}}


def test_jira_create_issue_golden():
    request = build("jira", JIRA_CONFIG)
    basic = base64.b64encode(b"alerts@example.com:example-api-token").decode("ascii")
    assert request.method == "POST"
    assert request.url == "https://example.atlassian.net/rest/api/3/issue"
    assert request.headers == {"Content-Type": "application/json",
                               "User-Agent": "trailgrep-sinks/1",
                               "Authorization": "Basic %s" % basic,
                               "Accept": "application/json"}
    assert request.json() == JIRA_ISSUE


@pytest.mark.parametrize("severity, priority", [
    ("critical", "Highest"), ("high", "High"), ("medium", "Medium"), ("low", "Low"),
    ("info", "Lowest")])
def test_jira_priority_mapping(severity, priority):
    fields = build("jira", JIRA_CONFIG, detection(severity=severity)).json()["fields"]
    assert fields["priority"] == {"name": priority}
    assert "severity-%s" % severity in fields["labels"]


def test_jira_options():
    config = dict(JIRA_CONFIG, base_url="https://example.atlassian.net/", project="10042",
                  issue_type="Incident", priority_map={"high": "P1 - Urgent"},
                  labels=["soc queue", "trailgrep"], components=["Cloud"])
    request = build("jira", config)
    fields = request.json()["fields"]
    assert request.url == "https://example.atlassian.net/rest/api/3/issue"
    assert fields["project"] == {"id": "10042"}
    assert fields["issuetype"] == {"name": "Incident"}
    assert fields["priority"] == {"name": "P1 - Urgent"}
    assert fields["labels"] == ["trailgrep", "severity-high", "attack.persistence",
                                "attack.t1098.001", "soc-queue"]    # no spaces, no repeats
    assert fields["components"] == [{"name": "Cloud"}]


def test_jira_without_a_priority_field():
    fields = build("jira", dict(JIRA_CONFIG, set_priority=False)).json()["fields"]
    assert "priority" not in fields


def test_jira_overrides_on_the_rule():
    alert = rule(sinks={"jira": {
        "summary": "Rotate key of {{ requestParameters.userName }}",
        "body": "Created by **{{ userIdentity.userName }}**.\n\n- revoke the key\n"
                "- ask [the owner](https://directory.example.com/u/{{ userIdentity.userName }})",
        "labels": ["iam", "{{ rule.tags | last }}"],
        "priority": "Highest",
        "issue_type": "Bug",
    }})
    fields = build("jira", JIRA_CONFIG, rule_record=alert).json()["fields"]
    assert fields["summary"] == "Rotate key of deploy-bot"
    assert fields["labels"] == ["iam", "attack.t1098.001"]
    assert fields["priority"] == {"name": "Highest"}
    assert fields["issuetype"] == {"name": "Bug"}
    assert fields["description"]["content"][:2] == [
        {"type": "paragraph", "content": [
            text("Created by "), text("alice", {"type": "strong"}), text(".")]},
        {"type": "bulletList", "content": [
            {"type": "listItem", "content": [{"type": "paragraph", "content": [
                text("revoke the key")]}]},
            {"type": "listItem", "content": [{"type": "paragraph", "content": [
                text("ask "), link("the owner", "https://directory.example.com/u/alice")]}]}]}]


def test_jira_limits():
    fields = build("jira", JIRA_CONFIG, detection(title="T" * 1000)).json()["fields"]
    assert len(fields["summary"]) == 255


@pytest.mark.parametrize("config, field", [
    ({k: v for k, v in JIRA_CONFIG.items() if k != "base_url"}, "base_url"),
    ({k: v for k, v in JIRA_CONFIG.items() if k != "project"}, "project"),
    ({k: v for k, v in JIRA_CONFIG.items() if k != "email"}, "email"),
    ({k: v for k, v in JIRA_CONFIG.items() if k != "api_token"}, "api_token"),
    (dict(JIRA_CONFIG, project="sec team"), "project"),
    (dict(JIRA_CONFIG, email="not-an-address"), "email"),
    (dict(JIRA_CONFIG, email="a:b@example.com"), "email"),
    (dict(JIRA_CONFIG, base_url="http://example.atlassian.net"), "base_url"),
    (dict(JIRA_CONFIG, base_url="https://jira.local"), "base_url"),
    (dict(JIRA_CONFIG, priority_map={"urgent": "High"}), "priority_map"),
    (dict(JIRA_CONFIG, set_priority="yes"), "set_priority"),
    (dict(JIRA_CONFIG, assignee="alice"), "assignee"),
])
def test_jira_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("jira").validate(config)
    assert caught.value.field == field
    assert "example-api-token" not in str(caught.value)


def test_jira_basic_credential_is_a_secret():
    secrets = get_sink_type("jira").secrets(JIRA_CONFIG)
    assert "example-api-token" in secrets
    assert base64.b64encode(b"alerts@example.com:example-api-token").decode("ascii") in secrets


# ------------------------------------------------------------------------- GitHub

GITHUB_CONFIG = {"owner": "example-org", "repo": "security-alerts",
                 "token": "github_pat_EXAMPLE0000000000000000", "labels": ["trailgrep"]}
GITHUB_BODY = (
    "A principal created an access key for a different IAM user, a common persistence step\\.\n"
    "\n"
    "1 matching event in 5m for `userIdentity.arn` = `arn:aws:iam::111122223333:user/alice`\\.\n"
    "\n"
    "| Field | Value |\n"
    "| --- | --- |\n"
    "| Severity | High |\n"
    "| Rule | aws\\.iam\\.access\\-key\\-created\\-for\\-another\\-user |\n"
    "| Events | 1 |\n"
    "| Time | 2026\\-12\\-20 10\\:05 UTC |\n"
    "| Source IP | 198\\.51\\.100\\.7 |\n"
    "\n"
    "[View alert in Trailgrep](%s) | [Runbook](%s)" % (ALERT_URL, RUNBOOK))


def test_github_create_issue_golden():
    request = build("github", GITHUB_CONFIG)
    assert request.method == "POST"
    assert request.url == "https://api.github.com/repos/example-org/security-alerts/issues"
    assert request.headers == {
        "Content-Type": "application/json",
        "User-Agent": "trailgrep-sinks/1",
        "Authorization": "Bearer github_pat_EXAMPLE0000000000000000",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"}
    assert request.json() == {"title": "[HIGH] %s" % TITLE, "body": GITHUB_BODY,
                              "labels": ["trailgrep"]}


def test_github_options():
    config = dict(GITHUB_CONFIG, labels=["trailgrep", "triage"], tags_as_labels=True,
                  assignees=["octo-oncall"], api_url="https://ghe.example.com/api/v3/")
    request = build("github", config)
    payload = request.json()
    assert request.url == "https://ghe.example.com/api/v3/repos/example-org/security-alerts/issues"
    assert payload["labels"] == ["trailgrep", "triage", "attack.persistence", "attack.t1098.001"]
    assert payload["assignees"] == ["octo-oncall"]


def test_github_without_labels_sends_no_labels_key():
    config = {key: value for key, value in GITHUB_CONFIG.items() if key != "labels"}
    assert "labels" not in build("github", config).json()


def test_github_override_body_keeps_author_markdown():
    alert = rule(sinks={"github": {
        "title": "Key for {{ requestParameters.userName }}",
        "body": "## not a heading\n**Actor:** `{{ userIdentity.arn }}`\n\n- [ ] revoke",
        "labels": ["iam"]}})
    payload = build("github", GITHUB_CONFIG, rule_record=alert).json()
    assert payload["title"] == "[HIGH] Key for deploy-bot"
    assert payload["labels"] == ["iam"]
    assert payload["body"].startswith(
        "\\#\\# not a heading  \n**Actor\\:** `arn:aws:iam::111122223333:user/alice`\n\n"
        "- \\[ \\] revoke\n\n| Field | Value |")


@pytest.mark.parametrize("config, field", [
    ({k: v for k, v in GITHUB_CONFIG.items() if k != "owner"}, "owner"),
    ({k: v for k, v in GITHUB_CONFIG.items() if k != "repo"}, "repo"),
    ({k: v for k, v in GITHUB_CONFIG.items() if k != "token"}, "token"),
    (dict(GITHUB_CONFIG, owner="bad/owner"), "owner"),
    (dict(GITHUB_CONFIG, owner="-leading-dash"), "owner"),
    (dict(GITHUB_CONFIG, repo="a/b"), "repo"),
    (dict(GITHUB_CONFIG, repo=".."), "repo"),
    (dict(GITHUB_CONFIG, api_url="https://localhost/api/v3"), "api_url"),
    (dict(GITHUB_CONFIG, tags_as_labels="true"), "tags_as_labels"),
    (dict(GITHUB_CONFIG, milestone=3), "milestone"),
])
def test_github_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("github").validate(config)
    assert caught.value.field == field
    assert "github_pat_" not in str(caught.value)


@pytest.mark.parametrize("status, headers, ok, retryable", [
    (201, {}, True, False),
    (403, {}, False, False),                                  # no permission
    (403, {"Retry-After": "30"}, False, True),                # secondary rate limit
    (403, {"X-RateLimit-Remaining": "0"}, False, True),       # primary rate limit
    (404, {}, False, False),
    (410, {}, False, False),                                  # issues are disabled
    (422, {}, False, False),
    (429, {}, False, True),
    (502, {}, False, True),
])
def test_github_interprets_responses(status, headers, ok, retryable):
    outcome = get_sink_type("github").interpret(Response(status, headers, b""))
    assert (outcome.ok, outcome.retryable) == (ok, retryable)
