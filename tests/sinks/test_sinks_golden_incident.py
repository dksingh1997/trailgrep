"""Golden request tests for PagerDuty (Events API v2) and Opsgenie (Alert API)."""

import pytest

from trailgrep.sinks import SinkConfigError, dedup_key, get_sink_type
from trailgrep.sinks.model import Response
from sinks_fakes import ALERT_URL, BODY_PLAIN, DEDUP_KEY, RUNBOOK, TITLE, build, detection, rule

ROUTING_KEY = "0123456789abcdef0123456789abcdef"
PAGERDUTY_EVENT = {
    "routing_key": ROUTING_KEY,
    "event_action": "trigger",
    "dedup_key": DEDUP_KEY,
    "client": "Trailgrep",
    "client_url": ALERT_URL,
    "links": [{"href": ALERT_URL, "text": "View alert in Trailgrep"},
              {"href": RUNBOOK, "text": "Runbook"}],
    "payload": {
        "summary": "[HIGH] %s" % TITLE,
        "source": "trailgrep",
        "severity": "error",
        "timestamp": "2026-12-20T10:05:00.000Z",
        "custom_details": {
            "rule_id": "aws.iam.access-key-created-for-another-user",
            "rule_name": "IAM access key created for another user",
            "severity": "high",
            "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
            "count": 1,
            "window_start": "2026-12-20T10:00:00.000Z",
            "window_end": "2026-12-20T10:05:00.000Z",
            "tags": ["attack.persistence", "attack.t1098.001"],
            "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
            "description": BODY_PLAIN,
            "alert_url": ALERT_URL,
            "runbook": RUNBOOK,
            "Source IP": "198.51.100.7",
        },
    },
}
JSON_HEADERS = {"Content-Type": "application/json", "User-Agent": "trailgrep-sinks/1"}


def test_pagerduty_trigger_golden():
    request = build("pagerduty", {"routing_key": ROUTING_KEY})
    assert request.method == "POST"
    assert request.url == "https://events.pagerduty.com/v2/enqueue"
    assert request.headers == JSON_HEADERS
    assert request.json() == PAGERDUTY_EVENT


def test_pagerduty_resolve_golden():
    request = build("pagerduty", {"routing_key": ROUTING_KEY}, action="resolve")
    assert request.method == "POST"
    assert request.url == "https://events.pagerduty.com/v2/enqueue"
    assert request.json() == {"routing_key": ROUTING_KEY, "event_action": "resolve",
                              "dedup_key": DEDUP_KEY}


def test_pagerduty_eu_region_and_endpoint_override():
    assert build("pagerduty", {"routing_key": ROUTING_KEY, "region": "eu"}).url == \
        "https://events.eu.pagerduty.com/v2/enqueue"
    assert build("pagerduty", {"routing_key": ROUTING_KEY,
                               "api_url": "https://pd-proxy.example.com/v2/enqueue"}).url == \
        "https://pd-proxy.example.com/v2/enqueue"


@pytest.mark.parametrize("severity, expected", [
    ("critical", "critical"), ("high", "error"), ("medium", "warning"), ("low", "info"),
    ("info", "info")])
def test_pagerduty_severity_mapping(severity, expected):
    event = build("pagerduty", {"routing_key": ROUTING_KEY}, detection(severity=severity)).json()
    assert event["payload"]["severity"] == expected


def test_pagerduty_custom_severity_map_and_static_fields():
    config = {"routing_key": ROUTING_KEY, "severity_map": {"high": "critical"},
              "source": "trailgrep-prod", "component": "iam", "group": "aws", "class": "identity"}
    payload = build("pagerduty", config).json()["payload"]
    assert (payload["severity"], payload["source"], payload["component"], payload["group"],
            payload["class"]) == ("critical", "trailgrep-prod", "iam", "aws", "identity")


def test_pagerduty_dedup_key_is_the_trailgrep_dedup_key():
    # Same rule and group: same key, so repeats land on the same incident.
    again = detection(detection_id="d_other", _time="2026-12-20T11:00:00.000Z")
    assert dedup_key(again) == DEDUP_KEY
    other_group = detection(group={"userIdentity.arn": "arn:aws:iam::111122223333:user/bob"})
    assert dedup_key(other_group) != DEDUP_KEY
    assert dedup_key(detection(group={})) == "aws.iam.access-key-created-for-another-user"
    assert dedup_key(detection(dedup_key="explicit-key")) == "explicit-key"
    assert len(dedup_key(detection(rule_id="r" * 400))) <= 255


def test_pagerduty_fields_customized_on_the_rule():
    alert = rule(sinks={"pagerduty": {
        "summary": "New access key for {{ requestParameters.userName }}",
        "source": "{{ sourceIPAddress }}",
        "severity": "critical",
        "component": "iam",
        "group": "{{ rule.tags | first }}",
        "class": "persistence",
        "dedup_key": "key-created/{{ requestParameters.userName }}",
        "client": "Trailgrep (production)",
        "client_url": "https://trailgrep.example.com/rules/{{ rule.id }}",
        "custom_details": {"actor": "{{ userIdentity.arn }}",
                           "event": "{{ eventName | upper }}",
                           "empty": "{{ nope }}"},
        "links": [{"href": "https://console.example.com/iam/users/{{ userIdentity.userName }}",
                   "text": "IAM user {{ userIdentity.userName }}"}],
    }})
    event = build("pagerduty", {"routing_key": ROUTING_KEY}, rule_record=alert).json()
    payload = event["payload"]
    assert payload["summary"] == "New access key for deploy-bot"
    assert payload["source"] == "198.51.100.7"
    assert payload["severity"] == "critical"
    assert (payload["component"], payload["group"], payload["class"]) == \
        ("iam", "attack.persistence", "persistence")
    assert event["dedup_key"] == "key-created/deploy-bot"
    assert event["client"] == "Trailgrep (production)"
    assert event["client_url"] == \
        "https://trailgrep.example.com/rules/aws.iam.access-key-created-for-another-user"
    assert payload["custom_details"]["actor"] == "arn:aws:iam::111122223333:user/alice"
    assert payload["custom_details"]["event"] == "CREATEACCESSKEY"
    assert "empty" not in payload["custom_details"]
    assert payload["custom_details"]["rule_id"] == "aws.iam.access-key-created-for-another-user"
    assert event["links"][-1] == {"href": "https://console.example.com/iam/users/alice",
                                  "text": "IAM user alice"}
    # A resolve for the same rule uses the same customized key.
    assert build("pagerduty", {"routing_key": ROUTING_KEY}, rule_record=alert,
                 action="resolve").json()["dedup_key"] == "key-created/deploy-bot"


def test_pagerduty_ignores_an_invalid_severity_override_and_a_data_link():
    record = detection()
    record["samples"][0]["where"] = "https://evil.example.com/x"
    alert = rule(sinks={"pagerduty": {"severity": "catastrophic",
                                      "links": [{"href": "{{ where }}", "text": "bad"}]}})
    event = build("pagerduty", {"routing_key": ROUTING_KEY}, record, alert).json()
    assert event["payload"]["severity"] == "error"
    assert [link["text"] for link in event["links"]] == ["View alert in Trailgrep", "Runbook"]


def test_pagerduty_limits():
    event = build("pagerduty", {"routing_key": ROUTING_KEY}, detection(title="T" * 5000)).json()
    assert len(event["payload"]["summary"]) == 1024
    assert event["payload"]["summary"].endswith("...")


@pytest.mark.parametrize("config, field", [
    ({}, "routing_key"),
    ({"routing_key": "short"}, "routing_key"),
    ({"routing_key": ROUTING_KEY, "region": "ap"}, "region"),
    ({"routing_key": ROUTING_KEY, "severity_map": {"high": "fatal"}}, "severity_map"),
    ({"routing_key": ROUTING_KEY, "severity_map": {"urgent": "critical"}}, "severity_map"),
    ({"routing_key": ROUTING_KEY, "api_url": "http://events.example.com/"}, "api_url"),
    ({"routing_key": ROUTING_KEY, "integration_key": ROUTING_KEY}, "integration_key"),
])
def test_pagerduty_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("pagerduty").validate(config)
    assert caught.value.field == field
    assert ROUTING_KEY not in str(caught.value)


@pytest.mark.parametrize("status, ok, retryable", [
    (202, True, False), (400, False, False), (429, False, True), (500, False, True),
    (503, False, True)])
def test_pagerduty_interprets_responses(status, ok, retryable):
    outcome = get_sink_type("pagerduty").interpret(Response(status, {}, b""))
    assert (outcome.ok, outcome.retryable) == (ok, retryable)


# ------------------------------------------------------------------------- Opsgenie

GENIE_KEY = "00000000-0000-0000-0000-000000000000"
OPSGENIE_HEADERS = dict(JSON_HEADERS, Authorization="GenieKey %s" % GENIE_KEY)
OPSGENIE_ALERT = {
    "message": TITLE,
    "alias": DEDUP_KEY,
    "description": "%s\nAlert: %s\nRunbook: %s" % (BODY_PLAIN, ALERT_URL, RUNBOOK),
    "priority": "P2",
    "source": "Trailgrep",
    "entity": "aws.iam.access-key-created-for-another-user",
    "tags": ["attack.persistence", "attack.t1098.001"],
    "responders": [{"name": "secops", "type": "team"}],
    "details": {
        "rule_id": "aws.iam.access-key-created-for-another-user",
        "rule_name": "IAM access key created for another user",
        "severity": "high",
        "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
        "count": "1",
        "window_start": "2026-12-20T10:00:00.000Z",
        "window_end": "2026-12-20T10:05:00.000Z",
        "tags": "attack.persistence, attack.t1098.001",
        "group": "userIdentity.arn=arn:aws:iam::111122223333:user/alice",
        "alert_url": ALERT_URL,
        "runbook": RUNBOOK,
        "Source IP": "198.51.100.7",
    },
}


def test_opsgenie_create_alert_golden():
    request = build("opsgenie", {"api_key": GENIE_KEY, "responders": ["secops"]})
    assert request.method == "POST"
    assert request.url == "https://api.opsgenie.com/v2/alerts"
    assert request.headers == OPSGENIE_HEADERS
    assert request.json() == OPSGENIE_ALERT


def test_opsgenie_close_alert_golden():
    request = build("opsgenie", {"api_key": GENIE_KEY}, action="resolve")
    assert request.method == "POST"
    assert request.url == ("https://api.opsgenie.com/v2/alerts/aws.iam.access-key-created-for-"
                           "another-user%3A977367eda7c4fae3/close?identifierType=alias")
    assert request.headers == OPSGENIE_HEADERS
    assert request.json() == {"source": "Trailgrep", "note": "Closed in Trailgrep"}


def test_opsgenie_region_priority_map_tags_and_overrides():
    config = {"api_key": GENIE_KEY, "region": "eu", "priority_map": {"high": "P1"},
              "tags": ["trailgrep", "attack.persistence"]}
    alert = rule(sinks={"opsgenie": {"message": "Key for {{ requestParameters.userName }}",
                                     "responders": ["cloud-team"], "entity": "iam"}})
    request = build("opsgenie", config, rule_record=alert)
    payload = request.json()
    assert request.url == "https://api.eu.opsgenie.com/v2/alerts"
    assert payload["priority"] == "P1"
    assert payload["tags"] == ["attack.persistence", "attack.t1098.001", "trailgrep"]
    assert payload["message"] == "Key for deploy-bot"
    assert payload["responders"] == [{"name": "cloud-team", "type": "team"}]
    assert payload["entity"] == "iam"


def test_opsgenie_lists_the_action_links_of_the_rule():
    alert = rule(actions=[
        {"label": "IAM console", "url": "https://example.com/iam/{{ requestParameters.userName }}"},
        {"label": "Bad host", "url": "https://{{ sourceIPAddress }}/"},      # refused: data host
    ])
    description = build("opsgenie", {"api_key": GENIE_KEY}, rule_record=alert).json()["description"]
    assert description.endswith("\nAlert: %s\nRunbook: %s\nIAM console: "
                                "https://example.com/iam/deploy-bot" % (ALERT_URL, RUNBOOK))
    assert "198.51.100.7/" not in description


def test_opsgenie_limits():
    record = detection(title="T" * 500, description="D" * 40000,
                       tags=["tag-%02d-%s" % (index, "x" * 80) for index in range(30)])
    payload = build("opsgenie", {"api_key": GENIE_KEY}, record).json()
    assert len(payload["message"]) == 130
    assert len(payload["description"]) <= 15000
    assert len(payload["tags"]) == 20 and all(len(tag) <= 50 for tag in payload["tags"])
    assert "responders" not in payload


@pytest.mark.parametrize("config, field", [
    ({}, "api_key"),
    ({"api_key": GENIE_KEY, "region": "moon"}, "region"),
    ({"api_key": GENIE_KEY, "priority_map": {"high": "P9"}}, "priority_map"),
    ({"api_key": GENIE_KEY, "responders": "secops", "tags": [1]}, "tags"),
    ({"api_key": GENIE_KEY, "api_url": "https://10.1.2.3/"}, "api_url"),
])
def test_opsgenie_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("opsgenie").validate(config)
    assert caught.value.field == field
    assert GENIE_KEY not in str(caught.value)


def test_resolve_support_is_declared():
    assert get_sink_type("pagerduty").supports_resolve is True
    assert get_sink_type("opsgenie").supports_resolve is True
    assert get_sink_type("slack").supports_resolve is False
    assert get_sink_type("jira").supports_resolve is False


@pytest.mark.parametrize("stamp, sent", [
    ("2026-12-20T10:05:00.000Z", "2026-12-20T10:05:00.000Z"),
    ("2026-12-20T11:05:00+01:00", "2026-12-20T10:05:00.000Z"),
    (1797761100, "2026-12-20T10:05:00.000Z"),
    (1797761100123, "2026-12-20T10:05:00.123Z"),
    ("never", None),
    (None, None),
    (["a"], None),
])
def test_pagerduty_sends_a_timestamp_only_when_it_is_a_time(stamp, sent):
    payload = build("pagerduty", record=detection(_time=stamp)).json()["payload"]
    assert payload.get("timestamp") == sent


def test_dedup_key_falls_back_to_the_detection_when_there_is_no_rule():
    assert dedup_key({"detection_id": "d_1"}) == "d_1"
    assert dedup_key({"detection_id": "d_1", "group": {"user": "alice"}}).startswith("d_1:")
    assert dedup_key({}) == "trailgrep"
