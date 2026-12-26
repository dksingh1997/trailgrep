"""Golden request tests for the chat sinks: Slack and Microsoft Teams.

Expected bodies follow the vendors' documented request formats. They were not captured
from, or sent to, the live services.
"""

import pytest

from trailgrep.sinks import SinkConfigError, get_sink_type
from trailgrep.sinks.model import Response
from sinks_fakes import ALERT_URL, RUNBOOK, TITLE, build, detection, rule

SLACK_WEBHOOK = "https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX"
SLACK_BODY = ("A principal created an access key for a different IAM user, a common persistence "
              "step.\n\n1 matching event in 5m for `userIdentity.arn` = "
              "`arn:aws:iam::111122223333:user/alice`.")
SLACK_BLOCKS = [
    {"type": "section", "text": {"type": "mrkdwn", "text": SLACK_BODY}},
    {"type": "section", "fields": [{"type": "mrkdwn", "text": "*Source IP*\n198.51.100.7"}]},
    {"type": "context", "elements": [{
        "type": "mrkdwn",
        "text": "Severity: High  |  Rule: aws.iam.access-key-created-for-another-user  |  "
                "Events: 1  |  2026-12-20 10:05 UTC"}]},
    {"type": "actions", "elements": [
        {"type": "button", "action_id": "trailgrep_link_0",
         "text": {"type": "plain_text", "text": "View alert", "emoji": False}, "url": ALERT_URL},
        {"type": "button", "action_id": "trailgrep_link_1",
         "text": {"type": "plain_text", "text": "Runbook", "emoji": False}, "url": RUNBOOK}]},
]
SLACK_PAYLOAD = {
    "text": "*%s*" % TITLE,
    "attachments": [{"color": "#E8590C", "fallback": "[HIGH] %s" % TITLE,
                     "blocks": SLACK_BLOCKS}],
    "unfurl_links": False,
    "unfurl_media": False,
}


def test_slack_incoming_webhook_golden():
    request = build("slack", {"webhook_url": SLACK_WEBHOOK})
    assert request.method == "POST"
    assert request.url == SLACK_WEBHOOK
    assert request.headers == {"Content-Type": "application/json",
                               "User-Agent": "trailgrep-sinks/1"}
    assert request.json() == SLACK_PAYLOAD
    assert request.kind == "http"


def test_slack_bot_token_golden():
    request = build("slack", {"bot_token": "xoxb-000000000000-EXAMPLE", "channel": "C0123456789"})
    assert request.method == "POST"
    assert request.url == "https://slack.com/api/chat.postMessage"
    assert request.headers == {"Content-Type": "application/json; charset=utf-8",
                               "User-Agent": "trailgrep-sinks/1",
                               "Authorization": "Bearer xoxb-000000000000-EXAMPLE"}
    assert request.json() == dict(SLACK_PAYLOAD, channel="C0123456789")


def test_slack_body_bytes_are_deterministic():
    first = build("slack", {"webhook_url": SLACK_WEBHOOK}).body
    assert first == build("slack", {"webhook_url": SLACK_WEBHOOK}).body
    assert first.startswith(b'{"attachments":[{"blocks":[{"text":{"text":"A principal')


@pytest.mark.parametrize("severity, color", [
    ("info", "#5B6B7B"), ("low", "#2F80ED"), ("medium", "#E2A400"), ("high", "#E8590C"),
    ("critical", "#C92A2A")])
def test_slack_severity_colour(severity, color):
    payload = build("slack", {"webhook_url": SLACK_WEBHOOK}, detection(severity=severity)).json()
    assert payload["attachments"][0]["color"] == color


def test_slack_mentions_only_at_or_above_the_configured_severity():
    config = {"webhook_url": SLACK_WEBHOOK, "mention": ["here", "U012ABCDEF", "S0123ABCD"],
              "mention_min_severity": "high"}
    high = build("slack", config).json()
    assert high["text"] == "<!here> <@U012ABCDEF> <!subteam^S0123ABCD> *%s*" % TITLE
    medium = build("slack", config, detection(severity="medium")).json()
    assert medium["text"] == "*%s*" % TITLE


def test_slack_default_mention_floor_is_critical():
    config = {"webhook_url": SLACK_WEBHOOK, "mention": ["channel"]}
    assert build("slack", config).json()["text"] == "*%s*" % TITLE
    assert build("slack", config, detection(severity="critical")).json()["text"] == \
        "<!channel> *%s*" % TITLE


def test_slack_per_sink_override_on_the_rule():
    alert = rule(sinks={"slack": {
        "title": "{{ requestParameters.userName | upper }} got a new key",
        "body": "Made by **{{ userIdentity.userName }}**. See [the runbook]({{ runbook }}).",
        "fields": [{"label": "Actor", "value": "{{ userIdentity.arn }}"},
                   {"label": "Missing", "value": "{{ nope | default(\"n/a\") }}"}],
        "channel": "C0999999999",
    }})
    payload = build("slack", {"bot_token": "xoxb-000000000000-EXAMPLE", "channel": "C0123456789"},
                    rule_record=alert).json()
    blocks = payload["attachments"][0]["blocks"]
    assert payload["text"] == "*DEPLOY-BOT got a new key*"
    assert payload["channel"] == "C0999999999"
    assert blocks[0]["text"]["text"] == \
        "Made by *alice*. See <https://example.com/runbooks/iam-keys|the runbook>."
    assert blocks[1]["fields"] == [
        {"type": "mrkdwn", "text": "*Actor*\narn:aws:iam::111122223333:user/alice"},
        {"type": "mrkdwn", "text": "*Missing*\nn/a"}]


def test_slack_override_by_sink_name_wins_over_override_by_type():
    alert = rule(sinks={"slack": {"title": "by type"}, "secops-slack": {"title": "by name"}})
    payload = build("slack", {"webhook_url": SLACK_WEBHOOK}, rule_record=alert,
                    sink_name="secops-slack").json()
    assert payload["text"] == "*by name*"


def test_slack_limits_are_respected():
    many = [{"label": "Field %d" % index, "value": "v" * 5000} for index in range(40)]
    record = detection(title="T" * 1000, fields=many, description="D" * 20000)
    payload = build("slack", {"webhook_url": SLACK_WEBHOOK}, record).json()
    blocks = payload["attachments"][0]["blocks"]
    assert len(payload["text"]) <= 260
    assert len(blocks[0]["text"]["text"]) <= 3000
    sections = [block for block in blocks if "fields" in block]
    assert [len(block["fields"]) for block in sections] == [10, 10, 10]
    assert all(len(item["text"]) <= 2000 for block in sections for item in block["fields"])
    assert len(blocks) <= 50


def test_slack_without_a_base_url_has_only_the_runbook_button():
    payload = build("slack", {"webhook_url": SLACK_WEBHOOK}, base_url=None).json()
    buttons = payload["attachments"][0]["blocks"][-1]["elements"]
    assert [button["text"]["text"] for button in buttons] == ["Runbook"]


def test_slack_resolve_message():
    payload = build("slack", {"webhook_url": SLACK_WEBHOOK}, action="resolve").json()
    assert payload["text"] == "*Resolved: %s*" % TITLE
    assert payload["attachments"][0]["color"] == "#2F9E44"
    assert payload["attachments"][0]["blocks"][0]["text"]["text"] == \
        "This alert is closed in Trailgrep."


@pytest.mark.parametrize("config, field", [
    ({}, "webhook_url"),
    ({"webhook_url": SLACK_WEBHOOK, "bot_token": "xoxb-1", "channel": "C0123456789"},
     "webhook_url"),
    ({"bot_token": "xoxb-000000000000-EXAMPLE"}, "channel"),
    ({"bot_token": "xoxb-000000000000-EXAMPLE", "channel": "not a channel"}, "channel"),
    ({"bot_token": "xoxb 0000", "channel": "C0123456789"}, "bot_token"),
    ({"webhook_url": "http://hooks.slack.com/services/T0/B0/X"}, "webhook_url"),
    ({"webhook_url": "https://127.0.0.1/services/T0/B0/X"}, "webhook_url"),
    ({"webhook_url": SLACK_WEBHOOK, "mention": ["<!channel>"]}, "mention"),
    ({"webhook_url": SLACK_WEBHOOK, "mention_min_severity": "urgent"}, "mention_min_severity"),
    ({"webhook_url": SLACK_WEBHOOK, "colour": "red"}, "colour"),
    ({"webhook_url": 42}, "webhook_url"),
])
def test_slack_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("slack").validate(config)
    assert caught.value.field == field
    assert "xoxb" not in str(caught.value) and "hooks.slack.com" not in str(caught.value)


def test_slack_channel_name_is_accepted():
    config = get_sink_type("slack").validate({"bot_token": "xoxb-000000000000-EXAMPLE",
                                              "channel": "#sec-alerts"})
    assert config["channel"] == "#sec-alerts"
    assert config["mention_min_severity"] == "critical"     # defaults are filled in


@pytest.mark.parametrize("status, body, ok, retryable", [
    (200, b"ok", True, False),
    (200, b'{"ok":true,"ts":"1.2"}', True, False),
    (200, b'{"ok":false,"error":"channel_not_found"}', False, False),
    (200, b'{"ok":false,"error":"ratelimited"}', False, True),
    (404, b"no_service", False, False),
    (429, b"", False, True),
    (500, b"", False, True),
])
def test_slack_interprets_responses(status, body, ok, retryable):
    outcome = get_sink_type("slack").interpret(Response(status, {}, body))
    assert (outcome.ok, outcome.retryable) == (ok, retryable)


# ------------------------------------------------------------------------- Teams

TEAMS_URL = ("https://prod-00.westus.logic.azure.com/workflows/00000000000000000000000000000000"
             "/triggers/manual/paths/invoke?api-version=2016-06-01&sig=EXAMPLE")
TEAMS_BODY = ("A principal created an access key for a different IAM user, a common persistence "
              "step.\n\n1 matching event in 5m for userIdentity.arn = "
              "arn:aws:iam::111122223333:user/alice.")
TEAMS_PAYLOAD = {
    "type": "message",
    "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "contentUrl": None,
        "content": {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "msteams": {"width": "Full"},
            "body": [
                {"type": "Container", "style": "attention", "bleed": True, "items": [
                    {"type": "TextBlock", "text": "HIGH", "size": "Small", "weight": "Bolder",
                     "spacing": "None"},
                    {"type": "TextBlock", "text": TITLE, "size": "Medium", "weight": "Bolder",
                     "wrap": True, "spacing": "Small"}]},
                {"type": "TextBlock", "text": TEAMS_BODY, "wrap": True},
                {"type": "FactSet", "facts": [
                    {"title": "Source IP", "value": "198.51.100.7"},
                    {"title": "Severity", "value": "High"},
                    {"title": "Rule", "value": "aws.iam.access-key-created-for-another-user"},
                    {"title": "Events", "value": "1"},
                    {"title": "Time", "value": "2026-12-20 10:05 UTC"}]},
            ],
            "actions": [
                {"type": "Action.OpenUrl", "title": "View alert", "url": ALERT_URL},
                {"type": "Action.OpenUrl", "title": "Runbook", "url": RUNBOOK}],
        },
    }],
}


def test_teams_workflow_webhook_golden():
    request = build("teams", {"webhook_url": TEAMS_URL})
    assert request.method == "POST"
    assert request.url == TEAMS_URL
    assert request.headers == {"Content-Type": "application/json",
                               "User-Agent": "trailgrep-sinks/1"}
    assert request.json() == TEAMS_PAYLOAD


@pytest.mark.parametrize("severity, style", [
    ("info", "emphasis"), ("low", "accent"), ("medium", "warning"), ("high", "attention"),
    ("critical", "attention")])
def test_teams_severity_style(severity, style):
    card = build("teams", {"webhook_url": TEAMS_URL}, detection(severity=severity)).json()
    assert card["attachments"][0]["content"]["body"][0]["style"] == style


def test_teams_per_sink_override_and_markup():
    alert = rule(sinks={"teams": {"body": "Key for **{{ requestParameters.userName }}**.\n\n"
                                          "- check [the console](https://console.example.com)"}})
    card = build("teams", {"webhook_url": TEAMS_URL}, rule_record=alert).json()
    assert card["attachments"][0]["content"]["body"][1]["text"] == \
        "Key for **deploy-bot**.\n\n- check [the console](https://console.example.com)"


@pytest.mark.parametrize("config, field", [
    ({}, "webhook_url"),
    ({"webhook_url": "ftp://example.com/hook"}, "webhook_url"),
    ({"webhook_url": "https://localhost/hook"}, "webhook_url"),
    ({"webhook_url": TEAMS_URL, "channel": "General"}, "channel"),
])
def test_teams_validation_errors(config, field):
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("teams").validate(config)
    assert caught.value.field == field
    assert "sig=" not in str(caught.value)
