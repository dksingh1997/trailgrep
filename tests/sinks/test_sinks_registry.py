"""The sink registry, the config schema the UI reads, and `render_preview`."""

import json

import pytest

from trailgrep.sinks import (Field, SinkConfigError, SinkType, UnknownSinkType,
                          check_alert_templates, get_sink_type, list_sink_types, register,
                          render_preview, sample_detection, sample_rule, sink_schemas,
                          validate_sink)
from trailgrep.sinks import base
from trailgrep.sinks.model import Request
from sinks_fakes import ALERT_URL, RUNBOOK, TITLE, build, rule, sink

EXPECTED = ["email", "github", "jira", "objstore", "opsgenie", "pagerduty", "slack", "sns",
            "splunk_hec", "syslog", "teams", "tines", "torq", "webhook"]
SINK_TYPES = [kind.name for kind in list_sink_types()]
FIELD_TYPES = {"string", "url", "secret", "integer", "boolean", "enum", "list", "map", "host",
               "template", "text"}


# ------------------------------------------------------------------------- registry


def test_every_sink_type_in_the_brief_is_registered_in_name_order():
    assert SINK_TYPES == EXPECTED
    assert all(isinstance(kind, SinkType) for kind in list_sink_types())


@pytest.mark.parametrize("name", EXPECTED)
def test_get_sink_type_returns_the_registered_object(name):
    kind = get_sink_type(name)
    assert kind.name == name and kind.label and kind.summary
    assert kind is get_sink_type(name)                      # one shared, stateless object
    assert kind.kind in ("http", "smtp", "socket", "objstore")


def test_a_type_name_is_matched_without_regard_to_case_or_spaces():
    assert get_sink_type(" Slack ") is get_sink_type("slack")


@pytest.mark.parametrize("name", ["nope", "", "slack ops", None, 7])
def test_an_unknown_sink_type_is_a_config_error_that_lists_the_known_ones(name):
    with pytest.raises(UnknownSinkType) as caught:
        get_sink_type(name)
    assert isinstance(caught.value, SinkConfigError)
    assert caught.value.to_dict()["code"] == "unknown_sink_type"
    assert "pagerduty" in str(caught.value)


def test_register_adds_a_type_and_refuses_one_without_a_name(monkeypatch):
    monkeypatch.setattr(base, "_REGISTRY", dict(base._REGISTRY))

    class Pager(SinkType):
        name = "example_pager"
        label = "Example pager"
        summary = "A sink type added by a test."
        fields = [Field("url", "url", required=True, help="Where to post.")]

        def build_request(self, detection, config, rendered):
            return self.json_request(config["url"], {"title": rendered.title})

    register(Pager())
    assert "example_pager" in [kind.name for kind in list_sink_types()]
    request = build("example_pager", {"url": "https://pager.example.com/in"})
    assert request.json() == {"title": TITLE}
    with pytest.raises(ValueError):
        register(SinkType())


# ------------------------------------------------------------------------- schema for the UI


@pytest.mark.parametrize("name", EXPECTED)
def test_schema_describes_every_field_for_the_ui(name):
    schema = get_sink_type(name).schema()
    assert schema["type"] == name
    assert set(schema) == {"type", "label", "summary", "transport", "supports_resolve", "fields"}
    assert isinstance(schema["supports_resolve"], bool)
    assert schema["fields"], "%s has no config fields" % name
    names = [field["name"] for field in schema["fields"]]
    assert len(names) == len(set(names))
    for field in schema["fields"]:
        assert {"name", "type", "required", "secret", "help"} <= set(field)
        assert field["type"] in FIELD_TYPES, "%s.%s has type %s" % (name, field["name"],
                                                                    field["type"])
        assert isinstance(field["required"], bool) and isinstance(field["secret"], bool)
        assert field["help"].strip().endswith("."), "%s.%s needs help text" % (name,
                                                                               field["name"])
        if field["type"] == "enum":
            assert field["choices"]
            if "default" in field:
                assert field["default"] in field["choices"]
        if field["type"] == "secret":
            assert field["secret"] is True
    json.dumps(schema)                                       # the API returns it as JSON


def test_sink_schemas_lists_every_type_once():
    schemas = sink_schemas()
    assert [schema["type"] for schema in schemas] == EXPECTED


def test_resolve_support_matches_what_each_destination_can_do():
    supported = sorted(kind.name for kind in list_sink_types() if kind.supports_resolve)
    assert supported == ["objstore", "opsgenie", "pagerduty", "sns", "splunk_hec", "syslog",
                         "tines", "torq", "webhook"]


@pytest.mark.parametrize("name", EXPECTED)
def test_the_example_config_validates_and_builds_a_request(name):
    kind = get_sink_type(name)
    example = kind.example_config()
    settings = kind.validate(example)
    assert settings is not example                           # validate never edits its input
    for field in kind.fields:
        if field.required:
            assert field.name in example, "%s example lacks %s" % (name, field.name)
        if field.default is not None:
            assert settings[field.name] == field.default or field.name in example
    assert isinstance(build(name), Request)
    assert validate_sink(sink(name)) == settings


@pytest.mark.parametrize("name", EXPECTED)
def test_missing_required_fields_and_unknown_fields_are_refused(name):
    kind = get_sink_type(name)
    example = kind.example_config()
    for field in kind.fields:
        if not field.required:
            continue
        broken = {key: value for key, value in example.items() if key != field.name}
        with pytest.raises(SinkConfigError) as caught:
            kind.validate(broken)
        assert caught.value.field == field.name
    with pytest.raises(SinkConfigError) as caught:
        kind.validate(dict(example, not_a_setting=1))
    assert caught.value.field == "not_a_setting"
    for bad in (None, [], "text", 3):
        with pytest.raises(SinkConfigError):
            kind.validate(bad)


@pytest.mark.parametrize("name", EXPECTED)
def test_public_config_hides_every_secret_and_keeps_the_rest(name):
    kind = get_sink_type(name)
    example = kind.example_config()
    public = kind.public_config(example)
    assert set(public) == set(example)
    shown = json.dumps(public)
    for secret in kind.secrets(example):
        assert secret not in shown
    for field in kind.fields:
        if field.name in example and not field.secret:
            assert public[field.name] == example[field.name]
        if field.name in example and field.secret:
            assert public[field.name] == "[redacted]"


def test_validate_sink_checks_the_type_the_config_and_the_options():
    with pytest.raises(SinkConfigError) as caught:
        validate_sink({"name": "x", "type": "slack"})
    assert caught.value.field in ("config", "webhook_url")
    with pytest.raises(UnknownSinkType):
        validate_sink({"name": "x", "type": "carrier-pigeon", "config": {}})
    with pytest.raises(SinkConfigError) as caught:
        validate_sink(sink("slack", min_severity="urgent"))
    assert caught.value.field == "min_severity"
    with pytest.raises(SinkConfigError) as caught:
        validate_sink(sink("slack", rate_limit_per_minute=-1))
    assert caught.value.field == "rate_limit_per_minute"
    with pytest.raises(SinkConfigError):
        validate_sink("not a sink")


def test_a_config_error_never_repeats_the_value_it_rejects():
    secret_url = "http://hooks.slack.com/services/T0000/B0000/abcdefghijklmnop"
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("slack").validate({"webhook_url": secret_url})
    assert "abcdefghijklmnop" not in str(caught.value)
    with pytest.raises(SinkConfigError) as caught:
        get_sink_type("pagerduty").validate({"routing_key": "short-secret-value"})
    assert "short-secret-value" not in str(caught.value)


# ------------------------------------------------------------------------- render_preview


@pytest.mark.parametrize("name", EXPECTED)
def test_preview_shows_what_each_sink_would_send(name):
    preview = render_preview(sample_rule(), sample_detection(), name)
    assert preview["ok"] is True and preview["sink_type"] == name
    assert set(preview) == {"ok", "sink_type", "title", "body", "body_format", "body_plain",
                            "fields", "actions", "link", "runbook", "severity", "request"}
    assert preview["title"] == TITLE
    assert preview["fields"] == [{"label": "Source IP", "value": "198.51.100.7"}]
    assert (preview["link"], preview["runbook"], preview["severity"]) == (ALERT_URL, RUNBOOK,
                                                                         "high")
    assert set(preview["request"]) == {"method", "url", "headers", "body"}
    kind = get_sink_type(name)
    shown = json.dumps(preview)
    for secret in kind.secrets(kind.example_config()):
        assert secret not in shown, "%s preview shows a secret" % name
    json.dumps(preview)


def test_preview_body_is_in_the_destination_format():
    record = rule(body="Key for **{{ requestParameters.userName }}** from "
                       "[the console](https://example.com/console).")
    formats = {name: render_preview(record, None, name) for name in
               ("slack", "email", "github", "teams", "jira", "pagerduty")}
    assert formats["slack"]["body_format"] == "slack"
    assert formats["slack"]["body"] == ("Key for *deploy-bot* from "
                                        "<https://example.com/console|the console>.")
    assert formats["email"]["body_format"] == "html"
    assert formats["email"]["body"] == (
        '<p>Key for <strong>deploy-bot</strong> from '
        '<a href="https://example.com/console">the console</a>.</p>')
    assert formats["github"]["body_format"] == "markdown"
    assert formats["github"]["body"] == ("Key for **deploy\\-bot** from "
                                         "[the console](https://example.com/console)\\.")
    assert formats["teams"]["body_format"] == "teams"
    assert formats["jira"]["body_format"] == "adf"
    assert formats["jira"]["body"]["type"] == "doc"
    assert formats["pagerduty"]["body_format"] == "plain"
    for preview in formats.values():
        assert preview["body_plain"] == ("Key for deploy-bot from the console "
                                         "(https://example.com/console).")


def test_preview_uses_the_rule_being_edited_not_the_title_stored_on_the_sample():
    edited = rule(title="Key for {{ requestParameters.userName | upper }}",
                  fields=[{"label": "Region", "value": '{{ awsRegion | default("n/a") }}'}])
    preview = render_preview(edited, sample_detection(), "pagerduty")
    assert preview["title"] == "Key for DEPLOY-BOT"
    assert preview["fields"] == [{"label": "Region", "value": "n/a"}]
    assert preview["request"]["body"]["payload"]["summary"] == "[HIGH] Key for DEPLOY-BOT"


def test_preview_reports_a_template_mistake_with_its_position():
    broken = rule(body="line one\n{% if severity == %}x{% endif %}")
    preview = render_preview(broken, None, "slack")
    assert preview["ok"] is False and preview["sink_type"] == "slack"
    assert preview["error"]["code"] == "invalid_template"
    assert preview["error"]["line"] == 2 and preview["error"]["column"] >= 1
    assert "request" not in preview
    unknown = render_preview(rule(title="{{ count | nope }}"), None, "slack")
    assert unknown["ok"] is False and "unknown filter 'nope'" in unknown["error"]["message"]


def test_preview_reports_an_unknown_type_and_a_bad_config():
    missing = render_preview(sample_rule(), None, "carrier-pigeon")
    assert missing == {"ok": False, "sink_type": "carrier-pigeon",
                       "error": missing["error"]}
    assert missing["error"]["code"] == "unknown_sink_type"
    bad = render_preview(sample_rule(), None, "pagerduty", config={"routing_key": "short"})
    assert bad["ok"] is False and bad["error"]["code"] == "invalid_sink_config"
    assert bad["error"]["field"] == "routing_key"


def test_preview_accepts_a_custom_sample_config_and_sink_name():
    sample = dict(sample_detection(), severity="critical", count=42)
    record = rule(sinks={"oncall": {"summary": "{{ count }} events: {{ title }}"},
                         "pagerduty": {"summary": "by type"}})
    by_name = render_preview(record, sample, "pagerduty", sink_name="oncall",
                             config={"routing_key": "0123456789abcdef0123456789abcdef",
                                     "region": "eu"})
    assert by_name["severity"] == "critical"
    assert by_name["request"]["url"] == "https://events.eu.pagerduty.com/v2/enqueue"
    assert by_name["request"]["body"]["payload"]["summary"] == "42 events: " + TITLE
    assert by_name["request"]["body"]["routing_key"] == "[redacted]"
    by_type = render_preview(record, sample, "pagerduty")
    assert by_type["request"]["body"]["payload"]["summary"] == "by type"


def test_preview_of_a_resolve_and_of_a_private_address():
    closed = render_preview(sample_rule(), None, "pagerduty", action="resolve")
    assert closed["title"] == "Resolved: " + TITLE
    assert closed["request"]["body"]["event_action"] == "resolve"
    # A preview sends nothing, so it renders for a sink that points inside the network.
    inside = render_preview(sample_rule(), None, "webhook",
                            config={"url": "http://10.0.0.5:8080/hook"})
    assert inside["ok"] is True and inside["request"]["url"] == "http://10.0.0.5:8080/hook"


def test_preview_never_changes_the_rule_or_the_sample():
    record, sample = sample_rule(), sample_detection()
    before = json.dumps([record, sample], sort_keys=True)
    for name in EXPECTED:
        render_preview(record, sample, name)
    assert json.dumps([record, sample], sort_keys=True) == before


# ------------------------------------------------------------------------- rule validation


def test_check_alert_templates_reports_each_bad_template_by_path():
    problems = check_alert_templates({
        "title": "{% if %}",
        "body": "fine {{ count }}",
        "fields": [{"label": "ok", "value": "{{ a | nope }}"}],
        "sinks": {"pagerduty": {"summary": "{{ unclosed",
                                "custom_details": {"who": "{% endfor %}"}}},
    })
    paths = [problem["path"] for problem in problems]
    assert paths == ["alert.title", "alert.fields[0].value", "alert.sinks.pagerduty.summary",
                     "alert.sinks.pagerduty.custom_details.who"]
    for problem in problems:
        assert set(problem) == {"path", "message", "line", "column"}
        assert problem["message"] and problem["line"] >= 1


def test_check_alert_templates_accepts_a_good_block_and_an_empty_one():
    assert check_alert_templates(sample_rule()["alert"]) == []
    assert check_alert_templates(None) == []
    assert check_alert_templates({}) == []
