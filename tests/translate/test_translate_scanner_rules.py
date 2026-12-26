"""Detection rule files in the competitor's YAML format converted to Trailgrep rule files.

The rules below were written for these tests. None of the other product's own rules is
used here or shipped with Trailgrep.
"""

import os

import pytest
import yaml

from trailgrep.detect.rules import rule_problems
from trailgrep.rulepacks.check import check_rule
from trailgrep.translate.result import TranslateError
from trailgrep.translate.scanner_rules import convert_scanner_rules

RULE = """
# schema: example
name: Many failed console logins from one address
enabled: Active
description: |
  An address failed to sign in to the console many times.
severity: High
query_text: |
  %ingest.source_type="aws:cloudtrail"
  eventName = "ConsoleLogin" and responseElements.ConsoleLogin = "Failure"
  | count by sourceIPAddress
  | where @q.count >= 3
time_range_s: 900
run_frequency_s: 300
dedup_window_s: 3600
alert_per_row: true
event_sink_keys:
  - security_team
tags:
  - tactics.ta0006.credential_access
  - techniques.t1110.brute_force
  - source.aws
alert_template:
  info:
    - label: Address
      value: "{{sourceIPAddress}}"
    - label: Failures
      value: "{{@q.count}}"
    - label: Severity
      value: "{{@alert.severity}}"
  actions:
    - label: Runbook
      value: https://example.com/runbooks/failed-logins
    - label: Search
      value: "sourceIPAddress = {{sourceIPAddress}}"
tests:
  - name: Three failures from one address
    now_timestamp: "2026-12-20T10:04:10Z"
    dataset_inline: |
      {"@scnr.datetime": "2026-12-20T10:00:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Failure"}, "sourceIPAddress": "198.51.100.7"}
      {"@scnr.datetime": "2026-12-20T10:01:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Failure"}, "sourceIPAddress": "198.51.100.7"}
      {"@scnr.datetime": "2026-12-20T10:02:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Failure"}, "sourceIPAddress": "198.51.100.7"}
    expected_detection_result: true
  - name: Two failures are not enough
    now_timestamp: "2026-12-20T10:04:10Z"
    dataset_inline: |
      {"@scnr.datetime": "2026-12-20T10:00:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Failure"}, "sourceIPAddress": "198.51.100.7"}
      {"@scnr.datetime": "2026-12-20T10:01:00Z", "@scnr.source_type": "aws:cloudtrail", "eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Success"}, "sourceIPAddress": "198.51.100.7"}
    expected_detection_result: false
"""


def one(text, **options):
    result = convert_scanner_rules(text, **options)
    assert not result.refusals, result.refusals[0].reasons
    assert len(result.rules) == 1
    return result.rules[0]


def minimal(**keys):
    doc = {"name": "Example rule", "severity": "Low", "query_text": "eventName: DeleteTrail",
           "time_range_s": 300, "run_frequency_s": 60}
    doc.update(keys)
    return {key: value for key, value in doc.items() if value is not None}


def test_a_whole_rule_file():
    converted = one(RULE)
    rule = converted.rule
    assert rule["id"] == "imported.many-failed-console-logins-from-one-address"
    assert rule["name"] == "Many failed console logins from one address"
    assert rule["description"] == "An address failed to sign in to the console many times."
    assert rule["severity"] == "high"
    assert rule["status"] == "active"
    assert rule["query"] == (
        '_type=aws:cloudtrail eventName="ConsoleLogin" responseElements.ConsoleLogin="Failure"\n'
        "| stats count() by sourceIPAddress\n"
        "| where count >= 3\n")
    assert (rule["window"], rule["every"], rule["dedup"]) == ("15m", "5m", "1h")
    assert rule["group_by"] == ["sourceIPAddress"]
    assert rule["sinks"] == ["security_team"]
    assert rule["tags"] == ["attack.credential-access", "attack.t1110", "source.aws"]
    assert rule["origin"] == "scanner"
    assert rule["alert"] == {
        "fields": [
            {"label": "Address", "value": "{{ sourceIPAddress }}"},
            {"label": "Failures", "value": "{{ count }}"},
            {"label": "Severity", "value": "{{ rule.severity }}"},
            {"label": "Search", "value": "sourceIPAddress = {{ sourceIPAddress }}"}],
        "runbook": "https://example.com/runbooks/failed-logins"}


def test_inline_tests_are_carried_over_and_pass():
    converted = one(RULE)
    tests = converted.rule["tests"]
    assert [test["name"] for test in tests] == ["Three failures from one address",
                                              "Two failures are not enough"]
    # `now` is moved up to the next evaluation time of the rule.
    assert tests[0]["now"] == "2026-12-20T10:05:00Z"
    assert tests[0]["events"][0] == {
        "_time": "2026-12-20T10:00:00Z", "_type": "aws:cloudtrail",
        "eventName": "ConsoleLogin", "responseElements": {"ConsoleLogin": "Failure"},
        "sourceIPAddress": "198.51.100.7"}
    assert [test["expect"] for test in tests] == [{"alerts": 1}, {"alerts": 0}]
    assert converted.warnings == []


def test_the_converted_rule_passes_both_validators(tmp_path):
    converted = one(RULE)
    _rule, problems, _position = rule_problems(converted.rule)
    assert problems == []
    path = tmp_path / "converted.yml"
    path.write_text(converted.to_yaml(), encoding="utf-8")
    assert yaml.safe_load(path.read_text(encoding="utf-8")) == converted.rule
    assert [str(problem) for problem in check_rule(str(path))] == []


def test_rule_file_text_carries_the_notes():
    text = one(RULE).to_yaml()
    assert text.startswith("# Converted from a Scanner detection rule: Many failed console")
    assert "# Note: `alert_per_row` became `group_by: [sourceIPAddress]`" in text
    assert "# Note: The tag `tactics.ta0006.credential_access` became " \
           "`attack.credential-access`." in text


@pytest.mark.parametrize("enabled,status", [
    ("Active", "active"), ("Staging", "staging"), ("Paused", "paused"), (True, "active"),
    (False, "paused"), (None, "active"), ("Unknown", "staging"),
])
def test_enabled_becomes_status(enabled, status):
    assert one(minimal(enabled=enabled)).rule["status"] == status


def test_status_option_overrides_enabled():
    assert one(minimal(enabled="Active"), status="staging").rule["status"] == "staging"
    with pytest.raises(TranslateError):
        convert_scanner_rules(minimal(), status="live")


@pytest.mark.parametrize("severity,expected", [
    ("Informational", "info"), ("Low", "low"), ("Medium", "medium"), ("High", "high"),
    ("Critical", "critical"), ("Fatal", "critical"), ("Unknown", "medium"), (None, "medium"),
])
def test_severity(severity, expected):
    converted = one(minimal(severity=severity))
    assert converted.rule["severity"] == expected
    if severity in ("Unknown", None):
        assert any("has no equivalent; `medium` was used" in note for note in converted.notes)
    if severity == "Fatal":
        assert any("became `critical`" in note for note in converted.notes)


@pytest.mark.parametrize("seconds,text", [
    (30, "30s"), (60, "1m"), (90, "90s"), (900, "15m"), (3600, "1h"), (86400, "1d"),
    (7 * 86400, "7d"),
])
def test_seconds_become_durations(seconds, text):
    rule = one(minimal(time_range_s=seconds, run_frequency_s=30)).rule
    assert rule["window"] == text and rule["every"] == "30s"


def test_event_rule_with_one_alert_per_row_groups_on_the_event():
    converted = one(minimal(alert_per_row=True))
    assert converted.rule["group_by"] == ["_id"]


def test_alert_per_row_after_a_rename_needs_a_look():
    converted = one(minimal(
        query_text="eventName: DeleteTrail | count by userName | rename userName as who",
        alert_per_row=True))
    assert "group_by" not in converted.rule
    assert any("`alert_per_row` could not be mapped" in line for line in converted.warnings)


def test_the_count_stays_when_the_alert_template_reads_it():
    converted = one(minimal(
        query_text="eventName: DeleteTrail | stats max(bytes) as biggest by userName",
        alert_template={"info": [{"label": "Events", "value": "{{@q.count}}"}]}))
    assert "stats count(), max(bytes) as biggest by userName" in converted.rule["query"]
    assert converted.rule["alert"]["fields"] == [{"label": "Events", "value": "{{ count }}"}]


def test_unknown_alert_placeholders_are_reported():
    converted = one(minimal(description="What happened.", alert_template={"info": [
        {"label": "Link", "value": "{{@alert.link}}"},
        {"label": "About", "value": "{{@alert.description}}"},
        {"label": "Rule", "value": "{{@alert.name}}"},
        {"label": "When", "value": "{{@scnr.datetime}}"}]}))
    assert converted.rule["alert"]["fields"] == [
        {"label": "Link", "value": ""}, {"label": "About", "value": "What happened."},
        {"label": "Rule", "value": "{{ rule.name }}"}, {"label": "When", "value": "{{ _time }}"}]
    assert any("`@alert.link`, which has no equivalent" in line for line in converted.warnings)


def test_a_test_whose_outcome_changes_is_reported():
    # `message: "Denied"` asks for that spelling there. In a filter here the word matches
    # in any case, and the added `where` keeps the meaning, so this must still pass...
    passing = one(minimal(query_text='message: "Denied"', tests=[{
        "name": "lower case does not count", "now_timestamp": "2026-12-20T10:00:30Z",
        "dataset_inline": '{"@scnr.datetime": "2026-12-20T10:00:00Z", "message": "denied"}',
        "expected_detection_result": False}]))
    assert passing.warnings == []
    # ...while a test that cannot hold is kept and flagged for the reader.
    failing = one(minimal(query_text="message: denied", tests=[{
        "name": "wrong expectation", "now_timestamp": "2026-12-20T10:00:30Z",
        "dataset_inline": '{"@scnr.datetime": "2026-12-20T10:00:00Z", "message": "ok"}',
        "expected_detection_result": True}]))
    assert failing.rule["tests"][0]["expect"] == {"alerts": 1}
    assert any("The test `wrong expectation` expects a detection and the converted rule "
               "raises 0 alerts" in line for line in failing.warnings)


def test_a_test_that_cannot_be_read_is_reported():
    converted = one(minimal(tests=[{"name": "broken", "dataset_inline": "{not json",
                                    "expected_detection_result": True}]))
    assert "tests" not in converted.rule
    assert any("The test `broken` was not converted" in line for line in converted.warnings)


@pytest.mark.parametrize("keys,reason", [
    ({"query_text": "eventName: DeleteTrail | sort -x"}, "the stage `sort`"),
    ({"query_text": "*name = jackson"}, "the field wildcard `*name`"),
    ({"time_range_s": 40 * 86400}, "a time range of 40d"),
    ({"time_range_s": 60, "run_frequency_s": 300},
     "`run_frequency_s` longer than `time_range_s`"),
    ({"time_range_s": "soon"}, "`time_range_s: 'soon'`"),
    ({"query_text": None}, "`name` and `query_text` are required"),
    ({"name": None}, "`name` and `query_text` are required"),
])
def test_rules_that_cannot_be_converted_are_refused(keys, reason):
    result = convert_scanner_rules(minimal(**keys))
    assert result.rules == []
    assert reason in result.refusals[0].reasons[0]


def test_several_rules_in_one_text_get_their_own_ids():
    text = "---\n".join(yaml.safe_dump(doc) for doc in (
        minimal(), minimal(), minimal(name="Other rule", query_text="* | sort -x")))
    result = convert_scanner_rules(text)
    assert [item.rule["id"] for item in result.rules] == ["imported.example-rule",
                                                          "imported.example-rule-2"]
    assert [item.title for item in result.refusals] == ["Other rule"]
    assert sorted(result.to_dict()) == ["refused", "rules"]


def test_case_sensitive_option_reaches_the_query():
    faithful = one(minimal(query_text="eventName = deletetrail")).rule["query"]
    assert "lower(eventName)" in faithful
    plain = one(minimal(query_text="eventName = deletetrail"), case_sensitive=True)
    assert plain.rule["query"] == 'eventName="deletetrail"\n'


def test_no_rule_of_the_other_product_is_shipped():
    """Bringing rules along is the user's job; the package holds only the converter."""
    import trailgrep.translate as package
    folder = os.path.dirname(package.__file__)
    assert sorted(name for name in os.listdir(folder)
                  if not name.endswith(".py") and name != "__pycache__") == []
