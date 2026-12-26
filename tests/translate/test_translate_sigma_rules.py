"""Sigma rules converted to rule files: metadata, log sources, refusals, correlations.

The meaning of `detection` sections is covered by `test_translate_sigma_semantics.py`.
Here the whole rule is looked at: the keys of the written rule, the pipeline table, what
is refused and why, and that the result is accepted by the rule validators.
"""

import io
import zipfile

import pytest
import yaml

from trailgrep.detect.rules import rule_problems
from trailgrep.query import compile_predicate, format_query, parse, run_stages
from trailgrep.rulepacks.check import ATTACK_TAG, RULE_ID, check_rule
from trailgrep.sources import get_source
from trailgrep.translate import pipelines
from trailgrep.translate.result import TranslateError
from trailgrep.translate.sigma import (
    DEFAULT_LICENSE,
    convert_sigma,
    convert_sigma_archive,
    convert_sigma_files,
)

CLOUDTRAIL = {"product": "aws", "service": "cloudtrail"}


def sigma_text(detection, logsource=None, **extra):
    doc = {"title": extra.pop("title", "Example rule"),
           "logsource": CLOUDTRAIL if logsource is None else logsource,
           "detection": detection}
    doc.setdefault("level", "low")
    doc.update(extra)
    return yaml.safe_dump(doc, sort_keys=False)


def one_rule(text, **options):
    result = convert_sigma(text, **options)
    assert not result.refusals, result.refusals[0].reasons
    assert len(result.rules) == 1
    return result.rules[0]


def refusal(text, **options):
    result = convert_sigma(text, **options)
    assert not result.rules, [rule.rule["id"] for rule in result.rules]
    assert len(result.refusals) == 1
    return " ".join(result.refusals[0].reasons)


def rows(query_text, events):
    """Run a converted query over events the way a rule evaluation does."""
    query = parse(query_text)
    assert parse(format_query(query)) == query
    predicate = compile_predicate(query.filter)
    stamped = []
    for number, event in enumerate(events):
        event = dict(event)
        event.setdefault("_time", "2026-12-20T10:00:%02d.000Z" % (number % 60))
        event.setdefault("_id", "e%d" % number)
        stamped.append(event)
    return run_stages([e for e in stamped if predicate(e)], query.stages).records()


SELECTION = {"sel": {"eventName": "ConsoleLogin"}, "condition": "sel"}


# ---------------------------------------------------------------------------- metadata


@pytest.mark.parametrize("level,severity", [
    ("informational", "info"), ("low", "low"), ("medium", "medium"), ("high", "high"),
    ("critical", "critical"), ("HIGH", "high"),
])
def test_level_becomes_severity(level, severity):
    rule = one_rule(sigma_text(SELECTION, level=level))
    assert rule.rule["severity"] == severity


@pytest.mark.parametrize("level", [None, "urgent"])
def test_missing_or_unknown_level_is_medium_with_a_note(level):
    rule = one_rule(sigma_text(SELECTION, level=level))
    assert rule.rule["severity"] == "medium"
    assert any("severity is set to medium" in note for note in rule.notes)


@pytest.mark.parametrize("status,expected", [
    ("stable", "staging"), ("test", "staging"), ("experimental", "staging"),
    (None, "staging"), ("deprecated", "paused"), ("unsupported", "paused"),
])
def test_status_is_staging_unless_the_rule_is_retired(status, expected):
    rule = one_rule(sigma_text(SELECTION, status=status))
    assert rule.rule["status"] == expected
    assert any("imported paused" in note for note in rule.notes) == (expected == "paused")


def test_tags_are_kept_and_attack_tags_are_valid():
    rule = one_rule(sigma_text(SELECTION, tags=[
        "attack.initial_access", "attack.t1078.004", "attack.T1110", "attack.g0016",
        "attack.s0002", "cve.2024.0001", "detection.threat_hunting", "attack.initial_access"]))
    assert rule.rule["tags"] == [
        "attack.initial-access", "attack.t1078.004", "attack.t1110", "mitre.g0016",
        "mitre.s0002", "cve.2024.0001", "detection.threat_hunting"]
    for tag in rule.rule["tags"]:
        if tag.startswith("attack."):
            assert ATTACK_TAG.match(tag), tag
    assert any("mitre." in note for note in rule.notes)


def test_false_positives_references_and_author_are_kept():
    rule = one_rule(sigma_text(
        SELECTION, falsepositives=["Break-glass accounts", "Load tests"],
        references=["https://example.com/a", "https://example.com/b"],
        author="Example Author, Second Author"))
    assert rule.rule["false_positives"] == ["Break-glass accounts", "Load tests"]
    assert rule.rule["references"] == ["https://example.com/a", "https://example.com/b"]
    assert rule.rule["author"] == "Example Author, Second Author"


def test_author_list_is_joined_and_single_values_become_lists():
    rule = one_rule(sigma_text(SELECTION, author=["One", "Two"], falsepositives="Unknown",
                               references="https://example.com/only"))
    assert rule.rule["author"] == "One, Two"
    assert rule.rule["false_positives"] == ["Unknown"]
    assert rule.rule["references"] == ["https://example.com/only"]


def test_origin_and_default_license():
    rule = one_rule(sigma_text(SELECTION))
    assert rule.rule["origin"] == "sigma"
    assert rule.rule["license"] == DEFAULT_LICENSE == "DRL-1.1"


def test_license_is_copied_from_the_rule():
    assert one_rule(sigma_text(SELECTION, license="MIT")).rule["license"] == "MIT"


def test_id_is_a_slug_of_the_title_and_the_sigma_id():
    rule = one_rule(sigma_text(SELECTION, title="Console Login: no MFA (root)!",
                               id="5a3e1f7c-1111-4222-8333-444455556666"))
    assert rule.rule["id"] == "sigma.console-login-no-mfa-root-5a3e1f7c"
    assert RULE_ID.match(rule.rule["id"])
    assert rule.sigma_id == "5a3e1f7c-1111-4222-8333-444455556666"
    assert "5a3e1f7c-1111-4222-8333-444455556666" in rule.rule["description"]


def test_two_rules_with_one_title_get_different_ids():
    text = sigma_text(SELECTION) + "---\n" + sigma_text(
        {"sel": {"eventName": "CreateUser"}, "condition": "sel"})
    result = convert_sigma(text)
    assert [rule.rule["id"] for rule in result.rules] == ["sigma.example-rule",
                                                          "sigma.example-rule-2"]


def test_a_long_or_multi_line_title_becomes_a_valid_name():
    rule = one_rule(sigma_text(SELECTION, title="Long title, " * 20 + "\nsecond line"))
    name = rule.rule["name"]
    assert len(name) <= 128 and "\n" not in name and name == name.strip()
    assert RULE_ID.match(rule.rule["id"])
    assert rule_problems(rule.rule)[1] == []


def test_description_is_kept():
    rule = one_rule(sigma_text(SELECTION, description="Somebody signed in to the console."))
    assert rule.rule["description"] == "Somebody signed in to the console."


def test_fields_become_alert_fields_with_mapped_names():
    rule = one_rule(sigma_text(SELECTION, fields=["useridentity.arn", "sourceipaddress"]))
    assert rule.rule["alert"] == {"fields": [
        {"label": "useridentity.arn", "value": "{{ userIdentity.arn }}"},
        {"label": "sourceipaddress", "value": "{{ sourceIPAddress }}"}]}


def test_default_window_and_schedule():
    rule = one_rule(sigma_text(SELECTION))
    assert (rule.rule["window"], rule.rule["every"]) == ("5m", "1m")
    assert "group_by" not in rule.rule


@pytest.mark.parametrize("timeframe,window,every", [
    ("30s", "30s", "30s"), ("10m", "10m", "1m"), ("1h", "1h", "5m"), ("6h", "6h", "15m"),
    ("1d", "1d", "1h"), ("2w", "14d", "1h"), ("1M", "30d", "1h"),
])
def test_timeframe_becomes_the_window(timeframe, window, every):
    detection = {"sel": {"eventName": "ConsoleLogin"}, "timeframe": timeframe,
                 "condition": "sel | count() by sourceIPAddress > 5"}
    rule = one_rule(sigma_text(detection))
    assert (rule.rule["window"], rule.rule["every"]) == (window, every)
    assert rule.rule["group_by"] == ["sourceIPAddress"]
    assert any("30 days" in note for note in rule.notes) == (timeframe == "1M")


def test_the_written_rule_passes_both_validators(tmp_path):
    rule = one_rule(sigma_text(
        {"sel": {"eventName": "ConsoleLogin", "additionalEventData.MFAUsed": "No"},
         "condition": "sel"},
        tags=["attack.initial_access", "attack.t1078"], level="high",
        id="5a3e1f7c-1111-4222-8333-444455556666", fields=["sourceIPAddress"]))
    _parsed, problems, _position = rule_problems(rule.rule)
    assert problems == []
    path = tmp_path / "converted.yml"
    path.write_text(rule.to_yaml(), encoding="utf-8")
    assert yaml.safe_load(path.read_text(encoding="utf-8")) == rule.rule
    # The only thing the pack checker misses is inline tests, which Sigma rules do not have.
    assert sorted(problem.message for problem in check_rule(str(path))) == [
        "needs at least one test that expects an alert",
        "needs at least one test that expects no alert"]


def test_with_inline_tests_added_the_pack_checker_has_nothing_to_report(tmp_path):
    rule = one_rule(sigma_text(
        {"sel": {"eventName": "ConsoleLogin", "additionalEventData.MFAUsed": "No"},
         "condition": "sel"}))
    doc = dict(rule.rule)

    def event(mfa):
        return {"_time": "2026-12-20T10:00:00Z", "_type": "aws:cloudtrail",
                "eventName": "consolelogin", "additionalEventData": {"MFAUsed": mfa}}
    doc["tests"] = [
        {"name": "fires", "now": "2026-12-20T10:01:00Z", "events": [event("No")],
         "expect": {"alerts": 1}},
        {"name": "quiet", "now": "2026-12-20T10:01:00Z", "events": [event("Yes")],
         "expect": {"alerts": 0}}]
    path = tmp_path / "with-tests.yml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    assert [str(problem) for problem in check_rule(str(path))] == []


def test_rule_file_text_starts_with_the_notes():
    rule = one_rule(sigma_text(SELECTION, id="5a3e1f7c-1111-4222-8333-444455556666"))
    text = rule.to_yaml()
    assert text.startswith("# Converted from a Sigma rule by Trailgrep.")
    assert "# Sigma id: 5a3e1f7c-1111-4222-8333-444455556666" in text
    assert "# Notes:" in text
    assert yaml.safe_load(text)["query"] == rule.rule["query"]


def test_to_dict_has_the_rule_and_its_notes():
    data = one_rule(sigma_text(SELECTION)).to_dict()
    assert sorted(data) == ["file", "notes", "rule", "sigma_id", "title"]
    assert data["title"] == "Example rule"


# ---------------------------------------------------------------------------- case option


def test_default_keeps_sigma_case_insensitive_matching():
    rule = one_rule(sigma_text(SELECTION))
    query = rule.rule["query"]
    assert 'lower(eventName) == "consolelogin"' in query
    events = [{"_type": "aws:cloudtrail", "eventName": name}
              for name in ("ConsoleLogin", "CONSOLELOGIN", "ConsoleLogins")]
    assert [row["eventName"] for row in rows(query, events)] == ["ConsoleLogin", "CONSOLELOGIN"]


def test_case_sensitive_option_writes_a_plain_filter():
    rule = one_rule(sigma_text(SELECTION), case_sensitive=True)
    assert rule.rule["query"] == '_type=aws:cloudtrail eventName="ConsoleLogin"'
    assert any("case-sensitive" in note for note in rule.notes)
    events = [{"_type": "aws:cloudtrail", "eventName": name}
              for name in ("ConsoleLogin", "CONSOLELOGIN")]
    assert [row["eventName"] for row in rows(rule.rule["query"], events)] == ["ConsoleLogin"]


def test_a_number_needs_no_where_stage():
    rule = one_rule(sigma_text({"sel": {"responseElements.code": 403}, "condition": "sel"}))
    assert rule.rule["query"] == "_type=aws:cloudtrail responseElements.code=403"
    assert rule.notes == []


# ---------------------------------------------------------------------------- pipelines


PIPELINE_CASES = [
    # (name, logsource, selection, expected `_type` text, event that matches, event that
    #  does not)
    ("cloudtrail", {"product": "aws", "service": "cloudtrail"},
     {"eventsource": "iam.amazonaws.com", "eventname": "CreateAccessKey",
      "useridentity.type": "Root"},
     "_type=aws:cloudtrail",
     {"_type": "aws:cloudtrail", "eventSource": "iam.amazonaws.com",
      "eventName": "CreateAccessKey", "userIdentity": {"type": "Root"}},
     {"_type": "aws:cloudtrail", "eventSource": "iam.amazonaws.com",
      "eventName": "CreateAccessKey", "userIdentity": {"type": "IAMUser"}}),
    ("okta", {"product": "okta", "service": "okta"},
     {"eventtype": "user.account.privilege.grant", "outcome.result": "SUCCESS"},
     "_type=okta:system",
     {"_type": "okta:system", "eventType": "user.account.privilege.grant",
      "outcome": {"result": "SUCCESS"}},
     {"_type": "okta:system", "eventType": "user.session.start",
      "outcome": {"result": "SUCCESS"}}),
    ("github", {"product": "github", "service": "audit"},
     {"action": "repo.access", "visibility": "public"},
     "_type=github:audit",
     {"_type": "github:audit", "action": "repo.access", "visibility": "public"},
     {"_type": "github:audit", "action": "repo.access", "visibility": "private"}),
    ("google workspace", {"product": "gcp", "service": "google_workspace.admin"},
     {"eventService": "admin.googleapis.com", "eventName": "ASSIGN_ROLE"},
     "_type=google:workspace",
     {"_type": "google:workspace", "id": {"applicationName": "admin"},
      "events": [{"name": "ASSIGN_ROLE", "type": "DELEGATED_ADMIN_SETTINGS"}]},
     {"_type": "google:workspace", "id": {"applicationName": "login"},
      "events": [{"name": "ASSIGN_ROLE"}]}),
    ("azure activity", {"product": "azure", "service": "activitylogs"},
     {"operationName": "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/DELETE"},
     "_type=azure:activity",
     {"_type": "azure:activity",
      "operationName": "Microsoft.Network/networkSecurityGroups/delete"},
     {"_type": "azure:activity",
      "operationName": "Microsoft.Network/networkSecurityGroups/write"}),
    ("azure sign-in", {"product": "azure", "service": "signinlogs"},
     {"ResultType": 50126, "Location": "ZZ"},
     "_type=entra:signin",
     {"_type": "entra:signin", "status": {"errorCode": 50126},
      "location": {"countryOrRegion": "ZZ"}},
     {"_type": "entra:signin", "status": {"errorCode": 0},
      "location": {"countryOrRegion": "ZZ"}}),
    ("m365", {"product": "m365", "service": "threat_management"},
     {"eventSource": "SecurityComplianceCenter", "eventName": "New-InboxRule",
      "status": "success"},
     "_type=m365:audit",
     {"_type": "m365:audit", "Workload": "SecurityComplianceCenter",
      "Operation": "New-InboxRule", "ResultStatus": "Success"},
     {"_type": "m365:audit", "Workload": "Exchange", "Operation": "New-InboxRule",
      "ResultStatus": "Success"}),
    ("kubernetes", {"product": "kubernetes", "service": "audit"},
     {"verb": "list", "objectref.resource": "secrets"},
     "_type=(k8s:audit aws:eksaudit)",
     {"_type": "aws:eksaudit", "verb": "list", "objectRef": {"resource": "secrets"}},
     {"_type": "k8s:audit", "verb": "get", "objectRef": {"resource": "secrets"}}),
    ("kubernetes application", {"product": "kubernetes", "category": "application"},
     {"verb": "create", "objectRef.subresource": "exec"},
     "_type=(k8s:audit aws:eksaudit)",
     {"_type": "k8s:audit", "verb": "create", "objectRef": {"subresource": "exec"}},
     {"_type": "k8s:audit", "verb": "create", "objectRef": {"subresource": "log"}}),
    ("zeek dns", {"product": "zeek", "service": "dns"},
     {"qtype_name": "TXT", "query|endswith": ".example.com"},
     "_type=zeek:dns",
     {"_type": "zeek:dns", "qtype_name": "TXT", "query": "a.b.example.com"},
     {"_type": "zeek:dns", "qtype_name": "TXT", "query": "example.com.invalid"}),
    ("zeek conn", {"product": "zeek", "service": "conn"},
     {"id.resp_p": 4444, "id.resp_h|cidr": "203.0.113.0/24"},
     "_type=zeek:conn",
     {"_type": "zeek:conn", "id": {"resp_p": 4444, "resp_h": "203.0.113.9"}},
     {"_type": "zeek:conn", "id": {"resp_p": 4444, "resp_h": "198.51.100.9"}}),
    ("zeek http", {"product": "zeek", "service": "http"},
     {"method": "POST", "uri|contains": "/upload"},
     "_type=zeek:http",
     {"_type": "zeek:http", "method": "POST", "uri": "/api/upload/file"},
     {"_type": "zeek:http", "method": "GET", "uri": "/api/upload/file"}),
    ("zeek ssl", {"product": "zeek", "service": "ssl"},
     {"validation_status|startswith": "self signed"},
     "_type=zeek:ssl",
     {"_type": "zeek:ssl", "validation_status": "self signed certificate"},
     {"_type": "zeek:ssl", "validation_status": "ok"}),
    ("zeek notice", {"product": "zeek", "service": "notice"},
     {"note": "Scan::Port_Scan"},
     "_type=zeek:notice",
     {"_type": "zeek:notice", "note": "Scan::Port_Scan"},
     {"_type": "zeek:notice", "note": "Scan::Address_Scan"}),
]


@pytest.mark.parametrize("case", PIPELINE_CASES, ids=lambda case: case[0])
def test_log_source_becomes_type_and_field_names(case):
    _name, logsource, selection, type_text, hit, miss = case
    rule = one_rule(sigma_text({"sel": selection, "condition": "sel"}, logsource=logsource))
    query = rule.rule["query"]
    assert query.startswith(type_text + " "), query
    assert len(rows(query, [hit])) == 1, query
    assert rows(query, [miss]) == [], query
    assert rows(query, [dict(hit, _type="other:type")]) == [], query
    assert rule_problems(rule.rule)[1] == []


def test_every_pipeline_source_type_is_a_registered_source():
    for pipeline in pipelines.PIPELINES:
        for name in pipeline.source_types:
            assert get_source(name) is not None, name


def test_the_table_is_available_as_plain_data():
    table = pipelines.describe()
    assert len(table) == len(pipelines.PIPELINES)
    ids = [row["id"] for row in table]
    for wanted in ("aws-cloudtrail", "okta", "github-audit", "google-workspace",
                   "azure-activity", "azure-signin", "m365", "kubernetes-audit", "zeek-conn",
                   "windows-process-creation"):
        assert wanted in ids
    assert all(sorted(row) == ["category", "fields", "id", "open", "product", "service",
                               "source_types", "title"] for row in table)


def test_google_workspace_application_name_loses_its_suffix():
    rule = one_rule(sigma_text(
        {"sel": {"eventService": "login.googleapis.com"}, "condition": "sel"},
        logsource={"product": "gcp", "service": "google_workspace.login"}),
        case_sensitive=True)
    assert rule.rule["query"] == '_type=google:workspace id.applicationName="login"'


@pytest.mark.parametrize("logsource,field,title", [
    ({"product": "gcp", "service": "google_workspace.admin"}, "new_value",
     "Google Workspace activity"),
    ({"product": "azure", "service": "activitylogs"}, "madeUpColumn", "Azure Activity Log"),
    ({"product": "azure", "service": "signinlogs"}, "madeUpColumn", "Microsoft Entra sign-in"),
])
def test_a_field_with_no_equivalent_is_refused(logsource, field, title):
    reason = refusal(sigma_text({"sel": {field: "x"}, "condition": "sel"},
                                logsource=logsource))
    assert "the field `%s` has no equivalent in %s events" % (field, title) in reason
    assert "Fields that can be used" in reason


def test_m365_records_how_fields_were_read():
    rule = one_rule(sigma_text({"sel": {"eventName": "New-InboxRule"}, "condition": "sel"},
                               logsource={"product": "m365", "service": "exchange"}))
    assert "Operation" in rule.rule["query"]
    assert any("Office 365 Management Activity API" in note for note in rule.notes)


WINDOWS = {"product": "windows", "category": "process_creation"}
WHOAMI = {"sel": {"Image|endswith": "\\whoami.exe", "CommandLine|contains": "/priv"},
          "condition": "sel"}


def test_windows_process_creation_uses_generic_fields_and_says_so():
    rule = one_rule(sigma_text(WHOAMI, logsource=WINDOWS))
    query = rule.rule["query"]
    assert "_type" not in query
    assert "Image" in query and "CommandLine" in query
    assert any("no built-in source type for Windows process creation" in note
               for note in rule.notes)
    events = [{"_type": "any:edr", "Image": "C:\\Windows\\System32\\WHOAMI.exe",
               "CommandLine": "whoami /PRIV"},
              {"_type": "any:edr", "Image": "C:\\Windows\\System32\\whoami.exe",
               "CommandLine": "whoami /all"},
              {"_type": "any:edr", "Image": "C:\\tools\\notwhoami.exe",
               "CommandLine": "x /priv"}]
    assert [row["_id"] for row in rows(query, events)] == ["e0"]


def test_windows_process_creation_with_a_source_type_and_index():
    rule = one_rule(sigma_text(WHOAMI, logsource=WINDOWS), source_type="windows:sysmon",
                    index="endpoint")
    assert rule.rule["query"].startswith("_index=endpoint _type=windows:sysmon ")
    assert not any("no built-in source type" in note for note in rule.notes)


def test_unknown_log_source_is_refused_with_the_way_out():
    reason = refusal(sigma_text(SELECTION, logsource={"product": "acme", "service": "widgets"}))
    assert "no pipeline for the log source (product: acme, service: widgets)" in reason
    assert "source_type" in reason


def test_unknown_log_source_converts_when_the_caller_names_a_source_type():
    rule = one_rule(sigma_text({"sel": {"action": "delete"}, "condition": "sel"},
                               logsource={"product": "acme", "service": "widgets"}),
                    source_type="acme:widgets", case_sensitive=True)
    assert rule.rule["query"] == '_type=acme:widgets action="delete"'


def test_source_type_overrides_the_pipeline_but_keeps_its_field_names():
    rule = one_rule(sigma_text({"sel": {"eventname": "ConsoleLogin"}, "condition": "sel"}),
                    source_type="aws:cloudtrail:lake", case_sensitive=True)
    assert rule.rule["query"] == '_type=aws:cloudtrail:lake eventName="ConsoleLogin"'


def test_index_option_limits_the_query():
    rule = one_rule(sigma_text(SELECTION), index="aws-prod", case_sensitive=True)
    assert rule.rule["query"] == '_index=aws-prod _type=aws:cloudtrail eventName="ConsoleLogin"'
    assert rule_problems(rule.rule)[1] == []


# ---------------------------------------------------------------------------- refusals


REFUSALS = [
    ("expand", {"sel": {"userName|expand": "%admins%"}, "condition": "sel"},
     "the `expand` modifier on `userName` needs placeholder values"),
    ("unknown modifier", {"sel": {"userName|fuzzy": "x"}, "condition": "sel"},
     "the modifier `fuzzy` on `userName` is not known"),
    ("a count of selections", {"a": {"x": 1}, "b": {"y": 2}, "c": {"z": 3},
                               "condition": "2 of them"},
     "only `1 of` and `all of` are in the Sigma specification"),
    ("near", {"a": {"x": 1}, "b": {"y": 2}, "condition": "a | near b"},
     "the `near` aggregation is not supported"),
    ("time modifier", {"sel": {"eventTime|minute": 30}, "condition": "sel"},
     "the time modifier `minute` on `eventTime` is not supported"),
    ("missing identifier", {"sel": {"x": 1}, "condition": "sel and other"},
     "the condition refers to `other`, which is not a search identifier"),
    ("utf16 without base64", {"sel": {"cmd|utf16le": "abc"}, "condition": "sel"},
     "a UTF-16 modifier must be followed by `base64` or `base64offset`"),
    ("regular expression that does not compile", {"sel": {"cmd|re": "(unclosed"},
                                                  "condition": "sel"},
     "the regular expression '(unclosed' does not compile here"),
    ("no condition", {"sel": {"x": 1}}, "the rule has no `condition`"),
    ("timeframe longer than a rule window",
     {"sel": {"x": 1}, "timeframe": "45d", "condition": "sel | count() > 5"},
     "the timeframe `45d` is longer than 30 days"),
    ("timeframe that is not a span",
     {"sel": {"x": 1}, "timeframe": "soon", "condition": "sel | count() > 5"},
     "the timeframe `soon` is not a time span"),
]


@pytest.mark.parametrize("case", REFUSALS, ids=lambda case: case[0])
def test_a_rule_that_cannot_be_converted_faithfully_is_refused(case):
    _name, detection, reason = case
    assert reason in refusal(sigma_text(detection))


def test_refusals_carry_title_id_and_file():
    result = convert_sigma_files([("rules/bad.yml", sigma_text(
        {"sel": {"userName|expand": "%admins%"}, "condition": "sel"}, title="Needs a list",
        id="99999999-1111-4222-8333-444455556666"))])
    assert result.rules == []
    data = result.refusals[0].to_dict()
    assert data["title"] == "Needs a list"
    assert data["id"] == "99999999-1111-4222-8333-444455556666"
    assert data["file"] == "rules/bad.yml"
    assert len(data["reasons"]) == 1


@pytest.mark.parametrize("text,reason", [
    ("action: global\ntitle: Shared part\nlogsource: {product: aws}\n",
     "rule collections (`action: global`) are not supported"),
    ("- a\n- b\n", "the document is not a YAML mapping"),
    ("title: Only a title\nlevel: low\n",
     "the document has neither a `detection` nor a `correlation` section"),
    ("logsource: {product: aws, service: cloudtrail}\n"
     "detection:\n  sel: {a: 1}\n  condition: sel\n", "the rule has no `title`"),
    ("title: A filter\nlogsource: {product: aws}\n"
     "filter:\n  rules: [x]\n  selection: {a: 1}\n  condition: not selection\n",
     "Sigma filters are not supported"),
])
def test_documents_that_are_not_rules_are_refused(text, reason):
    assert reason in refusal(text)


def test_one_refusal_does_not_stop_the_other_rules():
    text = "---\n".join([
        sigma_text(SELECTION, title="Good one"),
        sigma_text({"sel": {"a|expand": "%x%"}, "condition": "sel"}, title="Bad one"),
        sigma_text({"sel": {"eventName": "CreateUser"}, "condition": "sel"},
                   title="Good two")])
    result = convert_sigma(text)
    assert [rule.title for rule in result.rules] == ["Good one", "Good two"]
    assert [item.title for item in result.refusals] == ["Bad one"]
    assert sorted(result.to_dict()) == ["refused", "rules"]


@pytest.mark.parametrize("text", ["", "   \n", "# only a comment\n"])
def test_text_without_a_rule_is_an_error(text):
    with pytest.raises(TranslateError):
        convert_sigma(text)


def test_text_that_is_not_yaml_is_an_error():
    with pytest.raises(TranslateError) as caught:
        convert_sigma("title: [unclosed")
    assert "not valid YAML" in str(caught.value)


# ---------------------------------------------------------------------------- aggregation


def test_old_style_count_in_the_condition():
    rule = one_rule(sigma_text({"sel": {"eventName": "ConsoleLogin"}, "timeframe": "10m",
                                "condition": "sel | count() by sourceIPAddress > 2"}))
    query = rule.rule["query"]
    assert "| stats count() by sourceIPAddress" in query and "| where count > 2" in query
    assert any("deprecated Sigma 1 form" in note for note in rule.notes)
    events = [{"_type": "aws:cloudtrail", "eventName": "ConsoleLogin",
               "sourceIPAddress": address}
              for address in ["198.51.100.7"] * 3 + ["198.51.100.8"] * 2]
    assert rows(query, events) == [{"sourceIPAddress": "198.51.100.7", "count": 3}]


def test_old_style_count_of_a_field_counts_distinct_values():
    rule = one_rule(sigma_text({
        "sel": {"eventName": "ConsoleLogin"}, "timeframe": "1h",
        "condition": "sel | count(userIdentity.userName) by sourceIPAddress >= 2"}))
    query = rule.rule["query"]
    assert "dc(userIdentity.userName)" in query
    events = [{"_type": "aws:cloudtrail", "eventName": "ConsoleLogin",
               "sourceIPAddress": address, "userIdentity": {"userName": user}}
              for address, user in [("198.51.100.7", "ana"), ("198.51.100.7", "ben"),
                                    ("198.51.100.8", "ana"), ("198.51.100.8", "ana")]]
    assert [row["sourceIPAddress"] for row in rows(query, events)] == ["198.51.100.7"]


BASE_RULE = {
    "title": "Failed console login", "id": "11111111-aaaa-4bbb-8ccc-000000000001",
    "name": "failed_login", "logsource": CLOUDTRAIL, "level": "low",
    "detection": {"sel": {"eventName": "ConsoleLogin",
                          "errorMessage": "Failed authentication"}, "condition": "sel"},
}
GOOD_RULE = {
    "title": "Successful console login", "id": "11111111-aaaa-4bbb-8ccc-000000000002",
    "name": "good_login", "logsource": CLOUDTRAIL, "level": "low",
    "detection": {"sel": {"eventName": "ConsoleLogin",
                          "responseElements.ConsoleLogin": "Success"}, "condition": "sel"},
}


def correlation(kind, rules, title="Correlated", **keys):
    body = {"type": kind, "rules": rules}
    body.update(keys)
    return {"title": title, "level": "high", "correlation": body}


def failed_login(address, user="ana"):
    return {"_type": "aws:cloudtrail", "eventName": "ConsoleLogin",
            "errorMessage": "Failed authentication", "sourceIPAddress": address,
            "userIdentity": {"userName": user}, "bytes": 400}


def test_event_count_correlation_becomes_one_aggregating_rule():
    result = convert_sigma([BASE_RULE, correlation(
        "event_count", ["failed_login"], title="Many failed logins",
        **{"group-by": ["sourceIPAddress"], "timespan": "10m", "condition": {"gte": 3}})])
    assert not result.refusals
    # The counted rule is not imported on its own: in Sigma it raises no alert by itself.
    assert [rule.rule["id"] for rule in result.rules] == ["sigma.many-failed-logins"]
    rule = result.rules[0].rule
    assert (rule["window"], rule["every"], rule["group_by"]) == ("10m", "1m",
                                                                 ["sourceIPAddress"])
    assert rule["severity"] == "high" and rule["origin"] == "sigma"
    assert rule_problems(rule)[1] == []
    events = [failed_login("198.51.100.7")] * 3 + [failed_login("198.51.100.8")] * 2
    assert rows(rule["query"], events) == [
        {"sourceIPAddress": "198.51.100.7", "event_count": 3}]


def test_generate_keeps_the_counted_rule_too():
    result = convert_sigma([BASE_RULE, correlation(
        "event_count", ["failed_login"], title="Many failed logins",
        **{"group-by": ["sourceIPAddress"], "timespan": "10m",
           "condition": {"gte": 3, "lt": 100}, "generate": True})])
    assert [rule.rule["id"] for rule in result.rules] == [
        "sigma.failed-console-login-11111111", "sigma.many-failed-logins"]
    assert "event_count >= 3 and event_count < 100" in result.rules[1].rule["query"]


def test_a_rule_can_be_referred_to_by_its_id():
    result = convert_sigma([BASE_RULE, correlation(
        "value_count", ["11111111-aaaa-4bbb-8ccc-000000000001"], title="Many users",
        **{"group-by": ["sourceIPAddress"], "timespan": "1h",
           "condition": {"gt": 1, "field": "userIdentity.userName"}})])
    assert not result.refusals
    rule = result.rules[0].rule
    assert "stats dc(userIdentity.userName) as value_count by sourceIPAddress" in rule["query"]
    assert (rule["window"], rule["every"]) == ("1h", "5m")
    events = [failed_login("198.51.100.7", "ana"), failed_login("198.51.100.7", "ben"),
              failed_login("198.51.100.8", "ana"), failed_login("198.51.100.8", "ana")]
    assert rows(rule["query"], events) == [
        {"sourceIPAddress": "198.51.100.7", "value_count": 2}]


@pytest.mark.parametrize("kind,function,expected", [
    ("value_sum", "sum", 1200), ("value_avg", "avg", 400),
])
def test_sum_and_average_correlations(kind, function, expected):
    result = convert_sigma([BASE_RULE, correlation(
        kind, ["failed_login"], **{"group-by": ["sourceIPAddress"], "timespan": "1h",
                                   "condition": {"gte": 400, "field": "bytes"}})])
    assert not result.refusals
    query = result.rules[0].rule["query"]
    assert "stats %s(bytes) as %s by sourceIPAddress" % (function, kind) in query
    found = rows(query, [failed_login("198.51.100.7")] * 3)
    assert found == [{"sourceIPAddress": "198.51.100.7", kind: expected}]


def test_a_count_over_rules_from_two_sources_keeps_each_type_with_its_terms():
    okta = {"title": "Okta sign-in failure", "name": "okta_fail", "level": "low",
            "logsource": {"product": "okta", "service": "okta"},
            "detection": {"sel": {"eventType": "user.session.start",
                                  "outcome.result": "FAILURE"}, "condition": "sel"}}
    result = convert_sigma([BASE_RULE, okta, correlation(
        "event_count", ["failed_login", "okta_fail"],
        **{"timespan": "1h", "condition": {"gte": 2}})])
    assert not result.refusals
    query = result.rules[0].rule["query"]
    events = [failed_login("198.51.100.7"),
              {"_type": "okta:system", "eventType": "user.session.start",
               "outcome": {"result": "FAILURE"}},
              # CloudTrail terms on an Okta event must not count.
              {"_type": "okta:system", "eventName": "ConsoleLogin",
               "errorMessage": "Failed authentication"}]
    assert rows(query, events) == [{"event_count": 2}]


def test_ordered_temporal_correlation_becomes_a_sequence():
    result = convert_sigma([BASE_RULE, GOOD_RULE, correlation(
        "temporal_ordered", ["failed_login", "good_login"], title="Failure then success",
        **{"group-by": ["sourceIPAddress"], "timespan": "15m"})])
    assert not result.refusals
    members, rule = result.rules[:2], result.rules[2].rule
    assert [member.rule["group_by"] for member in members] == [["sourceIPAddress"]] * 2
    assert rule == {
        "id": "sigma.failure-then-success", "type": "correlation",
        "name": "Failure then success", "severity": "high", "status": "staging",
        "entity": "sourceIPAddress", "within": "15m",
        "sequence": ["sigma.failed-console-login-11111111",
                     "sigma.successful-console-login-11111111"],
        "license": "DRL-1.1", "origin": "sigma"}
    assert rule_problems(rule)[1] == []
    assert any("member rules were imported too" in note for note in result.rules[2].notes)


def test_unordered_temporal_correlation_needs_every_member():
    result = convert_sigma([BASE_RULE, GOOD_RULE, correlation(
        "temporal", ["failed_login", "good_login"],
        **{"group-by": ["sourceIPAddress"], "timespan": "15m"})])
    rule = result.rules[2].rule
    assert rule["all_of"] == ["sigma.failed-console-login-11111111",
                              "sigma.successful-console-login-11111111"]
    assert "sequence" not in rule and "any_of" not in rule
    assert rule_problems(rule)[1] == []


def test_temporal_correlation_over_a_part_of_its_rules():
    result = convert_sigma([BASE_RULE, GOOD_RULE, correlation(
        "temporal", ["failed_login", "good_login"],
        **{"group-by": ["sourceIPAddress"], "timespan": "15m", "condition": {"gte": 1}})])
    rule = result.rules[2].rule
    assert rule["any_of"] == {"count": 1, "rules": ["sigma.failed-console-login-11111111",
                                                    "sigma.successful-console-login-11111111"]}
    assert rule_problems(rule)[1] == []


CORRELATION_REFUSALS = [
    ("value_percentile", {"timespan": "1h", "condition": {"gt": 1, "field": "bytes"}},
     "the correlation type `value_percentile` is not supported"),
    ("event_count", {"group-by": ["ip"], "aliases": {"ip": {"failed_login": "sourceIPAddress"}},
                     "timespan": "1h", "condition": {"gte": 1}},
     "field name `aliases` are not supported"),
    ("event_count", {"group-by": ["sourceIPAddress"], "condition": {"gte": 1}},
     "the correlation has no `timespan`"),
    ("value_count", {"group-by": ["sourceIPAddress"], "timespan": "1h",
                     "condition": {"gte": 1}},
     "a `value_count` correlation needs `field` in its condition"),
    ("event_count", {"group-by": ["sourceIPAddress"], "timespan": "1h"},
     "the correlation has no condition such as `gte: 10`"),
    ("temporal", {"group-by": ["sourceIPAddress", "userIdentity.userName"], "timespan": "1h"},
     "a Trailgrep correlation rule matches on one entity field"),
    ("made_up", {"timespan": "1h"}, "the correlation type `made_up` is not known"),
    ("event_count", {"group-by": ["sourceIPAddress"], "timespan": "90d",
                     "condition": {"gte": 1}},
     "the timespan `90d` is longer than 30 days"),
]


@pytest.mark.parametrize("case", CORRELATION_REFUSALS, ids=lambda case: case[2][:40])
def test_correlations_without_an_equivalent_are_refused(case):
    kind, keys, reason = case
    result = convert_sigma([BASE_RULE, correlation(kind, ["failed_login"], **keys)])
    assert [item.title for item in result.refusals] == ["Correlated"]
    assert reason in result.refusals[0].reasons[0]
    # The rule it read is still imported, and says that it now stands alone.
    assert [rule.rule["id"] for rule in result.rules] == ["sigma.failed-console-login-11111111"]
    assert any("was refused" in note for note in result.rules[0].notes)


def test_a_correlation_that_refers_to_a_rule_outside_the_import_is_refused():
    result = convert_sigma([correlation(
        "event_count", ["somewhere_else"],
        **{"group-by": ["a"], "timespan": "1h", "condition": {"gte": 1}})])
    assert result.rules == []
    assert "`somewhere_else`, which is not in this import" in result.refusals[0].reasons[0]


def test_a_correlation_over_a_refused_rule_is_refused_too():
    bad = dict(BASE_RULE, detection={"sel": {"userName|expand": "%admins%"},
                                     "condition": "sel"})
    result = convert_sigma([bad, correlation(
        "event_count", ["failed_login"],
        **{"group-by": ["sourceIPAddress"], "timespan": "1h", "condition": {"gte": 1}})])
    assert result.rules == []
    reasons = " ".join(reason for item in result.refusals for reason in item.reasons)
    assert "cannot be converted" in reasons and "expand" in reasons


# ---------------------------------------------------------------------------- files and archives


def make_zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files:
            archive.writestr(name, text)
    return buffer.getvalue()


def test_a_zip_of_rule_files():
    data = make_zip([
        ("rules/cloud/login.yml", sigma_text(SELECTION, title="Console login")),
        ("rules/cloud/user.yaml", sigma_text(
            {"sel": {"eventName": "CreateUser"}, "condition": "sel"}, title="User created")),
        ("rules/README.md", "not a rule"),
        ("rules/.hidden.yml", "title: hidden\n"),
        ("rules/broken.yml", "title: [unclosed"),
    ])
    result = convert_sigma_archive(data)
    assert sorted((rule.title, rule.source) for rule in result.rules) == [
        ("Console login", "rules/cloud/login.yml"), ("User created", "rules/cloud/user.yaml")]
    assert [(item.title, item.source) for item in result.refusals] == [
        ("rules/broken.yml", "rules/broken.yml")]
    assert "not valid YAML" in result.refusals[0].reasons[0]


def test_a_correlation_may_refer_to_a_rule_in_another_file_of_the_archive():
    data = make_zip([
        ("base.yml", yaml.safe_dump(BASE_RULE)),
        ("count.yml", yaml.safe_dump(correlation(
            "event_count", ["failed_login"], title="Many failed logins",
            **{"group-by": ["sourceIPAddress"], "timespan": "10m", "condition": {"gte": 5}}))),
    ])
    result = convert_sigma_archive(data)
    assert not result.refusals
    assert [(rule.rule["id"], rule.source) for rule in result.rules] == [
        ("sigma.many-failed-logins", "count.yml")]


def test_bytes_that_are_not_a_zip_are_an_error():
    with pytest.raises(TranslateError) as caught:
        convert_sigma_archive(b"definitely not a zip")
    assert "not a zip archive" in str(caught.value)


def test_a_zip_without_rule_files_is_an_error():
    with pytest.raises(TranslateError) as caught:
        convert_sigma_archive(make_zip([("notes.txt", "nothing here")]))
    assert "no .yml or .yaml file" in str(caught.value)


def test_files_keep_their_names_on_rules_and_refusals():
    result = convert_sigma_files([
        ("a.yml", sigma_text(SELECTION, title="From a")),
        ("b.yml", "::: not yaml :::\n\t- x"),
    ])
    assert [(rule.title, rule.source) for rule in result.rules] == [("From a", "a.yml")]
    assert [item.source for item in result.refusals] == ["b.yml"]
