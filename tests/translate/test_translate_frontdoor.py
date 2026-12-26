"""`trailgrep.translate.translate`: one entry point, with language detection."""

import pytest

from trailgrep.query import format_query, parse
from trailgrep.translate import (
    SOURCES,
    TranslateError,
    Translation,
    detect_language,
    translate,
)

SIGMA_RULE = """
title: Console login without MFA
id: 5a3e1f7c-1111-4222-8333-444455556666
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: ConsoleLogin
    additionalEventData.MFAUsed: 'No'
  condition: selection
level: high
"""

RULE_FILE = """
name: Trail deleted
severity: High
query_text: |
  eventName = "DeleteTrail"
time_range_s: 300
run_frequency_s: 60
"""

DETECTED = [
    # ---- SPL --------------------------------------------------------------------
    ("index=aws sourcetype=aws:cloudtrail eventName=ConsoleLogin", "spl"),
    ("index=web status=500 | stats count by host", "spl"),
    ("search error | head 5", "spl"),
    ("error OR failure NOT test", "spl"),
    ("host=web01 | top limit=5 uri", "spl"),
    ("user=alice | stats dc(src) as sources by user", "spl"),
    ("status IN (401, 403) | timechart span=5m count", "spl"),
    ("index=web [search index=threat | fields src]", "spl"),
    ("* | eval mb=bytes/1024 | where mb > 5", "spl"),
    ("user=alice", "spl"),                      # could be either: read as SPL
    ("error", "spl"),
    # ---- the other syntax ----------------------------------------------------------
    ("@index=aws eventName: ConsoleLogin", "scanner"),
    ('%ingest.source_type="aws:cloudtrail" eventName = "ConsoleLogin"', "scanner"),
    ("user: alice and not host: web01", "scanner"),
    ("eventName: (CreateUser DeleteUser) | stats count() by eventName", "scanner"),
    ("* | groupbycount(user)", "scanner"),
    ("status >= 500 | count by host | where @q.count > 5", "scanner"),
    ("src: cidr`198.51.100.0/24`", "scanner"),
    ("let n = toscalar({{ @index=aws | count }}); @index=aws | count", "scanner"),
    ("user: alice", "scanner"),
    # ---- rules -------------------------------------------------------------------
    (SIGMA_RULE, "sigma"),
    ("title: T\ndetection:\n  sel: {a: 1}\n  condition: sel\n", "sigma"),
    ("title: C\ncorrelation:\n  type: event_count\n  rules: [x]\n", "sigma"),
    (RULE_FILE, "scanner"),
]


@pytest.mark.parametrize("text,language", DETECTED, ids=[case[0][:50].strip() for case in DETECTED])
def test_language_is_detected(text, language):
    assert detect_language(text) == language
    result = translate(text)
    assert result.source == language and result.detected is True


@pytest.mark.parametrize("text", ["", "   \n", None])
def test_nothing_to_translate_is_an_error(text):
    with pytest.raises(TranslateError):
        detect_language(text)
    with pytest.raises(TranslateError):
        translate(text)


def test_sources():
    assert SOURCES == ("spl", "sigma", "scanner", "auto")


def test_unknown_source_is_an_error():
    with pytest.raises(TranslateError) as caught:
        translate("error", source="kql")
    assert "unknown source language 'kql'" in str(caught.value)


def test_text_that_is_too_long_is_an_error():
    with pytest.raises(TranslateError) as caught:
        translate("a " * 1100000, source="spl")
    assert "too long" in str(caught.value)


def test_spl_through_the_front_door():
    result = translate("index=aws eventName=ConsoleLogin | stats count by user", source="spl")
    assert isinstance(result, Translation)
    assert result.detected is False and result.rule is None
    assert parse(result.query) == parse(
        '_index=aws eventName:"ConsoleLogin" | where lower(eventName) == "consolelogin" '
        "| stats count() by user")
    assert result.complete


def test_none_means_auto():
    result = translate("index=aws error | stats count", source=None)
    assert result.source == "spl" and result.detected is True
    assert result.query == "_index=aws error\n| stats count()"


def test_the_named_source_wins_over_what_the_text_looks_like():
    # As SPL, `user:` is part of a search word; as the other syntax it names a column.
    as_other = translate("user=alice", source="scanner")
    assert as_other.source == "scanner" and as_other.detected is False
    as_spl = translate("user=alice", source="SPL")
    assert as_spl.source == "spl"
    assert parse(as_other.query) == parse(as_spl.query)


def test_case_sensitive_option_reaches_each_translator():
    assert translate("user=alice", source="spl", case_sensitive=True).query == 'user="alice"'
    assert translate("user = alice", source="scanner", case_sensitive=True).query == \
        'user="alice"'
    sigma = translate(SIGMA_RULE, source="sigma", case_sensitive=True)
    assert sigma.query == ('_type=aws:cloudtrail eventName="ConsoleLogin" '
                           'additionalEventData.MFAUsed="No"')


def test_a_sigma_rule_gives_a_rule_and_its_query():
    result = translate(SIGMA_RULE)
    assert result.source == "sigma"
    assert result.rule["id"] == "sigma.console-login-without-mfa-5a3e1f7c"
    assert result.rule["origin"] == "sigma" and result.rule["severity"] == "high"
    assert result.query == result.rule["query"].strip()
    query = parse(result.query)
    assert parse(format_query(query)) == query
    assert result.complete and result.refused == []
    data = result.to_dict()
    assert data["rule"] == result.rule and "rules" not in data and "refused" not in data


def test_sigma_options_reach_the_converter():
    text = SIGMA_RULE.replace("product: aws", "product: acme").replace(
        "service: cloudtrail", "service: portal")
    refused = translate(text, source="sigma")
    assert refused.rule is None and refused.query is None and not refused.ok
    assert any("no pipeline for the log source" in line for line in refused.unsupported)
    converted = translate(text, source="sigma", source_type="acme:portal", index="apps")
    assert converted.query.startswith("_index=apps _type=acme:portal ")


def test_several_sigma_rules_come_back_together():
    second = SIGMA_RULE.replace("Console login without MFA", "Second rule").replace(
        "5a3e1f7c", "6b4f2a8d")
    bad = "title: Needs a list\nlogsource: {product: aws, service: cloudtrail}\n" \
          "detection:\n  sel: {userName|expand: '%admins%'}\n  condition: sel\n"
    result = translate(SIGMA_RULE + "---" + second + "---\n" + bad)
    assert [rule["name"] for rule in result.rules] == ["Console login without MFA",
                                                       "Second rule"]
    assert result.rule == result.rules[0]
    assert result.query is None                 # more than one rule: no single query
    assert result.refused[0]["title"] == "Needs a list"
    assert any(line.startswith("Needs a list: the `expand` modifier")
               for line in result.unsupported)
    assert not result.complete and result.ok
    data = result.to_dict()
    assert len(data["rules"]) == 2 and len(data["refused"]) == 1
    # Notes say which rule they belong to when there are several.
    assert all(note.split(": ")[0] in ("Console login without MFA", "Second rule")
               for note in result.notes)


def test_a_rule_file_in_the_other_format_gives_a_rule():
    result = translate(RULE_FILE)
    assert result.source == "scanner"
    assert result.rule["id"] == "imported.trail-deleted"
    assert result.rule["origin"] == "scanner"
    assert result.query == 'eventName="DeleteTrail"'
    assert result.complete


def test_a_query_in_the_other_syntax():
    result = translate("@index=aws eventName: ConsoleLogin | count by userName")
    assert result.source == "scanner" and result.rule is None
    assert result.query == "_index=aws eventName:ConsoleLogin\n| stats count() by userName"


def test_unsupported_parts_do_not_raise():
    result = translate("index=web | transaction session_id", source="spl")
    assert result.query == "_index=web"
    assert not result.complete
    assert any("the command `transaction`" in line for line in result.unsupported)
    assert result.to_dict()["complete"] is False


def test_malformed_text_raises_with_a_position():
    with pytest.raises(TranslateError) as caught:
        translate('index=web user="unclosed', source="spl")
    assert caught.value.position == 24


def test_result_keys():
    data = translate("error", source="spl").to_dict()
    assert sorted(data) == ["complete", "detected", "notes", "query", "rule", "source",
                            "unsupported", "warnings"]


def test_every_returned_query_parses():
    texts = [case[0] for case in DETECTED]
    for text in texts:
        result = translate(text)
        if result.query is not None:
            query = parse(result.query)
            assert parse(format_query(query)) == query
        for rule in result.rules:
            if "query" in rule:
                parse(rule["query"])
