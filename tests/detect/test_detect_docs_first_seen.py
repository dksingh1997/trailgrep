"""The page `docs/site/detections/first-seen-rules.md` shows rules the product accepts.

The documentation tests under `tests/docs` check the rule examples of the planned pages
only. This page is not one of them, so its rules are loaded and run here: every complete
rule on it loads as a first-seen rule and passes the rule checker with its tests, the
JSON it prints carries the keys the code writes, and the table of shipped rules lists
exactly the first-seen rules of the packs with their fields.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Tuple

import yaml

from trailgrep.detect import check as checker
from trailgrep.detect.newvalue import MAX_KNOWN, MAX_SEEN, SeenSet
from trailgrep.detect.plan import plan_rule
from trailgrep.detect.rules import (DEFAULT_BASELINE, DEFAULT_LEARNING, MAX_BASELINE,
                                 MAX_NEW_VALUE_FIELDS, NEW_VALUE_COLUMNS, collect_rules,
                                 parse_rule_text)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGE = os.path.join(ROOT, "docs", "site", "detections", "first-seen-rules.md")
PACKS = ("aws", "okta", "github", "kubernetes")


def _blocks(lang: str) -> List[str]:
    with open(PAGE, encoding="utf-8") as handle:
        text = handle.read()
    return re.findall(r"^```%s\n(.*?)^```$" % lang, text, flags=re.M | re.S)


def _rules() -> List[Tuple[str, Dict[str, Any]]]:
    out = []
    for text in _blocks("yaml"):
        doc = yaml.safe_load(text)
        if isinstance(doc, dict) and "id" in doc:
            out.append((text, doc))
    return out


def _page() -> str:
    with open(PAGE, encoding="utf-8") as handle:
        return handle.read()


def test_the_page_shows_the_shortest_rule_and_the_three_shapes():
    rules = [parse_rule_text(text, PAGE) for text, _ in _rules()]
    assert len(rules) == 4 and all(rule.is_new_value for rule in rules)
    assert all(rule.id.startswith("docs.") for rule in rules)
    shortest, at_all, for_key, combination = rules
    assert (shortest.baseline, shortest.learning) == (DEFAULT_BASELINE, DEFAULT_LEARNING)
    assert shortest.scope and not shortest.tests
    assert not at_all.scope and len(at_all.new_fields) == 1
    assert len(for_key.scope) == 1 and len(for_key.new_fields) == 1
    assert not combination.scope and len(combination.new_fields) == 2
    # The page says these rules are evaluated on the stream, like the shipped ones.
    assert all(plan_rule(rule).mode == "stream" for rule in rules)


def test_the_rules_on_the_page_pass_the_rule_checker(tmp_path):
    for number, (text, doc) in enumerate(_rules()):
        (tmp_path / ("%02d-%s.yaml" % (number, doc["id"]))).write_text(text + "\n")
    rules, errors, report = checker.check([str(tmp_path)])
    assert not errors, "\n".join(str(error) for error in errors)
    assert len(rules) == 4 and report.ok, "\n".join(str(item) for item in report.failures())
    ran = {}  # type: Dict[str, int]
    for result in report.results:
        ran[result.rule_id] = ran.get(result.rule_id, 0) + 1
    assert sorted(ran.values()) == [2, 3, 3]              # the shortest rule has no tests
    # Each worked rule has a test that fires and names the group, and one that is quiet.
    for _, doc in _rules()[1:]:
        expects = [test["expect"] for test in doc["tests"]]
        assert any(expect.get("alerts") == 1 and expect.get("groups") for expect in expects)
        assert any(expect.get("alerts") == 0 for expect in expects)


def test_the_page_states_the_limits_the_code_has():
    page = _page()
    days = lambda seconds: "%dd" % (seconds // 86400)  # noqa: E731
    assert "| `%s` |" % days(DEFAULT_BASELINE) in page and "| `%s` |" % days(DEFAULT_LEARNING) in page
    assert "At most `%s`" % days(MAX_BASELINE) in page
    assert "a baseline of at most %d days" % (MAX_BASELINE // 86400) in page
    assert MAX_NEW_VALUE_FIELDS == 4 and "at most four fields together" in page
    assert "{:,}".format(MAX_SEEN) in page and "at most %d |" % MAX_KNOWN in page
    for column in NEW_VALUE_COLUMNS:
        assert "| `%s` |" % column in page, column


def test_the_json_on_the_page_has_the_keys_the_code_writes(tmp_path):
    shown = [json.loads(text) for text in _blocks("json")]
    seen = [doc["seen"] for doc in shown if "seen" in doc]
    assert len(seen) == 1
    rule = parse_rule_text(_rules()[1][0], PAGE)
    assert sorted(seen[0]) == sorted(SeenSet().status(rule))
    assert seen[0]["cap"] == MAX_SEEN
    report = [doc for doc in shown if doc.get("mode") == "new_value"]
    assert len(report) == 1
    assert set(report[0]["new_value"]) == {"partial", "combinations", "candidates",
                                           "still_learning", "history_from", "baseline",
                                           "learning"}


def test_the_table_lists_exactly_the_first_seen_rules_that_ship():
    shipped = {}
    for pack in PACKS:
        rules, problems = collect_rules(os.path.join(ROOT, "rules", pack))
        assert not problems, pack
        for rule in rules:
            if rule.is_new_value:
                shipped[rule.id] = rule
    rows = re.findall(r"^\| `([a-z0-9.-]+)` \| (\w+) \| (.+?) \| (.+?) \|$", _page(), flags=re.M)
    listed = {row[0]: row for row in rows if row[0] in shipped or "." in row[0]}
    assert sorted(listed) == sorted(shipped) and len(shipped) == 15
    assert "Fifteen first-seen rules" in _page()
    for rule_id, (_, severity, new, scope) in listed.items():
        rule = shipped[rule_id]
        assert severity == rule.severity, rule_id
        assert new == ", ".join("`%s`" % name for name in rule.new_fields), rule_id
        assert scope == (", ".join("`%s`" % name for name in rule.scope) or "anyone"), rule_id
        assert (rule.baseline, rule.learning) == (30 * 86400, 7 * 86400), rule_id
