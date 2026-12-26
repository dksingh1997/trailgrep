"""The skill files: front matter, every tool a skill names exists, every query example
parses, and the example rule is accepted and passes its own tests."""

import os
import re

import pytest

from trailgrep.mcp.registry import tool_names
from trailgrep.mcp.server import McpServer
from trailgrep.mcp.skills import (find_skill, load_skills, parse_skill, query_blocks, skills_dir,
                               tool_names_in)
from trailgrep.mcp.testing import Client, make_app, system_request
from trailgrep.query import parse

EXPECTED = ["daily-security-brief", "explain-query", "hunt-technique", "incident-timeline",
            "investigate-access-key", "investigate-ip", "investigate-user", "triage-alert",
            "tune-noisy-rule", "write-detection-rule"]
#: Words in inline code that have an underscore and are not tools: the three verdicts.
NOT_TOOLS = {"likely_true_positive", "likely_benign", "needs_review"}
SKILLS = load_skills()


def test_all_ten_skills_load():
    assert [skill.name for skill in SKILLS] == EXPECTED
    assert os.path.isdir(skills_dir())


@pytest.mark.parametrize("name", EXPECTED)
def test_skill_file(name):
    path = os.path.join(skills_dir(), name, "SKILL.md")
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    assert text.startswith("---\nname: %s\ndescription: " % name)
    skill = parse_skill(text, path)
    assert skill.name == name
    assert 60 <= len(skill.description) <= 400, "the description says what and when"
    assert "Use when" in skill.description or "Use for" in skill.description
    assert sorted(skill.meta) == ["description", "name"]
    assert skill.body.startswith("# ")
    assert len(text.encode("utf-8")) < 8000, "a skill is a tight procedure, not a manual"
    assert not re.search(r"[^\x00-\x7f]", text), "plain ASCII"
    # every tool the skill names exists
    named = tool_names_in(skill.body)
    known = set(tool_names())
    unknown = [word for word in named if word not in known and word not in NOT_TOOLS]
    assert unknown == [], "%s names tools that do not exist: %s" % (name, unknown)
    used = [word for word in named if word in known]
    assert len(used) >= 3, "a skill is a procedure that uses the tools"
    # every query example parses
    queries = query_blocks(skill.body)
    assert queries, "%s has no query example" % name
    for query in queries:
        parse(query)
    # the guardrail every investigating skill repeats
    assert "data" in skill.body.lower()


#: Tools added after the skills were written. No skill uses them yet; the skills are
#: not this suite's to change, so the gap is listed here until one does.
NOT_IN_A_SKILL_YET = {"backtest_rules", "get_backtest", "get_price_quote",
                      "get_alert_metrics"}


def test_skills_cover_every_tool_between_them():
    used = set()
    for skill in SKILLS:
        used.update(tool_names_in(skill.body))
    missing = sorted(set(tool_names()) - used - NOT_IN_A_SKILL_YET)
    assert missing == [], "no skill shows how to use: %s" % missing
    assert NOT_IN_A_SKILL_YET <= set(tool_names())
    assert not NOT_IN_A_SKILL_YET & used, "a skill uses it now: take it off the list"


def test_the_example_rule_is_accepted_and_stays_in_staging():
    skill = find_skill("write-detection-rule")
    blocks = re.findall(r"^```yaml\s*\n(.*?)^```", skill.body, re.MULTILINE | re.DOTALL)
    assert len(blocks) == 1
    app = make_app()
    client = Client(McpServer(app), system_request())
    out, failed = client.call("propose_rule", {"yaml": blocks[0]})
    assert failed is False, out
    assert out["status"] == "staging" and out["tests"] == {"passed": 2, "failed": 0}
    stored = app.store.find("rules", "aws.iam.access-key-for-other-user-draft")
    assert stored.body["status"] == "staging"
    backtest, failed = client.call("backtest_rule", {"yaml": blocks[0], "start": "-2h"})
    assert failed is False, backtest
    assert backtest["alerts"] >= 1, "the sample data has keys created for deploy-bot"


def test_only_writing_skills_name_the_writing_tools():
    writers = {skill.name for skill in SKILLS if "propose_rule" in tool_names_in(skill.body)}
    assert writers == {"write-detection-rule", "tune-noisy-rule"}
    noters = {skill.name for skill in SKILLS if "add_case_note" in tool_names_in(skill.body)}
    assert noters == {"incident-timeline"}
    triage = find_skill("triage-alert")
    assert "do not close" in triage.body.lower()
    for verdict in NOT_TOOLS:
        assert verdict in triage.body
