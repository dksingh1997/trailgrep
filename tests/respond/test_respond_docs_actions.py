"""The actions page lists every action the server has, and says for each one that
reaches another system what it changes, how to undo it and what it was tested against."""

import os

from trailgrep.respond import HIGH, get_action, list_actions
from trailgrep.respond.templates import templates

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGE = os.path.join(ROOT, "docs", "site", "respond", "actions.md")
OUTSIDE_AND_LOW = ("notify", "jira.create_issue", "github.create_issue",
                   "pagerduty.create_incident")


def page():
    with open(PAGE, encoding="utf-8") as handle:
        return handle.read()


def section(text, title):
    start = text.index("\n## %s\n" % title)
    end = text.find("\n## ", start + 4)
    return text[start:end if end != -1 else len(text)]


def test_every_action_has_a_row_and_a_section_that_agree_with_the_server():
    text = page()
    listed = section(text, "All actions")
    for action in list_actions():
        assert "\n### %s\n" % action.name in text, action.name
        assert "| `%s` | %s | " % (action.name, action.risk) in listed, action.name
        for param in action.params:
            assert "`%s`" % param.name in text, (action.name, param.name)
    assert listed.count("\n| `") == len(list_actions())


def test_the_undo_table_covers_every_action_that_reaches_another_system():
    table = section(page(), "What each action changes and how to undo it")
    rows = {line.split("|")[1].strip().strip("`"): [cell.strip() for cell in line.split("|")]
            for line in table.splitlines() if line.startswith("| `")}
    outside = {action.name for action in list_actions() if action.risk == HIGH}
    outside.update(OUTSIDE_AND_LOW)
    assert set(rows) == outside
    for name, cells in rows.items():
        # action, what it changes, how to undo, tested against
        assert len(cells) == 6 and cells[2] and cells[3], name
        assert cells[4] == "A fake transport only", name
        undo = get_action(name).undo
        if undo:
            assert "`%s`" % undo in cells[3], name
    assert "No request was sent to CrowdStrike, SentinelOne,\nCloudflare, AWS" in table


def test_what_a_step_gives_back_is_what_the_actions_declare():
    table = section(page(), "What a step gives back")
    for action in list_actions():
        row = [line for line in table.splitlines()
               if line.startswith("| ") and "`%s`" % action.name in line.split("|")[1]]
        if not action.outputs:
            assert row == [], action.name
            continue
        assert len(row) == 1, action.name
        named = row[0].split("|")[2]
        assert [name.strip().strip("`") for name in named.split(",")] == list(action.outputs)


def test_the_pages_name_both_templates():
    with open(os.path.join(os.path.dirname(PAGE), "index.md"), encoding="utf-8") as handle:
        text = handle.read()
    for item in templates():
        assert "| %s | " % item["name"] in text, item["name"]
