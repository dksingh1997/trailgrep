"""The rule counts and the lookup tables on the rule packs page are the ones on disk."""

import os

from trailgrep.detect import packtables
from trailgrep.rulepacks import packs

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES = os.path.join(REPO, "rules")
PAGE = os.path.join(REPO, "docs", "site", "detections", "rule-packs.md")


def page():
    with open(PAGE, "r", encoding="utf-8") as handle:
        return handle.read()


def test_the_page_lists_every_pack_with_its_number_of_rules():
    text = page()
    shipped = packs.list_packs(RULES)
    for meta in shipped:
        row = "| `%s` | %s | %d |" % (meta["id"], meta["name"], meta["rule_count"])
        assert row in text, "docs/site/detections/rule-packs.md, All packs: expected %s" % row
    total = sum(meta["rule_count"] for meta in shipped)
    assert "%d rules ship in %d packs." % (total, len(shipped)) in text


def test_the_page_lists_every_lookup_table_a_pack_declares():
    text = page()
    for meta in packs.list_packs(RULES):
        for table in packtables.declared(meta["path"]):
            row = "| `%s` | `%s` | `%s` |" % (meta["id"], table["name"], table["provided_by"])
            assert row in text, "docs/site/detections/rule-packs.md, lookup tables: %s" % row


def test_the_page_quotes_what_the_rule_checker_says_about_the_cloud_packs(capsys):
    """The page shows the command that checks a pack and its last line. First-seen rules
    are only understood by the detection engine's checker, so that is the one shown."""
    from trailgrep.detect import check as checker
    folders = [os.path.join(RULES, name) for name in ("aws", "gcp", "azure")]
    status = checker.main(folders + ["--quiet"])
    summary = capsys.readouterr().out.strip().splitlines()[-1]
    assert status == 0 and "0 failed, 0 error(s)" in summary, summary
    text = page()
    assert "python3 -m trailgrep.detect.check rules/aws rules/gcp rules/azure --quiet" in text
    assert "```text\n%s\n```" % summary in text, (
        "docs/site/detections/rule-packs.md quotes the checker's summary line; it is now: %s"
        % summary)
