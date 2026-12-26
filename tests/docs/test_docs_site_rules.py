"""Every detection rule printed in the guide pages is a rule the product accepts.

A rule example is a ```yaml block that is one mapping with an `id` key. Each one is loaded
with the real rule loader (`trailgrep.detect.rules.parse_rule_text`), then all of them are
written to a folder and given to the real rule checker (`trailgrep.detect.check`), which
also runs their inline tests.

A fragment is a ```yaml block in a detections page that shows a few rule keys without a
whole rule (for example only `tests:`). Each one is laid over the complete rule the page
points to, and the result must load and pass its tests.
"""

import os
from typing import Any, Dict, List, Tuple

import pytest
import yaml

import test_docs_site_common as common

from trailgrep.detect import check as checker
from trailgrep.detect.rules import KNOWN_KEYS, RuleError, parse_rule_text, validate_rule
from trailgrep.detect.testing import run_rule_tests

# The one example that is deliberately the shortest rule that loads: it has no tests, so
# the strict check (one test that fires, one that stays quiet) does not apply to it.
NO_TESTS = ("docs.aws.cloudtrail-logging-stopped",)

# Fragment pages and the complete rule each fragment is laid over.
FRAGMENT_BASE = {
    "detections/attack-coverage.md": "docs.okta.failed-sign-ins-by-address",
    "detections/deduplication.md": "docs.okta.failed-sign-ins-by-address",
    "detections/testing-rules.md": "docs.aws.access-key-created-for-another-user",
}

Example = Tuple[str, int, str, Dict[str, Any]]


def _yaml_mappings() -> List[Example]:
    found = []
    for rel in common.hand_written_pages():
        blocks, _ = common.walk(common.read_lines(rel))
        for block in blocks:
            if block.lang != "yaml":
                continue
            try:
                doc = yaml.safe_load(block.text)
            except yaml.YAMLError:
                continue  # test_docs_examples.py reports YAML that does not parse
            if isinstance(doc, dict):
                found.append((rel, block.line, block.text, doc))
    return found


def rule_examples() -> List[Example]:
    """YAML mappings with an `id`, except compliance packs: a mapping that carries
    `controls` is a pack of evidence items, not a detection rule."""
    return [item for item in _yaml_mappings()
            if "id" in item[3] and "controls" not in item[3]]


def fragments() -> List[Example]:
    found = []
    for rel, line, text, doc in _yaml_mappings():
        if not rel.startswith("detections/") or "id" in doc:
            continue
        if all(key in KNOWN_KEYS for key in doc):
            found.append((rel, line, text, doc))
    return found


def _label(item: Example) -> str:
    return "%s:%d" % (item[0], item[1])


def _by_id() -> Dict[str, str]:
    """Rule id -> YAML text, for every rule example. The first text wins."""
    texts = {}  # type: Dict[str, str]
    for _, _, text, doc in rule_examples():
        texts.setdefault(str(doc["id"]), text)
    return texts


def _write_folder(folder: str) -> List[str]:
    paths = []
    for number, (rule_id, text) in enumerate(sorted(_by_id().items())):
        path = os.path.join(folder, "%02d-%s.yaml" % (number, rule_id))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        paths.append(path)
    return paths


EXAMPLES = rule_examples()
FRAGMENTS = fragments()


def test_the_pages_hold_rule_examples():
    ids = set(str(doc["id"]) for _, _, _, doc in EXAMPLES)
    assert len(ids) >= 10, "expected at least 10 rule examples, found %d" % len(ids)
    pages = set(rel for rel, _, _, _ in EXAMPLES)
    for rel in ("detections/index.md", "detections/writing-rules.md",
                "detections/rule-types.md"):
        assert rel in pages, "%s shows no complete rule" % rel
    kinds = set(doc.get("type") or "query" for _, _, _, doc in EXAMPLES)
    assert kinds == {"query", "correlation"}


def test_rule_types_page_has_one_worked_example_for_each_type():
    """The page promises one worked example per rule type. Count the complete rules under
    it and check each one carries tests, since "worked" means it shows the rule firing."""
    here = [doc for rel, _, _, doc in EXAMPLES if rel == "detections/rule-types.md"]
    assert len(here) >= 7, "rule-types.md shows %d complete rules" % len(here)
    for doc in here:
        assert doc.get("tests"), "%s has no tests" % doc["id"]


@pytest.mark.parametrize("item", EXAMPLES, ids=[_label(item) for item in EXAMPLES])
def test_rule_example_loads(item):
    rel, line, text, doc = item
    try:
        rule = parse_rule_text(text, "%s:%d" % (rel, line))
    except RuleError as err:
        problems = "; ".join("%s %s" % (name or "", message) for name, message in err.problems)
        pytest.fail("docs/site/%s:%d: the rule does not load: %s" % (rel, line, problems))
    assert rule.id == doc["id"]
    assert rule.id.startswith("docs."), (
        "docs/site/%s:%d: example rule ids start with docs. so nobody takes one for a "
        "shipped rule" % (rel, line))


def test_one_id_means_one_rule():
    """A rule shown on two pages is the same text on both, or a reader who copies one of
    them gets a rule that differs from the one the other page explains."""
    seen = {}  # type: Dict[str, Tuple[str, str]]
    clashes = []
    for rel, line, text, doc in EXAMPLES:
        rule_id = str(doc["id"])
        where = "docs/site/%s:%d" % (rel, line)
        if rule_id in seen and seen[rule_id][1] != text:
            clashes.append("%s and %s both define %s with different text"
                           % (seen[rule_id][0], where, rule_id))
        seen.setdefault(rule_id, (where, text))
    assert not clashes, "\n".join(clashes)


def test_rule_examples_pass_the_rule_checker(tmp_path):
    folder = str(tmp_path)
    paths = _write_folder(folder)
    rules, errors, report = checker.check([folder])
    assert not errors, "\n".join(str(error) for error in errors)
    assert len(rules) == len(paths)
    assert report.ok, "\n".join(str(result) for result in report.failures())
    assert report.results, "no inline test ran"


def test_rule_examples_pass_the_strict_check(tmp_path):
    """`--strict` is what a rule pack must pass: every correlation member is in the folder
    and every query rule has a test that fires and one that stays quiet."""
    folder = str(tmp_path)
    _write_folder(folder)
    _, errors, report = checker.check([folder], strict=True)
    left = [error for error in errors
            if not any(name in (error.file or "") for name in NO_TESTS)]
    assert not left, "\n".join(str(error) for error in left)
    assert report.ok


def test_rule_checker_command_exits_zero(tmp_path, capsys):
    folder = str(tmp_path)
    paths = _write_folder(folder)
    status = checker.main([folder, "--quiet"])
    out = capsys.readouterr().out
    assert status == 0, out
    summary = out.strip().splitlines()[-1]
    assert summary.startswith("%d rule(s)," % len(paths)), out
    assert "0 failed, 0 error(s)" in summary
    page = "\n".join(common.read_lines("detections/testing-rules.md"))
    assert "```text\n%s\n```" % summary in page, (
        "detections/testing-rules.md quotes the checker's summary line for the example "
        "rules; it is now: %s" % summary)


def test_rule_checker_command_reports_a_broken_rule(tmp_path, capsys):
    """The pages say the checker exits 1 on a bad rule. Break one example and see it."""
    folder = str(tmp_path)
    paths = _write_folder(folder)
    with open(paths[0], encoding="utf-8") as handle:
        text = handle.read()
    with open(paths[0], "w", encoding="utf-8") as handle:
        handle.write(text + "\nseverty: high\n")
    status = checker.main([folder, "--quiet"])
    out = capsys.readouterr().out
    assert status == 1
    assert "`severty`: is not a rule key" in out


def test_every_fragment_page_has_a_base_rule():
    pages = sorted(set(rel for rel, _, _, _ in FRAGMENTS))
    missing = [rel for rel in pages if rel not in FRAGMENT_BASE]
    assert not missing, (
        "these pages show part of a rule; name the complete rule to lay it over in "
        "FRAGMENT_BASE: %s" % ", ".join(missing))
    texts = _by_id()
    for rel, base in sorted(FRAGMENT_BASE.items()):
        assert base in texts, "%s: base rule %s is not an example on any page" % (rel, base)


@pytest.mark.parametrize("item", FRAGMENTS, ids=[_label(item) for item in FRAGMENTS])
def test_fragment_fits_a_complete_rule(item):
    rel, line, _, fragment = item
    texts = _by_id()
    base = parse_rule_text(texts[FRAGMENT_BASE[rel]])
    doc = yaml.safe_load(texts[FRAGMENT_BASE[rel]])
    doc.update(yaml.safe_load(yaml.safe_dump(fragment)))
    where = "docs/site/%s:%d" % (rel, line)
    try:
        # The same path the loader takes for text: timestamps in tests become strings.
        rule = parse_rule_text(yaml.safe_dump(doc), where)
    except RuleError as err:
        problems = "; ".join("%s %s" % (name or "", message) for name, message in err.problems)
        pytest.fail("%s: laid over %s the fragment does not load: %s" % (where, base.id, problems))
    assert validate_rule(dict(doc, tests=rule.tests)).id == base.id
    others = [parse_rule_text(text) for rule_id, text in texts.items() if rule_id != base.id]
    report = run_rule_tests([rule] + others)
    failures = [result for result in report.failures() if result.rule_id == rule.id]
    assert not failures, "%s: %s" % (where, "; ".join(str(result) for result in failures))
    if "tests" in fragment:
        assert len(report.for_rule(rule.id)) == len(fragment["tests"])
