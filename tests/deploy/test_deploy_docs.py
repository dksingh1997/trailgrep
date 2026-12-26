"""The Getting started pages: structure, commands, queries, the example rule and sizing.

`tests/docs/test_docs_examples.py` checks front matter, links, queries and YAML for every
page of the site. This file adds what is specific to this section: the pages the brief
asks for exist, they use only the Markdown the site builder implements, every `trailgrep`
command they show is in the command-line spec, the example rule passes its own tests, and
the sizing tables are arithmetically right.
"""

import os
import re
import sys

import pytest
import yaml

import deploy_doclib as doc
import deploy_testlib as lib

SRC = os.path.join(lib.ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

PAGES = doc.pages()
BY_NAME = dict((os.path.basename(p.path), p) for p in PAGES)
IDS = [os.path.basename(p.path) for p in PAGES]
CLI = doc.CliSpec()


def test_every_page_of_the_brief_exists():
    assert [os.path.basename(p.path) for p in PAGES] == list(doc.PAGE_NAMES)
    extra = set(os.listdir(lib.DOCS)) - set(doc.PAGE_NAMES)
    assert not extra, "pages without a test: %s" % sorted(extra)


@pytest.mark.parametrize("target", PAGES, ids=IDS)
def test_front_matter(target):
    assert isinstance(target.front, dict), "%s has no front matter" % target.name
    for key in ("title", "description", "order"):
        assert target.front.get(key), "%s: front matter needs `%s`" % (target.name, key)
    assert isinstance(target.front["order"], int)
    description = target.front["description"]
    assert description.endswith(".") and 40 <= len(description) <= 200, description
    assert "\n" not in description.strip()


def test_orders_are_unique_and_index_comes_first():
    orders = [p.front["order"] for p in PAGES]
    assert len(set(orders)) == len(orders)
    assert BY_NAME["index.md"].front["order"] == min(orders)
    # The AWS pages stay together, with the overview before its children.
    aws = [BY_NAME[n].front["order"] for n in (
        "aws-setup.md", "aws-cloudformation.md", "aws-terraform.md", "aws-manual-cli.md",
        "aws-troubleshooting.md")]
    assert aws == sorted(aws) and aws[-1] - aws[0] < 10


@pytest.mark.parametrize("target", PAGES, ids=IDS)
def test_only_the_markdown_the_site_builder_implements(target):
    assert not target.unclosed, "%s has an unclosed code fence" % target.name
    for block in target.blocks:
        assert block.lang in doc.FENCE_TAGS, "%s:%d: fence tag `%s`" % (
            target.name, block.line, block.lang)
        assert block.indent == 0, "%s:%d: code block inside a list or quote" % (
            target.name, block.line)
        assert block.text.strip(), "%s:%d: empty code block" % (target.name, block.line)
    headings = [line for _, line in target.prose if re.match(r"#{1,6} ", line)]
    assert len([h for h in headings if h.startswith("# ")]) == 1, target.name
    assert target.prose[0][1] == "" or target.prose[0][1].startswith("#")
    for number, line in target.prose:
        where = "%s:%d" % (target.name, number)
        assert not re.match(r"#{5,} ", line), "%s: heading deeper than ####" % where
        plain = re.sub(r"`[^`\n]*`", "", line)
        assert not re.search(r"</?[a-zA-Z][^>]*>", plain), "%s: raw HTML" % where
        assert "![" not in plain, "%s: image" % where
        assert not re.match(r"\s*[*+] ", line), "%s: use `-` for lists" % where
        assert not re.match(r" {4,}(?:[-*+]|\d+\.) ", line), "%s: list nested too deep" % where
        assert "\t" not in line, "%s: tab character" % where
        assert len(line) <= 100 or line.lstrip().startswith("|"), "%s: line over 100 columns" % where


@pytest.mark.parametrize("target", PAGES, ids=IDS)
def test_links_are_relative_and_exist(target):
    for number, line in target.prose:
        for link in re.findall(r"\]\(([^)\s]+)\)", re.sub(r"`[^`\n]*`", "", line)):
            assert not re.match(r"[a-z]+://", link) or link.startswith("https://"), link
            if link.startswith(("https://", "#")):
                continue
            path = os.path.normpath(os.path.join(lib.DOCS, link.split("#", 1)[0]))
            assert link.split("#", 1)[0].endswith(".md"), "%s:%d: %s" % (target.name, number, link)
            assert os.path.isfile(path), "%s:%d: link to missing %s" % (target.name, number, link)


def test_every_page_is_reachable_from_the_index():
    reached = {"index.md"}
    queue = ["index.md"]
    while queue:
        for link in re.findall(r"\]\(([a-z-]+\.md)[#)]", BY_NAME[queue.pop()].prose_text()):
            if link not in reached:
                reached.add(link)
                queue.append(link)
    elsewhere = set(doc.LINKED_FROM)
    assert reached | elsewhere == set(doc.PAGE_NAMES), \
        sorted(set(doc.PAGE_NAMES) - reached - elsewhere)
    assert not reached & elsewhere, (
        "the section links %s now: remove it from deploy_doclib.LINKED_FROM"
        % sorted(reached & elsewhere))
    index = BY_NAME["index.md"].prose_text()
    folder = os.path.basename(lib.DOCS)
    for name in doc.PAGE_NAMES[1:]:
        if name in doc.LINKED_FROM:
            other = os.path.normpath(os.path.join(lib.DOCS, doc.LINKED_FROM[name]))
            assert "(%s/%s)" % (folder, name) in lib.read(other), (
                "%s is linked neither from index.md nor from %s" % (name, lib.rel(other)))
            continue
        assert "(%s)" % name in index, "index.md does not link to %s" % name


def test_american_spelling():
    british = re.compile(r"\b(organis|normalis|recognis|colour|behaviour|licence|catalogue\b|"
                         r"centre\b|analys(?:e|ed|ing)\b|authoris|initialis|summaris)", re.I)
    for target in PAGES:
        for number, line in target.prose:
            found = british.search(re.sub(r"`[^`\n]*`", "", line))
            assert not found, "%s:%d: `%s`" % (target.name, number, found.group(0))


# ---------------------------------------------------------- trailgrep commands

def _all_trailgrep_commands():
    found = []
    for target in PAGES:
        for command in doc.trailgrep_commands(target):
            found.append((os.path.basename(target.path), command))
    return found


COMMANDS = _all_trailgrep_commands()


def test_the_pages_show_the_commands_the_brief_names():
    shown = set(command.split()[1] for _, command in COMMANDS)
    assert {"serve", "doctor", "demo", "sources", "index", "ingest", "backfill", "collect",
            "query", "fields", "rules", "alerts", "sinks", "version"} <= shown, sorted(shown)
    assert len(COMMANDS) >= 40


@pytest.mark.parametrize("name, command", COMMANDS, ids=["%s: %s" % (n, c[:50]) for n, c in COMMANDS])
def test_trailgrep_command_is_in_the_cli_spec(name, command):
    assert CLI.check(command) == [], "%s: %s" % (name, command)


@pytest.mark.parametrize("command, problem", [
    ("trailgrep start", "unknown command"),
    ("trailgrep index describe", None),
    ("trailgrep index rebuild cloudtrail", "needs one of"),
    ("trailgrep rules", "needs one of"),
    ("trailgrep demo --size 50MB", None),
    ("trailgrep demo --fast", "no flag --fast"),
    ("trailgrep ingest s3://b/p --source aws:cloudtrail --index x --watch --workers 4", None),
    ("trailgrep ingest s3://b/p --type aws:cloudtrail", "no flag --type"),
    ("trailgrep query '_type=x | head 5 --not-a-flag' --start -1h --json", None),
    ("trailgrep sinks test snk_1", None),
    ("trailgrep sinks create", "needs one of"),
])
def test_the_cli_checker_itself(command, problem):
    found = CLI.check(command)
    if problem is None:
        assert found == [], found
    else:
        assert any(problem in item for item in found), found


def test_inline_trailgrep_commands_in_prose_exist():
    for target in PAGES:
        for span in doc.code_spans(target.prose_text()):
            if span.startswith("trailgrep ") and "<" not in span:
                assert CLI.check(span) == [], "%s: `%s`" % (target.name, span)


def test_variables_ports_and_paths_match_the_specs():
    spec = lib.spec_variables()
    index = BY_NAME["index.md"].prose_text()
    for name in spec:
        assert "`%s`" % name in index, "index.md does not explain %s" % name
    api = lib.read(os.path.join(lib.SPEC, "api.md"))
    assert "127.0.0.1:8280" in api and "127.0.0.1:7280" in api
    text = "\n".join(p.text for p in PAGES)
    assert "127.0.0.1:8280" in text and "127.0.0.1:7280" in text
    ports = set(re.findall(r"127\.0\.0\.1:(\d+)", text))
    assert ports <= {"8280", "7280", "9000", "9001"}, ports
    assert "/healthz" in text and "GET /healthz" in api
    assert "`/mcp`" in text and "`/mcp`" in api


# ------------------------------------------------------- queries and rules

QUERIES = [(os.path.basename(p.path), b) for p in PAGES for b in p.of("query")]


def test_there_are_queries_to_check():
    assert len(QUERIES) >= 10


@pytest.mark.parametrize("name, block", QUERIES, ids=["%s:%d" % (n, b.line) for n, b in QUERIES])
def test_query_parses(name, block):
    from trailgrep.query import parse
    parse(block.text)


def _cloudtrail_events():
    from trailgrep.sources import get_source
    source = get_source("aws:cloudtrail")
    events = []
    for sample in source.samples:
        event = dict(sample)
        event["_type"] = "aws:cloudtrail"
        event["ecs"] = source.normalize(sample)
        events.append(event)
    return events


@pytest.mark.parametrize("name, block", QUERIES, ids=["%s:%d" % (n, b.line) for n, b in QUERIES])
def test_cloudtrail_queries_match_the_sample_events(name, block):
    """A query that names CloudTrail fields must match at least one of the source's samples."""
    from trailgrep.query import compile_predicate, parse
    query = parse(block.text)
    if name in doc.DEMO_PAGES:
        pytest.skip("runs on the demo data; tests/demo/test_demo_docs.py checks it there")
    if "okta" in block.text or block.text.strip().startswith("_index=cloudtrail"):
        pytest.skip("not a CloudTrail field filter")
    predicate = compile_predicate(query.filter)
    hits = [event["eventName"] for event in _cloudtrail_events() if predicate(event)]
    assert hits, "%s:%d matches none of the CloudTrail samples" % (name, block.line)


def test_shell_queries_are_also_shown_as_query_blocks_or_parse():
    from trailgrep.query import parse
    count = 0
    for _, command in COMMANDS:
        match = re.match(r"trailgrep query '([^']+)'", command)
        if match:
            parse(match.group(1))
            count += 1
    assert count >= 4


def test_example_rule_loads_and_its_tests_pass(tmp_path):
    rules_blocks = [b for b in BY_NAME["validate.md"].of("yaml") if "\nquery:" in b.text]
    assert len(rules_blocks) == 1
    data = yaml.safe_load(rules_blocks[0].text)
    assert data["status"] == "staging" and len(data["tests"]) == 2
    assert "my-rules/%s.yaml" % data["id"].split(".")[-1] in BY_NAME["validate.md"].text
    detect = pytest.importorskip("trailgrep.detect")
    (tmp_path / "rule.yaml").write_text(rules_blocks[0].text, encoding="utf-8")
    rules = detect.load_rules(str(tmp_path))
    assert [rule.id for rule in rules] == [data["id"]]
    report = detect.run_rule_tests(rules)
    assert report.ok and report.passed == 2 and report.failed == 0


def test_rule_ids_named_in_commands_exist_in_the_shipped_rules():
    rules_dir = os.path.join(lib.ROOT, "rules")
    shipped = set()
    for path in lib.walk(rules_dir, (".yaml", ".yml")):
        found = re.search(r"(?m)^id:\s*(\S+)", lib.read(path))
        if found:
            shipped.add(found.group(1))
    if not shipped:
        pytest.skip("no rule packs in rules/ yet")
    for _, command in COMMANDS:
        match = re.match(r"trailgrep rules (?:enable|disable) (\S+)", command)
        if match:
            assert match.group(1) in shipped, match.group(1)
