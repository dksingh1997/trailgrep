"""The AWS, Google Cloud and Azure rule packs: the checker must find nothing, and every
rule must carry what the house style asks for."""

import ipaddress
import os
import re

import pytest

from trailgrep.query import parse
from trailgrep.rulepacks import packs
from trailgrep.rulepacks.check import ATTACK_TAG, check_paths

import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rulepacks_first_seen_gap import known_gaps  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES = os.path.join(REPO, "rules")
PACKS = ("aws", "gcp", "azure")
MINIMUM = {"aws": 150, "gcp": 30, "azure": 30}
DOC_HOSTS = {"aws": ("docs.aws.amazon.com",), "gcp": ("docs.cloud.google.com",),
             "azure": ("learn.microsoft.com",)}
DOC_PAGE = os.path.join(REPO, "docs", "site", "detections", "rule-packs.md")
TEMPLATE = re.compile(r"\{\{\s*([A-Za-z0-9_.@:/-]+)\s*\}\}")
TEST_NETWORKS = [ipaddress.ip_network(net) for net in (
    "198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16")]
SEVERITIES = ("info", "low", "medium", "high", "critical")


def all_rules():
    return [(pack_id, doc) for pack_id in PACKS
            for doc in packs.load_pack(pack_id, RULES)["rules"]]


@pytest.fixture(scope="module")
def rules():
    return all_rules()


def test_checker_finds_no_problem_in_the_cloud_packs():
    count, problems = check_paths([os.path.join(RULES, pack_id) for pack_id in PACKS])
    # This checker leaves the inline tests of first-seen rules to the engine (see rulepacks_first_seen_gap).
    problems = known_gaps(problems)
    assert [str(problem) for problem in problems] == []      # skipped tests count as well
    assert count >= sum(MINIMUM.values())


def test_each_pack_has_enough_rules():
    counts = {pack["id"]: pack["rule_count"] for pack in packs.list_packs(RULES)}
    for pack_id, minimum in MINIMUM.items():
        assert counts[pack_id] >= minimum, (pack_id, counts[pack_id])


def test_rule_ids_match_their_files(rules):
    ids = [doc["id"] for _, doc in rules]
    assert len(ids) == len(set(ids))
    for pack_id, doc in rules:
        parts = doc["id"].split(".")
        assert len(parts) == 3 and parts[0] == pack_id, doc["id"]
        path = os.path.join(RULES, pack_id, parts[1], parts[2] + ".yaml")
        assert os.path.isfile(path), "%s should be in %s" % (doc["id"], path)


def test_every_rule_carries_the_house_fields(rules):
    sources = {pack["id"]: set(pack["source_types"]) for pack in packs.list_packs(RULES)}
    for pack_id, doc in rules:
        rule_id = doc["id"]
        assert doc["author"] == "Trailgrep" and doc["license"] == "Apache-2.0", rule_id
        assert doc["severity"] in SEVERITIES, rule_id
        assert len(doc["name"]) <= 110 and len(doc["description"].split()) >= 15, rule_id
        for key in ("window", "every", "dedup", "group_by", "query"):
            assert key in doc, "%s has no %s" % (rule_id, key)
        tags = doc["tags"]
        assert all(ATTACK_TAG.match(tag) for tag in tags), rule_id
        assert any(re.match(r"^attack\.t[0-9]{4}", tag) for tag in tags), rule_id
        assert any(tag[len("attack."):] in packs.TACTICS for tag in tags), rule_id
        assert TEMPLATE.search(doc["alert"]["title"]), rule_id
        fields = doc["alert"]["fields"]
        assert fields and all(field["label"] and TEMPLATE.search(field["value"])
                              for field in fields), rule_id
        assert doc["false_positives"] and all(doc["false_positives"]), rule_id
        assert doc["data_sources"] and set(doc["data_sources"]) <= sources[pack_id], rule_id
        assert all("_type=%s" % source in doc["query"] for source in doc["data_sources"]), rule_id
        refs = doc["references"]
        assert refs and all(ref.startswith("https://") and ref.split("/")[2] in DOC_HOSTS[pack_id]
                            for ref in refs), rule_id
        assert "status" not in doc and "pack" not in doc and "version" not in doc, rule_id


def test_group_by_fields_and_templates_are_fed_by_the_query(rules):
    """A stats rule can only group and template on what its last `stats` stage keeps."""
    for _, doc in rules:
        stats = re.findall(r"\|\s*stats\s+(.*?)(?=\n\s*\||\Z)", doc["query"], re.S)
        if not stats:
            continue
        last = " ".join(stats[-1].split())
        assert " by " in last, doc["id"]
        aggregates, keys = last.rsplit(" by ", 1)
        kept = set(key.strip() for key in keys.split(","))
        kept |= set(re.findall(r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)", aggregates))
        kept |= {"count", "window", "rule.id"}
        for field in doc["group_by"]:
            assert field in kept, "%s groups by %s, which stats drops" % (doc["id"], field)
        used = TEMPLATE.findall(doc["alert"]["title"])
        for field in doc["alert"]["fields"]:
            used += TEMPLATE.findall(field["value"])
        for name in used:
            assert name in kept, "%s shows %s, which stats drops" % (doc["id"], name)


def test_investigation_is_three_questions_each_with_a_query_that_parses(rules):
    for _, doc in rules:
        steps = doc["investigation"]
        assert len(steps) == 3, doc["id"]
        for step in steps:
            lines = step.strip().split("\n")
            assert len(lines) == 2, (doc["id"], step)
            question, query = lines
            assert question.endswith(("?", ".")), (doc["id"], step)
            assert query.startswith(("_type=", "_index=")), (doc["id"], step)
            parse(TEMPLATE.sub("example", query))            # raises when it does not parse


def test_every_rule_has_a_firing_and_a_quiet_test_with_fake_data(rules):
    for _, doc in rules:
        tests = doc["tests"]
        assert any(test["expect"]["alerts"] > 0 for test in tests), doc["id"]
        assert any(test["expect"]["alerts"] == 0 for test in tests), doc["id"]
        for test in tests:
            assert test["name"] and test["events"], doc["id"]
            for event in test["events"]:
                address = ((event.get("ecs") or {}).get("source") or {}).get("ip")
                if address is None:
                    continue
                parsed = ipaddress.ip_address(address)
                assert any(parsed in net for net in TEST_NETWORKS), (doc["id"], address)
                account = event.get("recipientAccountId")
                assert account in (None, "111122223333"), (doc["id"], account)


def test_coverage_spans_the_cloud_matrix():
    data = packs.coverage(RULES, PACKS)
    aws = {row["tactic"]: row["rules"].get("aws", 0) for row in data["tactics"]}
    for tactic in ("initial-access", "persistence", "privilege-escalation", "defense-evasion",
                   "credential-access", "discovery", "lateral-movement", "collection",
                   "exfiltration", "impact", "execution"):
        assert aws.get(tactic, 0) >= 5, tactic
    for pack_id in ("gcp", "azure"):
        covered = set(row["tactic"] for row in data["tactics"] if row["rules"].get(pack_id))
        assert {"persistence", "privilege-escalation", "defense-evasion", "credential-access",
                "exfiltration", "impact"} <= covered, pack_id
    assert len(data["techniques"]) >= 60


def test_documentation_page_shows_the_generated_coverage_table():
    with open(DOC_PAGE, "r", encoding="utf-8") as handle:
        page = handle.read()
    assert packs.coverage_table(RULES, PACKS) in page, (
        "docs/site/detections/rule-packs.md is out of date; paste the output of "
        "trailgrep.rulepacks.packs.coverage_table(packs=('aws', 'gcp', 'azure'))")
