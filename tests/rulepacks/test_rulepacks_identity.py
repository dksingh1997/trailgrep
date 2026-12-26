"""The identity and SaaS rule packs (Okta, GitHub, Google Workspace, Entra ID, Microsoft 365,
Slack, Atlassian, 1Password, Duo, Auth0, GitLab, Snowflake and the `saas` pack): the checker
must find nothing, every rule must carry what the house style asks for, and every inline
test must pass in the detection engine as well."""

import ipaddress
import os
import re

import pytest
import yaml

from trailgrep.core.flatten import iter_leaves
from trailgrep.query import parse
from trailgrep.rulepacks import packs
from trailgrep.rulepacks.check import ATTACK_TAG, check_paths
from trailgrep.sources import get_source, load_builtin

import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rulepacks_first_seen_gap import known_gaps  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES = os.path.join(REPO, "rules")
PACKS = ("okta", "github", "google-workspace", "entra", "m365", "slack", "atlassian",
         "onepassword", "duo", "auth0", "gitlab", "snowflake", "saas")
MINIMUM = {"okta": 45, "github": 35, "google-workspace": 35}
PACK_KEYS = {"id", "name", "description", "version", "source_types", "maintainer"}
SEVERITIES = ("info", "low", "medium", "high", "critical")
TEMPLATE = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")
BUILT_IN = ("rule.id", "rule.name", "rule.severity", "count", "window")
DOC_HOSTS = {
    "developer.okta.com", "help.okta.com", "docs.github.com", "developers.google.com",
    "support.google.com", "knowledge.workspace.google.com", "learn.microsoft.com",
    "docs.slack.dev", "support.atlassian.com", "developer.atlassian.com", "www.1password.dev",
    "duo.com", "auth0.com", "docs.gitlab.com", "docs.snowflake.com", "developers.openai.com",
    "tailscale.com",
}
# What the brief asks the packs to cover; each rule carries one of these next to its
# ATT&CK tags.
THEMES = {"account-takeover": 60, "privilege-change": 40, "idp-tampering": 25,
          "oauth-abuse": 10, "data-exposure": 30, "audit-tampering": 10,
          "offboarding-gap": 8, "ai-admin-change": 8}
TEST_NETWORKS = [ipaddress.ip_network(net) for net in (
    "198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16")]
ADDRESS = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[a-z]{2,})")
FAKE_DOMAIN = re.compile(r"(^|\.)example\.(com|net|org)$|^example-[a-z0-9-]+\.iam\.gserviceaccount\.com$")
# Rules of these packs that the correlation pack names; their ids and group fields are a
# contract with it.
NAMED_ELSEWHERE = {
    "github.deploy-key-added": ["repo"],
    "github.token-used-from-two-countries": ["hashed_token", "actor"],
    "github.bulk-repository-clone": ["actor"],
    "okta.impossible-travel": ["actor.alternateId"],
    "okta.mfa-push-denied-then-approved": ["actor.alternateId"],
}


def folders():
    return [os.path.join(RULES, pack_id) for pack_id in PACKS]


def all_rules():
    return [(pack_id, doc) for pack_id in PACKS
            for doc in packs.load_pack(pack_id, RULES)["rules"]]


@pytest.fixture(scope="module")
def rules():
    return all_rules()


@pytest.fixture(scope="module")
def query_rules(rules):
    return [(pack_id, doc) for pack_id, doc in rules if doc.get("type") != "correlation"]


def is_engine_rule(doc):
    """Rules the plain checker validates but cannot run: correlation, `let`, subqueries."""
    return doc.get("type") == "correlation" or "{{" in doc["query"] \
        or bool(parse(doc["query"]).lets)


# ------------------------------------------------------------------------------ the checker

def test_checker_finds_no_problem_in_the_identity_packs(rules):
    count, problems = check_paths(folders())
    # This checker leaves the inline tests of first-seen rules to the engine (see rulepacks_first_seen_gap).
    problems = known_gaps(problems)
    assert [str(problem) for problem in problems if not problem.skipped] == []
    assert count == len(rules)
    # The only tests the checker may skip are those of rules it cannot run in memory; the
    # detection engine runs them in test_every_inline_test_passes_in_the_detection_engine.
    skipped = set(problem.path for problem in problems if problem.skipped)
    wanted = set(os.path.join(RULES, pack_id, doc["id"][len(pack_id) + 1:] + ".yaml")
                 for pack_id, doc in rules if is_engine_rule(doc))
    assert skipped == wanted


def test_each_pack_has_enough_rules():
    counts = {pack["id"]: pack["rule_count"] for pack in packs.list_packs(RULES)}
    assert all(counts.get(pack_id, 0) > 0 for pack_id in PACKS), counts
    assert sum(counts[pack_id] for pack_id in PACKS) >= 200
    for pack_id, minimum in MINIMUM.items():
        assert counts[pack_id] >= minimum, (pack_id, counts[pack_id])
    assert counts["entra"] + counts["m365"] >= 40


# ---------------------------------------------------------------------------------- packs

def test_pack_files_have_the_agreed_keys_and_known_source_types():
    load_builtin()
    for pack_id in PACKS:
        with open(os.path.join(RULES, pack_id, "pack.yaml"), encoding="utf-8") as handle:
            doc = yaml.safe_load(handle)
        assert set(doc) == PACK_KEYS, pack_id
        assert doc["id"] == pack_id and doc["version"] == 1 and doc["maintainer"] == "Trailgrep"
        assert doc["name"] and len(doc["description"].split()) >= 20, pack_id
        assert doc["source_types"], pack_id
        for source in doc["source_types"]:
            assert get_source(source) is not None, "%s lists unknown source %s" % (pack_id, source)


def test_rule_ids_are_unique_and_match_their_files(rules):
    ids = [doc["id"] for _, doc in rules]
    assert len(ids) == len(set(ids))
    for pack_id, doc in rules:
        assert doc["id"].startswith(pack_id + "."), doc["id"]
        path = os.path.join(RULES, pack_id, doc["id"][len(pack_id) + 1:] + ".yaml")
        assert os.path.isfile(path), "%s should be in %s" % (doc["id"], path)


def test_rules_that_other_packs_name_keep_their_ids_and_groups(rules):
    by_id = {doc["id"]: doc for _, doc in rules}
    for rule_id, group_by in NAMED_ELSEWHERE.items():
        assert rule_id in by_id, rule_id
        assert by_id[rule_id]["group_by"] == group_by, rule_id


# ------------------------------------------------------------------------------ house style

def test_every_rule_carries_the_house_fields(rules):
    sources = {pack["id"]: set(pack["source_types"]) for pack in packs.list_packs(RULES)}
    for pack_id, doc in rules:
        rule_id = doc["id"]
        assert doc["author"] == "Trailgrep" and doc["license"] == "Apache-2.0", rule_id
        assert doc["severity"] in SEVERITIES, rule_id
        assert doc["name"] and len(doc["name"]) <= 110, rule_id
        assert len(doc["description"].split()) >= 15, rule_id
        tags = doc["tags"]
        assert all(ATTACK_TAG.match(tag) for tag in tags if tag.startswith("attack.")), rule_id
        assert any(re.match(r"^attack\.t[0-9]{4}", tag) for tag in tags), rule_id
        assert any(tag[len("attack."):] in packs.TACTICS for tag in tags), rule_id
        assert TEMPLATE.search(doc["alert"]["title"]), rule_id
        fields = doc["alert"]["fields"]
        assert fields and all(field["label"] and TEMPLATE.search(field["value"])
                              for field in fields), rule_id
        assert doc["false_positives"] and all(doc["false_positives"]), rule_id
        refs = doc["references"]
        assert refs and all(ref.startswith("https://") and ref.split("/")[2] in DOC_HOSTS
                            for ref in refs), rule_id
        assert doc["dedup"], rule_id
        if doc.get("type") == "correlation":
            assert doc["entity"] and doc["within"], rule_id
            continue
        for key in ("query", "window", "every"):
            assert doc.get(key), "%s has no %s" % (rule_id, key)
        assert doc["data_sources"] and set(doc["data_sources"]) <= sources[pack_id], rule_id
        assert all("_type=" in doc["query"] and source in doc["query"]
                   for source in doc["data_sources"]), rule_id


def test_investigation_gives_three_queries_that_parse(rules):
    for _, doc in rules:
        steps = doc["investigation"]
        assert len(steps) >= 3, doc["id"]
        for step in steps[:3]:
            assert "_type=" in step, (doc["id"], step)
            question, query = step.split("_type=", 1)
            assert question.strip().endswith(":"), (doc["id"], step)
            parse("_type=" + query)                           # raises when it does not parse


def test_the_themes_of_the_brief_are_covered(rules):
    counts = {}
    for _, doc in rules:
        for tag in doc["tags"]:
            counts[tag] = counts.get(tag, 0) + 1
    for theme, minimum in THEMES.items():
        assert counts.get(theme, 0) >= minimum, (theme, counts.get(theme, 0))
    data = packs.coverage(RULES, PACKS)
    for pack_id in ("okta", "github", "google-workspace", "entra", "m365"):
        covered = set(row["tactic"] for row in data["tactics"] if row["rules"].get(pack_id))
        assert {"persistence", "defense-evasion", "credential-access"} <= covered, pack_id
    assert len(data["techniques"]) >= 60


# ------------------------------------------------------------------------------ inline tests

def leaves(value):
    if isinstance(value, dict):
        for item in value.values():
            for leaf in leaves(item):
                yield leaf
    elif isinstance(value, list):
        for item in value:
            for leaf in leaves(item):
                yield leaf
    else:
        yield value


def test_every_rule_has_a_firing_and_a_quiet_test_with_fake_data(rules):
    sources = {pack["id"]: set(pack["source_types"]) for pack in packs.list_packs(RULES)}
    for pack_id, doc in rules:
        tests = doc["tests"]
        assert any(test["expect"]["alerts"] > 0 for test in tests), doc["id"]
        assert any(test["expect"]["alerts"] == 0 for test in tests), doc["id"]
        for test in tests:
            assert test["name"] and test["events"], doc["id"]
            for event in test["events"]:
                assert event["_time"] and event["_type"] in sources[pack_id], doc["id"]
                for leaf in leaves(event):
                    if not isinstance(leaf, str):
                        continue
                    if ADDRESS.match(leaf):
                        parsed = ipaddress.ip_address(leaf)
                        assert any(parsed in net for net in TEST_NETWORKS), (doc["id"], leaf)
                    for domain in EMAIL.findall(leaf):
                        assert FAKE_DOMAIN.search(domain.lower()), (doc["id"], leaf)


def test_every_inline_test_passes_in_the_detection_engine(rules):
    """Also runs what the checker skips: rules with `let` or a subquery, and the
    correlation rules, whose raw test events go through their member rules first."""
    check = pytest.importorskip("trailgrep.detect.check")
    loaded, errors, report = check.check(folders(), strict=True)
    assert [str(error) for error in errors] == []
    assert [str(result) for result in report.failures()] == []
    assert len(loaded) == len(rules)
    assert len(report.results) == sum(len(doc["tests"]) for _, doc in rules)
    engine_rules = [doc["id"] for _, doc in rules if is_engine_rule(doc)]
    assert len(engine_rules) >= 5
    for rule_id in engine_rules:
        results = report.for_rule(rule_id)
        assert len(results) >= 2 and all(result.passed for result in results), rule_id


@pytest.mark.parametrize("pack_id", PACKS)
def test_pack_installs_and_every_stored_rule_loads(tmp_path, pack_id):
    detect_rules = pytest.importorskip("trailgrep.detect.rules")
    testing = pytest.importorskip("trailgrep.api.testing")
    app = testing.FakeApp(tmp_path)
    result = packs.install_pack(app.store, pack_id, root=RULES)
    assert result["errors"] == [] and result["changed"] == []
    stored = list(app.store.list_all("rules"))
    assert len(result["created"]) == len(stored) == packs.load_pack(pack_id, RULES)["rule_count"]
    for record in stored:
        loaded = detect_rules.validate_rule(dict(record.body))
        assert loaded.id == record.id and loaded.status == "staging"
    status = {entry["id"]: entry for entry in packs.pack_status(app.store, RULES)}[pack_id]
    assert status["status"] == "installed"


def value_at(record, path):
    if record.get(path) is not None:
        return record[path]
    found = [leaf for name, leaf in iter_leaves(record) if name == path and leaf is not None]
    return found[0] if found else None


def test_group_fields_and_templates_are_filled_by_the_first_firing_test(query_rules):
    """An alert that shows `{{ field }}` or groups by a field needs the query to keep it.
    The first firing test of each rule is run and its first result row is looked at."""
    detect_rules = pytest.importorskip("trailgrep.detect.rules")
    testing = pytest.importorskip("trailgrep.detect.testing")
    from trailgrep.core.timeutil import epoch_seconds, parse_rfc3339

    for pack_id, doc in query_rules:
        path = os.path.join(RULES, pack_id, doc["id"][len(pack_id) + 1:] + ".yaml")
        rule = detect_rules.load_rule_file(path)
        test = next(test for test in doc["tests"] if test["expect"]["alerts"] > 0)
        now = float(epoch_seconds(parse_rfc3339(test["now"])))
        fired = testing.fire(rule, [dict(event) for event in test["events"]], now)
        assert fired, doc["id"]
        row = fired[0][1][0]
        used = TEMPLATE.findall(doc["alert"]["title"])
        for field in doc["alert"]["fields"]:
            used += TEMPLATE.findall(field["value"])
        for name in list(doc.get("group_by") or []) + [n for n in used if n not in BUILT_IN]:
            assert value_at(row, name) is not None, \
                "%s: %s is empty in test %r" % (doc["id"], name, test["name"])
