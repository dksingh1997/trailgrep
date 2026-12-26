"""The Kubernetes, endpoint, network, email, cloud security tool, cross-source and
correlation rule packs.

The checker must find nothing in them, every rule must carry what the house style asks
for, and every correlation rule must really join its member rules: the last tests feed the
members' own test events through the detection engine and expect the chain to fire.
"""

import collections
import copy
import ipaddress
import os
import re
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from trailgrep.query import parse
from trailgrep.rulepacks.check import ATTACK_TAG, check_paths, rule_files

import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rulepacks_first_seen_gap import known_gaps  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES = os.path.join(REPO, "rules")
#: folder -> (fewest rules it must hold, what every rule id in it starts with)
FOLDERS = collections.OrderedDict([
    ("kubernetes", (45, "k8s.")),
    ("endpoint", (50, "endpoint.")),
    ("network", (45, "network.")),
    # Nine since the six Exchange Online rules moved out: the `m365` pack has them.
    ("email", (9, "email.")),
    ("cloud-security-tools", (10, "cloudsec.")),
    ("cross-source", (15, "cross.")),
    ("correlation", (15, "correlation.")),
])
TOTAL = 180
SEVERITIES = ("info", "low", "medium", "high", "critical")
TEMPLATE = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")
TECHNIQUE = re.compile(r"^attack\.t[0-9]{4}(\.[0-9]{3})?$")
ADDRESS = re.compile(r"(?<![\w./-])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.-])")
TEST_NETWORKS = [ipaddress.ip_network(net) for net in (
    "198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/32")]
#: Correlation members whose `group_by` does not hold the entity field. The engine then
#: reads the entity from the member's sample events, which carry the `ecs` block.
SAMPLE_JOINS = frozenset([
    ("okta.mfa-push-denied-then-approved", "ecs.user.email"),
    ("okta.impossible-travel", "ecs.user.email"),
    ("cross.cloud.long-lived-credential-created", "ecs.user.email"),
    ("cross.cloud.console-sign-in", "ecs.user.email"),
])
STAMP = "%Y-%m-%dT%H:%M:%SZ"
SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _read(path):
    with open(path, encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _folder(name):
    return os.path.join(RULES, name)


@pytest.fixture(scope="module")
def mine():
    """[(folder, path, rule document)] for every rule file in the seven folders."""
    return [(name, path, _read(path)) for name in FOLDERS for path in rule_files([_folder(name)])]


@pytest.fixture(scope="module")
def everything():
    """[(path, rule document)] for every rule file below `rules/`, whoever wrote it."""
    found = []
    for path in rule_files([RULES]):
        try:
            doc = _read(path)
        except yaml.YAMLError:
            continue
        if isinstance(doc, dict) and isinstance(doc.get("id"), str):
            found.append((path, doc))
    return found


@pytest.fixture(scope="module")
def shipped(everything):
    """Rule id -> document for every rule below `rules/`."""
    return dict((doc["id"], doc) for _, doc in everything)


def _members(doc):
    """Every rule a correlation rule names; an entry may be `a | b`."""
    if doc.get("sequence"):
        entries = list(doc["sequence"])
    elif doc.get("all_of"):
        entries = list(doc["all_of"])
    else:
        entries = list((doc.get("any_of") or {}).get("rules") or [])
    return [name.strip() for entry in entries for name in str(entry).split("|")]


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            for text in _strings(item):
                yield text
    elif isinstance(value, list):
        for item in value:
            for text in _strings(item):
                yield text


# ------------------------------------------------------------------- checker and counts

def test_checker_finds_no_problem_and_skips_only_what_it_cannot_run(mine):
    count, problems = check_paths([_folder(name) for name in FOLDERS])
    # This checker leaves the inline tests of first-seen rules to the engine (see rulepacks_first_seen_gap).
    problems = known_gaps(problems)
    assert [str(problem) for problem in problems if not problem.skipped] == []
    assert count == len(mine) >= TOTAL
    # The checker cannot run correlation rules or rules that read a lookup table; the
    # engine tests below run those. Nothing else may be skipped.
    may_skip = set(path for _, path, doc in mine
                   if doc.get("type") == "correlation" or "lookuptable(" in doc.get("query", ""))
    assert set(problem.path for problem in problems if problem.skipped) <= may_skip


def test_each_folder_has_enough_rules(mine):
    counts = collections.Counter(name for name, _, _ in mine)
    for name, (minimum, _) in FOLDERS.items():
        assert counts[name] >= minimum, (name, counts[name])
    assert sum(counts.values()) >= TOTAL


def test_every_folder_has_a_pack_file():
    seen = set()
    for name in FOLDERS:
        pack = _read(os.path.join(_folder(name), "pack.yaml"))
        assert set(pack) >= {"id", "name", "description", "version", "source_types",
                             "maintainer"}, name
        assert pack["id"] == name and pack["id"] not in seen
        seen.add(pack["id"])
        assert pack["version"] == 1 and pack["maintainer"] == "Trailgrep"
        assert len(pack["description"].split()) >= 15
        assert isinstance(pack["source_types"], list) and pack["source_types"]


def test_packs_load_through_the_pack_loader(mine):
    packs = pytest.importorskip("trailgrep.rulepacks.packs")
    counts = collections.Counter(name for name, _, _ in mine)
    for name in FOLDERS:
        pack = packs.load_pack(name, RULES)
        assert pack["rule_count"] == len(pack["rules"]) == counts[name]


def test_rule_ids_are_unique_and_named_after_their_pack(mine, everything):
    ids = [doc["id"] for _, _, doc in mine]
    assert len(ids) == len(set(ids))
    for name, path, doc in mine:
        assert doc["id"].startswith(FOLDERS[name][1]), path
    everywhere = collections.Counter(doc["id"] for _, doc in everything)   # other packs too
    assert [rule_id for rule_id in ids if everywhere[rule_id] != 1] == []


# --------------------------------------------------------------------------- house style

def test_rules_carry_what_the_house_style_asks_for(mine):
    for _, path, doc in mine:
        for key in ("id", "name", "description", "severity", "dedup", "tags", "alert",
                    "false_positives", "investigation", "references", "author", "license",
                    "tests"):
            assert doc.get(key), (path, key)
        if doc.get("type") == "correlation":
            assert doc.get("entity") and doc.get("within") and len(_members(doc)) >= 2, path
            assert "{{ %s }}" % doc["entity"] in doc["alert"]["title"], path
        else:
            for key in ("query", "window", "every", "group_by"):
                assert doc.get(key), (path, key)
        assert doc["severity"] in SEVERITIES, path
        assert doc["author"] == "Trailgrep" and doc["license"] == "Apache-2.0", path
        assert len(doc["description"].split()) >= 20, path          # says why it matters
        assert all(ATTACK_TAG.match(tag) for tag in doc["tags"]), path
        assert any(TECHNIQUE.match(tag) for tag in doc["tags"]), path
        assert any(not TECHNIQUE.match(tag) for tag in doc["tags"]), path   # a tactic
        alert = doc["alert"]
        assert alert.get("title") and alert.get("fields"), path
        texts = [alert["title"]] + [field["value"] for field in alert["fields"]]
        assert all(field.get("label") and field.get("value") for field in alert["fields"]), path
        assert any(TEMPLATE.search(text) for text in texts), path
        assert all(ref.startswith("https://") for ref in doc["references"]), path
        expected = [test["expect"]["alerts"] for test in doc["tests"]]
        assert any(expected) and not all(expected), path        # one firing, one quiet
        assert all(test.get("name") and test.get("now") and "events" in test
                   for test in doc["tests"]), path


def test_investigation_gives_three_queries_that_parse(mine):
    for _, path, doc in mine:
        steps = doc["investigation"]
        assert len(steps) == 3, path
        for step in steps:
            purpose, _, query = step.partition(": ")
            assert purpose and query, (path, step)
            parse(TEMPLATE.sub("x", query))                      # raises on a bad query


def test_test_events_stay_inside_documentation_and_private_ranges(mine):
    stray = set()
    for _, path, doc in mine:
        for text in _strings(doc["tests"]):
            for found in ADDRESS.findall(text):
                try:
                    address = ipaddress.ip_address(found)
                except ValueError:
                    continue
                if not any(address in net for net in TEST_NETWORKS):
                    stray.add((os.path.relpath(path, RULES), found))
    assert sorted(stray) == []


# ---------------------------------------------------------------------------- the engine

def _engine():
    rules = pytest.importorskip("trailgrep.detect.rules")
    testing = pytest.importorskip("trailgrep.detect.testing")
    return rules.validate_rule, testing


def test_every_rule_loads_and_every_inline_test_passes_in_the_engine(mine):
    """The engine's own test runner, which also runs what the checker skips: rules that
    read lookup tables (with the test's `lookups`) and the correlation rules."""
    validate_rule, testing = _engine()
    loaded = [validate_rule(copy.deepcopy(doc)) for _, _, doc in mine]
    report = testing.run_rule_tests(loaded)
    failed = ["%s / %s: %s" % (result.rule_id, result.name, result.message)
              for result in report.results if not result.passed]
    assert failed == []
    assert len(report.results) == sum(len(doc["tests"]) for _, _, doc in mine)


def test_correlation_members_exist_and_are_keyed_by_the_entity(mine, shipped):
    problems = []
    for name, _, doc in mine:
        if name != "correlation":
            continue
        for member in _members(doc):
            if member not in shipped:
                problems.append("%s: no rule %s" % (doc["id"], member))
                continue
            other = shipped[member]
            keys = [other.get("entity")] if other.get("type") == "correlation" \
                else list(other.get("group_by") or [])
            if doc["entity"] not in keys and (member, doc["entity"]) not in SAMPLE_JOINS:
                problems.append("%s: %s is grouped by %s, not by %s"
                                % (doc["id"], member, keys, doc["entity"]))
    assert problems == []


def _moment(text):
    return datetime.strptime(text[:19] + "Z", STAMP).replace(tzinfo=timezone.utc)


def _span(text):
    return int(text[:-1]) * SECONDS[text[-1]]


def _ingested(event):
    """The event with the `ecs` block its source definition computes at ingest, for test
    events that were written without one."""
    from trailgrep.sources import get_source
    source = get_source(event.get("_type")) if "ecs" not in event else None
    if source is None or source.normalize is None:
        return event
    raw = dict((key, value) for key, value in event.items() if key not in ("_time", "_type"))
    normal = source.normalize(copy.deepcopy(raw))
    return dict(event, ecs=normal) if normal else event


def _swapped(value, old, new):
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, list):
        return [_swapped(item, old, new) for item in value]
    if isinstance(value, dict):
        return dict((key, _swapped(item, old, new)) for key, item in value.items())
    return value


def _entity_of(entity, doc, validate_rule, testing):
    """(entity value, test) from the first firing test of a member rule: the member's
    events go through the engine and a one-member correlation rule reads the value back."""
    probe = validate_rule({"id": "probe.join", "type": "correlation", "name": "Join probe",
                           "description": "Reads back the entity of one member rule.",
                           "severity": "low", "entity": entity, "within": "30d",
                           "any_of": {"count": 1, "rules": [doc["id"]]},
                           "alert": {"title": "probe"}})
    member = validate_rule(copy.deepcopy(doc))
    for test in doc.get("tests") or []:
        if not test["expect"].get("alerts"):
            continue
        trial = {"name": "join", "expect": {"alerts": 1},
                 "now": (_moment(test["now"]) + timedelta(minutes=30)).strftime(STAMP),
                 "events": [_ingested(event) for event in test["events"]]}
        if test.get("lookups"):
            trial["lookups"] = test["lookups"]
        result = testing.run_rule_test(probe, trial, 0, {probe.id: probe, member.id: member})
        if result.groups:
            return result.groups[0], test
    return None, None


def test_every_member_gives_a_value_for_the_entity_of_its_correlation_rule(mine, shipped):
    validate_rule, testing = _engine()
    silent = []
    pairs = sorted(set((member, doc["entity"]) for name, _, doc in mine if name == "correlation"
                       for member in _members(doc) if member in shipped))
    assert len(pairs) >= 100
    for member, entity in pairs:
        value, _ = _entity_of(entity, shipped[member], validate_rule, testing)
        if not value:
            silent.append("%s gives no %s" % (member, entity))
    assert silent == []


def test_every_correlation_rule_fires_end_to_end_on_the_events_of_its_members(mine, shipped):
    """For each correlation rule: take the first firing test of each member (of the first
    `count` members for `any_of`), rewrite the entity value so that all of them concern
    the same account, host or address, put them in order in time, and run the lot through
    the member rules and then the correlation rule."""
    validate_rule, testing = _engine()
    now = _moment("2026-12-21T12:00:00Z")
    failed = []
    ran = 0
    for name, _, doc in mine:
        if name != "correlation" or any(member not in shipped for member in _members(doc)):
            continue
        used = _members(doc)
        if doc.get("any_of"):
            used = used[:doc["any_of"]["count"]]
        gap = max(_span(shipped[member].get("window", "5m")) for member in used) + 300
        events, lookups, first = [], {}, None
        for number, member in enumerate(used):
            value, test = _entity_of(doc["entity"], shipped[member], validate_rule, testing)
            assert value, (doc["id"], member)
            first = value if first is None else first
            shift = now - timedelta(seconds=900 + (len(used) - 1 - number) * gap) \
                - _moment(test["now"])
            for event in _swapped([_ingested(event) for event in test["events"]], value, first):
                moved = (_moment(event["_time"]) + shift).strftime(STAMP)
                events.append(dict(event, _time=moved))
            lookups.update(test.get("lookups") or {})
        trial = {"name": "end to end", "now": now.strftime(STAMP), "events": events,
                 "expect": {"alerts": 1, "groups": [first]}}
        if lookups:
            trial["lookups"] = lookups
        loaded = dict((member, validate_rule(copy.deepcopy(shipped[member])))
                      for member in _members(doc))
        rule = validate_rule(copy.deepcopy(doc))
        loaded[rule.id] = rule
        result = testing.run_rule_test(rule, trial, 0, loaded)
        ran += 1
        if not result.passed:
            failed.append("%s: %s" % (doc["id"], result.message))
    assert failed == []
    assert ran >= FOLDERS["correlation"][0]
