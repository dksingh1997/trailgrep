"""The shipped compliance packs and the checks every pack goes through."""

import os
import re

import pytest
import yaml

from trailgrep.compliance import packs
from trailgrep.compliance.evidence import STATEMENT
from trailgrep.query import parse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FOLDER = os.path.join(ROOT, "rules", "compliance")
SHIPPED = ("cis-aws", "cis-kubernetes", "hipaa", "iso27001", "nist-800-53", "nist-csf",
           "pci-dss", "soc2")
#: Words that would turn evidence into a verdict. None of them may appear in a pack.
VERDICTS = re.compile(r"\b(compliant|certified|guarantee[sd]?|passes|passed|fully meets|"
                      r"you are covered|audit-ready)\b", re.I)


def shipped():
    return packs.load_packs(FOLDER)


def test_the_eight_packs_are_shipped_and_load():
    found = shipped()
    assert sorted(found) == list(SHIPPED) and len(SHIPPED) == 8
    assert found["soc2"]["controls"][0]["id"] == "CC6.1"
    assert {control["id"] for control in found["soc2"]["controls"]} >= {
        "CC6.1", "CC6.2", "CC6.3", "CC6.6", "CC7.1", "CC7.2", "CC7.3", "CC7.4"}
    assert {control["id"] for control in found["iso27001"]["controls"]} >= {
        "A.5.15", "A.5.18", "A.8.2", "A.8.5", "A.8.15", "A.8.16"}
    assert all(control["id"].startswith("10.") for control in found["pci-dss"]["controls"])
    assert all(control["id"].startswith("164.312(b)") for control in found["hipaa"]["controls"])
    cis = [control["id"] for control in found["cis-aws"]["controls"]]
    assert cis[:3] == ["3.1", "3.2", "3.3"] and "4.16" in cis and len(cis) == 25
    assert {control["id"] for control in found["nist-800-53"]["controls"]} >= {
        "AC-2", "AC-6", "AU-2", "AU-12", "CM-3", "IA-2", "IR-4", "SI-4", "SC-7"}
    assert {control["id"] for control in found["nist-csf"]["controls"]} >= {
        "PR.AA-01", "PR.PS-04", "DE.CM-01", "DE.AE-02", "RS.MA-02"}
    assert all(control["id"][:2] in ("3.", "5.")
               for control in found["cis-kubernetes"]["controls"])
    assert packs.pack_ids(FOLDER) == list(SHIPPED)


def test_every_control_has_evidence_and_every_log_query_parses_and_uses_ecs_fields():
    kinds = set()
    for pack in shipped().values():
        for control in pack["controls"]:
            assert control["evidence"], (pack["id"], control["id"])
            for item in control["evidence"]:
                kinds.add(item["source"] or "query")
                if item["type"] != "query":
                    assert item["source"] in packs.PLATFORM_SOURCES
                    continue
                parsed = parse(item["query"])
                assert parsed.stages, (pack["id"], control["id"], item["id"])
                assert "ecs." in item["query"], (pack["id"], item["id"])
                assert "_index" not in item["query"]      # the reader's scope decides
    # the platform evidence the product computes about itself is all in use
    assert kinds >= {"query", "retention", "roles", "rule_changes", "rule_coverage",
                     "source_health"}


def test_the_log_evidence_covers_the_named_activities():
    library = yaml.safe_load(open(os.path.join(FOLDER, "_evidence.yaml"), encoding="utf-8"))
    items = library["items"]
    for name in ("admin-console-signins", "mfa-changes", "privilege-grants",
                 "logging-switched-off", "failed-signins", "accounts-created",
                 "accounts-removed", "credentials-created"):
        assert items[name]["type"] == "query", name
    assert "StopLogging" in items["logging-switched-off"]["query"]
    assert "DeactivateMFADevice" in items["mfa-changes"]["query"]
    assert "AttachUserPolicy" in items["privilege-grants"]["query"]
    used = {entry["use"] for pack in SHIPPED
            for control in yaml.safe_load(open(os.path.join(
                FOLDER, "pack.%s.yaml" % pack), encoding="utf-8"))["controls"]
            for entry in control["evidence"] if "use" in entry}
    assert used == set(items), sorted(set(items) ^ used)   # nothing unused, nothing missing


def test_rule_ids_named_by_a_pack_exist_in_the_shipped_rules():
    known = set()
    for folder, _dirs, names in os.walk(os.path.join(ROOT, "rules")):
        if os.path.basename(folder) == "compliance":
            continue
        for name in names:
            if name.endswith((".yaml", ".yml")) and not name.startswith(("_", "pack.")):
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    found = re.search(r"(?m)^id:\s*(\S+)", handle.read())
                if found:
                    known.add(found.group(1).strip("\"'"))
    if not known:
        pytest.skip("no detection rules in rules/ yet")
    for pack in shipped().values():
        for control in pack["controls"]:
            for pattern in control["rule_ids"]:
                assert any(packs.matches(rule, [pattern]) for rule in known), \
                    (pack["id"], control["id"], pattern)


def test_rule_tags_named_by_a_pack_are_tags_some_shipped_rule_carries():
    carried = set()
    for folder, _dirs, names in os.walk(os.path.join(ROOT, "rules")):
        for name in names:
            if name.endswith(".yaml") and not name.startswith(("_", "pack.")):
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    found = re.search(r"(?m)^tags:\s*\[(.*)\]", handle.read())
                if found:
                    carried.update(tag.strip().strip("\"'") for tag in found.group(1).split(","))
    if not carried:
        pytest.skip("no detection rules in rules/ yet")
    for pack in shipped().values():
        for control in pack["controls"]:
            for pattern in control["rule_tags"]:
                assert any(packs.matches(tag, [pattern]) for tag in carried), \
                    (pack["id"], control["id"], pattern)


def test_the_wording_never_claims_compliance():
    assert "not a statement that your organization meets any control" in STATEMENT
    assert "does not prove that nothing happened" in STATEMENT
    for name in sorted(os.listdir(FOLDER)):
        with open(os.path.join(FOLDER, name), encoding="utf-8") as handle:
            text = handle.read()
        assert not VERDICTS.search(text), (name, VERDICTS.search(text).group(0))
    for pack in shipped().values():
        shown = packs.view(pack)
        assert shown["control_count"] == len(shown["controls"])
        for control in shown["controls"]:
            assert len(control["description"]) >= 40, (pack["id"], control["id"])


def test_the_files_stay_out_of_the_detection_rule_loaders():
    names = sorted(os.listdir(FOLDER))
    assert names == ["_evidence.yaml"] + ["pack.%s.yaml" % name for name in SHIPPED]
    assert all(name.startswith(("_", "pack.")) for name in names)
    assert "pack.yaml" not in names                   # so the folder is not a rule pack
    try:
        from trailgrep.rulepacks.check import rule_files
    except Exception:  # noqa: BLE001 - that package belongs to someone else
        return
    assert [path for path in rule_files([FOLDER])] == []


LIBRARY = {"signins": {"id": "signins", "title": "Sign-ins", "type": "query", "why": "",
                       "query": "ecs.event.action=ConsoleLogin | count", "source": None,
                       "limit": 200}}
GOOD = """
id: demo
title: Demo
framework: Demo framework
version: 1
summary: A pack for tests.
controls:
  - id: "1.1"
    title: Sign-ins are recorded
    description: Sign-ins leave a record that names the person.
    rule_tags: [attack.initial-access]
    evidence:
      - use: signins
      - id: who
        title: Roles
        type: platform
        source: roles
      - id: watch
        title: Rules
        type: platform
        source: rule_coverage
"""


def test_a_pack_is_checked_when_it_is_loaded():
    pack = packs.load_pack_text(GOOD, LIBRARY)
    assert pack["version"] == "1" and pack["controls"][0]["id"] == "1.1"
    assert [item["id"] for item in pack["controls"][0]["evidence"]] == ["signins", "who", "watch"]
    assert packs.brief(pack) == {
        "id": "demo", "status": "ok", "reason": None, "file": None, "title": "Demo",
        "framework": "Demo framework", "version": "1", "summary": "A pack for tests.",
        "controls": 1, "evidence_items": 3, "query_items": 1, "platform_items": 2}


@pytest.mark.parametrize("old, new, message", [
    ("use: signins", "use: nothing", "is not in _evidence.yaml"),
    ("source: roles", "source: horoscope", "source must be one of"),
    ("type: platform\n        source: roles", "type: query\n        query: 'a=( | count'",
     "does not parse"),
    ("type: platform\n        source: roles", "type: query\n        query: ecs.user.name=ana",
     "must end in a table"),
    ("    rule_tags: [attack.initial-access]\n", "", "needs `rule_tags` or `rule_ids`"),
    ("id: \"1.1\"", "id: 1.1\n    verdict: pass", "unknown key: verdict"),
    ("title: Demo\n", "", "title must be text"),
    ("id: demo", "id: Demo Pack", "needs an id"),
    ("      - id: who", "      - id: signins", "repeats the evidence item"),
])
def test_a_wrong_pack_is_refused_with_the_place(old, new, message):
    assert old in GOOD
    with pytest.raises(packs.PackError) as caught:
        packs.load_pack_text(GOOD.replace(old, new), LIBRARY, "pack.demo.yaml")
    assert message in str(caught.value), str(caught.value)
    assert "pack.demo.yaml" in str(caught.value)


def test_packs_are_read_from_a_folder_and_reread_when_a_file_changes(tmp_path):
    assert packs.load_packs(str(tmp_path / "missing")) == {}
    (tmp_path / "_evidence.yaml").write_text(
        "items:\n  signins:\n    title: Sign-ins\n    type: query\n"
        "    query: ecs.event.action=ConsoleLogin | count\n", encoding="utf-8")
    (tmp_path / "pack.demo.yaml").write_text(GOOD, encoding="utf-8")
    (tmp_path / "notes.yaml").write_text("id: not-a-pack\n", encoding="utf-8")
    assert sorted(packs.load_packs(str(tmp_path))) == ["demo"]
    assert packs.get_pack("demo", str(tmp_path))["title"] == "Demo"
    with pytest.raises(packs.UnknownPack) as caught:
        packs.get_pack("soc3", str(tmp_path))
    assert caught.value.status == 404 and "The packs are: demo." in caught.value.message
    (tmp_path / "pack.demo.yaml").write_text(GOOD.replace("title: Demo\n", "title: Changed\n"),
                                             encoding="utf-8")
    assert packs.get_pack("demo", str(tmp_path))["title"] == "Changed"
    # a file whose name and id disagree is left out and listed; the good one still loads
    (tmp_path / "pack.other.yaml").write_text(GOOD, encoding="utf-8")
    assert sorted(packs.load_packs(str(tmp_path))) == ["demo"]
    assert packs.invalid_packs(str(tmp_path)) == [{
        "id": "other", "file": "pack.other.yaml", "status": "invalid",
        "reason": "pack.other.yaml holds the pack demo; name the file pack.demo.yaml."}]


def test_matching_is_by_exact_text_or_glob_without_case():
    assert packs.matches("attack.t1078.004", ["attack.t1078*", "attack.t1110"]) == ["attack.t1078*"]
    assert packs.matches("Attack.Initial-Access", ["attack.initial-access"])
    assert packs.matches("aws.iam.root-account-used", ["aws.iam.root-*"])
    assert packs.matches("attack.t10780", ["attack.t1078"]) == []
