"""The first-seen rules that ship in the packs (`type: new_value`, written without the
type: a rule with `fields`).

The pack checker does not know these rules (see rulepacks_first_seen_gap), so this file
is where they are held to the house style of a first-seen rule: each loads in the
detection engine, its inline tests pass there, it is written on fields its source
carries, it installs, and its history is one aggregation.
"""

import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rulepacks_first_seen_gap import is_first_seen  # noqa: E402

from trailgrep.core.flatten import iter_leaves  # noqa: E402
from trailgrep.detect.alerting import epoch  # noqa: E402
from trailgrep.detect.plan import plan_rule  # noqa: E402
from trailgrep.detect.rules import load_rule_file, storage_doc, validate_rule  # noqa: E402
from trailgrep.detect.testing import run_rule_tests  # noqa: E402
from trailgrep.rulepacks import packs  # noqa: E402
from trailgrep.rulepacks.check import rule_files  # noqa: E402
from trailgrep.sources import get_source, load_builtin  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RULES = os.path.join(REPO, "rules")
PACKS = ("aws", "okta", "github", "kubernetes")
SHIPPED = {
    "aws.signin.console-login-from-new-country",
    "aws.signin.console-login-by-new-identity",
    "aws.iam.access-key-used-from-new-address",
    "aws.sts.user-assumed-new-role",
    "aws.sts.role-assumed-new-role",
    "aws.iam.sensitive-action-first-use-by-user",
    "aws.iam.sensitive-action-first-use-by-role",
    "okta.signin-from-new-country",
    "okta.admin-console-from-new-country",
    "okta.admin-console-from-new-device",
    "okta.admin-console-from-new-network",
    "github.activity-from-new-country",
    "github.programmatic-access-first-used",
    "k8s.secret.first-read-by-service-account",
    "k8s.pod.exec-first-in-namespace",
}
#: Fields that no source carries: the GeoIP step writes them when it is set up. A rule on
#: one of them says so in its description.
GEOIP = ("ecs.source.geo.", "ecs.source.as.")
#: Fields the source sends that its few sample events do not happen to show, with where
#: the vendor documents them.
DOCUMENTED = {
    "requestParameters.roleArn": "AssumeRole, AWS STS API reference: RoleArn",
}
DAY = 86400


def _docs():
    out = []
    for path in rule_files([RULES]):
        if os.sep + "compliance" + os.sep in path or not is_first_seen(path):
            continue
        with open(path, encoding="utf-8") as handle:
            out.append((path, yaml.safe_load(handle)))
    return out


@pytest.fixture(scope="module")
def shipped():
    return [(path, doc, load_rule_file(path)) for path, doc in _docs()]


def test_the_first_seen_rules_are_the_ones_listed(shipped):
    assert set(rule.id for _, _, rule in shipped) == SHIPPED
    for path, doc, rule in shipped:
        assert rule.is_new_value and doc["type"] == "new_value", path
        assert os.path.relpath(path, RULES).split(os.sep)[0] in PACKS, path


def test_each_rule_is_a_filter_grouped_by_its_scope_and_fields(shipped):
    for path, doc, rule in shipped:
        assert "|" not in doc["query"], path
        assert list(rule.group_by) == list(rule.scope) + list(rule.new_fields), path
        assert doc["group_by"] == list(rule.group_by), path
        assert (rule.baseline, rule.learning) == (30 * DAY, 7 * DAY), path
        assert rule.window >= rule.every and rule.baseline > rule.window, path
        # As events arrive, and one aggregation for the history.
        assert plan_rule(rule).is_stream, path


def test_each_rule_says_honestly_when_it_is_wrong(shipped):
    for path, doc, _ in shipped:
        notes = doc["false_positives"]
        assert len(notes) >= 2 and all(len(note.split()) >= 6 for note in notes), path
        assert len(doc["description"].split()) >= 30, path
        assert "thirty days" in doc["description"], path


def _leaves(event):
    return set(name for name, value in iter_leaves(event) if value is not None)


def test_each_rule_is_written_on_fields_its_source_carries(shipped):
    """A first-seen rule on a field that nothing fills never raises anything, and nothing
    says so. Every field must be in a sample event of the source, as the source sends it
    or as its normaliser maps it; the fields of the GeoIP step are the one exception."""
    load_builtin()
    for path, doc, rule in shipped:
        carried = set()
        for source_id in doc["data_sources"]:
            source = get_source(source_id)
            assert source is not None, (path, source_id)
            for sample in source.samples:
                carried |= _leaves(sample)
                carried |= set("ecs." + name for name in _leaves(source.normalize(dict(sample))))
        for name in rule.group_by:
            if name.startswith(GEOIP):
                assert "GeoIP" in doc["description"], (path, name)
                continue
            assert name in carried or name in DOCUMENTED, \
                "%s: no sample event of %s has %s" % (rule.id, ", ".join(doc["data_sources"]),
                                                      name)
    # The list above stays short: every entry is used, and none is a field the samples show.
    used = set(name for _, _, rule in shipped for name in rule.group_by)
    assert sorted(set(DOCUMENTED) - used) == []
    shown = set()
    for source_id in set(source for _, doc, _ in shipped for source in doc["data_sources"]):
        for sample in get_source(source_id).samples:
            shown |= _leaves(sample)
    assert sorted(set(DOCUMENTED) & shown) == []


def test_every_inline_test_passes_in_the_detection_engine(shipped):
    report = run_rule_tests([rule for _, _, rule in shipped])
    assert [str(result) for result in report.failures()] == []
    for path, doc, rule in shipped:
        results = report.for_rule(rule.id)
        assert len(results) == len(doc["tests"]) >= 2, path
        firing = [test for test in doc["tests"] if test["expect"]["alerts"] > 0]
        quiet = [test for test in doc["tests"] if test["expect"]["alerts"] == 0]
        assert firing and quiet, path
        for test in firing:
            # The alert names the scope key and the new value, and comes after history
            # that is older than the learning period.
            now = epoch(test["now"])
            oldest = min(epoch(event["_time"]) for event in test["events"])
            assert now - oldest >= rule.learning, (path, test["name"])
            assert test["expect"].get("groups"), (path, test["name"])
        # A value that was seen before is the first thing such a rule must not raise.
        assert any(len(test["events"]) >= 2 for test in quiet), path


@pytest.mark.parametrize("pack_id", PACKS)
def test_the_packs_install_and_the_stored_rules_are_first_seen_rules(tmp_path, pack_id):
    testing = pytest.importorskip("trailgrep.api.testing")
    app = testing.FakeApp(tmp_path)
    result = packs.install_pack(app.store, pack_id, root=RULES)
    assert result["errors"] == [] and result["changed"] == []
    prefix = "k8s." if pack_id == "kubernetes" else pack_id + "."
    wanted = set(rule_id for rule_id in SHIPPED if rule_id.startswith(prefix))
    assert wanted <= set(result["created"])
    for rule_id in wanted:
        body = dict(app.store.get("rules", rule_id).body)
        rule = validate_rule(body)
        assert rule.is_new_value and rule.status == "staging", rule_id
        # Saved again by the server it is still one, and still one the store accepts.
        assert body["type"] == "new_value", rule_id
        again = storage_doc(rule, updated_by="alice")
        assert again["type"] == "new_value" and validate_rule(again).is_new_value, rule_id
        app.store.update("rules", rule_id, dict(again, pack=pack_id, version=body["version"]))
    assert packs.install_pack(app.store, pack_id, root=RULES)["errors"] == []


@pytest.mark.parametrize("pack_id", PACKS)
def test_rules_stored_without_the_type_are_the_installed_rules(tmp_path, pack_id):
    """Earlier versions stored a first-seen rule without `type`. Such an installation is
    not behind the pack, and nothing in it counts as edited."""
    testing = pytest.importorskip("trailgrep.api.testing")
    app = testing.FakeApp(tmp_path)
    packs.install_pack(app.store, pack_id, root=RULES)
    prefix = "k8s." if pack_id == "kubernetes" else pack_id + "."
    wanted = sorted(rule_id for rule_id in SHIPPED if rule_id.startswith(prefix))
    for rule_id in wanted:
        body = dict(app.store.get("rules", rule_id).body)
        del body["type"]
        app.store.update("rules", rule_id, body)
        assert validate_rule(dict(body)).is_new_value, rule_id
    entry = {item["id"]: item for item in packs.pack_status(app.store, RULES)}[pack_id]
    assert entry["update_available"] is False and entry["status"] == "installed"
    assert entry["changed"] == entry["outdated"] == entry["added"] == []
    again = packs.install_pack(app.store, pack_id, root=RULES)
    assert again["updated"] == again["changed"] == again["created"] == []
    assert set(wanted) <= set(again["unchanged"])


def test_the_history_of_a_rule_is_one_aggregation_the_engine_computes(shipped):
    """Up to two group fields the engine aggregates the history itself. With more the
    events are read, which is why only one shipped rule has three."""
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.query import execute

    read_events = []
    for path, doc, rule in shipped:
        engine = FakeEngine()
        engine.create_index("test")
        test = next(test for test in doc["tests"] if test["expect"]["alerts"] > 0)
        engine.add("test", [dict(event) for event in test["events"]])
        now = int(epoch(test["now"]))
        result = execute(rule.parsed, engine, now - rule.baseline, now, limit=1000)
        assert result.records(), path
        if not result.meta.get("pushdown"):
            read_events.append(rule.id)
        else:
            assert len(rule.group_by) <= 2, path
    assert read_events == ["okta.admin-console-from-new-device"]
