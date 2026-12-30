"""Rule packs: listing, loading, installing, upgrading, local edits, status and routes."""

import json
import os

import pytest
import yaml

from trailgrep.api import Router
from trailgrep.api.routes import rulepacks as routes
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.rulepacks import packs

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHIPPED = os.path.join(REPO, "rules")


def rule(slug, query="_type=aws:cloudtrail eventName=DeleteTrail not errorCode:*", **more):
    doc = {
        "id": "demo.trail.%s" % slug, "name": "Demo %s" % slug, "severity": "high",
        "description": "Why %s matters." % slug, "query": query + "\n", "window": "5m",
        "every": "1m", "group_by": ["awsRegion"], "dedup": "24h",
        "tags": ["attack.defense-evasion", "attack.t1562.008"],
        "alert": {"title": "Trail deleted by {{ userIdentity.arn }}"},
        "author": "Trailgrep", "license": "Apache-2.0",
        "tests": [{"name": "fires", "now": "2026-12-20T12:00:00Z",
                   "events": [{"_time": "2026-12-20T11:58:00Z", "_type": "aws:cloudtrail",
                               "eventName": "DeleteTrail", "awsRegion": "us-east-1"}],
                   "expect": {"alerts": 1}}],
    }
    doc.update(more)
    return doc


def write_pack(root, rules, version=1, pack_id="demo"):
    """Write a pack folder from scratch: `pack.yaml` and one file per rule."""
    folder = os.path.join(str(root), pack_id)
    os.makedirs(os.path.join(folder, "trail"), exist_ok=True)
    for name in os.listdir(os.path.join(folder, "trail")):
        os.remove(os.path.join(folder, "trail", name))
    with open(os.path.join(folder, "pack.yaml"), "w") as handle:
        yaml.safe_dump({"id": pack_id, "name": "Demo pack", "description": "A pack for tests.",
                        "version": version, "source_types": ["aws:cloudtrail"],
                        "maintainer": "Trailgrep"}, handle)
    for doc in rules:
        path = os.path.join(folder, "trail", doc["id"].rsplit(".", 1)[-1] + ".yaml")
        with open(path, "w") as handle:
            yaml.safe_dump(doc, handle, sort_keys=False)
    return str(root)


@pytest.fixture
def root(tmp_path):
    return write_pack(tmp_path / "rules", [rule("deleted"), rule("stopped")])


@pytest.fixture
def app(tmp_path, root):
    return FakeApp(tmp_path / "data", config={"rules_dir": root})


@pytest.fixture
def router():
    made = Router()
    routes.register(made)
    return made


def user(app, role):
    record = app.auth.create_user("%s-user" % role, roles=[role])
    return Principal("user", user_id=record.id, username="%s-user" % role)


def body_of(response):
    return json.loads(response.body.decode("utf-8")) if isinstance(response.body, bytes) \
        else response.body


# ------------------------------------------------------------------------- list and load

def test_list_packs_counts_rule_files(tmp_path, root):
    os.makedirs(os.path.join(root, "not-a-pack"))
    with open(os.path.join(root, "demo", "trail", "_draft.yaml"), "w") as handle:
        handle.write("id: demo.trail.draft\n")
    found = packs.list_packs(root)
    assert [pack["id"] for pack in found] == ["demo"]
    assert found[0]["rule_count"] == 2            # pack.yaml and _draft.yaml are not rules
    assert found[0]["version"] == "1"
    assert found[0]["source_types"] == ["aws:cloudtrail"]
    assert found[0]["maintainer"] == "Trailgrep"
    assert packs.list_packs(str(tmp_path / "missing")) == []


def test_shipped_cloud_packs_are_listed_with_computed_counts():
    shipped = {pack["id"]: pack for pack in packs.list_packs(SHIPPED)}
    for pack_id, source in (("aws", "aws:cloudtrail"), ("gcp", "gcp:audit"),
                            ("azure", "azure:activity")):
        pack = shipped[pack_id]
        assert source in pack["source_types"]
        assert pack["maintainer"] == "Trailgrep" and pack["description"]
        loaded = packs.load_pack(pack_id, SHIPPED)
        assert pack["rule_count"] == len(loaded["rules"]) > 0
        assert all(doc["id"].startswith(pack_id + ".") for doc in loaded["rules"])


def test_load_pack_returns_rule_documents_and_rejects_unknown_ids(root):
    pack = packs.load_pack("demo", root)
    assert [doc["id"] for doc in pack["rules"]] == ["demo.trail.deleted", "demo.trail.stopped"]
    assert pack["rule_count"] == 2
    for bad in ("nope", "../demo", "", "Demo", None):
        with pytest.raises(packs.PackError) as caught:
            packs.load_pack(bad, root)
        assert caught.value.code == "not_found"


def test_load_pack_reports_a_broken_rule_file(root):
    with open(os.path.join(root, "demo", "trail", "broken.yaml"), "w") as handle:
        handle.write("id: [unclosed\n")
    with pytest.raises(packs.PackError) as caught:
        packs.load_pack("demo", root)
    assert "broken.yaml" in str(caught.value) and caught.value.code == "invalid"


@pytest.mark.parametrize("name", ["trail/latin.yaml", "pack.yaml"])
def test_a_pack_file_that_is_not_utf8_is_named_and_refused(root, name):
    # Saved in another encoding by an editor: the answer names the file, as for YAML
    # that does not parse, and is not an error of the server.
    with open(os.path.join(root, "demo", name), "wb") as handle:
        handle.write(b"id: demo.trail.latin\nname: caf\xe9\nseverity: high\nquery: 'a:b'\n")
    with pytest.raises(packs.PackError) as caught:
        packs.load_pack("demo", root)
    assert os.path.basename(name) in str(caught.value) and caught.value.code == "invalid"


def test_duplicate_rule_ids_in_a_pack_are_refused(root):
    with open(os.path.join(root, "demo", "trail", "copy.yaml"), "w") as handle:
        yaml.safe_dump(rule("deleted"), handle)
    with pytest.raises(packs.PackError) as caught:
        packs.load_pack("demo", root)
    assert "demo.trail.deleted" in str(caught.value)


# ------------------------------------------------------------------------------- install

def test_install_creates_staging_rules_and_records_the_version(app, root):
    result = packs.install_pack(app.store, "demo", actor="alice", root=root)
    assert result["created"] == ["demo.trail.deleted", "demo.trail.stopped"]
    assert result["updated"] == result["changed"] == result["removed"] == result["errors"] == []
    assert result["version"] == "1" and result["previous_version"] is None
    stored = app.store.get("rules", "demo.trail.deleted").body
    assert stored["status"] == "staging"
    assert stored["pack"] == "demo" and stored["version"] == "1"
    assert stored["query"].startswith("_type=aws:cloudtrail") and stored["tests"]
    record = app.store.get("rule_packs", "demo").body
    assert record["version"] == "1" and record["status"] == "installed"
    assert record["rules"] == ["demo.trail.deleted", "demo.trail.stopped"]
    assert record["installed_by"] == "alice"


def test_install_with_another_status_and_bad_status(app, root):
    packs.install_pack(app.store, "demo", status="paused", root=root)
    assert app.store.get("rules", "demo.trail.stopped").body["status"] == "paused"
    with pytest.raises(ValueError):
        packs.install_pack(app.store, "demo", status="enabled", root=root)
    with pytest.raises(PermissionError):
        packs.install_pack(app.store, "demo", status="active", root=root, can_promote=False)


def test_installing_twice_changes_nothing(app, root):
    packs.install_pack(app.store, "demo", root=root)
    version = app.store.get("rules", "demo.trail.deleted").version
    again = packs.install_pack(app.store, "demo", root=root)
    assert again["created"] == again["updated"] == again["changed"] == []
    assert again["unchanged"] == ["demo.trail.deleted", "demo.trail.stopped"]
    assert app.store.get("rules", "demo.trail.deleted").version == version


def test_upgrade_updates_untouched_rules_adds_new_ones_and_removes_dropped_ones(app, root):
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", "demo.trail.deleted", {"status": "active"})      # promoted here
    write_pack(root, [rule("deleted", severity="critical"), rule("created")], version=2)
    result = packs.install_pack(app.store, "demo", root=root)
    assert result["previous_version"] == "1" and result["version"] == "2"
    assert result["updated"] == ["demo.trail.deleted"]
    assert result["created"] == ["demo.trail.created"]
    assert result["removed"] == ["demo.trail.stopped"]
    upgraded = app.store.get("rules", "demo.trail.deleted").body
    assert upgraded["severity"] == "critical" and upgraded["version"] == "2"
    assert upgraded["status"] == "active"                     # a status is not overwritten
    assert app.store.get("rules", "demo.trail.created").body["status"] == "staging"
    assert not app.store.exists("rules", "demo.trail.stopped")    # nobody had edited it
    record = app.store.get("rule_packs", "demo").body
    assert record["version"] == "2" and record["removed"] == ["demo.trail.stopped"]
    assert record["rules"] == ["demo.trail.created", "demo.trail.deleted"]


def test_local_edit_is_kept_and_marked_until_forced(app, root):
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", "demo.trail.deleted", {"query": "_type=aws:cloudtrail tuned=1"})
    write_pack(root, [rule("deleted", severity="critical"), rule("stopped", severity="low")],
               version=2)
    result = packs.install_pack(app.store, "demo", root=root)
    assert result["changed"] == ["demo.trail.deleted"]
    assert result["updated"] == ["demo.trail.stopped"]
    kept = app.store.get("rules", "demo.trail.deleted").body
    assert kept["query"] == "_type=aws:cloudtrail tuned=1" and kept["severity"] == "high"
    assert app.store.get("rule_packs", "demo").body["changed"] == ["demo.trail.deleted"]
    status = {entry["id"]: entry for entry in packs.pack_status(app.store, root)}["demo"]
    assert status["changed"] == ["demo.trail.deleted"] and status["installed_version"] == "2"

    forced = packs.install_pack(app.store, "demo", root=root, force=True)
    assert forced["updated"] == ["demo.trail.deleted"] and forced["changed"] == []
    replaced = app.store.get("rules", "demo.trail.deleted").body
    assert replaced["severity"] == "critical" and "tuned" not in replaced["query"]
    assert app.store.get("rule_packs", "demo").body["changed"] == []


def test_respelled_durations_and_status_are_not_local_edits(app, root):
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", "demo.trail.deleted",
                    {"dedup": "1d", "status": "paused", "updated_by": "bob", "sinks": []})
    status = {entry["id"]: entry for entry in packs.pack_status(app.store, root)}["demo"]
    assert status["changed"] == [] and status["status"] == "installed"


def test_a_rule_that_already_exists_with_other_content_is_not_overwritten(app, root):
    mine = dict(rule("deleted", severity="low"), status="active")
    del mine["tests"]
    app.store.create("rules", mine, id=mine["id"])
    result = packs.install_pack(app.store, "demo", root=root)
    assert result["changed"] == ["demo.trail.deleted"]
    assert result["created"] == ["demo.trail.stopped"]
    assert app.store.get("rules", "demo.trail.deleted").body["severity"] == "low"


def test_an_identical_existing_rule_is_adopted(app, root):
    same = dict(rule("deleted"), status="active")
    app.store.create("rules", same, id=same["id"])
    result = packs.install_pack(app.store, "demo", root=root)
    assert "demo.trail.deleted" in result["unchanged"]
    adopted = app.store.get("rules", "demo.trail.deleted").body
    assert adopted["pack"] == "demo" and adopted["status"] == "active"


def test_without_promote_an_upgraded_active_rule_goes_back_to_staging(app, root):
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", "demo.trail.deleted", {"status": "active"})
    app.store.patch("rules", "demo.trail.stopped", {"status": "active"})
    write_pack(root, [rule("deleted", severity="critical"), rule("stopped")], version=2)
    result = packs.install_pack(app.store, "demo", root=root, can_promote=False)
    assert result["demoted"] == ["demo.trail.deleted"]
    assert app.store.get("rules", "demo.trail.deleted").body["status"] == "staging"
    assert app.store.get("rules", "demo.trail.stopped").body["status"] == "active"   # untouched


def test_a_rule_the_store_refuses_is_reported_and_the_rest_is_installed(app, root):
    write_pack(root, [rule("deleted"), rule("stopped", severity="urgent")])
    result = packs.install_pack(app.store, "demo", root=root)
    assert result["created"] == ["demo.trail.deleted"]
    assert [error["id"] for error in result["errors"]] == ["demo.trail.stopped"]
    assert app.store.get("rule_packs", "demo").body["rules"] == ["demo.trail.deleted"]


# -------------------------------------------------------------------------------- status

def test_pack_status_before_and_after_install_and_upgrade(app, root):
    before = packs.pack_status(app.store, root)
    assert [(entry["id"], entry["status"], entry["installed_version"]) for entry in before] \
        == [("demo", "available", None)]
    assert before[0]["rule_count"] == 2 and before[0]["added"] == []

    packs.install_pack(app.store, "demo", root=root)
    installed = packs.pack_status(app.store, root)[0]
    assert installed["status"] == "installed" and installed["installed_version"] == "1"
    assert installed["added"] == installed["changed"] == installed["removed"] == []

    write_pack(root, [rule("deleted", severity="critical"), rule("created")], version=2)
    behind = packs.pack_status(app.store, root)[0]
    assert behind["status"] == "update_available"
    assert behind["version"] == "2" and behind["installed_version"] == "1"
    assert behind["added"] == ["demo.trail.created"]
    assert behind["outdated"] == ["demo.trail.deleted"]
    assert behind["removed"] == ["demo.trail.stopped"]


def test_pack_status_lists_an_installed_pack_that_is_no_longer_shipped(app, root, tmp_path):
    packs.install_pack(app.store, "demo", root=root)
    empty = str(tmp_path / "empty")
    os.makedirs(empty)
    gone = packs.pack_status(app.store, empty)
    assert gone[0]["id"] == "demo" and gone[0]["version"] is None
    assert gone[0]["removed"] == ["demo.trail.deleted", "demo.trail.stopped"]


def test_coverage_counts_tactics_and_techniques(root):
    write_pack(root, [rule("deleted"), rule("stopped", tags=["attack.impact", "attack.t1485",
                                                              "attack.t1562.008", "team.cloud"])])
    data = packs.coverage(root, ["demo"])
    assert data["packs"] == [{"id": "demo", "name": "Demo pack", "rule_count": 2,
                              "technique_count": 2}]
    assert [(row["tactic"], row["rules"]) for row in data["tactics"]] == [
        ("defense-evasion", {"demo": 1}), ("impact", {"demo": 1})]
    assert [(row["id"], row["rules"]) for row in data["techniques"]] == [
        ("T1485", {"demo": 1}), ("T1562.008", {"demo": 2})]
    table = packs.coverage_table(root, ["demo"])
    assert "| Defense evasion | 1 |" in table and "| `T1562.008` | 2 |" in table


# -------------------------------------------------------------------------------- routes

def test_routes_list_show_and_install(app, router):
    listed = call(app, router, "GET", "/v1/rule-packs")
    assert listed.status == 200
    page = body_of(listed)
    assert page["next"] is None and [item["id"] for item in page["items"]] == ["demo"]
    assert page["items"][0]["status"] == "available"

    shown = body_of(call(app, router, "GET", "/v1/rule-packs/demo"))
    assert [item["state"] for item in shown["rules"]] == ["not_installed", "not_installed"]
    assert shown["rules"][0]["techniques"] == ["T1562.008"]
    assert shown["rules"][0]["tactics"] == ["defense-evasion"]

    installed = call(app, router, "POST", "/v1/rule-packs/demo/install", {"status": "paused"})
    assert installed.status == 200
    assert body_of(installed)["created"] == ["demo.trail.deleted", "demo.trail.stopped"]
    assert app.store.get("rules", "demo.trail.deleted").body["status"] == "paused"
    after = body_of(call(app, router, "GET", "/v1/rule-packs/demo"))
    assert after["status"] == "installed" and after["installed_version"] == "1"
    assert [item["state"] for item in after["rules"]] == ["installed", "installed"]


def test_routes_are_registered_with_permissions_and_audit(router):
    found = {(route.method, route.pattern): route for route in router.routes()}
    assert tuple(found[("GET", "/v1/rule-packs")].permission) == ("rules:read",)
    assert tuple(found[("GET", "/v1/rule-packs/{id}")].permission) == ("rules:read",)
    install = found[("POST", "/v1/rule-packs/{id}/install")]
    assert tuple(install.permission) == ("rules:write",)
    assert install.audit == "rule_pack.install"


def test_routes_refuse_bad_requests(app, router):
    assert call(app, router, "GET", "/v1/rule-packs/nope").status == 404
    assert call(app, router, "POST", "/v1/rule-packs/nope/install").status == 404
    for bad in ({"status": "enabled"}, {"force": "yes"}, {"prune": True}):
        response = call(app, router, "POST", "/v1/rule-packs/demo/install", bad)
        assert response.status == 400, bad
    assert not app.store.exists("rule_packs", "demo")


def test_route_permissions(app, router):
    reader, agent = user(app, "reader"), user(app, "agent")
    engineer = user(app, "detection_engineer")
    assert call(app, router, "GET", "/v1/rule-packs", principal=reader).status == 200
    assert call(app, router, "GET", "/v1/rule-packs/demo", principal=reader).status == 200
    refused = call(app, router, "POST", "/v1/rule-packs/demo/install", principal=reader)
    assert refused.status == 403 and not app.store.exists("rule_packs", "demo")

    # rules:write alone installs as staging, and may not install as active
    active = call(app, router, "POST", "/v1/rule-packs/demo/install", {"status": "active"},
                  principal=agent)
    assert active.status == 403 and not app.store.exists("rules", "demo.trail.deleted")
    staged = call(app, router, "POST", "/v1/rule-packs/demo/install", principal=agent)
    assert staged.status == 200
    assert app.store.get("rules", "demo.trail.deleted").body["status"] == "staging"

    promoted = call(app, router, "POST", "/v1/rule-packs/demo/install",
                    {"status": "active", "force": True}, principal=engineer)
    assert promoted.status == 200            # the rules exist, so their status is kept
    assert app.store.get("rules", "demo.trail.deleted").body["status"] == "staging"


def test_install_route_tells_a_running_detection_service(app, router):
    class Detect(object):
        calls = []

        def reload(self, force=False):
            self.calls.append(force)

    app.services["detect"] = Detect()
    assert call(app, router, "POST", "/v1/rule-packs/demo/install").status == 200
    assert Detect.calls == [True]


# --------------------------------------------------------------------- the shipped packs

@pytest.mark.parametrize("pack_id", ["aws", "gcp", "azure"])
def test_shipped_pack_installs_and_every_stored_rule_loads(tmp_path, pack_id):
    detect_rules = pytest.importorskip("trailgrep.detect.rules")
    app = FakeApp(tmp_path)
    result = packs.install_pack(app.store, pack_id, root=SHIPPED)
    assert result["errors"] == [] and result["changed"] == []
    assert len(result["created"]) == result["rule_count"]
    for record in app.store.list_all("rules"):
        loaded = detect_rules.validate_rule(dict(record.body))
        assert loaded.id == record.id and loaded.status == "staging"
    status = {entry["id"]: entry for entry in packs.pack_status(app.store, SHIPPED)}[pack_id]
    assert status["status"] == "installed"
    assert status["added"] == status["changed"] == status["outdated"] == []


# ------------------------------------------------------------- one status for a whole pack

def test_a_whole_pack_is_turned_on_and_paused_in_one_step(app, root):
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", "demo.trail.deleted", {"status": "active"})
    result = packs.set_pack_status(app.store, "demo", "active", actor="alice", root=root)
    assert result["changed"] == ["demo.trail.stopped"]
    assert result["unchanged"] == ["demo.trail.deleted"] and result["errors"] == []
    stopped = app.store.get("rules", "demo.trail.stopped").body
    assert stopped["status"] == "active" and stopped["promoted_by"] == "alice"
    assert app.store.get("rule_packs", "demo").body["rule_status"] == "active"
    paused = packs.set_pack_status(app.store, "demo", "paused", root=root)
    assert paused["changed"] == ["demo.trail.deleted", "demo.trail.stopped"]


def test_a_pack_status_needs_an_installed_pack_and_the_promote_permission(app, root):
    with pytest.raises(packs.PackError) as caught:
        packs.set_pack_status(app.store, "demo", "active", root=root)
    assert caught.value.code == "not_installed"
    packs.install_pack(app.store, "demo", root=root)
    with pytest.raises(PermissionError):
        packs.set_pack_status(app.store, "demo", "active", root=root, can_promote=False)
    with pytest.raises(ValueError):
        packs.set_pack_status(app.store, "demo", "enabled", root=root)


def test_the_status_route_turns_a_pack_on(app, router):
    assert call(app, router, "POST", "/v1/rule-packs/demo/status",
                {"status": "active"}).status == 409                     # not installed yet
    call(app, router, "POST", "/v1/rule-packs/demo/install")
    done = call(app, router, "POST", "/v1/rule-packs/demo/status", {"status": "active"})
    assert done.status == 200
    assert body_of(done)["changed"] == ["demo.trail.deleted", "demo.trail.stopped"]
    assert app.store.get("rules", "demo.trail.deleted").body["status"] == "active"
    for bad in ({}, {"status": "enabled"}, {"status": "active", "force": True}):
        assert call(app, router, "POST", "/v1/rule-packs/demo/status", bad).status == 400, bad
    analyst = user(app, "analyst")
    refused = call(app, router, "POST", "/v1/rule-packs/demo/status", {"status": "paused"},
                   principal=analyst)
    assert refused.status == 403
