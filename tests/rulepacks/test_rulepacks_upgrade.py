"""Upgrading a pack on a deployment that already has it.

Whether an update is waiting is read from the content of the rules, not from the version
number. An upgrade takes out the rules the pack no longer ships: deleted when nobody edited
them, kept and paused when somebody did, and left alone for a caller who may not promote.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_rulepacks_packs import body_of, rule, user, write_pack  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import detections, rulepacks  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.rulepacks import packs  # noqa: E402

DELETED, STOPPED, CREATED = "demo.trail.deleted", "demo.trail.stopped", "demo.trail.created"
EDIT = {"query": "_type=aws:cloudtrail eventName=StopLogging tuned=1"}


def ship(root, rules, version=1):
    """Replace what the pack ships. The loaded pack is cached by file count, size and
    time; a rewrite inside one test can leave all three as they were."""
    write_pack(root, rules, version=version)
    packs._CACHE.clear()
    return root


@pytest.fixture
def root(tmp_path):
    return ship(str(tmp_path / "rules"), [rule("deleted"), rule("stopped")])


@pytest.fixture
def app(tmp_path, root):
    return FakeApp(tmp_path / "data", config={"rules_dir": root})


def status_of(app, root):
    return {entry["id"]: entry for entry in packs.pack_status(app.store, root)}["demo"]


def record_of(app):
    return app.store.get("rule_packs", "demo").body


# ------------------------------------------------------------------ is an update waiting

def test_an_update_is_seen_without_a_new_version_number(app, root):
    fresh = status_of(app, root)
    assert fresh["update_available"] is False
    assert fresh["update"] == {"new": 0, "changed": 0, "removed": 0}

    packs.install_pack(app.store, "demo", root=root)
    same = status_of(app, root)
    assert same["update_available"] is False and same["status"] == "installed"
    assert same["update"] == {"new": 0, "changed": 0, "removed": 0}

    # The pack moves on and keeps its version: one rule more, one rewritten, one dropped.
    ship(root, [rule("deleted", severity="critical"), rule("created")])
    behind = status_of(app, root)
    assert behind["version"] == behind["installed_version"] == "1"
    assert behind["update_available"] is True and behind["status"] == "update_available"
    assert behind["update"] == {"new": 1, "changed": 1, "removed": 1}
    assert (behind["added"], behind["outdated"], behind["removed"]) \
        == ([CREATED], [DELETED], [STOPPED])

    packs.install_pack(app.store, "demo", root=root)
    after = status_of(app, root)
    assert after["update_available"] is False and after["status"] == "installed"
    assert after["update"] == {"new": 0, "changed": 0, "removed": 0}
    assert after["removed"] == after["kept_modified"] == []


def test_a_rule_edited_here_is_not_counted_as_an_update(app, root):
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", DELETED, EDIT)
    edited = status_of(app, root)
    assert edited["changed"] == [DELETED]              # the list of local edits
    assert edited["update_available"] is False
    assert edited["update"] == {"new": 0, "changed": 0, "removed": 0}


def test_a_new_version_number_alone_is_an_update_with_nothing_to_change(app, root):
    packs.install_pack(app.store, "demo", root=root)
    ship(root, [rule("deleted"), rule("stopped")], version=2)
    behind = status_of(app, root)
    assert behind["update_available"] is True
    assert behind["update"] == {"new": 0, "changed": 0, "removed": 0}


# ------------------------------------------------------------- rules the pack dropped

def test_a_dropped_rule_that_nobody_edited_is_removed(app, root):
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", STOPPED, {"status": "active"})   # a status is not an edit
    ship(root, [rule("deleted")], version=2)
    result = packs.install_pack(app.store, "demo", actor="alice", root=root)
    assert result["removed"] == [STOPPED]
    assert result["kept_modified"] == result["needs_promote"] == result["errors"] == []
    assert not app.store.exists("rules", STOPPED)
    record = record_of(app)
    assert record["rules"] == [DELETED] and record["removed"] == [STOPPED]
    assert record["kept_modified"] == [] and sorted(record["hashes"]) == [DELETED]
    again = packs.install_pack(app.store, "demo", root=root)
    assert again["removed"] == [] and again["unchanged"] == [DELETED]


def test_a_dropped_rule_that_was_edited_is_kept_and_paused(app, root):
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", STOPPED, dict(EDIT, status="active"))
    ship(root, [rule("deleted")], version=2)
    assert status_of(app, root)["update"]["removed"] == 1
    result = packs.install_pack(app.store, "demo", actor="alice", root=root)
    assert result["kept_modified"] == [STOPPED] and result["removed"] == []
    kept = app.store.get("rules", STOPPED).body
    assert kept["status"] == "paused" and kept["query"] == EDIT["query"]
    assert kept["updated_by"] == "alice"
    record = record_of(app)
    assert record["rules"] == [DELETED] and record["kept_modified"] == [STOPPED]

    # Nothing is left to do, and the pack says which rule it kept.
    after = status_of(app, root)
    assert after["update_available"] is False and after["removed"] == []
    assert after["kept_modified"] == [STOPPED]
    assert packs.pack_detail(app.store, "demo", root)["kept_modified"] == [STOPPED]

    # The kept rule is the operator's now: later installs and pack-wide statuses leave it.
    app.store.patch("rules", STOPPED, {"status": "staging"})
    again = packs.install_pack(app.store, "demo", root=root)
    assert again["kept_modified"] == again["removed"] == []
    packs.set_pack_status(app.store, "demo", "active", root=root)
    assert app.store.get("rules", STOPPED).body["status"] == "staging"
    assert record_of(app)["kept_modified"] == [STOPPED]
    app.store.delete("rules", STOPPED)
    assert status_of(app, root)["kept_modified"] == []
    packs.install_pack(app.store, "demo", root=root)
    assert record_of(app)["kept_modified"] == []


def test_an_exception_or_an_override_counts_as_an_edit(app, root):
    ship(root, [rule("deleted"), rule("stopped"), rule("created")])
    packs.install_pack(app.store, "demo", root=root)
    app.store.create("rule_exceptions", {"rule_id": STOPPED, "author": "alice",
                                         "filter": "awsRegion=eu-west-1",
                                         "reason": "Planned work."})
    ship(root, [rule("deleted")], version=2)
    result = packs.install_pack(app.store, "demo", root=root, tuned=[CREATED])
    assert result["kept_modified"] == [CREATED, STOPPED] and result["removed"] == []
    assert app.store.get("rules", STOPPED).body["status"] == "paused"
    assert app.store.get("rules", CREATED).body["status"] == "paused"
    assert len(app.store.list_all("rule_exceptions")) == 1


def test_a_dropped_rule_that_someone_else_took_over_is_left_alone(app, root):
    ship(root, [rule("deleted"), rule("stopped"), rule("created")])
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", STOPPED, {"pack": "other", "status": "active"})   # another pack
    app.store.patch("rules", CREATED, {"managed_by": "sync"})                  # a rule sync
    ship(root, [rule("deleted")], version=2)
    assert status_of(app, root)["removed"] == []
    result = packs.install_pack(app.store, "demo", root=root)
    assert result["removed"] == result["kept_modified"] == result["needs_promote"] == []
    assert app.store.get("rules", STOPPED).body["status"] == "active"
    assert app.store.get("rules", CREATED).body["status"] == "staging"
    assert record_of(app)["rules"] == [DELETED]


def test_an_installation_made_before_digests_of_dropped_rules_were_kept(app, root):
    """The earlier installer listed a dropped rule in the record without its digest.
    Such a rule is removed only when nothing was written to it since it was created."""
    ship(root, [rule("deleted"), rule("stopped"), rule("created")])
    packs.install_pack(app.store, "demo", root=root)
    app.store.patch("rules", CREATED, {"status": "active"})
    old = dict(record_of(app))
    old["hashes"] = {DELETED: old["hashes"][DELETED]}
    old["removed"] = [CREATED, STOPPED]
    app.store.update("rule_packs", "demo", old)
    ship(root, [rule("deleted")])
    assert status_of(app, root)["update"] == {"new": 0, "changed": 0, "removed": 2}
    result = packs.install_pack(app.store, "demo", root=root)
    assert result["removed"] == [STOPPED] and result["kept_modified"] == [CREATED]
    assert not app.store.exists("rules", STOPPED)
    assert app.store.get("rules", CREATED).body["status"] == "paused"


# -------------------------------------------------------------------------- permissions

def test_without_promote_only_what_a_writer_may_do_is_done(app, root):
    ship(root, [rule("deleted"), rule("stopped"), rule("created"), rule("updated"),
                rule("started")])
    packs.install_pack(app.store, "demo", root=root)
    updated, started = "demo.trail.updated", "demo.trail.started"
    app.store.patch("rules", STOPPED, {"status": "active"})               # unedited, active
    app.store.patch("rules", CREATED, dict(EDIT, status="active"))        # edited, active
    app.store.patch("rules", updated, EDIT)                               # edited, staging
    ship(root, [rule("deleted")], version=2)                              # started: untouched
    result = packs.install_pack(app.store, "demo", root=root, can_promote=False)
    assert result["removed"] == [started]                 # in staging: a writer may delete it
    assert result["kept_modified"] == [updated]           # staging to paused is a writer's too
    assert result["needs_promote"] == [CREATED, STOPPED]
    assert app.store.get("rules", STOPPED).body["status"] == "active"
    assert app.store.get("rules", CREATED).body["status"] == "active"
    assert app.store.get("rules", updated).body["status"] == "paused"
    record = record_of(app)
    assert record["rules"] == [CREATED, DELETED, STOPPED]
    assert record["kept_modified"] == [updated]

    # The pack still says that an update is waiting, for someone who may promote.
    waiting = status_of(app, root)
    assert waiting["update_available"] is True and waiting["removed"] == [CREATED, STOPPED]
    assert waiting["update"] == {"new": 0, "changed": 0, "removed": 2}
    done = packs.install_pack(app.store, "demo", root=root, can_promote=True)
    assert done["removed"] == [STOPPED] and done["kept_modified"] == [CREATED]
    assert done["needs_promote"] == []
    assert app.store.get("rules", CREATED).body["status"] == "paused"
    assert not app.store.exists("rules", STOPPED)
    finished = status_of(app, root)
    assert finished["update_available"] is False
    assert finished["kept_modified"] == [CREATED, updated]


def test_pausing_a_pack_with_an_active_rule_needs_promote(app, root):
    packs.install_pack(app.store, "demo", root=root)
    paused = packs.set_pack_status(app.store, "demo", "paused", root=root, can_promote=False)
    assert paused["changed"] == [DELETED, STOPPED]        # nothing was active: a writer may
    app.store.patch("rules", DELETED, {"status": "active"})
    with pytest.raises(PermissionError):
        packs.set_pack_status(app.store, "demo", "paused", root=root, can_promote=False)
    assert app.store.get("rules", DELETED).body["status"] == "active"
    # Back to staging is not a writer's either while a rule is active or paused: the
    # same caller could delete the rules afterwards.
    with pytest.raises(PermissionError):
        packs.set_pack_status(app.store, "demo", "staging", root=root, can_promote=False)
    assert [app.store.get("rules", rule_id).body["status"]
            for rule_id in (DELETED, STOPPED)] == ["active", "paused"]
    back = packs.set_pack_status(app.store, "demo", "staging", root=root)
    assert back["changed"] == [DELETED, STOPPED]


# ------------------------------------------------------------------------------- routes

class Env(object):
    """The pack routes and the rule routes over one app with a detection service."""

    def __init__(self, tmp_path):
        self.root = ship(str(tmp_path / "rules"), [rule("deleted"), rule("stopped"),
                                                   rule("created")])
        self.app = FakeApp(tmp_path / "data", config={"rules_dir": self.root})
        self.service = detect_service.DetectService(self.app, sleep=lambda seconds: None, lag=0)
        self.app.services["detect"] = self.service
        self.router = Router()
        rulepacks.register(self.router)
        detections.register(self.router)
        self._users = {}

    def call(self, method, url, body=None, role=None, status=200):
        if role and role not in self._users:
            self._users[role] = user(self.app, role)
        response = call(self.app, self.router, method, url, body,
                        principal=self._users.get(role))
        found = body_of(response)
        assert response.status == status, (response.status, found)
        return found["error"] if status >= 400 else found


def test_the_routes_say_that_an_update_waits_and_what_an_upgrade_took_out(tmp_path):
    env = Env(tmp_path)
    env.call("POST", "/v1/rule-packs/demo/install")
    env.call("PUT", "/v1/rules/%s/overrides" % CREATED, {"severity": "low"})
    assert env.service.rulebook.versions(STOPPED)
    assert STOPPED in env.service.state.rule_ids()
    ship(env.root, [rule("deleted", severity="critical")])

    listed = env.call("GET", "/v1/rule-packs", role="reader")["items"][0]
    shown = env.call("GET", "/v1/rule-packs/demo", role="reader")
    for entry in (listed, shown):
        assert entry["update_available"] is True
        assert entry["update"] == {"new": 0, "changed": 1, "removed": 2}
        assert entry["version"] == entry["installed_version"] == "1"

    done = env.call("POST", "/v1/rule-packs/demo/install", role="detection_engineer")
    assert done["updated"] == [DELETED]
    assert done["removed"] == [STOPPED]                   # never edited
    assert done["kept_modified"] == [CREATED]             # tuned with an override
    assert done["needs_promote"] == []
    assert env.call("GET", "/v1/rules/%s" % STOPPED, status=404)["code"] == "not_found"
    assert env.call("GET", "/v1/rules/%s" % CREATED)["status"] == "paused"
    assert STOPPED not in env.service.state.rule_ids()    # its run state went with it
    after = env.call("GET", "/v1/rule-packs/demo")
    assert after["update_available"] is False and after["kept_modified"] == [CREATED]
    assert after["update"] == {"new": 0, "changed": 0, "removed": 0}
    assert [item["id"] for item in after["rules"]] == [DELETED]


def test_a_writer_cannot_delete_or_pause_active_rules_through_an_upgrade(tmp_path):
    env = Env(tmp_path)
    env.call("POST", "/v1/rule-packs/demo/install", {"status": "active"})
    ship(env.root, [rule("deleted")])
    done = env.call("POST", "/v1/rule-packs/demo/install", role="agent")
    assert done["needs_promote"] == [CREATED, STOPPED]
    assert done["removed"] == done["kept_modified"] == []
    assert env.call("GET", "/v1/rules/%s" % STOPPED)["status"] == "active"
    assert env.call("GET", "/v1/rule-packs/demo")["update_available"] is True

    refused = env.call("POST", "/v1/rule-packs/demo/status", {"status": "paused"},
                       role="agent", status=403)
    assert refused["needs"] == ["rules:promote"]
    assert env.call("GET", "/v1/rules/%s" % DELETED)["status"] == "active"
    env.call("POST", "/v1/rule-packs/demo/status", {"status": "paused"},
             role="detection_engineer")
    assert env.call("GET", "/v1/rules/%s" % DELETED)["status"] == "paused"
