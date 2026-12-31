"""A maintenance window on a pack mutes every rule installed from it; overrides and
windows outlive a pack upgrade; a pack install is kept in the rules' version history."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_rulepacks_packs import body_of, rule, user, write_pack  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import detections, rulepacks  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402

T0 = 1797760800.0                    # 2026-12-20T10:00:00Z
DELETED, STOPPED = "demo.trail.deleted", "demo.trail.stopped"
WINDOWS = "/v1/rule-packs/demo/maintenance-windows"


class Env(object):
    def __init__(self, tmp_path):
        self.time = T0
        self.root = write_pack(tmp_path / "rules", [rule("deleted"), rule("stopped")])
        self.app = FakeApp(tmp_path / "data", config={"rules_dir": self.root},
                           now=lambda: self.time)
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

    def trail_deleted(self, seconds, region="us-east-1"):
        """A DeleteTrail event at T0 + seconds, evaluated at the next minute."""
        due = (int(seconds) // 60 + 1) * 60
        self.time = T0 + seconds
        self.service.tick(self.time)
        self.time = T0 + due + 5
        self.service.observe({"_time": iso(T0 + seconds), "_type": "aws:cloudtrail",
                              "eventName": "DeleteTrail", "awsRegion": region,
                              "userIdentity": {"arn": "arn:aws:iam::111122223333:user/alice"},
                              "_id": "t%d" % seconds})
        found = self.found = self.service.tick(T0 + due)
        self.service.drain()
        return sorted((d["rule_id"], bool(d.get("muted")), d["suppressed"])
                      for d in found if d["window_end"] == iso(T0 + due))


@pytest.fixture
def env(tmp_path):
    made = Env(tmp_path)
    made.call("POST", "/v1/rule-packs/demo/install", {"status": "active"})
    return made


def audited(env, action):
    return [item for item in env.app.audit_log if item["action"] == action]


def test_a_pack_window_mutes_every_rule_of_the_pack(env):
    made = env.call("POST", WINDOWS, {"duration": "2h", "reason": "Trail migration."},
                    role="detection_engineer", status=201)
    assert made == {"id": made["id"], "scope": "pack", "target": "demo", "start": iso(T0),
                    "end": iso(T0 + 7200), "reason": "Trail migration.",
                    "author": "detection_engineer-user", "created_at": iso(T0),
                    "mutes_active": True, "state": "active"}
    assert [(item["target"], item["detail"]) for item in audited(env, "rule_pack.mute")] == [
        ({"kind": "rule_packs", "id": "demo"},
         {"window_id": made["id"], "start": iso(T0), "end": iso(T0 + 7200),
          "reason": "Trail migration.", "rules": 2})]
    # Shown on the pack and on each of its rules.
    pack = env.call("GET", "/v1/rule-packs/demo", role="reader")
    assert pack["muted"] is True and pack["maintenance_windows"] == [made]
    assert env.call("GET", WINDOWS, role="reader")["items"] == [made]
    for rule_id in (DELETED, STOPPED):
        page = env.call("GET", "/v1/rules/" + rule_id)
        assert page["muted"] is True and page["muted_until"] == iso(T0 + 7200)
        assert page["maintenance_windows"] == [made] and page["status"] == "active"
        assert env.call("GET", "/v1/rules/%s/maintenance-windows" % rule_id)["items"] == [made]
    assert {item["id"]: item["muted"] for item in env.call("GET", "/v1/rules")["items"]} == {
        DELETED: True, STOPPED: True}
    # Matches are recorded, marked, and raise nothing.
    assert env.trail_deleted(650) == [(DELETED, True, True), (STOPPED, True, True)]
    assert env.app.store.count("detections") == 2 and env.app.store.count("alerts") == 0
    stored = env.app.store.list_all("detections")[0].body
    assert stored["maintenance_window"] == made["id"]
    # A pack window is ended on the pack, not on one of its rules.
    env.call("DELETE", "/v1/rules/%s/maintenance-windows/%s" % (DELETED, made["id"]), status=404)
    done = env.call("DELETE", WINDOWS + "/" + made["id"], role="detection_engineer")
    assert done["ended"] is True and done["deleted"] is False
    assert audited(env, "rule_pack.unmute")[0]["detail"]["ended_early"] is True
    assert env.call("GET", "/v1/rule-packs/demo")["muted"] is False
    assert env.trail_deleted(900, region="eu-west-1") == [(DELETED, False, False),
                                                          (STOPPED, False, False)]
    assert env.app.store.count("alerts") == 2


def test_a_rule_window_and_a_pack_window_add_up(env):
    env.call("POST", WINDOWS, {"duration": "1h", "reason": "Pack."}, status=201)
    own = env.call("POST", "/v1/rules/%s/maintenance-windows" % DELETED,
                   {"duration": "3h", "reason": "This rule, longer."}, status=201)
    page = env.call("GET", "/v1/rules/" + DELETED)
    assert sorted(item["scope"] for item in page["maintenance_windows"]) == ["pack", "rule"]
    assert page["muted_until"] == iso(T0 + 3 * 3600)
    assert env.call("GET", "/v1/rules/" + STOPPED)["muted_until"] == iso(T0 + 3600)
    # After the pack window, only the rule with its own window is still muted.
    assert env.trail_deleted(4000) == [(DELETED, True, True), (STOPPED, False, False)]
    assert own["scope"] == "rule" and env.call("GET", WINDOWS)["items"] == []


def test_pack_windows_are_checked_and_need_the_right_permission(env):
    body = {"duration": "1h", "reason": "Quiet."}
    assert env.call("POST", WINDOWS, body, role="reader", status=403)["needs"] == ["rules:write"]
    # The pack has active rules: muting it silences alerts, which needs rules:promote.
    assert env.call("POST", WINDOWS, body, role="agent", status=403)["needs"] == ["rules:promote"]
    assert env.call("GET", "/v1/rule-packs/demo")["maintenance_windows"] == []
    assert audited(env, "rule_pack.mute") == []
    for bad, field in [({"duration": "1h"}, "reason"), ({"reason": "x"}, "end"),
                       ({"duration": "100d", "reason": "x"}, "end")]:
        error = env.call("POST", WINDOWS, bad, status=400)
        assert (error["code"], error["field"]) == ("invalid_maintenance_window", field)
    env.call("POST", "/v1/rule-packs/nope/maintenance-windows", body, status=404)
    env.call("GET", "/v1/rule-packs/nope/maintenance-windows", status=404)
    made = env.call("POST", WINDOWS, body, role="detection_engineer", status=201)
    assert env.call("DELETE", WINDOWS + "/" + made["id"], role="agent",
                    status=403)["needs"] == ["rules:promote"]
    env.call("DELETE", "/v1/rule-packs/demo/maintenance-windows/mw_nope", status=404)
    # With every rule of the pack in staging, rules:write is enough.
    env.call("POST", "/v1/rule-packs/demo/status", {"status": "staging"})
    assert env.call("POST", WINDOWS, body, role="agent", status=201)["author"] == "agent-user"


def test_overrides_and_windows_outlive_a_pack_upgrade(env):
    env.call("PUT", "/v1/rules/%s/overrides" % DELETED, {"severity": "low"})
    env.call("POST", WINDOWS, {"start": iso(T0 + 3600), "duration": "1h", "reason": "Later."},
             status=201)
    write_pack(os.path.dirname(env.root) + "/rules",
               [rule("deleted", description="Sharper words."), rule("stopped")], version=2)
    done = env.call("POST", "/v1/rule-packs/demo/install", {"status": "active"})
    assert str(done["version"]) == "2"
    page = env.call("GET", "/v1/rules/" + DELETED)
    assert page["description"] == "Sharper words." and page["severity"] == "high"
    assert page["effective_severity"] == "low" and page["overrides"]["severity"] == "low"
    assert [item["state"] for item in page["maintenance_windows"]] == ["scheduled"]
    assert env.trail_deleted(650) == [(DELETED, False, False), (STOPPED, False, False)]
    assert {d["rule_id"]: d["severity"] for d in env.found} == {DELETED: "low", STOPPED: "high"}
    # ... and the window still mutes both when its time comes.
    assert env.trail_deleted(4000, region="eu-west-1") == [(DELETED, True, True),
                                                           (STOPPED, True, True)]


def test_a_pack_install_is_kept_in_the_version_history(env):
    first = env.call("GET", "/v1/rules/%s/versions" % DELETED)["items"]
    assert [(item["version"], item["change"], item["by"]) for item in first] == [
        (1, "pack demo 1", "system")]
    write_pack(os.path.dirname(env.root) + "/rules",
               [rule("deleted", severity="critical"), rule("stopped")], version=2)
    env.call("POST", "/v1/rule-packs/demo/install", {"status": "active"},
             role="detection_engineer")
    listing = env.call("GET", "/v1/rules/%s/versions" % DELETED)["items"]
    assert [(item["version"], item["change"], item["by"]) for item in listing] == [
        (2, "pack demo 2", "detection_engineer-user"), (1, "pack demo 1", "system")]
    assert "severity" in listing[0]["changed"]
    # The other rule changed in nothing but the pack version it is stamped with.
    other = env.call("GET", "/v1/rules/%s/versions" % STOPPED)["items"]
    assert [(item["version"], item["changed"]) for item in other] == [(2, ["version"]), (1, [])]
    # Installing the same pack again changes nothing and keeps nothing.
    env.call("POST", "/v1/rule-packs/demo/install", {"status": "active"})
    assert len(env.call("GET", "/v1/rules/%s/versions" % STOPPED)["items"]) == 2
    # The pack's version can be brought back; the next upgrade sees a local edit.
    back = env.call("POST", "/v1/rules/%s/revert" % DELETED, {"version": 1},
                    role="detection_engineer")
    assert back["severity"] == "high" and back["history_version"] == 3
