"""What a caller with `rules:write` only cannot do to the rules a reviewer made active or
paused, through the routes of a rule pack and through a rule's `pack` key.

docs/site/detections/staging-and-promotion.md, "The rules of promotion": "These hold
whoever makes the change", "Send an active or paused rule to `staging` without changing
what it detects | Refused with 403", "Delete a rule that is active or paused | Refused
with 403". docs/spec/product.md, section 7.1: "What can silence or open alerts for
everyone is held to the higher permission", and "A maintenance window, an override and
an exception on an **active** rule need `rules:promote` too".

Two ways around that are closed here:

- `POST /v1/rule-packs/{id}/status {"status": "staging"}` took every active and paused
  rule of the pack to staging for such a caller, who could then delete them.
- A maintenance window on a pack mutes the rules whose `pack` key names it. Such a
  caller made a window on a pack without an active rule (allowed) and then wrote that
  pack's name into an active rule (allowed, the key counted as a description): the rule
  stayed active and was muted for ninety days.

The caller is the built-in role `agent` (`rules:write`, no `rules:promote`); the reviewer
is `detection_engineer`.
"""

import json
import os

import pytest
import yaml

from trailgrep.api import Router
from trailgrep.api.routes import detections, rulepacks
from trailgrep.api.testing import FakeApp, call
from trailgrep.auth import Principal
from trailgrep.detect import service as detect_service
from trailgrep.detect.alerting import iso
from trailgrep.rulepacks import packs

REVIEWER, AUTHOR = "detection_engineer", "agent"
DELETED, STOPPED = "demo.trail.deleted", "demo.trail.stopped"
T0 = 1797760800.0                # 2026-12-20T10:00:00Z
WINDOW = {"duration": "90d", "reason": "quiet"}


def rule(slug, **more):
    """A rule document of the pack `demo`."""
    found = {
        "id": "demo.trail.%s" % slug, "name": "Demo %s" % slug, "severity": "high",
        "description": "Why %s matters." % slug,
        "query": "_type=aws:cloudtrail eventName=DeleteTrail not errorCode:*\n",
        "window": "5m", "every": "1m", "group_by": ["awsRegion"], "dedup": "24h",
        "tags": ["attack.defense-evasion", "attack.t1562.008"],
        "alert": {"title": "Trail deleted by {{ userIdentity.arn }}"},
        "author": "Trailgrep", "license": "Apache-2.0",
        "tests": [{"name": "fires", "now": "2026-12-20T12:00:00Z",
                   "events": [{"_time": "2026-12-20T11:58:00Z", "_type": "aws:cloudtrail",
                               "eventName": "DeleteTrail", "awsRegion": "us-east-1"}],
                   "expect": {"alerts": 1}}],
    }
    found.update(more)
    return found


def write_pack(root, rules, pack_id="demo"):
    """Write a pack folder: `pack.yaml` and one file for each rule."""
    folder = os.path.join(str(root), pack_id)
    os.makedirs(os.path.join(folder, "trail"), exist_ok=True)
    head = {"id": pack_id, "name": "Demo pack", "description": "A pack for tests.",
            "version": 1, "source_types": ["aws:cloudtrail"], "maintainer": "Trailgrep"}
    with open(os.path.join(folder, "pack.yaml"), "w") as handle:
        yaml.safe_dump(head, handle)
    for found in rules:
        path = os.path.join(folder, "trail", found["id"].rsplit(".", 1)[-1] + ".yaml")
        with open(path, "w") as handle:
            yaml.safe_dump(found, handle, sort_keys=False)
    packs._CACHE.clear()        # a loaded pack is cached by file count, size and time
    return str(root)


class Clock(object):
    def __init__(self):
        self.time = T0

    def __call__(self):
        return self.time


class Env(object):
    """The pack routes and the rule routes over one app with a detection service."""

    def __init__(self, tmp_path):
        self.root = write_pack(os.path.join(str(tmp_path), "rules"),
                               [rule("deleted"), rule("stopped")])
        self.clock = Clock()
        self.app = FakeApp(os.path.join(str(tmp_path), "data"), now=self.clock,
                           config={"rules_dir": self.root})
        self.service = detect_service.DetectService(self.app, sleep=lambda seconds: None, lag=0)
        self.app.services["detect"] = self.service
        self.router = Router()
        rulepacks.register(self.router)
        detections.register(self.router)
        self._users = {}

    def user(self, role):
        if role not in self._users:
            record = self.app.auth.create_user("%s-user" % role, roles=[role])
            self._users[role] = Principal("user", user_id=record.id, username="%s-user" % role)
        return self._users[role]

    def ask(self, method, url, body=None, role=None):
        """`(status, body)` of one request."""
        response = call(self.app, self.router, method, url, body,
                        principal=self.user(role) if role else None)
        found = response.body
        return response.status, json.loads(found.decode("utf-8")) \
            if isinstance(found, bytes) else found

    def call(self, method, url, body=None, role=None, status=200):
        """The body of one request that must answer `status`."""
        got, found = self.ask(method, url, body, role)
        assert got == status, (method, url, got, found)
        return found["error"] if status >= 400 else found

    def stored(self, rule_id):
        record = self.app.store.find("rules", rule_id)
        return record.body if record is not None else None

    def status(self, rule_id):
        return (self.stored(rule_id) or {}).get("status")

    def fire(self):
        """One DeleteTrail event and the evaluation that sees it: its detections."""
        self.clock.time += 700
        at = self.clock.time
        self.service.observe({"_time": iso(at - 50), "_type": "aws:cloudtrail",
                              "eventName": "DeleteTrail", "awsRegion": "us-east-1"}, "main")
        return self.service.tick(at + 20)

    def alerts(self, rule_id):
        return [record.body for record in self.app.store.list_all("alerts")
                if record.body.get("rule_id") == rule_id]

    def muted(self, rule_id):
        """Whether the detections of one more match of the rule are muted."""
        return [bool(found.get("muted")) for found in self.fire()
                if found["rule_id"] == rule_id]


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def reviewed(env):
    """A reviewer installed the pack and looked at its rules: one active, one paused."""
    env.call("POST", "/v1/rule-packs/demo/install", role=REVIEWER)
    for rule_id in (DELETED, STOPPED):
        assert env.call("POST", "/v1/rules/%s/promote" % rule_id, role=REVIEWER)["status"] \
            == "active"
    text = env.call("GET", "/v1/rules/%s" % STOPPED, role=REVIEWER)["yaml"]
    assert env.call("PUT", "/v1/rules/%s" % STOPPED, {"yaml": text, "status": "paused"},
                    role=REVIEWER)["status"] == "paused"
    return env


def active_rule(env):
    env.call("POST", "/v1/rule-packs/demo/install", role=REVIEWER)
    assert env.call("POST", "/v1/rules/%s/promote" % DELETED, role=REVIEWER)["status"] == "active"
    return env


def relabel(env, rule_id, pack, role):
    """Send the rule back as it is, with another `pack`: `(status, body)`."""
    found = yaml.safe_load(env.call("GET", "/v1/rules/%s" % rule_id, role=role)["yaml"])
    found["pack"] = pack
    return env.ask("PUT", "/v1/rules/%s" % rule_id, found, role=role)


# ----------------------------------------------------------------- the status of a pack

def test_each_rule_alone_is_refused_and_a_reviewer_may_send_the_pack_back(env):
    """What held before: one rule at a time, and pausing the pack."""
    reviewed(env)
    for rule_id in (DELETED, STOPPED):
        text = env.call("GET", "/v1/rules/%s" % rule_id, role=AUTHOR)["yaml"]
        refused = env.call("PUT", "/v1/rules/%s" % rule_id, {"yaml": text, "status": "staging"},
                           role=AUTHOR, status=403)
        assert refused["needs"] == ["rules:promote"]
        refused = env.call("DELETE", "/v1/rules/%s" % rule_id, role=AUTHOR, status=403)
        assert refused["needs"] == ["rules:promote"]
    refused = env.call("POST", "/v1/rule-packs/demo/status", {"status": "paused"},
                       role=AUTHOR, status=403)
    assert refused["needs"] == ["rules:promote"]
    assert refused["message"] == ("Pausing a pack that has an active rule needs the "
                                  "permission rules:promote.")
    assert (env.status(DELETED), env.status(STOPPED)) == ("active", "paused")
    env.fire()
    assert len(env.alerts(DELETED)) == 1
    done = env.call("POST", "/v1/rule-packs/demo/status", {"status": "staging"}, role=REVIEWER)
    assert done["changed"] == [DELETED, STOPPED]
    assert (env.status(DELETED), env.status(STOPPED)) == ("staging", "staging")


def test_an_author_may_set_a_pack_that_is_all_in_staging(env):
    env.call("POST", "/v1/rule-packs/demo/install", role=AUTHOR)
    done = env.call("POST", "/v1/rule-packs/demo/status", {"status": "staging"}, role=AUTHOR)
    assert done["unchanged"] == [DELETED, STOPPED] and done["changed"] == []
    done = env.call("POST", "/v1/rule-packs/demo/status", {"status": "paused"}, role=AUTHOR)
    assert done["changed"] == [DELETED, STOPPED]


def test_an_author_cannot_send_the_active_and_paused_rules_of_a_pack_to_staging(env):
    reviewed(env)
    refused = env.call("POST", "/v1/rule-packs/demo/status", {"status": "staging"},
                       role=AUTHOR, status=403)
    assert refused["needs"] == ["rules:promote"]
    assert refused["message"] == ("Sending a pack that has an active or a paused rule back "
                                  "to staging needs the permission rules:promote.")
    assert (env.status(DELETED), env.status(STOPPED)) == ("active", "paused")


@pytest.mark.parametrize("left", ["active", "paused"])
def test_one_active_or_one_paused_rule_is_enough_to_refuse_it(env, left):
    reviewed(env)
    other = STOPPED if left == "active" else DELETED
    text = env.call("GET", "/v1/rules/%s" % other, role=REVIEWER)["yaml"]
    env.call("PUT", "/v1/rules/%s" % other, {"yaml": text, "status": "staging"}, role=REVIEWER)
    before = (env.status(DELETED), env.status(STOPPED))
    assert left in before and "staging" in before
    env.call("POST", "/v1/rule-packs/demo/status", {"status": "staging"}, role=AUTHOR,
             status=403)
    assert (env.status(DELETED), env.status(STOPPED)) == before


def test_the_rule_a_reviewer_made_active_still_alerts_and_is_still_there(env):
    reviewed(env)
    env.ask("POST", "/v1/rule-packs/demo/status", {"status": "staging"}, role=AUTHOR)
    env.fire()
    assert len(env.alerts(DELETED)) == 1
    assert [env.ask("DELETE", "/v1/rules/%s" % rule_id, role=AUTHOR)[0]
            for rule_id in (DELETED, STOPPED)] == [403, 403]
    assert env.stored(DELETED) is not None and env.stored(STOPPED) is not None


# ---------------------------------------------------------- a rule's `pack` and windows

def test_the_active_rule_alerts_and_an_author_may_not_mute_it(env):
    active_rule(env)
    for url in ("/v1/rules/%s/maintenance-windows" % DELETED,
                "/v1/rule-packs/demo/maintenance-windows"):
        assert env.call("POST", url, WINDOW, role=AUTHOR, status=403)["needs"] \
            == ["rules:promote"]
    assert env.muted(DELETED) == [False]
    assert len(env.alerts(DELETED)) == 1


def test_a_reviewer_mutes_the_rule_through_its_pack(env):
    active_rule(env)
    made = env.call("POST", "/v1/rule-packs/demo/maintenance-windows", WINDOW, role=REVIEWER,
                    status=201)
    assert made["mutes_active"] is True
    assert env.muted(DELETED) == [True]
    assert env.alerts(DELETED) == []


def test_an_author_cannot_mute_an_active_rule_by_moving_it_into_a_muted_pack(env):
    active_rule(env)
    mine = dict(rule("mine"), id="author.own-rule", pack="quiet", status="staging")
    assert env.call("POST", "/v1/rules", mine, role=AUTHOR, status=201)["status"] == "staging"
    made = env.call("POST", "/v1/rule-packs/quiet/maintenance-windows", WINDOW, role=AUTHOR,
                    status=201)
    assert made["mutes_active"] is False
    status, answer = relabel(env, DELETED, "quiet", AUTHOR)
    assert status == 403 and answer["error"]["needs"] == ["rules:promote"]
    assert "pack" in answer["error"]["message"]
    assert env.stored(DELETED)["pack"] == "demo" and env.status(DELETED) == "active"
    assert env.muted(DELETED) == [False]
    assert len(env.alerts(DELETED)) == 1


def test_nor_by_moving_it_into_a_pack_a_reviewer_muted(env):
    active_rule(env)
    other = dict(rule("other"), id="other.pack-rule", pack="other", status="staging")
    env.call("POST", "/v1/rules", other, role=REVIEWER, status=201)
    env.call("POST", "/v1/rule-packs/other/maintenance-windows", WINDOW, role=REVIEWER,
             status=201)
    status, _ = relabel(env, DELETED, "other", AUTHOR)
    assert status == 403
    assert env.muted(DELETED) == [False]
    assert len(env.alerts(DELETED)) == 1


def test_a_reviewer_may_move_an_active_rule_and_then_its_new_pack_mutes_it(env):
    active_rule(env)
    other = dict(rule("other"), id="other.pack-rule", pack="other", status="staging")
    env.call("POST", "/v1/rules", other, role=REVIEWER, status=201)
    env.call("POST", "/v1/rule-packs/other/maintenance-windows", WINDOW, role=REVIEWER,
             status=201)
    status, shown = relabel(env, DELETED, "other", REVIEWER)
    assert status == 200 and shown["status"] == "active" and shown["muted"] is True
    assert env.muted(DELETED) == [True]


@pytest.mark.parametrize("scope", ["pack", "rule"])
def test_a_window_an_author_made_does_not_mute_a_rule_that_is_promoted_later(env, scope):
    """The window is made while no rule it covers is active, which `rules:write` may do.
    When a reviewer promotes the rule, nobody with `rules:promote` has agreed to the
    mute: the rule alerts, and its page does not call it muted."""
    env.call("POST", "/v1/rule-packs/demo/install", role=REVIEWER)
    url = "/v1/rule-packs/demo/maintenance-windows" if scope == "pack" \
        else "/v1/rules/%s/maintenance-windows" % DELETED
    made = env.call("POST", url, WINDOW, role=AUTHOR, status=201)
    assert made["mutes_active"] is False
    assert env.muted(DELETED) == [True]            # in staging: recorded as muted
    shown = env.call("POST", "/v1/rules/%s/promote" % DELETED, role=REVIEWER)
    assert shown["status"] == "active" and shown["muted"] is False
    assert [window["mutes_active"] for window in shown["maintenance_windows"]] == [False]
    assert env.muted(DELETED) == [False]
    assert len(env.alerts(DELETED)) == 1


def test_a_window_a_reviewer_made_before_the_promotion_mutes_the_promoted_rule(env):
    env.call("POST", "/v1/rule-packs/demo/install", role=REVIEWER)
    env.call("POST", "/v1/rule-packs/demo/maintenance-windows", WINDOW, role=REVIEWER,
             status=201)
    shown = env.call("POST", "/v1/rules/%s/promote" % DELETED, role=REVIEWER)
    assert shown["muted"] is True
    assert env.muted(DELETED) == [True]
    assert env.alerts(DELETED) == []


def test_an_install_by_an_author_does_not_bring_an_active_rule_into_the_pack(env):
    """The same rule, made by hand without a `pack` and active. An author mutes the
    pack, which has no active rule, and installs it: the install would write the pack's
    name into the rule. It leaves the rule as it is and says why."""
    by_hand = dict(rule("deleted"), status="active")
    env.call("POST", "/v1/rules", by_hand, role=REVIEWER, status=201)
    done = env.call("POST", "/v1/rule-packs/demo/install", role=AUTHOR)
    assert [item["id"] for item in done["errors"]] == [DELETED]
    assert "rules:promote" in done["errors"][0]["message"]
    assert env.stored(DELETED).get("pack") is None and env.status(DELETED) == "active"
    env.call("POST", "/v1/rule-packs/demo/maintenance-windows", WINDOW, role=REVIEWER,
             status=201)
    assert env.muted(DELETED) == [False]
    # Someone who may promote installs it: the rule is the pack's, and muted with it.
    env.call("POST", "/v1/rule-packs/demo/install", role=REVIEWER)
    assert env.stored(DELETED)["pack"] == "demo"
    assert env.muted(DELETED) == [True]
