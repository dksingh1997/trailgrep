"""An exception on an active rule silences alerts as a mute does: it needs `rules:promote`.
On a rule in staging or paused `rules:write` is enough, and removing one always is."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, arn, key_event  # noqa: E402
from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402

BASE = "/v1/rules/%s" % KEY_RULE
URL = BASE + "/exceptions"
ALICE = {"filter": "userIdentity.arn=%s" % arn("alice"), "reason": "alice rotates keys for the team"}


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def audited(env, action):
    return [item for item in env.app.audit_log if item["action"] == action]


def alerts_for(env, seconds, actor):
    """One CreateAccessKey by `actor`, evaluated at the next minute."""
    due = (int(seconds) // 60 + 1) * 60
    env.clock.time = T0 + seconds
    env.service.tick(T0 + seconds)          # time passes for the matcher as well
    env.clock.time = T0 + due + 5
    env.service.observe(key_event(seconds, actor=actor, _id="k-%s-%d" % (actor, seconds)))
    found = env.service.tick(T0 + due)
    env.service.drain()
    return [d for d in found if d["group"]["userIdentity.arn"] == arn(actor)
            and d["window_end"] == iso(T0 + due)]


def test_an_exception_on_an_active_rule_needs_rules_promote(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)            # active
    assert env.ok("GET", BASE, role="reader")["status"] == "active"
    # `agent` may write rules and may not promote them.
    error = env.refused("POST", URL, ALICE, role="agent")
    assert error["needs"] == ["rules:promote"]
    assert "silences alerts" in error["message"]
    assert env.ok("GET", URL, role="reader")["items"] == []
    assert audited(env, "rule_exception.create") == []
    # The rule still alerts on alice: nothing was silenced by the refused request.
    assert len(alerts_for(env, 650, "alice")) == 1
    # Without rules:write it is refused for that reason, as before.
    assert env.refused("POST", URL, ALICE, role="reader")["needs"] == ["rules:write"]

    made = env.ok("POST", URL, ALICE, role="detection_engineer", status=201)
    assert made["author"] == "detection_engineer-user"
    assert [item["id"] for item in env.ok("GET", URL, role="reader")["items"]] == [made["id"]]
    assert alerts_for(env, 7200, "alice") == []
    assert len(alerts_for(env, 9000, "bob")) == 1


def test_it_is_audited_with_what_was_exempted_and_the_status_of_the_rule(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    body = dict(ALICE, expires_at=iso(T0 + 86400))
    made = env.ok("POST", URL, body, role="detection_engineer", status=201)
    records = audited(env, "rule_exception.create")
    assert [(item["target"], item["detail"]) for item in records] == [
        ({"kind": "rules", "id": KEY_RULE},
         {"exception_id": made["id"], "filter": ALICE["filter"], "reason": ALICE["reason"],
          "expires_at": iso(T0 + 86400), "rule_status": "active", "silences_alerts": True})]
    env.ok("DELETE", URL + "/" + made["id"], role="agent")
    assert audited(env, "rule_exception.delete")[-1]["detail"] == {"exception_id": made["id"]}


@pytest.mark.parametrize("status", ["staging", "paused"])
def test_rules_write_is_enough_while_the_rule_alerts_nobody(env, status):
    env.ok("POST", "/v1/rules", doc(sinks=[], status=status), status=201)
    made = env.ok("POST", URL, ALICE, role="agent", status=201)
    assert made["author"] == "agent-user"
    detail = audited(env, "rule_exception.create")[-1]["detail"]
    assert detail["rule_status"] == status and detail["silences_alerts"] is False
    # Promoting the rule keeps the exception; from then on only rules:promote adds more.
    if status == "staging":
        env.ok("POST", BASE + "/promote", role="detection_engineer")
        assert env.ok("GET", URL, role="reader")["total"] == 1
        other = {"filter": "userIdentity.arn=%s" % arn("bob"), "reason": "bob as well"}
        assert env.refused("POST", URL, other, role="agent")["needs"] == ["rules:promote"]


def test_removing_an_exception_needs_rules_write_only(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    made = env.ok("POST", URL, ALICE, role="detection_engineer", status=201)
    assert alerts_for(env, 650, "alice") == []
    env.refused("DELETE", URL + "/" + made["id"], role="reader")
    assert env.ok("DELETE", URL + "/" + made["id"], role="agent") == {
        "deleted": True, "id": made["id"]}
    # The rule alerts on alice again.
    assert len(alerts_for(env, 7200, "alice")) == 1


def test_a_bad_exception_is_still_told_what_is_wrong(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    error = env.refused("POST", URL, {"filter": "a=b"}, role="detection_engineer", status=400)
    assert error["field"] == "reason"
    env.refused("POST", "/v1/rules/no.such-rule/exceptions", ALICE, role="detection_engineer",
                status=404)
    assert audited(env, "rule_exception.create") == []
