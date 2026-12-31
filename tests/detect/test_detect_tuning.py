"""Tuning a rule without editing it: severity and dedup overrides, maintenance windows,
the dedup window, staging and exceptions end to end, and noisy rules in rule health."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import BULK_READ_RULE, T0, arn, key_event, read_event  # noqa: E402
from test_detect_routes import HOOK, KEY_RULE, READ_RULE, Env, _sink, doc  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.evaluator import STREAM_NOTE  # noqa: E402

BASE = "/v1/rules/" + KEY_RULE
WINDOWS = BASE + "/maintenance-windows"


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def fire(env, seconds, actor="alice", name=None):
    """One CreateAccessKey event at T0 + seconds, evaluated at the next minute. Returns
    the detections of that evaluation (the ones of the minutes before it, which see
    older events again, are left out)."""
    due = (int(seconds) // 60 + 1) * 60
    env.clock.time = T0 + seconds
    env.service.tick(T0 + seconds)          # time passes for the matcher as well
    env.clock.time = T0 + due + 5
    env.service.observe(key_event(seconds, actor=actor, _id=name or "k%d" % seconds))
    found = env.service.tick(T0 + due)
    env.service.drain()
    return [d for d in found if d["window_end"] == iso(T0 + due)
            and d["group"]["userIdentity.arn"] == arn(actor)]


def audited(env, action):
    return [item for item in env.app.audit_log if item["action"] == action]


# --------------------------------------------------------------------------- overrides


def test_severity_and_dedup_are_overridden_without_editing_the_rule(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    assert env.ok("GET", BASE + "/overrides", role="reader") == {
        "rule_id": KEY_RULE, "overrides": None, "effective_severity": "high"}
    env.clock.time = T0 + 30
    put = env.ok("PUT", BASE + "/overrides", {"severity": "low", "dedup": "600s"},
                 role="detection_engineer")
    assert put["effective_severity"] == "low"
    assert put["overrides"] == {"severity": "low", "dedup": "10m", "rule_severity": "high",
                                "rule_dedup": "1h", "at": iso(T0 + 30),
                                "by": "detection_engineer-user"}
    # The rule itself is as it was; its page and the list say what it alerts with.
    stored = env.app.store.get("rules", KEY_RULE).body
    assert stored["severity"] == "high" and stored["dedup"] == "1h"
    page = env.ok("GET", BASE)
    assert page["severity"] == "high" and page["effective_severity"] == "low"
    assert page["overrides"]["dedup"] == "10m"
    listed = env.ok("GET", "/v1/rules")["items"][0]
    assert listed["severity"] == "high" and listed["effective_severity"] == "low"
    # Alerts carry the overridden severity, and the dedup window is the overridden one:
    # with the rule's own hour the second match would have been suppressed.
    assert [d["severity"] for d in fire(env, 650)] == ["low"]
    assert [d["suppressed"] for d in fire(env, 800)] == [True]
    assert [d["suppressed"] for d in fire(env, 1400)] == [False]
    alerts = env.ok("GET", "/v1/alerts")["items"]
    assert [alert["severity"] for alert in alerts] == ["low", "low"]
    # It is audited, with what was set.
    assert [(item["target"], item["detail"]) for item in audited(env, "rule.override")] == [
        ({"kind": "rules", "id": KEY_RULE},
         {"severity": "low", "dedup": "10m", "rule_severity": "high", "removed": False})]
    # An edit of the rule leaves the overrides alone.
    env.ok("PUT", BASE, doc(sinks=[], description="Clearer words."))
    assert env.ok("GET", BASE)["effective_severity"] == "low"
    # `{}` removes them.
    gone = env.ok("PUT", BASE + "/overrides", {})
    assert gone["overrides"] is None and gone["effective_severity"] == "high"
    assert audited(env, "rule.override")[-1]["detail"]["removed"] is True
    assert [d["severity"] for d in fire(env, 9000, actor="bob")] == ["high"]


def test_overrides_are_checked_and_need_the_right_permission(env):
    env.ok("POST", "/v1/rules", doc(), status=201)
    for body, field in [({"severity": "urgent"}, "severity"), ({"dedup": "soon"}, "dedup"),
                        ({"dedup": "90d"}, "dedup"), ({"query": "*"}, "query")]:
        error = env.refused("PUT", BASE + "/overrides", body, status=400)
        assert (error["code"], error["field"]) == ("invalid_override", field), body
    env.refused("PUT", "/v1/rules/no.such-rule/overrides", {"severity": "low"}, status=404)
    env.refused("GET", "/v1/rules/no.such-rule/overrides", status=404)
    # Reading rules is not enough; and what an active rule alerts with is changed only
    # with rules:promote, as pausing or editing it would be.
    assert env.refused("PUT", BASE + "/overrides", {"severity": "low"},
                       role="reader")["needs"] == ["rules:write"]
    assert env.refused("PUT", BASE + "/overrides", {"severity": "low"},
                       role="agent")["needs"] == ["rules:promote"]
    assert env.service.state.override(KEY_RULE) is None and audited(env, "rule.override") == []
    env.ok("PUT", BASE, doc(status="staging"))
    assert env.ok("PUT", BASE + "/overrides", {"severity": "low"},
                  role="agent")["overrides"]["by"] == "agent-user"
    # Only one of the two may be set; the other stays the rule's own.
    assert env.ok("GET", BASE)["overrides"]["rule_dedup"] == "1h"
    assert "dedup" not in env.ok("GET", BASE)["overrides"]
    # Deleting the rule forgets its overrides.
    env.ok("DELETE", BASE)
    assert env.service.state.override(KEY_RULE) is None


# --------------------------------------------------------------------------- maintenance windows


def test_a_maintenance_window_mutes_a_rule_and_is_shown_on_it(env):
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    env.ok("POST", "/v1/rules", doc(), status=201)                    # sinks: [secops-slack]
    made = env.ok("POST", WINDOWS, {"duration": "1h", "reason": " Planned key rotation. "},
                  role="detection_engineer", status=201)
    assert made == {"id": made["id"], "scope": "rule", "target": KEY_RULE, "start": iso(T0),
                    "end": iso(T0 + 3600), "reason": "Planned key rotation.",
                    "author": "detection_engineer-user", "created_at": iso(T0),
                    "mutes_active": True, "state": "active"}
    assert [(item["target"], item["detail"]) for item in audited(env, "rule.mute")] == [
        ({"kind": "rules", "id": KEY_RULE},
         {"window_id": made["id"], "start": iso(T0), "end": iso(T0 + 3600),
          "reason": "Planned key rotation."})]
    # Shown on the rule, in the list and in the health view.
    page = env.ok("GET", BASE, role="reader")
    assert page["muted"] is True and page["muted_until"] == iso(T0 + 3600)
    assert page["maintenance_windows"] == [made] and page["status"] == "active"
    listed = env.ok("GET", "/v1/rules")["items"][0]
    assert (listed["muted"], listed["muted_until"]) == (True, iso(T0 + 3600))
    assert env.ok("GET", WINDOWS, role="reader")["items"] == [made]
    # A match inside the window is recorded, marked, and goes nowhere.
    found = fire(env, 650)
    assert [(d["muted"], d["suppressed"], d["maintenance_window"]) for d in found] == [
        (True, True, made["id"])]
    assert env.app.store.count("detections") == 1 and env.app.store.count("alerts") == 0
    assert env.transport.requests == []
    # After the window the same principal alerts at once: a muted match starts no dedup.
    after = fire(env, 3700)
    assert [(d.get("muted", False), d["suppressed"]) for d in after] == [(False, False)]
    assert env.app.store.count("alerts") == 1
    assert [request.url for request in env.transport.requests] == [HOOK]
    page = env.ok("GET", BASE)
    assert page["muted"] is False and page["maintenance_windows"] == []
    ended = env.ok("GET", WINDOWS + "?ended=true")["items"]
    assert [(item["id"], item["state"]) for item in ended] == [(made["id"], "ended")]


def test_a_window_can_be_planned_ended_early_and_cancelled(env):
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    planned = env.ok("POST", WINDOWS, {"start": iso(T0 + 3600), "end": iso(T0 + 7200),
                                       "reason": "Tonight's migration."}, status=201)
    assert planned["state"] == "scheduled"
    assert env.ok("GET", BASE)["muted"] is False
    assert [d["suppressed"] for d in fire(env, 650)] == [False]       # not muted yet
    found = fire(env, 4000, actor="bob")
    assert [d.get("maintenance_window") for d in found] == [planned["id"]]
    assert env.ok("GET", BASE)["muted"] is True
    # Ending it now keeps it, ending now: what it muted is not raised afterwards, and
    # the next thing that happens alerts.
    assert env.ok("DELETE", WINDOWS + "/" + planned["id"], role="detection_engineer") == {
        "deleted": False, "ended": True, "id": planned["id"], "end": iso(T0 + 4025)}
    assert audited(env, "rule.unmute")[0]["detail"] == {
        "window_id": planned["id"], "start": iso(T0 + 3600), "end": iso(T0 + 4025),
        "ended_early": True}
    assert env.ok("GET", BASE)["muted"] is False
    env.clock.time = T0 + 4085
    again = [d for d in env.service.tick(T0 + 4080)]                  # bob's event, again
    assert [(d["muted"], d["suppressed"]) for d in again] == [(True, True)]
    assert [(d.get("muted", False), d["suppressed"])
            for d in fire(env, 4100, actor="bob")] == [(False, False)]
    assert env.app.store.count("alerts") == 2
    ended = env.ok("GET", WINDOWS + "?ended=true")["items"]
    assert [(item["state"], item["end"]) for item in ended] == [("ended", iso(T0 + 4025))]
    # A window that is over, or has not started, is removed.
    assert env.ok("DELETE", WINDOWS + "/" + planned["id"])["deleted"] is True
    env.refused("DELETE", WINDOWS + "/" + planned["id"], status=404)
    later = env.ok("POST", WINDOWS, {"start": iso(T0 + 86400), "duration": "1h",
                                     "reason": "Tomorrow."}, status=201)
    assert env.ok("DELETE", WINDOWS + "/" + later["id"]) == {
        "deleted": True, "ended": False, "id": later["id"], "end": iso(T0 + 90000)}
    assert env.ok("GET", WINDOWS + "?ended=true")["items"] == []
    # Two windows at once: the rule is muted until the later one ends.
    env.clock.time = T0 + 5000
    env.ok("POST", WINDOWS, {"duration": "10m", "reason": "One."}, status=201)
    env.ok("POST", WINDOWS, {"duration": "2h", "reason": "Two."}, status=201)
    assert env.ok("GET", BASE)["muted_until"] == iso(T0 + 5000 + 7200)
    # Deleting the rule forgets its windows.
    env.ok("DELETE", BASE)
    assert env.service.state.windows("rule", KEY_RULE, None) == []


def test_windows_are_checked_and_need_the_right_permission(env):
    env.ok("POST", "/v1/rules", doc(), status=201)
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE, status="staging"), status=201)
    for body, field in [({"duration": "1h"}, "reason"), ({"duration": "1h", "reason": " "}, "reason"),
                        ({"reason": "x"}, "end"), ({"end": "later", "reason": "x"}, "end"),
                        ({"end": iso(T0 - 60), "reason": "x"}, "end"),
                        ({"start": iso(T0 + 60), "end": iso(T0 + 30), "reason": "x"}, "end"),
                        ({"end": iso(T0 + 60), "duration": "1h", "reason": "x"}, "duration"),
                        ({"duration": "a while", "reason": "x"}, "duration"),
                        ({"duration": "91d", "reason": "x"}, "end"),
                        ({"start": "then", "duration": "1h", "reason": "x"}, "start"),
                        ({"duration": "1h", "reason": "x", "rule": "*"}, "rule")]:
        error = env.refused("POST", WINDOWS, body, status=400)
        assert (error["code"], error["field"]) == ("invalid_maintenance_window", field), body
    env.refused("POST", "/v1/rules/no.such-rule/maintenance-windows",
                {"duration": "1h", "reason": "x"}, status=404)
    env.refused("GET", "/v1/rules/no.such-rule/maintenance-windows", status=404)
    body = {"duration": "1h", "reason": "Quiet, please."}
    assert env.refused("POST", WINDOWS, body, role="reader")["needs"] == ["rules:write"]
    env.refused("POST", WINDOWS, body, role="analyst")
    # Muting an active rule silences alerts, as pausing it does: rules:promote.
    assert env.refused("POST", WINDOWS, body, role="agent")["needs"] == ["rules:promote"]
    assert env.service.state.windows("rule", KEY_RULE, None) == [] and audited(env, "rule.mute") == []
    made = env.ok("POST", WINDOWS, body, role="detection_engineer", status=201)
    assert env.refused("DELETE", WINDOWS + "/" + made["id"],
                       role="agent")["needs"] == ["rules:promote"]
    env.refused("DELETE", WINDOWS + "/" + made["id"], role="reader")
    assert env.ok("GET", BASE)["muted"] is True
    # A rule in staging raises no alerts; rules:write is enough to mute it.
    other = "/v1/rules/%s/maintenance-windows" % READ_RULE
    mine = env.ok("POST", other, body, role="agent", status=201)
    assert mine["author"] == "agent-user"
    # A window belongs to its rule.
    env.refused("DELETE", WINDOWS + "/" + mine["id"], status=404)
    env.ok("DELETE", other + "/" + mine["id"], role="agent")
    env.refused("GET", WINDOWS, role="ingest")


def test_windows_survive_a_restart(tmp_path):
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    made = env.ok("POST", WINDOWS, {"duration": "1h", "reason": "Rotation."}, status=201)
    env.ok("PUT", BASE + "/overrides", {"severity": "critical"})
    again = Env(tmp_path)
    page = again.ok("GET", BASE)
    assert page["muted"] is True and page["maintenance_windows"][0]["id"] == made["id"]
    assert page["effective_severity"] == "critical"
    assert [(d["muted"], d["severity"]) for d in fire(again, 650)] == [(True, "critical")]
    assert again.app.store.count("alerts") == 0


# --------------------------------------------------------------------------- the rest, end to end


def test_dedup_staging_and_exceptions_work_together(env):
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    env.ok("POST", "/v1/rules", doc(dedup="30m"), status=201)
    # Dedup: one alert per principal per 30 minutes; later matches are kept, suppressed.
    assert [d["suppressed"] for d in fire(env, 650)] == [False]
    assert [d["suppressed"] for d in fire(env, 900)] == [True]
    assert [d["suppressed"] for d in fire(env, 950, actor="bob")] == [False]
    assert [d["suppressed"] for d in fire(env, 2500)] == [False]      # 30 minutes on
    assert env.app.store.count("alerts") == 3 and len(env.transport.requests) == 3
    # An exception: matches of alice are no longer detections at all.
    env.ok("POST", BASE + "/exceptions", {"filter": "userIdentity.userName=alice",
                                          "reason": "The deploy pipeline."}, status=201)
    assert fire(env, 9000) == []
    assert len(fire(env, 9010, actor="carol")) == 1
    # Staging: what would alert is recorded and counted, and nothing is sent.
    env.ok("PUT", BASE, doc(dedup="30m", status="staging"))
    sent = len(env.transport.requests)
    would = fire(env, 20000, actor="dave")
    assert [(d["status"], d["suppressed"]) for d in would] == [("staging", False)]
    assert env.app.store.count("alerts") == 4 and len(env.transport.requests) == sent
    assert env.ok("GET", BASE)["hits_7d"] == 5                        # 4 alerts and 1 would-be


# --------------------------------------------------------------------------- rule health


def test_rule_health_names_the_noisy_rules(env):
    env.ok("POST", "/v1/rules", doc(sinks=[], dedup="1m"), status=201)
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE), status=201)
    quiet = env.ok("GET", "/v1/rules/health", role="reader")
    assert quiet["total"] == 2 and quiet["counts"] == {
        "errors": 0, "noisy": 0, "muted": 0, "never_fired": 0, "catching_up": 0, "waiting": 0}
    row = [item for item in quiet["items"] if item["rule_id"] == KEY_RULE][0]
    assert (row["alerts_7d"], row["alerts_per_day"], row["noisy"]) == (0, 0.0, False)
    assert row["false_positive_share"] == 0.0 and row["closed_false_positive_share"] is None
    # A stream rule cannot catch up, and says so.
    assert row["catch_up"]["supported"] is False and row["catch_up"]["note"] == STREAM_NOTE
    # Six alerts in a week, five closed as false positives: mostly noise.
    for number in range(6):
        fire(env, 650 + number, actor="user%d" % number)
    alerts = env.ok("GET", "/v1/alerts")["items"]
    for alert in alerts[:5]:
        env.ok("PATCH", "/v1/alerts/" + alert["id"],
               {"status": "closed", "verdict": "false_positive"}, role="analyst")
    env.ok("PATCH", "/v1/alerts/" + alerts[5]["id"],
           {"status": "closed", "verdict": "true_positive"}, role="analyst")
    env.ok("POST", WINDOWS, {"duration": "1h", "reason": "Being tuned."}, status=201)
    health = env.ok("GET", "/v1/rules/health")
    assert [item["rule_id"] for item in health["items"]] == [KEY_RULE, READ_RULE]   # noisy first
    row = health["items"][0]
    assert (row["alerts_7d"], row["alerts_per_day"], row["closed_7d"]) == (6, 0.86, 6)
    assert row["false_positive_share"] == 0.83 and row["closed_false_positive_share"] == 0.83
    assert row["noisy"] is True and row["muted"] is True and row["muted_until"]
    assert health["counts"]["noisy"] == 1 and health["counts"]["muted"] == 1
    only = env.ok("GET", "/v1/rules/health?noisy=true")
    assert [item["rule_id"] for item in only["items"]] == [KEY_RULE] and only["total"] == 1
    page = env.ok("GET", "/v1/rules/health?limit=1")
    assert len(page["items"]) == 1 and page["next"] == "o1"
    assert env.ok("GET", "/v1/rules/health?cursor=o1")["items"][0]["rule_id"] == READ_RULE
    # The rule list says the same.
    listed = {item["id"]: item for item in env.ok("GET", "/v1/rules")["items"]}
    assert listed[KEY_RULE]["noise"] == {"alerts_per_day": 0.86, "false_positive_share": 0.83}
    # It needs rules:read.
    assert env.refused("GET", "/v1/rules/health", role="ingest")["needs"] == ["rules:read"]


def test_a_scheduled_rule_is_muted_by_the_time_of_its_window(env):
    """A scheduled rule's detection is muted when the evaluation time falls in the
    window, whenever the evaluation runs."""
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE), status=201)
    base = "/v1/rules/%s/maintenance-windows" % READ_RULE
    env.ok("POST", base, {"start": iso(T0 + 600), "end": iso(T0 + 1200),
                          "reason": "Backup job."}, status=201)
    env.clock.time = T0 + 700
    for number in range(3):
        env.service.observe(read_event(650 + number, key="k%d" % number, _id="r%d" % number))
    found = env.service.tick(T0 + 720)
    assert [(d["group"]["userIdentity.arn"], d["muted"]) for d in found] == [(arn("alice"), True)]
    assert env.app.store.count("alerts") == 0
    env.clock.time = T0 + 1300
    for number in range(3):
        env.service.observe(read_event(1210 + number, key="k%d" % number, _id="s%d" % number))
    late = [d for d in env.service.tick(T0 + 1260) if not d["suppressed"]]
    assert len(late) == 1 and not late[0].get("muted") and env.app.store.count("alerts") == 1
