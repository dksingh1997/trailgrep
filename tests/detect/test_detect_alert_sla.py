"""Alert response times and targets: what is stamped on an alert, the `sla` object of an
alert view, the list filter, the metrics and the targets setting. The numbers a caller
gets are of the alerts they may see."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0  # noqa: E402
from test_detect_visibility import by_actor  # noqa: E402
from test_detect_visibility import env  # noqa: E402,F401 - the fixture

from trailgrep.detect import sla  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.store import alert_from_detection, apply_alert_changes  # noqa: E402

OPENED = T0 + 720           # when the fixture's four alerts (severity high) were opened
MINUTE, HOUR, DAY = 60, 3600, 86400


def change(env, alert_id, at, **body):  # noqa: F811
    env.clock.time = at
    return env.ok("PATCH", "/v1/alerts/" + alert_id, body)


# --------------------------------------------------------------------------- what is stamped


def test_the_first_acknowledge_and_the_first_close_are_kept_when_an_alert_is_reopened():
    alert = alert_from_detection({"_time": iso(T0), "detection_id": "d1", "severity": "high"})
    assert alert["resolved_at"] is None and alert["reopened_count"] == 0
    apply_alert_changes(alert, {"status": "acknowledged"}, "alice", T0 + 60)
    apply_alert_changes(alert, {"status": "closed"}, "bob", T0 + 600)
    assert (alert["acknowledged_at"], alert["acknowledged_by"]) == (iso(T0 + 60), "alice")
    assert (alert["resolved_at"], alert["resolved_by"]) == (iso(T0 + 600), "bob")
    assert alert["closed_at"] == iso(T0 + 600)
    apply_alert_changes(alert, {"status": "open"}, "carol", T0 + 900)
    assert alert["reopened_count"] == 1 and alert["closed_at"] is None
    assert (alert["reopened_at"], alert["reopened_by"]) == (iso(T0 + 900), "carol")
    assert alert["resolved_at"] == iso(T0 + 600) and alert["acknowledged_at"] == iso(T0 + 60)
    apply_alert_changes(alert, {"status": "acknowledged"}, "carol", T0 + 1000)
    apply_alert_changes(alert, {"status": "closed"}, "carol", T0 + 2000)
    assert alert["acknowledged_at"] == iso(T0 + 60) and alert["acknowledged_by"] == "alice"
    assert alert["resolved_at"] == iso(T0 + 600) and alert["closed_at"] == iso(T0 + 2000)
    apply_alert_changes(alert, {"status": "open"}, "carol", T0 + 3000)
    assert alert["reopened_count"] == 2
    # Closed without a separate acknowledge: it was acknowledged then.
    other = alert_from_detection({"_time": iso(T0), "detection_id": "d2"})
    apply_alert_changes(other, {"status": "closed"}, "bob", T0 + 30)
    assert other["acknowledged_at"] == other["resolved_at"] == iso(T0 + 30)
    # An alert closed before `resolved_at` existed gets it when it is reopened.
    old = {"status": "closed", "closed_at": iso(T0 + 5), "created_at": iso(T0)}
    apply_alert_changes(old, {"status": "open"}, "bob", T0 + 50)
    assert old["resolved_at"] == iso(T0 + 5) and old["reopened_count"] == 1


# --------------------------------------------------------------------------- one alert


def test_every_alert_view_says_when_it_is_due_and_whether_that_was_met(env):  # noqa: F811
    alerts = by_actor(env)
    assert alerts["alice"]["sla"] == {
        "breached": False, "at_risk": False,
        "acknowledge_due_at": iso(OPENED + HOUR), "acknowledge_breached": False,
        "acknowledge_seconds": None,
        "resolve_due_at": iso(OPENED + DAY), "resolve_breached": False, "resolve_seconds": None}
    shown = change(env, alerts["alice"]["id"], OPENED + 10 * MINUTE, action="acknowledge")
    assert shown["sla"]["acknowledge_seconds"] == 600 and shown["sla"]["breached"] is False
    late = change(env, alerts["bob"]["id"], OPENED + 2 * HOUR, action="acknowledge")
    assert late["sla"]["acknowledge_breached"] is True and late["sla"]["breached"] is True
    assert late["sla"]["acknowledge_seconds"] == 2 * HOUR and late["sla"]["at_risk"] is False
    # carol's is neither acknowledged nor due yet at 50 minutes: at risk. At 61: breached.
    env.clock.time = OPENED + 50 * MINUTE
    page = env.ok("GET", "/v1/alerts/" + alerts["carol"]["id"])
    assert page["sla"]["at_risk"] is True and page["sla"]["breached"] is False
    env.clock.time = OPENED + 61 * MINUTE
    assert env.ok("GET", "/v1/alerts/" + alerts["carol"]["id"])["sla"]["breached"] is True
    # A close inside the day meets the resolve target, and stays met after a reopen.
    done = change(env, alerts["alice"]["id"], OPENED + 5 * HOUR, action="close")
    assert (done["resolved_at"], done["sla"]["resolve_seconds"]) == (iso(OPENED + 5 * HOUR),
                                                                     5 * HOUR)
    again = change(env, alerts["alice"]["id"], OPENED + 3 * DAY, action="reopen")
    assert again["reopened_count"] == 1 and again["status"] == "open"
    assert again["resolved_at"] == iso(OPENED + 5 * HOUR)
    assert again["sla"]["resolve_breached"] is False and again["sla"]["breached"] is False
    bulk = env.ok("PATCH", "/v1/alerts", {"ids": [alerts["dave"]["id"]], "action": "close"})
    assert bulk["items"][0]["sla"]["resolve_breached"] is True      # three days: past 1d


def test_the_list_filters_on_breached_and_at_risk(env):  # noqa: F811
    alerts = by_actor(env)
    change(env, alerts["alice"]["id"], OPENED + 10 * MINUTE, action="acknowledge")
    env.clock.time = OPENED + 50 * MINUTE
    risky = env.ok("GET", "/v1/alerts?sla=at_risk")
    assert sorted(item["id"] for item in risky["items"]) == sorted(
        alerts[name]["id"] for name in ("bob", "carol", "dave")) and risky["total"] == 3
    assert env.ok("GET", "/v1/alerts?sla=breached")["total"] == 0
    env.clock.time = OPENED + 2 * HOUR
    late = env.ok("GET", "/v1/alerts?sla=breached")
    assert late["total"] == 3 and all(item["sla"]["breached"] for item in late["items"])
    assert env.ok("GET", "/v1/alerts?sla=at_risk")["total"] == 0
    # A caller with a part of the data: the same filter over what they may see.
    scoped = env.ok("GET", "/v1/alerts?sla=breached", role="prod-only")
    assert [item["id"] for item in scoped["items"]] == [alerts["bob"]["id"]]
    assert scoped["total"] == 1
    env.refused("GET", "/v1/alerts?sla=late", status=400)


# --------------------------------------------------------------------------- many alerts


def test_metrics_count_times_targets_and_open_alerts_by_age(env):  # noqa: F811
    alerts = by_actor(env)
    change(env, alerts["alice"]["id"], OPENED + 10 * MINUTE, action="acknowledge")
    change(env, alerts["bob"]["id"], OPENED + 2 * HOUR, action="acknowledge")
    change(env, alerts["alice"]["id"], OPENED + 5 * HOUR, action="close")
    change(env, alerts["carol"]["id"], OPENED + 30 * HOUR, action="close", assignee="erin")
    env.clock.time = OPENED + 2 * DAY
    found = env.ok("GET", "/v1/alerts/metrics")
    totals = found["totals"]
    assert (totals["opened"], totals["acknowledged"], totals["resolved"]) == (4, 3, 2)
    assert totals["open"] == 2 and totals["reopened"] == 0
    # alice 10m, bob 2h, carol 30h (acknowledged by being closed)
    assert totals["time_to_acknowledge"] == {
        "count": 3, "median_seconds": 2 * HOUR, "p90_seconds": 87840,
        "mean_seconds": (600 + 2 * HOUR + 30 * HOUR) // 3}
    assert totals["time_to_resolve"] == {
        "count": 2, "median_seconds": int(17.5 * HOUR), "p90_seconds": int(27.5 * HOUR),
        "mean_seconds": int(17.5 * HOUR)}
    # acknowledge within the hour: alice. bob and carol were late; dave is still waiting.
    assert totals["sla"]["acknowledge"] == {"met": 1, "breached": 3, "pending": 0,
                                            "no_target": 0, "met_percent": 25.0}
    assert totals["sla"]["resolve"] == {"met": 1, "breached": 3, "pending": 0,
                                        "no_target": 0, "met_percent": 25.0}
    assert totals["open_by_age"] == {"under_1h": 0, "1h_to_4h": 0, "4h_to_1d": 0,
                                     "1d_to_7d": 2, "over_7d": 0}
    assert found["group_by"] == "severity" and [g["key"] for g in found["groups"]] == ["high"]
    assert found["groups"][0]["opened"] == 4 and found["problems"] == []
    assert found["sla_targets"]["high"] == {"acknowledge": "1h", "acknowledge_seconds": 3600,
                                            "resolve": "1d", "resolve_seconds": 86400}
    assert (found["start"], found["end"]) == (iso(OPENED + 2 * DAY - 30 * DAY),
                                              iso(OPENED + 2 * DAY))
    by_owner = env.ok("GET", "/v1/alerts/metrics?group_by=assignee")["groups"]
    assert [(g["key"], g["opened"], g["resolved"]) for g in by_owner] == \
        [("unassigned", 3, 1), ("erin", 1, 1)]
    by_rule = env.ok("GET", "/v1/alerts/metrics?group_by=rule")["groups"]
    assert [(g["key"], g["label"], g["opened"]) for g in by_rule] == [
        ("aws.iam.access-key-created-for-another-user",
         "IAM access key created for another user", 4)]
    by_source = env.ok("GET", "/v1/alerts/metrics?group_by=source_type")["groups"]
    assert [(g["key"], g["opened"]) for g in by_source] == [("aws:cloudtrail", 4)]
    env.refused("GET", "/v1/alerts/metrics?group_by=colour", status=400)
    # A range that holds none of them: nothing opened, but the open ones are still open.
    later = env.ok("GET", "/v1/alerts/metrics?start=%s&end=%s"
                   % (iso(OPENED + DAY), iso(OPENED + 2 * DAY)))["totals"]
    assert later["opened"] == 0 and later["open"] == 2
    assert later["time_to_acknowledge"]["median_seconds"] is None
    assert later["sla"]["acknowledge"]["met_percent"] is None


def test_metrics_count_only_the_alerts_the_caller_may_see(env):  # noqa: F811
    alerts = by_actor(env)
    change(env, alerts["carol"]["id"], OPENED + 5 * MINUTE, action="close")   # in `lab`
    change(env, alerts["alice"]["id"], OPENED + 20 * MINUTE, action="acknowledge")
    env.clock.time = OPENED + 2 * HOUR
    everything = env.ok("GET", "/v1/alerts/metrics")["totals"]
    assert (everything["opened"], everything["resolved"]) == (4, 1)
    part = env.ok("GET", "/v1/alerts/metrics", role="prod-only")["totals"]
    assert (part["opened"], part["acknowledged"], part["resolved"], part["open"]) == (2, 1, 0, 2)
    assert part["time_to_acknowledge"]["median_seconds"] == 20 * MINUTE
    assert part["time_to_resolve"]["count"] == 0          # carol's close is not theirs to count


# --------------------------------------------------------------------------- the targets


def test_the_targets_are_one_validated_setting(env):  # noqa: F811
    shown = env.ok("GET", "/v1/alerts/sla")
    assert shown["targets"] == shown["defaults"] and shown["problems"] == []
    assert shown["targets"]["critical"] == {"acknowledge": "15m", "acknowledge_seconds": 900,
                                            "resolve": "4h", "resolve_seconds": 14400}
    assert shown["targets"]["medium"]["resolve"] == "3d" and shown["targets"]["low"] == {
        "acknowledge": "1d", "acknowledge_seconds": 86400, "resolve": "7d",
        "resolve_seconds": 604800}
    assert "info" not in shown["targets"]
    changed = env.ok("PUT", "/v1/alerts/sla", {"value": {
        "high": {"acknowledge": "5m"}, "low": None, "info": {"resolve": "30d"}}})
    assert changed["targets"]["high"] == {"acknowledge": "5m", "acknowledge_seconds": 300,
                                          "resolve": "1d", "resolve_seconds": 86400}
    assert changed["targets"]["low"]["acknowledge"] is None
    assert changed["targets"]["info"]["resolve_seconds"] == 30 * DAY
    assert changed["targets"]["critical"] == shown["targets"]["critical"]
    assert env.app.store.get("settings", "alert_sla").body["value"]["high"] == {
        "acknowledge": "5m"}
    # It applies at once: ten minutes after opening, the fixture's alerts are late.
    env.clock.time = OPENED + 10 * MINUTE
    assert env.ok("GET", "/v1/alerts?sla=breached")["total"] == 4
    for value, field in (({"urgent": {"acknowledge": "5m"}}, "urgent"),
                         ({"high": {"acknowledge": "soon"}}, "high.acknowledge"),
                         ({"high": {"respond": "5m"}}, "high.respond"),
                         ({"high": {"acknowledge": "2d", "resolve": "1d"}}, "high.acknowledge"),
                         ({"high": {"resolve": 0}}, "high.resolve"),
                         ("fast", "alert_sla")):
        refused = env.refused("PUT", "/v1/alerts/sla", {"value": value}, status=400)
        assert refused["code"] == "invalid_alert_sla" and refused["field"] == field
    env.refused("PUT", "/v1/alerts/sla", {"value": {"high": {"acknowledge": "5m"}}},
                role="prod-only", status=403)
    assert env.ok("GET", "/v1/alerts/sla", role="prod-only")["targets"]["high"][
        "acknowledge"] == "5m"


def test_a_stored_value_that_is_not_valid_is_not_used_and_says_so(env):  # noqa: F811
    env.app.store.set_setting("alert_sla", {"high": {"acknowledge": "whenever"}})
    targets, problems = sla.targets_of(env.app)
    assert targets == sla.validate(None)
    assert len(problems) == 1 and "default targets apply" in problems[0]
    assert env.ok("GET", "/v1/alerts/metrics")["problems"] == problems
    # The configuration key is read when nothing is stored.
    env.app.store.delete("settings", "alert_sla")
    env.app.config["alert_sla"] = {"high": {"acknowledge": 120}}
    assert sla.targets_of(env.app)[0]["high"]["acknowledge"] == 120.0


def test_a_severity_without_a_target_is_never_breached():
    targets = sla.validate({"medium": None})
    alert = {"severity": "medium", "created_at": iso(T0), "status": "open"}
    found = sla.sla_of(alert, targets, T0 + 90 * DAY)
    assert found["acknowledge_due_at"] is None and found["resolve_due_at"] is None
    assert found["breached"] is False and found["at_risk"] is False
    # An alert opened from a check of past data: the clock starts when it was opened.
    old = {"severity": "critical", "created_at": iso(T0 - 9 * DAY), "opened_at": iso(T0),
           "status": "open"}
    found = sla.sla_of(old, sla.validate(None), T0 + 5 * MINUTE)
    assert found["acknowledge_due_at"] == iso(T0 + 15 * MINUTE) and found["breached"] is False
