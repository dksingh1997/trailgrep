"""The figures beside each rule (`hits_7d`, `last_fired_at`, `alerts_7d`,
`alerts_per_day`, `noisy`, `never_fired`) are counted over every alert of the period.

docs/site/detections/rule-health.md: "`alerts_7d`, `alerts_per_day`: Alerts the rule
opened in the last 7 days, and their daily average" and "`never_fired`: The rule is
active, is at least 30 days old and has opened no alert in 30 days".

They used to be added up from the newest 5,000 alerts of the period, and nothing in the
answer said so: a rule whose alerts of the week were older than those 5,000 was shown
with 0 hits and no last firing, and after 30 quiet-looking days as never fired. The
alerts are counted by the database now, rule by rule, and so are the detections of a
staging rule, which stopped at 1,000.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import BULK_READ_RULE, T0  # noqa: E402
from test_detect_routes import KEY_RULE, READ_RULE, Env, doc  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402

QUIET = 30
#: The alerts the old count stopped after.
OLD_SCAN = 5000
DAY = 86400


def _env(tmp_path, loud, age_days=7, quiet_days=3, loud_days=2, step=30):
    """The key rule opened 30 alerts `quiet_days` ago; the read rule opened `loud` alerts
    since."""
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE), status=201)
    now = T0 + age_days * DAY
    with env.app.store.transaction():
        for number in range(QUIET):
            env.app.store.create("alerts", {
                "rule_id": KEY_RULE, "title": "Key %d" % number, "status": "open",
                "severity": "high", "time": iso(now - quiet_days * DAY + number)})
        for number in range(loud):
            env.app.store.create("alerts", {
                "rule_id": READ_RULE, "title": "Reads %d" % number, "status": "open",
                "severity": "medium", "time": iso(now - loud_days * DAY + number * step)})
    env.clock.time = now
    return env


def _rows(env):
    listed = env.ok("GET", "/v1/rules")
    health = env.ok("GET", "/v1/rules/health")
    return ({item["id"]: item for item in listed["items"]},
            {item["rule_id"]: item for item in health["items"]})


def test_at_the_old_scan_every_rule_has_its_count(tmp_path):
    """For comparison: 30 + 4,970 alerts of the week are exactly 5,000."""
    env = _env(tmp_path, OLD_SCAN - QUIET)
    rules, health = _rows(env)
    assert rules[KEY_RULE]["hits_7d"] == QUIET and rules[KEY_RULE]["last_fired_at"]
    assert health[KEY_RULE]["alerts_7d"] == QUIET
    assert rules[READ_RULE]["hits_7d"] == OLD_SCAN - QUIET


def test_above_the_old_scan_every_rule_has_its_count(tmp_path):
    loud = OLD_SCAN + 400
    env = _env(tmp_path, loud)
    assert env.ok("GET", "/v1/alerts?rule_id=%s&start=-7d" % KEY_RULE)["total"] == QUIET
    rules, health = _rows(env)
    got = (rules[KEY_RULE]["hits_7d"], health[KEY_RULE]["alerts_7d"],
           rules[READ_RULE]["hits_7d"], health[READ_RULE]["alerts_7d"])
    assert got == (QUIET, QUIET, loud, loud), (
        "the key rule opened %d alerts in the last 7 days and the read rule %d; the lists "
        "say hits_7d=%r (last_fired_at=%r), alerts_7d=%r and hits_7d=%r, alerts_7d=%r"
        % (QUIET, loud, got[0], rules[KEY_RULE]["last_fired_at"], got[1], got[2], got[3]))
    now = env.clock.time
    assert rules[KEY_RULE]["last_fired_at"] == iso(now - 3 * DAY + QUIET - 1)
    assert rules[READ_RULE]["last_fired_at"] == iso(now - 2 * DAY + (loud - 1) * 30)
    assert health[READ_RULE]["alerts_per_day"] == round(loud / 7.0, 2)
    assert health[READ_RULE]["noisy"] is True and health[KEY_RULE]["noisy"] is False
    # The page of one rule gives the figures of its row.
    page = env.ok("GET", "/v1/rules/" + KEY_RULE)
    assert (page["hits_7d"], page["last_fired_at"]) == (QUIET, rules[KEY_RULE]["last_fired_at"])


def test_a_rule_that_fired_this_month_is_not_called_never_fired(tmp_path):
    """The 30 days of `never_fired` were read through the same 5,000 alerts, so a rule
    that fired 20 days ago, before 5,400 newer alerts, was marked."""
    env = _env(tmp_path, OLD_SCAN + 400, age_days=60, quiet_days=20, loud_days=10, step=60)
    assert env.ok("GET", "/v1/alerts?rule_id=%s&start=-30d" % KEY_RULE)["total"] == QUIET
    health = env.ok("GET", "/v1/rules/health")
    row = {item["rule_id"]: item for item in health["items"]}[KEY_RULE]
    assert row["never_fired"] is False and health["counts"]["never_fired"] == 0, (
        "the key rule opened %d alerts 20 days ago; its row says never_fired=%r, alerts=%r, "
        "last_fired_at=%r and counts.never_fired=%r" % (
            QUIET, row["never_fired"], row.get("alerts"), row.get("last_fired_at"),
            health["counts"]["never_fired"]))
    assert row["alerts"] == QUIET and row["alerts_7d"] == 0


def test_the_share_judged_false_positive_is_of_every_alert_of_the_week(tmp_path):
    """Four of five judged alerts of the key rule are false positives; all of them are
    older than the newest 5,000 alerts."""
    env = _env(tmp_path, OLD_SCAN + 10)
    alerts = env.ok("GET", "/v1/alerts?rule_id=%s&limit=10" % KEY_RULE)["items"]
    for number, alert in enumerate(alerts[:5]):
        env.ok("PATCH", "/v1/alerts/" + alert["id"],
               {"verdict": "false_positive" if number else "true_positive",
                "status": "closed" if number < 3 else "open"})
    rules, health = _rows(env)
    row = health[KEY_RULE]
    assert (row["false_positive_share"], row["closed_7d"],
            row["closed_false_positive_share"]) == (0.8, 3, 0.67)
    assert row["noisy"] is True and rules[KEY_RULE]["noise"]["false_positive_share"] == 0.8


def test_a_staging_rule_counts_every_detection_it_would_have_raised(tmp_path):
    """A staging rule opens no alert; what it would have raised is counted. That count
    read the newest 1,000 detections of all staging rules together."""
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", doc(sinks=[], status="staging"), status=201)
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE, status="staging"), status=201)
    now = T0 + 7 * DAY
    with env.app.store.transaction():
        for number in range(25):
            env.app.store.create("detections", {
                "rule_id": KEY_RULE, "status": "staging", "suppressed": False,
                "_time": iso(now - 3 * DAY + number)}, id="d-key-%d" % number)
        for number in range(1200):
            env.app.store.create("detections", {
                "rule_id": READ_RULE, "status": "staging", "suppressed": number % 100 == 0,
                "_time": iso(now - 2 * DAY + number)}, id="d-read-%d" % number)
        # Raised while the rule was active, before it went back to staging: not counted.
        env.app.store.create("detections", {
            "rule_id": KEY_RULE, "status": "active", "suppressed": False,
            "_time": iso(now - DAY)}, id="d-key-active")
    env.clock.time = now
    rules, _ = _rows(env)
    assert (rules[KEY_RULE]["hits_7d"], rules[READ_RULE]["hits_7d"]) == (25, 1188)
    assert rules[KEY_RULE]["last_fired_at"] == iso(now - 3 * DAY + 24)
    assert rules[READ_RULE]["last_fired_at"] == iso(now - 2 * DAY + 1199)
