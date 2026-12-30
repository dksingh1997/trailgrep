"""A rule is paused, demoted or deleted while a check of past data that opens alerts runs.

`DetectService.open_backtest_alerts` promises: "Open real alerts for what a backtest of
an active rule would have raised", and "only an active rule raises alerts". The docs
(docs/site/detections/staging-and-promotion.md) give a paused rule "no" for running,
detections and alerts, and tests/detect/test_detect_hunt.py holds the rule for a rule in
staging: "it is reported and opens nothing".

A check loads the rules once when it begins and runs each rule's backtest (long: up to
90 days of data for each rule) before it opens that rule's alerts. A rule that someone
pauses or deletes meanwhile opens nothing, and with `notify` nothing is sent.

The second request runs on a thread of its own, from start to finish, at a fixed place
of the check: nothing depends on timing.
"""

import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_detect_hunt import RANGE, URL, env, rows  # noqa: E402,F401 - `env` is the fixture
from test_detect_routes import KEY_RULE, _sink, doc  # noqa: E402
from test_detect_threat_hunt import BAD, BAD_RULE  # noqa: E402


CHECKER = "admin"            # may open alerts, and reads all of the data


def run_to_its_end(request):
    done = {}

    def run():
        try:
            done["answer"] = request()
        except BaseException as err:  # noqa: BLE001 - the test looks at it
            done["error"] = err

    other = threading.Thread(target=run, name="reviewer")
    other.start()
    other.join(60)
    assert not other.is_alive(), "the reviewer's request did not finish"
    return done


def between_backtest_and_alerts(env, request, rule_id=KEY_RULE):
    """Run `request` to its end after the backtest of the rule has returned and before
    the check opens that rule's alerts."""
    done = {}
    real = env.service.backtest

    def backtest(rule, *args, **kwargs):
        found = real(rule, *args, **kwargs)
        if rule.id == rule_id and not done:
            done.update(run_to_its_end(request))
        return found

    env.service.backtest = backtest
    return done


def after_the_first_alert(env, request):
    """Run `request` to its end after the check opened its first alert and handed it to
    the delivery (the check runs with `notify`), and before it opens the second."""
    done = {}
    real = env.service.deliverer.submit

    def submit(*args, **kwargs):
        handed = real(*args, **kwargs)
        if not done:
            done.update(run_to_its_end(request))
        return handed

    env.service.deliverer.submit = submit
    return done


def pause(env):
    return lambda: env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(status="paused"),
                          role="detection_engineer")


def test_a_rule_paused_while_the_check_runs_opens_no_alert_and_notifies_nobody(env):
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    reviewer = between_backtest_and_alerts(env, pause(env))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, notify=True,
                                     rule_ids=[KEY_RULE]), role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"]["status"] == "paused"                 # the reviewer was told
    assert env.app.store.find("rules", KEY_RULE).body["status"] == "paused"
    env.service.drain()
    assert rows(found)[KEY_RULE]["would_raise"] == 2                # it is still reported
    assert found["summary"]["alerts_opened"] == 0
    assert env.app.store.count("alerts") == 0 and env.app.store.count("detections") == 0
    assert env.transport.requests == []


def test_a_rule_deleted_while_the_check_runs_opens_no_alert(env):
    reviewer = between_backtest_and_alerts(env, lambda: env.ok(
        "DELETE", "/v1/rules/" + KEY_RULE, role="detection_engineer"))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, rule_ids=[KEY_RULE]),
                   role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert env.app.store.find("rules", KEY_RULE) is None            # the rule is gone
    assert found["summary"]["alerts_opened"] == 0
    assert env.app.store.count("alerts") == 0 and env.app.store.count("detections") == 0


def test_a_rule_sent_back_to_staging_while_the_check_runs_opens_no_alert(env):
    # Someone without `rules:promote` changes what the rule detects: it goes to staging.
    author = between_backtest_and_alerts(env, lambda: env.ok(
        "PUT", "/v1/rules/" + KEY_RULE, doc(severity="low"), role="prod-engineer"))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, rule_ids=[KEY_RULE]),
                   role=CHECKER)

    assert "error" not in author, author
    assert author["answer"]["status"] == "staging"
    assert found["summary"]["alerts_opened"] == 0 and env.app.store.count("alerts") == 0


def test_a_rule_paused_after_its_first_alert_opens_no_second_one(env):
    """One step later: the pause is answered while the alerts of the rule are being
    opened. What was opened before it stays; nothing is opened or sent after it."""
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    reviewer = after_the_first_alert(env, pause(env))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, notify=True,
                                     rule_ids=[KEY_RULE]), role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"]["status"] == "paused"
    env.service.drain()
    row = rows(found)[KEY_RULE]
    assert (row["would_raise"], row["alerts_opened"], row["alerts_not_opened"]) == (2, 1, 1)
    assert env.app.store.count("alerts") == 1 and len(env.transport.requests) == 1


def test_the_check_after_a_feed_refresh_opens_nothing_for_a_rule_paused_meanwhile(env):
    """The other caller of `open_backtest_alerts`: the check of the past days against
    the rules that read a threat-intelligence table, started by the server itself."""
    env.app.services["lookups"] = {"bad_ips": [{"indicator": "198.51.100.4"}]}
    env.ok("POST", "/v1/rules", BAD_RULE, status=201)
    reviewer = between_backtest_and_alerts(env, lambda: env.ok(
        "PUT", "/v1/rules/" + BAD, dict(BAD_RULE, status="paused"),
        role="detection_engineer"), rule_id=BAD)

    job = env.service.check_threat_intel(["bad_ips"], open_alerts=True)
    assert job is not None and job.wait(60)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"]["status"] == "paused"
    found = job.view()
    assert found["state"] == "done", found
    assert rows(found)[BAD]["would_raise"] >= 1                     # it had something to open
    assert found["summary"]["alerts_opened"] == 0 and env.app.store.count("alerts") == 0


def test_a_check_that_nothing_interrupts_opens_its_alerts(env):
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, notify=True,
                                     rule_ids=[KEY_RULE]), role=CHECKER)
    env.service.drain()
    assert found["summary"]["alerts_opened"] == 2 and env.app.store.count("alerts") == 2
    assert len(env.transport.requests) == 2
