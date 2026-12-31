"""A rule is paused, demoted or deleted while a check of past data that opens alerts runs.

`DetectService.open_backtest_alerts` promises: "Open real alerts for what a backtest of
an active rule would have raised", and "only an active rule raises alerts". The docs
(docs/site/detections/staging-and-promotion.md) give a paused rule "no" for running,
detections and alerts, and tests/detect/test_detect_hunt.py holds the rule for a rule in
staging: "it is reported and opens nothing".

A check loads the rules once when it begins and runs each rule's backtest (long: up to
90 days of data for each rule) before it opens that rule's alerts. A rule that someone
pauses or deletes meanwhile opens nothing, and with `notify` nothing is sent. Once the
pause is answered nothing more is recorded for the rule either: not the detection that
a maintenance window mutes, and not the one that an earlier alert of its group covers.

The same holds for where an alert goes. docs/site/detections/sinks.md: "A rule sends
each alert to every sink it names", and docs/site/detections/writing-rules.md says of a
rule without `sinks`: "the routing rules of each sink decide". The sinks are the ones
the rule names when the alert is opened, not the ones it named when the check began.

The second request runs on a thread of its own, from start to finish, at a fixed place
of the check: nothing depends on timing. It goes to the server that runs the check or to
another server on the same data directory ("two servers": a second environment on the
same folder, with its own connection to the metadata store and its own detect service).
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detect_fixtures import T0, key_event  # noqa: E402
from test_detect_hunt import DAY, RANGE, URL, env, rows  # noqa: E402,F401 - `env`: fixture
from test_detect_routes import HOOK, KEY_RULE, Env, _sink, doc  # noqa: E402
from test_detect_threat_hunt import BAD, BAD_RULE  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402

CHECKER = "admin"            # may open alerts, and reads all of the data
OTHER_HOOK = "https://hooks.slack.com/services/T0000/B0001/YYYYYYYYYYYYYYYY"
WINDOWS = "/v1/rules/%s/maintenance-windows" % KEY_RULE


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


def between_backtest_and_alerts(env, request, rule_id=KEY_RULE):  # noqa: F811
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


def after_the_first_alert(env, request):  # noqa: F811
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


def pause(env):  # noqa: F811
    return lambda: env.ok("PUT", "/v1/rules/" + KEY_RULE, doc(status="paused"),
                          role="detection_engineer")


def test_a_rule_paused_while_the_check_runs_opens_no_alert_and_notifies_nobody(env):  # noqa: F811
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


def test_a_rule_deleted_while_the_check_runs_opens_no_alert(env):  # noqa: F811
    reviewer = between_backtest_and_alerts(env, lambda: env.ok(
        "DELETE", "/v1/rules/" + KEY_RULE, role="detection_engineer"))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, rule_ids=[KEY_RULE]),
                   role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert env.app.store.find("rules", KEY_RULE) is None            # the rule is gone
    assert found["summary"]["alerts_opened"] == 0
    assert env.app.store.count("alerts") == 0 and env.app.store.count("detections") == 0


def test_a_rule_sent_back_to_staging_while_the_check_runs_opens_no_alert(env):  # noqa: F811
    # Someone without `rules:promote` changes what the rule detects: it goes to staging.
    author = between_backtest_and_alerts(env, lambda: env.ok(
        "PUT", "/v1/rules/" + KEY_RULE, doc(severity="low"), role="prod-engineer"))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, rule_ids=[KEY_RULE]),
                   role=CHECKER)

    assert "error" not in author, author
    assert author["answer"]["status"] == "staging"
    assert found["summary"]["alerts_opened"] == 0 and env.app.store.count("alerts") == 0


def test_a_rule_paused_after_its_first_alert_opens_no_second_one(env):  # noqa: F811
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


def test_the_check_after_a_feed_refresh_opens_nothing_for_a_rule_paused_meanwhile(env):  # noqa: F811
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


def test_a_check_that_nothing_interrupts_opens_its_alerts(env):  # noqa: F811
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, notify=True,
                                     rule_ids=[KEY_RULE]), role=CHECKER)
    env.service.drain()
    assert found["summary"]["alerts_opened"] == 2 and env.app.store.count("alerts") == 2
    assert len(env.transport.requests) == 2


# --------------------------------------------------------------------------- the sinks


@pytest.fixture(params=["one server", "two servers"])
def desk(request, env, tmp_path):  # noqa: F811 - `env` is the fixture
    """The server the reviewer's request goes to: the one that runs the check, or
    another one on the same data directory."""
    return env if request.param == "one server" else Env(tmp_path)


def two_sinks(env):  # noqa: F811
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    env.ok("POST", "/v1/sinks", _sink("oncall-slack", config={"webhook_url": OTHER_HOOK}),
           status=201)


def point_at(desk, *names):
    """A reviewer changes the sinks the rule names. The rule stays active."""
    return lambda: desk.ok("PUT", "/v1/rules/" + KEY_RULE, doc(sinks=list(names)),
                           role="detection_engineer")


def sent_to(env):  # noqa: F811
    return sorted(request.url for request in env.transport.requests)


def named(env):  # noqa: F811
    """The sinks each stored detection of the rule names."""
    return sorted(list(record.body.get("sinks") or [])
                  for record in env.app.store.list_all("detections"))


def test_an_alert_goes_to_the_sinks_the_rule_names_when_it_is_opened(env, desk):  # noqa: F811
    """The rule named one sink when the check began. While its backtest ran, a reviewer
    took that sink off the rule and named another one."""
    two_sinks(env)
    reviewer = between_backtest_and_alerts(env, point_at(desk, "oncall-slack"))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, notify=True,
                                     rule_ids=[KEY_RULE]), role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"]["status"] == "active"                 # it still raises alerts
    assert reviewer["answer"]["sinks"] == ["oncall-slack"]          # the reviewer was told
    env.service.drain()
    assert found["summary"]["alerts_opened"] == 2
    assert sent_to(env) == [OTHER_HOOK, OTHER_HOOK], (
        "the change of the rule's sinks was answered, and its alerts were then sent to "
        "the sink that was taken off the rule")
    assert named(env) == [["oncall-slack"], ["oncall-slack"]]


def test_an_alert_is_offered_to_every_sink_once_the_rule_names_none(env, desk):  # noqa: F811
    two_sinks(env)
    reviewer = between_backtest_and_alerts(env, point_at(desk))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, notify=True,
                                     rule_ids=[KEY_RULE]), role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert (reviewer["answer"]["status"], reviewer["answer"]["sinks"]) == ("active", [])
    env.service.drain()
    assert found["summary"]["alerts_opened"] == 2
    assert sent_to(env) == [HOOK, HOOK, OTHER_HOOK, OTHER_HOOK], (
        "the rule names no sink any more, and its alerts went only to the one it named "
        "when the check began")
    assert named(env) == [[], []]


def test_the_second_alert_goes_to_the_sinks_the_rule_names_by_then(env, desk):  # noqa: F811
    """One step later: the sinks are changed after the first alert was opened and
    handed to the delivery. That one was sent where the rule pointed then."""
    two_sinks(env)
    reviewer = after_the_first_alert(env, point_at(desk, "oncall-slack"))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, notify=True,
                                     rule_ids=[KEY_RULE]), role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"]["sinks"] == ["oncall-slack"]
    env.service.drain()
    assert rows(found)[KEY_RULE]["alerts_opened"] == 2
    assert sent_to(env) == [HOOK, OTHER_HOOK]
    assert named(env) == [["oncall-slack"], ["secops-slack"]]


# --------------------------------------------------------------------------- no alert


def before_the_second_detection(env, request):  # noqa: F811
    """Run `request` to its end when the check has dealt with the first detection of
    the rule and comes to the second."""
    done, asked = {}, []
    real = env.service.detections.fired_times

    def fired_times(rule_id, *args, **kwargs):
        if rule_id == KEY_RULE:
            asked.append(rule_id)
            if len(asked) == 2 and not done:
                done.update(run_to_its_end(request))
        return real(rule_id, *args, **kwargs)

    env.service.detections.fired_times = fired_times
    return done


def a_window(env, start, end):  # noqa: F811
    """A maintenance window of the rule that was planned two days ago."""
    env.clock.time = T0 - 2 * DAY
    made = env.ok("POST", WINDOWS, {"start": iso(T0 + start), "end": iso(T0 + end),
                                    "reason": "Migration."}, status=201)
    env.clock.time = T0
    return made


def recorded(env):  # noqa: F811
    """`(who, muted, suppressed)` of every stored detection of the rule."""
    return sorted((record.body["group"]["userIdentity.arn"].rsplit("/", 1)[-1],
                   bool(record.body.get("muted")), bool(record.body.get("suppressed")))
                  for record in env.app.store.list_all("detections"))


def test_a_rule_paused_halfway_leaves_no_muted_detection(env, desk):  # noqa: F811
    """Two hours after alice and bob, carol makes a key inside a maintenance window of
    the rule. The rule is paused after the first alert of the check."""
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    env.app.engine.add("prod", [key_event(-DAY + 7200, actor="carol", _id="k-carol")])
    a_window(env, -DAY + 3600, -DAY + 10800)
    reviewer = after_the_first_alert(env, pause(desk))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, notify=True,
                                     rule_ids=[KEY_RULE]), role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"]["status"] == "paused"
    env.service.drain()
    row = rows(found)[KEY_RULE]
    assert row["would_raise"] == 3
    assert [who for who, _, _ in recorded(env)] != ["carol"]        # the alert came first
    assert len(recorded(env)) == 1 and recorded(env)[0][1:] == (False, False), (
        "the pause was answered, and a detection of the rule was recorded after it: %r"
        % recorded(env))
    assert (row["alerts_opened"], row["alerts_muted"], row["alerts_not_opened"]) == (1, 0, 2)
    assert env.app.store.count("alerts") == 1 and len(env.transport.requests) == 1


def test_a_rule_paused_halfway_leaves_no_detection_under_an_earlier_alert(env, desk):  # noqa: F811
    """An earlier check opened an alert for alice. This one finds a key by carol and,
    six minutes later, a second key by alice, inside the dedup hour of her alert: that
    one is recorded without an alert. The rule is paused after carol's alert."""
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    first = env.ok("POST", URL, {"start": iso(T0 - DAY), "end": iso(T0 - DAY + 600),
                                 "open_alerts": True, "rule_ids": [KEY_RULE],
                                 "index": "prod"}, role=CHECKER)
    assert first["summary"]["alerts_opened"] == 1 and recorded(env) == [("alice", False, False)]
    env.app.engine.add("prod", [key_event(-DAY + 900, actor="carol", _id="k-carol"),
                                key_event(-DAY + 1260, actor="alice", _id="k2-alice")])
    reviewer = after_the_first_alert(env, pause(desk))

    found = env.ok("POST", URL, {"start": iso(T0 - DAY + 600), "end": iso(T0),
                                 "open_alerts": True, "notify": True,
                                 "rule_ids": [KEY_RULE], "index": "prod"}, role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"]["status"] == "paused"
    env.service.drain()
    row = rows(found)[KEY_RULE]
    assert row["would_raise"] == 2
    assert recorded(env) == [("alice", False, False), ("carol", False, False)], (
        "the pause was answered, and a detection of the rule was recorded after it: %r"
        % recorded(env))
    assert (row["alerts_opened"], row["alerts_existing"], row["alerts_not_opened"]) == (1, 0, 1)


def test_a_rule_paused_between_two_muted_detections_records_only_the_first(env, desk):  # noqa: F811
    """Both keys fall in a maintenance window, so the check opens no alert at all."""
    a_window(env, -DAY, -DAY + 300)
    reviewer = before_the_second_detection(env, pause(desk))

    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, rule_ids=[KEY_RULE]),
                   role=CHECKER)

    assert "error" not in reviewer, reviewer
    assert reviewer["answer"]["status"] == "paused"
    row = rows(found)[KEY_RULE]
    assert len(recorded(env)) == 1 and recorded(env)[0][1:] == (True, True), (
        "the pause was answered, and a detection of the rule was recorded after it: %r"
        % recorded(env))
    assert (row["alerts_opened"], row["alerts_muted"], row["alerts_not_opened"]) == (0, 1, 1)
    assert env.app.store.count("alerts") == 0


def test_a_check_that_nothing_interrupts_records_what_is_muted_and_what_is_covered(env):  # noqa: F811
    """The same data as above without a second request: the muted detection and the one
    under an earlier alert are recorded, as the pages on backtests say."""
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    first = env.ok("POST", URL, {"start": iso(T0 - DAY), "end": iso(T0 - DAY + 600),
                                 "open_alerts": True, "rule_ids": [KEY_RULE],
                                 "index": "prod"}, role=CHECKER)
    assert first["summary"]["alerts_opened"] == 1
    env.app.engine.add("prod", [key_event(-DAY + 1260, actor="alice", _id="k2-alice"),
                                key_event(-DAY + 7200, actor="carol", _id="k-carol")])
    a_window(env, -DAY + 3600, -DAY + 10800)

    found = env.ok("POST", URL, {"start": iso(T0 - DAY + 600), "end": iso(T0),
                                 "open_alerts": True, "notify": True,
                                 "rule_ids": [KEY_RULE], "index": "prod"}, role=CHECKER)

    env.service.drain()
    row = rows(found)[KEY_RULE]
    assert (row["alerts_opened"], row["alerts_existing"], row["alerts_muted"]) == (0, 1, 1)
    assert recorded(env) == [("alice", False, False), ("alice", False, True),
                             ("carol", True, True)]
    assert env.transport.requests == []
    # Again: both are there already, and nothing is recorded twice.
    again = env.ok("POST", URL, {"start": iso(T0 - DAY + 600), "end": iso(T0),
                                 "open_alerts": True, "rule_ids": [KEY_RULE],
                                 "index": "prod"}, role=CHECKER)
    row = rows(again)[KEY_RULE]
    assert (row["alerts_opened"], row["alerts_existing"], row["alerts_muted"]) == (0, 2, 0)
    assert len(recorded(env)) == 3
