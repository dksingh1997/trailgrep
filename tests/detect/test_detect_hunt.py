"""Check past data against every rule in one call: selection, errors, partial reads,
opening alerts once, the caller's data scope, and jobs."""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import (BULK_READ_RULE, CORRELATION_RULE, T0, arn, key_event,  # noqa: E402
                             read_event)
from test_detect_routes import HOOK, KEY_RULE, READ_RULE, Env, _sink, doc  # noqa: E402

from trailgrep.detect import hunt  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402

URL = "/v1/rules/backtest"
BROKEN = "test.the-engine-refuses"
WAITS = "test.uses-a-missing-table"
PAIR = "aws.correlation.new-key-then-data-access"
DAY = 86400
RANGE = {"start": iso(T0 - 2 * DAY), "end": iso(T0)}
ROLES = [
    {"name": "hunter", "indexes": ["*"],
     "permissions": ["rules:read", "rules:write", "alerts:read", "alerts:write", "query:run"]},
    {"name": "prod-engineer", "indexes": ["prod"],
     "permissions": ["rules:read", "rules:write", "alerts:read", "alerts:write", "query:run"]},
    {"name": "prod-engineer-2", "indexes": ["prod"],
     "permissions": ["rules:read", "rules:write", "alerts:read", "query:run"]},
    {"name": "lab-engineer", "indexes": ["lab"],
     "permissions": ["rules:read", "rules:write", "alerts:read", "query:run"]},
]


def scoped(env):
    """Make the fake app search as the real one does: inside the caller's data scope."""
    from trailgrep.query import execute, parse
    from trailgrep.server.scoped import run_scoped

    def query(request, text, start=None, end=None, limit=100, max_scan=None, source="api"):
        if "ExplodeNow" in text:
            raise RuntimeError("the engine refused the query")
        options = {"limit": limit, "now": env.app.now()}
        if max_scan is not None:
            options["max_scan"] = max_scan
        if request.principal.kind == "system":
            return execute(parse(text), env.app.engine, start, end, **options)
        return run_scoped(parse(text), env.app.engine, request.access.scope, execute, start,
                          end, parse=parse, **options)

    env.app.query = query


@pytest.fixture
def env(tmp_path):
    """Yesterday alice made a key for someone else and read four objects, in the index
    `prod`; bob did the same in `lab`. Three rules are stored, and one that cannot run."""
    env = Env(tmp_path)
    for role in ROLES:
        env.app.store.create("roles", dict(role))
    scoped(env)
    env.ok("POST", "/v1/rules", doc(), status=201)                          # high, active
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE, status="staging"), status=201)   # medium
    env.ok("POST", "/v1/rules", {
        "id": BROKEN, "name": "Cannot be run", "severity": "low",
        "query": "_type=aws:cloudtrail eventName=ExplodeNow "
                 "| stats count() as n by userIdentity.arn | where n > 0",
        "group_by": ["userIdentity.arn"]}, status=201)
    for index, actor in (("prod", "alice"), ("lab", "bob")):
        env.app.engine.create_index(index)
        events = [key_event(-DAY + 60, actor=actor, _id="k-" + actor)]
        events += [read_event(-DAY + 600 + n * 10, actor=actor, key="k%d" % n,
                              _id="r%d-%s" % (n, actor)) for n in range(4)]
        env.app.engine.add(index, events)
    return env


def rows(found):
    return {row["rule_id"]: row for row in found["rules"]}


# --------------------------------------------------------------------------- one call


def test_every_rule_is_checked_in_one_call(env):
    found = env.ok("POST", URL, RANGE, role="detection_engineer")
    assert found["state"] == "done" and found["id"].startswith("bt_")
    summary = found["summary"]
    assert (summary["rules_selected"], summary["rules_run"]) == (3, 3)
    assert (summary["rules_fired"], summary["rules_failed"]) == (2, 1)
    assert summary["would_raise"] == 4 and summary["by_severity"] == {"high": 2, "medium": 2}
    assert summary["partial"] is False and summary["events_read"] == 10
    assert summary["first_at"] == iso(T0 - DAY + 60) and summary["last_at"] == iso(T0 - DAY + 630)
    assert (summary["start"], summary["end"]) == (RANGE["start"], RANGE["end"])
    assert isinstance(summary["took_ms"], int) and "alerts_opened" not in summary
    # What fired comes first, by severity; then what failed.
    assert [row["rule_id"] for row in found["rules"]] == [KEY_RULE, READ_RULE, BROKEN]
    key = found["rules"][0]
    assert (key["name"], key["severity"], key["status"]) == (
        "IAM access key created for another user", "high", "active")
    assert key["would_raise"] == 2 and key["group_count"] == 2 and key["error"] is None
    assert sorted(group["group_value"] for group in key["groups"]) == [arn("alice"), arn("bob")]
    assert key["groups"][0]["alerts"] == 1 and key["groups"][0]["group"] == {
        "userIdentity.arn": key["groups"][0]["group_value"]}
    assert key["first_at"] == key["last_at"] == iso(T0 - DAY + 60)       # the events' time
    assert key["partial"] is False and key["mode"] == "replay" and key["events_read"] == 2
    assert key["source_types"] == ["aws:cloudtrail"]
    # A rule that cannot be evaluated says why and stops nothing.
    broken = found["rules"][2]
    assert broken["would_raise"] == 0 and "the engine refused the query" in broken["error"]
    # Nothing was written.
    assert env.app.store.count("detections") == 0 and env.app.store.count("alerts") == 0


def test_the_selection_filters(env):
    body = dict(env.app.store.get("rules", READ_RULE).body, pack="aws")
    env.app.store.update("rules", READ_RULE, body)

    def chosen(**options):
        found = env.ok("POST", URL, dict(RANGE, **options))
        return sorted(row["rule_id"] for row in found["rules"]), found["summary"]

    assert chosen()[0] == [KEY_RULE, READ_RULE, BROKEN]
    assert chosen(rule_ids=[KEY_RULE])[0] == [KEY_RULE]
    ids, summary = chosen(rule_ids=[KEY_RULE, "no.such-rule"])
    assert ids == [KEY_RULE] and summary["unknown_rule_ids"] == ["no.such-rule"]
    assert chosen(pack_ids=["aws"])[0] == [READ_RULE]
    assert chosen(pack_ids=["gcp"])[0] == []
    assert chosen(severity=["high", "low"])[0] == [KEY_RULE, BROKEN]
    assert chosen(severity="medium")[0] == [READ_RULE]
    assert chosen(status=["staging"])[0] == [READ_RULE]
    assert chosen(source_types=["aws:cloudtrail"])[0] == [KEY_RULE, READ_RULE, BROKEN]
    assert chosen(source_types=["okta:system"])[0] == []
    assert chosen(severity=["high", "medium"], pack_ids=["aws"])[0] == [READ_RULE]
    # `max_rules` keeps the most severe and says how many it left out.
    ids, summary = chosen(max_rules=1)
    assert ids == [KEY_RULE] and summary["rules_over_limit"] == 2
    assert summary["rules_selected"] == 1
    # One index only.
    found = env.ok("POST", URL, dict(RANGE, index="prod"))
    assert [g["group_value"] for g in rows(found)[KEY_RULE]["groups"]] == [arn("alice")]
    assert found["summary"]["would_raise"] == 2 and found["summary"]["index"] == "prod"
    assert env.ok("POST", URL, dict(RANGE, index="pro*"))["summary"]["would_raise"] == 2


def test_requests_that_cannot_be_run(env):
    for body, field in [({"end": RANGE["end"]}, "start"), ({"start": RANGE["start"]}, "end"),
                        ({"start": RANGE["end"], "end": RANGE["start"]}, "end"),
                        ({"start": iso(T0 - 400 * DAY), "end": iso(T0)}, "start"),
                        (dict(RANGE, start="a while ago"), "start"),
                        (dict(RANGE, severity=["urgent"]), "severity"),
                        (dict(RANGE, status=["on"]), "status"),
                        (dict(RANGE, rule_ids="all"), None),
                        (dict(RANGE, rule_ids=[1]), "rule_ids"),
                        (dict(RANGE, max_rules=0), "max_rules"),
                        (dict(RANGE, index="a b"), "index"),
                        (dict(RANGE, index="nowhere"), "index"),
                        (dict(RANGE, open_alerts="yes"), "open_alerts"),
                        (dict(RANGE, notify=True), "notify"),
                        (dict(RANGE, step="often"), "step"),
                        (dict(RANGE, wait_seconds=600), "wait_seconds"),
                        (dict(RANGE, rules=["x"]), "rules")]:
        if field is None:
            assert env.ok("POST", URL, body)["summary"]["unknown_rule_ids"] == ["all"]
            continue
        error = env.refused("POST", URL, body, status=400)
        assert error["field"] == field, body
        assert error["code"] in ("invalid_backtest", "invalid_request"), body
    # It needs what the backtest of one rule needs.
    assert env.refused("POST", URL, RANGE, role="reader")["needs"] == ["rules:write"]
    env.refused("POST", URL, RANGE, role="analyst")
    env.refused("GET", URL + "/bt_nope", status=404)


def test_a_partial_read_is_reported_per_rule_and_in_the_summary(env):
    for n in range(30):
        env.app.engine.add("prod", [key_event(-DAY + 3600 + n * 60, actor="user%d" % n,
                                              _id="many%d" % n)])
    inner = env.app.query

    def capped(request, text, start=None, end=None, limit=100, **options):
        return inner(request, text, start, end, limit=min(limit, 10), **options)   # as App.query

    env.app.query = capped
    found = env.ok("POST", URL, dict(RANGE, rule_ids=[KEY_RULE, READ_RULE]))
    key, read = rows(found)[KEY_RULE], rows(found)[READ_RULE]
    assert key["partial"] is True and key["lower_bound"] is True
    assert (key["events_read"], key["events_matched"], key["would_raise"]) == (10, 32, 10)
    assert "lower bound" in key["notes"][0]
    # The rule that counts is computed by the engine, in full.
    assert read["partial"] is False and read["would_raise"] == 2
    assert found["summary"]["partial"] is True and found["summary"]["rules_partial"] == 1


# --------------------------------------------------------------------------- opening alerts


def test_open_alerts_opens_each_alert_once(env):
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    env.ok("POST", "/v1/rules/%s/promote" % READ_RULE, role="detection_engineer")
    env.clock.time = T0 + 5
    found = env.ok("POST", URL, dict(RANGE, open_alerts=True), role="hunter")
    summary = found["summary"]
    assert (summary["alerts_opened"], summary["alerts_existing"]) == (4, 0)
    assert summary["open_alerts"] is True and summary["notify"] is False
    assert rows(found)[KEY_RULE]["alerts_opened"] == 2 and rows(found)[BROKEN]["error"]
    alerts = env.ok("GET", "/v1/alerts")["items"]
    assert len(alerts) == 4 and {alert["origin"] for alert in alerts} == {"backtest"}
    first = [alert for alert in alerts
             if alert["rule_id"] == KEY_RULE and alert["group_value"] == arn("alice")][0]
    # The times are the data's; when it was opened, and by whom, is said beside them.
    assert first["created_at"] == iso(T0 - DAY + 120) and first["window_end"] == iso(T0 - DAY + 120)
    assert first["first_event_at"] == first["last_event_at"] == iso(T0 - DAY + 60)
    assert (first["opened_at"], first["opened_by"]) == (iso(T0 + 5), "hunter-user")
    stored = env.app.store.get("alerts", first["id"]).body
    assert stored["provenance"]["origin"] == "backtest" and stored["backtest_id"] == found["id"]
    assert stored["provenance"]["indexes"] == ["prod"] and stored["status"] == "open"
    # Nothing was sent to the rules' sinks.
    assert env.service.drain() == [] and env.transport.requests == []
    assert [(item["target"]["id"], item["detail"]["rules"]) for item in env.app.audit_log
            if item["action"] == "alert.backfill"] == [(found["id"], 3)]
    # Again: every alert is there already.
    again = env.ok("POST", URL, dict(RANGE, open_alerts=True), role="hunter")["summary"]
    assert (again["alerts_opened"], again["alerts_existing"]) == (0, 4)
    assert env.app.store.count("alerts") == 4
    # A range that starts a little later finds the same windows: still nothing new.
    later = env.ok("POST", URL, {"start": iso(T0 - 2 * DAY + 30), "end": iso(T0),
                                 "open_alerts": True}, role="hunter")["summary"]
    assert later["alerts_opened"] == 0 and env.app.store.count("alerts") == 4


def test_open_alerts_respects_status_dedup_mutes_and_notify(env):
    env.ok("POST", "/v1/sinks", _sink(), status=201)
    # The read rule is in staging: it is reported and opens nothing.
    found = env.ok("POST", URL, dict(RANGE, open_alerts=True, rule_ids=[READ_RULE]),
                   role="hunter")
    assert rows(found)[READ_RULE]["would_raise"] == 2
    assert found["summary"]["alerts_opened"] == 0 and env.app.store.count("alerts") == 0
    # A second key by alice 20 minutes after the first: inside the dedup hour of the
    # alert that the first one opens, when the two are found by different checks.
    first = env.ok("POST", URL, {"start": iso(T0 - DAY), "end": iso(T0 - DAY + 600),
                                 "open_alerts": True, "notify": True,
                                 "rule_ids": [KEY_RULE], "index": "prod"}, role="hunter")
    assert first["summary"]["alerts_opened"] == 1
    env.service.drain()
    assert [request.url for request in env.transport.requests] == [HOOK]      # notify: sent
    env.app.engine.add("prod", [key_event(-DAY + 1260, actor="alice", _id="k2-alice")])
    second = env.ok("POST", URL, {"start": iso(T0 - DAY + 600), "end": iso(T0),
                                  "open_alerts": True, "rule_ids": [KEY_RULE],
                                  "index": "prod"}, role="hunter")
    assert second["summary"]["would_raise"] == 1
    assert (second["summary"]["alerts_opened"], second["summary"]["alerts_existing"]) == (0, 1)
    # bob's key falls in a maintenance window of the rule: recorded as muted, no alert.
    env.clock.time = T0 - 2 * DAY
    env.ok("POST", "/v1/rules/%s/maintenance-windows" % KEY_RULE,
           {"start": iso(T0 - DAY), "end": iso(T0 - DAY + 300), "reason": "Migration."},
           status=201)
    env.clock.time = T0
    third = env.ok("POST", URL, dict(RANGE, open_alerts=True, rule_ids=[KEY_RULE], index="lab"),
                   role="hunter")
    assert (third["summary"]["alerts_opened"], third["summary"]["alerts_muted"]) == (0, 1)
    assert env.app.store.count("alerts") == 1
    # An alert the rule raised live is not opened again either.
    assert env.ok("GET", "/v1/alerts")["total"] == 1


def test_open_alerts_needs_alerts_write_and_all_of_the_data(env):
    body = dict(RANGE, open_alerts=True)
    assert env.refused("POST", URL, body, role="detection_engineer")["needs"] == ["alerts:write"]
    error = env.refused("POST", URL, body, role="prod-engineer")
    assert error["reason"] == "data_scope" and "needs" not in error
    assert env.app.store.count("alerts") == 0 and env.app.store.count("detections") == 0
    assert [item for item in env.app.audit_log if item["action"] == "alert.backfill"] == []


def test_a_correlation_rule_sees_what_the_check_opened(env):
    env.ok("POST", "/v1/rules/%s/promote" % READ_RULE, role="detection_engineer")
    env.ok("POST", "/v1/rules", doc(CORRELATION_RULE), status=201)
    quiet = env.ok("POST", URL, dict(RANGE, rule_ids=[PAIR]))
    assert rows(quiet)[PAIR]["would_raise"] == 0 and rows(quiet)[PAIR]["mode"] == "correlation"
    found = env.ok("POST", URL, dict(RANGE, open_alerts=True), role="hunter")
    pair = rows(found)[PAIR]
    assert pair["would_raise"] == 2 and pair["alerts_opened"] == 2
    assert sorted(group["group_value"] for group in pair["groups"]) == [arn("alice"), arn("bob")]
    assert found["rules"][0]["rule_id"] == PAIR                       # critical comes first


# --------------------------------------------------------------------------- the caller's data scope


def test_a_limited_caller_gets_what_their_scope_allows(env):
    everything = env.ok("POST", URL, RANGE, role="hunter")
    assert everything["summary"]["would_raise"] == 4
    limited = env.ok("POST", URL, RANGE, role="prod-engineer")
    assert limited["summary"]["would_raise"] == 2 and limited["summary"]["events_read"] == 5
    for row in limited["rules"]:
        assert [group["group_value"] for group in row["groups"]] in ([arn("alice")], [])
    assert "bob" not in str(limited)
    # An index outside the scope is refused, whether or not it exists.
    for name in ("lab", "no-such-index"):
        error = env.refused("POST", URL, dict(RANGE, index=name), role="prod-engineer")
        assert error["reason"] == "data_scope"
    assert env.ok("POST", URL, dict(RANGE, index="prod"),
                  role="prod-engineer")["summary"]["would_raise"] == 2
    # A pattern only ever reaches the indexes the caller may read.
    assert "bob" not in str(env.ok("POST", URL, dict(RANGE, index="*"), role="prod-engineer"))


def test_a_result_is_read_only_under_the_scope_it_was_made_in(env):
    whole = env.ok("POST", URL, RANGE, role="hunter")
    part = env.ok("POST", URL, RANGE, role="prod-engineer")
    # The one who is not limited reads both; a limited caller reads what was made
    # under their own scope, also by someone else, and nothing wider or different.
    assert env.ok("GET", URL + "/" + part["id"], role="hunter")["summary"]["would_raise"] == 2
    assert env.ok("GET", URL + "/" + whole["id"], role="hunter")["summary"]["would_raise"] == 4
    same = env.ok("GET", URL + "/" + part["id"], role="prod-engineer-2")
    assert same["summary"]["would_raise"] == 2 and same["started_by"] == "prod-engineer-user"
    env.refused("GET", URL + "/" + whole["id"], role="prod-engineer", status=404)
    env.refused("GET", URL + "/" + part["id"], role="lab-engineer", status=404)
    env.refused("DELETE", URL + "/" + whole["id"], role="prod-engineer", status=404)
    env.refused("GET", URL + "/" + part["id"], role="reader")           # needs rules:write


def test_a_correlation_rule_reads_only_visible_detections(env):
    env.ok("POST", "/v1/rules/%s/promote" % READ_RULE, role="detection_engineer")
    env.ok("POST", "/v1/rules", doc(CORRELATION_RULE, status="paused"), status=201)
    env.ok("POST", URL, dict(RANGE, open_alerts=True, rule_ids=[KEY_RULE, READ_RULE]),
           role="hunter")
    body = dict(RANGE, rule_ids=[PAIR])
    assert rows(env.ok("POST", URL, body, role="hunter"))[PAIR]["would_raise"] == 2
    limited = env.ok("POST", URL, body, role="prod-engineer")
    assert rows(limited)[PAIR]["would_raise"] == 1 and "bob" not in str(limited)


# --------------------------------------------------------------------------- jobs


def test_a_long_check_is_a_job(env):
    response = env.call("POST", URL, dict(RANGE, **{"async": True}), role="hunter")
    assert response.status == 202
    job = response.json_body()
    assert dict(response.headers)["Location"] == URL + "/" + job["id"]
    assert job["state"] in ("running", "done") and job["rules_total"] == 3
    assert job["started_by"] == "hunter-user" and job["request"]["rules"] == 3
    assert env.service.hunts.get(job["id"]).wait(30)
    done = env.ok("GET", URL + "/" + job["id"], role="hunter")
    assert done["state"] == "done" and done["rules_done"] == 3 and done["rules_fired"] == 2
    assert done["would_raise"] == done["summary"]["would_raise"] == 4
    assert done["finished_at"] and [row["rule_id"] for row in done["rules"]][0] == KEY_RULE
    # `wait_seconds: 0` is the same as async.
    assert env.call("POST", URL, dict(RANGE, wait_seconds=0)).status == 202


def test_jobs_progress_cancel_limit_and_forget():
    clock = [1000.0]
    jobs = hunt.HuntJobs(lambda: clock[0], keep=2, keep_seconds=60, max_running=1)
    gate = threading.Event()

    def slow(job):
        job.note({"would_raise": 2})
        gate.wait(30)
        return {"summary": {"cancelled": job.stopped()}, "rules": []}

    job = jobs.start(slow, 5, "alice", "open", {"rules": 5})
    view = job.view()
    assert view["state"] == "running" and view["rules_total"] == 5 and "summary" not in view
    with pytest.raises(hunt.HuntError) as caught:                       # one at a time here
        jobs.start(slow, 1)
    assert caught.value.code == "too_many_backtests"
    assert jobs.cancel(job.id) is job and jobs.cancel("bt_nope") is None
    gate.set()
    assert job.wait(30) and job.state == "cancelled"
    assert job.view()["summary"] == {"cancelled": True} and job.view()["rules_fired"] == 1

    def broken(job):
        raise ValueError("no engine")

    failed = jobs.start(broken, 1)
    assert failed.wait(30) and failed.state == "failed"
    assert failed.view()["error"]["message"] == "ValueError: no engine"
    # Finished jobs are kept for a while, the newest two here.
    third = jobs.start(lambda job: {"summary": {}, "rules": []}, 0)
    assert third.wait(30)
    assert jobs.get(job.id) is None and jobs.get(failed.id) is not None
    fourth = jobs.start(lambda job: {"summary": {}, "rules": []}, 0)
    assert fourth.wait(30) and jobs.get(third.id) is not None and jobs.get(failed.id) is None
    assert sorted(found.id for found in jobs.all()) == sorted([third.id, fourth.id])
    clock[0] += 120
    assert jobs.all() == [] and jobs.get(fourth.id) is None


def test_run_keeps_going_past_a_rule_that_raises():
    rules = [validate_rule(doc(id="a.b.rule-%d" % n, name="Rule %d" % n)) for n in range(6)]
    seen = []

    def one(rule):
        if rule.id.endswith("3"):
            raise RuntimeError("boom")
        return {"alerts": int(rule.id[-1]), "groups": [], "warnings": []}

    made = hunt.run(rules, one, workers=3, progress=seen.append)
    assert [row["rule_id"] for row in made] == [rule.id for rule in rules]
    assert made[3]["error"] == "RuntimeError: boom" and made[4]["would_raise"] == 4
    assert len(seen) == 6
    found = hunt.report(made, 12)
    assert found["summary"]["rules_failed"] == 1 and found["summary"]["would_raise"] == 12
    assert [row["would_raise"] for row in found["rules"]] == [5, 4, 2, 1, 0, 0]
    assert found["rules"][4]["error"] and found["rules"][5]["rule_id"] == "a.b.rule-0"
    # Stopping early leaves the rest out.
    assert hunt.run(rules, one, workers=1, stopped=lambda: True) == []


def test_a_rule_that_waits_for_a_lookup_table_is_not_a_failure(env):
    env.ok("POST", "/v1/rules", {
        "id": WAITS, "name": "Uses a table nobody made", "severity": "low",
        "query": "let known = lookuptable(\"no_such_table\");\n"
                 "_type=aws:cloudtrail eventName=GetObject "
                 "| stats count() as n by userIdentity.arn | join type=anti $known on n",
        "group_by": ["userIdentity.arn"]}, status=201)
    found = env.ok("POST", URL, dict(RANGE, rule_ids=[WAITS, KEY_RULE]),
                   role="detection_engineer")
    summary = found["summary"]
    assert (summary["rules_run"], summary["rules_failed"], summary["rules_waiting"]) == (2, 0, 1)
    row = rows(found)[WAITS]
    assert row["error"] is None and row["would_raise"] == 0 and row["mode"] == "waiting"
    assert row["waiting"]["tables"] == [{"name": "no_such_table", "state": "missing"}]
    assert "no_such_table" in row["notes"][0]
    assert rows(found)[KEY_RULE]["waiting"] is None
